//! Mandatory client–server handshake (JEP-0002), v0.1 subset.
//!
//! After the transport opens, the client sends [`Frame::Hello`] (versions,
//! suites, capabilities, a fresh nonce). The server answers with
//! [`Frame::Welcome`], signed by its DID key. The client does not send
//! anything else until that welcome verifies.
//!
//! v0.1 signs four facts that already exist, plus the JEP's reputation
//! placeholder:
//!
//! - the envelope version this implementation speaks (`1`)
//! - the encryption suites it implements (`none` only; MLS is registered and
//!   not advertised)
//! - capabilities taken from the running server: allowed block kinds, whether
//!   it executes Wasm, and whether it speaks federation
//! - `reputation`, which is JSON `null` until JEP-0003
//!
//! Every failure falls into one of JEP-0002 rule 7's classes, and the class
//! decides who closes and with which WebSocket code ([`close`]):
//!
//! - a missing, malformed, unsigned or mismatched welcome is a handshake
//!   failure: the client closes, sending nothing else;
//! - no version or suite in common is an incompatibility: the server sends a
//!   signed [`Frame::Refusal`] and closes;
//! - behaviour that contradicts the signed welcome is a contradiction: the
//!   client closes and keeps the evidence;
//! - a frame before `hello`, or a second `hello`, is a protocol violation:
//!   the server closes.
//!
//! Not in this subset: a non-null reputation, REST, or a second handshake in
//! the other direction on one socket.

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use jig_core::{Did, EncryptionSuite};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::envelope::{ENVELOPE_VERSION, Envelope, EnvelopeGateError, EnvelopeParseError, Frame};

/// How long a peer waits for the welcome before treating it as missing.
pub const WELCOME_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The label for the TLS exporter value the handshake signs (JEP-0002 rule 2,
/// RFC 9266 channel binding). Both ends export 32 bytes under it, with no
/// context, so a signed handshake cannot be relayed into another TLS session.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-jig-handshake";

/// Length of the exported value.
pub const TLS_EXPORTER_LEN: usize = 32;

const DOMAIN: &[u8] = b"jig-handshake-welcome-v2";
/// The domain tag of the transcript a dialing server signs
/// ([`transcript_hash`]).
pub const PEER_DOMAIN: &[u8] = b"jig-handshake-peer-v1";
/// The format a refusal is signed in, named on the frame and as the signed
/// payload's `domain`: a COSE_Sign1 over deterministic CBOR. A refusal in any
/// other format is refused by name.
pub const REFUSAL_FORMAT: &str = "jig-handshake-refusal-v2";

/// WebSocket close codes, one per failure class (JEP-0002 rule 7).
pub mod close {
    /// The welcome is missing, malformed, unsigned or mismatched. The client
    /// closes.
    pub const HANDSHAKE_FAILED: u16 = 4001;
    /// No version or suite in common. The server closes after its signed
    /// refusal.
    pub const INCOMPATIBLE: u16 = 4002;
    /// The server contradicted its signed welcome. The client closes.
    pub const CONTRADICTION: u16 = 4003;
    /// A frame before `hello`, a second `hello`, or a frame outside the
    /// client's own offer. The server closes.
    pub const PROTOCOL_VIOLATION: u16 = 4004;
}

/// The error code a server sends before closing with
/// [`close::PROTOCOL_VIOLATION`] for anything but a missing `hello`.
pub const PROTOCOL_VIOLATION_CODE: &str = "PROTOCOL_VIOLATION";

/// The protocol's bounds on how far ahead of the server's clock a block's
/// `hlc_ts` may run (JEP-0002 rule 13). A server picks a value in this range
/// and signs it in its welcome; a client refuses a welcome outside it.
pub const MIN_FUTURE_SKEW_MS: u64 = 30_000;
/// See [`MIN_FUTURE_SKEW_MS`]. A ceiling, so no server can advertise an
/// unbounded clock under another name.
pub const MAX_FUTURE_SKEW_MS: u64 = 900_000;
/// The bound a server uses unless configured otherwise: five minutes.
pub const DEFAULT_FUTURE_SKEW_MS: u64 = 300_000;

/// What a server is willing to do, taken from configuration it already has.
///
/// `block_kinds` is the server's allow-list. `execution` is whether a Wasm
/// executor is installed. `federation` is whether this process speaks the
/// federation relay. `max_future_skew_ms` is how far ahead of the server's
/// clock a block may claim to be; ingest refuses anything further.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub block_kinds: Vec<String>,
    pub execution: bool,
    pub federation: bool,
    #[serde(default = "default_future_skew_ms")]
    pub max_future_skew_ms: u64,
    /// Channel tiers (JEP-0014). In a hello, the client asks for them; in a
    /// welcome, the server implements them and the hello asked. Never part of
    /// [`Capabilities::canonical_bytes`]: a welcome signs it under its own tag,
    /// and only when set, so a client that predates tiers checks the same
    /// bytes it always did.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tiers: bool,
    /// Ruleset declarations (JEP-0009 rule 4). In a hello, the client asks to
    /// be told the ruleset; in a welcome, the server implements declarations
    /// and the hello asked, and the welcome then signs [`RulesetRef`] or its
    /// absence under its own tag. Like `tiers`, never part of
    /// [`Capabilities::canonical_bytes`], so a client that predates it checks
    /// the bytes it always did.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ruleset: bool,
    /// Request-proof versions (JEP-0013 §3.3, JEP-0015 §"Request proofs"),
    /// by domain string. In a hello, the versions the client signs; in a
    /// welcome, those the server accepts that the hello listed. A client
    /// signs a request proof only in a version the welcome lists, and never
    /// falls back to an older one. Like `tiers`, never part of
    /// [`Capabilities::canonical_bytes`]: a welcome signs it under its own
    /// tag, and only when non-empty, so a client that predates it checks the
    /// bytes it always did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_auth: Vec<String>,
    /// Head gossip (JEP-0002 rule 10). In a hello, the client asks to
    /// exchange `head` frames; in a welcome, the server implements them and
    /// the hello asked. Like `tiers`, never part of
    /// [`Capabilities::canonical_bytes`]: a welcome signs it under its own
    /// tag ([`HEADS_FEATURE`]), and only when set, so a client that predates
    /// it checks the bytes it always did. Neither side sends a `head` frame
    /// on a connection whose welcome does not grant it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub heads: bool,
}

/// What a welcome signs under tag 7 when it grants
/// [`Capabilities::heads`]: the version of the `head` frame and of the
/// `seen` record encoding it carries.
pub const HEADS_FEATURE: &str = "jig-heads-v1";

fn default_future_skew_ms() -> u64 {
    DEFAULT_FUTURE_SKEW_MS
}

impl Default for Capabilities {
    fn default() -> Self {
        Self {
            block_kinds: Vec::new(),
            execution: false,
            federation: false,
            max_future_skew_ms: DEFAULT_FUTURE_SKEW_MS,
            tiers: false,
            ruleset: false,
            request_auth: Vec::new(),
            heads: false,
        }
    }
}

impl Capabilities {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push(&mut out, &canonical_list(&self.block_kinds));
        push(&mut out, &[u8::from(self.execution)]);
        push(&mut out, &[u8::from(self.federation)]);
        push(&mut out, &self.max_future_skew_ms.to_le_bytes());
        out
    }
}

/// The welcome's reputation field.
///
/// v0.1 servers send JSON `null`. The canonical JSON text is what the
/// signature covers, so a later non-null object is a signed claim rather than
/// a parse failure. It is not a security input (OP-10); JEP-0003 defines it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reputation {
    canonical: String,
}

impl Reputation {
    /// The v0.1 placeholder.
    pub fn none() -> Self {
        Self {
            canonical: "null".to_string(),
        }
    }

    /// Whether the signed claim is the v0.1 placeholder.
    pub fn is_null(&self) -> bool {
        self.canonical == "null"
    }

    /// Compact JSON, which is the byte string the signature covers.
    pub fn canonical_json(&self) -> &str {
        &self.canonical
    }
}

impl Serialize for Reputation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value: serde_json::Value =
            serde_json::from_str(&self.canonical).map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Reputation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let canonical = serde_json::to_string(&value).map_err(D::Error::custom)?;
        Ok(Self { canonical })
    }
}

/// What the client offers. Defaults to the one version and the one suite v0.1
/// implements, and to no capability requirements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientOffer {
    pub versions: Vec<u64>,
    pub suites: Vec<String>,
    pub capabilities: Capabilities,
    /// When set, a welcome whose `server_did` is a different key fails closed.
    pub pinned_server_did: Option<String>,
    /// Suites this client pinned for the server. A signed refusal that no
    /// longer lists one is a downgrade, not an incompatibility.
    pub pinned_suites: Vec<String>,
    /// Set when this end is a server dialing a peer: the DID it then proves
    /// with [`peer_proof`].
    pub peer_did: Option<String>,
}

impl Default for ClientOffer {
    fn default() -> Self {
        Self {
            versions: vec![u64::from(ENVELOPE_VERSION)],
            suites: implemented_suite_names(),
            // This build implements channel tiers (JEP-0014), as a client and
            // as a dialing server, so it asks for them.
            capabilities: Capabilities {
                tiers: true,
                // It reads ruleset declarations (JEP-0009 rule 4).
                ruleset: true,
                // It signs request proofs bound to their audience.
                request_auth: vec![jig_core::request_auth::VERSION.to_string()],
                // Every block kind it implements (JEP-0002 rule 1): a server
                // serves it a channel past a kind added after v0.2.0 only if
                // it lists the kind (JEP-0005 rule 11a).
                block_kinds: jig_core::BlockKind::ALL
                    .iter()
                    .map(|k| k.as_str().to_string())
                    .collect(),
                // It sends the heads it verifies (JEP-0002 rule 10).
                heads: true,
                ..Capabilities::default()
            },
            pinned_server_did: None,
            pinned_suites: Vec::new(),
            peer_did: None,
        }
    }
}

/// Facts the server puts in the welcome, aside from the key it signs with.
/// The `server-manifest` block a welcome cites (JEP-0002 rule 12): its CID
/// and its `seq` in the server's manifest log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestRef {
    pub cid: String,
    pub seq: u64,
}

/// The ruleset a server applies, as it declares it (JEP-0009 rule 4): the
/// document's `id` and `version`, its `hash` (the canonical CID of the
/// signed envelope, base32 text), and the `url` it is served at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesetRef {
    pub id: String,
    pub version: u64,
    pub hash: String,
    pub url: String,
}

impl RulesetRef {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push(&mut out, self.id.as_bytes());
        push(&mut out, &self.version.to_le_bytes());
        push(&mut out, self.hash.as_bytes());
        push(&mut out, self.url.as_bytes());
        out
    }
}

/// Work a verifier asks for one action (JEP-0008 rules 15, 16): what a
/// proof must bid, under which algorithm and salt, until when.
///
/// The fields stay plain numbers on the wire, so a welcome naming an
/// algorithm this build lacks still parses; [`PowOffer::alg`] and
/// [`PowOffer::effort`] say what this build can do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowOffer {
    /// The registered algorithm id (JEP-0008 rule 8).
    pub alg: u8,
    /// The effort a proof must bid. Zero asks no work (rule 17).
    pub effort: u64,
    /// The salt a proof must be made under: 0 for the empty salt.
    pub salt_id: u64,
    /// Unix seconds until which the verifier accepts a proof at `effort`.
    pub expires_at: i64,
}

impl PowOffer {
    /// The algorithm, when this build implements it.
    pub fn alg(&self) -> Option<jig_core::pow::Alg> {
        jig_core::pow::Alg::from_id(self.alg)
    }

    /// The effort to bid, or `None` when no work is asked.
    pub fn effort(&self) -> Option<std::num::NonZeroU64> {
        std::num::NonZeroU64::new(self.effort)
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push(&mut out, &[self.alg]);
        push(&mut out, &self.effort.to_le_bytes());
        push(&mut out, &self.salt_id.to_le_bytes());
        push(&mut out, &self.expires_at.to_le_bytes());
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerOffer {
    pub capabilities: Capabilities,
    /// The current manifest; `None` until the server has published one.
    pub manifest: Option<ManifestRef>,
    /// During a key change: the dual-signed public link from the server's
    /// old DID to this one (JEP-0012), as COSE_Sign bytes.
    pub key_link: Option<Vec<u8>>,
    /// The links before `key_link`, oldest first: with it, one chain from an
    /// earlier DID to this one.
    pub prior_key_links: Vec<Vec<u8>>,
    /// The TLS exporter value of the connection being answered; empty over
    /// plaintext.
    pub tls_exporter: Vec<u8>,
    /// The work asked of a DID this server has not admitted (JEP-0008
    /// rule 15); `None` when admission asks none.
    pub admit: Option<PowOffer>,
    /// The ruleset this server applies; `None` when it declares none. Signed
    /// only into a welcome to a hello that asked ([`Capabilities::ruleset`]).
    pub ruleset: Option<RulesetRef>,
}

/// The client's hello, after it has parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloView {
    pub versions: Vec<u64>,
    pub suites: Vec<String>,
    pub capabilities: Capabilities,
    pub nonce: String,
    pub peer_did: Option<String>,
}

/// The bytes the server signs. `v` and `frame_suite` are the envelope fields
/// of the welcome, not a second copy on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WelcomeStatement {
    pub v: u8,
    pub frame_suite: String,
    pub server_did: String,
    pub suites: Vec<String>,
    pub capabilities: Capabilities,
    pub reputation: Reputation,
    pub nonce: String,
    pub server_nonce: String,
    /// base64, as on the wire; empty over plaintext.
    pub tls_exporter: String,
    pub manifest: Option<ManifestRef>,
    /// base64 COSE_Sign of a public key link to `server_did`.
    pub key_link: Option<String>,
    /// The admission work asked of a DID the server has not admitted.
    pub admit: Option<PowOffer>,
    /// base64 COSE_Sign of the links before `key_link`, oldest first.
    pub prior_key_links: Vec<String>,
    /// The declared ruleset. Signed only when `capabilities.ruleset` is set.
    pub ruleset: Option<RulesetRef>,
}

impl WelcomeStatement {
    /// Length-prefixed, domain-separated encoding. Field order is fixed so
    /// both sides sign the same bytes without depending on JSON key order.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push(&mut out, DOMAIN);
        push(&mut out, &[self.v]);
        push(&mut out, self.frame_suite.as_bytes());
        push(&mut out, self.server_did.as_bytes());
        push(&mut out, &canonical_list(&self.suites));
        push(&mut out, &self.capabilities.canonical_bytes());
        push(&mut out, self.reputation.canonical_json().as_bytes());
        push(&mut out, self.nonce.as_bytes());
        push(&mut out, self.server_nonce.as_bytes());
        push(&mut out, self.tls_exporter.as_bytes());
        match &self.manifest {
            None => push(&mut out, &[0]),
            Some(m) => {
                push(&mut out, &[1]);
                push(&mut out, m.cid.as_bytes());
                push(&mut out, &m.seq.to_le_bytes());
            }
        }
        // The last field, and only when present: a welcome without a link
        // signs the same bytes as before links existed, so welcomes kept
        // verbatim (pins, evidence bundles) still verify.
        if let Some(link) = &self.key_link {
            push(&mut out, &[1]);
            push(&mut out, link.as_bytes());
        }
        // After the link, under its own tag, and likewise only when present.
        if let Some(admit) = &self.admit {
            push(&mut out, &[2]);
            push(&mut out, &admit.canonical_bytes());
        }
        // After both, under a tag of its own and only when there are any, so
        // a welcome with one link (and admission work or not) signs what it
        // did before chains.
        if !self.prior_key_links.is_empty() {
            push(&mut out, &[3]);
            push(&mut out, &canonical_list(&self.prior_key_links));
        }
        // Tiers (JEP-0014), signed only into a welcome to a hello that asked
        // for them: a client that predates them never asks, and checks the
        // bytes it always did.
        if self.capabilities.tiers {
            push(&mut out, &[4]);
            push(&mut out, jig_core::tier::TIERS_FEATURE.as_bytes());
        }
        // The ruleset declaration (JEP-0009 rule 4), signed only into a
        // welcome to a hello that asked, and then signed present or absent:
        // a server that declares none says so, under its key.
        if self.capabilities.ruleset {
            push(&mut out, &[5]);
            match &self.ruleset {
                None => push(&mut out, &[0]),
                Some(ruleset) => {
                    push(&mut out, &[1]);
                    push(&mut out, &ruleset.canonical_bytes());
                }
            }
        }
        // Request-proof versions, signed only when the welcome lists any:
        // only to a hello that listed them, so a client that predates them
        // checks the bytes it always did.
        if !self.capabilities.request_auth.is_empty() {
            push(&mut out, &[6]);
            push(&mut out, &canonical_list(&self.capabilities.request_auth));
        }
        // Head gossip (JEP-0002 rule 10), signed only into a welcome to a
        // hello that asked: a client that predates it never asks, and checks
        // the bytes it always did.
        if self.capabilities.heads {
            push(&mut out, &[7]);
            push(&mut out, HEADS_FEATURE.as_bytes());
        }
        out
    }

    /// The welcome's own fields disagree. A hostile operator can sign that
    /// disagreement; the signature does not make it consistent.
    pub fn contradicts_itself(&self) -> Option<&'static str> {
        if self.suites.is_empty() {
            return Some("welcome advertises no encryption suites");
        }
        if !self.suites.iter().any(|suite| suite == &self.frame_suite) {
            return Some("welcome is carried under a suite it does not advertise");
        }
        if self.key_link.is_none() && !self.prior_key_links.is_empty() {
            return Some("welcome carries earlier key links but no key link to its own DID");
        }
        // Admission work is made under the empty salt (JEP-0008 rule 13).
        if self
            .admit
            .is_some_and(|admit| admit.salt_id != jig_core::pow::EMPTY_SALT_ID)
        {
            return Some("welcome asks admission work under a salt admission does not use");
        }
        if self.ruleset.is_some() && !self.capabilities.ruleset {
            return Some("welcome names a ruleset outside the ruleset capability");
        }
        if let Some(ruleset) = &self.ruleset
            && !jig_core::canonical_cid::is_canonical_text(&ruleset.hash)
        {
            return Some("welcome names a ruleset hash that is not a canonical CID");
        }
        None
    }
}

/// Why the server will not welcome this hello.
///
/// `UnsupportedVersion` and `UnsupportedSuite` are incompatibilities: the
/// server answers with [`seal_refusal`] and closes. `Malformed` is a protocol
/// violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloRefusal {
    UnsupportedVersion(String),
    UnsupportedSuite(String),
    Malformed(String),
}

impl HelloRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion(_) => EnvelopeGateError::UNSUPPORTED_VERSION_CODE,
            Self::UnsupportedSuite(_) => EnvelopeGateError::UNSUPPORTED_SUITE_CODE,
            Self::Malformed(_) => "BAD_JSON",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::UnsupportedVersion(message)
            | Self::UnsupportedSuite(message)
            | Self::Malformed(message) => message,
        }
    }
}

/// What a server signs to refuse a hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalStatement {
    pub v: u8,
    pub frame_suite: String,
    pub server_did: String,
    pub code: String,
    pub message: String,
    pub versions: Vec<u64>,
    pub suites: Vec<String>,
    pub nonce: String,
}

impl RefusalStatement {
    /// The deterministic CBOR payload of the COSE_Sign1: a text-keyed map
    /// with `domain` = [`REFUSAL_FORMAT`], so no other signed object's payload
    /// can stand in for it.
    pub fn payload(&self) -> Vec<u8> {
        use jig_core::dcbor::{self, Value};
        dcbor::encode(&Value::text_map([
            ("domain", Value::text(REFUSAL_FORMAT)),
            ("v", Value::Unsigned(u64::from(self.v))),
            ("frame_suite", Value::text(&self.frame_suite)),
            ("server_did", Value::text(&self.server_did)),
            ("code", Value::text(&self.code)),
            ("message", Value::text(&self.message)),
            (
                "versions",
                Value::Array(self.versions.iter().copied().map(Value::Unsigned).collect()),
            ),
            (
                "suites",
                Value::Array(self.suites.iter().map(Value::text).collect()),
            ),
            ("nonce", Value::text(&self.nonce)),
        ]))
        .expect("a refusal of text and integers encodes")
    }
}

/// A refusal whose signature verified against `server_did`: the server
/// signed that it speaks none of what the client offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRefusal {
    pub server_did: String,
    pub code: String,
    pub message: String,
    pub versions: Vec<u64>,
    pub suites: Vec<String>,
    /// The frame text, kept as evidence.
    pub evidence: String,
}

/// A welcome whose signature verified against `server_did`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWelcome {
    pub server_did: String,
    pub version: u8,
    pub suites: Vec<String>,
    pub capabilities: Capabilities,
    pub reputation: Reputation,
    pub nonce: String,
    pub server_nonce: String,
    /// The TLS exporter value the welcome is bound to; empty over plaintext.
    pub tls_exporter: Vec<u8>,
    pub manifest: Option<ManifestRef>,
    /// The admission work the server asks of a DID it has not admitted,
    /// signed (JEP-0008 rule 15). `None` when it asks none, or predates it.
    pub admit: Option<PowOffer>,
    /// The ruleset the server declares, signed (JEP-0009 rule 4). `None`
    /// when it declares none, or when the hello did not ask. Boxed: most
    /// welcomes carry none, and every handshake result is this size.
    pub ruleset: Option<Box<RulesetRef>>,
    /// Set when the welcome is signed by another DID than the pinned one and
    /// carries a public key link from the pinned DID to it, signed by both
    /// keys: the pinned DID it moved from. The caller moves its pin.
    pub moved_from: Option<String>,
    /// The frame text, kept so a later contradiction has something to show.
    pub evidence: String,
}

/// What the client does with the server's first frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeResult {
    Established(VerifiedWelcome),
    /// A signed refusal: nothing in common. The server closes
    /// ([`close::INCOMPATIBLE`]).
    Incompatible(VerifiedRefusal),
    /// Missing, malformed, unsigned or mismatched. The client closes
    /// ([`close::HANDSHAKE_FAILED`]).
    FailClosed {
        reason: String,
        evidence: Option<String>,
    },
    /// A signed answer that contradicts what this client pinned, such as a
    /// refusal that drops a pinned suite. The client closes
    /// ([`close::CONTRADICTION`]) and keeps the evidence.
    Contradiction {
        reason: String,
        evidence: String,
    },
}

/// The hello this client just sent. [`PendingHello::interpret`] checks the
/// server's first frame against it.
#[derive(Debug, Clone)]
pub struct PendingHello {
    nonce: String,
    offer: ClientOffer,
}

impl PendingHello {
    /// [`Self::interpret_on`] for a connection without TLS.
    pub fn interpret(&self, text: &str) -> HandshakeResult {
        self.interpret_on(text, &[])
    }

    /// Check the server's first frame, received on a connection whose TLS
    /// exporter value is `tls_exporter` (empty over plaintext): a welcome
    /// must be bound to exactly that value.
    pub fn interpret_on(&self, text: &str, tls_exporter: &[u8]) -> HandshakeResult {
        let env = match Envelope::parse(text) {
            Ok(env) => env,
            // A first frame at a version or suite this client does not speak
            // is outside its offer, whatever it says.
            Err(EnvelopeParseError::Gate(gate)) => {
                return HandshakeResult::FailClosed {
                    reason: format!("first frame is outside the offer: {gate}"),
                    evidence: Some(text.to_string()),
                };
            }
            Err(EnvelopeParseError::Malformed(_)) => {
                return HandshakeResult::FailClosed {
                    reason: "malformed handshake frame".to_string(),
                    evidence: Some(text.to_string()),
                };
            }
        };
        interpret_envelope(
            &env,
            text,
            &self.nonce,
            &self.offer,
            Binding::Live(tls_exporter),
        )
    }
}

/// Content suites this implementation can carry: what a channel may be
/// created under. v0.2 advertises `none` and `mls`; a test suite compiled
/// into a test build is never advertised.
pub fn implemented_suite_names() -> Vec<String> {
    EncryptionSuite::REGISTERED
        .iter()
        .copied()
        .filter(|suite| suite.is_implemented() && suite.is_advertised())
        .map(|suite| suite.as_str().to_string())
        .collect()
}

/// 32 bytes from the OS CSPRNG, standard base64. A fresh value per hello.
pub fn fresh_nonce() -> String {
    let mut buf = [0u8; 32];
    jig_core::crypto::ed25519::fill_random(&mut buf);
    STANDARD.encode(buf)
}

/// Build the client's hello and the state needed to check the welcome.
pub fn begin(offer: &ClientOffer) -> (Envelope, PendingHello) {
    let nonce = fresh_nonce();
    let env = Envelope::new(Frame::Hello {
        versions: offer.versions.clone(),
        suites: offer.suites.clone(),
        capabilities: offer.capabilities.clone(),
        nonce: nonce.clone(),
        peer_did: offer.peer_did.clone(),
    });
    (
        env,
        PendingHello {
            nonce,
            offer: offer.clone(),
        },
    )
}

/// Choose a welcome, or say why not.
///
/// An unknown or unimplemented suite in the offer is skipped. It is never
/// treated as `none`. If nothing implemented overlaps, the refusal is
/// `UNSUPPORTED_SUITE`.
pub fn negotiate(
    hello: &HelloView,
    server: &ServerOffer,
) -> Result<WelcomeStatement, HelloRefusal> {
    if hello.nonce.is_empty() {
        return Err(HelloRefusal::Malformed("hello nonce is empty".to_string()));
    }
    if !hello.versions.contains(&u64::from(ENVELOPE_VERSION)) {
        return Err(HelloRefusal::UnsupportedVersion(format!(
            "server speaks envelope v{ENVELOPE_VERSION}"
        )));
    }
    let suites = implemented_suite_names();
    // Frames themselves are always `none` (an encrypted block is encrypted
    // inside its manifest), so the offer must include it. A client offering
    // only `mls` is asking for frame-level encryption nobody implements, and
    // answering it under `none` would put the welcome outside its offer.
    let frame_suite = EncryptionSuite::Unencrypted.as_str();
    if !hello.suites.iter().any(|offered| offered == frame_suite) {
        return Err(HelloRefusal::UnsupportedSuite(format!(
            "frames are carried under `{frame_suite}`; server implements {}",
            suites.join(", ")
        )));
    }
    Ok(WelcomeStatement {
        v: ENVELOPE_VERSION,
        frame_suite: EncryptionSuite::Unencrypted.as_str().to_string(),
        server_did: String::new(),
        suites,
        capabilities: Capabilities {
            // Only to a hello that asked: see `Capabilities::tiers`.
            tiers: server.capabilities.tiers && hello.capabilities.tiers,
            // Likewise: see `Capabilities::ruleset`.
            ruleset: server.capabilities.ruleset && hello.capabilities.ruleset,
            // The versions both sides speak: see `Capabilities::request_auth`.
            request_auth: server
                .capabilities
                .request_auth
                .iter()
                .filter(|v| hello.capabilities.request_auth.contains(v))
                .cloned()
                .collect(),
            // Only to a hello that asked: see `Capabilities::heads`.
            heads: server.capabilities.heads && hello.capabilities.heads,
            ..server.capabilities.clone()
        },
        reputation: Reputation::none(),
        nonce: hello.nonce.clone(),
        server_nonce: fresh_nonce(),
        tls_exporter: STANDARD.encode(&server.tls_exporter),
        manifest: server.manifest.clone(),
        key_link: server.key_link.as_ref().map(|l| STANDARD.encode(l)),
        admit: server.admit,
        prior_key_links: server
            .prior_key_links
            .iter()
            .map(|l| STANDARD.encode(l))
            .collect(),
        ruleset: if server.capabilities.ruleset && hello.capabilities.ruleset {
            server.ruleset.clone()
        } else {
            None
        },
    })
}

/// Set `server_did` from `key` and sign the statement. The envelope this
/// returns is what the client has to check.
pub fn seal(key: &SigningKey, mut statement: WelcomeStatement) -> Envelope {
    statement.server_did =
        Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string();
    statement.v = ENVELOPE_VERSION;
    statement.frame_suite = EncryptionSuite::Unencrypted.as_str().to_string();
    let sig = STANDARD.encode(key.sign(&statement.canonical_bytes()).to_bytes());
    Envelope::new(Frame::Welcome {
        server_did: statement.server_did,
        suites: statement.suites,
        capabilities: statement.capabilities,
        reputation: statement.reputation,
        nonce: statement.nonce,
        server_nonce: statement.server_nonce,
        tls_exporter: statement.tls_exporter,
        manifest: statement.manifest,
        key_link: statement.key_link,
        admit: statement.admit,
        prior_key_links: statement.prior_key_links,
        ruleset: statement.ruleset,
        sig,
    })
}

/// The transcript a dialing server signs: BLAKE3 over [`PEER_DOMAIN`], the
/// `hello` and `welcome` frames exactly as sent, and the TLS exporter value,
/// each length-prefixed. Both nonces are inside the frames, so it is fresh
/// for both sides; the exporter ties it to one TLS session.
pub fn transcript_hash(hello: &str, welcome: &str, tls_exporter: &[u8]) -> [u8; 32] {
    let mut out = Vec::new();
    push(&mut out, PEER_DOMAIN);
    push(&mut out, hello.as_bytes());
    push(&mut out, welcome.as_bytes());
    push(&mut out, tls_exporter);
    *blake3::hash(&out).as_bytes()
}

/// The dialer's [`Frame::PeerProof`] for the handshake it just completed.
pub fn peer_proof(key: &SigningKey, hello: &str, welcome: &str, tls_exporter: &[u8]) -> Envelope {
    let sig = key.sign(&transcript_hash(hello, welcome, tls_exporter));
    Envelope::new(Frame::PeerProof {
        sig: STANDARD.encode(sig.to_bytes()),
    })
}

/// Check a dialer's proof: `sig_b64` must be `peer_did`'s signature over the
/// transcript of this connection.
pub fn verify_peer_proof(
    peer_did: &str,
    sig_b64: &str,
    hello: &str,
    welcome: &str,
    tls_exporter: &[u8],
) -> Result<(), String> {
    verify_key_signature(
        peer_did,
        &transcript_hash(hello, welcome, tls_exporter),
        sig_b64,
    )
}

/// Sign a refusal of `hello` for `refusal`, which must be a version or suite
/// incompatibility. The server sends it and closes with
/// [`close::INCOMPATIBLE`].
pub fn seal_refusal(key: &SigningKey, refusal: &HelloRefusal, nonce: &str) -> Envelope {
    let statement = RefusalStatement {
        v: ENVELOPE_VERSION,
        frame_suite: EncryptionSuite::Unencrypted.as_str().to_string(),
        server_did: Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string(),
        code: refusal.code().to_string(),
        message: refusal.message().to_string(),
        versions: vec![u64::from(ENVELOPE_VERSION)],
        suites: implemented_suite_names(),
        nonce: nonce.to_string(),
    };
    let sig = STANDARD.encode(jig_core::cose::sign1(key, &statement.payload()));
    Envelope::new(Frame::Refusal {
        format: REFUSAL_FORMAT.to_string(),
        server_did: statement.server_did,
        code: statement.code,
        message: statement.message,
        versions: statement.versions,
        suites: statement.suites,
        nonce: statement.nonce,
        sig,
    })
}

/// Whether two DID strings name the same key. A key has one spelling
/// ([`Did::from_did_jig_string`] refuses any other), so this is string
/// equality, and a string that is not a canonical DID matches nothing. A DID
/// a person typed is canonicalized where it is read ([`Did::canonicalize`]).
pub fn same_did(a: &str, b: &str) -> bool {
    a == b && Did::from_did_jig_string(a).is_ok()
}

/// Check a kept welcome or refusal frame, long after its connection, as
/// signed by `server_did`: its format, its signature and its own
/// consistency, as [`PendingHello::interpret`] does, except that the nonce is
/// taken from the frame. That proves the server signed it, not when or to
/// whom: evidence bundles hold frames this way.
pub fn verify_offline(text: &str, server_did: &str) -> HandshakeResult {
    let env = match Envelope::parse(text) {
        Ok(env) => env,
        Err(e) => {
            return HandshakeResult::FailClosed {
                reason: format!("not a frame this build reads: {e}"),
                evidence: Some(text.to_string()),
            };
        }
    };
    let nonce = match &env.frame {
        Frame::Welcome { nonce, .. } | Frame::Refusal { nonce, .. } => nonce.clone(),
        other => {
            return HandshakeResult::FailClosed {
                reason: format!("{} is not a signed handshake frame", frame_name(other)),
                evidence: Some(text.to_string()),
            };
        }
    };
    let mut offer = ClientOffer {
        versions: vec![u64::from(env.v)],
        suites: vec![env.suite.as_str().to_string()],
        pinned_server_did: Some(server_did.to_string()),
        ..ClientOffer::default()
    };
    if let Frame::Welcome { suites, .. } = &env.frame {
        offer.suites.extend(suites.iter().cloned());
    }
    // The hello it answered is not kept, so whether it asked for `heads` is
    // unknown: a signed grant is the server's word, not outside an offer.
    offer.capabilities.heads = true;
    // The session it was bound to is long gone: only the signature counts.
    interpret_envelope(&env, text, &nonce, &offer, Binding::OfflineEvidence)
}

fn interpret_refusal(
    env: &Envelope,
    text: &str,
    nonce: &str,
    offer: &ClientOffer,
) -> HandshakeResult {
    let Frame::Refusal {
        format,
        server_did,
        code,
        message,
        versions,
        suites,
        nonce: echoed,
        sig,
    } = &env.frame
    else {
        unreachable!("called for a refusal");
    };
    let fail = |reason: String| HandshakeResult::FailClosed {
        reason,
        evidence: Some(text.to_string()),
    };
    if format != REFUSAL_FORMAT {
        return fail(format!(
            "refusal is signed in format `{format}`, which this client does not verify"
        ));
    }
    if echoed != nonce {
        return fail("refusal nonce does not match".to_string());
    }
    if code != EnvelopeGateError::UNSUPPORTED_VERSION_CODE
        && code != EnvelopeGateError::UNSUPPORTED_SUITE_CODE
    {
        return fail(format!("refusal carries an unknown code {code}"));
    }
    let statement = RefusalStatement {
        v: env.v,
        frame_suite: env.suite.as_str().to_string(),
        server_did: server_did.clone(),
        code: code.clone(),
        message: message.clone(),
        versions: versions.clone(),
        suites: suites.clone(),
        nonce: echoed.clone(),
    };
    if let Err(reason) = verify_refusal_signature(&statement, sig) {
        return fail(reason);
    }
    if let Some(reason) = pin_mismatch(server_did, offer.pinned_server_did.as_deref()) {
        return fail(reason);
    }
    if let Some(dropped) = offer
        .pinned_suites
        .iter()
        .find(|pinned| !suites.contains(pinned))
    {
        return HandshakeResult::Contradiction {
            reason: format!(
                "the server signed a refusal that no longer lists the `{dropped}` suite it advertised before"
            ),
            evidence: text.to_string(),
        };
    }
    HandshakeResult::Incompatible(VerifiedRefusal {
        server_did: server_did.clone(),
        code: code.clone(),
        message: message.clone(),
        versions: versions.clone(),
        suites: suites.clone(),
        evidence: text.to_string(),
    })
}

/// What a welcome's `tls_exporter` is held to.
#[derive(Debug, Clone, Copy)]
enum Binding<'a> {
    /// A connection being made, whose TLS exporter value (empty over
    /// plaintext) the welcome must be bound to exactly.
    Live(&'a [u8]),
    /// A frame kept as evidence, whose session is long gone: only its
    /// signature can be checked. [`verify_offline`] alone uses this; a
    /// connection never does.
    OfflineEvidence,
}

fn interpret_envelope(
    env: &Envelope,
    text: &str,
    nonce: &str,
    offer: &ClientOffer,
    binding: Binding<'_>,
) -> HandshakeResult {
    let Frame::Welcome {
        server_did,
        suites,
        capabilities,
        reputation,
        nonce: echoed,
        server_nonce,
        tls_exporter: bound_to,
        manifest,
        key_link,
        admit,
        prior_key_links,
        ruleset,
        sig,
    } = &env.frame
    else {
        if matches!(env.frame, Frame::Refusal { .. }) {
            return interpret_refusal(env, text, nonce, offer);
        }
        // An unsigned refusal leaves nothing to show, so it is not one.
        return HandshakeResult::FailClosed {
            reason: format!("first frame is {} not a welcome", frame_name(&env.frame)),
            evidence: Some(text.to_string()),
        };
    };

    let statement = WelcomeStatement {
        v: env.v,
        frame_suite: env.suite.as_str().to_string(),
        server_did: server_did.clone(),
        suites: suites.clone(),
        capabilities: capabilities.clone(),
        reputation: reputation.clone(),
        nonce: echoed.clone(),
        server_nonce: server_nonce.clone(),
        tls_exporter: bound_to.clone(),
        manifest: manifest.clone(),
        key_link: key_link.clone(),
        admit: *admit,
        prior_key_links: prior_key_links.clone(),
        ruleset: ruleset.clone(),
    };

    if echoed != nonce {
        return HandshakeResult::FailClosed {
            reason: "nonce does not match".to_string(),
            evidence: Some(text.to_string()),
        };
    }
    if let Err(reason) = verify_signature(&statement, sig) {
        return HandshakeResult::FailClosed {
            reason,
            evidence: Some(text.to_string()),
        };
    }
    if let Some(why) = statement.contradicts_itself() {
        return HandshakeResult::FailClosed {
            reason: format!("welcome contradicts itself: {why}"),
            evidence: Some(text.to_string()),
        };
    }
    if let Some(why) = outside_offer(&statement, offer) {
        return HandshakeResult::FailClosed {
            reason: why.to_string(),
            evidence: Some(text.to_string()),
        };
    }
    let skew = statement.capabilities.max_future_skew_ms;
    if !(MIN_FUTURE_SKEW_MS..=MAX_FUTURE_SKEW_MS).contains(&skew) {
        return HandshakeResult::FailClosed {
            reason: format!(
                "welcome advertises a clock-skew bound of {skew} ms, outside the protocol's \
                 {MIN_FUTURE_SKEW_MS}–{MAX_FUTURE_SKEW_MS} ms"
            ),
            evidence: Some(text.to_string()),
        };
    }
    // Another DID than the pinned one only through a public link the pinned
    // key signed to it (JEP-0002 rule 14, JEP-0012).
    let mut moved_from = None;
    if let Some(reason) = pin_mismatch(server_did, offer.pinned_server_did.as_deref()) {
        let pinned = offer.pinned_server_did.as_deref().unwrap_or_default();
        match key_link.as_ref().map(|newest| {
            let chain: Vec<String> = prior_key_links.iter().chain([newest]).cloned().collect();
            chain_moves(&chain, pinned, server_did)
        }) {
            Some(Ok(_)) => moved_from = Some(pinned.to_string()),
            Some(Err(why)) => {
                return HandshakeResult::FailClosed {
                    reason: format!("{reason}, and its key link does not move it: {why}"),
                    evidence: Some(text.to_string()),
                };
            }
            None => {
                return HandshakeResult::FailClosed {
                    reason,
                    evidence: Some(text.to_string()),
                };
            }
        }
    }
    let Ok(bound) = STANDARD.decode(bound_to) else {
        return HandshakeResult::FailClosed {
            reason: "welcome tls_exporter is not base64".to_string(),
            evidence: Some(text.to_string()),
        };
    };
    // The welcome must be bound to this TLS session: one signed for another
    // session was relayed by whatever terminated TLS in between.
    if let Binding::Live(tls_exporter) = binding
        && bound != tls_exporter
    {
        let reason = match (bound.is_empty(), tls_exporter.is_empty()) {
            (true, false) => "the welcome is not bound to a TLS session, but this one is TLS",
            (false, true) => "the welcome is bound to a TLS session this connection is not",
            _ => "the welcome is bound to another TLS session: something relayed it",
        };
        return HandshakeResult::FailClosed {
            reason: reason.to_string(),
            evidence: Some(text.to_string()),
        };
    }

    HandshakeResult::Established(VerifiedWelcome {
        server_did: server_did.clone(),
        version: env.v,
        suites: suites.clone(),
        capabilities: capabilities.clone(),
        reputation: reputation.clone(),
        nonce: echoed.clone(),
        server_nonce: server_nonce.clone(),
        tls_exporter: bound,
        manifest: manifest.clone(),
        admit: *admit,
        ruleset: ruleset.clone().map(Box::new),
        moved_from,
        evidence: text.to_string(),
    })
}

fn verify_signature(statement: &WelcomeStatement, sig_b64: &str) -> Result<(), String> {
    verify_key_signature(&statement.server_did, &statement.canonical_bytes(), sig_b64)
}

/// `sig` is a COSE_Sign1 by `statement.server_did` over exactly
/// `statement`'s payload.
fn verify_refusal_signature(statement: &RefusalStatement, sig_b64: &str) -> Result<(), String> {
    let envelope = STANDARD
        .decode(sig_b64)
        .map_err(|_| "sig is not base64".to_string())?;
    let signed = jig_core::cose::open_sign1(&envelope)
        .map_err(|err| format!("sig is not a COSE_Sign1: {err}"))?;
    if signed.payload != statement.payload() {
        return Err("signature does not verify: it covers other fields".to_string());
    }
    signed
        .verify(&statement.server_did)
        .map_err(|_| "signature does not verify".to_string())
}

fn verify_key_signature(server_did: &str, signed: &[u8], sig_b64: &str) -> Result<(), String> {
    let did = Did::from_did_jig_string(server_did)
        .map_err(|_| "server_did is not a canonical did:jig key".to_string())?;
    let public_key = did
        .as_bytes()
        .map_err(|err| format!("server_did does not decode to a key: {err}"))?;
    let verifying = VerifyingKey::from_bytes(&public_key)
        .map_err(|err| format!("server_did is not an ed25519 key: {err}"))?;
    let sig_bytes = STANDARD
        .decode(sig_b64)
        .map_err(|_| "sig is not base64".to_string())?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|_| "sig is not an ed25519 signature".to_string())?;
    verifying
        .verify(signed, &signature)
        .map_err(|_| "signature does not verify".to_string())
}

fn outside_offer(statement: &WelcomeStatement, offer: &ClientOffer) -> Option<&'static str> {
    if !offer.versions.contains(&u64::from(statement.v)) {
        return Some("welcome version is outside the versions the client offered");
    }
    if !offer
        .suites
        .iter()
        .any(|suite| suite == &statement.frame_suite)
    {
        return Some("welcome frame suite is outside the suites the client offered");
    }
    if !statement
        .suites
        .iter()
        .any(|advertised| offer.suites.iter().any(|offered| offered == advertised))
    {
        return Some("every advertised suite is outside what the client offered");
    }
    // `tiers` is granted only on request (JEP-0014 rule 1); a grant this
    // client did not ask for is outside its offer like any other.
    if statement.capabilities.tiers && !offer.capabilities.tiers {
        return Some("welcome grants tiers, which the client did not request");
    }
    if statement.capabilities.ruleset && !offer.capabilities.ruleset {
        return Some("welcome declares a ruleset, which the client did not ask for");
    }
    if statement
        .capabilities
        .request_auth
        .iter()
        .any(|v| !offer.capabilities.request_auth.contains(v))
    {
        return Some("welcome lists a request-proof version the client did not offer");
    }
    if statement.capabilities.heads && !offer.capabilities.heads {
        return Some("welcome grants heads, which the client did not request");
    }
    None
}

/// The most key links a client follows from its pin, and a server serves.
pub const MAX_KEY_LINK_HOPS: usize = 16;

/// Whether the base64 key link `link_b64` moves `pinned` to `presented`: a
/// chain of one ([`chain_moves`]).
pub fn link_moves(link_b64: &str, pinned: &str, presented: &str) -> Result<(), String> {
    chain_moves(&[link_b64.to_string()], pinned, presented).map(|_| ())
}

/// Whether `chain`, base64 key links oldest first, moves `pinned` to
/// `presented`, hop by hop (JEP-0012): every link verifies under both its
/// keys and is for everyone; each leaves the DID the one before moved to;
/// no two leave the same DID (that would be a fork); the last moves to
/// exactly `presented`; and one of them leaves the pinned DID. Returns the
/// links from that one on: the hops this device follows, to keep.
///
/// `presented` comes from something the server signed, and a link's DIDs are
/// canonical, so they are compared as written: another spelling of the same
/// key is refused. `pinned` may be a local spelling, so it is compared by key.
/// A chain that does not reach back to the pin is refused by name
/// ([`rotated_past`]).
pub fn chain_moves(chain: &[String], pinned: &str, presented: &str) -> Result<Vec<String>, String> {
    let links = verified_chain(chain, presented)?;
    match links.iter().position(|l| same_did(&l.old, pinned)) {
        Some(i) => Ok(chain[i..].to_vec()),
        None => Err(rotated_past(pinned, &links[0].old)),
    }
}

/// The links of `chain`, checked as [`chain_moves`] checks them, apart from
/// where the pin is.
fn verified_chain(
    chain: &[String],
    presented: &str,
) -> Result<Vec<jig_core::key_link::KeyLink>, String> {
    use jig_core::key_link::{Audience, SignedKeyLink};
    if chain.is_empty() {
        return Err("there is no key link".to_string());
    }
    if chain.len() > MAX_KEY_LINK_HOPS {
        return Err(format!(
            "it serves {} key links, more than the {MAX_KEY_LINK_HOPS} a client follows",
            chain.len()
        ));
    }
    let mut links = Vec::with_capacity(chain.len());
    for link_b64 in chain {
        let bytes = STANDARD
            .decode(link_b64)
            .map_err(|_| "a key link is not base64".to_string())?;
        let signed = SignedKeyLink::from_envelope(&bytes).map_err(|e| e.to_string())?;
        if signed.link().audience != Audience::Public {
            return Err("a key link is not a public one".to_string());
        }
        links.push(signed.link().clone());
    }
    for pair in links.windows(2) {
        if pair[0].new != pair[1].old {
            return Err(format!(
                "its key links are not one chain: one moves to {}, and the next leaves {}",
                pair[0].new, pair[1].old
            ));
        }
    }
    for (i, a) in links.iter().enumerate() {
        if links[i + 1..].iter().any(|b| b.old == a.old) {
            return Err(format!(
                "two of its key links leave {}: a fork, refused (JEP-0012)",
                a.old
            ));
        }
    }
    let last = links.last().expect("not empty");
    if last.new != presented {
        return Err(format!(
            "its newest key link moves to {}, not to the welcome's DID",
            last.new
        ));
    }
    Ok(links)
}

/// The DID the oldest of `chain` leaves, when the chain is one
/// [`chain_moves`] would follow to `presented` but none of it leaves
/// `pinned`: what a server that changed its key more times than it serves
/// links for serves, and what an impostor holding two keys can serve too.
/// Either way it is refused; this only names it.
pub fn link_from_elsewhere(chain: &[String], pinned: &str, presented: &str) -> Option<String> {
    let links = verified_chain(chain, presented).ok()?;
    (!links.iter().any(|l| same_did(&l.old, pinned))).then(|| links[0].old.clone())
}

/// Why a chain from `left`, not from `pinned`, is not followed.
pub fn rotated_past(pinned: &str, left: &str) -> String {
    format!(
        "its oldest key link leaves {left}, a DID this device never pinned. Either the server \
         changed its key more than once since it was pinned as {pinned}, or it is not that \
         server. Either way it is refused: re-pinning would trust the new DID on first use \
         again, so check it with the server's operator first"
    )
}

fn pin_mismatch(server_did: &str, pinned: Option<&str>) -> Option<String> {
    let pinned = pinned?;
    (!same_did(pinned, server_did))
        .then(|| format!("server_did {server_did} does not match the pinned DID"))
}

fn frame_name(frame: &Frame) -> &'static str {
    match frame {
        Frame::Hello { .. } => "hello",
        Frame::Welcome { .. } => "welcome",
        Frame::Refusal { .. } => "refusal",
        Frame::Subscribe { .. } => "subscribe",
        Frame::Submit { .. } => "submit",
        Frame::CatchUp { .. } => "catch_up",
        Frame::Ack { .. } => "ack",
        Frame::Block { .. } => "block",
        Frame::Error { .. } => "error",
        Frame::PeerProof { .. } => "peer_proof",
        Frame::Peer { .. } => "peer",
        Frame::Head { .. } => "head",
    }
}

fn push(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).expect("handshake field fits in u64");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

fn canonical_list(items: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    let count = u64::try_from(items.len()).expect("suite list fits in u64");
    out.extend_from_slice(&count.to_le_bytes());
    for item in items {
        push(&mut out, item.as_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use jig_core::crypto::ed25519::generate_signing_key;

    fn offer_server() -> ServerOffer {
        ServerOffer {
            capabilities: Capabilities {
                block_kinds: vec!["text-render".to_string()],
                execution: true,
                federation: false,
                ..Capabilities::default()
            },
            ..ServerOffer::default()
        }
    }

    fn hello_view(nonce: &str) -> HelloView {
        HelloView {
            versions: vec![u64::from(ENVELOPE_VERSION)],
            suites: implemented_suite_names(),
            capabilities: Capabilities::default(),
            nonce: nonce.to_string(),
            peer_did: None,
        }
    }

    /// A client declares every kind it implements, so a server serves it a
    /// channel past a kind added after v0.2.0, such as a sequencer move,
    /// only when it can read it (JEP-0005 rule 11a).
    #[test]
    fn a_client_hello_declares_the_kinds_it_reads() {
        let kinds = ClientOffer::default().capabilities.block_kinds;
        assert_eq!(kinds.len(), jig_core::BlockKind::ALL.len());
        assert!(kinds.iter().any(|k| k == "sequencer-set"));
        for kind in jig_core::block_kind::V0_2_0_KINDS {
            assert!(kinds.iter().any(|k| k == kind), "{kind}");
        }
    }

    #[test]
    fn sealed_welcome_verifies_and_is_null_reputation() {
        let key = generate_signing_key();
        let (hello, pending) = begin(&ClientOffer::default());
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        let welcome = seal(
            &key,
            negotiate(&hello_view(&nonce), &offer_server()).unwrap(),
        );
        let text = serde_json::to_string(&welcome).unwrap();
        match pending.interpret(&text) {
            HandshakeResult::Established(verified) => {
                assert_eq!(verified.version, ENVELOPE_VERSION);
                // v0.2 hosts encrypted channels; frames stay `none`.
                assert_eq!(verified.suites, vec!["none".to_string(), "mls".to_string()]);
                assert!(verified.reputation.is_null());
                assert_eq!(
                    verified.capabilities.block_kinds,
                    vec!["text-render".to_string()]
                );
                assert!(verified.capabilities.execution);
                assert!(!verified.capabilities.federation);
                assert_eq!(
                    verified.server_did,
                    Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string()
                );
            }
            other => panic!("expected a welcome, got {other:?}"),
        }
    }

    #[test]
    fn every_signed_field_changes_the_canonical_bytes() {
        let mut base = negotiate(&hello_view("nonce-1"), &offer_server()).unwrap();
        base.server_did = "did:jig:zplaceholder".to_string();
        let base_bytes = base.canonical_bytes();

        let mut changed_did = base.clone();
        changed_did.server_did = "did:jig:zother".to_string();
        let mut changed_suite = base.clone();
        changed_suite.frame_suite = "mls".to_string();
        let mut changed_suites = base.clone();
        changed_suites.suites = vec!["mls".to_string()];
        let mut changed_caps = base.clone();
        changed_caps.capabilities.execution = false;
        let mut changed_skew = base.clone();
        changed_skew.capabilities.max_future_skew_ms += 1;
        let mut changed_rep = base.clone();
        changed_rep.reputation = Reputation {
            canonical: "{\"tier\":1}".to_string(),
        };
        let mut changed_nonce = base.clone();
        changed_nonce.nonce = "nonce-2".to_string();
        let mut changed_v = base.clone();
        changed_v.v = 9;
        let mut changed_link = base.clone();
        changed_link.key_link = Some("bGluaw".to_string());
        let mut other_link = base.clone();
        other_link.key_link = Some("b3RoZXI".to_string());
        let admit = PowOffer {
            alg: 1,
            effort: 1 << 16,
            salt_id: 0,
            expires_at: 1_700_000_000,
        };
        let mut changed_admit = base.clone();
        changed_admit.admit = Some(admit);
        // With and without a link, so the admit section is never read as one.
        let mut link_and_admit = changed_link.clone();
        link_and_admit.admit = Some(admit);
        assert_ne!(
            link_and_admit.canonical_bytes(),
            changed_link.canonical_bytes()
        );
        for (label, other) in [
            ("admit.alg", PowOffer { alg: 2, ..admit }),
            (
                "admit.effort",
                PowOffer {
                    effort: 1 << 17,
                    ..admit
                },
            ),
            (
                "admit.salt_id",
                PowOffer {
                    salt_id: 1,
                    ..admit
                },
            ),
            (
                "admit.expires_at",
                PowOffer {
                    expires_at: 1_700_000_001,
                    ..admit
                },
            ),
        ] {
            let mut changed = base.clone();
            changed.admit = Some(other);
            assert_ne!(
                changed.canonical_bytes(),
                changed_admit.canonical_bytes(),
                "{label} must be covered by the signature"
            );
        }
        assert_ne!(
            changed_link.canonical_bytes(),
            other_link.canonical_bytes(),
            "the link's bytes must be covered by the signature"
        );

        for (label, bytes) in [
            ("did", changed_did.canonical_bytes()),
            ("frame_suite", changed_suite.canonical_bytes()),
            ("suites", changed_suites.canonical_bytes()),
            ("capabilities", changed_caps.canonical_bytes()),
            ("max_future_skew_ms", changed_skew.canonical_bytes()),
            ("reputation", changed_rep.canonical_bytes()),
            ("nonce", changed_nonce.canonical_bytes()),
            ("v", changed_v.canonical_bytes()),
            ("key_link", changed_link.canonical_bytes()),
            ("admit", changed_admit.canonical_bytes()),
        ] {
            assert_ne!(
                base_bytes, bytes,
                "{label} must be covered by the signature"
            );
        }
    }

    fn welcome_asking(admit: Option<PowOffer>) -> (PendingHello, Envelope) {
        let key = generate_signing_key();
        let (hello, pending) = begin(&ClientOffer::default());
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        let offer = ServerOffer {
            admit,
            ..offer_server()
        };
        let welcome = seal(&key, negotiate(&hello_view(&nonce), &offer).unwrap());
        (pending, welcome)
    }

    #[test]
    fn the_admission_work_a_welcome_asks_is_signed() {
        let admit = PowOffer {
            alg: jig_core::pow::Alg::Blake3.id(),
            effort: 1 << 20,
            salt_id: jig_core::pow::EMPTY_SALT_ID,
            expires_at: 1_700_000_000,
        };
        let (pending, welcome) = welcome_asking(Some(admit));
        let text = serde_json::to_string(&welcome).unwrap();
        assert!(text.contains("\"admit\":{\"alg\":1,\"effort\":1048576"));
        match pending.interpret(&text) {
            HandshakeResult::Established(verified) => {
                assert_eq!(verified.admit, Some(admit));
                let admit = verified.admit.unwrap();
                assert_eq!(admit.alg(), Some(jig_core::pow::Alg::Blake3));
                assert_eq!(admit.effort().map(|e| e.get()), Some(1 << 20));
            }
            other => panic!("expected a welcome, got {other:?}"),
        }

        // Lowering the ask in transit breaks the signature.
        let (pending, mut welcome) = welcome_asking(Some(admit));
        if let Frame::Welcome { admit, .. } = &mut welcome.frame {
            admit.as_mut().unwrap().effort = 1;
        }
        assert!(matches!(
            pending.interpret(&serde_json::to_string(&welcome).unwrap()),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("signature")
        ));
        // So does stripping it.
        let (pending, mut welcome) = welcome_asking(Some(admit));
        if let Frame::Welcome { admit, .. } = &mut welcome.frame {
            *admit = None;
        }
        assert!(matches!(
            pending.interpret(&serde_json::to_string(&welcome).unwrap()),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("signature")
        ));
    }

    #[test]
    fn a_welcome_that_asks_no_admission_work_omits_it() {
        let (pending, welcome) = welcome_asking(None);
        let text = serde_json::to_string(&welcome).unwrap();
        assert!(!text.contains("admit"));
        match pending.interpret(&text) {
            HandshakeResult::Established(verified) => assert_eq!(verified.admit, None),
            other => panic!("expected a welcome, got {other:?}"),
        }
    }

    #[test]
    fn an_unknown_algorithm_in_the_admit_offer_still_parses() {
        let admit = PowOffer {
            alg: 200,
            effort: 1 << 20,
            salt_id: jig_core::pow::EMPTY_SALT_ID,
            expires_at: 1_700_000_000,
        };
        let (pending, welcome) = welcome_asking(Some(admit));
        match pending.interpret(&serde_json::to_string(&welcome).unwrap()) {
            HandshakeResult::Established(verified) => {
                assert_eq!(verified.admit.unwrap().alg(), None);
            }
            other => panic!("expected a welcome, got {other:?}"),
        }
    }

    #[test]
    fn admission_work_under_a_salt_contradicts_the_welcome() {
        let (pending, welcome) = welcome_asking(Some(PowOffer {
            alg: 1,
            effort: 1 << 20,
            salt_id: 3,
            expires_at: 1_700_000_000,
        }));
        assert!(matches!(
            pending.interpret(&serde_json::to_string(&welcome).unwrap()),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("salt")
        ));
    }

    /// JEP-0014 rule 1: a server signs `tiers` into a welcome only when the
    /// hello asked, so a client that predates them never sees them.
    #[test]
    fn tiers_are_signed_only_into_a_welcome_whose_hello_asked() {
        let key = generate_signing_key();
        let server = |tiers| ServerOffer {
            capabilities: Capabilities {
                tiers,
                ..offer_server().capabilities
            },
            ..offer_server()
        };
        for (asked, implemented, expect) in [
            (true, true, true),
            (false, true, false),
            (true, false, false),
            (false, false, false),
        ] {
            let (hello, pending) = begin(&ClientOffer {
                capabilities: Capabilities {
                    tiers: asked,
                    ..Capabilities::default()
                },
                ..ClientOffer::default()
            });
            let Frame::Hello { nonce, .. } = hello.frame else {
                panic!("hello");
            };
            let mut view = hello_view(&nonce);
            view.capabilities.tiers = asked;
            let welcome = seal(&key, negotiate(&view, &server(implemented)).unwrap());
            let text = serde_json::to_string(&welcome).unwrap();
            assert_eq!(text.contains("\"tiers\""), expect, "{text}");
            match pending.interpret(&text) {
                HandshakeResult::Established(verified) => {
                    assert_eq!(
                        verified.capabilities.tiers, expect,
                        "asked {asked}, implemented {implemented}"
                    )
                }
                other => panic!("expected a welcome, got {other:?}"),
            }
        }
    }

    /// A welcome without `tiers` signs exactly the bytes it did before tiers
    /// existed; with them, those bytes and a tagged section after them.
    #[test]
    fn a_welcome_without_tiers_signs_what_it_always_did() {
        let statement = negotiate(&hello_view("bm9uY2U="), &offer_server()).unwrap();
        assert!(!statement.capabilities.tiers);
        let before = statement.canonical_bytes();
        let mut with = statement.clone();
        with.capabilities.tiers = true;
        let after = with.canonical_bytes();
        assert!(after.len() > before.len() && after.starts_with(&before));
        // The capabilities' own bytes never carry the flag.
        assert_eq!(
            statement.capabilities.canonical_bytes(),
            with.capabilities.canonical_bytes()
        );
    }

    /// JEP-0002 rule 10: a server signs `heads` into a welcome only when it
    /// implements them and the hello asked.
    #[test]
    fn heads_are_signed_only_into_a_welcome_whose_hello_asked() {
        let key = generate_signing_key();
        let server = |heads| ServerOffer {
            capabilities: Capabilities {
                heads,
                ..offer_server().capabilities
            },
            ..offer_server()
        };
        for (asked, implemented, expect) in [
            (true, true, true),
            (false, true, false),
            (true, false, false),
            (false, false, false),
        ] {
            let (hello, pending) = begin(&ClientOffer {
                capabilities: Capabilities {
                    heads: asked,
                    ..Capabilities::default()
                },
                ..ClientOffer::default()
            });
            let Frame::Hello { nonce, .. } = hello.frame else {
                panic!("hello");
            };
            let mut view = hello_view(&nonce);
            view.capabilities.heads = asked;
            let welcome = seal(&key, negotiate(&view, &server(implemented)).unwrap());
            let text = serde_json::to_string(&welcome).unwrap();
            assert_eq!(text.contains("\"heads\""), expect, "{text}");
            match pending.interpret(&text) {
                HandshakeResult::Established(verified) => {
                    assert_eq!(
                        verified.capabilities.heads, expect,
                        "asked {asked}, implemented {implemented}"
                    )
                }
                other => panic!("expected a welcome, got {other:?}"),
            }
        }
    }

    /// A welcome without `heads` signs exactly the bytes it did before heads
    /// existed; with them, those bytes and tag 7 naming [`HEADS_FEATURE`],
    /// last.
    #[test]
    fn a_welcome_without_heads_signs_what_it_always_did() {
        let mut view = hello_view(&fresh_nonce());
        view.capabilities.request_auth = vec![jig_core::request_auth::VERSION.to_string()];
        let mut server = offer_server();
        server.capabilities.request_auth = vec![jig_core::request_auth::VERSION.to_string()];
        let statement = negotiate(&view, &server).unwrap();
        assert!(!statement.capabilities.heads);
        let before = statement.canonical_bytes();
        let mut with = statement.clone();
        with.capabilities.heads = true;
        let after = with.canonical_bytes();
        let mut tail = Vec::new();
        push(&mut tail, &[7]);
        push(&mut tail, HEADS_FEATURE.as_bytes());
        assert_eq!(after, [before.clone(), tail].concat());
        assert_eq!(
            statement.capabilities.canonical_bytes(),
            with.capabilities.canonical_bytes()
        );
    }

    /// A welcome that grants `heads` to a hello that did not ask is outside
    /// the client's offer, signed or not.
    #[test]
    fn an_unrequested_heads_grant_fails_closed() {
        let key = generate_signing_key();
        let (hello, pending) = begin(&ClientOffer {
            capabilities: Capabilities::default(),
            ..ClientOffer::default()
        });
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        let mut statement = negotiate(&hello_view(&nonce), &offer_server()).unwrap();
        statement.capabilities.heads = true;
        let welcome = seal(&key, statement);
        assert!(matches!(
            pending.interpret(&serde_json::to_string(&welcome).unwrap()),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("heads")
        ));
    }

    fn declared_ruleset() -> RulesetRef {
        let hash = jig_core::canonical_cid::of(b"a ruleset envelope").to_string();
        RulesetRef {
            id: "jig-reference".into(),
            version: 1,
            url: format!("/api/v1/ruleset/{hash}"),
            hash,
        }
    }

    /// A server that implements declarations and declares `ruleset`.
    fn declaring_server(ruleset: Option<RulesetRef>) -> ServerOffer {
        let mut server = offer_server();
        server.capabilities.ruleset = true;
        server.ruleset = ruleset;
        server
    }

    /// The hello `begin` sends for `offer`, as the server parses it, and the
    /// client state that checks the answer.
    fn hello_for(offer: &ClientOffer) -> (HelloView, PendingHello) {
        let (hello, pending) = begin(offer);
        let Frame::Hello {
            nonce,
            capabilities,
            ..
        } = hello.frame
        else {
            panic!("hello");
        };
        let mut view = hello_view(&nonce);
        view.capabilities = capabilities;
        (view, pending)
    }

    /// A client that predates rulesets never asks, so a server that declares
    /// one answers it with exactly the welcome it answered before: the same
    /// signed bytes and no `ruleset` on the wire. This is what keeps alpha.6
    /// clients verifying welcomes from a server that declares a ruleset.
    #[test]
    fn a_welcome_to_a_hello_that_did_not_ask_signs_what_it_always_did() {
        let view = hello_view(&fresh_nonce());
        assert!(!view.capabilities.ruleset);
        let mut declaring = negotiate(&view, &declaring_server(Some(declared_ruleset()))).unwrap();
        let mut before = negotiate(&view, &offer_server()).unwrap();
        before.server_nonce = String::new();
        declaring.server_nonce = String::new();
        assert_eq!(declaring, before);
        assert_eq!(declaring.canonical_bytes(), before.canonical_bytes());
        let text = serde_json::to_string(&seal(&generate_signing_key(), declaring)).unwrap();
        assert!(!text.contains("ruleset"), "{text}");
    }

    /// JEP-0009 rule 4: a server signs its declaration into a welcome only
    /// when the hello asked, and then signs it present or absent.
    #[test]
    fn a_ruleset_is_signed_only_into_a_welcome_whose_hello_asked() {
        let key = generate_signing_key();
        for (asked, declared) in [(true, true), (true, false), (false, true), (false, false)] {
            let offer = ClientOffer {
                capabilities: Capabilities {
                    ruleset: asked,
                    ..ClientOffer::default().capabilities
                },
                ..ClientOffer::default()
            };
            let (view, pending) = hello_for(&offer);
            let server = declaring_server(declared.then(declared_ruleset));
            let welcome = seal(&key, negotiate(&view, &server).unwrap());
            let text = serde_json::to_string(&welcome).unwrap();
            assert_eq!(text.contains("\"ruleset\":{"), asked && declared, "{text}");
            let HandshakeResult::Established(verified) = pending.interpret(&text) else {
                panic!("asked {asked}, declared {declared}: not established");
            };
            assert_eq!(verified.capabilities.ruleset, asked);
            assert_eq!(
                verified.ruleset.as_deref(),
                (asked && declared).then(declared_ruleset).as_ref(),
                "asked {asked}, declared {declared}"
            );
        }
    }

    /// The declaration is signed: removing it, changing it, or removing the
    /// capability that says one was signed fails the signature.
    #[test]
    fn a_signed_ruleset_cannot_be_stripped_or_changed() {
        let key = generate_signing_key();
        let tamper: [fn(&mut Option<RulesetRef>, &mut Capabilities); 3] = [
            |ruleset, _| *ruleset = None,
            |ruleset, _| ruleset.as_mut().unwrap().version = 2,
            |_, capabilities| capabilities.ruleset = false,
        ];
        for change in tamper {
            let (view, pending) = hello_for(&ClientOffer::default());
            let mut welcome = seal(
                &key,
                negotiate(&view, &declaring_server(Some(declared_ruleset()))).unwrap(),
            );
            if let Frame::Welcome {
                ruleset,
                capabilities,
                ..
            } = &mut welcome.frame
            {
                change(ruleset, capabilities);
            }
            let text = serde_json::to_string(&welcome).unwrap();
            let HandshakeResult::FailClosed { reason, .. } = pending.interpret(&text) else {
                panic!("a tampered declaration must fail closed: {text}");
            };
            assert!(
                reason.contains("signature does not verify")
                    || reason.contains("outside the ruleset capability"),
                "{reason}"
            );
        }
    }

    /// A declaration the client did not ask for is outside its offer, as an
    /// unasked `tiers` grant is.
    #[test]
    fn a_ruleset_declared_to_a_hello_that_did_not_ask_is_refused() {
        let key = generate_signing_key();
        let offer = ClientOffer {
            capabilities: Capabilities {
                ruleset: false,
                ..ClientOffer::default().capabilities
            },
            ..ClientOffer::default()
        };
        let (mut view, pending) = hello_for(&offer);
        // A server that answers as if the hello had asked.
        view.capabilities.ruleset = true;
        let welcome = seal(
            &key,
            negotiate(&view, &declaring_server(Some(declared_ruleset()))).unwrap(),
        );
        let HandshakeResult::FailClosed { reason, .. } =
            pending.interpret(&serde_json::to_string(&welcome).unwrap())
        else {
            panic!("an unasked declaration must fail closed");
        };
        assert!(reason.contains("did not ask"), "{reason}");
    }

    /// A ruleset outside the capability, or named by a hash that is not a
    /// canonical CID, is a welcome contradicting itself, signed or not.
    #[test]
    fn a_ruleset_outside_its_capability_or_hash_contradicts_the_welcome() {
        let mut statement = negotiate(&hello_view(&fresh_nonce()), &offer_server()).unwrap();
        statement.ruleset = Some(declared_ruleset());
        assert_eq!(
            statement.contradicts_itself(),
            Some("welcome names a ruleset outside the ruleset capability")
        );
        statement.capabilities.ruleset = true;
        assert_eq!(statement.contradicts_itself(), None);
        statement.ruleset.as_mut().unwrap().hash = "bafyNotCanonical".into();
        assert_eq!(
            statement.contradicts_itself(),
            Some("welcome names a ruleset hash that is not a canonical CID")
        );
    }

    /// A hello and a welcome from before tiers parse, as not asking and not
    /// granting them; a welcome stripped of a signed `tiers` fails.
    #[test]
    fn tiers_parse_absent_and_cannot_be_stripped() {
        let old: Capabilities = serde_json::from_str(
            r#"{"block_kinds":[],"execution":false,"federation":true,"max_future_skew_ms":300000}"#,
        )
        .unwrap();
        assert!(!old.tiers);
        let key = generate_signing_key();
        let (hello, pending) = begin(&ClientOffer::default());
        let Frame::Hello {
            nonce,
            capabilities,
            ..
        } = hello.frame
        else {
            panic!("hello");
        };
        assert!(capabilities.tiers, "this build asks for tiers");
        let mut view = hello_view(&nonce);
        view.capabilities.tiers = true;
        let mut server = offer_server();
        server.capabilities.tiers = true;
        let mut welcome = seal(&key, negotiate(&view, &server).unwrap());
        if let Frame::Welcome { capabilities, .. } = &mut welcome.frame {
            capabilities.tiers = false;
        }
        let HandshakeResult::FailClosed { reason, .. } =
            pending.interpret(&serde_json::to_string(&welcome).unwrap())
        else {
            panic!("a stripped tiers flag must fail closed");
        };
        assert!(reason.contains("signature does not verify"), "{reason}");
    }

    /// A server that signs `tiers` into the welcome of a client that did not
    /// ask for them is answering outside the offer, and the client refuses.
    #[test]
    fn an_unrequested_tiers_grant_is_outside_the_offer() {
        let key = generate_signing_key();
        let (hello, pending) = begin(&ClientOffer {
            capabilities: Capabilities {
                tiers: false,
                ..Capabilities::default()
            },
            ..ClientOffer::default()
        });
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        // The server acts as though the hello had asked.
        let mut view = hello_view(&nonce);
        view.capabilities.tiers = true;
        let mut server = offer_server();
        server.capabilities.tiers = true;
        let welcome = seal(&key, negotiate(&view, &server).unwrap());
        let HandshakeResult::FailClosed { reason, .. } =
            pending.interpret(&serde_json::to_string(&welcome).unwrap())
        else {
            panic!("an unrequested tiers grant must fail closed");
        };
        assert!(reason.contains("did not request"), "{reason}");
    }

    /// JEP-0015 §"Request proofs": a welcome lists the request-proof versions
    /// both sides speak, signed under their own tag; a client that lists none
    /// gets a welcome that signs the bytes it always did.
    #[test]
    fn request_auth_versions_are_negotiated_and_signed() {
        let key = generate_signing_key();
        let v2 = jig_core::request_auth::VERSION.to_string();
        let server = |versions: Vec<String>| ServerOffer {
            capabilities: Capabilities {
                request_auth: versions,
                ..offer_server().capabilities
            },
            ..offer_server()
        };
        for (offered, accepted, expect) in [
            (vec![v2.clone()], vec![v2.clone()], vec![v2.clone()]),
            (vec![], vec![v2.clone()], vec![]),
            (vec![v2.clone()], vec![], vec![]),
            (vec![v2.clone()], vec!["jig-request-auth-v9".into()], vec![]),
        ] {
            let (hello, pending) = begin(&ClientOffer {
                capabilities: Capabilities {
                    request_auth: offered.clone(),
                    ..Capabilities::default()
                },
                ..ClientOffer::default()
            });
            let Frame::Hello { nonce, .. } = hello.frame else {
                panic!("hello");
            };
            let mut view = hello_view(&nonce);
            view.capabilities.request_auth = offered.clone();
            let statement = negotiate(&view, &server(accepted.clone())).unwrap();
            assert_eq!(statement.capabilities.request_auth, expect);
            let text = serde_json::to_string(&seal(&key, statement)).unwrap();
            assert_eq!(
                text.contains("\"request_auth\""),
                !expect.is_empty(),
                "{text}"
            );
            match pending.interpret(&text) {
                HandshakeResult::Established(verified) => {
                    assert_eq!(verified.capabilities.request_auth, expect)
                }
                other => panic!("offered {offered:?}, accepted {accepted:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_welcome_without_request_auth_signs_what_it_always_did() {
        let statement = negotiate(&hello_view("bm9uY2U="), &offer_server()).unwrap();
        assert!(statement.capabilities.request_auth.is_empty());
        let before = statement.canonical_bytes();
        let mut with = statement.clone();
        with.capabilities.request_auth = vec![jig_core::request_auth::VERSION.into()];
        let after = with.canonical_bytes();
        assert!(after.len() > before.len() && after.starts_with(&before));
    }

    /// The bytes tag 6 appends, as JEP-0002 rule 2 specifies them, match the
    /// committed vector, so an independent implementation can check them.
    #[test]
    fn the_request_auth_tag_matches_the_committed_vector() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../jig-spec/jep/vectors/0015/welcome-request-auth.json"
        ))
        .unwrap();
        let versions: Vec<String> = serde_json::from_value(v["request_auth"].clone()).unwrap();
        let statement = negotiate(&hello_view("bm9uY2U="), &offer_server()).unwrap();
        let before = statement.canonical_bytes();
        let mut with = statement.clone();
        with.capabilities.request_auth = versions;
        let after = with.canonical_bytes();
        let appended = after
            .strip_prefix(before.as_slice())
            .expect("appended last");
        assert_eq!(hex::encode(appended), v["appended_hex"].as_str().unwrap());
    }

    /// The bytes tag 7 appends when a welcome grants `heads` (JEP-0002 rules
    /// 2 and 10) match the committed vector.
    #[test]
    fn the_heads_tag_matches_the_committed_vector() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../jig-spec/jep/vectors/0002/welcome-heads.json"
        ))
        .unwrap();
        assert_eq!(v["feature"].as_str(), Some(HEADS_FEATURE));
        let statement = negotiate(&hello_view(&fresh_nonce()), &offer_server()).unwrap();
        let before = statement.canonical_bytes();
        let mut with = statement.clone();
        with.capabilities.heads = true;
        let after = with.canonical_bytes();
        let appended = after
            .strip_prefix(before.as_slice())
            .expect("appended last");
        assert_eq!(hex::encode(appended), v["appended_hex"].as_str().unwrap());
    }

    /// Stripping the signed versions from a welcome fails its signature, so
    /// a client cannot be talked out of a version the server signed.
    #[test]
    fn request_auth_cannot_be_stripped_or_granted_unasked() {
        let key = generate_signing_key();
        let v2 = jig_core::request_auth::VERSION.to_string();
        let (hello, pending) = begin(&ClientOffer::default());
        let Frame::Hello {
            nonce,
            capabilities,
            ..
        } = hello.frame
        else {
            panic!("hello");
        };
        assert_eq!(
            capabilities.request_auth,
            vec![v2.clone()],
            "this build offers v2"
        );
        let mut view = hello_view(&nonce);
        view.capabilities.request_auth = vec![v2.clone()];
        let mut server = offer_server();
        server.capabilities.request_auth = vec![v2.clone()];
        let mut welcome = seal(&key, negotiate(&view, &server).unwrap());
        if let Frame::Welcome { capabilities, .. } = &mut welcome.frame {
            capabilities.request_auth.clear();
        }
        let HandshakeResult::FailClosed { reason, .. } =
            pending.interpret(&serde_json::to_string(&welcome).unwrap())
        else {
            panic!("stripped request_auth must fail closed");
        };
        assert!(reason.contains("signature does not verify"), "{reason}");

        // A version the hello did not list is outside the offer.
        let (hello, pending) = begin(&ClientOffer {
            capabilities: Capabilities::default(),
            ..ClientOffer::default()
        });
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        let welcome = seal(&key, negotiate(&view_with(&nonce, &v2), &server).unwrap());
        let HandshakeResult::FailClosed { reason, .. } =
            pending.interpret(&serde_json::to_string(&welcome).unwrap())
        else {
            panic!("an unoffered version must fail closed");
        };
        assert!(reason.contains("did not offer"), "{reason}");
    }

    fn view_with(nonce: &str, version: &str) -> HelloView {
        let mut view = hello_view(nonce);
        view.capabilities.request_auth = vec![version.to_string()];
        view
    }

    #[test]
    fn tampered_capabilities_fail_the_signature() {
        let key = generate_signing_key();
        let (hello, pending) = begin(&ClientOffer::default());
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        let mut welcome = seal(
            &key,
            negotiate(&hello_view(&nonce), &offer_server()).unwrap(),
        );
        if let Frame::Welcome { capabilities, .. } = &mut welcome.frame {
            capabilities.execution = false;
        }
        let HandshakeResult::FailClosed { reason, evidence } =
            pending.interpret(&serde_json::to_string(&welcome).unwrap())
        else {
            panic!("tampered capabilities must fail closed");
        };
        assert!(reason.contains("signature does not verify"), "{reason}");
        assert!(evidence.is_some());
    }

    #[test]
    fn bad_signature_and_self_contradiction_fail_closed() {
        let key = generate_signing_key();
        let (hello, pending) = begin(&ClientOffer::default());
        let Frame::Hello { nonce, .. } = &hello.frame else {
            panic!("hello");
        };
        let mut statement = negotiate(&hello_view(nonce), &offer_server()).unwrap();
        statement.suites = vec!["mls".to_string()];
        let welcome = seal(&key, statement);
        let text = serde_json::to_string(&welcome).unwrap();
        match pending.interpret(&text) {
            HandshakeResult::FailClosed { reason, evidence } => {
                assert!(reason.contains("contradicts itself"), "reason was {reason}");
                assert!(evidence.is_some());
            }
            other => panic!("expected fail closed, got {other:?}"),
        }

        let statement = negotiate(&hello_view(nonce), &offer_server()).unwrap();
        let mut welcome = seal(&key, statement);
        if let Frame::Welcome { sig, .. } = &mut welcome.frame {
            sig.replace_range(0..4, "AAAA");
        }
        let text = serde_json::to_string(&welcome).unwrap();
        let HandshakeResult::FailClosed { reason, .. } = pending.interpret(&text) else {
            panic!("bad signature must fail closed");
        };
        assert!(
            reason.contains("signature") || reason.contains("sig"),
            "{reason}"
        );
    }

    #[test]
    fn missing_welcome_and_missing_reputation_fail_closed() {
        let (_hello, pending) = begin(&ClientOffer::default());
        let ack = serde_json::to_string(&Envelope::new(Frame::Ack {
            block_cid: "bafy".to_string(),
        }))
        .unwrap();
        match pending.interpret(&ack) {
            HandshakeResult::FailClosed { reason, .. } => {
                assert!(reason.contains("not a welcome"), "{reason}");
            }
            other => panic!("expected fail closed, got {other:?}"),
        }

        let key = generate_signing_key();
        let (hello, pending) = begin(&ClientOffer::default());
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        let welcome = seal(
            &key,
            negotiate(&hello_view(&nonce), &offer_server()).unwrap(),
        );
        let mut value = serde_json::to_value(&welcome).unwrap();
        value.as_object_mut().unwrap().remove("reputation");
        let text = serde_json::to_string(&value).unwrap();
        match pending.interpret(&text) {
            HandshakeResult::FailClosed { reason, .. } => {
                assert!(reason.contains("malformed"), "{reason}");
            }
            other => panic!("missing reputation must fail closed, got {other:?}"),
        }
    }

    #[test]
    fn an_unsigned_refusal_or_an_unspoken_version_fails_closed() {
        let (_hello, pending) = begin(&ClientOffer::default());
        let version = r##"{"v":2,"op":"subscribe","scope":{"kind":"channel","slug":"#hello"}}"##;
        assert!(matches!(
            pending.interpret(version),
            HandshakeResult::FailClosed { .. }
        ));

        let unsigned = Envelope::new(Frame::Error {
            status: Some(400),
            code: EnvelopeGateError::UNSUPPORTED_SUITE_CODE.to_string(),
            ref_cid: None,
            message: "server implements none".to_string(),
            retry_after_ms: None,
        });
        assert!(matches!(
            pending.interpret(&serde_json::to_string(&unsigned).unwrap()),
            HandshakeResult::FailClosed { .. }
        ));
    }

    fn refusal_for(pending: &PendingHello, key: &SigningKey) -> Envelope {
        seal_refusal(
            key,
            &HelloRefusal::UnsupportedVersion("server speaks envelope v1".to_string()),
            &pending.nonce,
        )
    }

    #[test]
    fn a_signed_refusal_is_an_incompatibility() {
        let key = generate_signing_key();
        let (_hello, pending) = begin(&ClientOffer::default());
        let text = serde_json::to_string(&refusal_for(&pending, &key)).unwrap();
        match pending.interpret(&text) {
            HandshakeResult::Incompatible(refusal) => {
                assert_eq!(refusal.code, EnvelopeGateError::UNSUPPORTED_VERSION_CODE);
                assert_eq!(refusal.versions, vec![u64::from(ENVELOPE_VERSION)]);
                assert_eq!(refusal.suites, implemented_suite_names());
                assert_eq!(refusal.evidence, text);
            }
            other => panic!("expected an incompatibility, got {other:?}"),
        }
    }

    #[test]
    fn a_refusal_that_does_not_verify_fails_closed() {
        let key = generate_signing_key();
        let (_hello, pending) = begin(&ClientOffer::default());

        let mut tampered = refusal_for(&pending, &key);
        if let Frame::Refusal { suites, .. } = &mut tampered.frame {
            suites.retain(|s| s == "none");
        }
        assert!(matches!(
            pending.interpret(&serde_json::to_string(&tampered).unwrap()),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("signature")
        ));

        let mut renamed = refusal_for(&pending, &key);
        if let Frame::Refusal { format, .. } = &mut renamed.frame {
            *format = "jig-handshake-refusal-v1".to_string();
        }
        assert!(matches!(
            pending.interpret(&serde_json::to_string(&renamed).unwrap()),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("format")
        ));

        let (_other, stale) = begin(&ClientOffer::default());
        let replayed = serde_json::to_string(&refusal_for(&stale, &key)).unwrap();
        assert!(matches!(
            pending.interpret(&replayed),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("nonce")
        ));

        let pinned = PendingHello {
            offer: ClientOffer {
                pinned_server_did: Some(
                    Did::from_ed25519_pubkey(generate_signing_key().verifying_key().as_bytes())
                        .to_did_jig_string(),
                ),
                ..ClientOffer::default()
            },
            ..pending.clone()
        };
        let text = serde_json::to_string(&refusal_for(&pinned, &key)).unwrap();
        assert!(matches!(
            pinned.interpret(&text),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("pinned")
        ));
    }

    #[test]
    fn a_refusal_that_drops_a_pinned_suite_is_a_contradiction() {
        let key = generate_signing_key();
        let (_hello, pending) = begin(&ClientOffer {
            pinned_suites: vec!["mls".to_string(), "rot13".to_string()],
            ..ClientOffer::default()
        });
        let text = serde_json::to_string(&refusal_for(&pending, &key)).unwrap();
        match pending.interpret(&text) {
            HandshakeResult::Contradiction { reason, evidence } => {
                assert!(reason.contains("rot13"), "{reason}");
                assert_eq!(evidence, text);
            }
            other => panic!("expected a contradiction, got {other:?}"),
        }
    }

    #[test]
    fn a_kept_frame_verifies_offline_against_its_signer_only() {
        let key = generate_signing_key();
        let did = Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string();
        let other = Did::from_ed25519_pubkey(generate_signing_key().verifying_key().as_bytes())
            .to_did_jig_string();
        let (hello, pending) = begin(&ClientOffer::default());
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        let welcome = serde_json::to_string(&seal(
            &key,
            negotiate(&hello_view(&nonce), &offer_server()).unwrap(),
        ))
        .unwrap();
        assert!(matches!(
            verify_offline(&welcome, &did),
            HandshakeResult::Established(w) if w.evidence == welcome
        ));
        let refusal = serde_json::to_string(&refusal_for(&pending, &key)).unwrap();
        assert!(matches!(
            verify_offline(&refusal, &did),
            HandshakeResult::Incompatible(r) if r.evidence == refusal
        ));
        for text in [&welcome, &refusal] {
            assert!(matches!(
                verify_offline(text, &other),
                HandshakeResult::FailClosed { .. }
            ));
        }
        let tampered = welcome.replace("text-render", "text-rendex");
        assert!(matches!(
            verify_offline(&tampered, &did),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("signature")
        ));
        assert!(matches!(
            verify_offline("{}", &did),
            HandshakeResult::FailClosed { .. }
        ));

        // A welcome bound to a TLS session: kept, its signature still checks
        // offline, while a live connection on another session refuses it.
        let (hello, pending) = begin(&ClientOffer::default());
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        let bound = serde_json::to_string(&seal(
            &key,
            negotiate(
                &hello_view(&nonce),
                &ServerOffer {
                    tls_exporter: vec![9; TLS_EXPORTER_LEN],
                    ..offer_server()
                },
            )
            .unwrap(),
        ))
        .unwrap();
        assert!(matches!(
            verify_offline(&bound, &did),
            HandshakeResult::Established(_)
        ));
        assert!(matches!(
            pending.interpret_on(&bound, &[8; TLS_EXPORTER_LEN]),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("another TLS session")
        ));
    }

    /// A kept welcome that grants `heads` verifies offline: the hello it
    /// answered is gone, so the grant is not checked against it. A live
    /// client that did not ask still refuses the same frame.
    #[test]
    fn a_kept_heads_grant_verifies_offline() {
        let key = generate_signing_key();
        let did = Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string();
        // A client that does not ask for `heads`.
        let mut asks = ClientOffer::default();
        asks.capabilities.heads = false;
        let (hello, pending) = begin(&asks);
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        let mut statement = negotiate(&hello_view(&nonce), &offer_server()).unwrap();
        statement.capabilities.heads = true;
        let welcome = serde_json::to_string(&seal(&key, statement)).unwrap();
        assert!(matches!(
            verify_offline(&welcome, &did),
            HandshakeResult::Established(w) if w.evidence == welcome
        ));
        assert!(matches!(
            pending.interpret(&welcome),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("heads")
        ));
    }

    #[test]
    fn a_welcome_holds_only_on_the_tls_session_it_was_signed_for() {
        let key = generate_signing_key();
        let session = [1u8; TLS_EXPORTER_LEN];
        let welcome_on = |exporter: &[u8]| {
            let (hello, pending) = begin(&ClientOffer::default());
            let Frame::Hello { nonce, .. } = hello.frame else {
                panic!("hello");
            };
            let offer = ServerOffer {
                tls_exporter: exporter.to_vec(),
                ..offer_server()
            };
            let text =
                serde_json::to_string(&seal(&key, negotiate(&hello_view(&nonce), &offer).unwrap()))
                    .unwrap();
            (pending, text)
        };

        let (pending, text) = welcome_on(&session);
        match pending.interpret_on(&text, &session) {
            HandshakeResult::Established(w) => assert_eq!(w.tls_exporter, session),
            other => panic!("expected a welcome, got {other:?}"),
        }
        // Relayed into another session, onto plaintext, or plaintext onto TLS.
        for (signed, ours, why) in [
            (
                &session[..],
                &[2u8; TLS_EXPORTER_LEN][..],
                "another TLS session",
            ),
            (&session[..], &[][..], "this connection is not"),
            (&[][..], &session[..], "not bound to a TLS session"),
        ] {
            let (pending, text) = welcome_on(signed);
            assert!(
                matches!(
                    pending.interpret_on(&text, ours),
                    HandshakeResult::FailClosed { ref reason, .. } if reason.contains(why)
                ),
                "{why}"
            );
        }
        // The binding is signed: rewriting it breaks the signature.
        let (pending, text) = welcome_on(&session);
        let mut env: Envelope = serde_json::from_str(&text).unwrap();
        if let Frame::Welcome { tls_exporter, .. } = &mut env.frame {
            *tls_exporter = STANDARD.encode([2u8; TLS_EXPORTER_LEN]);
        }
        assert!(matches!(
            pending.interpret_on(&serde_json::to_string(&env).unwrap(), &[2u8; TLS_EXPORTER_LEN]),
            HandshakeResult::FailClosed { reason, .. } if reason.contains("signature")
        ));
    }

    #[test]
    fn a_peer_proof_covers_the_whole_transcript() {
        let key = generate_signing_key();
        let did = Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string();
        let exporter = [3u8; TLS_EXPORTER_LEN];
        let Frame::PeerProof { sig } = peer_proof(&key, "hello", "welcome", &exporter).frame else {
            panic!("peer_proof");
        };
        assert!(verify_peer_proof(&did, &sig, "hello", "welcome", &exporter).is_ok());
        for (hello, welcome, exporter) in [
            ("hellO", "welcome", &exporter[..]),
            ("hello", "welcomE", &exporter[..]),
            ("hello", "welcome", &[4u8; TLS_EXPORTER_LEN][..]),
            ("hello", "welcome", &[][..]),
        ] {
            assert!(verify_peer_proof(&did, &sig, hello, welcome, exporter).is_err());
        }
        let other = Did::from_ed25519_pubkey(generate_signing_key().verifying_key().as_bytes())
            .to_did_jig_string();
        assert!(verify_peer_proof(&other, &sig, "hello", "welcome", &exporter).is_err());
        // Length-prefixed: moving bytes between fields is another transcript.
        assert_ne!(
            transcript_hash("ab", "c", &[]),
            transcript_hash("a", "bc", &[])
        );
    }

    #[test]
    fn a_dialer_names_its_did_in_the_hello_and_a_client_does_not() {
        let (hello, _) = begin(&ClientOffer::default());
        let text = serde_json::to_string(&hello).unwrap();
        assert!(!text.contains("peer_did"), "{text}");
        let (hello, _) = begin(&ClientOffer {
            peer_did: Some("did:jig:zPeer".into()),
            ..ClientOffer::default()
        });
        assert!(matches!(
            hello.frame,
            Frame::Hello { peer_did: Some(ref d), .. } if d == "did:jig:zPeer"
        ));
    }

    #[test]
    fn a_chain_is_followed_hop_by_hop_from_wherever_the_pin_is() {
        use jig_core::key_link::{Audience, SignedKeyLink};
        let keys: Vec<SigningKey> = (0..4).map(|_| generate_signing_key()).collect();
        let did = |k: &SigningKey| {
            Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let link = |a: &SigningKey, b: &SigningKey| {
            STANDARD.encode(
                SignedKeyLink::sign(a, b, Audience::Public, 1)
                    .unwrap()
                    .envelope(),
            )
        };
        // A -> B -> C -> D, oldest first.
        let chain: Vec<String> = keys.windows(2).map(|w| link(&w[0], &w[1])).collect();
        let now = did(&keys[3]);
        for (i, pinned) in keys[..3].iter().enumerate() {
            assert_eq!(
                chain_moves(&chain, &did(pinned), &now).unwrap(),
                chain[i..].to_vec(),
                "pinned {i} keys in"
            );
        }

        // A gap: B -> C missing.
        let gap = vec![chain[0].clone(), chain[2].clone()];
        let why = chain_moves(&gap, &did(&keys[0]), &now).unwrap_err();
        assert!(why.contains("not one chain"), "{why}");
        // A chain that ends elsewhere.
        let why = chain_moves(&chain[..2], &did(&keys[0]), &now).unwrap_err();
        assert!(why.contains("newest key link"), "{why}");
        // A fork inside it: A -> B and A -> X, contiguous with X -> D.
        let x = generate_signing_key();
        let forked = vec![
            chain[0].clone(),
            link(&keys[1], &keys[0]),
            link(&keys[0], &x),
            link(&x, &keys[3]),
        ];
        assert!(chain_moves(&forked, &did(&keys[0]), &now).is_err());
        // One bad link anywhere refuses the whole chain.
        let mut bad = chain.clone();
        bad[0] = STANDARD.encode(b"not a link");
        assert!(chain_moves(&bad, &did(&keys[2]), &now).is_err());
        // Too long to follow.
        let many: Vec<SigningKey> = (0..=MAX_KEY_LINK_HOPS + 1)
            .map(|_| generate_signing_key())
            .collect();
        let long: Vec<String> = many.windows(2).map(|w| link(&w[0], &w[1])).collect();
        let why = chain_moves(&long, &did(&many[0]), &did(many.last().unwrap())).unwrap_err();
        assert!(why.contains("more than"), "{why}");
    }

    #[test]
    fn a_welcome_signs_its_link_admission_work_and_earlier_links_apart() {
        let statement = |link: bool, admit: bool, prior: bool| WelcomeStatement {
            v: ENVELOPE_VERSION,
            frame_suite: "none".into(),
            server_did: "did:jig:zServer".into(),
            suites: vec!["none".into()],
            capabilities: Capabilities::default(),
            reputation: Reputation::none(),
            nonce: "n".into(),
            server_nonce: "s".into(),
            tls_exporter: String::new(),
            manifest: None,
            key_link: link.then(|| "bGluaw".into()),
            admit: admit.then_some(PowOffer {
                alg: 1,
                effort: 2,
                salt_id: jig_core::pow::EMPTY_SALT_ID,
                expires_at: 3,
            }),
            prior_key_links: if prior {
                vec!["ZWFybGllcg".into()]
            } else {
                vec![]
            },
            ruleset: None,
        };
        let none = statement(false, false, false).canonical_bytes();
        let link = statement(true, false, false).canonical_bytes();
        let link_admit = statement(true, true, false).canonical_bytes();
        let link_prior = statement(true, false, true).canonical_bytes();
        let all = statement(true, true, true).canonical_bytes();
        let signed = [&none, &link, &link_admit, &link_prior, &all];
        for (i, a) in signed.iter().enumerate() {
            for b in &signed[i + 1..] {
                assert_ne!(a, b, "two different welcomes sign the same bytes");
            }
        }
        // Each optional part only adds to the end: a welcome without it signs
        // exactly what it did before it existed.
        assert!(link.starts_with(&none));
        assert!(link_admit.starts_with(&link));
        assert!(link_prior.starts_with(&link));
        assert!(all.starts_with(&link_admit));
        // Earlier links and admission work, each under its own tag: neither
        // reads as the other.
        assert_eq!(link_admit[link.len()..][8], 2);
        assert_eq!(link_prior[link.len()..][8], 3);

        let orphan = statement(false, false, true);
        assert!(orphan.contradicts_itself().is_some());
    }

    #[test]
    fn a_link_from_a_key_after_the_pin_is_refused_by_name() {
        use jig_core::key_link::{Audience, SignedKeyLink};
        let (a, b, c) = (
            generate_signing_key(),
            generate_signing_key(),
            generate_signing_key(),
        );
        let did = |k: &SigningKey| {
            Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let b_to_c = STANDARD.encode(
            SignedKeyLink::sign(&b, &c, Audience::Public, 2)
                .unwrap()
                .envelope(),
        );
        assert!(link_moves(&b_to_c, &did(&b), &did(&c)).is_ok());
        assert_eq!(
            link_from_elsewhere(std::slice::from_ref(&b_to_c), &did(&b), &did(&c)),
            None
        );

        let why = link_moves(&b_to_c, &did(&a), &did(&c)).unwrap_err();
        assert!(
            why.contains("more than once") && why.contains(&did(&a)),
            "{why}"
        );
        assert_eq!(
            link_from_elsewhere(std::slice::from_ref(&b_to_c), &did(&a), &did(&c)),
            Some(did(&b))
        );
        // A link to another DID than the one presented is not this case.
        assert_eq!(
            link_from_elsewhere(std::slice::from_ref(&b_to_c), &did(&a), &did(&a)),
            None
        );
    }

    #[test]
    fn a_new_key_is_followed_only_along_a_link_the_pinned_key_signed() {
        use jig_core::key_link::{Audience, SignedKeyLink};
        let old = generate_signing_key();
        let new = generate_signing_key();
        let did = |k: &SigningKey| {
            Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let welcome_with = |link: Option<Vec<u8>>| {
            let (hello, pending) = begin(&ClientOffer {
                pinned_server_did: Some(did(&old)),
                ..ClientOffer::default()
            });
            let Frame::Hello { nonce, .. } = hello.frame else {
                panic!("hello");
            };
            let offer = ServerOffer {
                key_link: link,
                ..offer_server()
            };
            let text =
                serde_json::to_string(&seal(&new, negotiate(&hello_view(&nonce), &offer).unwrap()))
                    .unwrap();
            pending.interpret(&text)
        };
        let link = |a: &SigningKey, b: &SigningKey, audience| {
            SignedKeyLink::sign(a, b, audience, 1_700_000_000)
                .unwrap()
                .envelope()
                .to_vec()
        };

        match welcome_with(Some(link(&old, &new, Audience::Public))) {
            HandshakeResult::Established(w) => {
                assert_eq!(w.server_did, did(&new));
                assert_eq!(w.moved_from, Some(did(&old)));
            }
            other => panic!("expected the move to be followed, got {other:?}"),
        }
        let refused = |result: HandshakeResult, why: &str| {
            assert!(
                matches!(&result, HandshakeResult::FailClosed { reason, .. } if reason.contains(why)),
                "{why}: {result:?}"
            );
        };
        refused(welcome_with(None), "does not match the pinned DID");
        let stranger = generate_signing_key();
        // A link to the presented DID from a key this device never pinned:
        // a later rotation, or an impostor. Refused, and said so.
        refused(
            welcome_with(Some(link(&stranger, &new, Audience::Public))),
            "never pinned",
        );
        refused(
            welcome_with(Some(link(&old, &stranger, Audience::Public))),
            "not to the welcome's DID",
        );
        refused(
            welcome_with(Some(link(
                &old,
                &new,
                Audience::Contact {
                    did: did(&stranger),
                },
            ))),
            "not a public one",
        );
        let mut tampered = link(&old, &new, Audience::Public);
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        refused(welcome_with(Some(tampered)), "key link does not move it");

        // Another spelling of the new key is not the DID the link names.
        let canonical = did(&new);
        let recased = format!("did:jig:z{}", canonical["did:jig:z".len()..].to_uppercase());
        assert!(
            !same_did(&recased, &canonical),
            "one key, one spelling: another is not it"
        );
        assert!(same_did(&canonical, &canonical));
        let b64 = STANDARD.encode(link(&old, &new, Audience::Public));
        assert!(link_moves(&b64, &did(&old), &canonical).is_ok());
        assert!(link_moves(&b64, &did(&old), &recased).is_err());
    }

    #[test]
    fn a_refusal_and_a_welcome_sign_different_bytes() {
        let refusal = RefusalStatement {
            v: 1,
            frame_suite: "none".to_string(),
            server_did: "did:jig:zA".to_string(),
            code: "UNSUPPORTED_VERSION".to_string(),
            message: String::new(),
            versions: vec![1],
            suites: vec!["none".to_string()],
            nonce: "n".to_string(),
        };
        let bytes = refusal.payload();
        let decoded = jig_core::dcbor::decode(&bytes).unwrap();
        assert_eq!(
            decoded.get("domain").and_then(|d| d.as_text()),
            Some(REFUSAL_FORMAT)
        );
        assert!(!bytes.windows(DOMAIN.len()).any(|w| w == DOMAIN));
        let mut other = refusal.clone();
        other.suites.push("mls".to_string());
        assert_ne!(bytes, other.payload());
    }

    #[test]
    fn negotiate_refuses_a_version_or_suite_it_does_not_speak() {
        let mut hello = hello_view("n");
        hello.versions = vec![2];
        let refusal = negotiate(&hello, &offer_server()).unwrap_err();
        assert_eq!(refusal.code(), EnvelopeGateError::UNSUPPORTED_VERSION_CODE);

        hello.versions = vec![1];
        hello.suites = vec!["mls".to_string()];
        let refusal = negotiate(&hello, &offer_server()).unwrap_err();
        assert_eq!(refusal.code(), EnvelopeGateError::UNSUPPORTED_SUITE_CODE);

        hello.suites = vec!["rot13".to_string()];
        let refusal = negotiate(&hello, &offer_server()).unwrap_err();
        assert_eq!(
            refusal.code(),
            EnvelopeGateError::UNSUPPORTED_SUITE_CODE,
            "an unknown suite is not treated as none"
        );

        hello.suites = vec!["rot13".to_string(), "none".to_string()];
        assert!(negotiate(&hello, &offer_server()).is_ok());
    }

    #[test]
    fn pinned_did_mismatch_fails_closed() {
        let key = generate_signing_key();
        let other = generate_signing_key();
        let (hello, _) = begin(&ClientOffer::default());
        let Frame::Hello { nonce, .. } = hello.frame else {
            panic!("hello");
        };
        let welcome = seal(
            &key,
            negotiate(&hello_view(&nonce), &offer_server()).unwrap(),
        );
        let pending = PendingHello {
            nonce,
            offer: ClientOffer {
                pinned_server_did: Some(
                    Did::from_ed25519_pubkey(other.verifying_key().as_bytes()).to_did_jig_string(),
                ),
                ..ClientOffer::default()
            },
        };
        let text = serde_json::to_string(&welcome).unwrap();
        match pending.interpret(&text) {
            HandshakeResult::FailClosed { reason, .. } => {
                assert!(reason.contains("pinned"), "{reason}");
            }
            other => panic!("expected pin mismatch, got {other:?}"),
        }
    }

    #[test]
    fn a_skew_bound_outside_the_protocol_range_fails_closed() {
        let key = generate_signing_key();
        for skew in [0, MIN_FUTURE_SKEW_MS - 1, MAX_FUTURE_SKEW_MS + 1, u64::MAX] {
            let (hello, pending) = begin(&ClientOffer::default());
            let Frame::Hello { nonce, .. } = hello.frame else {
                panic!("hello");
            };
            let mut statement = negotiate(&hello_view(&nonce), &offer_server()).unwrap();
            statement.capabilities.max_future_skew_ms = skew;
            let text = serde_json::to_string(&seal(&key, statement)).unwrap();
            assert!(
                matches!(
                    pending.interpret(&text),
                    HandshakeResult::FailClosed { reason, .. } if reason.contains("skew")
                ),
                "{skew}"
            );
        }
    }

    #[test]
    fn fresh_nonces_differ() {
        assert_ne!(fresh_nonce(), fresh_nonce());
    }
}
