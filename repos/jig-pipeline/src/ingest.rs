//! Unified block ingest pipeline.
//!
//! Every block — local-client-submitted, federated-peer-relayed, or
//! admin-endpoint-injected — flows through `ingest()`. The same function
//! drives `jig-server` and (with a different allowed_block_kinds list)
//! `jig-nameserver`.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use jig_core::{BlockBundle, BlockKind, Did};
use std::sync::Arc;

use crate::fanout::{DeliveryPolicy, Fanout};
use crate::hlc::HlcClock;
use crate::identity::IdentityResolver;
use crate::persist::{SqliteStore, StoredBlock, StoredReceipt};

/// Where a block came from: what admission it gets, and what it is stored
/// as having come through.
#[derive(Debug, Clone)]
pub enum IngestSource {
    LocalClient {
        conn_id: u64,
        /// Whether the client implements channel tiers (JEP-0014): it asked
        /// for `tiers` in its hello, or, outside a connection, declared it in
        /// a `Jig-Capabilities` header. A client that does not cannot show
        /// the `public` label, so it may not post to a `public` channel
        /// (rule 5).
        tiers: bool,
    },
    AdminEndpoint,
    /// Submitted by an in-process bridge (e.g. the email bridge translating
    /// inbound mail). Behaves like a local submission for fanout + origin
    /// tagging.
    Bridge,
    /// A client's block a follower relayed to this server, the channel's
    /// owner, under its share of `channel_id` with `grant` (JEP-0005 rule 15).
    /// `via` is the follower's proven DID, recorded with the block.
    ///
    /// Admission is the relayed one ([`Admission::admit_relayed`]): the
    /// follower ran its own admission and proof of work on the client, and
    /// is answerable for it through the share. This server still refuses a
    /// banned author or one below its floors, checks the author's signature,
    /// and runs its full write gate, plus the grant.
    Relayed {
        via: Did,
        channel_id: String,
        grant: jig_core::contract::Grant,
    },
}

/// All resources the ingest pipeline needs. Constructed once at server
/// boot from `JigServerConfig` (jig-config v0_0_2_server module).
/// Gate 2 for writes: will this server deal with `sender_did` at all?
///
/// The decision lives with the server (it owns the policy and the reputation
/// view); the pipeline only asks. Called on the author DID **after** the
/// block's signature has verified against it — so the DID is established,
/// never merely claimed — and before anything is looked up, applied or
/// signed.
pub trait Admission: Send + Sync {
    fn admit(&self, sender_did: &str) -> Result<(), AdmissionRefusal>;

    /// [`Self::admit`] for the author of a block that reached this server
    /// through a federated peer or an in-process bridge rather than from the
    /// author directly. A server may ask less of such an author (proof of
    /// work it had no chance to do); by default it asks the same.
    fn admit_relayed(&self, sender_did: &str) -> Result<(), AdmissionRefusal> {
        self.admit(sender_did)
    }

    /// When `sender_did`, refused as [`AdmissionRefusal::RateLimited`], may
    /// write again, in milliseconds. `None` when this server cannot say.
    fn retry_after_ms(&self, _sender_did: &str) -> Option<u64> {
        None
    }

    /// `sender_did`'s server role here (JEP-0014 rule 8), for a self-join.
    /// A policy that cannot say makes it a stranger, who joins nothing.
    fn server_role(&self, _sender_did: &str) -> ServerRole {
        ServerRole::Stranger
    }
}

/// Why admission said no. Mirrors the server's admission outcomes without
/// the pipeline depending on the server's types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// This server does not admit identities it has no record of.
    Unknown,
    /// The sender's score under `ruleset_key` is below this server's floor.
    BelowRuleset { ruleset_key: String },
    /// This server refuses the sender outright.
    Banned,
    /// The sender is over its rate; a later retry may succeed.
    RateLimited,
    /// The sender is new here and owes `bits` of proof of work first.
    ProofRequired { bits: u8 },
}

impl std::fmt::Display for AdmissionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => f.write_str("this server does not admit unknown identities"),
            Self::BelowRuleset { ruleset_key } => write!(
                f,
                "reputation under ruleset {ruleset_key} is below this server's floor"
            ),
            Self::Banned => f.write_str("this identity is refused by this server"),
            Self::RateLimited => f.write_str("too many requests from this identity; slow down"),
            Self::ProofRequired { bits } => write!(
                f,
                "this server admits a new identity after {bits} bits of proof of work: \
                 POST /api/v1/admission"
            ),
        }
    }
}

/// A caller's server role (JEP-0014 rule 8): this server's local judgement
/// of who it is, for the join rules of `server` and `shared` channels.
/// Ordered: a `member` is also all a `guest` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServerRole {
    /// Neither: never self-joins (rule 12).
    Stranger,
    /// Proved its key and admitted, but not a member.
    Guest,
    /// One the server's admission policy records as a member.
    Member,
}

impl ServerRole {
    /// The role's name in JEP-0014.
    pub fn as_str(self) -> &'static str {
        match self {
            ServerRole::Stranger => "stranger",
            ServerRole::Guest => "guest",
            ServerRole::Member => "member",
        }
    }

    /// Whether this role may self-join a channel whose lowest joining role
    /// is `join` (JEP-0014 rule 12).
    pub fn may_join(self, join: jig_core::tier::JoinRole) -> bool {
        use jig_core::tier::JoinRole;
        match join {
            JoinRole::Member => self >= ServerRole::Member,
            JoinRole::Guest => self >= ServerRole::Guest,
        }
    }
}

/// The admission policy of a context that has none: everyone is admitted.
/// The nameserver and tests use it; the server installs its own.
pub struct AdmitEveryone;

impl Admission for AdmitEveryone {
    fn admit(&self, _sender_did: &str) -> Result<(), AdmissionRefusal> {
        Ok(())
    }

    /// Admitted, and recorded as no one's member.
    fn server_role(&self, _sender_did: &str) -> ServerRole {
        ServerRole::Guest
    }
}

pub struct IngestContext {
    pub store: Arc<SqliteStore>,
    pub identity: Arc<dyn IdentityResolver>,
    /// Gate 2 for every write, whichever surface it arrived on.
    pub admission: Arc<dyn Admission>,
    pub hlc_clock: Arc<HlcClock>,
    pub allowed_block_kinds: Vec<String>,
    pub server_did: Did,
    pub server_key: ed25519_dalek::SigningKey,
    pub fanout: Arc<Fanout>,
    pub server_url: String,
    /// Antipattern carve-out: when true, identity mismatches at the
    /// resolver step are logged as warnings and the block is admitted
    /// anyway. Wired from `[identity] naively_allow_unknown_handles_fallback`.
    /// Surfaces in `unsafe_options_active`.
    pub naively_allow_unknown_handles_fallback: bool,
    /// Executes canonical Wasm block modules, holding them pre-compiled.
    ///
    /// `None` is a statement that this server does not execute Wasm-backed kinds
    /// — the nameserver, whose `allowed_block_kinds` excludes `text-render`, has
    /// no use for a text-render module and should not pay to compile one.
    ///
    /// It is **not** a fallback to the synthetic-receipt path. A `text-render`
    /// block arriving with no executor is rejected
    /// ([`IngestError::NoExecutor`]), because silently issuing a receipt with no
    /// `render_hash` is exactly the carve-out this replaced: it would look like
    /// success while the block never executed.
    pub executor: Option<Arc<crate::executor::BlockExecutor>>,
    /// `[server] require_remove_ends`: refuse a `member-remove` without
    /// `ends` (JEP-0002 rule 11) instead of taking it from an author that
    /// predates it.
    pub require_remove_ends: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("invalid signature")]
    InvalidSignature,
    #[error("disallowed block kind: `{kind}`")]
    DisallowedBlockKind { kind: String },
    /// A write into the server's manifest log, or under its reserved slugs,
    /// that is not the server's own (JEP-0002 rule 12).
    #[error("refused for the manifest log: {reason}")]
    ManifestLog { reason: String },
    #[error("malformed bundle: {0}")]
    BundleMalformed(String),
    /// Past [`jig_core::bundle::MAX_BUNDLE_BYTES`].
    #[error("the bundle is {len} bytes; a block holds at most {max}")]
    BundleTooLarge { len: usize, max: usize },
    #[error("manifest missing kind field — v0.0.2 blocks must declare kind")]
    KindRequired,
    /// A DID in the manifest decodes to a key but is not spelled the way that
    /// key encodes (an upper-cased body, say). The block is signed, so this
    /// server cannot re-spell it, and a peer would refuse it anyway.
    #[error("`{field}` is not a did:jig in its canonical lowercase spelling")]
    NonCanonicalDid { field: String },
    /// The manifest's schema or encryption suite is one this server does not
    /// speak. Checked before the signature: what the signature covers is
    /// defined by the schema.
    #[error(transparent)]
    ManifestGate(#[from] jig_core::ManifestGateError),
    /// A channel-scoped block named a channel this server has no row for.
    /// The message is user-facing: it is what a mistyped `jig send` prints.
    #[error(
        "unknown channel '{slug}': create it with `jig channel create` or check `jig channel list`"
    )]
    UnknownChannel { slug: String },
    /// A block of a kind that must execute arrived at a server with no executor
    /// configured. Deliberately an error rather than a synthetic-receipt
    /// fallback — see [`IngestContext::executor`].
    #[error(
        "this server has no Wasm executor configured, so it cannot accept `{kind}` \
         blocks (they must execute to produce a render_hash)"
    )]
    NoExecutor { kind: String },
    /// A required metadata field is absent. `text-render` carries its message in
    /// `metadata.body`; without it there is nothing to render, and rendering the
    /// empty string instead would silently hash a message nobody sent.
    #[error("`{kind}` block is missing required metadata field `{field}`")]
    MissingMetadata { kind: String, field: String },
    /// The module ran but did not produce a usable result.
    ///
    /// Rejecting is deliberate: a receipt without a real `render_hash` cannot
    /// participate in cross-server parity, so admitting the block would record a
    /// message that no peer can verify against. The cost is that a transient host
    /// problem (the wall-clock epoch deadline firing under extreme load) rejects
    /// a legitimate message — visible and loud, rather than a quietly degraded
    /// receipt.
    #[error("executing the `{kind}` module failed: {detail}")]
    RenderFailed {
        kind: String,
        /// Why, as far as the client's next move is concerned: retry, change the block, or
        /// neither.
        cause: RenderCause,
        detail: String,
    },
    /// A control-plane block was signed by someone the channel does not
    /// answer to. See [`crate::authorize_write`] for the rules.
    #[error("`{kind}` on `{slug}` refused: `{sender}` is not the channel owner")]
    NotChannelOwner {
        kind: String,
        slug: String,
        sender: String,
    },
    /// Gate 2 refused the block's author. Precedes every other check but
    /// the signature: a refused caller learns nothing about channels here.
    #[error("`{sender}` is not admitted: {refusal}")]
    NotAdmitted {
        sender: String,
        refusal: AdmissionRefusal,
    },
    /// The named channel was archived: retired, its history kept, nothing new
    /// accepted into it — by any kind, from any source.
    #[error("channel '{slug}' is archived and accepts no new blocks")]
    ChannelArchived { slug: String },
    /// This exact block (by CID) was already ingested. Refused before any
    /// effect runs: an accepted control-plane block is otherwise a standing
    /// authorization anyone holding its bytes can replay — re-enrolling a
    /// member the owner has since removed, for instance.
    #[error("block `{cid}` was already ingested")]
    DuplicateBlock { cid: String },
    /// A channel-create for a slug this server already has, live or archived.
    /// Archived slugs stay taken: the old timeline still lives under them.
    #[error("channel '{slug}' already exists")]
    ChannelExists { slug: String },
    /// Content for a restricted channel from someone who is neither a member
    /// nor its owner. See [`crate::authorize_write`].
    #[error("`{kind}` on `{slug}` refused: `{sender}` is not a member of the channel")]
    NotChannelMember {
        kind: String,
        slug: String,
        sender: String,
    },
    /// The owner tried to leave its own channel; it archives it instead.
    #[error("the owner cannot leave '{slug}'; archive the channel instead")]
    OwnerCannotLeave { slug: String },
    /// A `channel-create` named a sequencer other than this server. This
    /// server creates only channels it sequences (JEP-0005 rule 5); a
    /// channel sequenced elsewhere reaches it by contract.
    #[error(
        "channel-create names sequencer `{sequencer}`, but this server is `{server}`; \
         create the channel on its sequencer"
    )]
    NotSequencer { sequencer: String, server: String },
    /// A `channel-create` submitted here that does not name its sequencer.
    /// A channel names the server that orders it in its signed creation
    /// block, so the block is valid on that server only.
    #[error("channel-create must name its sequencer, this server `{server}`; upgrade jig")]
    SequencerRequired { server: String },
    /// A block for a channel another server sequences: this server carries
    /// it, and takes its blocks only from its sequencer (JEP-0005 rule 12).
    #[error(
        "`{kind}` refused: this server is not the sequencer of channel {channel_id}; \
         the channel is owned by `{sequencer}`. Post it there"
    )]
    CarriedChannel {
        kind: String,
        channel_id: String,
        sequencer: String,
    },
    /// The owner moved the channel away from this server (JEP-0005 rule
    /// 11a): it sequences nothing of it any more.
    #[error("channel {channel_id} moved to `{sequencer}`: post it there")]
    SequencerMoved {
        channel_id: String,
        sequencer: String,
    },
    /// A `sequencer-set` this server cannot take the channel over by
    /// (JEP-0005 rule 11a).
    #[error("the sequencer move is refused: {detail}")]
    MoveRefused { detail: String },
    /// A `key-link` that cannot move anything here (JEP-0005 rule 7b).
    #[error("the key link is refused: {detail}")]
    KeyLinkRefused { detail: String },
    /// A relayed block for a channel the relaying server's share does not
    /// cover (JEP-0005 rule 15).
    #[error("`{kind}` refused: `{via}` relayed it outside its share of channel {channel_id}")]
    RelayedOutsideShare {
        kind: String,
        channel_id: String,
        via: String,
    },
    /// A relayed block of a kind the share's grant does not carry (JEP-0005
    /// rule 7a). The author can post it to the owner directly.
    #[error(
        "`{kind}` refused: `{via}` holds a `{grant}` share, which does not relay it; \
         post it to the channel's owner directly"
    )]
    GrantRefused {
        kind: String,
        grant: &'static str,
        via: String,
    },
    /// A channel term (`sequencer`, `co_owners`, a tier term) is malformed.
    #[error("channel-create term `{field}` is invalid: {detail}")]
    InvalidTerms { field: String, detail: String },
    /// A `channel-create` names no tier this server knows, or names none and
    /// is a plaintext `open` channel, which a client that predates tiers
    /// cannot label (JEP-0014 rules 1 and 5).
    #[error(
        "channel-create needs a `tier` of `private`, `server`, `shared` or `public` (got {tier}); \
         a plaintext channel is `public`, and a client that predates tiers must upgrade to create one"
    )]
    UnknownTier { tier: String },
    /// The tier and the suite disagree (JEP-0014 rule 3): `public` is
    /// plaintext, every other tier is encrypted.
    #[error(
        "a `{tier}` channel cannot use suite `{suite}`: `public` is `none`, the other tiers `mls`"
    )]
    TierSuiteMismatch { tier: &'static str, suite: String },
    /// A block that would change a channel's tier, which is fixed for its
    /// life (JEP-0014 rule 2).
    #[error(
        "`{kind}` on `{slug}` refused: a channel's tier is fixed when it is created; \
         make a new channel instead"
    )]
    TierFixed { kind: String, slug: String },
    /// Content for a `public` channel from a client that did not ask for
    /// channel tiers, and so cannot label the channel as readable by anyone
    /// (JEP-0014 rule 5).
    #[error(
        "channel '{slug}' is public: anyone, the server operator included, can read it. \
         This client does not support channel tiers, so it cannot say so; upgrade it to post here"
    )]
    TierUnsupported { slug: String },
    /// A `member-add` to a 1:1 of a DID that is not one of its pair
    /// (JEP-0014 rule 18).
    #[error(
        "'{slug}' is a 1:1 and stays one: `{member}` is not one of its two people. \
         To talk as a group, create a new channel linked to it with `from_dm`"
    )]
    DmIsAPair { slug: String, member: String },
    /// A `member-add` of a DID that has ended local adds at this server, to
    /// a channel this server sequences (JEP-0017 rule 16). Nothing is
    /// stored.
    #[error(
        "`{member}` has asked this server not to be added to the channels it sequences, so \
         '{slug}' cannot add them here. They can still join it themselves"
    )]
    MemberDeclined { slug: String, member: String },
    /// The signer lacks the right the block needs as of its position in the
    /// channel's ingest chain (JEP-0005 rule 7b).
    #[error("`{kind}` on `{slug}` refused: `{sender}` does not hold the `{right}` right")]
    MissingRight {
        kind: String,
        slug: String,
        sender: String,
        right: String,
    },
    /// A role block named a root owner of the channel (its creator or a
    /// co-owner listed at creation), whose role is fixed.
    #[error("`{member}` is a root owner of '{slug}'; its role cannot be assigned or removed")]
    RootOwnerRole { slug: String, member: String },
    /// A role block named a role this version does not define.
    #[error("unknown role `{role}`: the only role that can be assigned is `admin`")]
    UnknownRole { role: String },
    /// A contract record from anyone but the channel's sequencer.
    #[error(
        "`{kind}` on `{slug}` refused: only the channel's sequencer records a contract, not `{sender}`"
    )]
    SequencerOnly {
        kind: String,
        slug: String,
        sender: String,
    },
    /// A share block or contract record that does not say what its kind
    /// needs, or whose signed messages do not check out.
    #[error("`{kind}` refused: {detail}")]
    BadContractBlock { kind: String, detail: String },
    /// A block's `seen` (JEP-0002 rule 10) that is not a record of the
    /// block's channel: malformed, for another channel, or on a
    /// `channel-create`, which has none.
    #[error("the block's `seen` is refused: {detail}")]
    BadSeen { detail: String },
    /// A `member-remove` that names a membership other than the target's
    /// current one, or that predates it (JEP-0002 rule 11).
    #[error("the remove of {member} from {slug} does not end their current membership: {detail}")]
    RemoveEndsStale {
        slug: String,
        member: String,
        detail: String,
    },
    /// A `member-remove` without `ends`, on a server that requires it.
    #[error(
        "the remove of {member} from {slug} names no membership it ends (`ends`), which this \
         server requires"
    )]
    RemoveEndsRequired { slug: String, member: String },
    /// A `member-remove` without `ends`, timestamped more than the skew
    /// bound before the membership it would end began (JEP-0002 rule 11).
    /// `wait_ms` is how far the author's clock is short.
    #[error(
        "this remove of {member} from {slug} is timestamped before the membership it would end \
         ({written_ms} ms, the membership began at {began_ms} ms): check the device clock and \
         write the remove again, or upgrade so the client sends `ends`"
    )]
    RemovePredatesMembership {
        slug: String,
        member: String,
        written_ms: u64,
        began_ms: u64,
        wait_ms: u64,
    },
    /// A `channel-create` whose slug is outside the slug grammar, or in a
    /// reserved namespace its author may not create in
    /// ([`jig_core::slug::check_create`]).
    #[error("channel slug {slug:?} is refused: {reason}")]
    InvalidSlug { slug: String, reason: String },
    /// A `channel-create` named a suite that is not in the registry.
    #[error("unknown encryption suite `{suite}`")]
    UnknownSuite { suite: String },
    /// The block's encryption suite is not the channel's. Includes plaintext
    /// into an encrypted channel, which is refused rather than stored.
    #[error("channel '{slug}' is `{channel}`; a `{block}` block cannot be posted to it")]
    SuiteMismatch {
        slug: String,
        channel: String,
        block: String,
    },
    /// A restricted `channel-create` whose suite is not `mls`. Restricted
    /// channels are always end-to-end encrypted (ROADMAP D25).
    #[error(
        "channel '{slug}' is restricted, and restricted channels are end-to-end encrypted: \
         create it with suite `mls`, or make it open for plaintext"
    )]
    RestrictedRequiresMls { slug: String },
    /// A block for a frozen channel: a plaintext channel from before tiers
    /// that maps to none (JEP-0014 rule 22), or a restricted one created as
    /// plaintext before D25. Its history stays; nothing new is accepted but an
    /// archive by its owner.
    #[error(
        "channel '{slug}' is frozen: it was created unencrypted before channel tiers, so its \
         history stays readable but it takes nothing new; its owner may create an encrypted \
         successor"
    )]
    ChannelFrozen { slug: String },
    /// The MLS payload of a block on an encrypted channel failed validation.
    #[error("MLS payload refused: {detail}")]
    MlsRejected { detail: String },
    /// A commit built on an epoch the channel has left — someone else
    /// committed first. The sender catches up and rebuilds it.
    #[error("channel '{slug}' is at MLS epoch {current}; this block is for epoch {got}")]
    StaleEpoch {
        slug: String,
        current: u64,
        got: u64,
    },
    /// The block claims a time further ahead of this server's clock than the
    /// bound its welcome advertises (JEP-0002 rule 13). The sender's clock is
    /// probably wrong; `server_ms` says what this server's says.
    #[error(
        "the block's timestamp is {ahead_ms} ms ahead of this server's clock (bound \
         {bound_ms} ms; server time {server_ms} ms since the epoch); check the device clock"
    )]
    ClockSkew {
        ahead_ms: u64,
        bound_ms: u64,
        server_ms: u64,
    },
    #[error(transparent)]
    Identity(#[from] crate::identity::IdentityError),
    #[error(transparent)]
    Persist(crate::persist::PersistError),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl From<crate::persist::PersistError> for IngestError {
    /// A move that landed while a write awaited its landing refuses it as a
    /// write after the move is refused.
    fn from(e: crate::persist::PersistError) -> Self {
        match e {
            crate::persist::PersistError::SequencerMoved {
                channel_id,
                sequencer,
            } => IngestError::SequencerMoved {
                channel_id,
                sequencer,
            },
            crate::persist::PersistError::KeyLinkNotMoved { detail } => {
                IngestError::KeyLinkRefused { detail }
            }
            e => IngestError::Persist(e),
        }
    }
}

/// Block ingest entry point. Returns the CID of the persisted block on success.
///
/// Pipeline (each step bails on first error):
///
/// 1. Verify the sender's ed25519 signature over canonical bundle bytes.
/// 2. Resolve identity: if `manifest.metadata["nickname"]` is present, the
///    configured `IdentityResolver` locks the binding (TOFU first-sight) or
///    rejects a mismatched DID. Bypassed when `naively_allow_unknown_handles_fallback`.
/// 3. Validate `block_kind` against `allowed_block_kinds`.
/// 4. Reject channel-scoped blocks naming a channel this server has no row
///    for (see [`requires_existing_channel`] for the per-source policy).
/// 5. Update the local HLC clock against the received timestamp.
/// 6. Build a server-signed receipt. `text-render` EXECUTES the server's own
///    canonical Wasm module and signs the resulting `render_hash`; other kinds
///    are control-plane blocks with no rendered output and take the synthetic
///    path.
/// 7. Apply effects (channels/memberships/peers — Task B7 stub).
/// 8. Persist block + receipt.
/// 9. Fanout: local subscribers always; federated peers only if source
///    isn't itself a federated peer (loop avoidance).
pub async fn ingest(
    ctx: &IngestContext,
    bundle: BlockBundle<'_>,
    sig: Vec<u8>,
    source: IngestSource,
) -> Result<String, IngestError> {
    check_bundle_size(bundle.manifest_bytes, bundle.code_bytes)?;
    // Parse the manifest from canonical bytes on the bundle.
    let manifest = parse_manifest(bundle.manifest_bytes)?;

    // Step 1: signature verification, after the DIDs it and every later step
    // compare are known to be in their one spelling.
    check_manifest_dids(&manifest)?;
    let sender = verify_sig(bundle.manifest_bytes, bundle.code_bytes, &manifest, &sig)?;

    // The block's CID, needed this early for the held-block answer below, and
    // because a channel-create's channel IS that block: its `channel_id` is its
    // own CID (JEP-0005 rule 1).
    let block_cid = bundle
        .block_cid()
        .map(|c| c.to_string())
        .unwrap_or_else(|_| "bafy_invalid".to_string());

    // Step 1a: a block this server already holds, submitted again by a client
    // (or relayed to its owner again), is answered with its CID at once, as an
    // idempotent success. Before admission: the bundle is public once it has
    // landed, so anyone can resubmit it, and doing so must not spend its
    // author's rate, pool share or relay slots. After the signature check: an
    // unsigned or mis-signed bundle never learns that a block is held. Nothing
    // is applied, stored or fanned out again. Step 3d still refuses a copy
    // that lands between this lookup and persist. A peer's or a bridge's
    // copy keeps its own handling, below. Held means held in the channel the
    // block names: a block held only in a relayed copy this server set aside
    // (`quarantine_relayed_copy`) sits under the copy's id, so it goes on to
    // the channel checks, and on a carried channel to its owner.
    let resubmittable = matches!(
        source,
        IngestSource::LocalClient { .. }
            | IngestSource::AdminEndpoint
            | IngestSource::Relayed { .. }
    );
    if resubmittable
        && let Some(kind) = manifest.kind
        && let Some(held) = ctx.store.get_block(&block_cid)?
        && held.channel_id
            == channel_id_of(&ctx.store, kind, &manifest, &block_cid)?.and_then(|c| c.id)
    {
        return Ok(block_cid);
    }

    // Step 1b: admission, on the DID the signature just established. Before
    // the identity resolver, the kind whitelist and every channel lookup: a
    // caller this server will not deal with gets exactly one answer, whatever
    // they asked.
    // The server always admits itself: its own blocks (the manifest log,
    // fed-hello) are signed with its key.
    let own = sender.to_did_jig_string() == ctx.server_did.to_did_jig_string();
    let admitted = match source {
        _ if own => Ok(()),
        IngestSource::Bridge | IngestSource::Relayed { .. } => {
            ctx.admission.admit_relayed(sender.as_str())
        }
        IngestSource::LocalClient { .. } | IngestSource::AdminEndpoint => {
            ctx.admission.admit(sender.as_str())
        }
    };
    if let Err(refusal) = admitted {
        tracing::info!(
            sender = %jig_core::did::log_tag(sender.as_str()),
            refusal = %refusal,
            "write refused at admission"
        );
        return Err(IngestError::NotAdmitted {
            sender: sender.to_did_jig_string(),
            refusal,
        });
    }

    // Step 2: identity resolution (TOFU lock / nameserver verify).
    //
    // v0.0.2 blocks have no first-class nickname field; we read it from
    // `manifest.metadata["nickname"]` when present. Blocks that omit the
    // nickname are not subject to the lock at ingest time — the carve-out
    // is documented in the H5 integration test. v0.0.3+ promotes channel/
    // membership blocks to carry the identifier explicitly.
    if let Some(nickname) = manifest.metadata.get("nickname").and_then(|v| v.as_str()) {
        // The canonical DID the signature established — so a pin is written
        // and compared in one spelling, whatever the manifest carried.
        let sender_did = sender.to_did_jig_string();
        match ctx.identity.verify(nickname, &sender_did).await {
            Ok(()) => {}
            Err(err) => {
                if ctx.naively_allow_unknown_handles_fallback {
                    tracing::warn!(
                        nickname = %nickname,
                        sender = %jig_core::did::log_tag(&sender_did),
                        error = %err,
                        "identity.naively_allow_unknown_handles_fallback=true: \
                         admitting block despite identity-resolver rejection \
                         (unsafe carve-out; lift in v0.0.3+)"
                    );
                } else {
                    return Err(IngestError::Identity(err));
                }
            }
        }
    }

    // Step 3: block-kind whitelist, after the manifest log's own gate: the
    // server's writes into its log pass whatever kinds it relays.
    let kind = manifest.kind.ok_or(IngestError::KindRequired)?;
    let kind_str = kind.as_str();
    let own_log = manifest_log_write(ctx, kind, &manifest, &sender)?;
    if !own_log && !ctx.allowed_block_kinds.iter().any(|k| k == kind_str) {
        return Err(IngestError::DisallowedBlockKind {
            kind: kind_str.to_string(),
        });
    }

    // The store's local channels are the ones this server sequences; make
    // sure it knows which server that is before any slug is resolved (a
    // no-op once boot or an earlier block has said so).
    let server_did = ctx.server_did.to_did_jig_string();
    ctx.store.adopt_local_sequencer(&server_did)?;

    // Step 3b: channel-existence guard for channel-scoped kinds.
    //
    // Resolved once here and reused for the bridge-sink member lookup after
    // persist, so the guard costs no extra query. `channel_id_of` is the ONE
    // rule for which channel a block names; the persisted `channel_id` below
    // is its answer, so the channel that is gated is the channel the block
    // lands in.
    let block_channel = channel_id_of(&ctx.store, kind, &manifest, &block_cid)?;
    let channel_id = block_channel.as_ref().and_then(|c| c.id.as_deref());
    let channel_named = block_channel.as_ref().map(|c| c.named.as_str());
    // JEP-0005 rule 7b: a block is judged and sequenced under its channel's
    // gate, exclusive for a block that changes the channel and shared for
    // content, so the rights it is judged by are its rights at the seq it is
    // given. Without it an old key's block, checked just before its key link
    // lands, could still be sequenced after the link. Held to the landing,
    // and let go before delivery.
    #[cfg(test)]
    AT_THE_GATE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(block_cid.clone());
    let mut channel_gate = match channel_id {
        Some(id) => Some(
            ctx.store
                .gate_channel(id, crate::authorize_write::changes_the_channel(kind))
                .await,
        ),
        None => None,
    };
    #[cfg(test)]
    PAST_THE_GATE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(block_cid.clone());
    let mut resolved_channel = match channel_id {
        Some(id) => ctx.store.get_channel_by_id(id)?,
        None => None,
    };
    // A live row is what writes need. An id with no live row means the
    // channel was retired (`channel_id_of` resolves archived rows too):
    // nothing goes into it, from any source, of any kind — otherwise a kind
    // the write gate does not know would resolve to "no channel", pass the
    // gate, and land in the archived timeline the read gate still guards.
    if let Some(named) = channel_named
        && channel_id.is_some()
        && resolved_channel.is_none()
        && kind != BlockKind::ChannelCreate
    {
        return Err(IngestError::ChannelArchived {
            slug: named.to_string(),
        });
    }
    if let Some(named) = channel_named
        && channel_id.is_none()
        && requires_existing_channel(kind, &source)
    {
        return Err(IngestError::UnknownChannel {
            slug: named.to_string(),
        });
    }
    // A block's `seen` must at least be a record of the block's channel
    // (JEP-0002 rule 10). Parsed only: whether its sequencer signed it is
    // for readers to check, against the sequencer at its `seq`, and a
    // conflict with this server's own chain is evidence, never refused.
    if let Some(seen) = crate::ingest_record::read_seen(&manifest) {
        let detail = match seen {
            _ if kind == BlockKind::ChannelCreate => {
                Some("a channel-create carries no seen".to_string())
            }
            Err(e) => Some(e.to_string()),
            Ok(seen) => channel_id
                .filter(|id| *id != seen.channel_id)
                .map(|id| format!("it is a record of {}, not of {id}", seen.channel_id)),
        };
        if let Some(detail) = detail {
            return Err(IngestError::BadSeen { detail });
        }
    }
    // A relayed block goes only into the channel its share covers, and only
    // as a kind its grant carries (JEP-0005 rules 7a, 15). A channel-create
    // resolves to no live channel, so it is outside every share.
    if let IngestSource::Relayed {
        via,
        channel_id: shared,
        grant,
    } = &source
    {
        if resolved_channel.as_ref().map(|c| c.id.as_str()) != Some(shared.as_str()) {
            return Err(IngestError::RelayedOutsideShare {
                kind: kind_str.to_string(),
                channel_id: shared.clone(),
                via: via.to_did_jig_string(),
            });
        }
        // The share as it stands under the gate, not as it stood when the
        // relay took the block: an unshare while the block waited for the
        // gate ends it, and a narrower share narrows it.
        let held = ctx
            .store
            .contract_offers_for(
                shared,
                &via.to_did_jig_string(),
                crate::contracts::Side::Owner,
                crate::contracts::OfferState::Accepted,
            )?
            .pop()
            .ok_or_else(|| IngestError::RelayedOutsideShare {
                kind: kind_str.to_string(),
                channel_id: shared.clone(),
                via: via.to_did_jig_string(),
            })?;
        for grant in [*grant, held.grant] {
            if !jig_core::contract::grant_allows(grant, kind) {
                return Err(IngestError::GrantRefused {
                    kind: kind_str.to_string(),
                    grant: grant.as_str(),
                    via: via.to_did_jig_string(),
                });
            }
        }
    }
    // JEP-0014 rule 5: a client that predates tiers cannot show the `public`
    // label, so it may read a `public` channel but not post to one. Checked
    // before a carried channel is refused here, so a follower refuses its own
    // old clients before relaying: the owner cannot see their connection.
    if let IngestSource::LocalClient { tiers: false, .. } = &source
        && let Some(chan) = resolved_channel.as_ref()
        && chan.tiering.tier.tier() == Some(jig_core::tier::Tier::Public)
        && !crate::authorize_write::changes_the_channel(kind)
    {
        return Err(IngestError::TierUnsupported {
            slug: chan.slug.clone(),
        });
    }
    // JEP-0005 rule 11a: the owner moves a channel this server carries to
    // this server. It is the one block this server sequences into a channel
    // another server sequenced, signing its record right after the head the
    // block cites; from then on it sequences the channel.
    let takeover = match (kind, resolved_channel.as_ref()) {
        (BlockKind::SequencerSet, Some(chan)) => Some(crate::follow::check_takeover(
            &ctx.store,
            chan,
            &manifest,
            &server_did,
        )?),
        (BlockKind::SequencerSet, None) => {
            return Err(IngestError::MoveRefused {
                detail: "it names no channel this server carries".to_string(),
            });
        }
        _ => None,
    };
    // A channel another server sequences takes its blocks only from that
    // server, with that server's records (`crate::follow`): this server never
    // signs a record for it (JEP-0005 rule 12), so nothing lands here.
    // A channel the owner moved away from this server is the new
    // sequencer's: said so, rather than relayed as a carried channel's write.
    // A later move back to this server makes it this server's again.
    if takeover.is_none()
        && let Some(chan) = resolved_channel.as_ref()
        && let Some(moved) = ctx
            .store
            .channel_moves(&chan.id)?
            .into_iter()
            .rev()
            .find(|m| {
                crate::handshake::same_did(&m.previous, &server_did)
                    || crate::handshake::same_did(&m.sequencer, &server_did)
            })
            .filter(|m| crate::handshake::same_did(&m.previous, &server_did))
    {
        return Err(IngestError::SequencerMoved {
            channel_id: chan.id.clone(),
            sequencer: moved.sequencer,
        });
    }
    if takeover.is_none()
        && let Some(chan) = resolved_channel.as_ref()
        && !chan.sequencer_did.is_empty()
        && crate::effect::canonical_did_string(&chan.sequencer_did) != server_did
    {
        return Err(IngestError::CarriedChannel {
            kind: kind_str.to_string(),
            channel_id: chan.id.clone(),
            sequencer: chan.sequencer_did.clone(),
        });
    }
    // JEP-0005 rule 7b: a key link moves the old DID's standing to its
    // author. What it may move is judged here, against the chain as it
    // stands; the write gate then takes it from anyone. Past the
    // carried-channel return: a carried channel's key link is relayed and
    // judged by its sequencer, against the whole chain; this server's copy
    // may be behind it.
    if kind == BlockKind::KeyLink
        && let Some(chan) = resolved_channel.as_ref()
        && let Err(detail) =
            crate::roles::check_key_link(&ctx.store, chan, &manifest, sender.as_str())?
    {
        return Err(IngestError::KeyLinkRefused { detail });
    }
    // Step 3b': the channel's tier (JEP-0014). It is fixed for the channel's
    // life, so nothing promotes a channel (rule 2); a frozen channel takes
    // nothing but an archive by its owner, which the write gate checks
    // (rule 22).
    if let Some(chan) = resolved_channel.as_ref() {
        if kind == BlockKind::ChannelPromote {
            return Err(IngestError::TierFixed {
                kind: kind_str.to_string(),
                slug: chan.slug.clone(),
            });
        }
        if chan.tiering.tier.is_frozen() && kind != BlockKind::ChannelArchive {
            return Err(IngestError::ChannelFrozen {
                slug: chan.slug.clone(),
            });
        }
        // Rule 18: a 1:1 stays a pair. Its slug is derived from its two DIDs,
        // so it adds nobody but the other of them; a group grows from it as a
        // new channel instead (rule 19).
        if kind == BlockKind::MemberAdd
            && jig_core::slug::reserved_class(&chan.slug) == Some(jig_core::slug::SlugClass::Dm)
        {
            let member = manifest
                .metadata
                .get("member_did")
                .and_then(|v| v.as_str())
                .map(crate::effect::canonical_did_string)
                .unwrap_or_default();
            let owner = crate::effect::canonical_did_string(&chan.owner_did);
            // A legacy `#dm/` channel that already holds three or more takes
            // no further adds, not even of the pair.
            let oversized = ctx.store.list_members(&chan.id)?.len() > 2;
            // Either of the pair may have linked its key on (rule 7b): the
            // DID added is judged as the one of the pair its links lead
            // from, so the new key rejoins and a third party stays out.
            let links: Vec<(String, String)> = ctx
                .store
                .list_role_blocks_before(&chan.id, crate::roles::NEXT)?
                .into_iter()
                .filter(|(kind, _)| *kind == BlockKind::KeyLink)
                .filter_map(|(_, m)| crate::roles::key_link_of(&m, &chan.id))
                .collect();
            let origin = origin_through_links(&links, &member);
            if oversized || (origin != owner && jig_core::dm::dm_slug(&owner, &origin) != chan.slug)
            {
                return Err(IngestError::DmIsAPair {
                    slug: chan.slug.clone(),
                    member,
                });
            }
        }
        // JEP-0017 rule 16: a member who has ended local adds here is not
        // added by others to a channel this server sequences (a carried one
        // was refused above), wherever the key package came from. Read again
        // inside the landing, so a marker stored meanwhile wins. Their own
        // join is theirs to make.
        if kind == BlockKind::MemberAdd
            && let Some(member) = manifest
                .metadata
                .get("member_did")
                .and_then(|v| v.as_str())
                .map(crate::effect::canonical_did_string)
            && member != sender.to_did_jig_string()
            && ctx.store.local_adds_ended(&member)?
        {
            return Err(IngestError::MemberDeclined {
                slug: chan.slug.clone(),
                member,
            });
        }
    }

    // Step 3c: write authorization — may this sender post to, or change,
    // this channel?
    //
    // Here rather than in `apply_effect` so a refusal is a typed error every
    // surface classifies the same way, instead of an `anyhow` 500. Runs before
    // the receipt is built: a block this server will not apply must not carry
    // this server's signature. The membership query runs only when the
    // decision can turn on it (content into a restricted channel).
    let membership = if crate::authorize_write::needs_membership(kind, resolved_channel.as_ref()) {
        match channel_id {
            Some(id) => crate::authorize_write::Membership {
                sender: ctx.store.is_member_by_id(id, sender.as_str())?,
                target: match manifest.metadata.get("member_did").and_then(|v| v.as_str()) {
                    Some(target) if kind == BlockKind::MemberRemove => ctx
                        .store
                        .is_member_by_id(id, &crate::effect::canonical_did_string(target))?,
                    _ => false,
                },
                self_join: false,
                target_linked_away: false,
            },
            None => Default::default(),
        }
    } else {
        Default::default()
    };
    let membership = crate::authorize_write::Membership {
        self_join: self_join_admitted(
            ctx,
            kind,
            &sender,
            &manifest,
            resolved_channel.as_ref(),
            &source,
        ),
        ..membership
    };
    // The sender's rights as of this block's position in the channel's
    // chain (JEP-0005 rule 7b): it has no record yet, so every role block
    // already sequenced comes before it. Read only when a decision can
    // turn on them.
    let rights = match resolved_channel.as_ref() {
        Some(chan)
            if kind != BlockKind::ChannelCreate
                && (crate::authorize_write::changes_the_channel(kind)
                    || crate::authorize_write::needs_membership(kind, Some(chan))) =>
        {
            crate::roles::rights_at_channel(&ctx.store, chan, sender.as_str(), crate::roles::NEXT)?
        }
        _ => crate::roles::Rights::default(),
    };
    // A root owner's place is fixed for the channel's life, and a key link
    // carries it to the owner's new DID (rule 7b): that DID is removed or
    // given a role no more than the creator is. The write gate knows the
    // channel's terms only, so the carried root is checked here.
    if let Some(chan) = resolved_channel.as_ref()
        && matches!(
            kind,
            BlockKind::MemberRemove | BlockKind::RoleAssign | BlockKind::RoleUnassign
        )
    {
        let key = match kind {
            BlockKind::MemberRemove => "member_did",
            _ => crate::roles::MEMBER_KEY,
        };
        if let Some(target) = manifest
            .metadata
            .get(key)
            .and_then(|v| v.as_str())
            .map(crate::effect::canonical_did_string)
            // Leaving is the sender's own, judged by the write gate.
            && (kind != BlockKind::MemberRemove || target != sender.as_str())
            && !chan.is_root_owner(&target)
            && crate::roles::standing_at(&ctx.store, chan, &target, crate::roles::NEXT)?.root
        {
            return Err(match kind {
                BlockKind::MemberRemove => IngestError::NotChannelOwner {
                    kind: kind_str.to_string(),
                    slug: chan.slug.clone(),
                    sender: sender.as_str().to_string(),
                },
                _ => IngestError::RootOwnerRole {
                    slug: chan.slug.clone(),
                    member: target,
                },
            });
        }
    }
    // A root owner by the channel's terms who linked away holds its root no
    // longer (rule 7b): its old leaf may then be taken out like any departed
    // member's. The write gate reads the terms only, so the chain says.
    let membership = match resolved_channel.as_ref() {
        Some(chan) if kind == BlockKind::MemberRemove => {
            let target = manifest
                .metadata
                .get("member_did")
                .and_then(|v| v.as_str())
                .map(crate::effect::canonical_did_string)
                .filter(|t| chan.is_root_owner(t));
            let target_linked_away = match target {
                Some(target) => {
                    let standing =
                        crate::roles::standing_at(&ctx.store, chan, &target, crate::roles::NEXT)?;
                    standing.linked_away && !standing.root
                }
                None => false,
            };
            crate::authorize_write::Membership {
                target_linked_away,
                ..membership
            }
        }
        _ => membership,
    };
    if let Err(refusal) = crate::authorize_write::authorize_block_with(
        kind,
        sender.as_str(),
        &manifest,
        resolved_channel.as_ref(),
        membership,
        rights,
    ) {
        use crate::authorize_write::WriteRefusal;
        // The audit record of what actually happened, independent of what any
        // surface tells the caller — the same rule the read gates follow.
        tracing::info!(kind = kind_str, refusal = ?refusal, "write refused");
        let kind = kind_str.to_string();
        return Err(match refusal {
            WriteRefusal::NotChannelOwner { slug, sender } => {
                IngestError::NotChannelOwner { kind, slug, sender }
            }
            WriteRefusal::NotChannelMember { slug, sender } => {
                IngestError::NotChannelMember { kind, slug, sender }
            }
            WriteRefusal::OwnerCannotLeave { slug } => IngestError::OwnerCannotLeave { slug },
            WriteRefusal::MissingRight {
                slug,
                sender,
                right,
            } => IngestError::MissingRight {
                kind,
                slug,
                sender,
                right: right.to_string(),
            },
            WriteRefusal::RootOwnerRole { slug, member } => {
                IngestError::RootOwnerRole { slug, member }
            }
            WriteRefusal::UnknownRole { role } => IngestError::UnknownRole { role },
            WriteRefusal::MissingRoleMember => IngestError::MissingMetadata {
                kind,
                field: crate::roles::MEMBER_KEY.to_string(),
            },
            WriteRefusal::SequencerOnly { slug, sender } => {
                IngestError::SequencerOnly { kind, slug, sender }
            }
            WriteRefusal::BadContractBlock { detail } => {
                IngestError::BadContractBlock { kind, detail }
            }
            WriteRefusal::RemoveEndsStale {
                slug,
                member,
                detail,
            } => IngestError::RemoveEndsStale {
                slug,
                member,
                detail,
            },
            WriteRefusal::RemoveEndsRequired { slug, member } => {
                IngestError::RemoveEndsRequired { slug, member }
            }
            WriteRefusal::RemovePredatesMembership {
                slug,
                member,
                written_ms,
                began_ms,
                wait_ms,
            } => IngestError::RemovePredatesMembership {
                slug,
                member,
                written_ms,
                began_ms,
                wait_ms,
            },
        });
    }

    // A remove ends one membership, the one its `ends` names (JEP-0002 rule
    // 11): a remove written for another, earlier here or on another server
    // under the same slug, is refused.
    if kind == BlockKind::MemberRemove
        && let Some(chan) = resolved_channel.as_ref()
        && let Some(target) = manifest.metadata.get("member_did").and_then(|v| v.as_str())
    {
        let target = crate::effect::canonical_did_string(target);
        let current = ctx.store.get_membership_by_id(&chan.id, &target)?;
        let since_wall_ms = match &current {
            Some(m) => ctx
                .store
                .get_ingest_record(&m.source_block_cid)?
                .map(|r| r.ingest_wall_ms),
            None => None,
        };
        if let Err(refusal) = crate::authorize_write::check_remove_ends(
            &manifest,
            &chan.slug,
            &target,
            current
                .as_ref()
                .map(|m| crate::authorize_write::CurrentMembership {
                    since: &m.source_block_cid,
                    since_wall_ms,
                }),
            ctx.require_remove_ends,
            ctx.hlc_clock.max_future_skew_ms(),
        ) {
            tracing::info!(kind = kind_str, refusal = ?refusal, "write refused");
            return Err(match refusal {
                crate::authorize_write::WriteRefusal::RemoveEndsRequired { slug, member } => {
                    IngestError::RemoveEndsRequired { slug, member }
                }
                crate::authorize_write::WriteRefusal::RemovePredatesMembership {
                    slug,
                    member,
                    written_ms,
                    began_ms,
                    wait_ms,
                } => IngestError::RemovePredatesMembership {
                    slug,
                    member,
                    written_ms,
                    began_ms,
                    wait_ms,
                },
                crate::authorize_write::WriteRefusal::RemoveEndsStale {
                    slug,
                    member,
                    detail,
                } => IngestError::RemoveEndsStale {
                    slug,
                    member,
                    detail,
                },
                other => unreachable!("check_remove_ends refuses only on `ends`: {other:?}"),
            });
        }
    }

    // Whether that decision rested on a role rather than on the channel's
    // terms alone. If so, the role must still hold at the seq the block is
    // given: the landing below re-checks it inside the transaction that
    // assigns that seq, which is the authoritative check (JEP-0005 rule 7b).
    // Only `membership` and `share` are granted by a role and can be taken
    // away; the owner role is fixed by the terms.
    let guarded_right = match kind {
        BlockKind::MemberAdd | BlockKind::MemberRemove => Some(crate::roles::Right::Membership),
        BlockKind::ChannelShare | BlockKind::ChannelUnshare => Some(crate::roles::Right::Share),
        // The role blocks have no effect beyond their place in the chain, so
        // they land on the guarded path. Promote and archive change the row,
        // which that path does not apply, and are judged before landing only.
        BlockKind::RoleAssign | BlockKind::RoleUnassign => Some(crate::roles::Right::Owner),
        _ => None,
    };
    let guard_refusal = match (resolved_channel.as_ref(), guarded_right) {
        // A key link retires a root owner's old DID (rule 7b), so even the
        // owner right is re-checked where the block lands: one that lands
        // after its signer's key was linked away is refused.
        (Some(chan), Some(crate::roles::Right::Owner)) => Some(IngestError::NotChannelOwner {
            kind: kind_str.to_string(),
            slug: chan.slug.clone(),
            sender: sender.as_str().to_string(),
        }),
        (Some(chan), Some(right))
            if crate::authorize_write::authorize_block_with(
                kind,
                sender.as_str(),
                &manifest,
                Some(chan),
                membership,
                crate::roles::Rights::of_root(chan, sender.as_str()),
            )
            .is_err() =>
        {
            Some(match right {
                crate::roles::Right::Share => IngestError::MissingRight {
                    kind: kind_str.to_string(),
                    slug: chan.slug.clone(),
                    sender: sender.as_str().to_string(),
                    right: right.to_string(),
                },
                _ => IngestError::NotChannelOwner {
                    kind: kind_str.to_string(),
                    slug: chan.slug.clone(),
                    sender: sender.as_str().to_string(),
                },
            })
        }
        _ => None,
    };

    // Step 3c': a channel-create's terms (JEP-0005 rules 5 and 6). This
    // server creates only channels it sequences; the co-owners are fixed
    // here for the channel's life.
    if kind == BlockKind::ChannelCreate {
        // The slug's canonical grammar applies to new channels only; rows
        // from before it keep their slugs (lookups stay exact-match). Then
        // who may create each class.
        check_create_slug(
            channel_slug_of(kind, &manifest).unwrap_or_default(),
            &sender.to_did_jig_string(),
            &server_did,
            &source,
        )?;
        let terms = channel_terms(&manifest, &server_did)?;
        // A channel names the server that orders it, so a create signed for
        // one server is valid on no other. An in-process bridge's create
        // reaches no other server.
        if !matches!(source, IngestSource::Bridge) && !manifest.metadata.contains_key(SEQUENCER_KEY)
        {
            return Err(IngestError::SequencerRequired { server: server_did });
        }
        if let Some(tiering) = &terms.tiering {
            check_linked_channels(&ctx.store, tiering, sender.as_str())?;
        }
        // JEP-0014 rule 1: an `open` plaintext create without `tier` comes
        // from a client that cannot show the `public` label, so it is refused
        // rather than read as `public`. A restricted one without `tier` is
        // left to the suite gate, which refuses it as before (D25), and so is
        // a suite this build does not know, which keeps its own code.
        if terms.tiering.is_none()
            && crate::mls_gate::requested_suite(&manifest).is_ok()
            && crate::visibility::is_open(
                manifest
                    .metadata
                    .get("visibility")
                    .and_then(|v| v.as_str())
                    .unwrap_or("open"),
            )
        {
            return Err(IngestError::UnknownTier {
                tier: "none".to_string(),
            });
        }
    }

    // Step 3: HLC update on receive, within the advertised skew bound. A
    // block's own time is its author's claim (TM-02); the server adopts it
    // only when it is no further ahead than the bound (TM-01). The past is
    // unbounded: a message composed offline may arrive late.
    let wall_now_ms = chrono::Utc::now().timestamp_millis() as u64;
    if let Some(ts) = manifest.hlc_ts.as_ref() {
        let bound_ms = ctx.hlc_clock.max_future_skew_ms();
        let ahead_ms = ts.wall_ms.saturating_sub(wall_now_ms);
        if ahead_ms > bound_ms {
            return Err(IngestError::ClockSkew {
                ahead_ms,
                bound_ms,
                server_ms: wall_now_ms,
            });
        }
    }
    if let Some(recv_ts) = manifest.hlc_ts.clone() {
        let _local = ctx.hlc_clock.update_on_receive(recv_ts, wall_now_ms);
    } else {
        ctx.hlc_clock.observe_at_wall_ms(wall_now_ms);
    }

    // Step 4: Wasm-exec or synthetic-receipt branch.
    //
    // `text-render` executes for real: the server runs its OWN canonical module
    // over the message body and signs the resulting `render_hash`. That hash is
    // computed INSIDE the sandbox, which is what lets two servers agree on it
    // without trusting each other.
    //
    // Every other kind still takes the synthetic path. Those are control-plane
    // blocks (channel-create, member-add, …) whose effect is applied by
    // `apply_effect`; they have no rendered output to hash. Promoting them is a
    // separate piece of work, not an oversight.

    // Step 3d: a block is ingested once. The `blocks.cid` primary key would
    // refuse the second insert anyway, but `apply_effect` runs BEFORE that
    // insert, so without this check a replayed member-add had already
    // re-created the membership by the time the insert failed.
    if ctx.store.get_block(&block_cid)?.is_some() {
        return Err(IngestError::DuplicateBlock { cid: block_cid });
    }
    // Step 3e: a slug names one channel. Without this, `apply_effect` hits the
    // `channels.slug` UNIQUE constraint and the caller gets an opaque 500.
    // After the signature, admission and write gates, so an unauthenticated
    // caller cannot use it to probe which slugs exist.
    if kind == BlockKind::ChannelCreate
        && let Some(slug) = channel_slug_of(kind, &manifest)
        && ctx
            .store
            .get_channel_by_slug_including_archived(slug)?
            .is_some()
    {
        return Err(IngestError::ChannelExists {
            slug: slug.to_string(),
        });
    }
    // Step 3f: the channel's suite, and on an encrypted channel the MLS
    // payload. After every authorization gate, so validating a commit is work
    // done only for a sender who may make the change; before the receipt, so
    // a refused block never carries this server's signature.
    let mls_group = match &resolved_channel {
        Some(chan) if chan.suite == jig_core::EncryptionSuite::Mls.as_str() => {
            ctx.store.get_mls_group_by_id(&chan.id)?
        }
        _ => None,
    };
    // How errors name the channel: its slug when this server holds it,
    // otherwise whatever the block's metadata said.
    let channel_label = resolved_channel
        .as_ref()
        .map(|c| c.slug.clone())
        .or_else(|| channel_named.map(str::to_string))
        .unwrap_or_default();
    let mls_plan = crate::mls_gate::plan(
        kind,
        &sender.to_did_jig_string(),
        &manifest,
        resolved_channel.as_ref(),
        mls_group.as_ref(),
    )
    .map_err(|refusal| suite_refusal(refusal, &channel_label))?;

    let mut render_input = match (&mls_plan, kind) {
        (crate::mls_gate::MlsPlan::Sealed, _) => None,
        (_, BlockKind::TextRender) => Some(text_render_input(ctx, &manifest, kind_str)?),
        _ => None,
    };
    if render_input.is_some() && matches!(mls_plan, crate::mls_gate::MlsPlan::Advance { .. }) {
        return Err(IngestError::MlsRejected {
            detail: "an MLS commit cannot be a text-render block".to_string(),
        });
    }
    if let Some(input) = &render_input {
        check_text_render(ctx, input, &block_cid).await?;
    }
    let (receipt_bytes, render_hash, is_synthetic) = match (&mls_plan, kind) {
        // Ciphertext cannot be executed, and the server does not pretend to.
        (crate::mls_gate::MlsPlan::Sealed, _) => (
            crate::receipts::sealed(&block_cid, &ctx.server_key)
                .map_err(|e| anyhow::anyhow!("signing the sealed receipt: {e}"))?,
            None,
            true,
        ),
        // Rendered after landing, from the block's ingest record (`render_after_landing`).
        (_, BlockKind::TextRender) => (Vec::new(), None, false),
        _ => (
            crate::receipts::accepted(&block_cid, &ctx.server_key)
                .map_err(|e| anyhow::anyhow!("signing the accepted receipt: {e}"))?,
            None,
            true,
        ),
    };

    let canonical = bundle_canonical_bytes(bundle.manifest_bytes, bundle.code_bytes)
        .map_err(IngestError::BundleMalformed)?;
    // Canonical, from the verified key — the spelling every gate compares.
    let sender_did_str = sender.to_did_jig_string();
    let hlc = manifest.hlc_ts.as_ref();
    let stored_block = StoredBlock {
        cid: block_cid.clone(),
        // The channel's id (its creation-block CID), so channel-scoped
        // fanout, history and the bridge sink find it. Step 3b's answer, by
        // construction: a block is stored under exactly the channel the write
        // gate examined.
        channel_id: channel_id.map(str::to_string),
        block_kind: kind_str.to_string(),
        sender_did: sender_did_str,
        sender_sig: sig,
        bundle_bytes: canonical,
        is_synthetic,
        hlc_wall_ms: hlc.map(|h| h.wall_ms).unwrap_or(0),
        hlc_logical: hlc.map(|h| h.logical).unwrap_or(0),
        hlc_origin: hlc.map(|h| h.server_did.to_string()).unwrap_or_default(),
        posted_at: chrono::Utc::now().timestamp(),
        origin_server: ctx.server_url.clone(),
        federated_from: match &source {
            // The relaying server's DID (JEP-0005 rule 15).
            IngestSource::Relayed { via, .. } => Some(via.to_did_jig_string()),
            _ => None,
        },
    };
    let receipt_cid = format!("r_{}", &block_cid[..16.min(block_cid.len())]);
    let mut stored_receipt = StoredReceipt {
        cid: receipt_cid,
        block_cid: block_cid.clone(),
        server_id: ctx.server_did.to_string(),
        receipt_bytes,
        render_hash,
        produced_at: chrono::Utc::now().timestamp(),
    };

    // Step 5b: the block's `ingest` record (JEP-0002 rule 9), when this server
    // holds the channel and so sequences it. A channel-create starts its own
    // chain; a block for a channel this server has no row for (a relayed
    // post for a remote channel) carries its owner's record, not one of ours.
    let record_channel = if kind == BlockKind::ChannelCreate {
        Some(block_cid.clone())
    } else {
        resolved_channel.as_ref().map(|chan| chan.id.clone())
    };
    let ingest_hlc = ctx
        .hlc_clock
        .tick(chrono::Utc::now().timestamp_millis() as u64);
    let signer = record_channel.map(|channel_id| crate::ingest_record::RecordSigner {
        channel_id,
        key: &ctx.server_key,
        ingest_wall_ms: ingest_hlc.wall_ms,
        ingest_logical: ingest_hlc.logical,
    });
    let signer = signer.filter(|_| stored_block.channel_id.is_some());
    let sender_did = sender.to_did_jig_string();
    let guard = match (&guard_refusal, resolved_channel.as_ref(), guarded_right) {
        (Some(_), Some(chan), Some(right)) => Some(crate::persist::RightGuard {
            channel: chan,
            did: &sender_did,
            right,
        }),
        _ => None,
    };

    #[cfg(test)]
    run_before_landing_hook();

    match mls_plan {
        // Step 5/6 for a commit on an encrypted channel: the group's advance,
        // the membership change and the block land in one transaction (see
        // `SqliteStore::land_mls_commit` for why nothing less will do). A
        // commit that lost the race to another one writes nothing.
        crate::mls_gate::MlsPlan::Advance {
            slug,
            from_epoch,
            state,
            to_epoch,
            group_info,
        } => {
            let membership =
                membership_change(kind, &manifest, resolved_channel.as_ref(), &block_cid);
            // An advance needs the channel's row, so `channel_id` is set.
            let group_key = channel_id.unwrap_or_default();
            let landing = ctx.store.land_mls_commit_guarded(
                group_key,
                from_epoch,
                &state,
                to_epoch,
                group_info.as_deref(),
                &membership,
                &stored_block,
                &stored_receipt,
                signer.as_ref(),
                guard.as_ref(),
            )?;
            if landing == crate::persist::Landing::Unauthorized {
                return Err(refused_at_landing(guard_refusal, kind_str));
            }
            if landing == crate::persist::Landing::Declined {
                return Err(declined(&manifest, resolved_channel.as_ref()));
            }
            if landing == crate::persist::Landing::LostRace {
                let current = ctx
                    .store
                    .get_mls_group_by_id(group_key)?
                    .map(|g| g.epoch)
                    .unwrap_or_default();
                return Err(IngestError::StaleEpoch {
                    slug,
                    current,
                    got: from_epoch,
                });
            }
            if let crate::persist::Landing::Landed(record) = &landing {
                witness_record(ctx, record.as_ref());
            }
        }
        // A membership or share block whose authority rests on a role: its
        // effect, block and record land in one transaction, and only if the
        // role still holds at the seq it is given.
        // A `key-link`'s membership move lands with it, in the same
        // transaction (JEP-0005 rule 7b).
        _ if guard.is_some() || kind == BlockKind::KeyLink => {
            let Some(signer) = signer.as_ref() else {
                return Err(refused_at_landing(guard_refusal, kind_str));
            };
            if guarded_right == Some(crate::roles::Right::Membership)
                && !manifest.metadata.contains_key("member_did")
            {
                return Err(IngestError::MissingMetadata {
                    kind: kind_str.to_string(),
                    field: "member_did".to_string(),
                });
            }
            let membership =
                membership_change(kind, &manifest, resolved_channel.as_ref(), &block_cid);
            let record = match ctx.store.insert_block_sequenced_guarded(
                &stored_block,
                signer,
                &membership,
                guard.as_ref(),
            )? {
                crate::persist::Landing::Landed(record) => record,
                crate::persist::Landing::Declined => {
                    return Err(declined(&manifest, resolved_channel.as_ref()));
                }
                _ => return Err(refused_at_landing(guard_refusal, kind_str)),
            };
            witness_record(ctx, record.as_ref());
            // Landed with its record: its place in the chain is fixed, so
            // the receipt is rendered with the channel's gate let go.
            drop(channel_gate.take());
            if let Some(input) = render_input.take() {
                stored_receipt = receipt_after_landing(ctx, input, &block_cid, record).await;
            }
            if !stored_receipt.receipt_bytes.is_empty() {
                ctx.store.insert_receipt_once(&stored_receipt)?;
            }
        }
        plan => {
            if let crate::mls_gate::MlsPlan::Genesis(mut group) = plan {
                // The group is keyed by the channel's id: this block's CID.
                // A channel-create that fails after this leaves a row its
                // retry overwrites (`put_mls_group` replaces).
                group.channel_id = block_cid.clone();
                ctx.store.put_mls_group(&group)?;
            }
            let effect_error =
                |e: anyhow::Error| match e.downcast_ref::<crate::persist::MemberDeclined>() {
                    Some(_) => declined(&manifest, resolved_channel.as_ref()),
                    None => IngestError::from(e),
                };
            // Step 5: apply effect. An owner's control block on a channel
            // this server sequences makes its write in step 6's transaction,
            // so a landing that refuses the block (a move away that came
            // first, or any error storing it) leaves no change behind. Any
            // other block's effect is made here; a declined member-add
            // returns before step 6 stores the block.
            let landing_effect = match (signer.as_ref(), takeover.as_ref()) {
                (Some(_), None) => crate::effect::landing_effect(&ctx.store, &manifest, &block_cid)
                    .map_err(effect_error)?,
                _ => None,
            };
            if landing_effect.is_none() {
                crate::effect::apply_effect(
                    &ctx.store,
                    &bundle,
                    &stored_receipt.receipt_bytes,
                    &block_cid,
                )
                .await
                .map_err(effect_error)?;
            }
            // Step 6: persist block (+ its record) + receipt
            let record = match (
                signer.as_ref(),
                takeover.as_ref(),
                resolved_channel.as_ref(),
            ) {
                // JEP-0005 rule 11a: the move lands with its record, and from
                // it on this server sequences the channel, in one write that
                // checks the head and the slug again.
                (Some(signer), Some(set), Some(chan)) => Some(
                    ctx.store
                        .insert_takeover_sequenced(
                            &stored_block,
                            signer,
                            (set.head.seq, set.head.hash),
                            &chan.slug,
                            &server_did,
                        )?
                        .map_err(|detail| IngestError::MoveRefused { detail })?,
                ),
                (_, Some(_), _) => {
                    return Err(IngestError::MoveRefused {
                        detail: "this server signs no records for the channel".to_string(),
                    });
                }
                (Some(signer), None, _) => Some(match &landing_effect {
                    Some(effect) => ctx
                        .store
                        .insert_block_sequenced_with(&stored_block, signer, |conn| {
                            effect.apply_on(conn, &manifest, &block_cid)
                        })?
                        .map_err(effect_error)?,
                    None => ctx.store.insert_block_sequenced(&stored_block, signer)?,
                }),
                (None, _, _) => {
                    ctx.store.insert_block(&stored_block)?;
                    None
                }
            };
            witness_record(ctx, record.as_ref());
            // Landed with its record: the receipt is rendered with the
            // channel's gate let go. It is written before fanout below, so
            // no subscriber or peer sees the block without it.
            drop(channel_gate.take());
            if let Some(input) = render_input.take() {
                stored_receipt = receipt_after_landing(ctx, input, &block_cid, record).await;
            }
            if !stored_receipt.receipt_bytes.is_empty() {
                ctx.store.insert_receipt_once(&stored_receipt)?;
            }
        }
    }

    // Landed: the next control block of the channel may be judged.
    drop(channel_gate);

    // Channel membership for bridge-sink dispatch. Step 3b resolved the row
    // BEFORE `apply_effect`; a control-plane block has just changed
    // that row (channel-create wrote it, channel-promote flipped its
    // visibility), so it is resolved again for those kinds. Content kinds
    // change nothing and keep the row already in hand.
    //
    // The same facts decide who may RECEIVE the block: they become the
    // `DeliveryPolicy` fanout checks per subscriber, so the delivery loop
    // itself does no I/O. A store error here must narrow delivery, never
    // widen it — a policy that names nobody is what "we could not find out"
    // looks like to an identified subscriber.
    let mut lookup_failed = false;
    let effect_may_have_changed_the_row = !matches!(
        kind,
        BlockKind::TextRender | BlockKind::EmailRender | BlockKind::EmailEncrypted
    );
    if (resolved_channel.is_none() || effect_may_have_changed_the_row)
        && let Some(id) = stored_block.channel_id.as_deref()
    {
        // Archived rows included: a channel-archive has just set
        // `archived_at`, and its own block must still be delivered under the
        // channel's policy rather than to everyone because the live lookup
        // stopped finding it.
        match ctx.store.get_channel_by_id_including_archived(id) {
            Ok(row) => resolved_channel = row,
            Err(e) => {
                tracing::warn!(channel_id = id, error = %e, "channel lookup failed at fanout; denying");
                lookup_failed = true;
            }
        }
    }
    let mut policy = if lookup_failed {
        Some(DeliveryPolicy::default())
    } else {
        resolved_channel.as_ref().map(|chan| {
            let member_dids = ctx
                .store
                .list_members(&chan.id)
                .map(|ms| ms.into_iter().map(|m| m.member_did).collect())
                .unwrap_or_else(|e| {
                    tracing::warn!(slug = %chan.slug, error = %e, "member lookup failed at fanout; denying members");
                    Vec::new()
                });
            DeliveryPolicy::for_channel(chan, member_dids)
        })
    };
    // A removed member still receives its own removal: on an encrypted channel
    // that block carries the commit telling its client the group is gone.
    if kind == BlockKind::MemberRemove
        && let (Some(policy), Some(target)) = (
            policy.as_mut(),
            manifest.metadata.get("member_did").and_then(|v| v.as_str()),
        )
    {
        policy
            .member_dids
            .push(crate::effect::canonical_did_string(target));
    }

    // A subscription made by slug before this channel existed waits under
    // that slug; from now on it follows the channel's id, starting with this
    // very block.
    if kind == BlockKind::ChannelCreate
        && let Some(slug) = channel_slug_of(kind, &manifest)
    {
        ctx.fanout.bind_pending_channel(slug, &block_cid).await;
    }

    // Step 7: fanout
    match source {
        IngestSource::LocalClient { .. }
        | IngestSource::AdminEndpoint
        | IngestSource::Bridge
        | IngestSource::Relayed { .. } => {
            ctx.fanout
                .broadcast_with_members(&stored_block, &stored_receipt, policy.as_ref())
                .await
                .map_err(IngestError::Other)?;
        }
    }

    crate::metrics::block_ingested(&source);
    Ok(block_cid)
}

/// The refusal a block gets when its role no longer held at the seq it was
/// to be given: the one the write gate would have returned.
/// The refusal of a `member-add` whose member has ended local adds here
/// (JEP-0017 rule 16), found at landing.
fn declined(
    manifest: &jig_core::BlockManifest,
    channel: Option<&crate::persist::StoredChannel>,
) -> IngestError {
    IngestError::MemberDeclined {
        slug: channel.map(|c| c.slug.clone()).unwrap_or_default(),
        member: manifest
            .metadata
            .get("member_did")
            .and_then(|v| v.as_str())
            .map(crate::effect::canonical_did_string)
            .unwrap_or_default(),
    }
}

fn refused_at_landing(refusal: Option<IngestError>, kind: &str) -> IngestError {
    tracing::info!(
        kind,
        "write refused at landing: the signer's role was taken away first"
    );
    refusal.unwrap_or_else(|| IngestError::Other(anyhow::anyhow!("refused at landing")))
}

#[cfg(test)]
thread_local! {
    /// Runs once, between the write gate and the landing transaction, so a
    /// test can sequence another block in exactly that window.
    pub(crate) static BEFORE_LANDING: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The blocks that have come to their channel's gate, by CID, before
/// taking it: a test sees that a block it started has reached the gate.
#[cfg(test)]
pub(crate) static AT_THE_GATE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// The blocks that have taken their channel's gate, by CID, in order: a
/// test sees that a block waiting at a held gate has not gone on to be
/// judged, which every block is only past the gate.
#[cfg(test)]
pub(crate) static PAST_THE_GATE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn run_before_landing_hook() {
    if let Some(hook) = BEFORE_LANDING.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// The metadata key under which a block names its channel by id: the CID of
/// the channel's channel-create block, in canonical text.
pub const CHANNEL_ID_KEY: &str = "channel_id";

/// A block's channel: the name its metadata gave, and the id that name
/// resolves to. What [`channel_id_of`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockChannel {
    /// The channel's id — the CID of its channel-create block (JEP-0005
    /// rule 1). For a channel-create, the block's own CID; otherwise the id
    /// of the channel row the metadata names, archived or not. `None` when
    /// the name resolves to no channel this server holds.
    pub id: Option<String>,
    /// The name as the block carried it — the slug, or the `channel_id` text
    /// — for errors and logs.
    pub named: String,
}

/// The DID `did` is linked from along `links` (each `(old, new)`, in chain
/// order): followed back from the newest link that ends at it, until none
/// does. Each DID is linked away at most once (rule 7b), so the walk ends;
/// it stops after `links.len()` steps all the same.
fn origin_through_links(links: &[(String, String)], did: &str) -> String {
    let mut at = did.to_string();
    for _ in 0..links.len() {
        match links.iter().rev().find(|(_, new)| *new == at) {
            Some((old, _)) => at = old.clone(),
            None => break,
        }
    }
    at
}

/// Whether a `member-add` that adds its own signer to a `server` or `shared`
/// channel passes the channel's join rule (JEP-0014 rules 12 and 13), as
/// this server judges it where the join arrived:
///
/// - from a client of this server: the joiner's server role here meets the
///   channel's `join`;
/// - relayed by a follower: the channel lets a granted server's roles count
///   (`join_servers = granted`). The follower checked the role on its side;
///   its `member` grant, checked before this, is the owner's trust in that.
///
/// Anything else is no self-join: the write gate then needs the
/// `membership` right, as for adding anyone.
fn self_join_admitted(
    ctx: &IngestContext,
    kind: BlockKind,
    sender: &jig_core::Did,
    manifest: &jig_core::BlockManifest,
    channel: Option<&crate::persist::StoredChannel>,
    source: &IngestSource,
) -> bool {
    use jig_core::tier::{JoinServers, StoredTier, Tier};
    let Some(channel) = channel else {
        return false;
    };
    let sender = sender.to_did_jig_string();
    let adds_self = kind == BlockKind::MemberAdd
        && manifest
            .metadata
            .get("member_did")
            .and_then(|v| v.as_str())
            .is_some_and(|m| crate::effect::canonical_did_string(m) == sender);
    let tiering = &channel.tiering;
    if !adds_self || !tiering.takes_self_join() {
        return false;
    }
    match source {
        // A client of this server, over its connection or the REST member
        // route: both are admitted here, so its role here decides.
        IngestSource::LocalClient { .. } | IngestSource::AdminEndpoint => tiering
            .join
            .is_some_and(|join| ctx.admission.server_role(&sender).may_join(join)),
        IngestSource::Relayed { .. } => {
            tiering.tier == StoredTier::Tier(Tier::Shared)
                && tiering.join_servers == Some(JoinServers::Granted)
        }
        _ => false,
    }
}

/// The channel a block belongs to — the ONE rule shared by the write gate,
/// the persisted `blocks.channel_id` column, fanout and the effect layer.
/// `None` when the block names no channel at all.
///
/// - A `channel-create` is its channel: the id is `block_cid`, its own CID.
/// - Any other kind names the channel it acts on by metadata `channel_id`
///   (the canonical CID text) when present, else by metadata `channel` (the
///   slug), which is looked up among this server's channels.
/// - A block carrying both must have them agree: a `channel` slug naming
///   any other channel (or none) leaves the id unresolved, so the block is
///   refused as naming an unknown channel. Otherwise a reader going by the
///   slug would file the block under a channel it was never gated against.
///
/// Archived channels resolve too, so the caller can tell "retired" from "no
/// such channel".
pub fn channel_id_of(
    store: &SqliteStore,
    kind: BlockKind,
    manifest: &jig_core::BlockManifest,
    block_cid: &str,
) -> crate::persist::Result<Option<BlockChannel>> {
    if kind == BlockKind::ChannelCreate {
        return Ok(Some(BlockChannel {
            id: Some(block_cid.to_string()),
            named: channel_slug_of(kind, manifest)
                .unwrap_or(block_cid)
                .to_string(),
        }));
    }
    if let Some(id) = manifest
        .metadata
        .get(CHANNEL_ID_KEY)
        .and_then(|v| v.as_str())
    {
        let mut resolved = store
            .get_channel_by_id_including_archived(id)?
            .map(|c| c.id);
        if let Some(slug) = channel_slug_of(kind, manifest)
            && resolved.is_some()
            && store
                .get_channel_by_slug_including_archived(slug)?
                .map(|c| c.id)
                != resolved
        {
            resolved = None;
        }
        return Ok(Some(BlockChannel {
            id: resolved,
            named: id.to_string(),
        }));
    }
    if let Some(slug) = channel_slug_of(kind, manifest) {
        return Ok(Some(BlockChannel {
            id: store
                .get_channel_by_slug_including_archived(slug)?
                .map(|c| c.id),
            named: slug.to_string(),
        }));
    }
    Ok(None)
}

/// The slug a block's manifest metadata names, if any. Ingest keys channels
/// by [`channel_id_of`]; this is for callers that only have the manifest (a
/// client deciding how to decrypt, a metrics label) and for the
/// slug-uniqueness check on channel-create.
///
/// `channel-create` names the channel it creates under `slug`; every other
/// kind names the channel it acts on under `channel`. The key is chosen by
/// KIND, never by "whichever is present": when the gate read one key and the
/// store wrote another, a block could be authorized against no channel and
/// then land in a restricted one.
pub fn channel_slug_of(kind: BlockKind, manifest: &jig_core::BlockManifest) -> Option<&str> {
    manifest
        .metadata
        .get(channel_metadata_key(kind))
        .and_then(|v| v.as_str())
}

/// Keep this server's clock at or after the clock its newest record was
/// signed with: the store may have moved it past the reading ingest took
/// ([`crate::persist`]'s `sequence_on`).
fn witness_record(ctx: &IngestContext, record: Option<&crate::ingest_record::IngestRecord>) {
    if let Some(record) = record {
        ctx.hlc_clock
            .witness(record.ingest_wall_ms, record.ingest_logical);
    }
}

/// The metadata key under which a block of `kind` names its channel. See
/// [`channel_slug_of`]; exposed for callers that peek at raw metadata.
/// Whether this is the server's own write into its manifest log, which then
/// skips the kind whitelist. Refuses everything else under the reserved
/// slugs, and a `server-manifest` anywhere else or one that does not decode:
/// only the server's DID writes its log, and only its channel-create and
/// `server-manifest` blocks.
fn manifest_log_write(
    ctx: &IngestContext,
    kind: BlockKind,
    manifest: &jig_core::BlockManifest,
    sender: &jig_core::did::Did,
) -> Result<bool, IngestError> {
    use crate::server_manifest::{LOG_SLUG, METADATA_KEY, RESERVED_PREFIX, ServerManifest};
    let slug = channel_slug_of(kind, manifest);
    // Case-insensitive, so `#JIG/manifest` is reserved too.
    let reserved = slug.is_some_and(|s| s.to_ascii_lowercase().starts_with(RESERVED_PREFIX));
    if !reserved && kind != BlockKind::ServerManifest {
        return Ok(false);
    }
    let own = sender.to_did_jig_string() == ctx.server_did.to_did_jig_string();
    // Who may create a channel under `#jig/` is the slug grammar's rule
    // (`check_new_slug`); here only the log's own create skips the kind
    // whitelist.
    if kind == BlockKind::ChannelCreate {
        return Ok(own && slug == Some(LOG_SLUG));
    }
    let refuse = |reason: &str| {
        Err(IngestError::ManifestLog {
            reason: reason.to_string(),
        })
    };
    if !own {
        return refuse("only this server writes its manifest log and its reserved channels");
    }
    if slug != Some(LOG_SLUG) {
        return refuse(
            "a server-manifest goes only into the manifest log, which is the only reserved channel",
        );
    }
    match kind {
        BlockKind::ServerManifest => {
            use base64::Engine as _;
            let decoded = manifest
                .metadata
                .get(METADATA_KEY)
                .and_then(|v| v.as_str())
                .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok());
            if let Err(e) = crate::server_manifest::declared_ruleset(&manifest.metadata) {
                return refuse(&e);
            }
            match decoded.map(|bytes: Vec<u8>| ServerManifest::decode(&bytes)) {
                Some(Ok(_)) => Ok(true),
                Some(Err(e)) => refuse(&format!("the server-manifest does not decode: {e}")),
                None => refuse("a server-manifest carries its document"),
            }
        }
        _ => refuse("the manifest log takes only server-manifest blocks"),
    }
}

pub fn channel_metadata_key(kind: BlockKind) -> &'static str {
    match kind {
        BlockKind::ChannelCreate => "slug",
        _ => "channel",
    }
}

/// Whether a block of `kind` arriving from `source` must name a channel that
/// already exists on this server.
///
/// Locally-submitted `text-render` is the case that matters: before this check,
/// a mistyped slug persisted an orphan block and handed the sender a CID, so a
/// typo was indistinguishable from a delivered message.
///
/// A federated `text-render` is NOT exempt either: with no channel row there
/// is no membership or ownership to gate it against, so it used to be stored
/// as an orphan. A channel reaches a peer through its relayed `channel-create`,
/// which gives the peer a row first; anything else fails closed. The source no
/// longer changes the answer.
///
/// Bridges are deliberately NOT exempt. The email bridge awaits
/// `ensure_dm_channel` (a real channel-create through this same pipeline) before
/// it submits a `text-render`, so an unknown channel from a bridge means the
/// ensure step silently failed — worth surfacing loudly rather than writing an
/// orphan block nobody will ever read.
///
/// `channel-create` names the channel it is creating, so it is exempt. The
/// membership and lifecycle kinds are NOT: they used to resolve the channel
/// inside `apply_effect` and surface a miss as an untyped 500, and the admin
/// archive route compensated with its own store lookup ahead of `ingest` —
/// which made that route an oracle for channel existence and ownership to
/// callers who had proved nothing. The typed 404 here is what lets every
/// surface answer only after the signature and admission have passed.
fn requires_existing_channel(kind: BlockKind, _source: &IngestSource) -> bool {
    matches!(
        kind,
        BlockKind::SequencerSet
            | BlockKind::KeyLink
            | BlockKind::TextRender
            | BlockKind::MemberAdd
            | BlockKind::MemberRemove
            | BlockKind::ChannelPromote
            | BlockKind::ChannelArchive
            | BlockKind::RoleAssign
            | BlockKind::RoleUnassign
            | BlockKind::ChannelShare
            | BlockKind::ChannelUnshare
            | BlockKind::ContractAccept
            | BlockKind::ContractRefuse
            | BlockKind::ContractEnd
    )
}

/// Check a new channel's slug ([`jig_core::slug::classify_slug`]) and that
/// its creator may create that class:
/// - `User`: anyone;
/// - `Dm`: anyone here; the DM rule in [`crate::mls_gate`] then limits it to
///   one of the pair that derives the slug;
/// - `Email`: only the email bridge (`IngestSource::Bridge`), so nobody can
///   take a DID pair's mail-thread slug before the bridge does. Bridge
///   threads are local-only: the bridge creates them restricted
///   (`bridges/email/src/channel.rs`, `ensure_thread_channel`);
/// - `Server`: only this server's own DID.
pub fn check_create_slug(
    slug: &str,
    creator: &str,
    server_did: &str,
    source: &IngestSource,
) -> Result<jig_core::slug::SlugClass, IngestError> {
    use jig_core::slug::SlugClass;
    let refuse = |reason: String| IngestError::InvalidSlug {
        slug: slug.to_string(),
        reason,
    };
    let class = jig_core::slug::classify_slug(slug).map_err(|e| refuse(e.to_string()))?;
    match class {
        SlugClass::Email if !matches!(source, IngestSource::Bridge) => Err(refuse(format!(
            "`{}` is reserved for the email bridge's mail threads",
            jig_core::slug::EMAIL_PREFIX
        ))),
        SlugClass::Server if creator != server_did => Err(refuse(format!(
            "`{}` is reserved for this server's own channels",
            jig_core::slug::JIG_PREFIX
        ))),
        class => Ok(class),
    }
}

/// The metadata key a `channel-create` names its sequencer under.
pub const SEQUENCER_KEY: &str = "sequencer";

/// The metadata key a `channel-create` lists its co-owners under.
pub const CO_OWNERS_KEY: &str = "co_owners";
/// The metadata keys of a `channel-create`'s tier terms (JEP-0014).
pub mod tier_keys {
    pub const TIER: &str = "tier";
    pub const JOIN: &str = "join";
    pub const JOIN_SERVERS: &str = "join_servers";
    pub const HISTORY: &str = "history";
    pub const FROM_DM: &str = "from_dm";
    pub const SUCCESSOR_OF: &str = "successor_of";
}

/// A `channel-create`'s terms beyond slug, visibility and suite, checked:
/// the sequencer (this server's DID when absent) and the co-owners, both in
/// canonical text, and the tier terms. The co-owners are deduplicated and
/// never include the creator, who is the root owner already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelTerms {
    pub sequencer: String,
    pub co_owners: Vec<String>,
    /// The tier and its terms, or `None` for a block without `tier` that no
    /// rule maps: an `open` plaintext create from a client that predates tiers
    /// (JEP-0014 rule 1). Ingest refuses that as `UNKNOWN_TIER`; a server
    /// that stores such a channel anyway reads it by rule 21.
    pub tiering: Option<crate::persist::ChannelTiering>,
}

impl ChannelTerms {
    /// The tiering to store for a channel created by this block.
    pub fn stored_tiering(
        &self,
        slug: &str,
        visibility: &str,
        suite: &str,
    ) -> crate::persist::ChannelTiering {
        self.tiering
            .clone()
            .unwrap_or_else(|| crate::persist::ChannelTiering::legacy(slug, visibility, suite))
    }
}

/// Read and check a `channel-create`'s terms (JEP-0005 rules 5 and 6).
///
/// - `sequencer`, when present, is a `did:jig` DID and MUST be this server:
///   a server creates only channels it sequences. Absent, the channel is
///   local and this server sequences it, which keeps clients from before
///   terms working.
/// - `co_owners`, when present, is an array of `did:jig` DIDs.
pub fn channel_terms(
    manifest: &jig_core::BlockManifest,
    server_did: &str,
) -> Result<ChannelTerms, IngestError> {
    channel_terms_from(manifest, server_did, &[])
}

/// [`channel_terms`] for a server that has changed its key since the channel
/// was created: the block may name `server_did` or any of `predecessors`,
/// the DIDs a verified key-link chain leads from to `server_did` (JEP-0012:
/// a link moves the sequencer role). The terms then name `server_did`, the
/// DID that signs for the channel now.
pub fn channel_terms_from(
    manifest: &jig_core::BlockManifest,
    server_did: &str,
    predecessors: &[String],
) -> Result<ChannelTerms, IngestError> {
    let invalid = |field: &str, detail: String| IngestError::InvalidTerms {
        field: field.to_string(),
        detail,
    };
    let did = |field: &str, raw: &serde_json::Value| -> Result<String, IngestError> {
        let text = raw
            .as_str()
            .ok_or_else(|| invalid(field, format!("`{raw}` is not a DID string")))?;
        let parsed = Did::from_did_jig_string(text)
            .map_err(|e| invalid(field, format!("`{text}` is not a did:jig DID: {e}")))?;
        Ok(crate::effect::canonical_did_string(
            &parsed.to_did_jig_string(),
        ))
    };
    let mut sequencer = match manifest.metadata.get(SEQUENCER_KEY) {
        None => server_did.to_string(),
        Some(raw) => did(SEQUENCER_KEY, raw)?,
    };
    if predecessors
        .iter()
        .any(|p| crate::effect::canonical_did_string(p) == sequencer)
    {
        sequencer = server_did.to_string();
    }
    if sequencer != server_did {
        return Err(IngestError::NotSequencer {
            sequencer,
            server: server_did.to_string(),
        });
    }
    let creator = manifest
        .authors
        .first()
        .map(|a| crate::effect::canonical_did_string(&a.did.to_string()))
        .unwrap_or_default();
    let mut co_owners: Vec<String> = Vec::new();
    match manifest.metadata.get(CO_OWNERS_KEY) {
        None => {}
        Some(serde_json::Value::Array(list)) => {
            for raw in list {
                let co_owner = did(CO_OWNERS_KEY, raw)?;
                if co_owner != creator && !co_owners.contains(&co_owner) {
                    co_owners.push(co_owner);
                }
            }
        }
        Some(other) => {
            return Err(invalid(
                CO_OWNERS_KEY,
                format!("`{other}` is not an array of DIDs"),
            ));
        }
    }
    let tiering = tier_terms(manifest)?;
    Ok(ChannelTerms {
        sequencer,
        co_owners,
        tiering,
    })
}

/// For test fixtures that predate tiers: an `open` plaintext `channel-create`
/// without `tier` gets `tier: public`, as every client that knows tiers sends
/// it. Encrypted creates are left alone: the server maps those by rule 1, and
/// the fixtures exercise that.
#[cfg(test)]
pub(crate) fn tier_as_a_current_client_would(
    kind: BlockKind,
    metadata: &mut std::collections::BTreeMap<String, serde_json::Value>,
) {
    let plaintext = metadata
        .get(crate::mls_gate::keys::SUITE)
        .is_none_or(|s| s.as_str() == Some("none"));
    let open = metadata
        .get("visibility")
        .is_none_or(|v| v.as_str() == Some("open"));
    if kind == BlockKind::ChannelCreate
        && plaintext
        && open
        && !metadata.contains_key(tier_keys::TIER)
    {
        metadata.insert(
            tier_keys::TIER.to_string(),
            serde_json::json!(jig_core::tier::Tier::Public.as_str()),
        );
    }
}

/// Check the channels a `channel-create` links to (JEP-0014 rules 19 and 23),
/// which [`tier_terms`] reads but cannot see:
///
/// - `from_dm` names a 1:1 on this server that the creator is in;
/// - `successor_of` names a frozen channel the creator is a root owner of,
///   and the successor is encrypted ("an encrypted successor"; nothing turns
///   a channel's conversation `public`, rule 4).
pub fn check_linked_channels(
    store: &crate::persist::SqliteStore,
    tiering: &crate::persist::ChannelTiering,
    creator: &str,
) -> Result<(), IngestError> {
    let invalid = |field: &str, detail: String| IngestError::InvalidTerms {
        field: field.to_string(),
        detail,
    };
    if let Some(id) = &tiering.from_dm {
        let dm = store
            .get_channel_by_id(id)?
            .filter(|c| {
                jig_core::slug::reserved_class(&c.slug) == Some(jig_core::slug::SlugClass::Dm)
            })
            // A legacy `#dm/` channel of three or more is a group, not a 1:1.
            .filter(|c| store.list_members(&c.id).is_ok_and(|m| m.len() <= 2))
            .ok_or_else(|| {
                invalid(
                    tier_keys::FROM_DM,
                    format!("`{id}` is no 1:1 on this server"),
                )
            })?;
        if !store.is_member_by_id(&dm.id, creator)? {
            return Err(invalid(
                tier_keys::FROM_DM,
                format!("the creator is not in the 1:1 `{id}`"),
            ));
        }
    }
    if let Some(id) = &tiering.successor_of {
        // An owner may archive the frozen channel first; it still has a
        // successor.
        let old = store
            .get_channel_by_id_including_archived(id)?
            .ok_or_else(|| {
                invalid(
                    tier_keys::SUCCESSOR_OF,
                    format!("`{id}` is no channel on this server"),
                )
            })?;
        if !old.tiering.tier.is_frozen() {
            return Err(invalid(
                tier_keys::SUCCESSOR_OF,
                format!(
                    "`{}` is not frozen; only a frozen channel has a successor",
                    old.slug
                ),
            ));
        }
        if !crate::roles::rights_at_channel(store, &old, creator, crate::roles::NEXT)?.owner {
            return Err(invalid(
                tier_keys::SUCCESSOR_OF,
                format!("only an owner of `{}` creates its successor", old.slug),
            ));
        }
        if !tiering
            .tier
            .tier()
            .is_some_and(jig_core::tier::Tier::is_encrypted)
        {
            return Err(invalid(
                tier_keys::SUCCESSOR_OF,
                "a frozen channel's successor is encrypted".to_string(),
            ));
        }
    }
    Ok(())
}

/// Read and check a `channel-create`'s tier terms (JEP-0014 rules 1, 3, 12,
/// 13, 17, 19 and 23).
///
/// - `tier`, when present, names one of the four tiers; anything else is
///   `UNKNOWN_TIER`. Its suite must fit it (`TIER_SUITE_MISMATCH`), and so
///   must `visibility` when the block carries one: `private` is
///   `restricted`, every other tier `open`.
/// - Without `tier`, a block from a client that predates tiers is mapped as
///   rule 1 says: `restricted` `mls` is `private`, `open` `mls` is `server`
///   with `join = guest`. An `open` plaintext one maps to nothing (`None`).
/// - `join` belongs to `server` and `shared` (default `member`),
///   `join_servers` to `shared` (default `owner`). `history` defaults to
///   `none`. `from_dm` and `successor_of` are channel ids.
pub fn tier_terms(
    manifest: &jig_core::BlockManifest,
) -> Result<Option<crate::persist::ChannelTiering>, IngestError> {
    use jig_core::tier::{HistoryPolicy, JoinRole, JoinServers, Tier};
    let invalid = |field: &str, detail: String| IngestError::InvalidTerms {
        field: field.to_string(),
        detail,
    };
    let text = |key: &'static str| -> Result<Option<&str>, IngestError> {
        match manifest.metadata.get(key) {
            None => Ok(None),
            Some(serde_json::Value::String(s)) => Ok(Some(s.as_str())),
            Some(other) => Err(invalid(key, format!("`{other}` is not a string"))),
        }
    };
    // A suite this build does not know is the suite gate's to refuse, with
    // its own code; the tier checks below only judge suites it does know.
    let suite = crate::mls_gate::requested_suite(manifest).ok();
    let visibility = text("visibility")?;

    let Some(raw_tier) = manifest.metadata.get(tier_keys::TIER) else {
        // No tier terms without a tier: they would mean nothing to the old
        // client that sent the block, and guessing a tier for them is what
        // `UNKNOWN_TIER` exists to refuse.
        for key in [
            tier_keys::JOIN,
            tier_keys::JOIN_SERVERS,
            tier_keys::HISTORY,
            tier_keys::FROM_DM,
            tier_keys::SUCCESSOR_OF,
        ] {
            if manifest.metadata.contains_key(key) {
                return Err(invalid(
                    key,
                    "is a tier term, and the block names no `tier`".into(),
                ));
            }
        }
        if suite != Some(jig_core::EncryptionSuite::Mls) {
            return Ok(None);
        }
        let tier = if crate::visibility::is_open(visibility.unwrap_or("open")) {
            Tier::Server
        } else {
            Tier::Private
        };
        let mut tiering = crate::persist::ChannelTiering::of(tier);
        if tier == Tier::Server {
            tiering.join = Some(JoinRole::Guest);
        }
        return Ok(Some(tiering));
    };
    let tier = raw_tier
        .as_str()
        .and_then(|s| s.parse::<Tier>().ok())
        .ok_or_else(|| IngestError::UnknownTier {
            tier: raw_tier
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| raw_tier.to_string()),
        })?;
    if let Some(suite) = suite
        && !tier.admits_suite(suite)
    {
        return Err(IngestError::TierSuiteMismatch {
            tier: tier.as_str(),
            suite: suite.as_str().to_string(),
        });
    }
    if let Some(visibility) = visibility
        && visibility != tier.legacy_visibility()
    {
        return Err(invalid(
            "visibility",
            format!(
                "a `{tier}` channel is `{}` to clients that predate tiers, not `{visibility}`",
                tier.legacy_visibility()
            ),
        ));
    }
    let mut tiering = crate::persist::ChannelTiering::of(tier);
    if let Some(join) = text(tier_keys::JOIN)? {
        if !tier.takes_join() {
            return Err(invalid(
                tier_keys::JOIN,
                format!("a `{tier}` channel has no `join` role"),
            ));
        }
        tiering.join = Some(
            join.parse::<JoinRole>()
                .map_err(|e| invalid(tier_keys::JOIN, e.to_string()))?,
        );
    }
    if let Some(rule) = text(tier_keys::JOIN_SERVERS)? {
        if !tier.takes_join_servers() {
            return Err(invalid(
                tier_keys::JOIN_SERVERS,
                format!("only a `shared` channel has `join_servers`, not a `{tier}` one"),
            ));
        }
        tiering.join_servers = Some(
            rule.parse::<JoinServers>()
                .map_err(|e| invalid(tier_keys::JOIN_SERVERS, e.to_string()))?,
        );
    }
    if let Some(history) = text(tier_keys::HISTORY)? {
        let history = history
            .parse::<HistoryPolicy>()
            .map_err(|e| invalid(tier_keys::HISTORY, e.to_string()))?;
        if !tier.is_encrypted() && history != HistoryPolicy::None {
            return Err(invalid(
                tier_keys::HISTORY,
                "a `public` channel's history is readable already; it re-shares none".into(),
            ));
        }
        tiering.history = history;
    }
    for (key, slot) in [
        (tier_keys::FROM_DM, &mut tiering.from_dm),
        (tier_keys::SUCCESSOR_OF, &mut tiering.successor_of),
    ] {
        if let Some(id) = text(key)? {
            // Stored as given and looked up by id for the channel's life, so
            // only a canonical channel id will ever resolve.
            if !jig_core::canonical_cid::is_canonical_text(id) {
                return Err(invalid(
                    key,
                    format!("`{id}` is not a channel id; it names a channel by its canonical CID"),
                ));
            }
            *slot = Some(id.to_string());
        }
    }
    if tiering.from_dm.is_some() && tier != Tier::Private {
        return Err(invalid(
            tier_keys::FROM_DM,
            format!("a group grown from a 1:1 is `private`, not `{tier}`"),
        ));
    }
    Ok(Some(tiering))
}

/// The membership change a commit-carrying block makes — what
/// `apply_effect` would do for it, as data, so it can share the commit's
/// transaction.
fn membership_change(
    kind: BlockKind,
    manifest: &jig_core::BlockManifest,
    channel: Option<&crate::persist::StoredChannel>,
    block_cid: &str,
) -> crate::persist::MembershipChange {
    use crate::persist::{MembershipChange, StoredMembership};
    if kind == BlockKind::KeyLink {
        return match channel
            .and_then(|c| crate::roles::key_link_of(manifest, &c.id).map(|l| (c, l)))
        {
            Some((channel, (old, new))) => MembershipChange::Move {
                channel_id: channel.id.clone(),
                old,
                new,
            },
            None => MembershipChange::None,
        };
    }
    let (Some(channel), Some(member)) = (
        channel,
        manifest.metadata.get("member_did").and_then(|v| v.as_str()),
    ) else {
        return MembershipChange::None;
    };
    let member_did = crate::effect::canonical_did_string(member);
    match kind {
        BlockKind::MemberAdd => MembershipChange::Upsert(StoredMembership {
            channel_id: channel.id.clone(),
            member_did,
            role: "member".to_string(),
            joined_at: chrono::Utc::now().timestamp(),
            source_block_cid: block_cid.to_string(),
        }),
        BlockKind::MemberRemove => MembershipChange::Remove {
            channel_id: channel.id.clone(),
            member_did,
        },
        _ => MembershipChange::None,
    }
}

/// Map a suite-gate refusal onto the typed ingest error every surface
/// classifies.
/// The ingest error a suite-gate refusal answers with. Public so the
/// suite conformance vectors check the same codes live traffic gets.
pub fn suite_refusal(refusal: crate::mls_gate::SuiteRefusal, slug: &str) -> IngestError {
    use crate::mls_gate::SuiteRefusal;
    match refusal {
        SuiteRefusal::UnknownSuite(suite) => IngestError::UnknownSuite { suite },
        SuiteRefusal::Mismatch {
            slug,
            channel,
            block,
        } => IngestError::SuiteMismatch {
            slug,
            channel,
            block,
        },
        SuiteRefusal::Plaintext { slug, suite } => IngestError::SuiteMismatch {
            slug,
            channel: suite.to_string(),
            block: "plaintext body".to_string(),
        },
        SuiteRefusal::Missing { field } => IngestError::MissingMetadata {
            kind: "encrypted-channel block".to_string(),
            field: field.to_string(),
        },
        SuiteRefusal::Mls(jig_mls::MlsError::StaleEpoch { current, got }) => {
            IngestError::StaleEpoch {
                slug: slug.to_string(),
                current,
                got,
            }
        }
        SuiteRefusal::Mls(e) => IngestError::MlsRejected {
            detail: e.to_string(),
        },
        SuiteRefusal::RestrictedNeedsMls { slug } => IngestError::RestrictedRequiresMls { slug },
        SuiteRefusal::PlaintextRestricted { slug } => IngestError::ChannelFrozen { slug },
    }
}

// ---- Bundle / manifest helpers --------------------------------------------

/// Parse the manifest from raw bytes. The manifest_bytes field of BlockBundle
/// is the canonical JSON serialisation of BlockManifest.
pub(crate) fn parse_manifest(
    manifest_bytes: &[u8],
) -> Result<jig_core::BlockManifest, IngestError> {
    let manifest: jig_core::BlockManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| IngestError::BundleMalformed(format!("manifest parse: {e}")))?;
    manifest.check_gates()?;
    Ok(manifest)
}

/// Refuse a bundle whose canonical bytes would be past
/// [`jig_core::bundle::MAX_BUNDLE_BYTES`], counted without building them.
pub(crate) fn check_bundle_size(
    manifest_bytes: &[u8],
    code_bytes: &[u8],
) -> Result<(), IngestError> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, &(manifest_bytes, code_bytes))
        .map_err(|e| IngestError::BundleMalformed(e.to_string()))?;
    let max = jig_core::bundle::MAX_BUNDLE_BYTES;
    if count.0 > max {
        return Err(IngestError::BundleTooLarge { len: count.0, max });
    }
    Ok(())
}

/// Canonical bytes over which signatures and CIDs are computed.
///
/// Serialise (manifest_bytes, code_bytes) as a JSON tuple — the same
/// representation used by the test bundle builder so signatures produced
/// in tests match what ingest verifies.
pub(crate) fn bundle_canonical_bytes(
    manifest_bytes: &[u8],
    code_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let payload = (manifest_bytes, code_bytes);
    serde_json::to_vec(&payload).map_err(|e| e.to_string())
}

/// The manifest's DID fields that this pipeline reads, by the name an error
/// reports them under: `member_did` (member-add), `member` (role-assign and
/// role-unassign) and `ns_did`.
const MANIFEST_DID_FIELDS: &[&str] = &["member_did", crate::roles::MEMBER_KEY, "ns_did"];

/// Refuse a manifest carrying a key-derived DID in any spelling but the key's
/// own. Legacy, non-key-derived DIDs (`did:jig:alice`) are opaque labels and
/// are left to the steps that read them.
pub(crate) fn check_manifest_dids(manifest: &jig_core::BlockManifest) -> Result<(), IngestError> {
    let respelled = |did: &str| {
        matches!(
            Did::from_str_unchecked(did).as_bytes(),
            Err(jig_core::did::DidError::NotLowercase)
        )
    };
    if let Some(author) = manifest.authors.iter().find(|a| respelled(&a.did)) {
        return Err(IngestError::NonCanonicalDid {
            field: format!("authors[].did `{}`", author.did),
        });
    }
    for field in MANIFEST_DID_FIELDS {
        if let Some(did) = manifest.metadata.get(*field).and_then(|v| v.as_str())
            && respelled(did)
        {
            return Err(IngestError::NonCanonicalDid {
                field: (*field).to_string(),
            });
        }
    }
    // Signed too, and stored as the tie-break between equal clocks.
    if let Some(hlc) = &manifest.hlc_ts
        && respelled(hlc.server_did.as_str())
    {
        return Err(IngestError::NonCanonicalDid {
            field: "hlc_ts.server_did".to_string(),
        });
    }
    Ok(())
}

/// Verify the sender's ed25519 signature over the bundle's canonical bytes.
///
/// The signer is the first author in the manifest. If the DID is not in
/// canonical `did:jig:z<base32>` form (e.g. a legacy test DID), decoding
/// fails and we return `InvalidSignature` — no opaque-label fallback,
/// because the ingest pipeline must never accept an unverifiable signature.
/// Verify the author's signature and return the author's DID. Its spelling
/// is canonical: [`check_manifest_dids`] refused any other.
pub(crate) fn verify_sig(
    manifest_bytes: &[u8],
    code_bytes: &[u8],
    manifest: &jig_core::BlockManifest,
    sig: &[u8],
) -> Result<Did, IngestError> {
    let sender_did = manifest
        .authors
        .first()
        .map(|a| a.did.clone())
        .unwrap_or_default();

    let pubkey_bytes = sender_did
        .as_bytes()
        .map_err(|_| IngestError::InvalidSignature)?;
    let pubkey =
        VerifyingKey::from_bytes(&pubkey_bytes).map_err(|_| IngestError::InvalidSignature)?;
    let signature = Signature::from_slice(sig).map_err(|_| IngestError::InvalidSignature)?;
    let canonical = bundle_canonical_bytes(manifest_bytes, code_bytes)
        .map_err(|_| IngestError::InvalidSignature)?;
    pubkey
        .verify(&canonical, &signature)
        .map_err(|_| IngestError::InvalidSignature)?;
    Ok(Did::from_ed25519_pubkey(&pubkey_bytes))
}

/// The text-render input for a block, checked before the block lands: the body is required, and
/// so is an executor.
///
/// Only `body_raw` reaches `render_hash`; the rest is passed so the guest has the block's context.
/// The ingest clock and the channel CID in the invocation come from the block's ingest record, at
/// render time ([`render_after_landing`]).
fn text_render_input(
    ctx: &IngestContext,
    manifest: &jig_core::BlockManifest,
    kind_str: &str,
) -> Result<text_block::Input, IngestError> {
    if ctx.executor.is_none() {
        return Err(IngestError::NoExecutor {
            kind: kind_str.to_string(),
        });
    }
    crate::executor::text_input(manifest).ok_or_else(|| IngestError::MissingMetadata {
        kind: kind_str.to_string(),
        field: "body".to_string(),
    })
}

/// Render a landed `text-render` block and build its signed v0.3 receipt.
///
/// The `jig:block` invocation names the block's ingest record: its sequence, its clock and its
/// channel. A client re-executing the block rebuilds the same invocation from the same record, so
/// the receipt's invocation hash is one it can check. That record exists only once the block has
/// landed, which is why rendering happens after landing and not before (JEP-0006).
///
/// A block with no record here (a relayed post for a channel another server sequences) gets an
/// `accepted` receipt: without the record there is no invocation a client could rebuild.
///
/// Every run outcome gets an `exec` receipt, including a guest error, a trap and an incomplete
/// run; only a successful render has a `render_hash`.
async fn render_after_landing(
    ctx: &IngestContext,
    input: text_block::Input,
    block_cid: &str,
    record: Option<crate::ingest_record::IngestRecord>,
) -> Result<StoredReceipt, IngestError> {
    let record = match record {
        Some(record) => Some(record),
        None => ctx.store.get_ingest_record(block_cid)?,
    };
    let Some(record) = record else {
        let bytes = crate::receipts::accepted(block_cid, &ctx.server_key)
            .map_err(|e| anyhow::anyhow!("signing the accepted receipt: {e}"))?;
        return Ok(stored_receipt(ctx, block_cid, bytes, None));
    };
    let executor = ctx
        .executor
        .as_ref()
        .ok_or_else(|| IngestError::NoExecutor {
            kind: BlockKind::TextRender.as_str().to_string(),
        })?;
    exec_receipt(ctx, executor, input, block_cid, record).await
}

/// The signed `exec` receipt for rendering `input` against its ingest `record`.
#[cfg(feature = "executor")]
async fn exec_receipt(
    ctx: &IngestContext,
    executor: &Arc<crate::executor::BlockExecutor>,
    input: text_block::Input,
    block_cid: &str,
    record: crate::ingest_record::IngestRecord,
) -> Result<StoredReceipt, IngestError> {
    let invocation = crate::executor::text_render_invocation(&input, block_cid, &record);

    let run = run_text_render(executor, invocation).await?;

    let render_hash = run.text_output().ok().map(|o| o.render_hash);
    let receipt = run.receipt(
        crate::receipts::block_cid(block_cid)
            .map_err(|e| anyhow::anyhow!("block CID for the receipt: {e}"))?,
        crate::receipts::executor(&ctx.server_key),
        crate::receipts::now_ms(),
    );
    let bytes = crate::receipts::sign(receipt, &ctx.server_key)
        .map_err(|e| anyhow::anyhow!("signing the exec receipt: {e}"))?;
    Ok(stored_receipt(ctx, block_cid, bytes, render_hash))
}

/// Built without the `executor` feature, no `BlockExecutor` exists, so this is never reached.
#[cfg(not(feature = "executor"))]
async fn exec_receipt(
    _ctx: &IngestContext,
    executor: &Arc<crate::executor::BlockExecutor>,
    _input: text_block::Input,
    _block_cid: &str,
    _record: crate::ingest_record::IngestRecord,
) -> Result<StoredReceipt, IngestError> {
    match **executor {}
}

/// Why a render did not produce a usable result.
///
/// jig-pipeline's own copy of the runtime's `IncompleteReason`, so that [`IngestError`] exists
/// in builds without the `executor` feature (the nameserver links no wasmtime).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderCause {
    /// The wall-clock deadline passed. This host was too slow or too loaded this time; the
    /// same block may well render on a retry.
    DeadlineExceeded,
    /// The block needs more fuel than this server allows. It does every time.
    FuelExhausted,
    /// The block needs more stack than this server allows. It does every time.
    StackExhausted,
    /// The host failed: the engine reported a fault, the render task died, or the executor
    /// refused. Nothing about the block says whether a retry helps.
    HostFault,
}

impl RenderCause {
    /// Whether the block itself exceeds this server's limits, so that resending it unchanged
    /// cannot succeed.
    pub fn is_too_expensive(self) -> bool {
        matches!(
            self,
            RenderCause::FuelExhausted | RenderCause::StackExhausted
        )
    }
}

#[cfg(feature = "executor")]
impl From<&jig_runtime::component::IncompleteReason> for RenderCause {
    fn from(reason: &jig_runtime::component::IncompleteReason) -> Self {
        use jig_runtime::component::IncompleteReason;
        match reason {
            IncompleteReason::DeadlineExceeded => RenderCause::DeadlineExceeded,
            IncompleteReason::FuelExhausted => RenderCause::FuelExhausted,
            IncompleteReason::StackExhausted => RenderCause::StackExhausted,
            IncompleteReason::HostFault(_) => RenderCause::HostFault,
        }
    }
}

/// The receipt of a landed `text-render` block, whatever happens while rendering it.
///
/// Once the block and its record have landed, ingest must not report it as refused: it is in the
/// channel's chain and history serves it. So a failure here (the render task dying, a store
/// error reading the record, a signing error) is logged and the block gets an `accepted` receipt
/// instead of an `exec` one. If even that cannot be signed, the receipt is left unwritten: readers
/// see the block as pending, and the boot backfill tries again.
async fn receipt_after_landing(
    ctx: &IngestContext,
    input: text_block::Input,
    block_cid: &str,
    record: Option<crate::ingest_record::IngestRecord>,
) -> StoredReceipt {
    #[cfg(test)]
    let rendered = if FAIL_AFTER_LANDING.with(|f| f.replace(false)) {
        Err(IngestError::RenderFailed {
            kind: "text-render".into(),
            cause: RenderCause::HostFault,
            detail: "injected by a test".into(),
        })
    } else {
        render_after_landing(ctx, input, block_cid, record).await
    };
    #[cfg(not(test))]
    let rendered = render_after_landing(ctx, input, block_cid, record).await;
    match rendered {
        Ok(receipt) => receipt,
        Err(e) => {
            tracing::warn!(block_cid, error = %e, "rendering a landed block failed; writing an accepted receipt");
            fallback_receipt(ctx, block_cid)
        }
    }
}

/// An `accepted` receipt for a landed block that could not be rendered. Empty bytes if it cannot
/// be signed; [`SqliteStore::insert_receipt_once`] callers skip those.
fn fallback_receipt(ctx: &IngestContext, block_cid: &str) -> StoredReceipt {
    match crate::receipts::accepted(block_cid, &ctx.server_key) {
        Ok(bytes) => stored_receipt(ctx, block_cid, bytes, None),
        Err(e) => {
            tracing::error!(block_cid, error = %e, "signing an accepted receipt failed; the block stays pending");
            stored_receipt(ctx, block_cid, Vec::new(), None)
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Makes the next render after landing fail, so a test can check ingest still reports the
    /// landed block as accepted.
    static FAIL_AFTER_LANDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run text-render once, off the async worker.
///
/// `render` parks on a condvar for a concurrency slot and then runs the guest on the same thread.
/// Execution is bounded by the epoch deadline; the slot wait is not, so running it inline could
/// park enough workers to stall the tasks that would free slots.
#[cfg(feature = "executor")]
async fn run_text_render(
    executor: &Arc<crate::executor::BlockExecutor>,
    invocation: jig_runtime::component::Invocation,
) -> Result<crate::executor::ExecRun, IngestError> {
    let executor = Arc::clone(executor);
    let kind = BlockKind::TextRender.as_str().to_string();
    tokio::task::spawn_blocking(move || executor.render(&invocation))
        .await
        // A join error points at the host (a panic, a pool shut down), not the block.
        .map_err(|e| IngestError::RenderFailed {
            kind: kind.clone(),
            cause: RenderCause::HostFault,
            detail: format!("render task did not complete: {e}"),
        })?
        .map_err(|e| IngestError::RenderFailed {
            kind,
            cause: RenderCause::HostFault,
            detail: e.to_string(),
        })
}

/// Refuse, before it lands, a `text-render` block whose render runs out of fuel, stack or time,
/// or faults the host.
///
/// An `incomplete` run asserts nothing about the block (JEP-0006), and nothing requires storing
/// it. Storing it would let one post that exhausts the limits be fanned out and, in step 7,
/// re-executed by every recipient. The receipt's run needs the block's ingest record, which
/// exists only after landing, and a landed block cannot be unlanded (its record is in the
/// channel's hash chain). So this check runs first, on the invocation without the record
/// (sequence 0, the block's own clock); the receipt's run follows after landing.
///
/// Fuel and stack use do not depend on the record's values for a renderer that does not branch on
/// them, which includes text-block. A deadline can still pass on the second run under load; that
/// block lands with an `incomplete` receipt, which is never compared.
async fn check_text_render(
    ctx: &IngestContext,
    input: &text_block::Input,
    block_cid: &str,
) -> Result<(), IngestError> {
    let executor = ctx
        .executor
        .as_ref()
        .ok_or_else(|| IngestError::NoExecutor {
            kind: BlockKind::TextRender.as_str().to_string(),
        })?;
    check_render_complete(executor, input, block_cid).await
}

#[cfg(feature = "executor")]
async fn check_render_complete(
    executor: &Arc<crate::executor::BlockExecutor>,
    input: &text_block::Input,
    block_cid: &str,
) -> Result<(), IngestError> {
    let run = run_text_render(
        executor,
        crate::executor::text_invocation(input, block_cid.to_string(), 0),
    )
    .await?;
    if let jig_runtime::component::RunOutcome::Incomplete(reason) = &run.outcome {
        return Err(IngestError::RenderFailed {
            kind: BlockKind::TextRender.as_str().to_string(),
            cause: RenderCause::from(reason),
            detail: format!("the render is incomplete: {}", reason.as_str()),
        });
    }
    Ok(())
}

/// Built without the `executor` feature, no `BlockExecutor` exists, so this is never reached.
#[cfg(not(feature = "executor"))]
async fn check_render_complete(
    executor: &Arc<crate::executor::BlockExecutor>,
    _input: &text_block::Input,
    _block_cid: &str,
) -> Result<(), IngestError> {
    match **executor {}
}

fn stored_receipt(
    ctx: &IngestContext,
    block_cid: &str,
    receipt_bytes: Vec<u8>,
    render_hash: Option<String>,
) -> StoredReceipt {
    StoredReceipt {
        cid: format!("r_{}", &block_cid[..16.min(block_cid.len())]),
        block_cid: block_cid.to_string(),
        server_id: ctx.server_did.to_string(),
        receipt_bytes,
        render_hash,
        produced_at: chrono::Utc::now().timestamp(),
    }
}

/// Write the receipt of every `text-render` block that landed without one: the server stopped
/// between landing a block and writing its receipt. Run at boot, before serving.
///
/// Rendering is deterministic, so a backfilled receipt states what the straight-through one would
/// have. Writing is idempotent, so running this twice, or alongside ingest, stores one receipt per
/// block. Returns how many receipts it wrote.
pub async fn backfill_render_receipts(ctx: &IngestContext) -> Result<usize, IngestError> {
    let kind = BlockKind::TextRender.as_str();
    let mut written = 0;
    let mut fell_back = 0;
    for block in ctx
        .store
        .blocks_missing_receipt(kind, &ctx.server_did.to_string())?
    {
        // One block that cannot be rendered (a damaged bundle, a missing body) gets an
        // `accepted` receipt and is logged, so it neither stops the blocks after it nor comes
        // back on every boot.
        let receipt = match backfill_input(ctx, &block, kind) {
            Ok(input) => match render_after_landing(ctx, input, &block.cid, None).await {
                Ok(receipt) => receipt,
                Err(e) => {
                    tracing::warn!(block_cid = %block.cid, error = %e, "backfill render failed");
                    fell_back += 1;
                    fallback_receipt(ctx, &block.cid)
                }
            },
            Err(e) => {
                tracing::warn!(block_cid = %block.cid, error = %e, "stored block cannot be rendered");
                fell_back += 1;
                fallback_receipt(ctx, &block.cid)
            }
        };
        if !receipt.receipt_bytes.is_empty() && ctx.store.insert_receipt_once(&receipt)? {
            written += 1;
        }
    }
    if fell_back > 0 {
        tracing::warn!(
            fell_back,
            "backfill wrote accepted receipts for blocks it could not render"
        );
    }
    Ok(written)
}

fn backfill_input(
    ctx: &IngestContext,
    block: &StoredBlock,
    kind: &str,
) -> Result<text_block::Input, IngestError> {
    let (manifest_bytes, _code): (Vec<u8>, Vec<u8>) =
        serde_json::from_slice(&block.bundle_bytes)
            .map_err(|e| IngestError::BundleMalformed(format!("stored bundle: {e}")))?;
    text_render_input(ctx, &parse_manifest(&manifest_bytes)?, kind)
}

// ---- Tests ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use jig_core::{Author, BlockKind, BlockManifest};
    use semver::Version;

    /// Generate a random SigningKey without requiring the rand_core feature
    /// on ed25519-dalek. We generate 32 raw bytes via rand and pass them to
    /// `SigningKey::from_bytes`.
    fn random_signing_key() -> SigningKey {
        let secret: [u8; 32] = rand::random();
        SigningKey::from_bytes(&secret)
    }

    fn test_ctx() -> IngestContext {
        test_ctx_allowing(&["text-render"])
    }

    /// Every key-derived DID a manifest carries, signed, is in its one
    /// spelling: a role-assign's `member` and the clock's `server_did` too.
    #[test]
    fn a_recased_member_or_clock_server_did_is_refused() {
        let key = random_signing_key();
        let did = Did::from_ed25519_pubkey(key.verifying_key().as_bytes());
        let recased = did
            .to_did_jig_string()
            .to_uppercase()
            .replacen("DID:JIG:Z", "did:jig:z", 1);
        let manifest = || {
            BlockManifest::builder()
                .version(Version::new(0, 1, 0))
                .author(Author {
                    did: did.clone(),
                    public_key: None,
                    roles: vec![],
                })
                .build()
                .unwrap()
                .with_kind(BlockKind::RoleAssign)
        };
        let mut role = manifest();
        role.metadata
            .insert(crate::roles::MEMBER_KEY.into(), serde_json::json!(recased));
        assert!(matches!(
            check_manifest_dids(&role),
            Err(IngestError::NonCanonicalDid { ref field }) if field == "member"
        ));

        let mut clock = manifest();
        clock.hlc_ts = Some(jig_core::HlcTimestamp {
            wall_ms: 1,
            logical: 0,
            server_did: Did::from_str_unchecked(recased.clone()),
        });
        assert!(matches!(
            check_manifest_dids(&clock),
            Err(IngestError::NonCanonicalDid { ref field }) if field == "hlc_ts.server_did"
        ));

        // Canonical, and legacy labels, pass.
        let mut fine = manifest();
        fine.metadata.insert(
            crate::roles::MEMBER_KEY.into(),
            serde_json::json!(did.to_did_jig_string()),
        );
        fine.hlc_ts = Some(jig_core::HlcTimestamp {
            wall_ms: 1,
            logical: 0,
            server_did: Did::from_str_unchecked("did:jig:server-test"),
        });
        assert!(check_manifest_dids(&fine).is_ok());
    }

    /// The server key of every test context here, so a test's channel-create
    /// can name this server as its sequencer ([`name_the_test_server`]).
    fn test_server_key() -> SigningKey {
        SigningKey::from_bytes(&[0x5e; 32])
    }

    fn test_server_did() -> String {
        Did::from_ed25519_pubkey(test_server_key().verifying_key().as_bytes()).to_did_jig_string()
    }

    /// A channel-create names the server it is created on: the test server,
    /// unless the test names another, or sets `sequencer` to null to name
    /// none.
    fn name_the_test_server(
        kind: BlockKind,
        metadata: &mut std::collections::BTreeMap<String, serde_json::Value>,
    ) {
        if kind != BlockKind::ChannelCreate {
            return;
        }
        match metadata.get(SEQUENCER_KEY) {
            Some(serde_json::Value::Null) => {
                metadata.remove(SEQUENCER_KEY);
            }
            Some(_) => {}
            None => {
                metadata.insert(
                    SEQUENCER_KEY.to_string(),
                    serde_json::json!(test_server_did()),
                );
            }
        }
    }

    fn test_ctx_allowing(kinds: &[&str]) -> IngestContext {
        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let server_key = test_server_key();
        let server_did = Did::from_ed25519_pubkey(server_key.verifying_key().as_bytes());
        IngestContext {
            store: store.clone(),
            admission: Arc::new(AdmitEveryone),
            identity: Arc::new(crate::identity::TofuResolver::new(store)),
            hlc_clock: Arc::new(HlcClock::new(server_did.clone())),
            allowed_block_kinds: kinds.iter().map(|k| k.to_string()).collect(),
            server_did,
            server_key,
            fanout: Arc::new(Fanout::new()),
            server_url: "ws://127.0.0.1:7117".to_string(),
            naively_allow_unknown_handles_fallback: false,
            // Shared, so the ~16ms module compile is paid once for the whole
            // test binary rather than per test.
            executor: Some(crate::executor::BlockExecutor::shared()),
            require_remove_ends: false,
        }
    }

    /// Seed a channel row directly, standing in for a prior channel-create
    /// ingest. Returns the channel's id (its notional channel-create CID).
    fn seed_channel(ctx: &IngestContext, slug: &str) -> String {
        seed_channel_owned_by(ctx, slug, "did:jig:zSeedOwner")
    }

    fn seed_channel_owned_by(ctx: &IngestContext, slug: &str, owner_did: &str) -> String {
        let id = crate::ingest_record::label_cid(&format!("seed {slug}"));
        ctx.store
            .upsert_channel(&crate::persist::StoredChannel {
                id: id.clone(),
                slug: slug.to_string(),
                visibility: "open".into(),
                created_at: 0,
                owner_did: owner_did.into(),
                suite: "none".to_string(),
                sequencer_did: String::new(),
                co_owners: Vec::new(),
                tiering: crate::persist::ChannelTiering::current("open", "none"),
            })
            .unwrap();
        id
    }

    fn did_of(key: &SigningKey) -> String {
        Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string()
    }

    /// A body for helper-built blocks.
    ///
    /// `text-render` now REQUIRES `metadata.body` — it is what gets rendered, and
    /// ingest rejects a text-render block without it rather than hashing the
    /// empty string. Helpers therefore always set one, so tests build blocks a
    /// real client could have sent.
    const TEST_BODY: &str = "test message";

    /// Build manifest bytes, code bytes, and a valid signature for a given BlockKind.
    fn build_bundle_parts(
        signing_key: &SigningKey,
        kind: BlockKind,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        build_bundle_parts_with_meta(signing_key, kind, &[("body", TEST_BODY)])
    }

    /// Like `build_bundle_parts` but sets `metadata["channel"]` so we can test
    /// the channel_id lift. jig-pipeline can't use jig-client (dep cycle), so
    /// we set metadata directly on the manifest.
    fn build_bundle_parts_with_channel(
        signing_key: &SigningKey,
        kind: BlockKind,
        channel: &str,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        build_bundle_parts_with_meta(
            signing_key,
            kind,
            &[("channel", channel), ("body", TEST_BODY)],
        )
    }

    /// Like `build_bundle_parts` but seeds arbitrary string metadata entries —
    /// channel-create needs `slug`, member-add needs `channel` + `member_did`.
    fn build_bundle_parts_with_meta(
        signing_key: &SigningKey,
        kind: BlockKind,
        entries: &[(&str, &str)],
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let sender_did = Did::from_ed25519_pubkey(signing_key.verifying_key().as_bytes());
        let mut manifest = BlockManifest::builder()
            .version(Version::new(0, 1, 0))
            .author(Author {
                did: sender_did,
                public_key: None,
                roles: vec![],
            })
            .build()
            .unwrap()
            .with_kind(kind);
        for (k, v) in entries {
            manifest
                .metadata
                .insert((*k).to_string(), serde_json::json!(v));
        }
        tier_as_a_current_client_would(kind, &mut manifest.metadata);
        name_the_test_server(kind, &mut manifest.metadata);
        let manifest_bytes = manifest.to_canonical_bytes().unwrap();
        let code_bytes: Vec<u8> = vec![];
        let canonical = serde_json::to_vec(&(&manifest_bytes, &code_bytes)).unwrap();
        let sig = signing_key.sign(&canonical).to_bytes().to_vec();
        (manifest_bytes, code_bytes, sig)
    }

    /// Ingest from owned vecs. Uses Box::leak to satisfy BlockBundle's reference
    /// lifetimes — intentional test-only leak (bounded; one per test invocation).
    async fn do_ingest(
        ctx: &IngestContext,
        manifest_bytes: Vec<u8>,
        code_bytes: Vec<u8>,
        sig: Vec<u8>,
        source: IngestSource,
    ) -> Result<String, IngestError> {
        let manifest_static: &'static [u8] = Box::leak(manifest_bytes.into_boxed_slice());
        let code_static: &'static [u8] = Box::leak(code_bytes.into_boxed_slice());
        let bundle = BlockBundle {
            manifest_bytes: manifest_static,
            code_bytes: code_static,
            resources: vec![],
        };
        ingest(ctx, bundle, sig, source).await
    }

    /// Many writers into one channel at once: every record the server signs
    /// comes after the one before it in clock order as well as in `seq`,
    /// though each reads the clock before it takes its place in the chain.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_writers_never_sign_a_clock_that_runs_backwards() {
        let ctx = Arc::new(test_ctx());
        let channel = seed_channel(&ctx, "#busy");
        const WRITERS: usize = 8;
        const EACH: usize = 40;
        let mut tasks = Vec::new();
        for w in 0..WRITERS {
            let ctx = ctx.clone();
            tasks.push(tokio::spawn(async move {
                let key = random_signing_key();
                for i in 0..EACH {
                    let body = format!("writer {w} message {i}");
                    let (m, c, sig) = build_bundle_parts_with_meta(
                        &key,
                        BlockKind::TextRender,
                        &[("channel", "#busy"), ("body", &body)],
                    );
                    do_ingest(
                        &ctx,
                        m,
                        c,
                        sig,
                        IngestSource::LocalClient {
                            conn_id: w as u64,
                            tiers: true,
                        },
                    )
                    .await
                    .unwrap();
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let mut records = Vec::new();
        loop {
            let page = ctx
                .store
                .list_ingest_records_by_id(&channel, records.len() as u64, 200)
                .unwrap();
            if page.is_empty() {
                break;
            }
            records.extend(page);
        }
        assert_eq!(records.len(), WRITERS * EACH);
        for pair in records.windows(2) {
            assert!(pair[1].follows(&pair[0]));
            assert!(
                (pair[1].ingest_wall_ms, pair[1].ingest_logical)
                    > (pair[0].ingest_wall_ms, pair[0].ingest_logical),
                "record {} at {}/{} after record {} at {}/{}",
                pair[1].seq,
                pair[1].ingest_wall_ms,
                pair[1].ingest_logical,
                pair[0].seq,
                pair[0].ingest_wall_ms,
                pair[0].ingest_logical
            );
        }
        // The server's clock is past the last record it signed.
        let last = records.last().unwrap();
        let now = ctx.hlc_clock.current();
        assert!((now.wall_ms, now.logical) >= (last.ingest_wall_ms, last.ingest_logical));
    }

    #[tokio::test]
    async fn ingest_persists_block_and_receipt() {
        let ctx = test_ctx();
        seed_channel(&ctx, "#hello");
        let sender_key = random_signing_key();
        let (mb, cb, sig) =
            build_bundle_parts_with_channel(&sender_key, BlockKind::TextRender, "#hello");

        let block_cid = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();

        assert!(ctx.store.get_block(&block_cid).unwrap().is_some());
        let receipts = ctx.store.get_receipts_for_block(&block_cid).unwrap();
        assert_eq!(receipts.len(), 1);

        // The reversal of the v0.0.2 carve-out: a text-render block EXECUTES, so
        // its receipt carries a real render_hash. This assertion used to require
        // `is_none()` — the whole point of #5 was that it should not.
        let hash = receipts[0]
            .render_hash
            .as_deref()
            .expect("text-render must produce a render_hash; synthetic receipts are gone");

        // It must be the hash of the actual body, verified independently of the
        // guest's own claim rather than merely being non-empty.
        let expected = text_block::execute_pure(&text_block::Input {
            sender_did: String::new(),
            channel_id: String::new(),
            body_raw: TEST_BODY.to_string(),
            hlc_wall_ms: 0,
            hlc_logical: 0,
            hlc_origin: String::new(),
            client_version: String::new(),
        })
        .render_hash;
        assert_eq!(
            hash, expected,
            "render_hash must be blake3 of the canonical body text"
        );

        // Also stored as a real receipt, not a synthetic one.
        let stored = ctx.store.get_block(&block_cid).unwrap().unwrap();
        assert!(
            !stored.is_synthetic,
            "a block that executed must not be marked synthetic"
        );
    }

    fn exec_receipt(
        ctx: &IngestContext,
        block_cid: &str,
    ) -> jig_core::block_receipt::SignedReceipt {
        let stored = ctx
            .store
            .get_receipts_for_block(block_cid)
            .unwrap()
            .remove(0);
        match crate::receipts::read(&stored.receipt_bytes).expect("the receipt verifies") {
            crate::receipts::ReadReceipt::V03(r) => r,
            other => panic!("a new receipt is v0.3, got {other:?}"),
        }
    }

    async fn ingest_text(ctx: &IngestContext, body: &str) -> String {
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &random_signing_key(),
            BlockKind::TextRender,
            &[("channel", "#hello"), ("body", body)],
        );
        do_ingest(
            ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap()
    }

    /// The `exec` receipt is signed by this server and names the invocation a client rebuilds
    /// from the block's ingest record: its seq, clock and channel.
    #[tokio::test]
    async fn a_text_render_gets_an_exec_receipt_for_the_invocation_its_record_names() {
        use jig_core::block_receipt::Body;
        let ctx = test_ctx();
        seed_channel(&ctx, "#hello");
        let cid = ingest_text(&ctx, TEST_BODY).await;

        let signed = exec_receipt(&ctx, &cid);
        assert_eq!(
            signed.receipt.executor,
            crate::receipts::executor(&ctx.server_key)
        );
        let Body::Exec(exec) = &signed.receipt.body else {
            panic!("a rendered block gets an exec receipt");
        };
        assert!(matches!(
            exec.outcome,
            jig_core::block_receipt::Outcome::Ok { .. }
        ));

        let record = ctx
            .store
            .get_ingest_record(&cid)
            .unwrap()
            .expect("sequenced");
        let block = ctx.store.get_block(&cid).unwrap().unwrap();
        let (manifest_bytes, _): (Vec<u8>, Vec<u8>) =
            serde_json::from_slice(&block.bundle_bytes).unwrap();
        let input = text_render_input(
            &ctx,
            &parse_manifest(&manifest_bytes).unwrap(),
            "text-render",
        )
        .unwrap();
        let invocation = crate::executor::text_render_invocation(&input, &cid, &record);
        assert_eq!(
            exec.invocation_hash,
            jig_runtime::component::hash_bytes(&jig_runtime::component::invocation_hash(
                &invocation
            )),
            "a client rebuilding the invocation from the record must get the same hash"
        );
    }

    /// Without an ingest record there is no invocation a client could rebuild, so the block is
    /// stored with an `accepted` receipt and no render_hash.
    #[tokio::test]
    async fn a_text_render_with_no_ingest_record_gets_an_accepted_receipt() {
        let ctx = test_ctx();
        let (mb, cb, sig) = build_bundle_parts(&random_signing_key(), BlockKind::TextRender);
        let cid = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();
        assert!(ctx.store.get_ingest_record(&cid).unwrap().is_none());
        let stored = ctx.store.get_receipts_for_block(&cid).unwrap().remove(0);
        assert_eq!(stored.render_hash, None);
        assert_eq!(
            exec_receipt(&ctx, &cid).receipt.body,
            jig_core::block_receipt::Body::Accepted
        );
    }

    /// Each runtime reason maps to the cause the client is told about; only fuel and stack say
    /// the block itself is too expensive.
    #[test]
    fn each_incomplete_reason_maps_to_its_render_cause() {
        use jig_runtime::component::IncompleteReason;
        let cases = [
            (
                IncompleteReason::DeadlineExceeded,
                RenderCause::DeadlineExceeded,
                false,
            ),
            (
                IncompleteReason::FuelExhausted,
                RenderCause::FuelExhausted,
                true,
            ),
            (
                IncompleteReason::StackExhausted,
                RenderCause::StackExhausted,
                true,
            ),
            (
                IncompleteReason::HostFault("trap".to_string()),
                RenderCause::HostFault,
                false,
            ),
        ];
        for (reason, cause, too_expensive) in cases {
            assert_eq!(RenderCause::from(&reason), cause, "{reason:?}");
            assert_eq!(cause.is_too_expensive(), too_expensive, "{cause:?}");
        }
    }

    /// A render that runs out of fuel is refused before the block lands: nothing is stored,
    /// sequenced or fanned out.
    #[tokio::test]
    async fn a_text_render_that_exhausts_its_fuel_is_refused_before_landing() {
        let mut ctx = test_ctx();
        let mut config = jig_runtime::RuntimeConfig::default();
        config.limits.fuel_max = 100; // far below what a render costs
        ctx.executor = Some(Arc::new(
            crate::executor::BlockExecutor::for_tests(config).unwrap(),
        ));
        seed_channel(&ctx, "#hello");
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &random_signing_key(),
            BlockKind::TextRender,
            &[("channel", "#hello"), ("body", "too expensive")],
        );
        let err = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, IngestError::RenderFailed { cause: RenderCause::FuelExhausted, detail, .. } if detail.contains("fuel-exhausted")),
            "{err:?}"
        );
        assert!(
            ctx.store
                .list_blocks_by_channel("#hello", 10, None)
                .unwrap()
                .is_empty(),
            "the refused block must not have landed"
        );
    }

    /// A render that fails after the block has landed does not make ingest report the block as
    /// refused: it is in the chain. It gets an `accepted` receipt and is delivered.
    #[tokio::test]
    async fn a_render_failure_after_landing_still_accepts_and_delivers_the_block() {
        let ctx = test_ctx();
        let channel_id = seed_channel(&ctx, "#hello");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ctx.fanout
            .subscribe_local(
                crate::fanout::SubscriptionScope::Channel(channel_id),
                crate::fanout::SubscriberIdentity::Unchecked,
                tx,
            )
            .await;
        super::FAIL_AFTER_LANDING.with(|f| f.set(true));
        let cid = ingest_text(&ctx, "lands, then the render fails").await;

        assert!(ctx.store.get_ingest_record(&cid).unwrap().is_some());
        assert_eq!(
            exec_receipt(&ctx, &cid).receipt.body,
            jig_core::block_receipt::Body::Accepted
        );
        assert!(rx.try_recv().is_ok(), "the landed block must be delivered");
    }

    /// One stored block the backfill cannot render gets an `accepted` receipt; it does not stop
    /// the blocks after it.
    #[tokio::test]
    async fn the_backfill_skips_past_a_block_it_cannot_render() {
        let ctx = test_ctx();
        seed_channel(&ctx, "#hello");
        let bad = ingest_text(&ctx, "first").await;
        let good = ingest_text(&ctx, "second").await;
        ctx.store.delete_receipts_for_block(&bad).unwrap();
        ctx.store.delete_receipts_for_block(&good).unwrap();
        ctx.store.corrupt_bundle_for_test(&bad).unwrap();

        assert_eq!(backfill_render_receipts(&ctx).await.unwrap(), 2);
        assert_eq!(
            exec_receipt(&ctx, &bad).receipt.body,
            jig_core::block_receipt::Body::Accepted
        );
        assert!(matches!(
            exec_receipt(&ctx, &good).receipt.body,
            jig_core::block_receipt::Body::Exec(_)
        ));
    }

    /// The server stops after landing a block and before writing its receipt. At the next boot
    /// the backfill writes the receipt the straight-through path would have, and only once.
    #[tokio::test]
    async fn the_boot_backfill_writes_the_receipt_a_crash_skipped() {
        let ctx = test_ctx();
        seed_channel(&ctx, "#hello");
        let cid = ingest_text(&ctx, "written before the crash").await;
        let straight = exec_receipt(&ctx, &cid);
        let render_hash = ctx.store.get_receipts_for_block(&cid).unwrap()[0]
            .render_hash
            .clone();

        // The crash: the block and its record landed, the receipt did not.
        ctx.store.delete_receipts_for_block(&cid).unwrap();
        assert!(ctx.store.get_receipts_for_block(&cid).unwrap().is_empty());

        assert_eq!(backfill_render_receipts(&ctx).await.unwrap(), 1);
        let backfilled = exec_receipt(&ctx, &cid);
        assert_eq!(backfilled.receipt.body, straight.receipt.body);
        assert_eq!(
            ctx.store.get_receipts_for_block(&cid).unwrap()[0].render_hash,
            render_hash
        );

        // Idempotent: nothing left to write, and the receipt is not duplicated.
        assert_eq!(backfill_render_receipts(&ctx).await.unwrap(), 0);
        assert_eq!(ctx.store.get_receipts_for_block(&cid).unwrap().len(), 1);
    }

    /// Absent `metadata.body`, there is nothing to render. Ingest must say so
    /// rather than hash the empty string and report success.
    #[tokio::test]
    async fn ingest_rejects_text_render_without_a_body() {
        let ctx = test_ctx();
        seed_channel(&ctx, "#hello");
        let sender_key = random_signing_key();
        // Deliberately only a channel, no body.
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &sender_key,
            BlockKind::TextRender,
            &[("channel", "#hello")],
        );

        let err = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap_err();

        assert!(
            matches!(&err, IngestError::MissingMetadata { field, .. } if field == "body"),
            "expected MissingMetadata for `body`, got {err:?}"
        );
        assert!(
            ctx.store
                .list_blocks_by_channel("#hello", 10, None)
                .unwrap()
                .is_empty(),
            "a rejected block must not be persisted"
        );
    }

    /// A server with no executor must refuse text-render outright. The tempting
    /// alternative — fall back to a synthetic receipt — would reinstate exactly
    /// the carve-out #5 removed, while looking like success.
    #[tokio::test]
    async fn ingest_rejects_text_render_when_no_executor_is_configured() {
        let mut ctx = test_ctx();
        ctx.executor = None;
        seed_channel(&ctx, "#hello");
        let sender_key = random_signing_key();
        let (mb, cb, sig) =
            build_bundle_parts_with_channel(&sender_key, BlockKind::TextRender, "#hello");

        let err = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap_err();

        assert!(
            matches!(&err, IngestError::NoExecutor { kind } if kind == "text-render"),
            "expected NoExecutor, got {err:?}"
        );
    }

    /// Two servers rendering the same body must produce the same hash, and a
    /// different body must produce a different one. This is cross-server parity
    /// in miniature — the property H3 checks across a real federation pair, and
    /// which was previously vacuous because both sides produced `None`.
    #[tokio::test]
    async fn identical_bodies_agree_and_different_bodies_diverge() {
        async fn hash_for(body: &str) -> String {
            let ctx = test_ctx();
            seed_channel(&ctx, "#hello");
            let key = random_signing_key();
            let (mb, cb, sig) = build_bundle_parts_with_meta(
                &key,
                BlockKind::TextRender,
                &[("channel", "#hello"), ("body", body)],
            );
            let cid = do_ingest(
                &ctx,
                mb,
                cb,
                sig,
                IngestSource::LocalClient {
                    conn_id: 1,
                    tiers: true,
                },
            )
            .await
            .expect("ingest");
            ctx.store.get_receipts_for_block(&cid).unwrap()[0]
                .render_hash
                .clone()
                .expect("render_hash present")
        }

        // Distinct IngestContexts stand in for distinct servers: different server
        // DIDs, different signing keys, different stores.
        let a = hash_for("the same message").await;
        let b = hash_for("the same message").await;
        assert_eq!(a, b, "two servers must agree on the same body");

        let c = hash_for("the same message.").await;
        assert_ne!(a, c, "a one-character change must change the hash");
    }

    #[tokio::test]
    async fn ingest_rejects_disallowed_kind() {
        let ctx = test_ctx(); // allowed_block_kinds = ["text-render"]
        let sender_key = random_signing_key();
        let (mb, cb, sig) = build_bundle_parts(&sender_key, BlockKind::ChannelCreate);

        let err = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, IngestError::DisallowedBlockKind { .. }));
    }

    #[tokio::test]
    async fn ingest_rejects_bad_signature() {
        let ctx = test_ctx();
        let sender_key = random_signing_key();
        let (mb, cb, _good_sig) = build_bundle_parts(&sender_key, BlockKind::TextRender);
        let bad_sig = vec![0u8; 64];

        let err = do_ingest(
            &ctx,
            mb,
            cb,
            bad_sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, IngestError::InvalidSignature));
    }

    /// Correctly signed, but at a schema or suite this server does not speak:
    /// refused at the gate, never persisted.
    #[tokio::test]
    async fn ingest_refuses_manifests_failing_the_gates() {
        let ctx = test_ctx();
        let sender_key = random_signing_key();
        let (mb, _, _) = build_bundle_parts(&sender_key, BlockKind::TextRender);
        let base: serde_json::Value = serde_json::from_slice(&mb).unwrap();

        let mut future_schema = base.clone();
        future_schema["schema"] = "https://jig.dev/schema/block-manifest/v0.2".into();
        let mut mls = base;
        mls["privacy"] = serde_json::json!({ "encryption": "mls" });

        for (manifest, expect_schema) in [(future_schema, true), (mls, false)] {
            let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
            let code_bytes: Vec<u8> = vec![];
            let canonical = serde_json::to_vec(&(&manifest_bytes, &code_bytes)).unwrap();
            let sig = sender_key.sign(&canonical).to_bytes().to_vec();

            let err = do_ingest(
                &ctx,
                manifest_bytes,
                code_bytes,
                sig,
                IngestSource::LocalClient {
                    conn_id: 1,
                    tiers: true,
                },
            )
            .await
            .unwrap_err();
            match err {
                IngestError::ManifestGate(jig_core::ManifestGateError::UnsupportedSchema(_)) => {
                    assert!(expect_schema)
                }
                // `mls` is a content suite v0.2 carries, so it passes the
                // manifest gate; with no channel to check it against, the
                // suite gate refuses it rather than carrying it on trust.
                IngestError::SuiteMismatch { .. } => assert!(!expect_schema),
                other => panic!("expected a gate refusal, got {other:?}"),
            }
        }
    }

    // ---- Encrypted channels ------------------------------------------------

    /// Sign a block with arbitrary metadata and suite, as a client would.
    fn signed_parts(
        key: &SigningKey,
        kind: BlockKind,
        suite: jig_core::EncryptionSuite,
        meta: serde_json::Value,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        // A fresh HLC per block, so two blocks with the same payload (a
        // replayed commit) are different blocks rather than one duplicate:
        // the author's clock now, as a client stamps it, plus a random
        // offset well inside the future-skew bound.
        let now = chrono::Utc::now().timestamp_millis() as u64;
        signed_parts_at(
            key,
            kind,
            suite,
            meta,
            now + u64::from(rand::random::<u16>()),
        )
    }

    /// [`signed_parts`] with the author's clock at `wall_ms`.
    fn signed_parts_at(
        key: &SigningKey,
        kind: BlockKind,
        suite: jig_core::EncryptionSuite,
        meta: serde_json::Value,
        wall_ms: u64,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let did = Did::from_ed25519_pubkey(key.verifying_key().as_bytes());
        let mut builder = BlockManifest::builder()
            .version(Version::new(0, 1, 0))
            .author(Author {
                did,
                public_key: None,
                roles: vec![],
            });
        if suite != jig_core::EncryptionSuite::Unencrypted {
            builder = builder.privacy(jig_core::Privacy {
                encryption: suite,
                recipients: vec![],
                metadata_visibility: Default::default(),
            });
        }
        let mut manifest = builder.build().unwrap().with_kind(kind);
        if let serde_json::Value::Object(map) = meta {
            manifest.metadata.extend(map);
        }
        tier_as_a_current_client_would(kind, &mut manifest.metadata);
        name_the_test_server(kind, &mut manifest.metadata);
        manifest.hlc_ts = Some(jig_core::HlcTimestamp {
            wall_ms,
            logical: 0,
            server_did: Did::from_str_unchecked("did:jig:client"),
        });
        let manifest_bytes = manifest.to_canonical_bytes().unwrap();
        let code_bytes: Vec<u8> = vec![];
        let canonical = serde_json::to_vec(&(&manifest_bytes, &code_bytes)).unwrap();
        let sig = key.sign(&canonical).to_bytes().to_vec();
        (manifest_bytes, code_bytes, sig)
    }

    struct Person {
        key: SigningKey,
        did: String,
        mls: jig_mls::member::Member,
    }

    fn person() -> Person {
        let key = random_signing_key();
        let did = Did::from_ed25519_pubkey(key.verifying_key().as_bytes());
        let mls = jig_mls::member::Member::new(&key.to_bytes(), &did).unwrap();
        Person {
            key,
            did: did.to_did_jig_string(),
            mls,
        }
    }

    async fn submit(
        ctx: &IngestContext,
        who: &Person,
        kind: BlockKind,
        suite: jig_core::EncryptionSuite,
        meta: serde_json::Value,
    ) -> Result<String, IngestError> {
        let (mb, cb, sig) = signed_parts(&who.key, kind, suite, meta);
        do_ingest(
            ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
    }

    /// A block further ahead of the server's clock than the advertised bound
    /// is refused, and the server's clock does not move to it; a block within
    /// the bound, or from any time in the past, is taken.
    #[tokio::test]
    async fn a_block_from_too_far_in_the_future_is_refused() {
        let ctx = all_channel_kinds();
        let who = person();
        let now = chrono::Utc::now().timestamp_millis() as u64;
        let bound = crate::handshake::DEFAULT_FUTURE_SKEW_MS;
        let create = |slug: &str, wall_ms: u64| {
            signed_parts_at(
                &who.key,
                BlockKind::ChannelCreate,
                jig_core::EncryptionSuite::Unencrypted,
                serde_json::json!({"slug": slug, "visibility": "open"}),
                wall_ms,
            )
        };

        let (mb, cb, sig) = create("#ahead", now + 2 * bound);
        match do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        {
            Err(IngestError::ClockSkew {
                ahead_ms, bound_ms, ..
            }) => {
                assert!(ahead_ms > bound);
                assert_eq!(bound_ms, bound);
            }
            other => panic!("expected CLOCK_SKEW, got {other:?}"),
        }
        assert!(
            ctx.hlc_clock.tick(now).wall_ms < now + bound,
            "the server's clock must not adopt a refused block's time"
        );

        for (slug, wall_ms) in [("#near", now + bound / 2), ("#old", 1)] {
            let (mb, cb, sig) = create(slug, wall_ms);
            do_ingest(
                &ctx,
                mb,
                cb,
                sig,
                IngestSource::LocalClient {
                    conn_id: 1,
                    tiers: true,
                },
            )
            .await
            .unwrap_or_else(|e| panic!("{slug}: {e}"));
        }
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn all_channel_kinds() -> IngestContext {
        test_ctx_allowing(&[
            "text-render",
            "channel-create",
            "member-add",
            "member-remove",
        ])
    }

    /// Create `#sealed` owned by `owner` and return its MLS group id.
    async fn create_sealed(ctx: &IngestContext, owner: &Person) -> Vec<u8> {
        create_sealed_as(ctx, owner, None).await
    }

    /// [`create_sealed`], naming `tier` (a current client's default when
    /// `None`).
    async fn create_sealed_as(ctx: &IngestContext, owner: &Person, tier: Option<&str>) -> Vec<u8> {
        let created = owner.mls.create_group().unwrap();
        let mut meta = serde_json::json!({"slug": "#sealed", "visibility": "restricted", "suite": "mls",
            "mls_group_info": b64(&created.group_info),
            "mls_ratchet_tree": b64(&created.ratchet_tree)});
        if let Some(tier) = tier {
            // The tier sets what older clients are told it is.
            meta.as_object_mut().unwrap().remove("visibility");
            meta["tier"] = serde_json::json!(tier);
        }
        submit(
            ctx,
            owner,
            BlockKind::ChannelCreate,
            jig_core::EncryptionSuite::Unencrypted,
            meta,
        )
        .await
        .unwrap();
        created.group_id
    }

    /// Every block of a channel this server holds gets the next record of
    /// one chain, signed by the server: the channel-create at 0, then a
    /// commit carried through the MLS transaction, in arrival order.
    #[tokio::test]
    async fn a_channels_blocks_form_one_signed_chain() {
        let ctx = all_channel_kinds();
        let owner = person();
        let gid = create_sealed(&ctx, &owner).await;
        let bob = person();
        add_to_sealed(&ctx, &owner, &bob, &gid).await;

        let chain = ctx.store.list_ingest_records("#sealed", 0, 50).unwrap();
        assert_eq!(chain.len(), 2, "{chain:?}");
        let server = ctx.server_did.to_did_jig_string();
        for record in &chain {
            record.verify(&server).unwrap();
        }
        assert!(chain[0].is_genesis());
        assert_eq!(
            chain[0].block_cid, chain[0].channel_id,
            "the chain is named by its creation"
        );
        assert!(
            chain[1].follows(&chain[0]),
            "the commit's record is carried in its transaction"
        );
        assert!(
            (chain[1].ingest_wall_ms, chain[1].ingest_logical)
                > (chain[0].ingest_wall_ms, chain[0].ingest_logical),
            "the sequencer's clock moves forward along the chain"
        );
    }

    async fn add_to_sealed(
        ctx: &IngestContext,
        owner: &Person,
        who: &Person,
        gid: &[u8],
    ) -> jig_mls::member::Commit {
        let kp = who.mls.key_packages(1, false).unwrap().remove(0);
        let c = owner.mls.add(gid, &kp, &who.did).unwrap();
        submit(
            ctx,
            owner,
            BlockKind::MemberAdd,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": who.did,
                "mls_commit": b64(&c.commit), "mls_welcome": b64(c.welcome.as_ref().unwrap()),
                "mls_group_info": b64(c.group_info.as_ref().unwrap()), "mls_epoch": c.epoch}),
        )
        .await
        .unwrap();
        owner.mls.confirm(gid).unwrap();
        who.mls.join_welcome(c.welcome.as_ref().unwrap()).unwrap();
        c
    }

    #[tokio::test]
    async fn an_encrypted_channel_stores_ciphertext_and_never_executes_it() {
        let ctx = all_channel_kinds();
        let alice = person();
        let bob = person();
        let gid = create_sealed(&ctx, &alice).await;
        let chan = ctx.store.get_channel_by_slug("#sealed").unwrap().unwrap();
        assert_eq!(chan.suite, "mls");
        assert_eq!(
            ctx.store.get_mls_group("#sealed").unwrap().unwrap().epoch,
            0
        );

        add_to_sealed(&ctx, &alice, &bob, &gid).await;
        assert!(ctx.store.is_member("#sealed", &bob.did).unwrap());
        assert_eq!(
            ctx.store.get_mls_group("#sealed").unwrap().unwrap().epoch,
            1
        );

        let (msg, _) = alice.mls.encrypt(&gid, b"the plan").unwrap();
        let cid = submit(
            &ctx,
            &alice,
            BlockKind::TextRender,
            jig_core::EncryptionSuite::Mls,
            serde_json::json!({"channel": "#sealed", "mls_message": b64(&msg)}),
        )
        .await
        .unwrap();
        let stored = ctx.store.get_block(&cid).unwrap().unwrap();
        assert!(
            !String::from_utf8_lossy(&stored.bundle_bytes).contains("the plan"),
            "the server stores no plaintext"
        );
        let receipt = ctx.store.get_receipts_for_block(&cid).unwrap().remove(0);
        assert_eq!(receipt.render_hash, None, "nothing was executed");
        let crate::receipts::ReadReceipt::V03(read) =
            crate::receipts::read(&receipt.receipt_bytes).expect("the sealed receipt verifies")
        else {
            panic!("a new receipt is v0.3");
        };
        assert_eq!(read.receipt.body, jig_core::block_receipt::Body::Sealed);
        // Bob reads what the server cannot.
        let (_, bundle_msg) = (stored, msg);
        assert_eq!(
            bob.mls.decrypt(&gid, &bundle_msg).unwrap().plaintext,
            b"the plan"
        );

        let plaintext = submit(
            &ctx,
            &alice,
            BlockKind::TextRender,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "body": "in the clear"}),
        )
        .await;
        assert!(
            matches!(plaintext, Err(IngestError::SuiteMismatch { .. })),
            "{plaintext:?}"
        );
    }

    #[tokio::test]
    async fn a_commit_built_on_a_passed_epoch_is_stale() {
        let ctx = all_channel_kinds();
        let alice = person();
        let bob = person();
        let carol = person();
        let gid = create_sealed(&ctx, &alice).await;
        let kp = bob.mls.key_packages(1, false).unwrap().remove(0);
        let c = alice.mls.add(&gid, &kp, &bob.did).unwrap();
        let meta = serde_json::json!({"channel": "#sealed", "member_did": bob.did,
            "mls_commit": b64(&c.commit), "mls_welcome": b64(c.welcome.as_ref().unwrap())});
        submit(
            &ctx,
            &alice,
            BlockKind::MemberAdd,
            jig_core::EncryptionSuite::Unencrypted,
            meta.clone(),
        )
        .await
        .unwrap();
        let replay = submit(
            &ctx,
            &alice,
            BlockKind::MemberAdd,
            jig_core::EncryptionSuite::Unencrypted,
            meta,
        )
        .await;
        assert!(
            matches!(
                replay,
                Err(IngestError::StaleEpoch {
                    current: 1,
                    got: 0,
                    ..
                })
            ),
            "{replay:?}"
        );
        // An add that names someone other than whom the commit adds.
        alice.mls.confirm(&gid).unwrap();
        let kp = carol.mls.key_packages(1, false).unwrap().remove(0);
        let c = alice.mls.add(&gid, &kp, &carol.did).unwrap();
        let lie = submit(
            &ctx,
            &alice,
            BlockKind::MemberAdd,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": bob.did,
                "mls_commit": b64(&c.commit), "mls_welcome": b64(c.welcome.as_ref().unwrap())}),
        )
        .await;
        assert!(
            matches!(lie, Err(IngestError::MlsRejected { .. })),
            "{lie:?}"
        );
        assert!(!ctx.store.is_member("#sealed", &carol.did).unwrap());
    }

    #[tokio::test]
    async fn leaving_drops_membership_and_a_member_commits_the_removal() {
        let ctx = all_channel_kinds();
        let alice = person();
        let bob = person();
        let carol = person();
        let gid = create_sealed(&ctx, &alice).await;
        add_to_sealed(&ctx, &alice, &bob, &gid).await;
        let carol_added = add_to_sealed(&ctx, &alice, &carol, &gid).await;
        // Bob catches up on Carol's add, as his client would from history.
        bob.mls.apply_commit(&gid, &carol_added.commit).unwrap();
        assert_eq!(
            ctx.store.get_mls_group("#sealed").unwrap().unwrap().epoch,
            2
        );

        // Carol leaves: no commit, membership gone at once.
        submit(
            &ctx,
            &carol,
            BlockKind::MemberRemove,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": carol.did}),
        )
        .await
        .unwrap();
        assert!(!ctx.store.is_member("#sealed", &carol.did).unwrap());

        // Bob — not the owner — commits her leaf out.
        let c = bob.mls.remove(&gid, &carol.did).unwrap();
        submit(
            &ctx,
            &bob,
            BlockKind::MemberRemove,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": carol.did,
                "mls_commit": b64(&c.commit)}),
        )
        .await
        .unwrap();
        assert_eq!(
            ctx.store.get_mls_group("#sealed").unwrap().unwrap().epoch,
            3
        );

        // But Bob may not kick a current member, and the owner may not leave.
        bob.mls.confirm(&gid).unwrap();
        let c = bob.mls.remove(&gid, &alice.did).unwrap();
        let kick = submit(
            &ctx,
            &bob,
            BlockKind::MemberRemove,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": alice.did,
                "mls_commit": b64(&c.commit)}),
        )
        .await;
        assert!(
            matches!(kick, Err(IngestError::NotChannelOwner { .. })),
            "{kick:?}"
        );
        let leave = submit(
            &ctx,
            &alice,
            BlockKind::MemberRemove,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": alice.did}),
        )
        .await;
        assert!(
            matches!(leave, Err(IngestError::OwnerCannotLeave { .. })),
            "{leave:?}"
        );
    }

    // ---- Channel-existence guard -----------------------------------------

    #[tokio::test]
    async fn ingest_rejects_text_render_to_unknown_channel() {
        // The headline bug: a typo'd channel slug used to persist an orphan
        // block and return a CID, so a mistyped send was indistinguishable
        // from a working one.
        let ctx = test_ctx();
        let sender_key = random_signing_key();
        let (mb, cb, sig) =
            build_bundle_parts_with_channel(&sender_key, BlockKind::TextRender, "#gigeu");

        let err = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap_err();

        assert!(
            matches!(&err, IngestError::UnknownChannel { slug } if slug == "#gigeu"),
            "expected UnknownChannel, got {err:?}"
        );
        // The message must name the slug and point at a recovery action.
        let msg = err.to_string();
        assert!(msg.contains("#gigeu"), "error must name the slug: {msg}");
        assert!(
            msg.contains("jig channel create") && msg.contains("jig channel list"),
            "error must be actionable: {msg}"
        );
        // Nothing may be persisted for a rejected block.
        assert!(
            ctx.store
                .list_blocks_by_channel("#gigeu", 10, None)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn ingest_accepts_text_render_to_existing_channel() {
        // Regression guard for the fix above.
        let ctx = test_ctx();
        seed_channel(&ctx, "#hello");
        let sender_key = random_signing_key();
        let (mb, cb, sig) =
            build_bundle_parts_with_channel(&sender_key, BlockKind::TextRender, "#hello");

        let cid = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .expect("existing channel must still accept text-render");
        assert!(ctx.store.get_block(&cid).unwrap().is_some());
    }

    #[tokio::test]
    async fn channel_create_bootstraps_on_a_server_with_no_channels() {
        // Bootstrap guard: channel-create names the channel it is creating, so
        // it must never be subject to the pre-existence check.
        let ctx = test_ctx_allowing(&["channel-create"]);
        assert!(ctx.store.list_channels().unwrap().is_empty());
        let owner_key = random_signing_key();
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &owner_key,
            BlockKind::ChannelCreate,
            &[("slug", "#first"), ("visibility", "open")],
        );

        do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .expect("channel-create must bootstrap on an empty server");
        assert!(ctx.store.get_channel_by_slug("#first").unwrap().is_some());
    }

    /// A channel-create is its own channel: its `channel_id` is its own CID,
    /// the id the channel row carries (JEP-0005 rule 1).
    #[tokio::test]
    async fn a_channel_create_is_stored_under_its_own_cid() {
        let ctx = test_ctx_allowing(&["channel-create"]);
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &random_signing_key(),
            BlockKind::ChannelCreate,
            &[("slug", "#first"), ("visibility", "open")],
        );
        let cid = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();
        let stored = ctx.store.get_block(&cid).unwrap().unwrap();
        assert_eq!(stored.channel_id.as_deref(), Some(cid.as_str()));
        assert_eq!(
            ctx.store.get_channel_by_slug("#first").unwrap().unwrap().id,
            cid
        );
    }

    /// A subscription made by slug before the channel exists follows the
    /// channel once it is created: it receives the creation block and what
    /// is posted after it, both keyed by the channel's CID.
    #[tokio::test]
    async fn a_subscription_waiting_on_a_slug_follows_the_channel_once_created() {
        let ctx = test_ctx_allowing(&["channel-create", "text-render"]);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ctx.fanout
            .subscribe_local(
                crate::fanout::SubscriptionScope::Channel("#later".to_string()),
                crate::fanout::SubscriberIdentity::Unchecked,
                tx,
            )
            .await;
        let owner = random_signing_key();
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &owner,
            BlockKind::ChannelCreate,
            &[("slug", "#later"), ("visibility", "open")],
        );
        let channel_cid = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();
        let (mb, cb, sig) =
            build_bundle_parts_with_channel(&owner, BlockKind::TextRender, "#later");
        do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();
        for kind in ["channel-create", "text-render"] {
            let got = tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv())
                .await
                .expect("the waiting subscription should receive")
                .expect("a delivery");
            assert_eq!(got.0.block_kind, kind);
            assert_eq!(got.0.channel_id.as_deref(), Some(channel_cid.as_str()));
        }
    }

    /// A block may name its channel by `channel_id`, the CID of the
    /// channel-create, and lands under that CID.
    #[tokio::test]
    async fn a_block_naming_channel_id_lands_under_that_cid() {
        let ctx = test_ctx();
        let channel_id = seed_channel(&ctx, "#hello");
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &random_signing_key(),
            BlockKind::TextRender,
            &[("channel_id", channel_id.as_str()), ("body", TEST_BODY)],
        );
        let cid = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();
        let stored = ctx.store.get_block(&cid).unwrap().unwrap();
        assert_eq!(stored.channel_id.as_deref(), Some(channel_id.as_str()));
        assert_eq!(
            ctx.store
                .list_blocks_by_channel("#hello", 10, None)
                .unwrap()
                .len(),
            1
        );
    }

    /// A `channel_id` that names no channel here is refused exactly as an
    /// unknown slug is, and leaves nothing behind.
    #[tokio::test]
    async fn a_block_naming_an_unknown_channel_id_is_refused_like_an_unknown_slug() {
        let ctx = test_ctx_allowing(&["text-render", "member-add"]);
        // The slug of a real channel is not its id.
        seed_channel(&ctx, "#hello");
        for (kind, named) in [
            (BlockKind::TextRender, "bafyNoSuchChannel"),
            (BlockKind::TextRender, "#hello"),
            (BlockKind::MemberAdd, "bafyNoSuchChannel"),
        ] {
            let (mb, cb, sig) = build_bundle_parts_with_meta(
                &random_signing_key(),
                kind,
                &[
                    ("channel_id", named),
                    ("body", TEST_BODY),
                    ("member_did", "did:jig:zX"),
                ],
            );
            let err = do_ingest(
                &ctx,
                mb,
                cb,
                sig,
                IngestSource::LocalClient {
                    conn_id: 1,
                    tiers: true,
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, IngestError::UnknownChannel { slug } if slug == named),
                "{kind:?} naming {named}: expected UnknownChannel, got {err:?}"
            );
        }
        assert!(
            ctx.store
                .list_blocks_by_channel("#hello", 10, None)
                .unwrap()
                .is_empty()
        );
    }

    /// `channel_id` and `channel` must name the same channel; a pair that
    /// disagrees is refused as naming an unknown channel. A pair that agrees
    /// lands under the id.
    #[tokio::test]
    async fn a_channel_id_and_slug_that_disagree_are_refused() {
        let ctx = test_ctx();
        let hello = seed_channel(&ctx, "#hello");
        seed_channel(&ctx, "#other");
        for slug in ["#other", "#nowhere"] {
            let (mb, cb, sig) = build_bundle_parts_with_meta(
                &random_signing_key(),
                BlockKind::TextRender,
                &[
                    ("channel_id", hello.as_str()),
                    ("channel", slug),
                    ("body", TEST_BODY),
                ],
            );
            let err = do_ingest(
                &ctx,
                mb,
                cb,
                sig,
                IngestSource::LocalClient {
                    conn_id: 1,
                    tiers: true,
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, IngestError::UnknownChannel { slug } if *slug == hello),
                "channel {slug}: expected UnknownChannel, got {err:?}"
            );
        }
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &random_signing_key(),
            BlockKind::TextRender,
            &[
                ("channel_id", hello.as_str()),
                ("channel", "#hello"),
                ("body", TEST_BODY),
            ],
        );
        let cid = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            ctx.store.get_block(&cid).unwrap().unwrap().channel_id,
            Some(hello)
        );
    }

    /// An archived channel named by its id refuses like one named by slug.
    #[tokio::test]
    async fn an_archived_channel_named_by_id_refuses() {
        let ctx = test_ctx();
        let channel_id = seed_channel(&ctx, "#retired");
        assert!(ctx.store.archive_channel_by_id(&channel_id, 1).unwrap());
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &random_signing_key(),
            BlockKind::TextRender,
            &[("channel_id", channel_id.as_str()), ("body", TEST_BODY)],
        );
        let err = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, IngestError::ChannelArchived { .. }),
            "expected ChannelArchived, got {err:?}"
        );
    }

    #[tokio::test]
    async fn member_add_by_the_owner_against_existing_channel_still_ingests() {
        let ctx = test_ctx_allowing(&["member-add"]);
        let owner_key = random_signing_key();
        let channel_id = seed_channel_owned_by(&ctx, "#hello", &did_of(&owner_key));
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &owner_key,
            BlockKind::MemberAdd,
            &[("channel", "#hello"), ("member_did", "did:jig:zDeji")],
        );

        do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .expect("member-add by the owner against an existing channel must succeed");
        let members = ctx.store.list_members(&channel_id).unwrap();
        assert!(members.iter().any(|m| m.member_did == "did:jig:zDeji"));
    }

    /// Gate 2 on writes: a validly signed block from a sender this server
    /// refuses is turned away before the kind whitelist, the channel lookup
    /// or the receipt — and nothing is persisted.
    #[tokio::test]
    async fn a_refused_sender_is_turned_away_before_anything_else() {
        struct BanOne(String);
        impl Admission for BanOne {
            fn admit(&self, did: &str) -> Result<(), AdmissionRefusal> {
                if did == self.0 {
                    Err(AdmissionRefusal::Banned)
                } else {
                    Ok(())
                }
            }
        }

        let banned_key = random_signing_key();
        let mut ctx = test_ctx();
        ctx.admission = Arc::new(BanOne(did_of(&banned_key)));
        // The channel does NOT exist: a caller admission refuses must get
        // NotAdmitted, never UnknownChannel — order is a security property.
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &banned_key,
            BlockKind::TextRender,
            &[
                ("channel", "#nowhere"),
                ("nickname", "banned-nick"),
                ("body", "hi"),
            ],
        );

        let err = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .expect_err("a banned sender must be refused");
        assert!(
            matches!(
                &err,
                IngestError::NotAdmitted {
                    refusal: AdmissionRefusal::Banned,
                    ..
                }
            ),
            "got {err:?}"
        );
        assert!(
            ctx.store
                .list_blocks_by_channel("#nowhere", 10, None)
                .unwrap()
                .is_empty(),
            "a refused block must not persist"
        );
        assert!(
            ctx.store.get_tofu_key("banned-nick").unwrap().is_none(),
            "a refused block must not leave a TOFU pin behind"
        );

        // Someone else is admitted by the same policy (and then hits the
        // existence guard, proving admission ran first and only for the ban).
        let other = random_signing_key();
        let (mb, cb, sig) =
            build_bundle_parts_with_channel(&other, BlockKind::TextRender, "#nowhere");
        let err = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .expect_err("unknown channel");
        assert!(
            matches!(err, IngestError::UnknownChannel { .. }),
            "got {err:?}"
        );
    }

    /// An archived channel takes nothing new, whatever the kind. Without this
    /// a kind the write gate has no rule for resolved to "no channel" and
    /// landed in the archived — still restricted — timeline.
    #[tokio::test]
    async fn nothing_can_be_posted_into_an_archived_channel() {
        let ctx = test_ctx_allowing(&["member-add", "fed-hello"]);
        let owner_key = random_signing_key();
        seed_channel_owned_by(&ctx, "#retired", &did_of(&owner_key));
        assert!(ctx.store.archive_channel("#retired", 1).unwrap());

        for (key, kind, meta) in [
            (
                &owner_key,
                BlockKind::MemberAdd,
                vec![("channel", "#retired"), ("member_did", "did:jig:zX")],
            ),
            (
                &random_signing_key(),
                BlockKind::FedHello,
                vec![("channel", "#retired"), ("server_url", "ws://x")],
            ),
        ] {
            let (mb, cb, sig) = build_bundle_parts_with_meta(key, kind, &meta);
            let err = do_ingest(
                &ctx,
                mb,
                cb,
                sig,
                IngestSource::LocalClient {
                    conn_id: 1,
                    tiers: true,
                },
            )
            .await
            .expect_err("an archived channel must refuse");
            assert!(
                matches!(err, IngestError::ChannelArchived { .. }),
                "{kind:?}: expected ChannelArchived, got {err:?}"
            );
        }
    }

    /// A second channel-create for a taken slug — a fresh block, not a replay —
    /// is a typed `ChannelExists`, not a UNIQUE-constraint `Other`, and the
    /// original owner keeps the channel. Archived slugs stay taken.
    #[tokio::test]
    async fn channel_create_for_a_taken_slug_is_channel_exists() {
        let ctx = test_ctx_allowing(&["channel-create"]);
        let owner = random_signing_key();
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &owner,
            BlockKind::ChannelCreate,
            &[("slug", "#hello"), ("visibility", "open")],
        );
        do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .expect("first create");

        for key in [random_signing_key(), owner.clone()] {
            let (mb, cb, sig) = build_bundle_parts_with_meta(
                &key,
                BlockKind::ChannelCreate,
                &[("slug", "#hello"), ("visibility", "restricted")],
            );
            let err = do_ingest(
                &ctx,
                mb,
                cb,
                sig,
                IngestSource::LocalClient {
                    conn_id: 1,
                    tiers: true,
                },
            )
            .await
            .expect_err("slug is taken");
            assert!(
                matches!(&err, IngestError::ChannelExists { slug } if slug == "#hello"),
                "got {err:?}"
            );
        }
        let row = ctx.store.get_channel_by_slug("#hello").unwrap().unwrap();
        assert_eq!(row.owner_did, did_of(&owner));
        assert_eq!(row.visibility, "open");

        seed_channel_owned_by(&ctx, "#retired", &did_of(&owner));
        assert!(ctx.store.archive_channel("#retired", 1).unwrap());
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &owner,
            BlockKind::ChannelCreate,
            &[("slug", "#retired"), ("visibility", "open")],
        );
        let err = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .expect_err("an archived slug stays taken");
        assert!(
            matches!(err, IngestError::ChannelExists { .. }),
            "got {err:?}"
        );
    }

    /// JEP-0002 rule 10: a block's `seen` must be a record of its channel.
    /// It is parsed, not verified: whatever key signed it, it lands.
    #[tokio::test]
    async fn a_seen_is_parsed_and_must_name_the_blocks_channel() {
        let ctx = test_ctx_allowing(&["text-render", "channel-create"]);
        let author = random_signing_key();
        let channel_id = seed_channel_owned_by(&ctx, "#hello", &did_of(&author));
        let anyone = random_signing_key();
        let record_of = |channel: &str| {
            let r = crate::ingest_record::RecordSigner {
                channel_id: channel.to_string(),
                key: &anyone,
                ingest_wall_ms: 1,
                ingest_logical: 0,
            }
            .sign(0, channel, crate::ingest_record::GENESIS_PREV)
            .unwrap();
            crate::ingest_record::seen_value(&r)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string()
        };
        let post = |seen: String, body: &'static str| {
            let (m, c, sig) = build_bundle_parts_with_meta(
                &author,
                BlockKind::TextRender,
                &[
                    ("channel", "#hello"),
                    ("body", body),
                    (crate::ingest_record::SEEN_KEY, &seen),
                ],
            );
            do_ingest(
                &ctx,
                m,
                c,
                sig,
                IngestSource::LocalClient {
                    conn_id: 1,
                    tiers: true,
                },
            )
        };
        post(record_of(&channel_id), "fine").await.unwrap();
        for (seen, body) in [
            (
                record_of(&crate::ingest_record::label_cid("elsewhere")),
                "other channel",
            ),
            ("not a record".to_string(), "malformed"),
        ] {
            let refused = post(seen, body).await;
            assert!(
                matches!(refused, Err(IngestError::BadSeen { .. })),
                "{body}: {refused:?}"
            );
        }
        let (m, c, sig) = build_bundle_parts_with_meta(
            &author,
            BlockKind::ChannelCreate,
            &[
                ("slug", "#fresh"),
                ("visibility", "open"),
                (crate::ingest_record::SEEN_KEY, &record_of(&channel_id)),
            ],
        );
        let create = do_ingest(
            &ctx,
            m,
            c,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await;
        assert!(
            matches!(create, Err(IngestError::BadSeen { .. })),
            "{create:?}"
        );
    }

    /// JEP-0002 rule 11: a remove names the membership it ends. One written
    /// for an earlier membership is refused once the member is back; one for
    /// the current membership lands. Without `ends` it lands as a block from
    /// an author that predates it, unless the server requires `ends`.
    #[tokio::test]
    async fn a_remove_ends_only_the_membership_it_names() {
        let mut ctx = test_ctx_allowing(&["member-add", "member-remove"]);
        let owner = random_signing_key();
        let member = random_signing_key();
        let member_did = did_of(&member);
        seed_channel_owned_by(&ctx, "#hello", &did_of(&owner));
        let local = || IngestSource::LocalClient {
            conn_id: 1,
            tiers: true,
        };
        let join = |nonce: &'static str| {
            build_bundle_parts_with_meta(
                &member,
                BlockKind::MemberAdd,
                &[
                    ("channel", "#hello"),
                    ("member_did", &member_did),
                    ("nonce", nonce),
                ],
            )
        };
        let leave = |ends: Option<&str>| {
            let mut meta = vec![("channel", "#hello"), ("member_did", member_did.as_str())];
            if let Some(ends) = ends {
                meta.push((crate::authorize_write::ENDS_KEY, ends));
            }
            build_bundle_parts_with_meta(&member, BlockKind::MemberRemove, &meta)
        };

        let (m, c, sig) = join("first");
        let first = do_ingest(&ctx, m, c, sig, local()).await.unwrap();
        let (m, c, sig) = leave(Some(&first));
        do_ingest(&ctx, m, c, sig, local()).await.unwrap();
        assert!(!ctx.store.is_member("#hello", &member_did).unwrap());

        let (m, c, sig) = join("second");
        let second = do_ingest(&ctx, m, c, sig, local()).await.unwrap();
        // A leave written for the first membership, never sent until now.
        let (m, c, sig) = build_bundle_parts_with_meta(
            &member,
            BlockKind::MemberRemove,
            &[
                ("channel", "#hello"),
                ("member_did", &member_did),
                (crate::authorize_write::ENDS_KEY, &first),
                ("nonce", "late"),
            ],
        );
        let stale = do_ingest(&ctx, m, c, sig, local()).await;
        assert!(
            matches!(stale, Err(IngestError::RemoveEndsStale { .. })),
            "{stale:?}"
        );
        assert!(ctx.store.is_member("#hello", &member_did).unwrap());

        // Without `ends`, refused where the server requires it.
        ctx.require_remove_ends = true;
        let (m, c, sig) = leave(None);
        let required = do_ingest(&ctx, m.clone(), c.clone(), sig.clone(), local()).await;
        assert!(
            matches!(required, Err(IngestError::RemoveEndsRequired { .. })),
            "{required:?}"
        );
        ctx.require_remove_ends = false;
        do_ingest(&ctx, m, c, sig, local()).await.unwrap();
        assert!(!ctx.store.is_member("#hello", &member_did).unwrap());

        // And naming the membership it ends.
        let (m, c, sig) = join("third");
        let third = do_ingest(&ctx, m, c, sig, local()).await.unwrap();
        assert_ne!(third, second);
        let (m, c, sig) = leave(Some(&third));
        do_ingest(&ctx, m, c, sig, local()).await.unwrap();
        assert!(!ctx.store.is_member("#hello", &member_did).unwrap());
    }

    /// Replaying an accepted member-add must not re-enrol a member who has
    /// since been removed. The bytes are genuine and owner-signed; what makes
    /// them invalid the second time is that they were already applied.
    #[tokio::test]
    async fn a_replayed_member_add_does_not_re_enrol_a_removed_member() {
        let ctx = test_ctx_allowing(&["member-add"]);
        let owner_key = random_signing_key();
        let channel_id = seed_channel_owned_by(&ctx, "#hello", &did_of(&owner_key));
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &owner_key,
            BlockKind::MemberAdd,
            &[("channel", "#hello"), ("member_did", "did:jig:zDeji")],
        );

        let first = do_ingest(
            &ctx,
            mb.clone(),
            cb.clone(),
            sig.clone(),
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .expect("first ingest");
        assert!(ctx.store.is_member("#hello", "did:jig:zDeji").unwrap());
        assert!(
            ctx.store
                .remove_membership("#hello", "did:jig:zDeji")
                .unwrap()
        );

        // A client's replay is answered with the block's CID (step 1a), and a
        // peer's or a bridge's is refused (step 3d). Neither applies it again.
        let again = do_ingest(
            &ctx,
            mb.clone(),
            cb.clone(),
            sig.clone(),
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .expect("a client's replay is answered with the held block's CID");
        assert_eq!(again, first);
        let err = do_ingest(&ctx, mb, cb, sig, IngestSource::Bridge)
            .await
            .expect_err("a bridge's copy of a held block is refused");
        assert!(
            matches!(err, IngestError::DuplicateBlock { .. }),
            "got {err:?}"
        );
        assert!(
            !ctx.store.is_member("#hello", "did:jig:zDeji").unwrap(),
            "a replay must leave the revocation in place"
        );
        assert_eq!(ctx.store.list_members(&channel_id).unwrap().len(), 0);
    }

    /// Step 1a answers for a block held in the channel it names, and only
    /// there: a block held only in a relayed copy set aside under another id
    /// goes on through the channel checks, as before.
    #[tokio::test]
    async fn a_block_held_only_in_a_set_aside_copy_is_not_answered_as_held() {
        let ctx = test_ctx_allowing(&["member-add"]);
        let owner_key = random_signing_key();
        seed_channel_owned_by(&ctx, "#hello", &did_of(&owner_key));
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &owner_key,
            BlockKind::MemberAdd,
            &[("channel", "#hello"), ("member_did", "did:jig:zDeji")],
        );
        let client = || IngestSource::LocalClient {
            conn_id: 1,
            tiers: true,
        };
        let cid = do_ingest(&ctx, mb.clone(), cb.clone(), sig.clone(), client())
            .await
            .expect("first ingest");
        // What `quarantine_relayed_copy` does to the copy's blocks.
        ctx.store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE blocks SET channel_id = 'bafkrelayedcopy' WHERE cid = ?1",
                [&cid],
            )
            .unwrap();
        let err = do_ingest(&ctx, mb, cb, sig, client())
            .await
            .expect_err("not held in #hello, so not answered as held");
        assert!(
            matches!(err, IngestError::DuplicateBlock { .. }),
            "falls through to the channel checks and step 3d: {err:?}"
        );
    }

    /// Counts the admission checks ingest asks for.
    #[derive(Default)]
    struct CountingAdmission(std::sync::atomic::AtomicUsize);

    impl Admission for CountingAdmission {
        fn admit(&self, _sender_did: &str) -> Result<(), AdmissionRefusal> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// Step 1a: whoever resubmits a block this server holds, its author's
    /// admission (rate and pool share) is not charged again, and the answer is
    /// the block's CID. A block that has not landed is charged every time.
    #[tokio::test]
    async fn a_held_block_resubmitted_charges_no_admission() {
        let counted = Arc::new(CountingAdmission::default());
        let mut ctx = test_ctx_allowing(&["member-add"]);
        ctx.admission = counted.clone();
        let owner_key = random_signing_key();
        seed_channel_owned_by(&ctx, "#hello", &did_of(&owner_key));
        let charged = || counted.0.load(std::sync::atomic::Ordering::SeqCst);
        let client = || IngestSource::LocalClient {
            conn_id: 7,
            tiers: true,
        };

        // Refused at the write gate, so never stored: charged each time.
        let stranger = random_signing_key();
        let (smb, scb, ssig) = build_bundle_parts_with_meta(
            &stranger,
            BlockKind::MemberAdd,
            &[("channel", "#hello"), ("member_did", "did:jig:zDeji")],
        );
        for n in 1..=2 {
            do_ingest(&ctx, smb.clone(), scb.clone(), ssig.clone(), client())
                .await
                .expect_err("a stranger cannot add members");
            assert_eq!(charged(), n, "a block that never landed is charged");
        }

        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &owner_key,
            BlockKind::MemberAdd,
            &[("channel", "#hello"), ("member_did", "did:jig:zDeji")],
        );
        let cid = do_ingest(&ctx, mb.clone(), cb.clone(), sig.clone(), client())
            .await
            .expect("first ingest");
        assert_eq!(charged(), 3);
        for source in [client(), IngestSource::AdminEndpoint] {
            let again = do_ingest(&ctx, mb.clone(), cb.clone(), sig.clone(), source)
                .await
                .expect("a held block is answered");
            assert_eq!(again, cid);
        }
        assert_eq!(charged(), 3, "a held block charges its author nothing");

        // A bundle whose signature does not verify never learns the CID.
        let mut forged = sig.clone();
        forged[0] ^= 1;
        let err = do_ingest(&ctx, mb, cb, forged, client())
            .await
            .expect_err("a mis-signed copy is refused");
        assert!(
            !matches!(err, IngestError::DuplicateBlock { .. }),
            "refused at the signature, not as a duplicate: {err:?}"
        );
        assert_eq!(charged(), 3);
    }

    /// Gate 3 for writes runs inside ingest, so every surface gets it. A validly
    /// signed member-add from a DID that does not own the channel is refused
    /// with a typed error, and the memberships table is untouched.
    #[tokio::test]
    async fn member_add_by_a_non_owner_is_refused_at_ingest() {
        let ctx = test_ctx_allowing(&["member-add"]);
        let channel_id = seed_channel(&ctx, "#hello");
        let stranger_key = random_signing_key();
        let (mb, cb, sig) = build_bundle_parts_with_meta(
            &stranger_key,
            BlockKind::MemberAdd,
            &[("channel", "#hello"), ("member_did", "did:jig:zDeji")],
        );

        let err = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .expect_err("a non-owner must not enrol anyone");
        assert!(
            matches!(err, IngestError::NotChannelOwner { .. }),
            "expected NotChannelOwner, got {err:?}"
        );
        assert!(
            ctx.store.list_members(&channel_id).unwrap().is_empty(),
            "a refused block must leave no membership behind"
        );
    }

    #[tokio::test]
    async fn bridge_text_render_to_unknown_channel_is_rejected() {
        // Bridges are NOT exempt: the email bridge awaits `ensure_dm_channel`
        // (a real channel-create through this same pipeline) before submitting
        // a text-render, so an unknown channel here is a bridge bug, not a
        // legitimate case.
        let ctx = test_ctx();
        let sender_key = random_signing_key();
        let (mb, cb, sig) = build_bundle_parts_with_channel(
            &sender_key,
            BlockKind::TextRender,
            "#dm/never-ensured",
        );

        let err = do_ingest(&ctx, mb, cb, sig, IngestSource::Bridge)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, IngestError::UnknownChannel { slug } if slug == "#dm/never-ensured"),
            "expected UnknownChannel, got {err:?}"
        );
    }

    #[tokio::test]
    async fn ingest_lifts_channel_id_from_metadata() {
        // A block naming its channel only by slug is stored under the
        // channel's CID, never the slug (JEP-0005 rule 1).
        let ctx = test_ctx(); // allows "text-render"
        let channel_id = seed_channel(&ctx, "#hello");
        let sender_key = random_signing_key();
        let (mb, cb, sig) =
            build_bundle_parts_with_channel(&sender_key, BlockKind::TextRender, "#hello");
        let cid = do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();
        let stored = ctx.store.get_block(&cid).unwrap().unwrap();
        assert_eq!(stored.channel_id.as_deref(), Some(channel_id.as_str()));
    }

    #[tokio::test]
    async fn ingest_dispatches_to_bridge_sink_for_managed_member() {
        use crate::persist::{StoredChannel, StoredMembership};
        let ctx = test_ctx(); // allows "text-render"
        let bob_key = random_signing_key();
        let bob_did = Did::from_ed25519_pubkey(bob_key.verifying_key().as_bytes()).to_string();

        // A shadow DID for alice, registered as a bridge sink.
        let shadow = "did:jig:zShadowAlice".to_string();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ctx.fanout.register_bridge_did(shadow.clone(), tx);

        // Channel "#dm/x" with members [bob, shadow].
        let channel_cid = crate::ingest_record::label_cid("dm x");
        ctx.store
            .upsert_channel(&StoredChannel {
                id: channel_cid.clone(),
                slug: "#dm/x".into(),
                // Bridges carry plaintext, which only an open channel takes (D25).
                visibility: "open".into(),
                created_at: 0,
                owner_did: bob_did.clone(),
                suite: "none".to_string(),
                sequencer_did: String::new(),
                co_owners: Vec::new(),
                tiering: crate::persist::ChannelTiering::current("open", "none"),
            })
            .unwrap();
        for did in [bob_did.clone(), shadow.clone()] {
            ctx.store
                .upsert_membership(&StoredMembership {
                    channel_id: channel_cid.clone(),
                    member_did: did,
                    role: "member".into(),
                    joined_at: 0,
                    source_block_cid: "seed".into(),
                })
                .unwrap();
        }

        // bob posts a text-render to #dm/x.
        let (mb, cb, sig) =
            build_bundle_parts_with_channel(&bob_key, BlockKind::TextRender, "#dm/x");
        do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();

        let got = tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv())
            .await
            .expect("bridge sink should receive within timeout")
            .expect("a delivery");
        assert_eq!(got.block.channel_id.as_deref(), Some(channel_cid.as_str()));
        assert_eq!(got.block.sender_did, bob_did);
        assert!(got.sequenced_here, "ingest sequences what it dispatches");
    }

    #[tokio::test]
    async fn bridge_sink_resolves_slug_to_channel_cid_for_members() {
        // Regression: memberships are keyed by the channel's CID, not its slug.
        // The prior dispatch used `list_members(slug)` which returns nothing when
        // `channel.id != channel.slug` (the realistic shape from channel-create).
        // This test stores channel.id = a CID and channel.slug = "#dm/z"
        // and verifies the bridge sink still fires.
        use crate::persist::{StoredChannel, StoredMembership};
        let ctx = test_ctx(); // allows "text-render"
        let bob_key = random_signing_key();
        let bob_did = Did::from_ed25519_pubkey(bob_key.verifying_key().as_bytes()).to_string();

        // A shadow DID for alice, registered as a bridge sink.
        let shadow = "did:jig:zShadowAliceCID".to_string();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ctx.fanout.register_bridge_did(shadow.clone(), tx);

        // Channel stored with a CID as id (distinct from slug) — realistic
        // shape written by channel-create effect handling.
        let channel_cid = crate::ingest_record::label_cid("dm z");
        ctx.store
            .upsert_channel(&StoredChannel {
                id: channel_cid.clone(),
                slug: "#dm/z".into(),
                // Bridges carry plaintext, which only an open channel takes (D25).
                visibility: "open".into(),
                created_at: 0,
                owner_did: bob_did.clone(),
                suite: "none".to_string(),
                sequencer_did: String::new(),
                co_owners: Vec::new(),
                tiering: crate::persist::ChannelTiering::current("open", "none"),
            })
            .unwrap();
        // Memberships are keyed by the CID, not the slug.
        for did in [bob_did.clone(), shadow.clone()] {
            ctx.store
                .upsert_membership(&StoredMembership {
                    channel_id: channel_cid.clone(),
                    member_did: did,
                    role: "member".into(),
                    joined_at: 0,
                    source_block_cid: "seed".into(),
                })
                .unwrap();
        }

        // bob posts a text-render to #dm/z (the slug — what manifest metadata carries).
        let (mb, cb, sig) =
            build_bundle_parts_with_channel(&bob_key, BlockKind::TextRender, "#dm/z");
        do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
        .unwrap();

        let got = tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv())
            .await
            .expect("bridge sink should receive within timeout — slug->CID resolution must fire")
            .expect("a delivery");
        assert_eq!(got.block.channel_id.as_deref(), Some(channel_cid.as_str()));
        assert_eq!(got.block.sender_did, bob_did);
    }

    #[tokio::test]
    async fn ingest_bridge_source_broadcasts_like_local() {
        // A block ingested with IngestSource::Bridge should reach a local
        // channel subscriber (full broadcast), same as LocalClient.
        let ctx = test_ctx();
        let channel_id = seed_channel(&ctx, "#dm/y");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ctx.fanout
            .subscribe_local(
                crate::fanout::SubscriptionScope::Channel(channel_id.clone()),
                crate::fanout::SubscriberIdentity::Unchecked,
                tx,
            )
            .await;
        let key = random_signing_key();
        let (mb, cb, sig) = build_bundle_parts_with_channel(&key, BlockKind::TextRender, "#dm/y");
        do_ingest(&ctx, mb, cb, sig, IngestSource::Bridge)
            .await
            .unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv())
            .await
            .expect("local sub should receive")
            .expect("a delivery");
        assert_eq!(got.0.channel_id.as_deref(), Some(channel_id.as_str()));
    }

    // ---- Channel terms and roles (JEP-0005 rules 5-7b) -------------------

    fn roles_ctx() -> IngestContext {
        test_ctx_allowing(&[
            "text-render",
            "channel-create",
            "member-add",
            "member-remove",
            "channel-archive",
            "role-assign",
            "role-unassign",
        ])
    }

    async fn plain(
        ctx: &IngestContext,
        who: &Person,
        kind: BlockKind,
        meta: serde_json::Value,
    ) -> Result<String, IngestError> {
        submit(ctx, who, kind, jig_core::EncryptionSuite::Unencrypted, meta).await
    }

    /// An admission policy that records `members` as members and admits
    /// everyone else as a guest.
    struct Recorded {
        members: Vec<String>,
    }

    impl Admission for Recorded {
        fn admit(&self, _sender_did: &str) -> Result<(), AdmissionRefusal> {
            Ok(())
        }

        fn server_role(&self, sender_did: &str) -> ServerRole {
            if self.members.iter().any(|m| m == sender_did) {
                ServerRole::Member
            } else {
                ServerRole::Guest
            }
        }
    }

    /// `who` joins `#sealed` by an MLS external commit in a `member-add` it
    /// signs for itself.
    async fn join_sealed(ctx: &IngestContext, who: &Person) -> Result<String, IngestError> {
        let group = ctx.store.get_mls_group("#sealed").unwrap().unwrap();
        let (_, commit) = who.mls.join_external(&group.group_info.unwrap()).unwrap();
        plain(
            ctx,
            who,
            BlockKind::MemberAdd,
            serde_json::json!({
                "channel": "#sealed",
                "member_did": who.did,
                "mls_commit": b64(&commit.commit),
            }),
        )
        .await
    }

    /// JEP-0014 rule 12: a `server` channel takes a self-join by external
    /// commit from a DID whose server role meets its `join` (`member` by
    /// default). A guest is refused; a member joins.
    #[tokio::test]
    async fn a_server_channel_takes_a_self_join_on_its_join_role() {
        let mut ctx = all_channel_kinds();
        let owner = person();
        let (guest, member) = (person(), person());
        ctx.admission = Arc::new(Recorded {
            members: vec![member.did.clone()],
        });
        create_sealed_as(&ctx, &owner, Some("server")).await;
        let chan = ctx
            .store
            .get_channel_by_slug("#sealed")
            .unwrap()
            .unwrap()
            .id;

        assert!(
            matches!(
                join_sealed(&ctx, &guest).await,
                Err(IngestError::NotChannelOwner { .. })
            ),
            "a guest is below `member`"
        );
        assert!(!ctx.store.is_member_by_id(&chan, &guest.did).unwrap());
        join_sealed(&ctx, &member).await.unwrap();
        assert!(ctx.store.is_member_by_id(&chan, &member.did).unwrap());
    }

    /// The server role is checked when a join is, and never stored (JEP-0014
    /// rule 9): a DID that joined while it was a `member` keeps that
    /// membership after it becomes a `guest` (a server that stops counting
    /// aged proofs as membership), and later joins are held to the new role.
    #[tokio::test]
    async fn an_existing_membership_survives_a_role_change() {
        let mut ctx = all_channel_kinds();
        let owner = person();
        let (early, late) = (person(), person());
        ctx.admission = Arc::new(Recorded {
            members: vec![early.did.clone(), late.did.clone()],
        });
        create_sealed_as(&ctx, &owner, Some("server")).await;
        let chan = ctx
            .store
            .get_channel_by_slug("#sealed")
            .unwrap()
            .unwrap()
            .id;
        // The join publishes the next epoch's group info, so a later joiner
        // has one to commit against.
        let group = ctx.store.get_mls_group("#sealed").unwrap().unwrap();
        let (_, commit) = early.mls.join_external(&group.group_info.unwrap()).unwrap();
        plain(
            &ctx,
            &early,
            BlockKind::MemberAdd,
            serde_json::json!({
                "channel": "#sealed",
                "member_did": early.did,
                "mls_commit": b64(&commit.commit),
                "mls_group_info": b64(commit.group_info.as_ref().unwrap()),
                "mls_epoch": commit.epoch,
            }),
        )
        .await
        .unwrap();

        // Both are guests from now on.
        ctx.admission = Arc::new(Recorded { members: vec![] });
        assert!(
            matches!(
                join_sealed(&ctx, &late).await,
                Err(IngestError::NotChannelOwner { .. })
            ),
            "a join checked after the change is held to the new role"
        );
        assert!(!ctx.store.is_member_by_id(&chan, &late.did).unwrap());
        assert!(
            ctx.store.is_member_by_id(&chan, &early.did).unwrap(),
            "the earlier membership stays"
        );
    }

    /// The REST member route is a client of this server too: a self-join
    /// through it is held to the same server role as one over a connection.
    #[tokio::test]
    async fn a_self_join_through_the_member_route_meets_the_join_role() {
        let mut ctx = all_channel_kinds();
        let owner = person();
        let (guest, member) = (person(), person());
        ctx.admission = Arc::new(Recorded {
            members: vec![member.did.clone()],
        });
        create_sealed_as(&ctx, &owner, Some("server")).await;
        let chan = ctx
            .store
            .get_channel_by_slug("#sealed")
            .unwrap()
            .unwrap()
            .id;
        let join = |who: &Person| {
            let group = ctx.store.get_mls_group("#sealed").unwrap().unwrap();
            let (_, commit) = who.mls.join_external(&group.group_info.unwrap()).unwrap();
            signed_parts(
                &who.key,
                BlockKind::MemberAdd,
                jig_core::EncryptionSuite::Unencrypted,
                serde_json::json!({
                    "channel": "#sealed",
                    "member_did": who.did,
                    "mls_commit": b64(&commit.commit),
                }),
            )
        };

        let (mb, cb, sig) = join(&guest);
        assert!(
            matches!(
                do_ingest(&ctx, mb, cb, sig, IngestSource::AdminEndpoint).await,
                Err(IngestError::NotChannelOwner { .. })
            ),
            "a guest is below `member`"
        );
        assert!(!ctx.store.is_member_by_id(&chan, &guest.did).unwrap());
        let (mb, cb, sig) = join(&member);
        do_ingest(&ctx, mb, cb, sig, IngestSource::AdminEndpoint)
            .await
            .unwrap();
        assert!(ctx.store.is_member_by_id(&chan, &member.did).unwrap());
    }

    /// Rule 11: a `private` channel takes no self-join, whatever the role.
    #[tokio::test]
    async fn a_private_channel_takes_no_self_join() {
        let mut ctx = all_channel_kinds();
        let owner = person();
        let member = person();
        ctx.admission = Arc::new(Recorded {
            members: vec![member.did.clone()],
        });
        create_sealed_as(&ctx, &owner, Some("private")).await;
        assert!(matches!(
            join_sealed(&ctx, &member).await,
            Err(IngestError::NotChannelOwner { .. })
        ));
    }

    fn seq_of(ctx: &IngestContext, cid: &str) -> u64 {
        ctx.store.get_ingest_record(cid).unwrap().unwrap().seq
    }

    /// Rule 5: this server creates only the channels it sequences. A create
    /// naming another sequencer is refused and leaves nothing behind; one
    /// naming none is local, stored with this server's DID.
    #[tokio::test]
    async fn a_channel_create_naming_another_sequencer_is_refused() {
        let ctx = roles_ctx();
        let owner = person();
        let elsewhere = did_of(&random_signing_key());
        let refused = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#theirs", "sequencer": elsewhere}),
        )
        .await;
        match refused {
            Err(IngestError::NotSequencer { sequencer, server }) => {
                assert_eq!(sequencer, elsewhere);
                assert_eq!(server, ctx.server_did.to_did_jig_string());
            }
            other => panic!("expected NotSequencer, got {other:?}"),
        }
        assert!(ctx.store.get_channel_by_slug("#theirs").unwrap().is_none());

        let not_a_did = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#bad", "sequencer": "server.example"}),
        )
        .await;
        assert!(
            matches!(not_a_did, Err(IngestError::InvalidTerms { ref field, .. }) if field == "sequencer"),
            "got {not_a_did:?}"
        );
    }

    #[tokio::test]
    async fn a_channel_create_names_its_sequencer() {
        let ctx = roles_ctx();
        let owner = person();
        // Submitted here, a create must name this server: one signed for a
        // server is valid on no other.
        let refused = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#mine", "sequencer": null}),
        )
        .await;
        assert!(
            matches!(refused, Err(IngestError::SequencerRequired { .. })),
            "{refused:?}"
        );
        assert!(ctx.store.get_channel_by_slug("#mine").unwrap().is_none());
        let cid = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#mine"}),
        )
        .await
        .unwrap();
        let row = ctx.store.get_channel_by_id(&cid).unwrap().unwrap();
        assert_eq!(row.sequencer_did, ctx.server_did.to_did_jig_string());
        assert!(row.co_owners.is_empty());

        // Naming this server explicitly is the same channel shape, and the
        // co-owners are kept once each and without the creator.
        let co = person();
        let cid = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#ours",
                "sequencer": ctx.server_did.to_did_jig_string(),
                "co_owners": [co.did, co.did, owner.did]}),
        )
        .await
        .unwrap();
        // A DID in signed terms is in its one canonical spelling: another
        // spelling of the same key is refused, not read as it.
        let recased = co.did.to_uppercase().replacen("DID:JIG:Z", "did:jig:z", 1);
        let bad = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#recased", "co_owners": [recased]}),
        )
        .await;
        assert!(
            matches!(bad, Err(IngestError::InvalidTerms { ref field, .. }) if field == "co_owners"),
            "{bad:?}"
        );
        let row = ctx.store.get_channel_by_id(&cid).unwrap().unwrap();
        assert_eq!(row.sequencer_did, ctx.server_did.to_did_jig_string());
        assert_eq!(row.co_owners, vec![co.did.clone()]);

        let bad = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#worse", "co_owners": "did:jig:zNotAList"}),
        )
        .await;
        assert!(
            matches!(bad, Err(IngestError::InvalidTerms { ref field, .. }) if field == "co_owners"),
            "got {bad:?}"
        );
    }

    /// A carried channel with the same slug (inserted directly: carried
    /// channels arrive by contract in a later slice) does not take the slug
    /// from this server, and slug-named blocks land in the local one.
    #[tokio::test]
    async fn a_carried_channel_does_not_shadow_a_local_slug() {
        let ctx = roles_ctx();
        ctx.store
            .adopt_local_sequencer(&ctx.server_did.to_did_jig_string())
            .unwrap();
        ctx.store
            .upsert_channel(&crate::persist::StoredChannel {
                id: "bafy_carried".to_string(),
                slug: "#shared".to_string(),
                visibility: "open".to_string(),
                created_at: 0,
                owner_did: "did:jig:zFarOwner".to_string(),
                suite: "none".to_string(),
                sequencer_did: did_of(&random_signing_key()),
                co_owners: Vec::new(),
                tiering: crate::persist::ChannelTiering::current("open", "none"),
            })
            .unwrap();
        let owner = person();
        let local = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#shared"}),
        )
        .await
        .expect("the slug is free among this server's channels");
        let post = plain(
            &ctx,
            &owner,
            BlockKind::TextRender,
            serde_json::json!({"channel": "#shared", "body": "hi"}),
        )
        .await
        .unwrap();
        let stored = ctx.store.get_block(&post).unwrap().unwrap();
        assert_eq!(stored.channel_id.as_deref(), Some(local.as_str()));
    }

    /// Rule 7b: an admin holds `membership` but not the owner role. Its
    /// member-add passes; its role-assign is refused; the owner's passes.
    /// `who` ends local adds at `ctx`'s server (JEP-0017 R2), as its
    /// `PUT /api/v1/local-adds` stores it.
    fn end_local_adds(ctx: &IngestContext, who: &str, seq: u64, allow: bool) {
        ctx.store
            .put_local_adds(
                who,
                seq,
                allow,
                b"marker",
                &ctx.server_did.to_did_jig_string(),
                1,
            )
            .unwrap();
    }

    /// The same, from inside the next landing: past ingest's early check,
    /// so only the check in the landing itself can refuse the add.
    fn end_local_adds_before_landing(ctx: &IngestContext, who: &str, seq: u64) {
        let store = ctx.store.clone();
        let server = ctx.server_did.to_did_jig_string();
        let who = who.to_string();
        super::BEFORE_LANDING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                store
                    .put_local_adds(&who, seq, false, b"marker", &server, 1)
                    .unwrap();
            }));
        });
    }

    fn blocks_in(ctx: &IngestContext, channel_id: &str) -> usize {
        ctx.store
            .list_blocks_by_channel_id(channel_id, 1000, None)
            .unwrap()
            .len()
    }

    /// JEP-0017 rule 16 on the owner's plain path: a member who has ended
    /// local adds is not added, at ingest's early check or inside the
    /// landing, and nothing of the block is stored. `allow = true` undoes it.
    #[tokio::test]
    async fn a_member_who_ended_local_adds_is_not_added_on_the_plain_path() {
        let ctx = roles_ctx();
        let (owner, bob) = (person(), person());
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();
        let add = || {
            plain(
                &ctx,
                &owner,
                BlockKind::MemberAdd,
                serde_json::json!({"channel_id": chan, "member_did": bob.did}),
            )
        };
        let before = blocks_in(&ctx, &chan);

        end_local_adds(&ctx, &bob.did, 1, false);
        match add().await {
            Err(IngestError::MemberDeclined { member, slug }) => {
                assert_eq!(
                    (member.as_str(), slug.as_str()),
                    (bob.did.as_str(), "#team")
                );
            }
            other => panic!("refused at the early check: {other:?}"),
        }
        end_local_adds(&ctx, &bob.did, 2, true);
        end_local_adds_before_landing(&ctx, &bob.did, 3);
        assert!(
            matches!(add().await, Err(IngestError::MemberDeclined { .. })),
            "refused inside the landing"
        );
        assert!(!ctx.store.is_member_by_id(&chan, &bob.did).unwrap());
        assert_eq!(blocks_in(&ctx, &chan), before, "no block stored");

        end_local_adds(&ctx, &bob.did, 4, true);
        add().await.expect("allow = true at a higher seq undoes it");
        assert!(ctx.store.is_member_by_id(&chan, &bob.did).unwrap());
    }

    /// The role path: an admin's add of a member who has ended local adds
    /// is refused inside the guarded landing, and nothing is written.
    #[tokio::test]
    async fn a_member_who_ended_local_adds_is_not_added_on_the_role_path() {
        let ctx = roles_ctx();
        let (owner, admin, bob) = (person(), person(), person());
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();
        plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        )
        .await
        .unwrap();
        let before = blocks_in(&ctx, &chan);
        end_local_adds_before_landing(&ctx, &bob.did, 1);
        let added = plain(
            &ctx,
            &admin,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": bob.did}),
        )
        .await;
        assert!(
            matches!(added, Err(IngestError::MemberDeclined { .. })),
            "{added:?}"
        );
        assert!(!ctx.store.is_member_by_id(&chan, &bob.did).unwrap());
        assert_eq!(blocks_in(&ctx, &chan), before);
    }

    /// The encrypted path: the add is refused inside the MLS landing's
    /// transaction, so the group does not advance either.
    #[tokio::test]
    async fn a_member_who_ended_local_adds_is_not_added_to_an_encrypted_channel() {
        let ctx = all_channel_kinds();
        let (owner, bob) = (person(), person());
        let gid = create_sealed(&ctx, &owner).await;
        let chan = ctx
            .store
            .get_channel_by_slug("#sealed")
            .unwrap()
            .unwrap()
            .id;
        let epoch = ctx.store.get_mls_group("#sealed").unwrap().unwrap().epoch;
        end_local_adds_before_landing(&ctx, &bob.did, 1);
        let kp = bob.mls.key_packages(1, false).unwrap().remove(0);
        let c = owner.mls.add(&gid, &kp, &bob.did).unwrap();
        let added = submit(
            &ctx,
            &owner,
            BlockKind::MemberAdd,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": bob.did,
                "mls_commit": b64(&c.commit), "mls_welcome": b64(c.welcome.as_ref().unwrap()),
                "mls_group_info": b64(c.group_info.as_ref().unwrap()), "mls_epoch": c.epoch}),
        )
        .await;
        assert!(
            matches!(added, Err(IngestError::MemberDeclined { .. })),
            "{added:?}"
        );
        assert!(!ctx.store.is_member_by_id(&chan, &bob.did).unwrap());
        assert_eq!(
            ctx.store.get_mls_group("#sealed").unwrap().unwrap().epoch,
            epoch,
            "the group did not advance"
        );
    }

    /// R2 governs being added by others: a member who has ended local adds
    /// still joins by its own external commit.
    #[tokio::test]
    async fn a_member_who_ended_local_adds_still_joins_by_itself() {
        let mut ctx = all_channel_kinds();
        let (owner, bob) = (person(), person());
        ctx.admission = Arc::new(Recorded {
            members: vec![bob.did.clone()],
        });
        create_sealed_as(&ctx, &owner, Some("server")).await;
        let chan = ctx
            .store
            .get_channel_by_slug("#sealed")
            .unwrap()
            .unwrap()
            .id;
        end_local_adds(&ctx, &bob.did, 1, false);
        join_sealed(&ctx, &bob)
            .await
            .expect("a self-join is not an add");
        assert!(ctx.store.is_member_by_id(&chan, &bob.did).unwrap());
    }

    #[tokio::test]
    async fn an_admin_adds_members_but_only_an_owner_assigns_roles() {
        let ctx = roles_ctx();
        let owner = person();
        let admin = person();
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();

        let before = plain(
            &ctx,
            &admin,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": "did:jig:zFriend"}),
        )
        .await;
        assert!(
            matches!(before, Err(IngestError::NotChannelOwner { .. })),
            "not an admin yet: {before:?}"
        );

        plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        )
        .await
        .expect("an owner assigns roles");

        plain(
            &ctx,
            &admin,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": "did:jig:zFriend"}),
        )
        .await
        .expect("an admin holds the membership right");
        assert!(ctx.store.is_member_by_id(&chan, "did:jig:zFriend").unwrap());

        let promote = plain(
            &ctx,
            &admin,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": "did:jig:zFriend"}),
        )
        .await;
        match promote {
            Err(IngestError::MissingRight { right, sender, .. }) => {
                assert_eq!(right, "owner");
                assert_eq!(sender, admin.did);
            }
            other => panic!("an admin cannot make an admin; got {other:?}"),
        }
        let archive = plain(
            &ctx,
            &admin,
            BlockKind::ChannelArchive,
            serde_json::json!({"channel_id": chan}),
        )
        .await;
        assert!(
            matches!(archive, Err(IngestError::NotChannelOwner { .. })),
            "archive stays owner-only: {archive:?}"
        );
    }

    /// A `key-link` block (JEP-0005 rule 7b), signed by `new`, linking `old`
    /// to it for `channel`, or for `audience` when given.
    fn key_link(
        old: &Person,
        new: &Person,
        channel: &str,
        audience: Option<jig_core::key_link::Audience>,
    ) -> serde_json::Value {
        let id: cid::Cid = channel.parse().unwrap();
        let audience = audience.unwrap_or(jig_core::key_link::Audience::Channel {
            channel_id: id.to_bytes(),
        });
        let link =
            jig_core::key_link::SignedKeyLink::sign(&old.key, &new.key, audience, 1_700_000_000)
                .unwrap();
        serde_json::to_value(
            jig_core::sequencer_move::KeyLinkBlock {
                channel_id: channel.to_string(),
                link,
            }
            .to_metadata(),
        )
        .unwrap()
    }

    /// A key link lands with its membership move, in one transaction
    /// (JEP-0005 rule 7b): if the new DID became a member after the link was
    /// checked, the member's link is refused at landing and nothing of it is
    /// written; its author stays the member it was.
    #[tokio::test]
    async fn a_key_link_whose_membership_cannot_move_at_landing_is_refused_whole() {
        let ctx = test_ctx_allowing(&["channel-create", "member-add", "key-link"]);
        let (owner, member, member2) = (person(), person(), person());
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();
        plain(
            &ctx,
            &owner,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": member.did}),
        )
        .await
        .unwrap();
        let head = ctx.store.chain_head_seq(&chan).unwrap();
        let store = ctx.store.clone();
        let (channel_id, new_did) = (chan.clone(), member2.did.clone());
        super::BEFORE_LANDING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                store
                    .upsert_membership(&crate::persist::StoredMembership {
                        channel_id,
                        member_did: new_did,
                        role: "member".to_string(),
                        joined_at: 0,
                        source_block_cid: "elsewhere".to_string(),
                    })
                    .unwrap();
            }));
        });
        let linked = plain(
            &ctx,
            &member2,
            BlockKind::KeyLink,
            key_link(&member, &member2, &chan, None),
        )
        .await;
        assert!(
            matches!(linked, Err(IngestError::KeyLinkRefused { .. })),
            "{linked:?}"
        );
        assert!(ctx.store.is_member_by_id(&chan, &member.did).unwrap());
        assert_eq!(ctx.store.chain_head_seq(&chan).unwrap(), head);
    }

    /// JEP-0005 rule 7b: from a key link's `seq`, the old DID's role,
    /// membership and root are the new DID's, and the old DID holds nothing.
    /// The creator rule carries across: the creator's new DID cannot be
    /// removed. A link with nothing to move, one that would merge two
    /// standings, a second link from a DID linked away, and a link scoped to
    /// anything but this channel are refused.
    #[tokio::test]
    async fn a_key_link_moves_roles_membership_and_the_creator_rule() {
        let ctx = test_ctx_allowing(&[
            "channel-create",
            "member-add",
            "member-remove",
            "channel-archive",
            "role-assign",
            "key-link",
        ]);
        let (owner, owner2) = (person(), person());
        let (admin, admin2) = (person(), person());
        let (member, member2) = (person(), person());
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();
        plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        )
        .await
        .unwrap();
        plain(
            &ctx,
            &owner,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": member.did}),
        )
        .await
        .unwrap();
        let add = |who: &'static str| serde_json::json!({"channel_id": chan, "member_did": who});

        // The admin's role moves.
        plain(
            &ctx,
            &admin2,
            BlockKind::KeyLink,
            key_link(&admin, &admin2, &chan, None),
        )
        .await
        .expect("an admin links its key");
        plain(&ctx, &admin2, BlockKind::MemberAdd, add("did:jig:zOne"))
            .await
            .expect("the new key holds the role");
        let old = plain(&ctx, &admin, BlockKind::MemberAdd, add("did:jig:zTwo")).await;
        assert!(
            matches!(old, Err(IngestError::NotChannelOwner { .. })),
            "the old key holds nothing: {old:?}"
        );

        // A member's membership moves.
        plain(
            &ctx,
            &member2,
            BlockKind::KeyLink,
            key_link(&member, &member2, &chan, None),
        )
        .await
        .expect("a member links its key");
        assert!(!ctx.store.is_member_by_id(&chan, &member.did).unwrap());
        assert!(ctx.store.is_member_by_id(&chan, &member2.did).unwrap());

        // The creator's root moves, and stays fixed.
        plain(
            &ctx,
            &owner2,
            BlockKind::KeyLink,
            key_link(&owner, &owner2, &chan, None),
        )
        .await
        .expect("the creator links its key");
        plain(
            &ctx,
            &owner2,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": "did:jig:zOne"}),
        )
        .await
        .expect("the creator's new key assigns roles");
        let retired = plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": "did:jig:zTwo"}),
        )
        .await;
        assert!(retired.is_err(), "the creator's old key: {retired:?}");
        // A sequencer move is judged by these rights, read over the whole
        // chain this server holds (JEP-0005 rule 11a): the old key is no
        // owner, so it moves nothing. No hole in owner history is possible
        // here, unlike a reader's ([`jig_client`'s `MoveUnverified`]).
        let row = ctx.store.get_channel_by_id(&chan).unwrap().unwrap();
        assert!(
            !crate::roles::rights_at_channel(&ctx.store, &row, &owner.did, crate::roles::NEXT)
                .unwrap()
                .owner
        );
        assert!(
            crate::roles::rights_at_channel(&ctx.store, &row, &owner2.did, crate::roles::NEXT)
                .unwrap()
                .owner
        );
        let remove = plain(
            &ctx,
            &admin2,
            BlockKind::MemberRemove,
            serde_json::json!({"channel_id": chan, "member_did": owner2.did}),
        )
        .await;
        assert!(
            matches!(remove, Err(IngestError::NotChannelOwner { .. })),
            "the creator's new key is a root owner: {remove:?}"
        );
        let role = plain(
            &ctx,
            &owner2,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": owner2.did}),
        )
        .await;
        assert!(role.is_err(), "a root takes no role: {role:?}");

        // What a link may not do.
        let refused = |r: Result<String, IngestError>| {
            assert!(
                matches!(r, Err(IngestError::KeyLinkRefused { .. })),
                "{r:?}"
            );
        };
        let (stranger, fresh) = (person(), person());
        refused(
            plain(
                &ctx,
                &fresh,
                BlockKind::KeyLink,
                key_link(&stranger, &fresh, &chan, None),
            )
            .await,
        );
        refused(
            plain(
                &ctx,
                &member2,
                BlockKind::KeyLink,
                key_link(&admin2, &member2, &chan, None),
            )
            .await,
        );
        refused(
            plain(
                &ctx,
                &fresh,
                BlockKind::KeyLink,
                key_link(&owner, &fresh, &chan, None),
            )
            .await,
        );
        let elsewhere = jig_pipeline_test_other_channel();
        refused(
            plain(
                &ctx,
                &fresh,
                BlockKind::KeyLink,
                key_link(
                    &admin2,
                    &fresh,
                    &chan,
                    Some(jig_core::key_link::Audience::Channel {
                        channel_id: elsewhere.to_bytes(),
                    }),
                ),
            )
            .await,
        );
        // Signed by the old key: the author must be the link's new DID.
        refused(
            plain(
                &ctx,
                &admin2,
                BlockKind::KeyLink,
                key_link(&admin2, &fresh, &chan, None),
            )
            .await,
        );
    }

    /// A CID that names no channel here.
    fn jig_pipeline_test_other_channel() -> cid::Cid {
        jig_pipeline_label_cid("#elsewhere")
    }

    fn jig_pipeline_label_cid(label: &str) -> cid::Cid {
        crate::ingest_record::label_cid(label).parse().unwrap()
    }

    /// Rights are read as of the block's position in the chain, by record
    /// `seq`: a block the admin signed while it was one stays valid after
    /// the role is taken away, and its next membership block is refused.
    #[tokio::test]
    async fn rights_are_read_at_the_blocks_position_in_the_chain() {
        let ctx = roles_ctx();
        let owner = person();
        let admin = person();
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();
        let assign = plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        )
        .await
        .unwrap();
        let added = plain(
            &ctx,
            &admin,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": "did:jig:zEarly"}),
        )
        .await
        .unwrap();
        let unassign = plain(
            &ctx,
            &owner,
            BlockKind::RoleUnassign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        )
        .await
        .unwrap();
        let (s_assign, s_added, s_unassign) = (
            seq_of(&ctx, &assign),
            seq_of(&ctx, &added),
            seq_of(&ctx, &unassign),
        );
        assert!(s_assign < s_added && s_added < s_unassign);

        use crate::roles::{Rights, rights_at};
        let at = |seq| rights_at(&ctx.store, &chan, &admin.did, seq).unwrap();
        assert_eq!(at(s_assign), Rights::NONE, "a block does not see itself");
        assert_eq!(
            at(s_added),
            Rights::ADMIN,
            "the admin's add was signed in role"
        );
        assert_eq!(at(s_unassign), Rights::ADMIN);
        assert_eq!(at(s_unassign + 1), Rights::NONE);
        assert_eq!(
            rights_at(&ctx.store, &chan, &owner.did, 0).unwrap(),
            Rights::OWNER,
            "the creator is owner from the start"
        );
        assert!(
            ctx.store.is_member_by_id(&chan, "did:jig:zEarly").unwrap(),
            "the earlier add stands"
        );

        let late = plain(
            &ctx,
            &admin,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": "did:jig:zLate"}),
        )
        .await;
        assert!(
            matches!(late, Err(IngestError::NotChannelOwner { .. })),
            "after the unassign, the same DID's next membership block is refused: {late:?}"
        );
        assert!(!ctx.store.is_member_by_id(&chan, "did:jig:zLate").unwrap());
    }

    /// The creator and a co-owner the channel-create listed are root owners:
    /// no role block can name them, and the co-owner holds every right.
    #[tokio::test]
    async fn the_creator_and_a_co_owner_cannot_be_unassigned() {
        let ctx = roles_ctx();
        let owner = person();
        let co = person();
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team", "co_owners": [co.did]}),
        )
        .await
        .unwrap();
        for (signer, target) in [(&owner, &co), (&co, &owner), (&owner, &owner)] {
            let r = plain(
                &ctx,
                signer,
                BlockKind::RoleUnassign,
                serde_json::json!({"channel_id": chan, "role": "admin", "member": target.did}),
            )
            .await;
            match r {
                Err(IngestError::RootOwnerRole { member, .. }) => assert_eq!(member, target.did),
                other => panic!("a root owner's role is fixed; got {other:?}"),
            }
        }
        // The co-owner holds the owner role from the terms alone.
        let admin = person();
        plain(
            &ctx,
            &co,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        )
        .await
        .expect("a co-owner assigns roles");
        let leave = plain(
            &ctx,
            &co,
            BlockKind::MemberRemove,
            serde_json::json!({"channel_id": chan, "member_did": co.did}),
        )
        .await;
        assert!(
            matches!(leave, Err(IngestError::OwnerCannotLeave { .. })),
            "got {leave:?}"
        );
        let unknown = plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "owner", "member": admin.did}),
        )
        .await;
        assert!(
            matches!(unknown, Err(IngestError::UnknownRole { .. })),
            "got {unknown:?}"
        );
    }

    /// A role block on an encrypted channel is plaintext control plane and
    /// needs no MLS payload.
    #[tokio::test]
    async fn a_role_block_on_an_encrypted_channel_needs_no_commit() {
        let ctx = roles_ctx();
        let owner = person();
        create_sealed(&ctx, &owner).await;
        let admin = person();
        plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel": "#sealed", "role": "admin", "member": admin.did}),
        )
        .await
        .expect("role-assign on an mls channel");
    }

    /// JEP-0005 rule 7b, at the source: a control block is judged and
    /// sequenced under its channel's gate. An archive signed by the
    /// creator's old key, submitted while the creator's key link holds the
    /// gate, waits; the link lands; the archive is then judged after it and
    /// refused, and the channel stays. (Promote takes the same gate, but a
    /// tier is fixed, so it never lands.) The new key archives.
    #[tokio::test]
    async fn an_old_keys_archive_racing_its_key_link_is_refused() {
        let ctx = test_ctx_allowing(&["channel-create", "channel-archive", "key-link"]);
        let (owner, owner2) = (person(), person());
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();

        // The key link is in flight: it holds the channel's gate.
        let gate = ctx.store.gate_channel(&chan, true).await;
        let archive = plain(
            &ctx,
            &owner,
            BlockKind::ChannelArchive,
            serde_json::json!({"channel_id": chan}),
        );
        tokio::pin!(archive);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut archive)
                .await
                .is_err(),
            "the old key's archive waits at the gate, unjudged"
        );
        let (mb, cb, sig) = signed_parts(
            &owner2.key,
            BlockKind::KeyLink,
            jig_core::EncryptionSuite::Unencrypted,
            key_link(&owner, &owner2, &chan, None),
        );
        ctx.store
            .insert_block_sequenced(
                &StoredBlock {
                    cid: crate::ingest_record::label_cid("the link in the window"),
                    channel_id: Some(chan.clone()),
                    block_kind: "key-link".to_string(),
                    sender_did: owner2.did.clone(),
                    sender_sig: sig,
                    bundle_bytes: serde_json::to_vec(&(&mb, &cb)).unwrap(),
                    is_synthetic: true,
                    hlc_wall_ms: 0,
                    hlc_logical: 0,
                    hlc_origin: String::new(),
                    posted_at: 0,
                    origin_server: String::new(),
                    federated_from: None,
                },
                &crate::ingest_record::RecordSigner {
                    channel_id: chan.clone(),
                    key: &ctx.server_key,
                    ingest_wall_ms: 0,
                    ingest_logical: 0,
                },
            )
            .unwrap();
        drop(gate);

        let refused = archive.await;
        assert!(
            matches!(refused, Err(IngestError::NotChannelOwner { .. })),
            "judged after the link: {refused:?}"
        );
        assert!(ctx.store.get_channel_by_id(&chan).unwrap().is_some());
        plain(
            &ctx,
            &owner2,
            BlockKind::ChannelArchive,
            serde_json::json!({"channel_id": chan}),
        )
        .await
        .expect("the new key archives");
        assert!(ctx.store.get_channel_by_id(&chan).unwrap().is_none());
    }

    fn cid_of(parts: &(Vec<u8>, Vec<u8>, Vec<u8>)) -> String {
        jig_core::BlockBundle {
            manifest_bytes: &parts.0,
            code_bytes: &parts.1,
            resources: vec![],
        }
        .block_cid()
        .unwrap()
        .to_string()
    }

    /// Whether the block `cid` came to its channel's gate and, a while
    /// later, has still not passed it. Called from a landing hook.
    fn waits_at_gate(cid: &str) -> bool {
        let arrived = || super::AT_THE_GATE.lock().unwrap().iter().any(|c| c == cid);
        for _ in 0..500 {
            if arrived() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        arrived()
            && !super::PAST_THE_GATE
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == cid)
    }

    /// JEP-0005 rule 7b, for content: a post takes its channel's gate shared,
    /// so while a key link holds it exclusive, a post signed by the old key
    /// waits, unjudged, and is judged and ordered after the link. Wherever a
    /// poster's membership is checked, it is then checked against the moved
    /// membership.
    ///
    /// Today only a channel that is not open checks a poster's membership,
    /// and those are `mls`, which take no key link yet; a restricted
    /// plaintext channel is frozen. So this shows the order on an open
    /// channel, where the post is still accepted. The refusal follows with
    /// the MLS leaf swap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_old_keys_post_racing_its_key_link_is_judged_after_it() {
        let ctx = test_ctx_allowing(&["channel-create", "member-add", "text-render", "key-link"]);
        let (owner, member, member2) = (person(), person(), person());
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();
        plain(
            &ctx,
            &owner,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": member.did}),
        )
        .await
        .unwrap();
        let hi = serde_json::json!({"channel_id": chan, "body": "hi"});

        // The member's key link, through ingest. At its landing, with the
        // gate held exclusive, the old key's post is started on another
        // worker and given time: it waits at the gate, unjudged, and is
        // judged and ordered once the link has landed.
        let ctx = std::sync::Arc::new(ctx);
        let post = signed_parts(
            &member.key,
            BlockKind::TextRender,
            jig_core::EncryptionSuite::Unencrypted,
            hi,
        );
        let post_cid = jig_core::BlockBundle {
            manifest_bytes: &post.0,
            code_bytes: &post.1,
            resources: vec![],
        }
        .block_cid()
        .unwrap()
        .to_string();
        let (hook_ctx, channel, post_cid_hook) = (ctx.clone(), chan.clone(), post_cid.clone());
        let started: std::sync::Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<_>>>> =
            std::sync::Arc::default();
        let hook_started = started.clone();
        let held_unjudged = std::rc::Rc::new(std::cell::Cell::new(false));
        let seen = held_unjudged.clone();
        super::BEFORE_LANDING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let (m, c, sig) = post;
                let ctx = hook_ctx.clone();
                *hook_started.lock().unwrap() = Some(tokio::spawn(async move {
                    do_ingest(
                        &ctx,
                        m,
                        c,
                        sig,
                        IngestSource::LocalClient {
                            conn_id: 2,
                            tiers: true,
                        },
                    )
                    .await
                }));
                // Until the post has come to the gate, then a while longer.
                let arrived = || super::AT_THE_GATE.lock().unwrap().contains(&post_cid_hook);
                for _ in 0..500 {
                    if arrived() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                std::thread::sleep(std::time::Duration::from_millis(300));
                let past = super::PAST_THE_GATE
                    .lock()
                    .unwrap()
                    .contains(&post_cid_hook);
                seen.set(arrived() && !hook_ctx.store.gate_free_for_content(&channel) && !past);
            }));
        });
        let link = plain(
            &ctx,
            &member2,
            BlockKind::KeyLink,
            key_link(&member, &member2, &chan, None),
        )
        .await
        .expect("the member links its key");
        assert!(
            held_unjudged.get(),
            "the post comes to the gate and waits there, unjudged, while the key link lands"
        );
        let linked = ctx.store.get_ingest_record(&link).unwrap().unwrap();
        let task = started.lock().unwrap().take().expect("the post started");
        let posted = task.await.unwrap().expect("an open channel takes the post");
        assert_eq!(posted, post_cid);
        let posted = ctx.store.get_ingest_record(&posted).unwrap().unwrap();
        assert!(
            posted.seq > linked.seq,
            "judged and ordered after the link: {} then {}",
            linked.seq,
            posted.seq
        );
        // Content does not wait for content: two posts hold the shared gate
        // at once, and the second takes it while the first is held.
        let first = ctx.store.gate_channel(&chan, false).await;
        let second = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            ctx.store.gate_channel(&chan, false),
        )
        .await
        .expect("a second shared gate is taken while the first is held");
        drop((first, second));

        // A post waits at the gate: while a channel change holds it, the
        // post is not judged, and it lands once the change lets go.
        let held = ctx.store.gate_channel(&chan, true).await;
        let waiting = plain(
            &ctx,
            &member,
            BlockKind::TextRender,
            serde_json::json!({"channel_id": chan, "body": "after"}),
        );
        tokio::pin!(waiting);
        tokio::select! {
            landed = &mut waiting => panic!("a post went past a held gate: {landed:?}"),
            () = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
        }
        drop(held);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("the post lands once the gate is let go")
            .expect("an open channel takes the post");
    }

    /// JEP-0005 rule 7b: one key links to one other key in a channel. Two
    /// links from the same key, one started while the other is about to land,
    /// do not both land: a key link holds its channel's gate exclusive from
    /// its check through its landing, so the second waits, is judged after
    /// the first, and is refused as already linked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_key_links_from_one_key_racing_land_only_one() {
        let ctx = test_ctx_allowing(&["channel-create", "member-add", "key-link"]);
        let (owner, member, first_key, second_key) = (person(), person(), person(), person());
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();
        plain(
            &ctx,
            &owner,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": member.did}),
        )
        .await
        .unwrap();

        // At the first link's landing, the second is started on another
        // worker and given time to land before the first does, as it would
        // without the gate.
        let ctx = std::sync::Arc::new(ctx);
        let second = signed_parts(
            &second_key.key,
            BlockKind::KeyLink,
            jig_core::EncryptionSuite::Unencrypted,
            key_link(&member, &second_key, &chan, None),
        );
        let second_cid = cid_of(&second);
        let started: std::sync::Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<_>>>> =
            std::sync::Arc::default();
        let (hook_ctx, hook_started) = (ctx.clone(), started.clone());
        let waited = std::rc::Rc::new(std::cell::Cell::new(false));
        let seen_wait = waited.clone();
        let mut second = Some(second);
        super::BEFORE_LANDING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let Some((m, c, sig)) = second.take() else {
                    return;
                };
                let ctx = hook_ctx.clone();
                let task = tokio::spawn(async move {
                    do_ingest(
                        &ctx,
                        m,
                        c,
                        sig,
                        IngestSource::LocalClient {
                            conn_id: 2,
                            tiers: true,
                        },
                    )
                    .await
                });
                *hook_started.lock().unwrap() = Some(task);
                seen_wait.set(waits_at_gate(&second_cid));
            }));
        });
        plain(
            &ctx,
            &first_key,
            BlockKind::KeyLink,
            key_link(&member, &first_key, &chan, None),
        )
        .await
        .expect("the first link lands");
        assert!(
            waited.get(),
            "the second link comes to the gate and waits there while the first lands"
        );
        let task = started
            .lock()
            .unwrap()
            .take()
            .expect("the second link started");
        let refused = task.await.unwrap();
        assert!(
            matches!(&refused, Err(IngestError::KeyLinkRefused { detail }) if detail.contains("already linked")),
            "{refused:?}"
        );
    }

    /// #501 against #517's gate: a `member-remove` is judged on the membership
    /// it reads, then lands as a plain delete. A re-add of the same DID that
    /// landed between the two would be deleted with the old membership. The
    /// remove holds the channel's gate exclusive from its check through its
    /// landing, so the re-add, started while the remove is about to land,
    /// waits, lands after it, and survives.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_remove_racing_a_readd_of_the_same_did_leaves_the_readd() {
        let ctx = test_ctx_allowing(&["member-add", "member-remove"]);
        let owner = random_signing_key();
        let member = random_signing_key();
        let member_did = did_of(&member);
        let chan = seed_channel_owned_by(&ctx, "#hello", &did_of(&owner));
        let local = || IngestSource::LocalClient {
            conn_id: 1,
            tiers: true,
        };
        let join = |nonce: &str| {
            build_bundle_parts_with_meta(
                &member,
                BlockKind::MemberAdd,
                &[
                    ("channel", "#hello"),
                    ("member_did", &member_did),
                    ("nonce", nonce),
                ],
            )
        };
        // In, then out: the remove below is judged on no membership at all.
        let (m, c, sig) = join("first");
        let first = do_ingest(&ctx, m, c, sig, local()).await.unwrap();
        let (m, c, sig) = build_bundle_parts_with_meta(
            &member,
            BlockKind::MemberRemove,
            &[
                ("channel", "#hello"),
                ("member_did", &member_did),
                (crate::authorize_write::ENDS_KEY, &first),
            ],
        );
        do_ingest(&ctx, m, c, sig, local()).await.unwrap();
        assert!(!ctx.store.is_member("#hello", &member_did).unwrap());

        // The owner's remove of the DID, checked against that. At its landing
        // the re-add is started on another worker, and given time to land
        // before the remove does, as it would without the gate.
        let ctx = std::sync::Arc::new(ctx);
        let readd = join("again");
        let readd_cid = cid_of(&readd);
        let waited = std::rc::Rc::new(std::cell::Cell::new(false));
        let seen_wait = waited.clone();
        let started: std::sync::Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<_>>>> =
            std::sync::Arc::default();
        let (hook_ctx, hook_started, gate_held) = (
            ctx.clone(),
            started.clone(),
            std::rc::Rc::new(std::cell::Cell::new(false)),
        );
        let seen_held = gate_held.clone();
        let channel = chan.clone();
        super::BEFORE_LANDING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                seen_held.set(!hook_ctx.store.gate_free_for_content(&channel));
                let (m, c, sig) = readd;
                let ctx = hook_ctx.clone();
                let task = tokio::spawn(async move {
                    do_ingest(
                        &ctx,
                        m,
                        c,
                        sig,
                        IngestSource::LocalClient {
                            conn_id: 2,
                            tiers: true,
                        },
                    )
                    .await
                });
                *hook_started.lock().unwrap() = Some(task);
                seen_wait.set(waits_at_gate(&readd_cid));
            }));
        });
        let (m, c, sig) = build_bundle_parts_with_meta(
            &owner,
            BlockKind::MemberRemove,
            &[("channel", "#hello"), ("member_did", &member_did)],
        );
        do_ingest(&ctx, m, c, sig, local())
            .await
            .expect("the owner's remove lands");
        assert!(gate_held.get(), "the remove holds the gate at its landing");
        assert!(
            waited.get(),
            "the re-add comes to the gate and waits there while the remove lands"
        );
        let task = started.lock().unwrap().take().expect("the re-add started");
        let again = task
            .await
            .unwrap()
            .expect("the re-add lands after the remove");

        // The re-add is the membership now: the remove did not take it.
        let held = ctx
            .store
            .get_membership_by_id(&chan, &member_did)
            .unwrap()
            .expect("the re-added member stays");
        assert_eq!(held.source_block_cid, again);
    }

    /// A key link into a channel another server sequences is that server's
    /// to judge (JEP-0005 rule 7b): this server's copy of the chain may be
    /// behind, so it relays the link rather than refuse it.
    #[tokio::test]
    async fn a_key_link_on_a_carried_channel_is_relayed_not_judged() {
        let ctx = test_ctx_allowing(&["channel-create", "key-link"]);
        ctx.store
            .adopt_local_sequencer(&ctx.server_did.to_did_jig_string())
            .unwrap();
        let (owner, owner2) = (person(), person());
        let chan = crate::ingest_record::label_cid("carried");
        ctx.store
            .upsert_channel(&crate::persist::StoredChannel {
                id: chan.clone(),
                slug: "#carried".to_string(),
                visibility: "open".to_string(),
                created_at: 0,
                // The owner this server last saw; `owner` took it over in
                // history this server has not read yet.
                owner_did: "did:jig:zFarOwner".to_string(),
                suite: "none".to_string(),
                sequencer_did: did_of(&random_signing_key()),
                co_owners: Vec::new(),
                tiering: crate::persist::ChannelTiering::current("open", "none"),
            })
            .unwrap();
        // By this server's copy, `owner` has no standing to move.
        let linked = plain(
            &ctx,
            &owner2,
            BlockKind::KeyLink,
            key_link(&owner, &owner2, &chan, None),
        )
        .await;
        assert!(
            matches!(linked, Err(IngestError::CarriedChannel { .. })),
            "{linked:?}"
        );
    }

    /// The rejoin rule admits a member on the roster only: a member removed
    /// by `member-remove` loses its leaf and its roster entry together, so
    /// its external commit back into a private channel is refused by the
    /// write gate, not by a stale epoch.
    #[tokio::test]
    async fn a_removed_member_cannot_rejoin_a_private_channel() {
        let ctx = all_channel_kinds();
        let (alice, dave) = (person(), person());
        let gid = create_sealed(&ctx, &alice).await;
        add_to_sealed(&ctx, &alice, &dave, &gid).await;
        let removed = alice.mls.remove(&gid, &dave.did).unwrap();
        submit(
            &ctx,
            &alice,
            BlockKind::MemberRemove,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": dave.did,
                "mls_commit": b64(&removed.commit),
                "mls_group_info": b64(removed.group_info.as_ref().unwrap())}),
        )
        .await
        .unwrap();
        alice.mls.confirm(&gid).unwrap();
        assert!(!ctx.store.is_member("#sealed", &dave.did).unwrap());

        // The current group info, so only the write gate can refuse.
        let group = ctx.store.get_mls_group("#sealed").unwrap().unwrap();
        dave.mls.forget(&gid).unwrap();
        let (_, back) = dave
            .mls
            .join_external(group.group_info.as_ref().unwrap())
            .unwrap();
        let rejoin = submit(
            &ctx,
            &dave,
            BlockKind::MemberAdd,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": dave.did,
                "mls_commit": b64(&back.commit)}),
        )
        .await;
        assert!(
            matches!(rejoin, Err(IngestError::NotChannelOwner { .. })),
            "{rejoin:?}"
        );
        assert!(!ctx.store.is_member("#sealed", &dave.did).unwrap());
    }

    /// JEP-0005 rule 7b on an encrypted channel: the key link moves the
    /// roster; the new DID joins by its own external commit, which a private
    /// channel takes only because the roster lists it; then its client
    /// commits the old leaf out under the tidy-up rule. After that the old
    /// key reads nothing: the epoch after the join is sealed to it.
    #[tokio::test]
    async fn a_key_link_on_an_encrypted_channel_moves_the_roster_then_the_leaf() {
        let ctx = test_ctx_allowing(&[
            "text-render",
            "channel-create",
            "member-add",
            "member-remove",
            "key-link",
        ]);
        let (alice, bob, bob2) = (person(), person(), person());
        let gid = create_sealed(&ctx, &alice).await;
        add_to_sealed(&ctx, &alice, &bob, &gid).await;
        let chan = ctx
            .store
            .get_channel_by_slug("#sealed")
            .unwrap()
            .unwrap()
            .id;

        // The link: plaintext, no commit. The roster moves; the leaf stays.
        submit(
            &ctx,
            &bob2,
            BlockKind::KeyLink,
            jig_core::EncryptionSuite::Unencrypted,
            key_link(&bob, &bob2, &chan, None),
        )
        .await
        .expect("a key link on an encrypted channel");
        assert!(!ctx.store.is_member_by_id(&chan, &bob.did).unwrap());
        assert!(ctx.store.is_member_by_id(&chan, &bob2.did).unwrap());
        let in_group = |did: &str| {
            let group = ctx.store.get_mls_group("#sealed").unwrap().unwrap();
            jig_mls::delivery::members(&group.state, &group.group_id)
                .unwrap()
                .iter()
                .any(|m| m == did)
        };
        assert!(in_group(&bob.did) && !in_group(&bob2.did));

        // A stranger's external join into the private channel is refused;
        // the new DID's, on the roster, is taken.
        let stranger = person();
        let group = ctx.store.get_mls_group("#sealed").unwrap().unwrap();
        let (_, refused) = stranger
            .mls
            .join_external(group.group_info.as_ref().unwrap())
            .unwrap();
        let stranger_join = submit(
            &ctx,
            &stranger,
            BlockKind::MemberAdd,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": stranger.did,
                "mls_commit": b64(&refused.commit)}),
        )
        .await;
        assert!(stranger_join.is_err(), "{stranger_join:?}");
        let (_, joined) = bob2
            .mls
            .join_external(group.group_info.as_ref().unwrap())
            .unwrap();
        submit(
            &ctx,
            &bob2,
            BlockKind::MemberAdd,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": bob2.did,
                "mls_commit": b64(&joined.commit),
                "mls_group_info": b64(joined.group_info.as_ref().unwrap())}),
        )
        .await
        .expect("the new DID rejoins by its own external commit");
        assert!(in_group(&bob.did) && in_group(&bob2.did));

        // The new DID's client tidies the old leaf out: the old DID is no
        // member now, so the existing tidy-up rule admits it.
        let removed = bob2.mls.remove(&gid, &bob.did).unwrap();
        submit(
            &ctx,
            &bob2,
            BlockKind::MemberRemove,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": bob.did,
                "mls_commit": b64(&removed.commit)}),
        )
        .await
        .expect("the tidy-up removal of the old leaf");
        bob2.mls.confirm(&gid).unwrap();
        assert!(!in_group(&bob.did) && in_group(&bob2.did));

        // The old key follows the join epoch, then is out: the next epoch's
        // message is sealed to it.
        for c in [&joined.commit, &removed.commit] {
            alice.mls.apply_commit(&gid, c).unwrap();
        }
        bob.mls.apply_commit(&gid, &joined.commit).unwrap();
        let _ = bob.mls.apply_commit(&gid, &removed.commit);
        let (message, _) = alice.mls.encrypt(&gid, b"after the swap").unwrap();
        assert_eq!(
            bob2.mls.decrypt(&gid, &message).unwrap().plaintext,
            b"after the swap"
        );
        assert!(
            bob.mls.decrypt(&gid, &message).is_err(),
            "the old leaf reads nothing after the join epoch"
        );
    }

    /// JEP-0005 rule 7b, the creator's own link on an encrypted channel: the
    /// creator's old leaf is taken out once the new DID holds its place,
    /// though the channel's terms still name the old DID. The new DID, the
    /// root owner now, is still not removed by anyone.
    #[tokio::test]
    async fn a_root_owners_old_leaf_is_taken_out_after_its_key_link() {
        let ctx = test_ctx_allowing(&["channel-create", "member-add", "member-remove", "key-link"]);
        let (alice, alice2, bob) = (person(), person(), person());
        let gid = create_sealed(&ctx, &alice).await;
        add_to_sealed(&ctx, &alice, &bob, &gid).await;
        let chan = ctx
            .store
            .get_channel_by_slug("#sealed")
            .unwrap()
            .unwrap()
            .id;
        submit(
            &ctx,
            &alice2,
            BlockKind::KeyLink,
            jig_core::EncryptionSuite::Unencrypted,
            key_link(&alice, &alice2, &chan, None),
        )
        .await
        .expect("the creator links its key");
        let group = ctx.store.get_mls_group("#sealed").unwrap().unwrap();
        let (_, joined) = alice2
            .mls
            .join_external(group.group_info.as_ref().unwrap())
            .unwrap();
        submit(
            &ctx,
            &alice2,
            BlockKind::MemberAdd,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": alice2.did,
                "mls_commit": b64(&joined.commit),
                "mls_group_info": b64(joined.group_info.as_ref().unwrap())}),
        )
        .await
        .expect("the new DID rejoins");
        bob.mls.apply_commit(&gid, &joined.commit).unwrap();

        // Another member tidies the old leaf out under the tidy-up rule.
        let removed = bob.mls.remove(&gid, &alice.did).unwrap();
        submit(
            &ctx,
            &bob,
            BlockKind::MemberRemove,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": alice.did,
                "mls_commit": b64(&removed.commit)}),
        )
        .await
        .expect("the linked-away creator's old leaf is taken out");
        bob.mls.confirm(&gid).unwrap();

        // The root it carried stays fixed on the new DID.
        let again = bob.mls.remove(&gid, &alice2.did).unwrap();
        let root = submit(
            &ctx,
            &bob,
            BlockKind::MemberRemove,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel": "#sealed", "member_did": alice2.did,
                "mls_commit": b64(&again.commit)}),
        )
        .await;
        assert!(
            matches!(root, Err(IngestError::NotChannelOwner { .. })),
            "the new root owner is not removed: {root:?}"
        );
    }

    /// Sequence the owner's `role-unassign` of `admin` between the next
    /// block's write gate and its landing. Says whether it ran.
    fn unassign_before_landing(
        ctx: &IngestContext,
        owner: &Person,
        admin: &Person,
        chan: &str,
    ) -> std::rc::Rc<std::cell::Cell<bool>> {
        let (mb, cb, sig) = signed_parts(
            &owner.key,
            BlockKind::RoleUnassign,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        );
        let unassign = StoredBlock {
            cid: crate::ingest_record::label_cid("unassign in the window"),
            channel_id: Some(chan.to_string()),
            block_kind: "role-unassign".to_string(),
            sender_did: owner.did.clone(),
            sender_sig: sig,
            bundle_bytes: serde_json::to_vec(&(&mb, &cb)).unwrap(),
            is_synthetic: true,
            hlc_wall_ms: 0,
            hlc_logical: 0,
            hlc_origin: String::new(),
            posted_at: 0,
            origin_server: String::new(),
            federated_from: None,
        };
        let store = ctx.store.clone();
        let key = ctx.server_key.clone();
        let channel_id = chan.to_string();
        let ran = std::rc::Rc::new(std::cell::Cell::new(false));
        let ran_in_hook = ran.clone();
        super::BEFORE_LANDING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                ran_in_hook.set(true);
                store
                    .insert_block_sequenced(
                        &unassign,
                        &crate::ingest_record::RecordSigner {
                            channel_id,
                            key: &key,
                            ingest_wall_ms: 0,
                            ingest_logical: 0,
                        },
                    )
                    .unwrap();
            }));
        });
        ran
    }

    /// The rights check is atomic with sequencing (JEP-0005 rule 7b): an
    /// admin's member-add passes the write gate, then a role-unassign for
    /// that admin is sequenced before the add lands. The landing transaction
    /// folds the chain up to the seq the add would get, finds the role gone,
    /// and refuses it with the gate's own error. Nothing of it is written.
    #[tokio::test]
    async fn a_role_taken_away_before_landing_refuses_the_block() {
        let ctx = roles_ctx();
        let owner = person();
        let admin = person();
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();
        plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        )
        .await
        .unwrap();

        // The interleaving: between the gate and the landing, the owner's
        // role-unassign is sequenced.
        let ran = unassign_before_landing(&ctx, &owner, &admin, &chan);

        let add = plain(
            &ctx,
            &admin,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": "did:jig:zRacer"}),
        )
        .await;
        assert!(ran.get(), "the add passed the write gate's early check");
        match add {
            Err(IngestError::NotChannelOwner { kind, sender, .. }) => {
                assert_eq!(kind, "member-add");
                assert_eq!(sender, admin.did);
            }
            other => panic!("the add must be refused at landing; got {other:?}"),
        }
        assert!(!ctx.store.is_member_by_id(&chan, "did:jig:zRacer").unwrap());
        let chain = ctx.store.list_ingest_records_by_id(&chan, 0, 50).unwrap();
        assert_eq!(
            chain.last().map(|r| r.block_cid.as_str()),
            Some(crate::ingest_record::label_cid("unassign in the window").as_str()),
            "the refused add got no record and the chain has no gap"
        );
        assert_eq!(chain.len(), 3);

        // An owner's add needs no role and is not guarded.
        plain(
            &ctx,
            &owner,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": "did:jig:zRacer"}),
        )
        .await
        .unwrap();
        assert!(ctx.store.is_member_by_id(&chan, "did:jig:zRacer").unwrap());
    }

    /// A role that still holds at landing lets the guarded block through,
    /// with its effect applied in the same transaction.
    #[tokio::test]
    async fn a_guarded_member_remove_by_an_admin_lands_with_its_effect() {
        let ctx = roles_ctx();
        let owner = person();
        let admin = person();
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();
        plain(
            &ctx,
            &owner,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": chan, "member_did": "did:jig:zGone"}),
        )
        .await
        .unwrap();
        plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        )
        .await
        .unwrap();
        let rm = plain(
            &ctx,
            &admin,
            BlockKind::MemberRemove,
            serde_json::json!({"channel_id": chan, "member_did": "did:jig:zGone"}),
        )
        .await
        .unwrap();
        assert!(!ctx.store.is_member_by_id(&chan, "did:jig:zGone").unwrap());
        assert!(ctx.store.get_ingest_record(&rm).unwrap().is_some());
        assert!(!ctx.store.get_receipts_for_block(&rm).unwrap().is_empty());
    }

    /// Co-owners are members, with role `owner`, like the creator.
    #[tokio::test]
    async fn a_co_owner_is_a_member_from_the_creation_block() {
        let ctx = roles_ctx();
        let owner = person();
        let co = person();
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team", "co_owners": [co.did]}),
        )
        .await
        .unwrap();
        let members = ctx.store.list_members(&chan).unwrap();
        for did in [&owner.did, &co.did] {
            let m = members
                .iter()
                .find(|m| &m.member_did == did)
                .unwrap_or_else(|| panic!("{did} must be a member"));
            assert_eq!(m.role, "owner");
        }
    }

    // ---- Channel tiers (JEP-0014) -----------------------------------------

    fn tiers_ctx() -> IngestContext {
        test_ctx_allowing(&[
            "text-render",
            "channel-create",
            "member-add",
            "channel-archive",
            "channel-promote",
        ])
    }

    /// A block signed as a client that predates tiers signs it: no fixture
    /// fills in `tier`.
    fn untiered(
        key: &SigningKey,
        kind: BlockKind,
        meta: serde_json::Value,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let did = Did::from_ed25519_pubkey(key.verifying_key().as_bytes());
        let mut manifest = BlockManifest::builder()
            .version(Version::new(0, 1, 0))
            .author(Author {
                did,
                public_key: None,
                roles: vec![],
            })
            .build()
            .unwrap()
            .with_kind(kind);
        if let serde_json::Value::Object(map) = meta {
            manifest.metadata.extend(map);
        }
        name_the_test_server(kind, &mut manifest.metadata);
        let manifest_bytes = manifest.to_canonical_bytes().unwrap();
        let code_bytes: Vec<u8> = vec![];
        let canonical = serde_json::to_vec(&(&manifest_bytes, &code_bytes)).unwrap();
        let sig = key.sign(&canonical).to_bytes().to_vec();
        (manifest_bytes, code_bytes, sig)
    }

    fn create_manifest(meta: serde_json::Value) -> BlockManifest {
        let mut manifest = BlockManifest::builder()
            .version(Version::new(0, 1, 0))
            .author(Author {
                did: Did::from_ed25519_pubkey(random_signing_key().verifying_key().as_bytes()),
                public_key: None,
                roles: vec![],
            })
            .build()
            .unwrap()
            .with_kind(BlockKind::ChannelCreate);
        if let serde_json::Value::Object(map) = meta {
            manifest.metadata.extend(map);
        }
        manifest
    }

    /// Rule 1: an old client's `open` plaintext create is refused, not read as
    /// `public`, because that client cannot show the label. Nothing is stored.
    #[tokio::test]
    async fn an_untiered_plaintext_open_create_is_unknown_tier() {
        let ctx = tiers_ctx();
        let who = person();
        // The same refusals whether or not the connection asked for tiers:
        // `tiers` gates posting to `public`, not creating.
        for tiers in [true, false] {
            for meta in [
                serde_json::json!({"slug": "#old"}),
                serde_json::json!({"slug": "#old", "visibility": "open"}),
                serde_json::json!({"slug": "#old", "visibility": "open", "suite": "none"}),
            ] {
                let (mb, cb, sig) = untiered(&who.key, BlockKind::ChannelCreate, meta.clone());
                let refused = do_ingest(
                    &ctx,
                    mb,
                    cb,
                    sig,
                    IngestSource::LocalClient { conn_id: 1, tiers },
                )
                .await;
                assert!(
                    matches!(refused, Err(IngestError::UnknownTier { .. })),
                    "{meta}: {refused:?}"
                );
            }
            assert!(ctx.store.get_channel_by_slug("#old").unwrap().is_none());
            // A suite this build does not know is the suite gate's, with its own
            // code, even on an `open` create without `tier`.
            let (mb, cb, sig) = untiered(
                &who.key,
                BlockKind::ChannelCreate,
                serde_json::json!({"slug": "#old", "visibility": "open", "suite": "rot13"}),
            );
            let refused = do_ingest(
                &ctx,
                mb,
                cb,
                sig,
                IngestSource::LocalClient { conn_id: 1, tiers },
            )
            .await;
            assert!(
                matches!(refused, Err(IngestError::UnknownSuite { .. })),
                "{refused:?}"
            );
            // A restricted one without `tier` is still the suite gate's (D25).
            let (mb, cb, sig) = untiered(
                &who.key,
                BlockKind::ChannelCreate,
                serde_json::json!({"slug": "#old", "visibility": "restricted"}),
            );
            let refused = do_ingest(
                &ctx,
                mb,
                cb,
                sig,
                IngestSource::LocalClient { conn_id: 1, tiers },
            )
            .await;
            assert!(
                matches!(refused, Err(IngestError::RestrictedRequiresMls { .. })),
                "{refused:?}"
            );
        }
    }

    /// Rule 1's mapping for an old client's encrypted creates: `restricted`
    /// `mls` is `private`, `open` `mls` is `server` with `join = guest`.
    #[test]
    fn untiered_encrypted_creates_map_by_rule_1() {
        use jig_core::tier::{JoinRole, Tier};
        let private = tier_terms(&create_manifest(
            serde_json::json!({"slug": "#a", "visibility": "restricted", "suite": "mls"}),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(private, crate::persist::ChannelTiering::of(Tier::Private));
        let server = tier_terms(&create_manifest(
            serde_json::json!({"slug": "#a", "visibility": "open", "suite": "mls"}),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(server.tier, Tier::Server.into());
        assert_eq!(server.join, Some(JoinRole::Guest));
        assert_eq!(
            tier_terms(&create_manifest(serde_json::json!({"slug": "#a"}))).unwrap(),
            None
        );
    }

    #[test]
    fn tier_terms_are_checked() {
        use jig_core::tier::{HistoryPolicy, JoinRole, JoinServers, Tier};
        let terms = |meta| tier_terms(&create_manifest(meta));
        let field = |r: Result<_, IngestError>| match r {
            Err(IngestError::InvalidTerms { field, .. }) => field,
            other => panic!("expected INVALID_TERMS, got {other:?}"),
        };

        // Defaults by tier.
        let server = terms(serde_json::json!({"slug": "#a", "tier": "server", "suite": "mls"}))
            .unwrap()
            .unwrap();
        assert_eq!(server.join, Some(JoinRole::Member));
        assert_eq!(server.join_servers, None);
        let shared = terms(
            serde_json::json!({"slug": "#a", "tier": "shared", "suite": "mls",
            "join": "guest", "join_servers": "granted", "history": "members-may-share"}),
        )
        .unwrap()
        .unwrap();
        assert_eq!(shared.join, Some(JoinRole::Guest));
        assert_eq!(shared.join_servers, Some(JoinServers::Granted));
        assert_eq!(shared.history, HistoryPolicy::MembersMayShare);
        let public = terms(serde_json::json!({"slug": "#a", "tier": "public"}))
            .unwrap()
            .unwrap();
        assert_eq!(public, crate::persist::ChannelTiering::of(Tier::Public));

        // An unknown tier, a tier that is not a string.
        for bad in [
            serde_json::json!("secret"),
            serde_json::json!("Public"),
            serde_json::json!(1),
        ] {
            assert!(
                matches!(
                    terms(serde_json::json!({"slug": "#a", "tier": bad})),
                    Err(IngestError::UnknownTier { .. })
                ),
                "{bad}"
            );
        }
        // Rule 3: the suite fits the tier.
        for (tier, suite) in [
            ("public", "mls"),
            ("private", "none"),
            ("server", "none"),
            ("shared", "none"),
        ] {
            assert!(
                matches!(
                    terms(serde_json::json!({"slug": "#a", "tier": tier, "suite": suite})),
                    Err(IngestError::TierSuiteMismatch { .. })
                ),
                "{tier} under {suite}"
            );
        }
        // A tier without a suite is plaintext, so only `public` takes it.
        assert!(matches!(
            terms(serde_json::json!({"slug": "#a", "tier": "private"})),
            Err(IngestError::TierSuiteMismatch { .. })
        ));
        // The terms belong to their tiers.
        assert_eq!(
            field(terms(
                serde_json::json!({"slug": "#a", "tier": "private", "suite": "mls", "join": "guest"})
            )),
            "join"
        );
        assert_eq!(
            field(terms(
                serde_json::json!({"slug": "#a", "tier": "server", "suite": "mls", "join_servers": "owner"})
            )),
            "join_servers"
        );
        assert_eq!(
            field(terms(
                serde_json::json!({"slug": "#a", "tier": "server", "suite": "mls", "join": "stranger"})
            )),
            "join"
        );
        assert_eq!(
            field(terms(
                serde_json::json!({"slug": "#a", "tier": "public", "history": "members-may-share"})
            )),
            "history"
        );
        assert_eq!(
            field(terms(
                serde_json::json!({"slug": "#a", "tier": "server", "suite": "mls", "from_dm": "bafy"})
            )),
            "from_dm"
        );
        assert_eq!(
            field(terms(
                serde_json::json!({"slug": "#a", "tier": "private", "suite": "mls", "successor_of": ""})
            )),
            "successor_of"
        );
        // A link names a channel by its canonical id, never by slug.
        assert_eq!(
            field(terms(
                serde_json::json!({"slug": "#a", "tier": "private", "suite": "mls", "from_dm": "#dm/ab"})
            )),
            "from_dm"
        );
        let linked = jig_core::canonical_cid::of(b"a frozen channel").to_string();
        let successor = terms(
            serde_json::json!({"slug": "#a", "tier": "private", "suite": "mls", "successor_of": linked}),
        )
        .unwrap()
        .unwrap();
        assert_eq!(successor.successor_of.as_deref(), Some(linked.as_str()));
        // `visibility`, when present, is the tier's.
        assert_eq!(
            field(terms(
                serde_json::json!({"slug": "#a", "tier": "private", "suite": "mls", "visibility": "open"})
            )),
            "visibility"
        );
        assert_eq!(
            field(terms(
                serde_json::json!({"slug": "#a", "tier": "public", "visibility": "restricted"})
            )),
            "visibility"
        );
        // No tier terms without a tier.
        assert_eq!(
            field(terms(
                serde_json::json!({"slug": "#a", "suite": "mls", "join": "guest"})
            )),
            "join"
        );
    }

    /// The stored row carries the tier, and the visibility clients that
    /// predate tiers go by is the tier's, whatever the block left out.
    #[tokio::test]
    async fn a_tiered_channel_is_stored_with_its_tier_and_its_tiers_visibility() {
        let ctx = tiers_ctx();
        let owner = person();
        let cid = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#pub", "tier": "public"}),
        )
        .await
        .unwrap();
        let row = ctx.store.get_channel_by_id(&cid).unwrap().unwrap();
        assert_eq!(
            row.tiering,
            crate::persist::ChannelTiering::of(jig_core::tier::Tier::Public)
        );
        assert_eq!(row.visibility, "open");
        assert_eq!(row.suite, "none");
    }

    /// Rule 2: the tier is fixed, so `channel-promote` is refused whoever
    /// signs it.
    #[tokio::test]
    async fn a_channel_is_never_promoted() {
        let ctx = tiers_ctx();
        let owner = person();
        let cid = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#pub"}),
        )
        .await
        .unwrap();
        let promote = plain(
            &ctx,
            &owner,
            BlockKind::ChannelPromote,
            serde_json::json!({"channel_id": cid}),
        )
        .await;
        assert!(
            matches!(promote, Err(IngestError::TierFixed { .. })),
            "{promote:?}"
        );
    }

    /// Rule 22: a frozen channel takes nothing new but its owner's archive.
    #[tokio::test]
    async fn a_frozen_channel_takes_nothing_but_its_owners_archive() {
        let ctx = tiers_ctx();
        let owner = person();
        let stranger = person();
        let frozen = crate::ingest_record::label_cid("a frozen channel");
        ctx.store
            .upsert_channel(&crate::persist::StoredChannel {
                id: frozen.clone(),
                slug: "#old".to_string(),
                visibility: "open".to_string(),
                created_at: 1,
                owner_did: owner.did.clone(),
                suite: "none".to_string(),
                sequencer_did: String::new(),
                co_owners: Vec::new(),
                tiering: crate::persist::ChannelTiering::legacy("#old", "open", "none"),
            })
            .unwrap();
        for (who, kind, meta) in [
            (
                &owner,
                BlockKind::TextRender,
                serde_json::json!({"channel_id": frozen, "body": "hi"}),
            ),
            (
                &owner,
                BlockKind::MemberAdd,
                serde_json::json!({"channel_id": frozen, "member_did": stranger.did}),
            ),
            (
                &stranger,
                BlockKind::TextRender,
                serde_json::json!({"channel_id": frozen, "body": "hi"}),
            ),
        ] {
            let refused = plain(&ctx, who, kind, meta).await;
            assert!(
                matches!(refused, Err(IngestError::ChannelFrozen { .. })),
                "{kind:?}: {refused:?}"
            );
        }
        let not_owner = plain(
            &ctx,
            &stranger,
            BlockKind::ChannelArchive,
            serde_json::json!({"channel_id": frozen}),
        )
        .await;
        assert!(
            matches!(not_owner, Err(IngestError::NotChannelOwner { .. })),
            "{not_owner:?}"
        );
        plain(
            &ctx,
            &owner,
            BlockKind::ChannelArchive,
            serde_json::json!({"channel_id": frozen}),
        )
        .await
        .expect("the owner archives a frozen channel");
    }

    /// Rule 5: a client that did not ask for tiers reads a `public` channel
    /// but does not post to it. Channel changes, other tiers and the server's
    /// own blocks are not its gate's.
    #[tokio::test]
    async fn a_client_without_tiers_does_not_post_to_a_public_channel() {
        let ctx = tiers_ctx();
        let owner = person();
        let public = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#news"}),
        )
        .await
        .unwrap();
        let post = |source: IngestSource, body: &str| {
            let (mb, cb, sig) = signed_parts(
                &owner.key,
                BlockKind::TextRender,
                jig_core::EncryptionSuite::Unencrypted,
                serde_json::json!({"channel_id": public, "body": body}),
            );
            do_ingest(&ctx, mb, cb, sig, source)
        };
        let old = post(
            IngestSource::LocalClient {
                conn_id: 2,
                tiers: false,
            },
            "from an old client",
        )
        .await;
        match old {
            Err(IngestError::TierUnsupported { slug }) => assert_eq!(slug, "#news"),
            other => panic!("expected TIER_UNSUPPORTED, got {other:?}"),
        }
        post(
            IngestSource::LocalClient {
                conn_id: 3,
                tiers: true,
            },
            "from a current one",
        )
        .await
        .expect("a client that knows tiers posts");
        post(IngestSource::AdminEndpoint, "from the server")
            .await
            .expect("the server posts");
        let (mb, cb, sig) = signed_parts(
            &owner.key,
            BlockKind::MemberAdd,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"channel_id": public, "member_did": person().did}),
        );
        do_ingest(
            &ctx,
            mb,
            cb,
            sig,
            IngestSource::LocalClient {
                conn_id: 2,
                tiers: false,
            },
        )
        .await
        .expect("membership is not content");
    }

    fn tiered_row(
        id: &str,
        slug: &str,
        owner: &str,
        tiering: crate::persist::ChannelTiering,
    ) -> crate::persist::StoredChannel {
        crate::persist::StoredChannel {
            id: id.to_string(),
            slug: slug.to_string(),
            visibility: "restricted".to_string(),
            created_at: 1,
            owner_did: owner.to_string(),
            suite: "none".to_string(),
            sequencer_did: String::new(),
            co_owners: Vec::new(),
            tiering,
        }
    }

    fn member_of(ctx: &IngestContext, channel_id: &str, did: &str) {
        ctx.store
            .upsert_membership(&crate::persist::StoredMembership {
                channel_id: channel_id.to_string(),
                member_did: did.to_string(),
                role: "member".to_string(),
                joined_at: 1,
                source_block_cid: channel_id.to_string(),
            })
            .unwrap();
    }

    /// Rule 18: a 1:1 adds the other of its pair, and nobody else.
    #[tokio::test]
    async fn a_dm_adds_only_the_other_of_its_pair() {
        let ctx = tiers_ctx();
        let (a, b, c) = (person(), person(), person());
        let dm = crate::ingest_record::label_cid("a dm");
        let slug = jig_core::dm::dm_slug(&a.did, &b.did);
        ctx.store
            .upsert_channel(&tiered_row(
                &dm,
                &slug,
                &a.did,
                crate::persist::ChannelTiering::of(jig_core::tier::Tier::Private),
            ))
            .unwrap();
        member_of(&ctx, &dm, &a.did);
        let add = |who: &str| {
            plain(
                &ctx,
                &a,
                BlockKind::MemberAdd,
                serde_json::json!({"channel_id": dm, "member_did": who}),
            )
        };
        match add(&c.did).await {
            Err(IngestError::DmIsAPair {
                slug: refused,
                member,
            }) => {
                assert_eq!(refused, slug);
                assert_eq!(member, c.did);
            }
            other => panic!("expected DM_IS_A_PAIR, got {other:?}"),
        }
        add(&b.did).await.expect("the other of the pair is added");
        // A legacy `#dm/` channel already holding three takes no further
        // adds, not even of the pair.
        member_of(&ctx, &dm, &c.did);
        assert!(matches!(
            add(&b.did).await,
            Err(IngestError::DmIsAPair { .. })
        ));
    }

    /// Rule 18 across key links (rule 7b): a 1:1 takes the DID either of its
    /// pair linked to, each rejoining under its new key, and still nobody
    /// else.
    #[tokio::test]
    async fn a_dm_takes_the_new_key_of_either_of_its_pair() {
        let ctx = test_ctx_allowing(&["channel-create", "member-add", "key-link"]);
        let (a, b, a2, b2, c) = (person(), person(), person(), person(), person());
        let dm = crate::ingest_record::label_cid("a dm");
        let slug = jig_core::dm::dm_slug(&a.did, &b.did);
        ctx.store
            .upsert_channel(&tiered_row(
                &dm,
                &slug,
                &a.did,
                crate::persist::ChannelTiering::of(jig_core::tier::Tier::Private),
            ))
            .unwrap();
        member_of(&ctx, &dm, &a.did);
        member_of(&ctx, &dm, &b.did);
        for (old, new, what) in [(&b, &b2, "the member"), (&a, &a2, "the creator")] {
            plain(&ctx, new, BlockKind::KeyLink, key_link(old, new, &dm, None))
                .await
                .unwrap_or_else(|e| panic!("{what} links its key: {e:?}"));
            plain(
                &ctx,
                new,
                BlockKind::MemberAdd,
                serde_json::json!({"channel_id": dm, "member_did": new.did}),
            )
            .await
            .unwrap_or_else(|e| panic!("{what}'s new key rejoins: {e:?}"));
        }
        assert!(matches!(
            plain(
                &ctx,
                &a2,
                BlockKind::MemberAdd,
                serde_json::json!({"channel_id": dm, "member_did": c.did}),
            )
            .await,
            Err(IngestError::DmIsAPair { .. })
        ));
    }

    /// Rule 19: `from_dm` names a 1:1 here that the creator is in.
    #[test]
    fn from_dm_names_a_dm_the_creator_is_in() {
        use crate::persist::ChannelTiering;
        use jig_core::tier::Tier;
        let ctx = tiers_ctx();
        let (a, b, c) = (person(), person(), person());
        let dm = crate::ingest_record::label_cid("a dm");
        ctx.store
            .upsert_channel(&tiered_row(
                &dm,
                &jig_core::dm::dm_slug(&a.did, &b.did),
                &a.did,
                ChannelTiering::of(Tier::Private),
            ))
            .unwrap();
        member_of(&ctx, &dm, &a.did);
        let room = crate::ingest_record::label_cid("a room");
        ctx.store
            .upsert_channel(&tiered_row(
                &room,
                "#room",
                &a.did,
                ChannelTiering::of(Tier::Private),
            ))
            .unwrap();
        member_of(&ctx, &room, &a.did);
        let group = |from: &str| ChannelTiering {
            from_dm: Some(from.to_string()),
            ..ChannelTiering::of(Tier::Private)
        };
        check_linked_channels(&ctx.store, &group(&dm), &a.did).expect("a's 1:1");
        // A legacy `#dm/` channel of three is a group, not a 1:1.
        let grown = crate::ingest_record::label_cid("a grown dm");
        ctx.store
            .upsert_channel(&tiered_row(
                &grown,
                &jig_core::dm::dm_slug(&a.did, &c.did),
                &a.did,
                ChannelTiering::of(Tier::Private),
            ))
            .unwrap();
        for who in [&a.did, &b.did, &c.did] {
            member_of(&ctx, &grown, who);
        }
        for (from, who) in [
            (dm.as_str(), &c.did),
            (grown.as_str(), &a.did),
            (room.as_str(), &a.did),
            ("bafy_nowhere", &a.did),
        ] {
            assert!(
                matches!(
                    check_linked_channels(&ctx.store, &group(from), who),
                    Err(IngestError::InvalidTerms { ref field, .. }) if field == "from_dm"
                ),
                "{from} for {who}"
            );
        }
    }

    /// Rule 23: a frozen channel's owner creates its encrypted successor.
    #[test]
    fn a_successor_is_an_owners_encrypted_channel_after_a_frozen_one() {
        use crate::persist::ChannelTiering;
        use jig_core::tier::Tier;
        let ctx = tiers_ctx();
        let (owner, other) = (person(), person());
        let frozen = crate::ingest_record::label_cid("frozen");
        ctx.store
            .upsert_channel(&tiered_row(
                &frozen,
                "#old",
                &owner.did,
                ChannelTiering::legacy("#old", "open", "none"),
            ))
            .unwrap();
        let live = crate::ingest_record::label_cid("live");
        ctx.store
            .upsert_channel(&tiered_row(
                &live,
                "#new",
                &owner.did,
                ChannelTiering::of(Tier::Public),
            ))
            .unwrap();
        let successor = |of: &str, tier: Tier| ChannelTiering {
            successor_of: Some(of.to_string()),
            ..ChannelTiering::of(tier)
        };
        for tier in [Tier::Private, Tier::Server, Tier::Shared] {
            check_linked_channels(&ctx.store, &successor(&frozen, tier), &owner.did)
                .unwrap_or_else(|e| panic!("{tier}: {e}"));
        }
        // Archived first, it still has a successor.
        ctx.store.archive_channel_by_id(&frozen, 2).unwrap();
        check_linked_channels(&ctx.store, &successor(&frozen, Tier::Private), &owner.did)
            .expect("an archived frozen channel");
        for (of, tier, who) in [
            (frozen.as_str(), Tier::Public, &owner.did),
            (frozen.as_str(), Tier::Private, &other.did),
            (live.as_str(), Tier::Private, &owner.did),
            ("bafy_nowhere", Tier::Private, &owner.did),
        ] {
            assert!(
                matches!(
                    check_linked_channels(&ctx.store, &successor(of, tier), who),
                    Err(IngestError::InvalidTerms { ref field, .. }) if field == "successor_of"
                ),
                "{of} as {tier} for {who}"
            );
        }
    }

    /// Rules 19 and 23 through ingest: a create naming a 1:1 that is not
    /// there, or another owner's frozen channel, is refused and not stored.
    #[tokio::test]
    async fn ingest_refuses_a_create_linked_to_the_wrong_channel() {
        use crate::persist::ChannelTiering;
        let ctx = tiers_ctx();
        let (owner, other) = (person(), person());
        let frozen = crate::ingest_record::label_cid("frozen");
        ctx.store
            .upsert_channel(&tiered_row(
                &frozen,
                "#old",
                &owner.did,
                ChannelTiering::legacy("#old", "open", "none"),
            ))
            .unwrap();
        let nowhere = crate::ingest_record::label_cid("no such dm");
        for (key, field, id) in [
            ("from_dm", "from_dm", nowhere.as_str()),
            ("successor_of", "successor_of", frozen.as_str()),
        ] {
            let (mb, cb, sig) = signed_parts(
                &other.key,
                BlockKind::ChannelCreate,
                jig_core::EncryptionSuite::Mls,
                serde_json::json!({"slug": "#linked", "suite": "mls", "tier": "private", key: id}),
            );
            let refused = do_ingest(
                &ctx,
                mb,
                cb,
                sig,
                IngestSource::LocalClient {
                    conn_id: 1,
                    tiers: true,
                },
            )
            .await;
            assert!(
                matches!(refused, Err(IngestError::InvalidTerms { field: ref f, .. }) if f == field),
                "{key}: {refused:?}"
            );
            assert!(ctx.store.get_channel_by_slug("#linked").unwrap().is_none());
        }
    }

    // ---- Slug grammar (jig_core::slug) ------------------------------------

    async fn create_from(
        ctx: &IngestContext,
        key: &SigningKey,
        slug: &str,
        source: IngestSource,
    ) -> Result<String, IngestError> {
        let (mb, cb, sig) = signed_parts(
            key,
            BlockKind::ChannelCreate,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"slug": slug, "visibility": "open"}),
        );
        do_ingest(ctx, mb, cb, sig, source).await
    }

    fn local() -> IngestSource {
        IngestSource::LocalClient {
            conn_id: 1,
            tiers: true,
        }
    }

    fn invalid_slug(r: &Result<String, IngestError>) -> bool {
        matches!(r, Err(IngestError::InvalidSlug { .. }))
    }

    #[tokio::test]
    async fn a_create_outside_the_slug_grammar_is_refused_never_lowercased() {
        let ctx = roles_ctx();
        let who = random_signing_key();
        let max = format!("#{}", "a".repeat(64));
        for slug in ["#general", "#dev-ops", "#a", max.as_str()] {
            create_from(&ctx, &who, slug, local())
                .await
                .unwrap_or_else(|e| panic!("{slug}: {e}"));
        }
        let too_long = format!("#{}", "a".repeat(65));
        for slug in [
            "#General",
            "#café",
            "＃x",
            "#a\u{200d}b",
            "#a b",
            too_long.as_str(),
            "#",
            "#-lead",
            "#team/ops",
        ] {
            let r = create_from(&ctx, &who, slug, local()).await;
            assert!(invalid_slug(&r), "{slug:?}: {r:?}");
        }
        assert!(
            ctx.store.get_channel_by_slug("#general").unwrap().is_some()
                && ctx.store.get_channel_by_slug("#General").unwrap().is_none(),
            "a refused slug is not created under a lowercased spelling"
        );
    }

    /// `#email/` threads are the email bridge's: only a bridge-sourced create
    /// is taken. Not from a client, which could otherwise squat a DID pair's
    /// thread before the bridge.
    #[tokio::test]
    async fn an_email_thread_is_created_only_through_the_bridge() {
        let ctx = roles_ctx();
        let who = random_signing_key();
        let thread = &format!("#email/{}", "0011223344556677".repeat(4));
        let r = create_from(&ctx, &who, thread, local()).await;
        assert!(invalid_slug(&r), "client: {r:?}");
        let r = create_from(&ctx, &who, thread, IngestSource::AdminEndpoint).await;
        assert!(invalid_slug(&r), "admin endpoint: {r:?}");
        assert!(ctx.store.get_channel_by_slug(thread).unwrap().is_none());

        create_from(&ctx, &who, thread, IngestSource::Bridge)
            .await
            .expect("the bridge creates its thread");
        for bad in [
            &format!("#EMAIL/{}", "0011223344556677".repeat(4)),
            "#email/0011223344556677",
            "#email/xyz",
        ] {
            let r = create_from(&ctx, &who, bad, IngestSource::Bridge).await;
            assert!(invalid_slug(&r), "{bad}: {r:?}");
        }
    }

    #[tokio::test]
    async fn a_jig_slug_is_the_servers_alone() {
        let ctx = roles_ctx();
        let user = random_signing_key();
        for slug in ["#jig/manifest", "#JIG/manifest", "#Jig/manifest"] {
            let r = create_from(&ctx, &user, slug, local()).await;
            assert!(invalid_slug(&r), "{slug}: {r:?}");
        }
        let server_key = ctx.server_key.clone();
        let r = create_from(&ctx, &server_key, "#JIG/manifest", local()).await;
        assert!(
            invalid_slug(&r),
            "not canonical, even for the server: {r:?}"
        );
        create_from(&ctx, &server_key, "#jig/manifest", local())
            .await
            .expect("the server creates its own #jig/ channel");
    }

    #[tokio::test]
    async fn a_dm_slug_is_created_only_through_the_dm_rule() {
        let ctx = roles_ctx();
        let alice = person();
        let bob = person();
        let r = create_from(&ctx, &alice.key, "#dm/xyz", local()).await;
        assert!(invalid_slug(&r), "{r:?}");
        // The 16-digit shape of earlier releases is refused, not read.
        let r = create_from(&ctx, &alice.key, "#dm/0011223344556677", local()).await;
        assert!(invalid_slug(&r), "{r:?}");
        let r = create_from(
            &ctx,
            &alice.key,
            &format!("#Dm/{}", "0011223344556677".repeat(4)),
            local(),
        )
        .await;
        assert!(invalid_slug(&r), "{r:?}");

        // A well-formed DM slug still answers to the DM rule: an open,
        // plaintext create of it is refused there.
        let slug = jig_core::dm::dm_slug(&alice.did, &bob.did);
        let r = create_from(&ctx, &alice.key, &slug, local()).await;
        assert!(
            matches!(
                r,
                Err(IngestError::MissingMetadata { .. }) | Err(IngestError::MlsRejected { .. })
            ),
            "{r:?}"
        );

        let created = alice.mls.create_group().unwrap();
        submit(
            &ctx,
            &alice,
            BlockKind::ChannelCreate,
            jig_core::EncryptionSuite::Unencrypted,
            serde_json::json!({"slug": slug, "visibility": "restricted", "suite": "mls",
                "dm_peer": bob.did,
                "mls_group_info": b64(&created.group_info),
                "mls_ratchet_tree": b64(&created.ratchet_tree)}),
        )
        .await
        .expect("one of the pair creates their DM");
    }

    /// The grammar is for new channels. A row from before it keeps its slug
    /// and stays reachable by exact match.
    #[tokio::test]
    async fn a_grandfathered_slug_stays_readable_and_writable() {
        let ctx = roles_ctx();
        let id = seed_channel(&ctx, "#Old");
        assert_eq!(
            ctx.store.get_channel_by_slug("#Old").unwrap().map(|c| c.id),
            Some(id.clone())
        );
        assert!(ctx.store.get_channel_by_slug("#old").unwrap().is_none());
        let who = person();
        let post = plain(
            &ctx,
            &who,
            BlockKind::TextRender,
            serde_json::json!({"channel": "#Old", "body": "still here"}),
        )
        .await
        .unwrap();
        assert_eq!(
            ctx.store.get_block(&post).unwrap().unwrap().channel_id,
            Some(id.clone())
        );
        assert_eq!(
            ctx.store
                .list_blocks_by_channel_id(&id, 10, None)
                .unwrap()
                .len(),
            1
        );
    }

    // ---- The share flow's blocks (JEP-0005 rules 7-11) --------------------

    /// A share needs the `share` right at its position in the chain, and only
    /// the channel's sequencer, this server, records what came of it.
    #[tokio::test]
    async fn a_share_needs_the_right_and_only_the_sequencer_records_the_contract() {
        use base64::Engine as _;
        use jig_core::contract::{ContractAccept, ContractOffer, Grant, ManifestRef};
        let ctx = test_ctx_allowing(&[
            "channel-create",
            "role-assign",
            "channel-share",
            "channel-unshare",
            "contract-accept",
        ]);
        let owner = person();
        let admin = person();
        let follower = random_signing_key();
        let follower_did = did_of(&follower);
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#shared"}),
        )
        .await
        .unwrap();
        let share = serde_json::json!({"channel_id": chan, "to": follower_did, "grant": "write"});

        let before = plain(&ctx, &admin, BlockKind::ChannelShare, share.clone()).await;
        assert!(
            matches!(before, Err(IngestError::MissingRight { ref right, .. }) if right == "share"),
            "no role yet: {before:?}"
        );
        plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        )
        .await
        .unwrap();
        plain(&ctx, &admin, BlockKind::ChannelShare, share)
            .await
            .expect("an admin holds the share right");
        let unnamed = plain(
            &ctx,
            &admin,
            BlockKind::ChannelUnshare,
            serde_json::json!({"channel_id": chan}),
        )
        .await;
        assert!(
            matches!(unnamed, Err(IngestError::BadContractBlock { .. })),
            "an unshare names its server: {unnamed:?}"
        );

        // The record of the follower's accept, signed by this server.
        let channel_id = chan.parse::<cid::Cid>().unwrap();
        let offer = ContractOffer::sign(
            &ctx.server_key,
            &follower_did,
            channel_id,
            Grant::Write,
            vec![],
            vec![],
            ManifestRef {
                cid: channel_id,
                seq: 1,
            },
            vec![],
        );
        let accept = ContractAccept::sign(
            &follower,
            &offer,
            ManifestRef {
                cid: channel_id,
                seq: 2,
            },
            vec![],
            vec![],
        );
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let record = serde_json::json!({
            "channel_id": chan,
            "to": follower_did,
            "offer": b64(&offer.envelope),
            "accept": b64(&accept.envelope),
        });
        let by_owner = plain(&ctx, &owner, BlockKind::ContractAccept, record.clone()).await;
        assert!(
            matches!(by_owner, Err(IngestError::SequencerOnly { .. })),
            "the channel's owner is not its sequencer: {by_owner:?}"
        );
        let (mb, cb, sig) = signed_parts(
            &ctx.server_key,
            BlockKind::ContractAccept,
            jig_core::EncryptionSuite::Unencrypted,
            record,
        );
        do_ingest(&ctx, mb, cb, sig, IngestSource::AdminEndpoint)
            .await
            .expect("the sequencer records the accept");
    }

    /// The share right is guarded at landing like `membership`: an admin
    /// unassigned between the gate and the landing shares nothing.
    #[tokio::test]
    async fn a_share_right_taken_away_before_landing_refuses_the_share() {
        let ctx = test_ctx_allowing(&[
            "channel-create",
            "role-assign",
            "role-unassign",
            "channel-share",
        ]);
        let owner = person();
        let admin = person();
        let chan = plain(
            &ctx,
            &owner,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#team"}),
        )
        .await
        .unwrap();
        plain(
            &ctx,
            &owner,
            BlockKind::RoleAssign,
            serde_json::json!({"channel_id": chan, "role": "admin", "member": admin.did}),
        )
        .await
        .unwrap();
        let ran = unassign_before_landing(&ctx, &owner, &admin, &chan);
        let to = did_of(&random_signing_key());
        let share = plain(
            &ctx,
            &admin,
            BlockKind::ChannelShare,
            serde_json::json!({"channel_id": chan, "to": to, "grant": "read"}),
        )
        .await;
        assert!(ran.get(), "the share passed the write gate's early check");
        assert!(
            matches!(share, Err(IngestError::MissingRight { ref right, .. }) if right == "share"),
            "the share must be refused at landing; got {share:?}"
        );
        let chain = ctx.store.list_ingest_records_by_id(&chan, 0, 50).unwrap();
        assert_eq!(chain.len(), 3, "create, assign, and the unassign: no share");
    }

    /// What a share discloses (JEP-0005 Security Considerations, PV-05). On a
    /// restricted MLS channel the server reads a share's `{to, grant}`, which
    /// it needs to make the offer, and nothing of the content around it: an
    /// application message on the same channel stays ciphertext to it. A
    /// share cannot be sent encrypted instead, since the server must read it.
    #[tokio::test]
    async fn a_share_on_an_encrypted_channel_discloses_its_target_and_grant_only() {
        let ctx = test_ctx_allowing(&[
            "channel-create",
            "member-add",
            "text-render",
            "channel-share",
        ]);
        let owner = person();
        let bob = person();
        // Only a `shared` channel is shared with another server.
        let gid = create_sealed_as(&ctx, &owner, Some("shared")).await;
        add_to_sealed(&ctx, &owner, &bob, &gid).await;
        let to = did_of(&random_signing_key());

        let share = plain(
            &ctx,
            &owner,
            BlockKind::ChannelShare,
            serde_json::json!({"channel": "#sealed", "to": to, "grant": "write"}),
        )
        .await
        .expect("a share is a plaintext control block on an mls channel");
        let stored = ctx.store.get_block(&share).unwrap().unwrap();
        let (manifest_bytes, _): (Vec<u8>, Vec<u8>) =
            serde_json::from_slice(&stored.bundle_bytes).unwrap();
        let manifest: BlockManifest = serde_json::from_slice(&manifest_bytes).unwrap();
        assert_eq!(
            crate::contracts::share_request(BlockKind::ChannelShare, &manifest).unwrap(),
            crate::contracts::ShareRequest {
                to: to.clone(),
                grant: Some(jig_core::contract::Grant::Write),
            },
            "the server reads the target and the grant"
        );
        let mut keys: Vec<_> = manifest.metadata.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["channel", "grant", "to"], "and nothing else");

        let (msg, _) = owner.mls.encrypt(&gid, b"the plan").unwrap();
        let post = submit(
            &ctx,
            &owner,
            BlockKind::TextRender,
            jig_core::EncryptionSuite::Mls,
            serde_json::json!({"channel": "#sealed", "mls_message": b64(&msg)}),
        )
        .await
        .unwrap();
        let stored = ctx.store.get_block(&post).unwrap().unwrap();
        assert!(
            !String::from_utf8_lossy(&stored.bundle_bytes).contains("the plan"),
            "the content around it stays ciphertext"
        );

        let (sealed_share, _) = owner.mls.encrypt(&gid, b"{}").unwrap();
        let hidden = submit(
            &ctx,
            &owner,
            BlockKind::ChannelShare,
            jig_core::EncryptionSuite::Mls,
            serde_json::json!({"channel": "#sealed", "to": to, "grant": "read",
                "mls_message": b64(&sealed_share)}),
        )
        .await;
        assert!(
            matches!(hidden, Err(IngestError::SuiteMismatch { .. })),
            "a share the server cannot read is refused: {hidden:?}"
        );
    }

    /// The server's share watcher (`Fanout::watch_kinds`) sees the share
    /// kinds and nothing else: a restricted MLS channel's membership blocks
    /// and application messages never reach it.
    #[tokio::test]
    async fn the_share_watcher_sees_shares_and_never_a_channels_content() {
        let ctx = test_ctx_allowing(&[
            "channel-create",
            "member-add",
            "text-render",
            "channel-share",
        ]);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ctx.fanout
            .watch_kinds(&[BlockKind::ChannelShare, BlockKind::ChannelUnshare], tx);
        let owner = person();
        let bob = person();
        // Only a `shared` channel is shared with another server.
        let gid = create_sealed_as(&ctx, &owner, Some("shared")).await;
        add_to_sealed(&ctx, &owner, &bob, &gid).await;
        let (msg, _) = owner.mls.encrypt(&gid, b"the plan").unwrap();
        submit(
            &ctx,
            &owner,
            BlockKind::TextRender,
            jig_core::EncryptionSuite::Mls,
            serde_json::json!({"channel": "#sealed", "mls_message": b64(&msg)}),
        )
        .await
        .unwrap();
        let share = plain(
            &ctx,
            &owner,
            BlockKind::ChannelShare,
            serde_json::json!({"channel": "#sealed", "to": did_of(&random_signing_key()), "grant": "read"}),
        )
        .await
        .unwrap();

        let mut seen = Vec::new();
        while let Ok((block, _)) = rx.try_recv() {
            seen.push((block.cid, block.block_kind));
        }
        assert_eq!(seen, [(share, "channel-share".to_string())]);
    }
}
