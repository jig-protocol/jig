//! WSS connection management for jig-client.
//!
//! Wraps tokio-tungstenite with the v0.0.2 envelope codec (from
//! jig-pipeline). One [`Client`] per server connection; reuse across
//! subscriptions. Per-origin HLC cursors are tracked so that a resumed
//! connection can eventually send `CatchUp { since_hlc }` to backfill missed
//! blocks — NOT YET WIRED: the cursors are placeholders and nothing sends
//! `CatchUp` today.
//!
//! There is also NO automatic reconnect: when the connection drops, every
//! [`BlockStream`] ends and further `submit` calls fail, so callers can
//! detect the loss and decide what to do (a supervising shell loop, for now).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use jig_pipeline::envelope::{
    Envelope, EnvelopeParseError, Frame, HlcCursor, ReceiptRef, Scope, SubscribeAuth,
};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_tungstenite::{connect_async_with_config, tungstenite::Message};
use url::Url;

use crate::blocks::BuiltBlock;
use crate::identity::Identity;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("failed to connect: {0}")]
    Connect(String),
    #[error("URL parse failed: {0}")]
    BadUrl(String),
    #[error("server returned error: code={code}, message={message}")]
    ServerError { code: String, message: String },
    #[error("connection closed before ack received")]
    ConnectionClosed,
    #[error("submit ack timed out after {0}s")]
    AckTimeout(u64),
    /// The welcome was missing, malformed, or contradicted itself. The socket
    /// is closed (4001) and nothing further was sent.
    #[error("handshake failed closed: {reason}")]
    HandshakeFailed {
        reason: String,
        /// The frame that failed, when one arrived.
        evidence: Option<String>,
    },
    /// The server signed that it speaks none of the versions or suites this
    /// client offered, and closed the connection (4002).
    #[error(
        "the server speaks none of what this client offered ({}): {}; it speaks versions {:?} and suites {:?}",
        .0.code, .0.message, .0.versions, .0.suites
    )]
    Incompatible(Box<jig_pipeline::handshake::VerifiedRefusal>),
    /// The server contradicted its signed welcome, or a signed refusal
    /// contradicted what this device pinned. The socket is closed (4003).
    #[error("the server contradicted what it signed: {}", .0.reason)]
    Contradiction(Contradiction),
    /// This device stopped the channel: its owner signed a fork of its
    /// history ([`ChannelFork`]). Nothing was sent.
    #[error("channel {0} is stopped on this device: its owner signed a fork of its history")]
    ChannelStopped(String),
    /// This client will not sign a request proof for the server: its welcome
    /// does not list `jig-request-auth-v2`. Nothing was sent.
    #[error(transparent)]
    Audience(#[from] crate::read_auth::AudienceError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Tungstenite(#[from] tokio_tungstenite::tungstenite::Error),
}

/// WSS client for a single server connection.
///
/// Construct via [`Client::connect`]; reuse the same client across
/// channel subscriptions and submissions. Internally drives reader +
/// writer tasks; the public API is fully `async` and message-based.
pub struct Client {
    identity: Arc<Identity>,
    write_tx: mpsc::UnboundedSender<Message>,
    /// Requests sent and not yet answered, in the order sent.
    asked: AskedQueue,
    pending_subscriptions: SubscriptionMap,
    last_cursors: Arc<Mutex<HashMap<String, HlcCursor>>>,
    /// Set by [`ReaderCleanup`] when the reader task exits. Lets `submit`
    /// and `subscribe_channel` fail fast instead of waiting on a socket
    /// nobody is reading.
    closed: Arc<AtomicBool>,
    server_url: String,
    submit_ack_timeout_seconds: u64,
    welcome: Option<jig_pipeline::handshake::VerifiedWelcome>,
    /// Set once the server contradicts its welcome. The connection is then
    /// closed, and every later call returns it.
    contradiction: Arc<StdMutex<Option<Contradiction>>>,
    on_contradiction: Option<ContradictionHook>,
    /// Ranges of channel chains this session skipped over, for the caller to
    /// fill from the records endpoint.
    gaps: Arc<StdMutex<Vec<ChainGap>>>,
    /// Small clock steps back this session accepted as the server's defect
    /// ([`crate::chain::ClockDefect`]), for the caller to show.
    clock_defects: Arc<StdMutex<Vec<crate::chain::ClockDefect>>>,
    /// Channels whose history this session refuses, by channel id: those
    /// stopped on this device before it connected and those whose owner it
    /// found signing a fork ([`ChannelFork`]).
    stopped_channels: Arc<StdMutex<HashSet<String>>>,
}

/// Entries of a channel's chain a live stream did not deliver: `from..to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainGap {
    pub channel_id: String,
    pub from: u64,
    pub to: u64,
}

/// Each channel's chain as this session has verified it, by channel id.
type ChainMap = Arc<StdMutex<HashMap<String, crate::chain::ChannelChain>>>;

fn lock_chains(
    map: &StdMutex<HashMap<String, crate::chain::ChannelChain>>,
) -> MutexGuard<'_, HashMap<String, crate::chain::ChannelChain>> {
    map.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn lock_gaps(gaps: &StdMutex<Vec<ChainGap>>) -> MutexGuard<'_, Vec<ChainGap>> {
    gaps.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Report `gap`, merged with any gap of the same channel waiting to be
/// taken that it overlaps or touches: heads passed on again, or further
/// ahead, widen one range instead of piling up copies. Disjoint ranges, and
/// other channels', stay apart.
fn report_gap(gaps: &StdMutex<Vec<ChainGap>>, mut gap: ChainGap) {
    let mut gaps = lock_gaps(gaps);
    gaps.retain(|g| {
        let joins = g.channel_id == gap.channel_id && g.from <= gap.to && gap.from <= g.to;
        if joins {
            gap.from = gap.from.min(g.from);
            gap.to = gap.to.max(g.to);
        }
        !joins
    });
    gaps.push(gap);
}

/// Who a fork of a carried channel belongs to ([`ChannelFork`]).
enum OwnerRoute {
    /// The owner's, at positions it sequenced: stop the channel.
    Stop(Box<crate::evidence::Proof>),
    /// Signed by the owner past a move of the channel's sequencer to another
    /// key: not the channel's records, so dropped.
    Drop,
    /// Neither: the server's, as for any other channel.
    Server,
}

/// Another head held ahead of the chain at `head`'s `seq`, with other
/// contents: both were held to the chain's signers, so the two are its
/// sequencer's, and the proof. `None` for the same record again.
fn ahead_fork(
    held: &[crate::chain::IngestRecord],
    head: &crate::chain::IngestRecord,
) -> Option<Box<crate::evidence::Proof>> {
    held.iter()
        .filter(|h| h.seq == head.seq && h.hash() != head.hash())
        .find_map(|h| {
            let proof = crate::chain::ChainProof {
                channel_id: head.channel_id.clone(),
                sequencer: head.sequencer.clone(),
                head: Some(h.clone()),
                record: head.clone(),
            };
            proof.verify().ok()?;
            Some(Box::new(crate::evidence::Proof::Chain(Box::new(proof))))
        })
}

fn lock_defects(
    defects: &StdMutex<Vec<crate::chain::ClockDefect>>,
) -> MutexGuard<'_, Vec<crate::chain::ClockDefect>> {
    defects
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The CID of a delivered bundle, or `None` when it does not decode; opening
/// the block refuses it then, so the record check has nothing to compare.
/// How often a client sends one channel's head (JEP-0002 rule 10).
pub const HEAD_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// The most heads kept for a channel this session holds no chain of yet,
/// and the most such channels: a server sends a subscriber the heads it holds
/// before the first block, which is what starts the chain.
const PENDING_HEADS: usize = 8;
const PENDING_HEAD_CHANNELS: usize = 16;

/// Keep `heads`, past `channel_id`'s chain, with those kept for it already:
/// at most [`PENDING_HEADS`] for a channel, the highest, one per `seq`, and
/// at most [`PENDING_HEAD_CHANNELS`] channels.
fn keep_ahead(
    kept: &mut HashMap<String, Vec<crate::chain::IngestRecord>>,
    channel_id: &str,
    heads: Vec<crate::chain::IngestRecord>,
) {
    if heads.is_empty() || (kept.len() >= PENDING_HEAD_CHANNELS && !kept.contains_key(channel_id)) {
        return;
    }
    let held = kept.entry(channel_id.to_string()).or_default();
    for head in heads {
        if !held
            .iter()
            .any(|h| h.seq == head.seq && h.hash() == head.hash())
        {
            held.push(head);
        }
    }
    held.sort_by_key(|h| std::cmp::Reverse(h.seq));
    held.truncate(PENDING_HEADS);
}

/// What a head the server passed on shows against this session's chain.
enum HeadShows {
    /// A record its sequencer signed at a `seq` where the chain holds
    /// another: the proof.
    Forked(Box<crate::evidence::Proof>),
    /// Past the chain's head: a gap to fill.
    Ahead(ChainGap),
    Nothing,
}

/// Hold `record`, a head of `channel_id`, to `chain`. The chain's signers
/// came from the welcome or the share, never from a head.
fn head_shows(
    chain: &crate::chain::ChannelChain,
    channel_id: &str,
    record: &crate::chain::IngestRecord,
) -> HeadShows {
    match chain.check_seen(record, None) {
        crate::chain::SeenCheck::Forked(proof) => {
            HeadShows::Forked(Box::new(crate::evidence::Proof::Chain(proof)))
        }
        crate::chain::SeenCheck::Differs { seq } => {
            tracing::warn!(
                channel = %channel_id,
                seq,
                "a head is not the record this session verified at that seq"
            );
            HeadShows::Nothing
        }
        // A gap is half-open, so a head at the last representable seq has no
        // end to name: nothing to fill, and nothing a real chain reaches.
        crate::chain::SeenCheck::Ahead { to } => match to.checked_add(1) {
            Some(end) => HeadShows::Ahead(ChainGap {
                channel_id: channel_id.to_string(),
                from: chain.head().map_or(0, |h| h.seq.saturating_add(1)),
                to: end,
            }),
            None => HeadShows::Nothing,
        },
        _ => HeadShows::Nothing,
    }
}

/// The `head` frame for `record`, the latest this session verified of its
/// channel.
fn head_frame(record: &crate::chain::IngestRecord) -> Option<Message> {
    use base64::Engine as _;
    let envelope = record.cose_bytes().ok()?;
    let frame = Envelope::new(Frame::Head {
        channel_id: record.channel_id.clone(),
        record_b64: base64::engine::general_purpose::STANDARD.encode(envelope),
    });
    Some(Message::Text(serde_json::to_string(&frame).ok()?.into()))
}

fn block_cid_of(bundle_b64: &str) -> Option<String> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(bundle_b64)
        .ok()?;
    let (manifest_bytes, code_bytes): (Vec<u8>, Vec<u8>) = serde_json::from_slice(&bytes).ok()?;
    jig_core::BlockBundle {
        manifest_bytes: &manifest_bytes,
        code_bytes: &code_bytes,
        resources: vec![],
    }
    .block_cid()
    .ok()
    .map(|cid| cid.to_string())
}

/// The server contradicted something it signed (JEP-0002 rule 8).
///
/// Every frame involved is kept as received. Only [`Self::proof`] is checked
/// later without trusting this client: frames themselves are not signed, so
/// a contradiction without one is evidence of what this client saw, not of
/// what the server did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contradiction {
    /// A stable name for what was contradicted, as evidence bundles file it.
    pub code: &'static str,
    pub reason: String,
    /// The signed welcome of the connection, verbatim; `None` when the
    /// handshake itself was the contradiction.
    pub welcome: Option<String>,
    /// The frames that contradict it, as received.
    pub evidence: Vec<String>,
    /// Server-signed items that show the contradiction on their own, when
    /// there are any ([`crate::evidence::verify`]).
    pub proof: Option<Box<crate::evidence::Proof>>,
}

/// The owner of a channel this server carries for it signed two records of
/// the channel's history that cannot both hold (JEP-0002 rule 16). The
/// owner's fork, not the server's: the connection stays up, and only the
/// channel stops. [`Self::proof`] holds on its own against the owner's DID,
/// or one its key links lead from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelFork {
    pub channel_id: String,
    /// What was contradicted, as [`Contradiction::code`] names it.
    pub code: &'static str,
    pub reason: String,
    /// The frames that showed it, as received.
    pub evidence: Vec<String>,
    pub proof: Box<crate::evidence::Proof>,
}

/// Called once per channel, from the connection's reader, when a carried
/// channel's owner forks it: the place to keep the evidence and stop the
/// channel for good.
pub type ChannelForkHook = Arc<dyn Fn(&ChannelFork) + Send + Sync>;

/// Called once, from the connection's reader, when the server contradicts
/// itself: the place to keep the evidence before anything else can fail.
pub type ContradictionHook = Arc<dyn Fn(&Contradiction) + Send + Sync>;

/// How [`Client::connect_with_options`] connects.
#[derive(Default, Clone)]
pub struct ConnectOptions {
    pub offer: jig_pipeline::handshake::ClientOffer,
    /// `None` uses the system's CA roots alone ([`Client::connect_with_tls`]).
    pub tls: Option<std::sync::Arc<rustls::ClientConfig>>,
    pub on_contradiction: Option<ContradictionHook>,
    /// The public key links this device holds for the server (base64, as
    /// [`crate::pins::ServerPin::links`] keeps them). With those the welcome
    /// serves, they give the DIDs the server signed its channels' earlier
    /// records as ([`crate::chain::ChannelChain::across`]).
    pub key_links: Vec<String>,
    /// The channels the server carries for their owners, by channel id, each
    /// with the DIDs the owner signed its records as, in key-link order and
    /// ending at the owner's DID, as this device proved them
    /// ([`crate::pins::prove_carried`], [`crate::pins::Pins::carried_signers`]):
    /// their records are held to the owner, not to the server. Every other
    /// channel is held to the server.
    pub carried: HashMap<String, Vec<String>>,
    /// Channels stopped on this device, by channel id
    /// ([`crate::pins::Pins::stopped_channels`]): their blocks and heads are
    /// dropped, and subscribing to one by its id is refused.
    pub stopped: HashSet<String>,
    /// Called when a carried channel's owner forks it ([`ChannelFork`]).
    pub on_channel_fork: Option<ChannelForkHook>,
    /// The owners of the channels this device pinned on the server, by
    /// channel id: who may move a channel's sequencer (JEP-0005 rule 11a;
    /// [`crate::pins::Pins::owners`]). A channel with none takes no move.
    pub owners: HashMap<String, Vec<String>>,
    /// The sequencer moves this device verified, by channel id
    /// ([`crate::pins::Pins::moves`]): a channel's chain on this connection
    /// starts from them, so a record past a move is held to the new
    /// sequencer even when the move is not delivered again.
    pub moves: HashMap<String, Vec<crate::chain::HeadMove>>,
}

/// Per-channel delivery senders, keyed by channel slug.
///
/// A `std` mutex, not a `tokio` one, so [`ReaderCleanup::drop`] can clear the
/// map — `Drop` cannot await. Nothing holds this guard across an await point.
type SubscriptionMap = Arc<StdMutex<HashMap<String, Subscription>>>;

/// How many deliveries one subscription holds before its reader takes them.
/// Past this the subscriber has fallen behind: its stream ends, marked
/// [`BlockStream::lagged`], and it catches up from history. Holding more
/// would let a server fill this process's memory through a slow reader; at
/// the largest block (`crate::limits::MAX_WS_MESSAGE_BYTES`) this is about
/// 138 MB, and a few hundred kilobytes for chat.
pub const SUBSCRIPTION_QUEUE: usize = 64;

/// A channel subscription's end of the reader task.
struct Subscription {
    tx: mpsc::Sender<DeliveredBlock>,
    /// Set when the reader dropped this subscription because it was full.
    lagged: Arc<AtomicBool>,
    /// Set when the server ended it: the channel stopped there, at a block
    /// kind the server does not implement (JEP-0005 rule 14c).
    stopped: Arc<StdMutex<Option<String>>>,
    /// Set when this client stopped the channel: its owner signed a fork.
    forked: Arc<AtomicBool>,
}

fn lock_stopped(set: &StdMutex<HashSet<String>>) -> MutexGuard<'_, HashSet<String>> {
    set.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A request the server has yet to answer.
///
/// The server answers a connection's frames one at a time, in the order they
/// arrive: a submit with one `Ack` or `Error`, a subscribe with an `Error`
/// only when it refuses. So an answer that names a block (every `Ack`, and
/// the `Error` refusing a submit from a server that names it in `ref_cid`)
/// goes to the submit of that block, and everything asked before it has been
/// answered. An `Error` naming nothing goes to the oldest request still open.
enum Asked {
    Subscribe,
    Submit {
        cid: String,
        reply: oneshot::Sender<Answer>,
    },
}

/// What the server said to a submit.
enum Answer {
    Ack(String),
    Refused {
        code: String,
        message: String,
    },
    /// A later request was answered first, so this one's answer never came:
    /// the one case an older server cannot match exactly. Read as a timeout.
    Missed,
}

type AskedQueue = Arc<StdMutex<VecDeque<Asked>>>;

/// Subscribes left open at the front of [`AskedQueue`], at most. A subscribe
/// the server takes draws no answer, so only a later submit's answer closes
/// it; a client that resubscribes and never submits would otherwise grow the
/// queue without end. A refusal arrives as soon as the server reads the
/// subscribe, long before this many more are sent.
const MAX_OPEN_SUBSCRIBES: usize = 64;

fn lock_asked(asked: &StdMutex<VecDeque<Asked>>) -> MutexGuard<'_, VecDeque<Asked>> {
    asked
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Record a subscribe as asked.
fn ask_subscribe(asked: &mut VecDeque<Asked>) {
    let open = asked
        .iter()
        .take_while(|a| matches!(a, Asked::Subscribe))
        .count();
    if open >= MAX_OPEN_SUBSCRIBES {
        asked.pop_front();
    }
    asked.push_back(Asked::Subscribe);
}

/// Hand `frame`, if it is an `Ack` or `Error`, to the request it answers.
fn answer(asked: &mut VecDeque<Asked>, frame: Frame) {
    let (named, answer) = match frame {
        Frame::Ack { block_cid } => (Some(block_cid.clone()), Answer::Ack(block_cid)),
        Frame::Error {
            code,
            ref_cid,
            message,
            ..
        } => (ref_cid, Answer::Refused { code, message }),
        other => {
            tracing::debug!("ignoring an unexpected frame: {other:?}");
            return;
        }
    };
    let at = match &named {
        Some(cid) => asked
            .iter()
            .position(|a| matches!(a, Asked::Submit { cid: c, .. } if c == cid)),
        // A refused subscribe, or a submit refused by a server that does not
        // name the block.
        None => (!asked.is_empty()).then_some(0),
    };
    let Some(at) = at else {
        tracing::debug!("dropping an answer to no open request ({named:?})");
        return;
    };
    // A submit that timed out stays here until answered; its reply then
    // goes nowhere, rather than to the next submit. One still waiting ahead
    // of the matched request was passed over: say so, rather than drop its
    // reply, which `submit` would read as the connection closing.
    let mut passed: Vec<Asked> = asked.drain(..=at).collect();
    let matched = passed.pop();
    for earlier in passed {
        if let Asked::Submit { reply, .. } = earlier {
            let _ = reply.send(Answer::Missed);
        }
    }
    if let Some(Asked::Submit { reply, .. }) = matched {
        let _ = reply.send(answer);
    }
}

/// Lock the subscription map, recovering from poisoning: a panicking holder
/// must not wedge every live [`BlockStream`] for the rest of the process.
fn lock_subscriptions(map: &SubscriptionMap) -> MutexGuard<'_, HashMap<String, Subscription>> {
    map.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Owned by the reader task; clearing the subscription map on drop is what
/// stops `jig tail` / `jig chat` from becoming silent zombies when the server
/// restarts or the link dies.
///
/// WHY a `Drop` guard rather than a cleanup block after the read loop: the
/// reader task can be cancelled mid-`await` (runtime shutdown, task abort),
/// and `Drop` is the only path that runs in every case. Dropping each
/// subscriber's sender is what makes `BlockStream::next` return `None`.
struct ReaderCleanup {
    pending_subscriptions: SubscriptionMap,
    asked: AskedQueue,
    closed: Arc<AtomicBool>,
}

impl Drop for ReaderCleanup {
    fn drop(&mut self) {
        // Flag first, then clear: `subscribe_channel` re-checks the flag while
        // holding the map lock, so this ordering means a subscription can never
        // be registered after the clear and left dangling forever.
        self.closed.store(true, Ordering::SeqCst);
        lock_subscriptions(&self.pending_subscriptions).clear();
        // Dropping each reply ends its `submit` at once.
        lock_asked(&self.asked).clear();
    }
}

/// A block delivered via [`BlockStream`].
///
/// Serde derives are part of a cross-crate wire contract, not a convenience:
/// the REST history endpoint (`GET /api/v1/channels/:slug/blocks`) serves a
/// JSON array that deserializes into `Vec<DeliveredBlock>`. Renaming or
/// reordering these fields is a breaking wire change for both sides.
///
/// `sig_b64` is the author's signature over the bundle. Clients verify it
/// before showing anything ([`crate::open::open`]): a server relays blocks,
/// and without the check it could rewrite one in transit undetected.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeliveredBlock {
    pub bundle_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_b64: Option<String>,
    pub receipts: Vec<ReceiptRef>,
    pub delivery_cid: String,
    /// The block's record in its channel's chain, when the server sequences
    /// the channel (JEP-0002 rule 9). [`crate::chain`] checks it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest: Option<jig_pipeline::ingest_record::IngestRecord>,
}

/// Stream of [`DeliveredBlock`] items for a subscribed channel. Returned
/// by [`Client::subscribe_channel`].
pub struct BlockStream {
    rx: mpsc::Receiver<DeliveredBlock>,
    lagged: Arc<AtomicBool>,
    stopped: Arc<StdMutex<Option<String>>>,
    forked: Arc<AtomicBool>,
}

impl BlockStream {
    /// Whether the stream ended because this client stopped the channel: its
    /// owner signed a fork of its history ([`ChannelFork`]). The connection
    /// is still up for every other channel; this one's history is refused.
    pub fn channel_stopped(&self) -> bool {
        self.forked.load(Ordering::SeqCst)
    }

    /// Wait for the next delivery. Returns `None` once the underlying
    /// connection closes — the reader task drops every subscription sender on
    /// exit, so a server restart or dead link ends the stream instead of
    /// blocking here forever. Callers should treat `None` as "disconnected".
    pub async fn next(&mut self) -> Option<DeliveredBlock> {
        self.rx.recv().await
    }

    /// Whether the stream ended because this reader fell [`SUBSCRIPTION_QUEUE`]
    /// deliveries behind, not because the connection closed. The connection
    /// is still up: subscribe again, and fill the gap from history.
    pub fn lagged(&self) -> bool {
        self.lagged.load(Ordering::SeqCst)
    }

    /// Why the server ended the stream, when the channel stopped there at a
    /// block kind the server does not implement (`CHANNEL_NEEDS_UPGRADE`,
    /// JEP-0005 rule 14c): the server's message, naming the kind and `seq`.
    /// Subscribing again draws the same answer until the server upgrades.
    pub fn server_needs_upgrade(&self) -> Option<String> {
        self.stopped
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("server_url", &self.server_url)
            .field("identity_did", &self.identity.did_string())
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Connect to a jig-server at `server_url` (e.g., `ws://127.0.0.1:7117`
    /// or `wss://dj.jig.onl`). Identity is used to sign outbound `Submit`
    /// frames.
    pub async fn connect(server_url: &str, identity: Identity) -> Result<Self, ClientError> {
        Self::connect_with(
            server_url,
            identity,
            jig_pipeline::handshake::ClientOffer::default(),
        )
        .await
    }

    /// [`Client::connect`] with an explicit offer. A pinned server DID that
    /// does not match the welcome fails closed. A server that speaks none of
    /// the offer answers with a signed refusal and closes
    /// ([`ClientError::Incompatible`]).
    pub async fn connect_with(
        server_url: &str,
        identity: Identity,
        offer: jig_pipeline::handshake::ClientOffer,
    ) -> Result<Self, ClientError> {
        Self::connect_with_tls(server_url, identity, offer, None).await
    }

    /// [`Client::connect_with`] over `tls`, typically the config
    /// [`crate::tls::probe`] built for this server. `None` uses the system's
    /// CA roots alone, which refuse a server's own certificate.
    pub async fn connect_with_tls(
        server_url: &str,
        identity: Identity,
        offer: jig_pipeline::handshake::ClientOffer,
        tls: Option<std::sync::Arc<rustls::ClientConfig>>,
    ) -> Result<Self, ClientError> {
        Self::connect_with_options(
            server_url,
            identity,
            ConnectOptions {
                offer,
                tls,
                ..ConnectOptions::default()
            },
        )
        .await
    }

    /// [`Client::connect_with_tls`], calling `options.on_contradiction` with
    /// any contradiction the server signs, in the handshake or after it.
    pub async fn connect_with_options(
        server_url: &str,
        identity: Identity,
        options: ConnectOptions,
    ) -> Result<Self, ClientError> {
        let ConnectOptions {
            offer,
            tls,
            on_contradiction,
            key_links,
            carried,
            stopped,
            on_channel_fork,
            owners,
            moves,
        } = options;
        let url = Url::parse(server_url).map_err(|e| ClientError::BadUrl(e.to_string()))?;
        // Map http(s) → ws(s) if user gave HTTP scheme; otherwise leave alone.
        let scheme = match url.scheme() {
            "http" => "ws",
            "https" => "wss",
            other => other,
        };
        let host = url
            .host_str()
            .ok_or_else(|| ClientError::BadUrl("no host".into()))?;
        let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let ws_url = format!("{scheme}://{host}{port}/api/v1/ws");

        // A server's messages are held to what a legitimate one sends
        // (`crate::limits`), not tungstenite's 64 MiB default.
        let ws_config = Some(crate::limits::ws_config());
        // Over TLS with no config of the caller's, the system's CA roots,
        // still post-quantum only: tungstenite's own default would take a
        // classical key exchange.
        let tls = match tls {
            None if scheme == "wss" => {
                Some(std::sync::Arc::new(crate::tls::pq_system_roots_config()))
            }
            // A jig server is reached over post-quantum key exchange only,
            // whoever built the config: one that offers any other group is
            // refused before anything is dialled.
            Some(config) if scheme == "wss" => {
                let outside = crate::tls::outside_policy(config.crypto_provider());
                if !outside.is_empty() {
                    return Err(ClientError::Connect(format!(
                        "the TLS config offers key exchange groups outside the post-quantum \
                         policy ({outside:?}); a jig server is reached over {:?} only",
                        crate::tls::PQ_KX_GROUPS
                            .iter()
                            .map(|g| g.name())
                            .collect::<Vec<_>>()
                    )));
                }
                Some(config)
            }
            tls => tls,
        };
        let (ws, _resp) = match tls {
            Some(config) => {
                tokio_tungstenite::connect_async_tls_with_config(
                    &ws_url,
                    ws_config,
                    false,
                    Some(tokio_tungstenite::Connector::Rustls(config)),
                )
                .await
            }
            None => connect_async_with_config(&ws_url, ws_config, false).await,
        }
        .map_err(|e| ClientError::Connect(e.to_string()))?;
        // What the welcome must be bound to (JEP-0002 rule 12).
        let tls_exporter = tls_exporter_of(ws.get_ref());
        let (mut sink, mut stream) = ws.split();

        let welcome = match drive_handshake(&mut sink, &mut stream, &offer, &tls_exporter).await {
            Ok(welcome) => welcome,
            Err(err) => {
                use jig_pipeline::handshake::close;
                let code = match &err {
                    ClientError::Contradiction(_) => Some(close::CONTRADICTION),
                    // The server closes after its refusal.
                    ClientError::Incompatible(_) => None,
                    _ => Some(close::HANDSHAKE_FAILED),
                };
                if let Some(code) = code {
                    let _ = sink.send(close_frame(code, "handshake failed")).await;
                }
                if let (ClientError::Contradiction(c), Some(hook)) = (&err, &on_contradiction) {
                    hook(c);
                }
                let _ = sink.close().await;
                return Err(err);
            }
        };
        let welcome_did = welcome.server_did.clone();
        let welcome_text = welcome.evidence.clone();
        // Who signs this server's records: its DID now and, along the key
        // links held and served, the ones before it, oldest first (JEP-0012).
        let mut links = key_links;
        links.extend(crate::pins::welcome_key_links(&welcome.evidence));
        let sequencers = crate::pins::dids_along(&links, &welcome_did);
        let contradiction: Arc<StdMutex<Option<Contradiction>>> = Arc::new(StdMutex::new(None));

        let (write_tx, mut write_rx) = mpsc::unbounded_channel::<Message>();
        let asked: AskedQueue = Arc::new(StdMutex::new(VecDeque::new()));
        let pending_subscriptions: SubscriptionMap = Arc::new(StdMutex::new(HashMap::new()));
        let last_cursors: Arc<Mutex<HashMap<String, HlcCursor>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        // Writer task
        tokio::spawn(async move {
            while let Some(msg) = write_rx.recv().await {
                if sink.send(msg).await.is_err() {
                    break;
                }
            }
        });

        // Reader task — dispatches incoming Block frames to per-channel
        // subscriber channels; hands Ack / Error frames to the request they
        // answer (`answer`). On every exit path
        // `ReaderCleanup` drops the subscription senders so each BlockStream
        // terminates instead of blocking forever.
        let pending_subs_for_reader = pending_subscriptions.clone();
        let asked_for_reader = asked.clone();
        let cursors_for_reader = last_cursors.clone();
        let closed_for_reader = closed.clone();
        let contradiction_for_reader = contradiction.clone();
        let chains: ChainMap = Arc::new(StdMutex::new(HashMap::new()));
        let gaps: Arc<StdMutex<Vec<ChainGap>>> = Arc::new(StdMutex::new(Vec::new()));
        let chains_for_reader = chains.clone();
        let gaps_for_reader = gaps.clone();
        let clock_defects: Arc<StdMutex<Vec<crate::chain::ClockDefect>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let defects_for_reader = clock_defects.clone();
        let write_tx_for_reader = write_tx.clone();
        let hook_for_reader = on_contradiction.clone();
        let channel_fork_for_reader = on_channel_fork;
        let stopped_channels = Arc::new(StdMutex::new(stopped));
        let stopped_for_reader = stopped_channels.clone();
        // Head gossip (JEP-0002 rule 10), when the welcome granted it: the
        // latest record verified per channel, sent at most once every
        // `HEAD_EVERY` per channel.
        let send_heads = welcome.capabilities.heads;
        let mut heads_sent: HashMap<String, std::time::Instant> = HashMap::new();
        // Heads passed on for a channel before its first block: held to the
        // chain once that block starts it.
        let mut heads_waiting: HashMap<String, Vec<crate::chain::IngestRecord>> = HashMap::new();
        // Heads past the chain, their gap already reported: compared with the
        // record the chain lands at their `seq`, so a block that carries
        // another one there is a fork, not a gap filled.
        let mut heads_ahead: HashMap<String, Vec<crate::chain::IngestRecord>> = HashMap::new();
        tokio::spawn(async move {
            let _cleanup = ReaderCleanup {
                pending_subscriptions: pending_subs_for_reader.clone(),
                asked: asked_for_reader.clone(),
                closed: closed_for_reader,
            };
            let contradict_with =
                |code: &'static str,
                 reason: String,
                 frame: &str,
                 proof: Option<Box<crate::evidence::Proof>>| {
                    contradicted(
                        &contradiction_for_reader,
                        &write_tx_for_reader,
                        hook_for_reader.as_ref(),
                        Contradiction {
                            code,
                            reason,
                            welcome: Some(welcome_text.clone()),
                            evidence: vec![frame.to_string()],
                            proof,
                        },
                    );
                };
            let contradict = |code: &'static str, reason: String, frame: &str| {
                contradict_with(code, reason, frame, None);
            };
            // A fork of a carried channel whose records its owner signed:
            // the proof, when it holds on its own against a DID this device
            // proved the owner signed as, at positions the owner sequenced.
            // Past a move of the channel's sequencer to another key (JEP-0005
            // rule 11a), the owner's records are not the channel's, so a
            // conflict there is not the owner's fork. Anything less stays the
            // server's.
            let owner_fork = |channel_id: &str,
                              proof: Option<&crate::evidence::Proof>|
             -> OwnerRoute {
                let (Some(signers), Some(proof)) = (carried.get(channel_id), proof) else {
                    return OwnerRoute::Server;
                };
                let (signer, holds, seqs) = match proof {
                    crate::evidence::Proof::Chain(p) if p.channel_id == channel_id => (
                        &p.sequencer,
                        p.verify().is_ok(),
                        p.head.iter().map(|h| h.seq).chain([p.record.seq]).collect(),
                    ),
                    crate::evidence::Proof::Reordered(p) if p.record.channel_id == channel_id => (
                        &p.record.sequencer,
                        p.verify().is_ok(),
                        vec![p.record.seq, p.seen.seq],
                    ),
                    _ => return OwnerRoute::Server,
                };
                let owners = |did: &str| {
                    signers
                        .iter()
                        .any(|s| jig_pipeline::handshake::same_did(s, did))
                };
                let held_moves = lock_chains(&chains_for_reader)
                    .get(channel_id)
                    .map(|c| c.moves().to_vec())
                    .or_else(|| moves.get(channel_id).cloned())
                    .unwrap_or_default();
                if !(holds && owners(signer)) {
                    return OwnerRoute::Server;
                }
                if seqs
                    .into_iter()
                    .all(|seq| crate::chain::owner_sequenced(&held_moves, signers, seq))
                {
                    OwnerRoute::Stop(Box::new(proof.clone()))
                } else {
                    tracing::info!(
                        channel = %channel_id,
                        "dropping the owner's records past a move of the channel's sequencer"
                    );
                    OwnerRoute::Drop
                }
            };
            // A record `channel_id`'s carried owner signed at a position past
            // a move of the channel's sequencer to another key.
            let owner_past_move = |channel_id: &str, record: &crate::chain::IngestRecord| {
                let Some(signers) = carried.get(channel_id) else {
                    return false;
                };
                if !signers
                    .iter()
                    .any(|s| jig_pipeline::handshake::same_did(s, &record.sequencer))
                {
                    return false;
                }
                let held_moves = lock_chains(&chains_for_reader)
                    .get(channel_id)
                    .map(|c| c.moves().to_vec())
                    .or_else(|| moves.get(channel_id).cloned())
                    .unwrap_or_default();
                !crate::chain::owner_sequenced(&held_moves, signers, record.seq)
            };
            // Stop the channel in this session and tell the hook: its chain,
            // its subscription and anything held for it go, and its blocks
            // and heads are dropped from here on. Once per channel.
            let stop_channel = |fork: ChannelFork| {
                if !lock_stopped(&stopped_for_reader).insert(fork.channel_id.clone()) {
                    return;
                }
                tracing::warn!(
                    channel = %fork.channel_id,
                    "stopping a channel: its owner signed a fork: {}",
                    fork.reason
                );
                lock_chains(&chains_for_reader).remove(&fork.channel_id);
                if let Some(sub) =
                    lock_subscriptions(&pending_subs_for_reader).remove(&fork.channel_id)
                {
                    sub.forked.store(true, Ordering::SeqCst);
                }
                if let Some(hook) = &channel_fork_for_reader {
                    hook(&fork);
                }
            };
            while let Some(Ok(msg)) = stream.next().await {
                if let Message::Text(text) = msg {
                    // Every frame is checked against the signed welcome
                    // (JEP-0002 rule 8): one at a version or suite it did not
                    // advertise ends the connection. One that does not parse
                    // at all is noise, not evidence.
                    let env = match Envelope::parse(&text) {
                        Ok(env) => env,
                        Err(EnvelopeParseError::Gate(gate)) => {
                            contradict(
                                "frame-outside-welcome",
                                format!("a frame outside the signed welcome: {gate}"),
                                &text,
                            );
                            break;
                        }
                        Err(EnvelopeParseError::Malformed(e)) => {
                            tracing::debug!("ignoring a frame that does not parse: {e}");
                            continue;
                        }
                    };
                    match env.frame {
                        Frame::Welcome { .. } | Frame::Refusal { .. } => {
                            contradict(
                                "second-handshake-answer",
                                "a second handshake answer on one connection".to_string(),
                                &text,
                            );
                            break;
                        }
                        Frame::Block {
                            bundle_b64,
                            sig_b64,
                            receipts,
                            delivery_cid,
                            ingest,
                        } => {
                            // This server's receipts name the key that signed
                            // its welcome; a relayed block arrives with the
                            // receipt this server produced for it.
                            if let Some(other) = receipts.iter().find(|r| {
                                !jig_pipeline::handshake::same_did(&r.server_did, &welcome_did)
                            }) {
                                contradict(
                                    "receipt-other-server",
                                    format!(
                                        "a receipt names {}, not the server that signed the welcome",
                                        other.server_did
                                    ),
                                    &text,
                                );
                                break;
                            }
                            // The block's record must continue its channel's
                            // chain as this session has seen it, signed by the
                            // server that signed the welcome or, for history,
                            // a DID it linked from. A break is a
                            // contradiction; a gap is the caller's to fill.
                            // A channel stopped on this device is not read.
                            if ingest.as_ref().is_some_and(|r| {
                                lock_stopped(&stopped_for_reader).contains(&r.channel_id)
                            }) {
                                continue;
                            }
                            if let Some(record) = &ingest {
                                let cid = block_cid_of(&bundle_b64);
                                let mut chains = lock_chains(&chains_for_reader);
                                let chain =
                                    chains.entry(record.channel_id.clone()).or_insert_with(|| {
                                        let signers = match carried.get(&record.channel_id) {
                                            Some(owner) => owner.clone(),
                                            None => sequencers.clone(),
                                        };
                                        crate::chain::ChannelChain::across(
                                            &record.channel_id,
                                            signers,
                                            None,
                                        )
                                        .with_owners(
                                            owners
                                                .get(&record.channel_id)
                                                .cloned()
                                                .unwrap_or_default(),
                                        )
                                        .with_moves(
                                            moves
                                                .get(&record.channel_id)
                                                .cloned()
                                                .unwrap_or_default(),
                                        )
                                    });
                                // The head as it was: a `seen` at its `seq`
                                // is judged against its record even after
                                // this block moves the head past it.
                                let before = chain.head().and_then(|h| h.record.clone());
                                let step = chain.accept_block_live(
                                    record,
                                    cid.as_deref(),
                                    &bundle_b64,
                                    sig_b64.as_deref(),
                                );
                                for defect in chain.take_clock_defects() {
                                    tracing::warn!("{defect}");
                                    lock_defects(&defects_for_reader).push(defect);
                                }
                                // The block's `seen` (JEP-0002 rule 10), where
                                // this session can judge it without fetching:
                                // a record at the head's `seq` with other
                                // contents, or the block placed before it.
                                // The rest is the history check's to fetch.
                                let seen_break = step.as_ref().ok().and_then(|_| {
                                    let seen = crate::chain::seen_of_block(&bundle_b64)?.ok()?;
                                    let check = match chain.check_block_seen(
                                        &seen,
                                        &bundle_b64,
                                        Some(record),
                                    ) {
                                        crate::chain::SeenCheck::Differs { seq } => before
                                            .as_ref()
                                            .filter(|b| b.seq == seq)
                                            .and_then(|b| chain.seen_fork(b, &seen))
                                            .map_or(
                                                crate::chain::SeenCheck::Differs { seq },
                                                |p| crate::chain::SeenCheck::Forked(Box::new(p)),
                                            ),
                                        other => other,
                                    };
                                    match check {
                                        crate::chain::SeenCheck::Forked(proof) => Some((
                                            "chain-seen-forked",
                                            format!(
                                                "a block carries record {} of its channel as seen, \
                                                 and it is not the one this session verified",
                                                seen.seq
                                            ),
                                            crate::evidence::Proof::Chain(proof),
                                        )),
                                        crate::chain::SeenCheck::Reordered {
                                            record: at,
                                            seen: s,
                                        } => crate::chain::ReorderProof::of(&bundle_b64, record)
                                            .map(|p| {
                                                (
                                                    "chain-reordered",
                                                    format!(
                                                        "a block placed at record {at} carries \
                                                             record {s} as seen"
                                                    ),
                                                    crate::evidence::Proof::Reordered(Box::new(p)),
                                                )
                                            }),
                                        crate::chain::SeenCheck::Differs { seq } => {
                                            // Proven only with this device's
                                            // record there: the next history
                                            // read fetches it.
                                            tracing::warn!(
                                                channel = %record.channel_id,
                                                seq,
                                                "a block's seen is not the record this \
                                                 session verified at that seq"
                                            );
                                            None
                                        }
                                        _ => None,
                                    }
                                });
                                if let Some((code, reason, proof)) = seen_break {
                                    drop(chains);
                                    match owner_fork(&record.channel_id, Some(&proof)) {
                                        OwnerRoute::Stop(proof) => {
                                            heads_waiting.remove(&record.channel_id);
                                            heads_ahead.remove(&record.channel_id);
                                            stop_channel(ChannelFork {
                                                channel_id: record.channel_id.clone(),
                                                code,
                                                reason,
                                                evidence: vec![text.to_string()],
                                                proof,
                                            });
                                            continue;
                                        }
                                        OwnerRoute::Drop => continue,
                                        OwnerRoute::Server => {}
                                    }
                                    contradict_with(code, reason, &text, Some(Box::new(proof)));
                                    break;
                                }
                                let mut waiting_fork = None;
                                if step.is_ok() {
                                    // Heads held before the chain began report
                                    // their gap now; those reported already
                                    // do not again. Each still ahead stays.
                                    let fresh = heads_waiting
                                        .remove(&record.channel_id)
                                        .unwrap_or_default()
                                        .into_iter()
                                        .map(|h| (h, true));
                                    let known = heads_ahead
                                        .remove(&record.channel_id)
                                        .unwrap_or_default()
                                        .into_iter()
                                        .map(|h| (h, false));
                                    let mut still = Vec::new();
                                    for (head, report) in fresh.chain(known) {
                                        // Held before a move this block made
                                        // known: past it, the owner's head is
                                        // not the channel's.
                                        if carried.get(&record.channel_id).is_some_and(|signers| {
                                            signers.iter().any(|s| {
                                                jig_pipeline::handshake::same_did(
                                                    s,
                                                    &head.sequencer,
                                                )
                                            }) && !crate::chain::owner_sequenced(
                                                chain.moves(),
                                                signers,
                                                head.seq,
                                            )
                                        }) {
                                            continue;
                                        }
                                        match head_shows(chain, &record.channel_id, &head) {
                                            HeadShows::Forked(proof) => {
                                                waiting_fork = Some((head.seq, proof));
                                                break;
                                            }
                                            HeadShows::Ahead(gap) => {
                                                if let Some(proof) = ahead_fork(&still, &head) {
                                                    waiting_fork = Some((head.seq, proof));
                                                    break;
                                                }
                                                if report {
                                                    report_gap(&gaps_for_reader, gap);
                                                }
                                                still.push(head);
                                            }
                                            HeadShows::Nothing => {}
                                        }
                                    }
                                    keep_ahead(&mut heads_ahead, &record.channel_id, still);
                                }
                                if let Some((seq, proof)) = waiting_fork {
                                    drop(chains);
                                    let reason = format!(
                                        "a head of channel {} is record {seq} signed by its \
                                         sequencer, and not the one this session verified",
                                        record.channel_id
                                    );
                                    match owner_fork(&record.channel_id, Some(&proof)) {
                                        OwnerRoute::Stop(proof) => {
                                            heads_waiting.remove(&record.channel_id);
                                            heads_ahead.remove(&record.channel_id);
                                            stop_channel(ChannelFork {
                                                channel_id: record.channel_id.clone(),
                                                code: "chain-seen-forked",
                                                reason,
                                                evidence: vec![text.to_string()],
                                                proof,
                                            });
                                            continue;
                                        }
                                        OwnerRoute::Drop => continue,
                                        OwnerRoute::Server => {}
                                    }
                                    contradict_with(
                                        "chain-seen-forked",
                                        reason,
                                        &text,
                                        Some(proof),
                                    );
                                    break;
                                }
                                if send_heads
                                    && step.is_ok()
                                    && let Some(head) = chain.head().and_then(|h| h.record.as_ref())
                                    && heads_sent
                                        .get(&record.channel_id)
                                        .is_none_or(|at| at.elapsed() >= HEAD_EVERY)
                                    && let Some(frame) = head_frame(head)
                                {
                                    heads_sent.insert(
                                        record.channel_id.clone(),
                                        std::time::Instant::now(),
                                    );
                                    let _ = write_tx_for_reader.send(frame);
                                }
                                match step {
                                    Ok(crate::chain::Step::Gap { from, to }) => {
                                        report_gap(
                                            &gaps_for_reader,
                                            ChainGap {
                                                channel_id: record.channel_id.clone(),
                                                from,
                                                to,
                                            },
                                        );
                                    }
                                    Ok(_) => {}
                                    // Signed, as it says, by a sequencer the
                                    // channel moved away from, at a position
                                    // past the move (JEP-0005 rule 11a): not
                                    // the channel's record, so it and its
                                    // block are dropped. One that does not
                                    // verify stays the server's.
                                    Err(crate::chain::ChainBreak::Superseded { .. })
                                        if record.verify(&record.sequencer).is_ok() =>
                                    {
                                        tracing::info!(
                                            channel = %record.channel_id,
                                            seq = record.seq,
                                            "dropping a record signed past a move of the \
                                             channel's sequencer by the one it moved from"
                                        );
                                        continue;
                                    }
                                    // A move after history this session has
                                    // not read (JEP-0005 rules 7b and 11a):
                                    // not taken, and not a contradiction. The
                                    // unread run and the move are left for
                                    // history to fill, and this session reads
                                    // no further, since what follows is the
                                    // new sequencer's.
                                    Err(crate::chain::ChainBreak::MoveUnverified {
                                        seq,
                                        from,
                                        to,
                                    }) => {
                                        tracing::warn!(
                                            channel = %record.channel_id,
                                            seq,
                                            from,
                                            to,
                                            "a sequencer move after history this session has \
                                             not read; read it from history first"
                                        );
                                        let mut gaps = lock_gaps(&gaps_for_reader);
                                        if from < to {
                                            gaps.push(ChainGap {
                                                channel_id: record.channel_id.clone(),
                                                from,
                                                to,
                                            });
                                        }
                                        gaps.push(ChainGap {
                                            channel_id: record.channel_id.clone(),
                                            from: seq,
                                            to: seq + 1,
                                        });
                                        break;
                                    }
                                    Err(chain_break) => {
                                        let proof = chain.proof(record, &chain_break).map(|p| {
                                            Box::new(crate::evidence::Proof::Chain(Box::new(p)))
                                        });
                                        drop(chains);
                                        let reason =
                                            format!("the channel's history broke: {chain_break}");
                                        match owner_fork(&record.channel_id, proof.as_deref()) {
                                            OwnerRoute::Stop(owned) => {
                                                heads_waiting.remove(&record.channel_id);
                                                heads_ahead.remove(&record.channel_id);
                                                stop_channel(ChannelFork {
                                                    channel_id: record.channel_id.clone(),
                                                    code: chain_break.code(),
                                                    reason,
                                                    evidence: vec![text.to_string()],
                                                    proof: owned,
                                                });
                                                continue;
                                            }
                                            OwnerRoute::Drop => continue,
                                            OwnerRoute::Server => {}
                                        }
                                        contradict_with(chain_break.code(), reason, &text, proof);
                                        break;
                                    }
                                }
                            }
                            // Track HLC cursor from receipts (best-effort —
                            // receipts may carry render_hash but not HLC; the
                            // bundle_b64 contains the manifest with hlc_ts).
                            // For v0.0.2 we just stash by delivery_cid origin;
                            // Phase D wires the real cursor logic when server
                            // emits explicit cursor advances.
                            let delivered = DeliveredBlock {
                                bundle_b64,
                                sig_b64,
                                receipts,
                                delivery_cid: delivery_cid.clone(),
                                ingest,
                            };
                            // Dispatch to ALL pending channel subs (server-side
                            // filtering means we only get blocks for our subs;
                            // we'd add scope-side multiplexing here if subs
                            // could come from different channels — for v0.0.2
                            // one sub per channel slug suffices, and the
                            // server already filtered).
                            //
                            // A subscriber that is full has fallen behind: it
                            // loses its subscription rather than this reader
                            // waiting on it, which would hold up every other
                            // subscription and every submit's answer.
                            {
                                let mut subs = lock_subscriptions(&pending_subs_for_reader);
                                subs.retain(|slug, sub| match sub.tx.try_send(delivered.clone()) {
                                    Ok(()) => true,
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        tracing::warn!(
                                            channel = %slug,
                                            "a subscriber fell {SUBSCRIPTION_QUEUE} deliveries behind; \
                                             ending its stream"
                                        );
                                        sub.lagged.store(true, Ordering::SeqCst);
                                        false
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => false,
                                });
                            }
                            // Update cursor for delivery_cid (placeholder —
                            // Phase D will swap in HLC cursor parsed from the
                            // delivered block's manifest).
                            cursors_for_reader.lock().await.insert(
                                delivery_cid.clone(),
                                HlcCursor {
                                    wall_ms: 0,
                                    logical: 0,
                                    origin: delivery_cid,
                                },
                            );
                        }
                        // The subscription's channel stopped at this server, at
                        // a block kind it does not implement: refused at
                        // subscribe, or ended mid-stream. A connection holds one
                        // subscription, so it ends, with the reason.
                        // A head the server passes on (JEP-0002 rule 10):
                        // a record signed by the channel's sequencer, held
                        // to this session's chain like any other. A fork it
                        // shows is the sequencer's, which may be another
                        // server: the evidence names whose key signed both.
                        Frame::Head {
                            channel_id,
                            record_b64,
                        } if send_heads => {
                            use base64::Engine as _;
                            let Some(record) = base64::engine::general_purpose::STANDARD
                                .decode(&record_b64)
                                .ok()
                                .and_then(|e| crate::chain::IngestRecord::from_cose(&e).ok())
                                .filter(|r| r.channel_id == channel_id)
                            else {
                                continue;
                            };
                            if lock_stopped(&stopped_for_reader).contains(&channel_id) {
                                continue;
                            }
                            // A head the owner of a carried channel signed past
                            // a move of its sequencer to another key is not the
                            // channel's: neither held nor a gap to fill.
                            if owner_past_move(&channel_id, &record) {
                                continue;
                            }
                            let chains = lock_chains(&chains_for_reader);
                            let Some(chain) = chains.get(&channel_id) else {
                                drop(chains);
                                // No chain yet, so nothing to hold a head to
                                // but its signers: those the channel's chain
                                // will be held to. Two of theirs at one `seq`
                                // are a fork now, whether or not a block of
                                // the channel ever comes.
                                let signers = carried.get(&channel_id).unwrap_or(&sequencers);
                                // Its signature checked, not only the DID it
                                // names: a record that names a signer it was
                                // not signed by is no head of theirs.
                                let signed = signers.iter().any(|s| record.verify(s).is_ok());
                                // Not one of them: nothing the chain will take,
                                // and not held, so it cannot crowd out a head
                                // that is.
                                if !signed {
                                    continue;
                                }
                                if let Some(proof) = heads_waiting
                                    .get(&channel_id)
                                    .and_then(|held| ahead_fork(held, &record))
                                {
                                    let reason = format!(
                                        "two heads of channel {channel_id} are record {} \
                                         signed by its sequencer, with other contents",
                                        record.seq
                                    );
                                    match owner_fork(&channel_id, Some(&proof)) {
                                        OwnerRoute::Stop(proof) => {
                                            heads_waiting.remove(&channel_id);
                                            heads_ahead.remove(&channel_id);
                                            stop_channel(ChannelFork {
                                                channel_id,
                                                code: "chain-seen-forked",
                                                reason,
                                                evidence: vec![text.to_string()],
                                                proof,
                                            });
                                            continue;
                                        }
                                        OwnerRoute::Drop => continue,
                                        OwnerRoute::Server => {}
                                    }
                                    contradict_with(
                                        "chain-seen-forked",
                                        reason,
                                        &text,
                                        Some(proof),
                                    );
                                    break;
                                }
                                if heads_waiting.len() < PENDING_HEAD_CHANNELS
                                    || heads_waiting.contains_key(&channel_id)
                                {
                                    // A replay takes no room: the same head
                                    // again must not crowd out another
                                    // record at its `seq`.
                                    let waiting = heads_waiting.entry(channel_id).or_default();
                                    if waiting.len() < PENDING_HEADS
                                        && !waiting.iter().any(|h| h.cose == record.cose)
                                    {
                                        waiting.push(record);
                                    }
                                }
                                continue;
                            };
                            match head_shows(chain, &channel_id, &record) {
                                HeadShows::Forked(proof) => {
                                    drop(chains);
                                    let reason = format!(
                                        "a head of channel {channel_id} is record {} signed by \
                                         its sequencer, and not the one this session verified",
                                        record.seq
                                    );
                                    match owner_fork(&channel_id, Some(&proof)) {
                                        OwnerRoute::Stop(proof) => {
                                            heads_waiting.remove(&channel_id);
                                            heads_ahead.remove(&channel_id);
                                            stop_channel(ChannelFork {
                                                channel_id,
                                                code: "chain-seen-forked",
                                                reason,
                                                evidence: vec![text.to_string()],
                                                proof,
                                            });
                                            continue;
                                        }
                                        OwnerRoute::Drop => continue,
                                        OwnerRoute::Server => {}
                                    }
                                    contradict_with(
                                        "chain-seen-forked",
                                        reason,
                                        &text,
                                        Some(proof),
                                    );
                                    break;
                                }
                                HeadShows::Ahead(gap) => {
                                    drop(chains);
                                    // Another head held at its `seq`: two
                                    // records there, whether or not a block
                                    // ever lands one.
                                    if let Some(proof) = heads_ahead
                                        .get(&channel_id)
                                        .and_then(|held| ahead_fork(held, &record))
                                    {
                                        let reason = format!(
                                            "two heads of channel {channel_id} are record {} \
                                             signed by its sequencer, with other contents",
                                            record.seq
                                        );
                                        match owner_fork(&channel_id, Some(&proof)) {
                                            OwnerRoute::Stop(proof) => {
                                                heads_waiting.remove(&channel_id);
                                                heads_ahead.remove(&channel_id);
                                                stop_channel(ChannelFork {
                                                    channel_id,
                                                    code: "chain-seen-forked",
                                                    reason,
                                                    evidence: vec![text.to_string()],
                                                    proof,
                                                });
                                                continue;
                                            }
                                            OwnerRoute::Drop => continue,
                                            OwnerRoute::Server => {}
                                        }
                                        contradict_with(
                                            "chain-seen-forked",
                                            reason,
                                            &text,
                                            Some(proof),
                                        );
                                        break;
                                    }
                                    report_gap(&gaps_for_reader, gap);
                                    keep_ahead(&mut heads_ahead, &channel_id, vec![record]);
                                }
                                HeadShows::Nothing => {}
                            }
                        }
                        // The answers to a head, which is no request: never
                        // taken as a subscribe's or a submit's. Heads go at
                        // most once every `HEAD_EVERY` per channel already.
                        Frame::Error {
                            code,
                            retry_after_ms,
                            ..
                        } if code == jig_pipeline::heads::HEADS_RATE_LIMITED
                            || code == jig_pipeline::heads::HEADS_NOT_NEGOTIATED =>
                        {
                            tracing::debug!(code, ?retry_after_ms, "a head was refused");
                        }
                        Frame::Error { code, message, .. }
                            if code == jig_pipeline::fanout::CHANNEL_NEEDS_UPGRADE =>
                        {
                            let mut subs = lock_subscriptions(&pending_subs_for_reader);
                            for sub in subs.values() {
                                *sub.stopped
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                                    Some(message.clone());
                            }
                            subs.clear();
                            drop(subs);
                            // A refused subscribe is answered; an accepted one
                            // left open is closed. Never a submit's answer.
                            let mut asked = lock_asked(&asked_for_reader);
                            if matches!(asked.front(), Some(Asked::Subscribe)) {
                                asked.pop_front();
                            }
                        }
                        other => answer(&mut lock_asked(&asked_for_reader), other),
                    }
                }
            }
        });

        Ok(Self {
            identity: Arc::new(identity),
            write_tx,
            asked,
            pending_subscriptions,
            last_cursors,
            closed,
            server_url: server_url.to_string(),
            submit_ack_timeout_seconds: 5,
            welcome: Some(welcome),
            contradiction,
            on_contradiction,
            gaps,
            clock_defects,
            stopped_channels,
        })
    }

    /// The channels this session refuses, by channel id: those stopped on
    /// this device when it connected, and those it stopped since because
    /// their owner signed a fork ([`ChannelFork`]).
    pub fn stopped_channels(&self) -> HashSet<String> {
        lock_stopped(&self.stopped_channels).clone()
    }

    /// The signed welcome, once the handshake has succeeded.
    pub fn welcome(&self) -> Option<&jig_pipeline::handshake::VerifiedWelcome> {
        self.welcome.as_ref()
    }

    /// Take the chain gaps this session has seen so far: ranges the server
    /// skipped, to fill from the records endpoint before trusting what follows.
    pub fn take_chain_gaps(&self) -> Vec<ChainGap> {
        std::mem::take(&mut *lock_gaps(&self.gaps))
    }

    /// Take the clock defects this session has accepted so far: records
    /// whose clock stepped back a little from the one before, which the
    /// server signed but which contradict nothing (JEP-0002 rule 9).
    pub fn take_clock_defects(&self) -> Vec<crate::chain::ClockDefect> {
        std::mem::take(&mut *lock_defects(&self.clock_defects))
    }

    /// Set once the server has contradicted its signed welcome. The
    /// connection is closed from then on.
    pub fn contradiction(&self) -> Option<Contradiction> {
        lock_contradiction(&self.contradiction).clone()
    }

    fn require_welcome(&self) -> Result<(), ClientError> {
        if let Some(contradiction) = self.contradiction() {
            return Err(ClientError::Contradiction(contradiction));
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(ClientError::ConnectionClosed);
        }
        if self.welcome.is_none() {
            return Err(ClientError::HandshakeFailed {
                reason: "no welcome".to_string(),
                evidence: None,
            });
        }
        Ok(())
    }

    /// Sign a subscription request with this client's identity.
    ///
    /// Servers requiring authentication refuse an unsigned `Subscribe`. The
    /// signature covers the scope's canonical string, so a proof minted for one
    /// channel cannot subscribe to another, and the DID of the server that
    /// signed this connection's welcome, so it cannot subscribe at another
    /// server. A server whose welcome does not list `jig-request-auth-v2` is
    /// refused here, before anything is signed.
    ///
    /// The nonce is fresh randomness per call ([`crate::read_auth::fresh_nonce`]):
    /// a server refuses a nonce it has already seen inside its acceptance
    /// window, so two subscriptions to the same channel must not collide.
    fn sign_subscribe(&self, scope: &Scope) -> Result<SubscribeAuth, ClientError> {
        use base64::Engine as _;

        let welcome = self.welcome.as_ref().ok_or(ClientError::HandshakeFailed {
            reason: "no welcome".to_string(),
            evidence: None,
        })?;
        let audience = crate::read_auth::audience_of(welcome)?;
        let did = self.identity.did_string();

        let hlc_wall_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // The same source as the REST proofs: random, so no two proofs from
        // any process or host signing as this DID share a nonce.
        let nonce = crate::read_auth::fresh_nonce();

        let hash = jig_core::request_auth::canonical_request_hash(
            &audience,
            &did,
            "SUBSCRIBE",
            &scope.canonical_string(),
            b"",
            hlc_wall_ms,
            0,
            &nonce,
        );

        Ok(SubscribeAuth {
            did,
            audience: Some(audience),
            hlc_wall_ms,
            hlc_logical: 0,
            nonce,
            sig_b64: base64::engine::general_purpose::STANDARD
                .encode(self.identity.sign(hash.as_bytes()).to_bytes()),
        })
    }

    /// Subscribe to a channel by slug. Returns a [`BlockStream`] that
    /// yields each delivered block.
    ///
    /// Returns [`ClientError::ConnectionClosed`] if the connection is already
    /// dead — better a loud error than a stream that can never yield or end.
    pub async fn subscribe_channel(&self, slug: &str) -> Result<BlockStream, ClientError> {
        self.require_welcome()?;
        let scope = Scope::Channel {
            slug: slug.to_string(),
        };
        let env = Envelope::new(Frame::Subscribe {
            auth: Some(self.sign_subscribe(&scope)?),
            scope,
        });
        // Serialize before registering so a serde failure can't leave a
        // half-registered subscription behind.
        let json = serde_json::to_string(&env)?;

        let (delivery_tx, delivery_rx) = mpsc::channel(SUBSCRIPTION_QUEUE);
        let lagged = Arc::new(AtomicBool::new(false));
        let stopped = Arc::new(StdMutex::new(None));
        let forked = Arc::new(AtomicBool::new(false));
        {
            let mut subs = lock_subscriptions(&self.pending_subscriptions);
            if self.closed.load(Ordering::SeqCst) {
                return Err(ClientError::ConnectionClosed);
            }
            // Checked under the subscriptions lock: the reader marks a channel
            // stopped before it takes this lock to end its subscription, so a
            // stop either is seen here or ends the sender registered below.
            if lock_stopped(&self.stopped_channels).contains(slug) {
                return Err(ClientError::ChannelStopped(slug.to_string()));
            }
            subs.insert(
                slug.to_string(),
                Subscription {
                    tx: delivery_tx,
                    lagged: lagged.clone(),
                    stopped: stopped.clone(),
                    forked: forked.clone(),
                },
            );
        }

        {
            // Recorded and sent under one lock, so the queue is in the order
            // the server reads.
            let mut asked = lock_asked(&self.asked);
            if self.write_tx.send(Message::Text(json.into())).is_err() {
                drop(asked);
                lock_subscriptions(&self.pending_subscriptions).remove(slug);
                return Err(ClientError::ConnectionClosed);
            }
            ask_subscribe(&mut asked);
        }

        Ok(BlockStream {
            rx: delivery_rx,
            lagged,
            stopped,
            forked,
        })
    }

    /// Submit a built block and await its `Ack` (or `Error`). Returns the
    /// block CID assigned by the server.
    ///
    /// Fails immediately with [`ClientError::ConnectionClosed`] once the
    /// reader task has exited, rather than waiting out the ack timeout for
    /// an answer that can never arrive.
    pub async fn submit(&self, block: BuiltBlock) -> Result<String, ClientError> {
        use base64::Engine;
        self.require_welcome()?;
        let bundle_b64 = base64::engine::general_purpose::STANDARD.encode(block.canonical_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&block.sender_sig);
        let env = Envelope::new(Frame::Submit {
            bundle_b64,
            sig_b64,
        });
        let json = serde_json::to_string(&env)?;
        let (reply, answered) = oneshot::channel();
        {
            // Recorded and sent under one lock, so the queue is in the order
            // the server reads. Checked closed under it too: the reader's
            // cleanup clears the queue under the same lock.
            let mut asked = lock_asked(&self.asked);
            if self.closed.load(Ordering::SeqCst) {
                return Err(ClientError::ConnectionClosed);
            }
            self.write_tx
                .send(Message::Text(json.into()))
                .map_err(|_| ClientError::ConnectionClosed)?;
            asked.push_back(Asked::Submit {
                cid: block.cid(),
                reply,
            });
        }

        // Await this block's own answer, matched by `answer`.
        let timeout = Duration::from_secs(self.submit_ack_timeout_seconds);
        let answer = match tokio::time::timeout(timeout, answered).await {
            Err(_) => return Err(ClientError::AckTimeout(self.submit_ack_timeout_seconds)),
            Ok(Err(_)) => {
                return Err(self
                    .contradiction()
                    .map_or(ClientError::ConnectionClosed, ClientError::Contradiction));
            }
            Ok(Ok(answer)) => answer,
        };
        match answer {
            Answer::Ack(block_cid) => Ok(block_cid),
            Answer::Missed => Err(ClientError::AckTimeout(self.submit_ack_timeout_seconds)),
            Answer::Refused { code, message } => {
                // Refusing a kind the welcome advertised contradicts it.
                if code == DISALLOWED_BLOCK_KIND
                    && let Some(kind) = block_kind(&block)
                    && self
                        .welcome
                        .as_ref()
                        .is_some_and(|w| w.capabilities.block_kinds.contains(&kind))
                {
                    let error = Envelope::new(Frame::Error {
                        status: None,
                        code: code.clone(),
                        ref_cid: None,
                        message: message.clone(),
                        retry_after_ms: None,
                    });
                    contradicted(
                        &self.contradiction,
                        &self.write_tx,
                        self.on_contradiction.as_ref(),
                        Contradiction {
                            code: "kind-refused",
                            reason: format!(
                                "the server refused `{kind}`, a block kind its welcome advertises"
                            ),
                            welcome: self.welcome.as_ref().map(|w| w.evidence.clone()),
                            evidence: vec![serde_json::to_string(&error)?],
                            proof: None,
                        },
                    );
                    return Err(ClientError::Contradiction(
                        self.contradiction().expect("just recorded"),
                    ));
                }
                Err(ClientError::ServerError { code, message })
            }
        }
    }

    /// Returns the server URL this client was constructed with.
    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    /// The identity this client signs with.
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Returns the DID of the identity this client is signing with.
    pub fn identity_did(&self) -> String {
        self.identity.did_string()
    }

    /// Returns the last cursor seen for an origin (best-effort; populated
    /// by the reader task as blocks arrive). v0.0.2 uses placeholder
    /// cursors; Phase D wires in real HLC parsing.
    pub async fn last_cursor(&self, origin: &str) -> Option<HlcCursor> {
        self.last_cursors.lock().await.get(origin).cloned()
    }
}

/// The code a server refuses a disallowed block kind with.
const DISALLOWED_BLOCK_KIND: &str = "DISALLOWED_BLOCK_KIND";

/// The kind `block` declares, as the welcome names kinds.
fn block_kind(block: &BuiltBlock) -> Option<String> {
    let manifest: jig_core::BlockManifest = serde_json::from_slice(&block.manifest_bytes).ok()?;
    manifest.kind.map(|kind| kind.as_str().to_string())
}

fn lock_contradiction(
    slot: &StdMutex<Option<Contradiction>>,
) -> MutexGuard<'_, Option<Contradiction>> {
    slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Record the first contradiction and close the connection with
/// [`jig_pipeline::handshake::close::CONTRADICTION`]. A later one is dropped:
/// the connection is already ending.
fn contradicted(
    slot: &StdMutex<Option<Contradiction>>,
    write_tx: &mpsc::UnboundedSender<Message>,
    hook: Option<&ContradictionHook>,
    contradiction: Contradiction,
) {
    let mut guard = lock_contradiction(slot);
    if guard.is_some() {
        return;
    }
    tracing::warn!(
        "closing: the server contradicted what it signed: {}",
        contradiction.reason
    );
    *guard = Some(contradiction.clone());
    drop(guard);
    // Outside the lock: the hook may ask the client what happened.
    if let Some(hook) = hook {
        hook(&contradiction);
    }
    let _ = write_tx.send(close_frame(
        jig_pipeline::handshake::close::CONTRADICTION,
        "contradiction",
    ));
}

fn close_frame(code: u16, reason: &str) -> Message {
    use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};
    Message::Close(Some(CloseFrame {
        code: CloseCode::from(code),
        reason: reason.into(),
    }))
}

/// Send hello and read the first frame. `Err` means the handshake did not
/// establish: the caller closes with the code the error's class names.
/// The TLS exporter value of a connection (RFC 9266), or nothing over
/// plaintext. A TLS session that cannot export one leaves nothing to bind
/// the welcome to, and the welcome check refuses it.
fn tls_exporter_of(stream: &tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>) -> Vec<u8> {
    match stream {
        tokio_tungstenite::MaybeTlsStream::Rustls(tls) => tls
            .get_ref()
            .1
            .export_keying_material(
                [0u8; jig_pipeline::handshake::TLS_EXPORTER_LEN],
                jig_pipeline::handshake::TLS_EXPORTER_LABEL,
                None,
            )
            .map(|v| v.to_vec())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

async fn drive_handshake(
    sink: &mut (impl futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin),
    stream: &mut (
             impl futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
             + Unpin
         ),
    offer: &jig_pipeline::handshake::ClientOffer,
    tls_exporter: &[u8],
) -> Result<jig_pipeline::handshake::VerifiedWelcome, ClientError> {
    use futures_util::SinkExt;

    let (hello, pending) = jig_pipeline::handshake::begin(offer);
    let json = serde_json::to_string(&hello)?;
    sink.send(Message::Text(json.into()))
        .await
        .map_err(|err| ClientError::Connect(err.to_string()))?;

    // One deadline for the whole wait. A Ping or Pong must not start it over,
    // or a peer can hold the connection open past WELCOME_WAIT.
    let deadline = tokio::time::Instant::now() + jig_pipeline::handshake::WELCOME_WAIT;
    loop {
        let next = tokio::time::timeout_at(deadline, stream.next()).await;
        let message = match next {
            Err(_) => {
                return Err(ClientError::HandshakeFailed {
                    reason: "timed out waiting for a welcome".to_string(),
                    evidence: None,
                });
            }
            Ok(None) => {
                return Err(ClientError::HandshakeFailed {
                    reason: "connection closed before a welcome".to_string(),
                    evidence: None,
                });
            }
            Ok(Some(Err(err))) => {
                return Err(ClientError::Connect(err.to_string()));
            }
            Ok(Some(Ok(message))) => message,
        };
        match message {
            Message::Text(text) => {
                use jig_pipeline::handshake::HandshakeResult;
                return match pending.interpret_on(&text, tls_exporter) {
                    HandshakeResult::Established(welcome) => Ok(welcome),
                    HandshakeResult::Incompatible(refusal) => {
                        Err(ClientError::Incompatible(Box::new(refusal)))
                    }
                    HandshakeResult::FailClosed { reason, evidence } => {
                        Err(ClientError::HandshakeFailed { reason, evidence })
                    }
                    HandshakeResult::Contradiction { reason, evidence } => {
                        Err(ClientError::Contradiction(Contradiction {
                            code: "refusal-downgrade",
                            reason,
                            welcome: None,
                            evidence: vec![evidence],
                            proof: None,
                        }))
                    }
                };
            }
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(_) => {
                return Err(ClientError::HandshakeFailed {
                    reason: "connection closed before a welcome".to_string(),
                    evidence: None,
                });
            }
            _ => {
                return Err(ClientError::HandshakeFailed {
                    reason: "first frame is not a welcome".to_string(),
                    evidence: None,
                });
            }
        }
    }
}

// Re-export the envelope types through jig_client::envelope for callers
// that don't want to depend on jig-pipeline directly.
pub mod envelope {
    pub use jig_pipeline::envelope::{
        Envelope, Frame, HlcCursor, ReceiptRef, Scope, SubscribeAuth,
    };
}

#[cfg(test)]
mod tests {
    /// A submit passed over by an answer to a later one hears that it was
    /// missed, and the connection is not reported closed.
    #[test]
    fn a_submit_passed_over_is_told_it_was_missed() {
        use std::collections::VecDeque;
        let (a_tx, mut a_rx) = oneshot::channel();
        let (b_tx, mut b_rx) = oneshot::channel();
        let mut asked: VecDeque<Asked> = VecDeque::from([
            Asked::Subscribe,
            Asked::Submit {
                cid: "a".into(),
                reply: a_tx,
            },
            Asked::Submit {
                cid: "b".into(),
                reply: b_tx,
            },
        ]);
        // An old server's refusal of `a` names no block, so it answers the
        // oldest request, the subscribe; then `b`'s Ack names `b`.
        answer(
            &mut asked,
            Frame::Error {
                status: None,
                code: "RATE_LIMITED".into(),
                ref_cid: None,
                message: String::new(),
                retry_after_ms: None,
            },
        );
        answer(
            &mut asked,
            Frame::Ack {
                block_cid: "b".into(),
            },
        );
        assert!(asked.is_empty());
        assert!(matches!(a_rx.try_recv(), Ok(Answer::Missed)));
        assert!(matches!(b_rx.try_recv(), Ok(Answer::Ack(cid)) if cid == "b"));
    }

    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio_tungstenite::accept_async;

    fn test_signing_key() -> ed25519_dalek::SigningKey {
        jig_core::crypto::ed25519::generate_signing_key()
    }

    /// A correct welcome for a hello frame, or `None` when `text` is not a hello.
    fn welcome_reply(text: &str, key: &ed25519_dalek::SigningKey) -> Option<String> {
        welcome_reply_accepting(text, key, vec![jig_core::request_auth::VERSION.to_string()])
    }

    /// [`welcome_reply`], from a server accepting the request-proof versions
    /// `request_auth`.
    fn welcome_reply_accepting(
        text: &str,
        key: &ed25519_dalek::SigningKey,
        request_auth: Vec<String>,
    ) -> Option<String> {
        welcome_reply_granting(text, key, request_auth, false)
    }

    /// [`welcome_reply_accepting`], from a server that implements head
    /// gossip when `heads`.
    fn welcome_reply_granting(
        text: &str,
        key: &ed25519_dalek::SigningKey,
        request_auth: Vec<String>,
        heads: bool,
    ) -> Option<String> {
        let env: Envelope = serde_json::from_str(text).ok()?;
        let Frame::Hello {
            versions,
            suites,
            capabilities,
            nonce,
            peer_did,
        } = env.frame
        else {
            return None;
        };
        let reply = match jig_pipeline::handshake::negotiate(
            &jig_pipeline::handshake::HelloView {
                versions,
                suites,
                capabilities,
                nonce,
                peer_did,
            },
            &jig_pipeline::handshake::ServerOffer {
                capabilities: jig_pipeline::handshake::Capabilities {
                    block_kinds: vec!["text-render".to_string()],
                    execution: true,
                    federation: false,
                    request_auth,
                    heads,
                    ..Default::default()
                },
                ..Default::default()
            },
        ) {
            Ok(statement) => jig_pipeline::handshake::seal(key, statement),
            Err(refusal) => jig_pipeline::handshake::seal_refusal(key, &refusal, &nonce_of(text)),
        };
        Some(serde_json::to_string(&reply).unwrap())
    }

    fn nonce_of(hello: &str) -> String {
        match serde_json::from_str::<Envelope>(hello).map(|env| env.frame) {
            Ok(Frame::Hello { nonce, .. }) => nonce,
            _ => panic!("not a hello: {hello}"),
        }
    }

    /// One connection: answers hello with a signed welcome, then sends each
    /// of `after_welcome` as raw text, then reports the close code the client
    /// sends, if any.
    async fn start_scripted_server(
        after_welcome: Vec<String>,
    ) -> (String, Arc<StdMutex<Option<u16>>>) {
        start_scripted_server_with_key(test_signing_key(), after_welcome).await
    }

    /// [`start_scripted_server`], signing its welcome with `key`.
    async fn start_scripted_server_with_key(
        key: ed25519_dalek::SigningKey,
        after_welcome: Vec<String>,
    ) -> (String, Arc<StdMutex<Option<u16>>>) {
        start_scripted_server_granting(key, after_welcome, false).await
    }

    /// [`start_scripted_server_with_key`], granting head gossip when `heads`.
    async fn start_scripted_server_granting(
        key: ed25519_dalek::SigningKey,
        after_welcome: Vec<String>,
        heads: bool,
    ) -> (String, Arc<StdMutex<Option<u16>>>) {
        let (url, close_code, _) = start_scripted_server_after(key, after_welcome, heads, 0).await;
        (url, close_code)
    }

    /// [`start_scripted_server_granting`] that sends `after_welcome` only
    /// once it has read `subscribes` `Subscribe` frames, so the test's
    /// streams are registered first. The `Notify` fires once it has read the
    /// client's close.
    async fn start_scripted_server_after(
        key: ed25519_dalek::SigningKey,
        after_welcome: Vec<String>,
        heads: bool,
        subscribes: usize,
    ) -> (String, Arc<StdMutex<Option<u16>>>, Arc<tokio::sync::Notify>) {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let close_code = Arc::new(StdMutex::new(None));
        let close_for_server = close_code.clone();
        let closed = Arc::new(tokio::sync::Notify::new());
        let closed_for_server = closed.clone();
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = accept_async(stream).await else {
                return;
            };
            while let Some(Ok(msg)) = ws.next().await {
                if let Message::Text(text) = msg
                    && let Some(reply) = welcome_reply_granting(
                        &text,
                        &key,
                        vec![jig_core::request_auth::VERSION.to_string()],
                        heads,
                    )
                {
                    let _ = ws.send(Message::Text(reply.into())).await;
                    break;
                }
            }
            let mut seen = 0;
            while seen < subscribes {
                let Some(Ok(msg)) = ws.next().await else {
                    return;
                };
                if let Message::Text(text) = msg
                    && let Ok(env) = Envelope::parse(&text)
                    && matches!(env.frame, Frame::Subscribe { .. })
                {
                    seen += 1;
                }
            }
            for text in after_welcome {
                let _ = ws.send(Message::Text(text.into())).await;
            }
            while let Some(Ok(msg)) = ws.next().await {
                if let Message::Close(frame) = msg {
                    *close_for_server.lock().unwrap() = frame.map(|f| u16::from(f.code));
                    closed_for_server.notify_one();
                    break;
                }
            }
        });
        (url, close_code, closed)
    }

    /// Wait until the client records a contradiction, or fail.
    async fn await_contradiction(client: &Client) -> Contradiction {
        for _ in 0..50 {
            if let Some(c) = client.contradiction() {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no contradiction recorded");
    }

    fn test_identity() -> Identity {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.keep();
        Identity::generate_for_tests(&path)
    }

    /// A `wss` connection over a caller's TLS config that offers a classical
    /// key exchange group is refused before anything is dialled; one held
    /// to the post-quantum policy is not refused for it.
    #[tokio::test]
    async fn a_wss_config_with_classical_groups_is_refused() {
        // Nothing listens here: a refusal that dialled would fail otherwise.
        let url = "wss://127.0.0.1:9";
        let classical = Arc::new(crate::tls::ca_config(crate::tls::fallback_provider()));
        let refused = Client::connect_with_tls(
            url,
            test_identity(),
            jig_pipeline::handshake::ClientOffer::default(),
            Some(classical),
        )
        .await;
        match refused {
            Err(ClientError::Connect(why)) => {
                assert!(why.contains("outside the post-quantum policy"), "{why}");
            }
            other => panic!("expected a refusal, got {:?}", other.err()),
        }
        let held = Client::connect_with_tls(
            url,
            test_identity(),
            jig_pipeline::handshake::ClientOffer::default(),
            Some(Arc::new(crate::tls::pq_ca_config())),
        )
        .await;
        match held {
            Err(ClientError::Connect(why)) => {
                assert!(!why.contains("post-quantum policy"), "{why}");
            }
            other => panic!("nothing listens there, got {:?}", other.err()),
        }
    }

    /// Spin up a tiny WS server on an ephemeral port. The handler closure
    /// receives one frame and may send any number of replies; it's
    /// configurable via the `on_recv` argument so each test can script
    /// the expected dialogue.
    async fn start_test_server<F, Fut>(on_recv: F) -> (String, Arc<AtomicUsize>)
    where
        F: Fn(Envelope) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Vec<Envelope>> + Send + 'static,
    {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("ws://{addr}");
        let frame_counter = Arc::new(AtomicUsize::new(0));
        let counter_for_server = frame_counter.clone();
        let on_recv = Arc::new(on_recv);

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let on_recv = on_recv.clone();
                let counter = counter_for_server.clone();
                tokio::spawn(async move {
                    let Ok(ws) = accept_async(stream).await else {
                        return;
                    };
                    let key = test_signing_key();
                    let (mut sink, mut stream) = ws.split();
                    while let Some(Ok(msg)) = stream.next().await {
                        if let Message::Text(text) = msg {
                            counter.fetch_add(1, Ordering::SeqCst);
                            if let Some(reply) = welcome_reply(&text, &key) {
                                let _ = sink.send(Message::Text(reply.into())).await;
                                continue;
                            }
                            let Ok(env) = serde_json::from_str::<Envelope>(&text) else {
                                continue;
                            };
                            let replies = on_recv(env).await;
                            for r in replies {
                                let json = serde_json::to_string(&r).unwrap();
                                let _ = sink.send(Message::Text(json.into())).await;
                            }
                        }
                    }
                });
            }
        });

        (url, frame_counter)
    }

    /// Accepts one WS connection, answers hello with a signed welcome, then
    /// consumes `frames_before_close` further text frames and closes.
    ///
    /// `0` is "the link dies as soon as the handshake finishes", which is what
    /// the submit-after-close tests need: `connect` itself has to succeed.
    async fn start_closing_test_server(frames_before_close: usize) -> String {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("ws://{addr}");

        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = accept_async(stream).await else {
                return;
            };
            let key = test_signing_key();
            loop {
                match ws.next().await {
                    Some(Ok(Message::Text(text))) => {
                        if let Some(reply) = welcome_reply(&text, &key) {
                            let _ = ws.send(Message::Text(reply.into())).await;
                            break;
                        }
                    }
                    Some(Ok(_)) => continue,
                    _ => return,
                }
            }
            let mut seen = 0;
            while seen < frames_before_close {
                match ws.next().await {
                    Some(Ok(Message::Text(_))) => seen += 1,
                    Some(Ok(_)) => continue,
                    _ => break,
                }
            }
            let _ = ws.close(None).await;
            drop(ws);
        });

        url
    }

    /// One connection. The closure builds the reply to the first text frame.
    /// `texts` counts text frames received; `closed` flips when the socket ends.
    async fn start_probe_server<F>(reply: F) -> (String, Arc<AtomicUsize>, Arc<AtomicBool>)
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("ws://{addr}");
        let texts = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let texts_for_server = texts.clone();
        let closed_for_server = closed.clone();
        let reply = Arc::new(reply);

        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                closed_for_server.store(true, Ordering::SeqCst);
                return;
            };
            let Ok(mut ws) = accept_async(stream).await else {
                closed_for_server.store(true, Ordering::SeqCst);
                return;
            };
            let mut answered = false;
            loop {
                match ws.next().await {
                    Some(Ok(Message::Text(text))) => {
                        texts_for_server.fetch_add(1, Ordering::SeqCst);
                        if !answered {
                            answered = true;
                            let body = reply(&text);
                            if ws.send(Message::Text(body.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => continue,
                    Some(Err(_)) => break,
                }
            }
            closed_for_server.store(true, Ordering::SeqCst);
        });

        (url, texts, closed)
    }

    /// A server whose welcome does not list `jig-request-auth-v2` is not
    /// sent a subscribe at all: the client refuses before signing, and never
    /// falls back to an unbound proof.
    #[tokio::test]
    async fn a_server_without_v2_gets_no_subscribe() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let seen = Arc::new(StdMutex::new(Vec::<String>::new()));
        let seen_by_server = seen.clone();
        tokio::spawn(async move {
            let key = test_signing_key();
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = accept_async(stream).await else {
                return;
            };
            while let Some(Ok(msg)) = ws.next().await {
                if let Message::Text(text) = msg {
                    match welcome_reply_accepting(&text, &key, Vec::new()) {
                        Some(reply) => {
                            let _ = ws.send(Message::Text(reply.into())).await;
                        }
                        None => seen_by_server.lock().unwrap().push(text.to_string()),
                    }
                }
            }
        });
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let err = client
            .subscribe_channel("#hello")
            .await
            .err()
            .expect("refused");
        assert!(
            matches!(
                err,
                ClientError::Audience(crate::read_auth::AudienceError::Unsupported { .. })
            ),
            "{err}"
        );
        assert!(err.to_string().contains("upgrade the server"), "{err}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .all(|t| !t.contains("subscribe")),
            "nothing is sent: {:?}",
            seen.lock().unwrap()
        );
    }

    /// Regression guard for the "silent zombie" bug: when the server goes
    /// away, every [`BlockStream`] must terminate so callers can notice.
    /// Before the reader-task cleanup existed, the subscription's sender was
    /// never dropped and `next()` blocked forever.
    #[tokio::test]
    async fn block_stream_ends_when_server_closes() {
        let url = start_closing_test_server(1).await;
        let id = test_identity();
        let client = Client::connect(&url, id).await.unwrap();
        let mut stream = client.subscribe_channel("#hello").await.unwrap();

        let ended = tokio::time::timeout(Duration::from_secs(2), stream.next()).await;
        match ended {
            Ok(None) => {}
            Ok(Some(block)) => panic!("expected stream end, got block {block:?}"),
            Err(_) => panic!("stream never ended after server closed (silent zombie)"),
        }
    }

    /// A submit on a dead connection must fail fast rather than waiting out
    /// the 5s ack timeout.
    #[tokio::test]
    async fn submit_after_close_returns_error() {
        use crate::blocks::build_text_render;
        use jig_core::HlcTimestamp;

        let url = start_closing_test_server(0).await;
        let id = test_identity();
        let client = Client::connect(&url, id).await.unwrap();
        // Let the reader task observe the closed socket before we submit.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let hlc = HlcTimestamp {
            wall_ms: 0,
            logical: 0,
            server_did: client.identity.did().clone(),
        };
        let block = build_text_render(&client.identity, "#hello", "hi", hlc);

        let started = std::time::Instant::now();
        let err = client.submit(block).await.unwrap_err();
        let elapsed = started.elapsed();

        assert!(
            matches!(err, ClientError::ConnectionClosed),
            "expected ConnectionClosed, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "submit took {elapsed:?}; it waited out the ack timeout instead of failing fast"
        );
    }

    /// Subscribing after the connection is already dead must fail loudly
    /// rather than handing back a stream that can never yield or end.
    #[tokio::test]
    async fn subscribe_after_close_returns_error() {
        let url = start_closing_test_server(0).await;
        let id = test_identity();
        let client = Client::connect(&url, id).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // `BlockStream` has no Debug impl, so match instead of unwrap_err.
        match client.subscribe_channel("#hello").await {
            Err(ClientError::ConnectionClosed) => {}
            Err(other) => panic!("expected ConnectionClosed, got {other:?}"),
            Ok(_) => panic!("expected ConnectionClosed, got a stream that can never yield"),
        }
    }

    #[tokio::test]
    async fn connect_succeeds_against_test_server() {
        let (url, _) = start_test_server(|_env| async move { vec![] }).await;
        let id = test_identity();
        let client = Client::connect(&url, id).await.unwrap();
        assert_eq!(client.server_url(), &url);
    }

    #[tokio::test]
    async fn connect_fails_on_bad_url() {
        let id = test_identity();
        let err = Client::connect("not a url", id).await.unwrap_err();
        assert!(matches!(err, ClientError::BadUrl(_)));
    }

    #[tokio::test]
    async fn submit_returns_block_cid_on_ack() {
        let (url, frame_counter) = start_test_server(|env| async move {
            // Echo back an Ack for any Submit frame
            match env.frame {
                Frame::Submit { bundle_b64, .. } => vec![ack(&bundle_b64)],
                _ => vec![],
            }
        })
        .await;

        let id = test_identity();
        let client = Client::connect(&url, id).await.unwrap();
        // Build a trivial block
        use crate::blocks::build_text_render;
        use jig_core::HlcTimestamp;
        let hlc = HlcTimestamp {
            wall_ms: 0,
            logical: 0,
            server_did: client.identity.did().clone(),
        };
        let block = build_text_render(&client.identity, "#hello", "hi", hlc);
        let expected = block.cid();
        let cid = client.submit(block).await.unwrap();
        assert_eq!(cid, expected);
        assert!(frame_counter.load(Ordering::SeqCst) >= 1);
    }

    /// The `Ack` a server sends for the submitted bundle.
    fn ack(bundle_b64: &str) -> Envelope {
        Envelope::new(Frame::Ack {
            block_cid: block_cid_of(bundle_b64).expect("a block the client built"),
        })
    }

    /// A refusal; `ref_cid` names the block, as servers since it was filled do.
    fn refusal(code: &str, ref_cid: Option<String>) -> Envelope {
        Envelope::new(Frame::Error {
            status: Some(403),
            code: code.to_string(),
            ref_cid,
            message: format!("refused: {code}"),
            retry_after_ms: None,
        })
    }

    fn text_block(client: &Client, body: &str) -> BuiltBlock {
        let hlc = jig_core::HlcTimestamp::now_wall(client.identity.did().clone());
        crate::blocks::build_text_render(&client.identity, "#hello", body, hlc)
    }

    /// The bug: a refused subscribe's `Error` sat queued until the next
    /// submit read it as its own answer, so a block that landed was reported
    /// refused. A server that names no block in its refusals (one that
    /// predates `ref_cid` on submits) is the hard case, and is this one.
    #[tokio::test]
    async fn a_refused_subscribe_is_not_read_as_a_submits_answer() {
        let (url, _) = start_test_server(|env| async move {
            match env.frame {
                Frame::Subscribe { .. } => vec![refusal("AUTH_MISSING", None)],
                Frame::Submit { bundle_b64, .. } => vec![ack(&bundle_b64)],
                _ => vec![],
            }
        })
        .await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let _stream = client.subscribe_channel("#hello").await.unwrap();
        // Long enough for the refusal to arrive before the submit is sent.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let block = text_block(&client, "hi");
        let expected = block.cid();
        assert_eq!(client.submit(block).await.unwrap(), expected);
        // Sent back to back, with the refusal still in flight.
        let _stream = client.subscribe_channel("#hello").await.unwrap();
        let block = text_block(&client, "again");
        let expected = block.cid();
        assert_eq!(client.submit(block).await.unwrap(), expected);
    }

    /// An answer that comes after its submit gave up answers nothing else:
    /// not as an `Ack` (the next submit would report the wrong CID), and not
    /// as an `Error` naming no block (it would report a refusal for a block
    /// that landed).
    #[tokio::test]
    async fn a_late_answer_does_not_answer_the_next_submit() {
        let seen = Arc::new(AtomicUsize::new(0));
        let (url, _) = start_test_server(move |env| {
            let seen = seen.clone();
            async move {
                let Frame::Submit { bundle_b64, .. } = env.frame else {
                    return vec![];
                };
                match seen.fetch_add(1, Ordering::SeqCst) {
                    // The server answers in order, so its delay holds the
                    // next answer back too.
                    0 => {
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                        vec![ack(&bundle_b64)]
                    }
                    1 => {
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                        vec![refusal("RATE_LIMITED", None)]
                    }
                    _ => vec![ack(&bundle_b64)],
                }
            }
        })
        .await;
        let mut client = Client::connect(&url, test_identity()).await.unwrap();
        client.submit_ack_timeout_seconds = 1;

        let late = text_block(&client, "late ack");
        assert!(matches!(
            client.submit(late).await,
            Err(ClientError::AckTimeout(1))
        ));
        let refused = text_block(&client, "late refusal");
        // Its own answer is the late Ack's successor: it, too, times out.
        assert!(matches!(
            client.submit(refused).await,
            Err(ClientError::AckTimeout(1))
        ));
        client.submit_ack_timeout_seconds = 5;
        let block = text_block(&client, "on time");
        let expected = block.cid();
        assert_eq!(client.submit(block).await.unwrap(), expected);
    }

    /// A server that stopped the channel at a block kind it does not
    /// implement answers the subscribe with `CHANNEL_NEEDS_UPGRADE`: the
    /// stream ends with its message, and the answer is not taken for a
    /// submit's.
    #[tokio::test]
    async fn a_channel_the_server_stopped_ends_its_stream_with_the_reason() {
        let (url, _) = start_test_server(|env| async move {
            match env.frame {
                Frame::Subscribe { .. } => vec![Envelope::new(Frame::Error {
                    status: Some(409),
                    code: jig_pipeline::fanout::CHANNEL_NEEDS_UPGRADE.to_string(),
                    ref_cid: Some("bafkchannel".to_string()),
                    message: "block kind `future-kind` at seq 4".to_string(),
                    retry_after_ms: None,
                })],
                Frame::Submit { bundle_b64, .. } => vec![ack(&bundle_b64)],
                _ => vec![],
            }
        })
        .await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let mut stream = client.subscribe_channel("#stopped").await.unwrap();
        assert!(stream.next().await.is_none());
        assert!(!stream.lagged());
        assert_eq!(
            stream.server_needs_upgrade().as_deref(),
            Some("block kind `future-kind` at seq 4")
        );
        let block = text_block(&client, "still answered");
        let expected = block.cid();
        assert_eq!(client.submit(block).await.unwrap(), expected);
    }

    /// Two submits in flight: each gets the answer that names it.
    #[tokio::test]
    async fn concurrent_submits_each_get_their_own_answer() {
        let id = test_identity();
        let hlc = jig_core::HlcTimestamp::now_wall(id.did().clone());
        let yes = crate::blocks::build_text_render(&id, "#hello", "yes", hlc.clone());
        let no = crate::blocks::build_text_render(&id, "#hello", "no", hlc);
        let refused = no.cid();
        let (url, _) = start_test_server(move |env| {
            let refused = refused.clone();
            async move {
                let Frame::Submit { bundle_b64, .. } = env.frame else {
                    return vec![];
                };
                let block_cid = block_cid_of(&bundle_b64).unwrap();
                if block_cid == refused {
                    vec![refusal("NOT_A_MEMBER", Some(block_cid))]
                } else {
                    vec![ack(&bundle_b64)]
                }
            }
        })
        .await;
        let client = Client::connect(&url, id).await.unwrap();
        let expected = yes.cid();
        let (no, yes) = tokio::join!(client.submit(no), client.submit(yes));
        assert_eq!(yes.unwrap(), expected);
        match no {
            Err(ClientError::ServerError { code, .. }) => assert_eq!(code, "NOT_A_MEMBER"),
            other => panic!("expected the refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn submit_returns_server_error_on_error_frame() {
        let (url, _) = start_test_server(|env| async move {
            match env.frame {
                Frame::Submit { .. } => vec![Envelope::new(Frame::Error {
                    status: None,
                    code: "INVALID_SIG".to_string(),
                    ref_cid: None,
                    message: "signature verification failed".to_string(),
                    retry_after_ms: None,
                })],
                _ => vec![],
            }
        })
        .await;

        let id = test_identity();
        let client = Client::connect(&url, id).await.unwrap();
        use crate::blocks::build_text_render;
        use jig_core::HlcTimestamp;
        let hlc = HlcTimestamp {
            wall_ms: 0,
            logical: 0,
            server_did: client.identity.did().clone(),
        };
        let block = build_text_render(&client.identity, "#hello", "hi", hlc);
        let err = client.submit(block).await.unwrap_err();
        match err {
            ClientError::ServerError { code, .. } => assert_eq!(code, "INVALID_SIG"),
            other => panic!("expected ServerError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn subscribe_channel_streams_delivered_blocks() {
        let (url, _) = start_test_server(|env| async move {
            match env.frame {
                Frame::Subscribe { .. } => vec![Envelope::new(Frame::Block {
                    bundle_b64: "dGVzdC1ibG9jaw==".to_string(),
                    sig_b64: None,
                    receipts: vec![],
                    delivery_cid: "bafy_delivery_1".to_string(),
                    ingest: None,
                })],
                _ => vec![],
            }
        })
        .await;

        let id = test_identity();
        let client = Client::connect(&url, id).await.unwrap();
        let mut stream = client.subscribe_channel("#hello").await.unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("timeout waiting for block")
            .expect("stream closed");
        assert_eq!(delivered.bundle_b64, "dGVzdC1ibG9jaw==");
        assert_eq!(delivered.delivery_cid, "bafy_delivery_1");
    }

    /// Guards the cross-lane contract: `GET /api/v1/channels/:slug/blocks`
    /// returns a JSON array that must deserialize into `Vec<DeliveredBlock>`.
    #[test]
    fn delivered_block_round_trips_through_json() {
        let original = DeliveredBlock {
            sig_b64: None,
            bundle_b64: "dGVzdC1ibG9jaw==".to_string(),
            receipts: vec![ReceiptRef {
                server_did: "did:jig:zServer".to_string(),
                render_hash: Some("blake3:abc123".to_string()),
                receipt_bytes_b64: "cmVjZWlwdA==".to_string(),
            }],
            delivery_cid: "bafy_delivery_1".to_string(),
            ingest: None,
        };
        let json = serde_json::to_string(&original).unwrap();
        let decoded: DeliveredBlock = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.bundle_b64, original.bundle_b64);
        assert_eq!(decoded.delivery_cid, original.delivery_cid);
        assert_eq!(decoded.receipts.len(), 1);
        assert_eq!(decoded.receipts[0].server_did, "did:jig:zServer");
        assert_eq!(
            decoded.receipts[0].render_hash.as_deref(),
            Some("blake3:abc123")
        );
        assert_eq!(decoded.receipts[0].receipt_bytes_b64, "cmVjZWlwdA==");
    }

    #[test]
    fn delivered_block_vec_round_trips_as_json_array() {
        let blocks = vec![
            DeliveredBlock {
                sig_b64: None,
                bundle_b64: "YQ==".to_string(),
                receipts: vec![],
                delivery_cid: "bafy_a".to_string(),
                ingest: None,
            },
            DeliveredBlock {
                sig_b64: None,
                bundle_b64: "Yg==".to_string(),
                receipts: vec![],
                delivery_cid: "bafy_b".to_string(),
                ingest: None,
            },
        ];
        let json = serde_json::to_string(&blocks).unwrap();
        assert!(json.starts_with('['));
        let decoded: Vec<DeliveredBlock> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[1].delivery_cid, "bafy_b");
    }

    #[tokio::test]
    async fn identity_did_returns_canonical_form() {
        let (url, _) = start_test_server(|_| async { vec![] }).await;
        let id = test_identity();
        let expected_did = id.did_string();
        let client = Client::connect(&url, id).await.unwrap();
        assert_eq!(client.identity_did(), expected_did);
        assert!(client.identity_did().starts_with("did:jig:z"));
    }

    #[tokio::test]
    async fn connect_keeps_a_signed_welcome() {
        let (url, _) = start_test_server(|_| async { vec![] }).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let welcome = client.welcome().expect("a verified welcome");
        assert_eq!(welcome.version, 1);
        assert_eq!(welcome.suites, vec!["none".to_string(), "mls".to_string()]);
        assert!(welcome.reputation.is_null());
        assert_eq!(
            welcome.capabilities.block_kinds,
            vec!["text-render".to_string()]
        );
        assert!(welcome.capabilities.execution);
        assert!(!welcome.capabilities.federation);
        assert!(welcome.server_did.starts_with("did:jig:z"));
        assert!(client.contradiction().is_none());
    }

    #[tokio::test]
    async fn connect_fails_closed_when_the_welcome_is_missing() {
        let (url, texts, closed) = start_probe_server(|_hello| {
            serde_json::to_string(&Envelope::new(Frame::Ack {
                block_cid: "bafy".to_string(),
            }))
            .unwrap()
        })
        .await;
        let err = Client::connect(&url, test_identity()).await.unwrap_err();
        match err {
            ClientError::HandshakeFailed { reason, evidence } => {
                assert!(reason.contains("not a welcome"), "{reason}");
                assert!(evidence.is_some());
            }
            other => panic!("expected fail closed, got {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            texts.load(Ordering::SeqCst),
            1,
            "a failed handshake must not send another frame"
        );
        assert!(
            closed.load(Ordering::SeqCst),
            "a missing welcome must close the connection"
        );
    }

    #[tokio::test]
    async fn connect_fails_closed_when_the_welcome_contradicts_itself() {
        let (url, texts, closed) = start_probe_server(|hello| {
            let key = test_signing_key();
            let env: Envelope = serde_json::from_str(hello).unwrap();
            let Frame::Hello { nonce, .. } = env.frame else {
                panic!("client's first frame must be hello");
            };
            let mut statement = jig_pipeline::handshake::negotiate(
                &jig_pipeline::handshake::HelloView {
                    versions: vec![1],
                    suites: vec!["none".to_string()],
                    capabilities: jig_pipeline::handshake::Capabilities::default(),
                    nonce,
                    peer_did: None,
                },
                &jig_pipeline::handshake::ServerOffer::default(),
            )
            .unwrap();
            // Signed, but the frame is carried as `none` while the advertisement
            // says the server only implements `mls`.
            statement.suites = vec!["mls".to_string()];
            serde_json::to_string(&jig_pipeline::handshake::seal(&key, statement)).unwrap()
        })
        .await;
        let err = Client::connect(&url, test_identity()).await.unwrap_err();
        match err {
            ClientError::HandshakeFailed { reason, evidence } => {
                assert!(reason.contains("contradicts itself"), "{reason}");
                assert!(evidence.is_some());
            }
            other => panic!("expected fail closed, got {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(texts.load(Ordering::SeqCst), 1);
        assert!(closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_signed_refusal_is_an_incompatibility() {
        let (url, texts, _closed) = start_probe_server(|hello| {
            serde_json::to_string(&jig_pipeline::handshake::seal_refusal(
                &test_signing_key(),
                &jig_pipeline::handshake::HelloRefusal::UnsupportedVersion(
                    "server speaks envelope v1".to_string(),
                ),
                &nonce_of(hello),
            ))
            .unwrap()
        })
        .await;
        match Client::connect(&url, test_identity()).await {
            Err(ClientError::Incompatible(refusal)) => {
                assert_eq!(refusal.code, "UNSUPPORTED_VERSION");
            }
            other => panic!("expected an incompatibility, got {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(texts.load(Ordering::SeqCst), 1, "nothing follows a refusal");
    }

    #[tokio::test]
    async fn an_unsigned_refusal_fails_closed() {
        let (url, _texts, closed) = start_probe_server(|_| {
            serde_json::to_string(&Envelope::new(Frame::Error {
                status: Some(400),
                code: "UNSUPPORTED_VERSION".to_string(),
                ref_cid: None,
                message: "server speaks envelope v1".to_string(),
                retry_after_ms: None,
            }))
            .unwrap()
        })
        .await;
        assert!(matches!(
            Client::connect(&url, test_identity()).await,
            Err(ClientError::HandshakeFailed { .. })
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_frame_outside_the_welcome_is_a_contradiction() {
        let v2 = r##"{"v":2,"op":"ack","block_cid":"bafy"}"##.to_string();
        let (url, close_code) = start_scripted_server(vec![v2.clone()]).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let contradiction = await_contradiction(&client).await;
        assert!(contradiction.reason.contains("outside the signed welcome"));
        assert_eq!(contradiction.code, "frame-outside-welcome");
        assert_eq!(contradiction.evidence, [v2]);
        assert_eq!(
            contradiction.welcome.as_deref(),
            Some(client.welcome().unwrap().evidence.as_str()),
            "the signed welcome is kept with it"
        );
        assert_eq!(
            contradiction.proof, None,
            "an unsigned frame proves nothing"
        );
        assert!(matches!(
            client.subscribe_channel("#hello").await,
            Err(ClientError::Contradiction(_))
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            *close_code.lock().unwrap(),
            Some(jig_pipeline::handshake::close::CONTRADICTION)
        );
    }

    #[tokio::test]
    async fn a_second_welcome_is_a_contradiction() {
        let again = serde_json::to_string(&Envelope::new(Frame::Welcome {
            server_did: "did:jig:zElsewhere".to_string(),
            suites: vec!["none".to_string()],
            capabilities: Default::default(),
            reputation: jig_pipeline::handshake::Reputation::none(),
            nonce: "n".to_string(),
            server_nonce: "s".to_string(),
            tls_exporter: String::new(),
            manifest: None,
            key_link: None,
            admit: None,
            prior_key_links: Vec::new(),
            ruleset: None,
            sig: String::new(),
        }))
        .unwrap();
        let (url, _) = start_scripted_server(vec![again]).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        assert!(
            await_contradiction(&client)
                .await
                .reason
                .contains("second handshake")
        );
    }

    #[tokio::test]
    async fn a_receipt_from_another_key_is_a_contradiction() {
        let stranger =
            jig_core::Did::from_ed25519_pubkey(test_signing_key().verifying_key().as_bytes())
                .to_did_jig_string();
        let block = serde_json::to_string(&Envelope::new(Frame::Block {
            bundle_b64: "YQ==".to_string(),
            sig_b64: None,
            receipts: vec![ReceiptRef {
                server_did: stranger.clone(),
                render_hash: None,
                receipt_bytes_b64: String::new(),
            }],
            delivery_cid: "delivery:bafy".to_string(),
            ingest: None,
        }))
        .unwrap();
        let (url, _) = start_scripted_server(vec![block]).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        assert!(
            await_contradiction(&client)
                .await
                .reason
                .contains(&stranger)
        );
    }

    /// A block frame carrying `record`, for a real text-render bundle whose
    /// CID is `record`'s block.
    fn block_frame(record: &jig_pipeline::ingest_record::IngestRecord, bundle_b64: &str) -> String {
        serde_json::to_string(&Envelope::new(Frame::Block {
            bundle_b64: bundle_b64.to_string(),
            sig_b64: None,
            receipts: vec![],
            delivery_cid: format!("delivery:{}", record.block_cid),
            ingest: Some(record.clone()),
        }))
        .unwrap()
    }

    /// Bundles and their CIDs, `n` of them.
    fn bundles(n: usize) -> Vec<(String, String)> {
        use base64::Engine as _;
        let id = test_identity();
        (0..n)
            .map(|i| {
                let hlc = jig_core::HlcTimestamp::now_wall(id.did().clone());
                let b = crate::blocks::build_text_render(&id, "#hello", &format!("m{i}"), hlc);
                (
                    base64::engine::general_purpose::STANDARD.encode(b.canonical_bytes()),
                    b.cid(),
                )
            })
            .collect()
    }

    fn records_for(
        key: &ed25519_dalek::SigningKey,
        cids: &[&str],
    ) -> Vec<jig_pipeline::ingest_record::IngestRecord> {
        records_in(key, &crate::chain::label_cid("bafyCreate"), cids)
    }

    /// [`records_for`], of the channel `channel_id`.
    fn records_in(
        key: &ed25519_dalek::SigningKey,
        channel_id: &str,
        cids: &[&str],
    ) -> Vec<jig_pipeline::ingest_record::IngestRecord> {
        let mut out: Vec<jig_pipeline::ingest_record::IngestRecord> = Vec::new();
        for (seq, cid) in cids.iter().enumerate() {
            let prev = out
                .last()
                .map_or(jig_pipeline::ingest_record::GENESIS_PREV, |r| r.hash());
            out.push(
                jig_pipeline::ingest_record::RecordSigner {
                    channel_id: channel_id.to_string(),
                    key,
                    ingest_wall_ms: seq as u64,
                    ingest_logical: 0,
                }
                .sign(seq as u64, cid, prev)
                .unwrap(),
            );
        }
        out
    }

    /// A head at the last representable seq has no half-open end: it shows
    /// nothing, rather than a gap that wraps or a panic. One below it is an
    /// ordinary gap.
    #[test]
    fn a_head_at_the_last_seq_shows_no_gap() {
        let key = test_signing_key();
        let blocks = bundles(1);
        let records = records_for(&key, &[blocks[0].1.as_str()]);
        let did =
            jig_core::Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string();
        let mut chain = crate::chain::ChannelChain::new(&records[0].channel_id, &did, None);
        chain.accept(&records[0], None).unwrap();
        let at = |seq: u64| {
            jig_pipeline::ingest_record::RecordSigner {
                channel_id: records[0].channel_id.clone(),
                key: &key,
                ingest_wall_ms: 1,
                ingest_logical: 0,
            }
            .sign(seq, &blocks[0].1, [7; 32])
            .unwrap()
        };
        assert!(matches!(
            head_shows(&chain, &records[0].channel_id, &at(u64::MAX)),
            HeadShows::Nothing
        ));
        match head_shows(&chain, &records[0].channel_id, &at(u64::MAX - 1)) {
            HeadShows::Ahead(gap) => assert_eq!((gap.from, gap.to), (1, u64::MAX)),
            _ => panic!("expected a gap"),
        }
    }

    #[tokio::test]
    async fn a_chain_that_continues_is_delivered_and_a_gap_is_reported() {
        let key = test_signing_key();
        let blocks = bundles(4);
        let cids: Vec<&str> = blocks.iter().map(|(_, c)| c.as_str()).collect();
        let records = records_for(&key, &cids);
        // Seq 0, 1, then 3: entry 2 is never sent.
        let frames = [0, 1, 3]
            .iter()
            .map(|&i| block_frame(&records[i], &blocks[i].0))
            .collect();
        let (url, close_code) = start_scripted_server_with_key(key, frames).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let mut stream = client.subscribe_channel("#hello").await.unwrap();
        for expected in [0u64, 1, 3] {
            let got = stream.next().await.expect("delivered");
            assert_eq!(got.ingest.unwrap().seq, expected);
        }
        assert!(client.contradiction().is_none());
        assert_eq!(
            client.take_chain_gaps(),
            vec![ChainGap {
                channel_id: crate::chain::label_cid("bafyCreate"),
                from: 2,
                to: 3
            }]
        );
        assert_eq!(*close_code.lock().unwrap(), None);
    }

    /// The heads a server passes on at subscribe arrive before the first
    /// block, which starts the channel's chain: they are kept, and held to
    /// the chain once it exists. One past it is a gap to fill.
    #[tokio::test]
    async fn a_head_before_the_first_block_is_held_to_the_chain_it_starts() {
        use base64::Engine as _;
        let key = test_signing_key();
        let blocks = bundles(6);
        let cids: Vec<&str> = blocks.iter().map(|(_, c)| c.as_str()).collect();
        let records = records_for(&key, &cids);
        let head = serde_json::to_string(&Envelope::new(Frame::Head {
            channel_id: records[5].channel_id.clone(),
            record_b64: base64::engine::general_purpose::STANDARD
                .encode(records[5].cose_bytes().unwrap()),
        }))
        .unwrap();
        let frames = vec![head, block_frame(&records[0], &blocks[0].0)];
        let (url, _) = start_scripted_server_granting(key, frames, true).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let mut stream = client.subscribe_channel("#hello").await.unwrap();
        assert_eq!(stream.next().await.unwrap().ingest.unwrap().seq, 0);
        assert!(client.contradiction().is_none());
        assert_eq!(
            client.take_chain_gaps(),
            vec![ChainGap {
                channel_id: records[0].channel_id.clone(),
                from: 1,
                to: 6
            }]
        );
    }

    /// Two heads past the chain at one `seq`, with other contents, are a
    /// fork as they arrive, whether the chain had started or starts after
    /// them: no block need ever land there. Heads not signed by the
    /// channel's sequencer, whatever DID they name, are not held. The same
    /// head again is one gap, reported once.
    #[tokio::test]
    async fn two_heads_ahead_at_one_seq_are_a_fork_without_a_block() {
        use base64::Engine as _;
        let key = test_signing_key();
        let blocks = bundles(3);
        let records = records_for(&key, &[blocks[0].1.as_str(), blocks[1].1.as_str()]);
        let other = jig_pipeline::ingest_record::RecordSigner {
            channel_id: records[0].channel_id.clone(),
            key: &key,
            ingest_wall_ms: 1,
            ingest_logical: 0,
        }
        .sign(1, &blocks[2].1, records[0].hash())
        .unwrap();
        let head = |r: &jig_pipeline::ingest_record::IngestRecord| {
            serde_json::to_string(&Envelope::new(Frame::Head {
                channel_id: r.channel_id.clone(),
                record_b64: base64::engine::general_purpose::STANDARD
                    .encode(r.cose_bytes().unwrap()),
            }))
            .unwrap()
        };

        // After the chain starts, and before it.
        for frames in [
            vec![
                block_frame(&records[0], &blocks[0].0),
                head(&records[1]),
                head(&other),
            ],
            vec![
                head(&records[1]),
                head(&other),
                block_frame(&records[0], &blocks[0].0),
            ],
            // A fresh subscriber the server sends both heads, and no block.
            vec![head(&records[1]), head(&other)],
            // Heads by a key the channel is not held to fill no room first.
            {
                let mut frames: Vec<String> = (0..PENDING_HEADS as u64)
                    .map(|i| {
                        head(
                            &jig_pipeline::ingest_record::RecordSigner {
                                channel_id: records[0].channel_id.clone(),
                                key: &test_signing_key(),
                                ingest_wall_ms: 1,
                                ingest_logical: 0,
                            }
                            .sign(100 + i, &blocks[2].1, records[0].hash())
                            .unwrap(),
                        )
                    })
                    .collect();
                frames.push(head(&records[1]));
                frames.push(head(&other));
                frames
            },
            // Nor do heads that name the channel's sequencer but were signed
            // by another key.
            {
                let forger = test_signing_key();
                let mut frames: Vec<String> = (0..PENDING_HEADS as u64)
                    .map(|i| {
                        let mut forged = jig_pipeline::ingest_record::RecordSigner {
                            channel_id: records[0].channel_id.clone(),
                            key: &forger,
                            ingest_wall_ms: 1,
                            ingest_logical: 0,
                        }
                        .sign(100 + i, &blocks[2].1, records[0].hash())
                        .unwrap();
                        forged.sequencer = records[0].sequencer.clone();
                        forged.cose = base64::engine::general_purpose::STANDARD
                            .encode(jig_core::cose::sign1(&forger, &forged.payload().unwrap()));
                        head(&forged)
                    })
                    .collect();
                frames.push(head(&records[1]));
                frames.push(head(&other));
                frames
            },
        ] {
            let (url, _) = start_scripted_server_granting(key.clone(), frames, true).await;
            let client = Client::connect(&url, test_identity()).await.unwrap();
            let _stream = client.subscribe_channel("#hello").await.unwrap();
            let c = await_contradiction(&client).await;
            assert_eq!(c.code, "chain-seen-forked");
            let Some(proof) = c.proof else {
                panic!("both heads are the proof");
            };
            let crate::evidence::Proof::Chain(proof) = *proof else {
                panic!("a chain proof");
            };
            assert!(proof.verify().is_ok());
        }

        // Replays before the chain starts take no room: PENDING_HEADS + 1
        // copies of one head, then the other record, then the first block.
        let mut frames: Vec<String> = (0..=PENDING_HEADS).map(|_| head(&records[1])).collect();
        frames.push(head(&other));
        frames.push(block_frame(&records[0], &blocks[0].0));
        let (url, _) = start_scripted_server_granting(key.clone(), frames, true).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let _stream = client.subscribe_channel("#hello").await.unwrap();
        assert_eq!(await_contradiction(&client).await.code, "chain-seen-forked");

        // The same head three times: one gap.
        let frames = vec![
            block_frame(&records[0], &blocks[0].0),
            head(&records[1]),
            head(&records[1]),
            head(&records[1]),
        ];
        let (url, _) = start_scripted_server_granting(key, frames, true).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let mut stream = client.subscribe_channel("#hello").await.unwrap();
        assert_eq!(stream.next().await.unwrap().ingest.unwrap().seq, 0);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(client.take_chain_gaps().len(), 1);
        assert!(client.contradiction().is_none());
    }

    /// Gaps waiting to be taken merge per channel: a block's gap over a
    /// range a head reported already is not reported twice, and heads
    /// further ahead widen one range rather than add ranges.
    #[tokio::test]
    async fn gaps_from_heads_and_blocks_merge() {
        use base64::Engine as _;
        let key = test_signing_key();
        let blocks = bundles(5);
        let cids: Vec<&str> = blocks.iter().map(|(_, c)| c.as_str()).collect();
        let records = records_for(&key, &cids);
        let head = |r: &jig_pipeline::ingest_record::IngestRecord| {
            serde_json::to_string(&Envelope::new(Frame::Head {
                channel_id: r.channel_id.clone(),
                record_b64: base64::engine::general_purpose::STANDARD
                    .encode(r.cose_bytes().unwrap()),
            }))
            .unwrap()
        };
        let channel = records[0].channel_id.clone();
        let gap = |from, to| ChainGap {
            channel_id: channel.clone(),
            from,
            to,
        };
        let run = |frames: Vec<String>, delivered: usize| {
            let key = key.clone();
            async move {
                let (url, _) = start_scripted_server_granting(key, frames, true).await;
                let client = Client::connect(&url, test_identity()).await.unwrap();
                let mut stream = client.subscribe_channel("#hello").await.unwrap();
                for _ in 0..delivered {
                    stream.next().await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert!(client.contradiction().is_none());
                client.take_chain_gaps()
            }
        };

        // Record 1 verified, a head at 2, then the block at 3: one gap, 2..3.
        let got = run(
            vec![
                block_frame(&records[0], &blocks[0].0),
                block_frame(&records[1], &blocks[1].0),
                head(&records[2]),
                block_frame(&records[3], &blocks[3].0),
            ],
            3,
        )
        .await;
        assert_eq!(got, vec![gap(2, 3)]);

        // Record 0 verified, heads at 2, 3 and 4: one gap, 1..5.
        let got = run(
            vec![
                block_frame(&records[0], &blocks[0].0),
                head(&records[2]),
                head(&records[3]),
                head(&records[4]),
            ],
            1,
        )
        .await;
        assert_eq!(got, vec![gap(1, 5)]);
    }

    /// A head past the chain is a gap, and it is kept: a block that later
    /// lands another record at its `seq` is a fork, not that gap filled. One
    /// that lands the same record passes.
    #[tokio::test]
    async fn a_block_landing_another_record_where_a_head_is_ahead_is_a_fork() {
        use base64::Engine as _;
        let key = test_signing_key();
        let blocks = bundles(3);
        let records = records_for(&key, &[blocks[0].1.as_str(), blocks[1].1.as_str()]);
        let other = jig_pipeline::ingest_record::RecordSigner {
            channel_id: records[0].channel_id.clone(),
            key: &key,
            ingest_wall_ms: 1,
            ingest_logical: 0,
        }
        .sign(1, &blocks[2].1, records[0].hash())
        .unwrap();
        let head = |r: &jig_pipeline::ingest_record::IngestRecord| {
            serde_json::to_string(&Envelope::new(Frame::Head {
                channel_id: r.channel_id.clone(),
                record_b64: base64::engine::general_purpose::STANDARD
                    .encode(r.cose_bytes().unwrap()),
            }))
            .unwrap()
        };

        // The head's own record lands: no contradiction.
        let frames = vec![
            block_frame(&records[0], &blocks[0].0),
            head(&records[1]),
            block_frame(&records[1], &blocks[1].0),
        ];
        let (url, _) = start_scripted_server_granting(key.clone(), frames, true).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let mut stream = client.subscribe_channel("#hello").await.unwrap();
        assert_eq!(stream.next().await.unwrap().ingest.unwrap().seq, 0);
        assert_eq!(stream.next().await.unwrap().ingest.unwrap().seq, 1);
        assert!(client.contradiction().is_none());

        // Another record lands there: a fork, with the head as one half.
        let frames = vec![
            block_frame(&records[0], &blocks[0].0),
            head(&records[1]),
            block_frame(&other, &blocks[2].0),
        ];
        let (url, _) = start_scripted_server_granting(key, frames, true).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let mut stream = client.subscribe_channel("#hello").await.unwrap();
        assert_eq!(stream.next().await.unwrap().ingest.unwrap().seq, 0);
        // The contradiction ends the stream; without it, the other record
        // would be delivered and the stream left open.
        let rest = tokio::time::timeout(Duration::from_secs(5), async {
            let mut delivered = 0;
            while stream.next().await.is_some() {
                delivered += 1;
            }
            delivered
        })
        .await;
        assert_eq!(rest, Ok(0), "nothing past record 0 is delivered");
        let c = client.contradiction().expect("a fork");
        assert_eq!(c.code, "chain-seen-forked");
        assert!(c.proof.is_some(), "with both records as the proof");
    }

    /// A refused head answers no request: a submit waiting when it arrives
    /// gets its own answer, not that refusal.
    #[tokio::test]
    async fn a_refused_head_is_not_read_as_a_submits_answer() {
        let (url, _) = start_test_server(|env| async move {
            match env.frame {
                Frame::Submit { bundle_b64, .. } => vec![
                    Envelope::new(Frame::Error {
                        status: Some(429),
                        code: jig_pipeline::heads::HEADS_RATE_LIMITED.to_string(),
                        ref_cid: None,
                        message: "head frames past this connection's limit".into(),
                        retry_after_ms: Some(1000),
                    }),
                    ack(&bundle_b64),
                ],
                _ => vec![],
            }
        })
        .await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let block = text_block(&client, "hello");
        let expected = block.cid();
        assert_eq!(client.submit(block).await.unwrap(), expected);
    }

    /// A channel the server carries for its owner: its records are the
    /// owner's, and the session holds them to the owner, as the device
    /// proved it ([`ConnectOptions::carried`]). Records for it signed by the
    /// server itself (a follower forging the owner's history) break it.
    #[tokio::test]
    async fn a_carried_channel_is_held_to_its_owner_not_the_server() {
        let (follower, owner) = (test_signing_key(), test_signing_key());
        let owner_did = jig_core::Did::from_ed25519_pubkey(owner.verifying_key().as_bytes())
            .to_did_jig_string();
        let carried = || {
            HashMap::from([(
                crate::chain::label_cid("bafyCreate"),
                vec![owner_did.clone()],
            )])
        };
        let blocks = bundles(3);
        let cids: Vec<&str> = blocks.iter().map(|(_, c)| c.as_str()).collect();

        // The owner's records, through the follower: delivered, no break.
        let records = records_for(&owner, &cids[..2]);
        let frames = (0..2)
            .map(|i| block_frame(&records[i], &blocks[i].0))
            .collect();
        let (url, _) = start_scripted_server_with_key(follower.clone(), frames).await;
        let options = ConnectOptions {
            carried: carried(),
            ..ConnectOptions::default()
        };
        let client = Client::connect_with_options(&url, test_identity(), options)
            .await
            .unwrap();
        let mut stream = client.subscribe_channel("#hello").await.unwrap();
        for expected in [0u64, 1] {
            assert_eq!(stream.next().await.unwrap().ingest.unwrap().seq, expected);
        }
        assert!(client.contradiction().is_none());

        // Without the proof, the same records break the session: the
        // follower's word that another server orders the channel is not
        // taken.
        let frames = (0..2)
            .map(|i| block_frame(&records[i], &blocks[i].0))
            .collect();
        let (url, _) = start_scripted_server_with_key(follower.clone(), frames).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        let _stream = client.subscribe_channel("#hello").await.unwrap();
        assert_eq!(await_contradiction(&client).await.code, "chain-unsigned");

        // The follower signing the carried channel's history itself.
        let forged = records_for(&follower, &cids);
        let frames = (0..3)
            .map(|i| block_frame(&forged[i], &blocks[i].0))
            .collect();
        let (url, _) = start_scripted_server_with_key(follower, frames).await;
        let options = ConnectOptions {
            carried: carried(),
            ..ConnectOptions::default()
        };
        let client = Client::connect_with_options(&url, test_identity(), options)
            .await
            .unwrap();
        let _stream = client.subscribe_channel("#hello").await.unwrap();
        assert_eq!(await_contradiction(&client).await.code, "chain-unsigned");
    }

    /// A carried channel's owner signing two records at one `seq`: the
    /// owner's fork, not the server's. Only that channel stops: its stream
    /// ends marked so, the hook gets the owner's records, its later blocks
    /// are dropped, and subscribing to it again is refused. The connection
    /// stays up, and the server's own channel still delivers.
    #[tokio::test]
    async fn an_owner_fork_in_a_carried_channel_stops_that_channel_only() {
        let (follower, owner) = (test_signing_key(), test_signing_key());
        let owner_did = jig_core::Did::from_ed25519_pubkey(owner.verifying_key().as_bytes())
            .to_did_jig_string();
        let carried_id = crate::chain::label_cid("bafyCreate");
        let own_id = crate::chain::label_cid("bafyOwn");
        let blocks = bundles(6);
        let cid = |i: usize| blocks[i].1.as_str();
        let records = records_in(&owner, &carried_id, &[cid(0), cid(1), cid(5)]);
        let fork = records_in(&owner, &carried_id, &[cid(0), cid(2)]);
        let own = records_in(&follower, &own_id, &[cid(3), cid(4)]);
        let frames = vec![
            block_frame(&records[0], &blocks[0].0),
            block_frame(&records[1], &blocks[1].0),
            block_frame(&fork[1], &blocks[2].0),
            block_frame(&own[0], &blocks[3].0),
            // After the stop: dropped.
            block_frame(&records[2], &blocks[5].0),
            block_frame(&own[1], &blocks[4].0),
        ];
        let (url, close_code, _) = start_scripted_server_after(follower, frames, false, 2).await;
        let forks: Arc<StdMutex<Vec<ChannelFork>>> = Arc::default();
        let forks_by_hook = forks.clone();
        let options = ConnectOptions {
            carried: HashMap::from([(carried_id.clone(), vec![owner_did.clone()])]),
            on_channel_fork: Some(Arc::new(move |f: &ChannelFork| {
                forks_by_hook.lock().unwrap().push(f.clone());
            })),
            on_contradiction: Some(Arc::new(|c: &Contradiction| {
                panic!("the server is not contradicted: {}", c.reason)
            })),
            ..ConnectOptions::default()
        };
        let client = Client::connect_with_options(&url, test_identity(), options)
            .await
            .unwrap();
        let mut carried = client.subscribe_channel(&carried_id).await.unwrap();
        let mut others = client.subscribe_channel("#own").await.unwrap();

        // Every subscription sees what the reader passes on: the carried
        // channel up to the fork, then the server's own channel.
        let mut seen = Vec::new();
        while let Ok(Some(d)) = tokio::time::timeout(Duration::from_secs(2), others.next()).await {
            let r = d.ingest.unwrap();
            seen.push((r.channel_id, r.seq));
            if seen.len() == 4 {
                break;
            }
        }
        assert_eq!(
            seen,
            vec![
                (carried_id.clone(), 0),
                (carried_id.clone(), 1),
                (own_id.clone(), 0),
                (own_id.clone(), 1),
            ]
        );
        // The carried stream ends after what it got, marked stopped.
        let mut got = 0;
        while let Ok(Some(_)) = tokio::time::timeout(Duration::from_secs(2), carried.next()).await {
            got += 1;
        }
        assert_eq!(got, 2);
        assert!(carried.channel_stopped());
        assert!(!others.channel_stopped());

        let forks = forks.lock().unwrap().clone();
        assert_eq!(forks.len(), 1);
        assert_eq!(forks[0].channel_id, carried_id);
        let crate::evidence::Proof::Chain(proof) = forks[0].proof.as_ref() else {
            panic!("a chain proof: {:?}", forks[0].proof);
        };
        assert_eq!(proof.sequencer, owner_did);
        assert!(proof.verify().is_ok());

        assert!(client.contradiction().is_none());
        assert_eq!(*close_code.lock().unwrap(), None);
        assert!(client.stopped_channels().contains(&carried_id));
        assert!(matches!(
            client.subscribe_channel(&carried_id).await,
            Err(ClientError::ChannelStopped(id)) if id == carried_id
        ));
    }

    /// A carried channel is held to its owner's own identity: the DID that
    /// signed the offer and the ones its identity key links lead from. A key
    /// the owner linked to the carrier is not on that path, so when the
    /// carrier signs two records at one `seq` of the channel (as it would
    /// after the owner moved the channel to it), that is the carrier's
    /// contradiction: the connection is cut, and the channel is not stopped
    /// nor anything kept against the owner.
    #[tokio::test]
    async fn a_carrier_fork_in_a_carried_channel_is_the_carriers_even_with_a_key_the_owner_linked_to_it()
     {
        use base64::Engine as _;
        use jig_core::key_link::{Audience, SignedKeyLink};
        let (carrier, owner_before, owner) =
            (test_signing_key(), test_signing_key(), test_signing_key());
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let link = |a, b| {
            base64::engine::general_purpose::STANDARD.encode(
                SignedKeyLink::sign(a, b, Audience::Public, 1)
                    .unwrap()
                    .envelope(),
            )
        };
        // The owner's identity moved once, and the owner also linked a key
        // to the carrier. Only the first is on the path to the owner.
        let links = [link(&owner_before, &owner), link(&owner, &carrier)];
        let signers = crate::pins::dids_along(&links, &did(&owner));
        assert_eq!(signers, vec![did(&owner_before), did(&owner)]);

        let carried_id = crate::chain::label_cid("bafyCreate");
        let blocks = bundles(3);
        let cid = |i: usize| blocks[i].1.as_str();
        let records = records_in(&carrier, &carried_id, &[cid(0), cid(1)]);
        let fork = records_in(&carrier, &carried_id, &[cid(0), cid(2)]);
        let frames = vec![
            block_frame(&records[0], &blocks[0].0),
            block_frame(&records[1], &blocks[1].0),
            block_frame(&fork[1], &blocks[2].0),
        ];
        let (url, close_code, closed) =
            start_scripted_server_after(carrier.clone(), frames, false, 1).await;
        let forks: Arc<StdMutex<Vec<ChannelFork>>> = Arc::default();
        let forks_by_hook = forks.clone();
        let options = ConnectOptions {
            carried: HashMap::from([(carried_id.clone(), signers)]),
            on_channel_fork: Some(Arc::new(move |f: &ChannelFork| {
                forks_by_hook.lock().unwrap().push(f.clone());
            })),
            ..ConnectOptions::default()
        };
        let client = Client::connect_with_options(&url, test_identity(), options)
            .await
            .unwrap();
        let _stream = client.subscribe_channel(&carried_id).await.unwrap();

        // The carrier's records for the owner's channel: the session's
        // contradiction, which is the carrier's.
        assert_eq!(await_contradiction(&client).await.code, "chain-unsigned");
        // The connection is cut: wait for the peer to have read the close.
        tokio::time::timeout(Duration::from_secs(5), closed.notified())
            .await
            .expect("the peer reads the client's close");
        assert_eq!(
            *close_code.lock().unwrap(),
            Some(jig_pipeline::handshake::close::CONTRADICTION),
            "the connection is cut"
        );
        assert!(
            forks.lock().unwrap().is_empty(),
            "nothing is kept against the owner"
        );
        assert!(!client.stopped_channels().contains(&carried_id));
    }

    /// The owner's fork stops a carried channel only at positions the owner
    /// sequenced. Two heads the owner signed at one `seq` ahead of the
    /// chain, or before the session holds any block of the channel, stop
    /// the channel while the owner orders it; once the channel moved to the
    /// carrier (JEP-0005 rule 11a) before that `seq`, the same two heads are
    /// the owner's records past the move: dropped, with no stop, nothing
    /// kept against the owner and nothing against the carrier, and the
    /// carrier's records still read.
    #[tokio::test]
    async fn an_owner_fork_past_a_move_away_from_the_owner_is_dropped() {
        use base64::Engine as _;
        let (carrier, owner) = (test_signing_key(), test_signing_key());
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let carried_id = crate::chain::label_cid("bafyCreate");
        let blocks = bundles(7);
        let cid = |i: usize| blocks[i].1.as_str();
        // The owner's two histories, which part at record 5.
        let ours = records_in(
            &owner,
            &carried_id,
            &[cid(0), cid(1), cid(2), cid(3), cid(4), cid(5)],
        );
        let other = records_in(
            &owner,
            &carried_id,
            &[cid(0), cid(1), cid(2), cid(3), cid(4), cid(6)],
        );
        // The carrier's records from 2 on, after the owner's 0 and 1.
        let carriers: Vec<_> = (2..4u64)
            .scan(ours[1].hash(), |prev, seq| {
                let r = jig_pipeline::ingest_record::RecordSigner {
                    channel_id: carried_id.clone(),
                    key: &carrier,
                    ingest_wall_ms: seq,
                    ingest_logical: 0,
                }
                .sign(seq, cid(seq as usize), *prev)
                .unwrap();
                *prev = r.hash();
                Some(r)
            })
            .collect();
        let head = |r: &jig_pipeline::ingest_record::IngestRecord| {
            serde_json::to_string(&Envelope::new(Frame::Head {
                channel_id: r.channel_id.clone(),
                record_b64: base64::engine::general_purpose::STANDARD
                    .encode(r.cose_bytes().unwrap()),
            }))
            .unwrap()
        };

        for (chain_first, moved) in [(true, false), (true, true), (false, false), (false, true)] {
            let case = format!("chain_first={chain_first} moved={moved}");
            let (second, third) = if moved {
                (&carriers[0], &carriers[1])
            } else {
                (&ours[2], &ours[3])
            };
            let heads = [head(&ours[5]), head(&other[5])];
            let frames: Vec<String> = if chain_first {
                // A chain, then the two heads ahead of it.
                [
                    block_frame(&ours[0], &blocks[0].0),
                    block_frame(&ours[1], &blocks[1].0),
                    block_frame(second, &blocks[2].0),
                ]
                .into_iter()
                .chain(heads)
                .chain([block_frame(third, &blocks[3].0)])
                .collect()
            } else {
                // The two heads before any block of the channel.
                heads
                    .into_iter()
                    .chain([
                        block_frame(second, &blocks[2].0),
                        block_frame(third, &blocks[3].0),
                    ])
                    .collect()
            };
            let (url, close_code, _) =
                start_scripted_server_after(carrier.clone(), frames, true, 1).await;
            let forks: Arc<StdMutex<Vec<ChannelFork>>> = Arc::default();
            let forks_by_hook = forks.clone();
            let moves = if moved {
                HashMap::from([(
                    carried_id.clone(),
                    vec![crate::chain::HeadMove {
                        seq: 2,
                        sequencer: did(&carrier),
                    }],
                )])
            } else {
                HashMap::new()
            };
            let options = ConnectOptions {
                carried: HashMap::from([(carried_id.clone(), vec![did(&owner)])]),
                moves,
                on_channel_fork: Some(Arc::new(move |f: &ChannelFork| {
                    forks_by_hook.lock().unwrap().push(f.clone());
                })),
                ..ConnectOptions::default()
            };
            let client = Client::connect_with_options(&url, test_identity(), options)
                .await
                .unwrap();
            let mut stream = client.subscribe_channel(&carried_id).await.unwrap();
            let mut got = Vec::new();
            while let Ok(Some(d)) =
                tokio::time::timeout(Duration::from_secs(2), stream.next()).await
            {
                got.push(d.ingest.unwrap().seq);
            }
            assert!(client.contradiction().is_none(), "{case}");
            assert_eq!(*close_code.lock().unwrap(), None, "{case}");
            let forks = forks.lock().unwrap().clone();
            if moved {
                let read = if chain_first {
                    vec![0, 1, 2, 3]
                } else {
                    vec![2, 3]
                };
                assert_eq!(got, read, "{case}: the carrier's records still read");
                assert!(
                    forks.is_empty(),
                    "{case}: nothing is kept against the owner"
                );
                let gaps = client.take_chain_gaps();
                assert!(
                    !gaps.iter().any(|g| g.from <= 5 && 5 < g.to),
                    "{case}: the owner's heads past the move leave no gap to fill: {gaps:?}"
                );
                assert!(!stream.channel_stopped(), "{case}");
                assert!(!client.stopped_channels().contains(&carried_id), "{case}");
            } else {
                let read = if chain_first { vec![0, 1, 2] } else { vec![] };
                assert_eq!(got, read, "{case}");
                assert_eq!(forks.len(), 1, "{case}");
                assert!(stream.channel_stopped(), "{case}");
                assert!(client.stopped_channels().contains(&carried_id), "{case}");
            }
        }
    }

    /// Records of a carried channel the owner signed, delivered past a move
    /// of the channel to the carrier (JEP-0005 rule 11a): two of them at one
    /// `seq` are not the channel's, and are dropped with their blocks, with
    /// no stop, nothing kept against the owner and nothing against the
    /// carrier, whether the session held the chain first or not. One that
    /// names the owner but does not verify stays the carrier's contradiction.
    #[tokio::test]
    async fn an_owner_record_delivered_past_a_move_is_dropped() {
        let (carrier, owner) = (test_signing_key(), test_signing_key());
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let carried_id = crate::chain::label_cid("bafyCreate");
        let blocks = bundles(6);
        let cid = |i: usize| blocks[i].1.as_str();
        let ours = records_in(&owner, &carried_id, &[cid(0), cid(1), cid(4)]);
        let other = records_in(&owner, &carried_id, &[cid(0), cid(1), cid(5)]);
        let carriers: Vec<_> = (2..4u64)
            .scan(ours[1].hash(), |prev, seq| {
                let r = jig_pipeline::ingest_record::RecordSigner {
                    channel_id: carried_id.clone(),
                    key: &carrier,
                    ingest_wall_ms: seq,
                    ingest_logical: 0,
                }
                .sign(seq, cid(seq as usize), *prev)
                .unwrap();
                *prev = r.hash();
                Some(r)
            })
            .collect();
        let options = || ConnectOptions {
            carried: HashMap::from([(carried_id.clone(), vec![did(&owner)])]),
            moves: HashMap::from([(
                carried_id.clone(),
                vec![crate::chain::HeadMove {
                    seq: 2,
                    sequencer: did(&carrier),
                }],
            )]),
            ..ConnectOptions::default()
        };

        for chain_first in [true, false] {
            let case = format!("chain_first={chain_first}");
            let mut frames = Vec::new();
            if chain_first {
                frames.push(block_frame(&ours[0], &blocks[0].0));
                frames.push(block_frame(&ours[1], &blocks[1].0));
            }
            frames.push(block_frame(&carriers[0], &blocks[2].0));
            // The owner's two records 2, past the move to the carrier.
            frames.push(block_frame(&ours[2], &blocks[4].0));
            frames.push(block_frame(&other[2], &blocks[5].0));
            frames.push(block_frame(&carriers[1], &blocks[3].0));
            let (url, close_code, _) =
                start_scripted_server_after(carrier.clone(), frames, false, 1).await;
            let forks: Arc<StdMutex<Vec<ChannelFork>>> = Arc::default();
            let forks_by_hook = forks.clone();
            let options = ConnectOptions {
                on_channel_fork: Some(Arc::new(move |f: &ChannelFork| {
                    forks_by_hook.lock().unwrap().push(f.clone());
                })),
                ..options()
            };
            let client = Client::connect_with_options(&url, test_identity(), options)
                .await
                .unwrap();
            let mut stream = client.subscribe_channel(&carried_id).await.unwrap();
            let mut got = Vec::new();
            while let Ok(Some(d)) =
                tokio::time::timeout(Duration::from_secs(2), stream.next()).await
            {
                let r = d.ingest.unwrap();
                got.push((r.seq, r.sequencer));
            }
            let read: Vec<_> = if chain_first {
                vec![0, 1, 2, 3]
            } else {
                vec![2, 3]
            };
            assert_eq!(
                got.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
                read,
                "{case}"
            );
            assert!(
                got.iter()
                    .filter(|(seq, _)| *seq >= 2)
                    .all(|(_, signer)| *signer == did(&carrier)),
                "{case}: only the carrier's records past the move"
            );
            assert!(client.contradiction().is_none(), "{case}");
            assert_eq!(*close_code.lock().unwrap(), None, "{case}");
            assert!(forks.lock().unwrap().is_empty(), "{case}");
            assert!(!stream.channel_stopped(), "{case}");
            assert!(!client.stopped_channels().contains(&carried_id), "{case}");
        }

        // A record naming the owner past the move that does not verify.
        let mut forged = ours[2].clone();
        forged.ingest_wall_ms += 1;
        let frames = vec![
            block_frame(&carriers[0], &blocks[2].0),
            block_frame(&forged, &blocks[4].0),
        ];
        let (url, _, _) = start_scripted_server_after(carrier.clone(), frames, false, 1).await;
        let client = Client::connect_with_options(&url, test_identity(), options())
            .await
            .unwrap();
        let _stream = client.subscribe_channel(&carried_id).await.unwrap();
        assert_eq!(await_contradiction(&client).await.code, "chain-superseded");
    }

    /// A channel stopped on this device before the connection: its blocks
    /// are dropped and subscribing to it is refused, from any server.
    #[tokio::test]
    async fn a_channel_stopped_on_this_device_is_not_read() {
        let key = test_signing_key();
        let stopped_id = crate::chain::label_cid("bafyCreate");
        let own_id = crate::chain::label_cid("bafyOwn");
        let blocks = bundles(2);
        let stopped = records_in(&key, &stopped_id, &[&blocks[0].1]);
        let own = records_in(&key, &own_id, &[&blocks[1].1]);
        let frames = vec![
            block_frame(&stopped[0], &blocks[0].0),
            block_frame(&own[0], &blocks[1].0),
        ];
        let (url, _, _) = start_scripted_server_after(key, frames, false, 1).await;
        let options = ConnectOptions {
            stopped: HashSet::from([stopped_id.clone()]),
            ..ConnectOptions::default()
        };
        let client = Client::connect_with_options(&url, test_identity(), options)
            .await
            .unwrap();
        assert!(matches!(
            client.subscribe_channel(&stopped_id).await,
            Err(ClientError::ChannelStopped(_))
        ));
        let mut stream = client.subscribe_channel("#own").await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.ingest.unwrap().channel_id, own_id);
        assert!(client.contradiction().is_none());
    }

    #[tokio::test]
    async fn a_forked_chain_is_a_contradiction() {
        let key = test_signing_key();
        let blocks = bundles(3);
        let records = records_for(&key, &[&blocks[0].1, &blocks[1].1]);
        // The same key signs another entry 1, then an entry 2 after it.
        let fork = records_for(&key, &[&blocks[0].1, &blocks[2].1]);
        let frames = vec![
            block_frame(&records[0], &blocks[0].0),
            block_frame(&records[1], &blocks[1].0),
            block_frame(&fork[1], &blocks[2].0),
        ];
        let (url, close_code) = start_scripted_server_with_key(key, frames).await;
        let seen: Arc<StdMutex<Vec<Contradiction>>> = Arc::default();
        let seen_by_hook = seen.clone();
        let client = Client::connect_with_options(
            &url,
            test_identity(),
            ConnectOptions {
                on_contradiction: Some(Arc::new(move |c: &Contradiction| {
                    seen_by_hook.lock().unwrap().push(c.clone());
                })),
                ..ConnectOptions::default()
            },
        )
        .await
        .unwrap();
        let contradiction = await_contradiction(&client).await;
        assert!(
            contradiction.reason.contains("history broke"),
            "{}",
            contradiction.reason
        );
        assert_eq!(contradiction.code, "chain-rewritten");
        assert_eq!(
            *seen.lock().unwrap(),
            std::slice::from_ref(&contradiction),
            "the hook ran once"
        );

        // What the hook was handed holds offline, against the welcome's key.
        let server_did = client.welcome().unwrap().server_did.clone();
        let bundle = crate::evidence::Bundle {
            format: crate::evidence::BUNDLE_FORMAT.to_string(),
            class: 3,
            code: contradiction.code.to_string(),
            reason: contradiction.reason.clone(),
            server: url.clone(),
            server_did,
            observed_at_ms: 0,
            welcome: contradiction.welcome.clone(),
            items: contradiction.evidence.clone(),
            proof: contradiction.proof.clone().map(|p| *p),
            key_links: Vec::new(),
            channel_id: None,
        };
        let checked = crate::evidence::verify(&bundle).unwrap();
        assert!(
            checked
                .proven
                .as_deref()
                .is_some_and(|p| p.contains("record 1")),
            "{checked:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            *close_code.lock().unwrap(),
            Some(jig_pipeline::handshake::close::CONTRADICTION)
        );
    }

    #[tokio::test]
    async fn a_record_for_another_block_or_from_another_key_is_a_contradiction() {
        let key = test_signing_key();
        let blocks = bundles(2);
        let records = records_for(&key, &[&blocks[0].1]);
        // Record 0 delivered with block 1's bundle.
        let (url, _) =
            start_scripted_server_with_key(key, vec![block_frame(&records[0], &blocks[1].0)]).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        assert!(await_contradiction(&client).await.reason.contains("block"));

        let stranger = records_for(&test_signing_key(), &[&blocks[0].1]);
        let (url, _) = start_scripted_server(vec![block_frame(&stranger[0], &blocks[0].0)]).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        assert!(
            await_contradiction(&client)
                .await
                .reason
                .contains("sequencer")
        );
    }

    #[tokio::test]
    async fn a_frame_that_does_not_parse_is_not_a_contradiction() {
        let (url, close_code) = start_scripted_server(vec!["{not json".to_string()]).await;
        let client = Client::connect(&url, test_identity()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(client.contradiction().is_none());
        assert_eq!(*close_code.lock().unwrap(), None);
    }

    #[tokio::test]
    async fn refusing_an_advertised_kind_is_a_contradiction() {
        let (url, _) = start_test_server(|env| async move {
            match env.frame {
                Frame::Submit { .. } => vec![Envelope::new(Frame::Error {
                    status: Some(403),
                    code: "DISALLOWED_BLOCK_KIND".to_string(),
                    ref_cid: None,
                    message: "kind not in allow list: text-render".to_string(),
                    retry_after_ms: None,
                })],
                _ => vec![],
            }
        })
        .await;
        let id = test_identity();
        let hlc = jig_core::HlcTimestamp::now_wall(id.did().clone());
        let block = crate::blocks::build_text_render(&id, "#hello", "hi", hlc);
        let client = Client::connect(&url, id).await.unwrap();
        match client.submit(block).await {
            Err(ClientError::Contradiction(c)) => assert!(c.reason.contains("text-render")),
            other => panic!("expected a contradiction, got {other:?}"),
        }
        assert!(client.contradiction().is_some());
    }
}
