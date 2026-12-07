//! The channel contract between two servers (JEP-0005 rules 7-11 and 17):
//! offers, answers and ends, over the peer connection both servers proved
//! their DIDs on ([`crate::v0_0_2_peer`]).
//!
//! On the owner's side, the channel's blocks drive it:
//! - a `channel-share` this server sequences becomes a signed offer to the
//!   server it names, if that server is a configured peer. If it is not, the
//!   share is refused in the channel's log (`NOT_A_PEER`), and nothing is sent;
//! - the answer is recorded in the log as a `contract-accept` or a
//!   `contract-refuse`, carrying the signed messages;
//! - a `channel-unshare` ends the live share with the server it names, and
//!   withdraws an offer not yet answered.
//!
//! On the offered side, an offer this server cannot honour is refused:
//! - `NOT_A_PEER`: the owner is not a configured peer;
//! - `UNSUPPORTED_SUITE`: the channel's suite is not one this server carries.
//!   There is no fallback (rule 9);
//! - `SUFFIX_CONFLICT`: the owner attests a suffix this server attests too,
//!   under a different authority (JEP-0004 rule 7). Each side lists the
//!   suffixes it attests, each with its authority, so one suffix under one
//!   authority is no conflict;
//! - `POLICY_REFUSED`: the offer's creation block is not the channel's, or
//!   names another sequencer.
//!
//! Any other offer is accepted, or held for the operator
//! (`jig-server contracts accept` or `refuse`, [`operate`]), as the peer's
//! `offers` setting says. Either side may end a live share: the owner on a
//! `channel-unshare`, and the operator of either side with
//! `jig-server contracts end`. An end is sent once the other side is
//! connected, so it is not lost to a connection that is down.
//!
//! Each frame carries one signed message from [`jig_core::contract`]. A frame
//! that does not parse, or that is signed by a server other than the
//! connection's proven peer, closes the connection: that peer is not speaking
//! the contract.
//!
//! A live share carries the owner's stream to the follower
//! ([`crate::v0_0_2_stream`], rules 12-14), on the same connection. The
//! follower's relayed writes (rule 15) come in a later slice.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::Context as _;
use base64::Engine as _;
use cid::Cid;
use jig_config::v0_0_2_server::{FederationPeer, FederationSection, OfferPolicy};
use jig_core::block_kind::BlockKind;
use jig_core::contract::{
    AttestedSuffix, ContractAccept, ContractEnd, ContractOffer, ContractRefuse, Grant, ManifestRef,
    OwnerKeyLinks, RefuseCode,
};
use jig_core::did::Did;
use jig_core::{Author, BlockBundle, BlockManifest};
use jig_pipeline::contracts::{self, OfferState, Side, StoredOffer};
use jig_pipeline::ingest::{IngestContext, IngestSource, ingest};
use jig_pipeline::persist::{SqliteStore, StoredBlock, StoredChannel};

use crate::v0_0_2::AppState;
use crate::v0_0_2_peer::{CloseReason, PeerFrames, PeerRegistry, PeerSender};
use crate::v0_0_2_relay::Relay;
use crate::v0_0_2_stream::Stream;

/// The owner's offer: one signed `contract-offer`.
pub const OFFER_FRAME: &str = "contract-offer";
/// The offered server's answer: one signed `contract-accept` or
/// `contract-refuse`.
pub const ANSWER_FRAME: &str = "contract-answer";
/// Either side's end of a share, or the owner's withdrawal of an offer not
/// yet answered: one signed `contract-end`.
pub const END_FRAME: &str = "contract-end";
/// The owner's key-link chain for the offer it sends next (JEP-0005 rule 7,
/// D37): one [`OwnerKeyLinks`], from the DID the channel's creation block
/// names to the offer's signer. Sent just before the `contract-offer` it is
/// for, on the same connection, and only when the two DIDs differ. A server
/// that does not know the frame ignores it and judges the offer as before.
pub const KEY_LINKS_FRAME: &str = "owner-key-links";

/// The most key-link chains the offered side holds, per sending peer, for
/// offers that have not arrived yet. Each is sent just before its offer, so a
/// few suffice; past this many, that peer's held ones are dropped and its
/// offers judged without.
const MAX_PENDING_KEY_LINKS: usize = 64;

/// The most key-link chains held across every peer. A contract frame may come
/// from a DID that is not a configured peer, so the per-peer bound alone would
/// grow with the DIDs a sender mints. When full, an incoming chain is dropped,
/// never another peer's: its offer is judged without it, and the owner's
/// resend tries again.
const MAX_PENDING_KEY_LINKS_TOTAL: usize = 1024;

/// How long a chain is held for its offer. The owner sends it just before the
/// offer, on the same connection, so a chain this old is not coming to use.
const PENDING_KEY_LINKS_TTL: Duration = Duration::from_secs(60);

/// Key-link chains held for offers to come, by the sending peer's DID and the
/// `offer_id` each is for, with when each arrived.
type PendingKeyLinks = HashMap<(String, [u8; 32]), (tokio::time::Instant, Vec<Vec<u8>>)>;

/// Most unconfigured peers whose dropped frames are logged, once each.
const MAX_DELISTED_LOGGED: usize = 256;

/// How often the owner sends its unanswered offers again. A send fails while
/// there is no connection to the peer, so an offer made then goes out
/// within this long of the connection coming up. Answering is idempotent: an
/// offer sent twice is answered with the same message.
pub const RESEND_EVERY: Duration = Duration::from_secs(30);

/// How often the running server acts on its operator's decisions
/// ([`operate`]) and sends the ends still waiting for a connection.
pub const DECIDE_EVERY: Duration = Duration::from_secs(5);

/// Re-offers still to make, each as (channel id, `sequencer-set` CID).
type DueReoffers = std::collections::BTreeSet<(String, String)>;

/// One server's side of every contract it takes part in.
#[derive(Clone)]
pub struct Contracts {
    ctx: Arc<IngestContext>,
    federation: Arc<FederationSection>,
    manifest: Arc<RwLock<Option<jig_pipeline::handshake::ManifestRef>>>,
    peers: Arc<PeerRegistry>,
    stream: Stream,
    /// The same [`Relay`] as `AppState::relay`, once [`handle`] has set it:
    /// one table of requests waiting on owners.
    relay: Arc<Relay>,
    /// `AppState::heads`, which [`handle`] sets.
    heads: Arc<std::sync::OnceLock<Arc<crate::v0_0_2_heads::Heads>>>,
    /// This server's own key links, oldest first, as its welcome serves them
    /// (JEP-0012): what it sends beside an offer for a channel created under
    /// an earlier DID of its own.
    key_chain: Arc<Vec<Vec<u8>>>,
    /// Key-link chains peers sent for offers still to come, by peer and
    /// `offer_id`.
    pending_key_links: Arc<std::sync::Mutex<PendingKeyLinks>>,
    /// Channels this server took over whose re-offers are not all made yet,
    /// each with its `sequencer-set`: `None` until the decider's first tick
    /// fills it from the channels' moves, so a restart resumes them.
    reoffers: Arc<std::sync::Mutex<Option<DueReoffers>>>,
    /// The first peer registration [`Self::replay_moves`] has not seen.
    seen_registrations: Arc<std::sync::atomic::AtomicU64>,
    /// Peers whose stream or relay frames were dropped because they are no
    /// longer configured, each logged once.
    delisted: Arc<Mutex<HashSet<String>>>,
}

/// Run the contract on `state`'s server:
/// - register its peer-frame handler;
/// - watch for share blocks;
/// - resend unanswered offers every [`RESEND_EVERY`];
/// - act on the operator's decisions every [`DECIDE_EVERY`];
/// - ask each followed channel's owner for its new records every
///   [`crate::v0_0_2_stream::PULL_EVERY`];
/// - send again, every [`crate::v0_0_2_heads::FORWARD_EVERY`], the forks a
///   peer could not take when they were found.
///
/// Call once, at boot.
pub fn start(state: &AppState) -> Contracts {
    let contracts = handle(state);
    let resender = contracts.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(RESEND_EVERY);
        loop {
            tick.tick().await;
            resender.resend_offers();
        }
    });
    let decider = contracts.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(DECIDE_EVERY);
        loop {
            tick.tick().await;
            decider.act_on_decisions().await;
        }
    });
    let puller = contracts.stream.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(crate::v0_0_2_stream::PULL_EVERY);
        loop {
            tick.tick().await;
            puller.pull_all();
        }
    });
    if let Some(heads) = contracts.heads.get().cloned() {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(crate::v0_0_2_heads::FORWARD_EVERY);
            loop {
                tick.tick().await;
                heads.retry_pending();
            }
        });
    }
    contracts
}

/// Register the peer-frame handler, watch for share blocks and stream the
/// blocks of shared channels, with no timers: what [`start`] runs, less the
/// resending, the decisions and the pulls.
fn handle(state: &AppState) -> Contracts {
    let contracts = Contracts::new(state);
    // Head gossip (JEP-0002 rule 10) rides the same peer connections, and a
    // follower fetches up to a head with the contract's stream.
    let heads = Arc::new(crate::v0_0_2_heads::Heads::new(
        state.ingest_ctx.clone(),
        contracts.federation.clone(),
        state.peers.clone(),
    ));
    heads.set_stream(contracts.stream.clone());
    let passes_on = Arc::downgrade(&heads);
    contracts.stream.on_fork(Box::new(move |channel_id| {
        if let Some(heads) = passes_on.upgrade() {
            heads.forward_evidence(channel_id);
        }
    }));
    if state.heads.set(heads).is_err() {
        tracing::warn!("head gossip was already set up");
    }
    repair_relayed_copies(&state.ingest_ctx.store);
    if !state.set_peer_frames(Arc::new(contracts.clone())) {
        tracing::warn!("a peer-frame handler was already registered; contract frames go to it");
    }
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    state.ingest_ctx.fanout.watch_kinds(
        &[
            BlockKind::ChannelShare,
            BlockKind::ChannelUnshare,
            BlockKind::SequencerSet,
        ],
        tx,
    );
    let watcher = contracts.clone();
    tokio::spawn(async move {
        while let Some((block, _receipt)) = rx.recv().await {
            if let Err(e) = watcher.on_share_block(&block).await {
                tracing::warn!(block = %block.cid, "share not acted on: {e:#}");
            }
        }
    });
    contracts.stream.run();
    if state.relay.set(contracts.relay.clone()).is_err() {
        tracing::warn!("a relay was already set; relayed writes go through it");
    }
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    state.ingest_ctx.fanout.watch_all(tx);
    let streamer = contracts.stream.clone();
    tokio::spawn(async move {
        while let Some((block, _receipt)) = rx.recv().await {
            if let Err(e) = streamer.on_block(&block) {
                tracing::warn!(block = %block.cid, "block not streamed: {e:#}");
            }
        }
    });
    contracts
}

/// Set aside this server's relayed copy of `channel_id`, if it holds one,
/// now that it follows the channel's owner for it: the owner's stream lands
/// the channel under its own id, from its first block, in the owner's order.
/// The copy is kept, whole ([`SqliteStore::quarantine_relayed_copy`]).
fn quarantine_relayed_copy(store: &SqliteStore, channel_id: &str) {
    match store.quarantine_relayed_copy(channel_id) {
        Ok(Some(copy)) => tracing::warn!(
            channel_id,
            copy_id = copy.copy_id,
            slug = copy.slug,
            own_blocks = copy.own_blocks,
            "set aside the federation relay's copy of a channel this server now follows; \
             blocks this server's users posted in it stay in the copy"
        ),
        Ok(None) => {}
        Err(e) => tracing::warn!(
            channel_id,
            "the relayed copy of a followed channel was not set aside: {e:#}"
        ),
    }
}

/// At boot: a server that accepted a share while it held the relay's copy of
/// the channel (before this was handled) sequences a copy of a channel it
/// follows, and its stream refuses the owner's every record. Set each such
/// copy aside, so the stream lands the channel. Report the copies left: the
/// relay keeps one of each open channel of a peer, until it is shared.
fn repair_relayed_copies(store: &SqliteStore) {
    let copies = match store.relayed_copies() {
        Ok(copies) => copies,
        Err(e) => {
            tracing::warn!("listing the federation relay's copies: {e:#}");
            return;
        }
    };
    let mut followed = 0;
    for channel_id in &copies {
        if store.is_followed(channel_id).unwrap_or(false) {
            followed += 1;
            quarantine_relayed_copy(store, channel_id);
        }
    }
    if followed > 0 {
        tracing::warn!(
            followed,
            "set aside relayed copies of channels this server follows"
        );
    }
    if copies.len() > followed {
        tracing::info!(
            copies = copies.len() - followed,
            "channels held as federation relay copies; sharing one sets its copy aside"
        );
    }
}

impl Contracts {
    pub fn new(state: &AppState) -> Self {
        let federation = Arc::new(state.config.federation.clone());
        let relay = state.relay.get().cloned().unwrap_or_else(|| {
            Arc::new(Relay::new(
                state.ingest_ctx.clone(),
                federation.clone(),
                state.peers.clone(),
            ))
        });
        Self {
            ctx: state.ingest_ctx.clone(),
            federation: federation.clone(),
            manifest: state.manifest.clone(),
            peers: state.peers.clone(),
            stream: Stream::new(
                state.ingest_ctx.clone(),
                federation.clone(),
                state.peers.clone(),
                relay.quotas(),
            ),
            relay,
            heads: state.heads.clone(),
            delisted: Arc::new(Mutex::new(HashSet::new())),
            key_chain: Arc::new(
                state
                    .prior_key_links
                    .iter()
                    .chain(&state.key_link)
                    .cloned()
                    .collect(),
            ),
            pending_key_links: Arc::default(),
            reoffers: Arc::default(),
            seen_registrations: Arc::default(),
        }
    }

    fn me(&self) -> String {
        self.ctx.server_did.to_did_jig_string()
    }

    fn store(&self) -> &SqliteStore {
        &self.ctx.store
    }

    /// The configured peer whose DID is `did`.
    fn peer(&self, did: &str) -> Option<&FederationPeer> {
        crate::v0_0_2_federation::configured_peer(&self.federation, did)
    }

    /// This server's current `server-manifest`, as contract messages cite it.
    fn manifest_ref(&self) -> anyhow::Result<ManifestRef> {
        let current = self
            .manifest
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .context("this server has published no server-manifest yet")?;
        Ok(ManifestRef {
            cid: current.cid.parse().context("the server-manifest's CID")?,
            seq: current.seq,
        })
    }

    /// The suffixes this server attests, as its contract messages list them:
    /// its `[[federation.attested_suffixes]]`, each `dns`-rooted under its own
    /// name. It attests no `config`-rooted suffix yet.
    fn attested(&self) -> Vec<AttestedSuffix> {
        let mut ours: Vec<AttestedSuffix> = self
            .federation
            .attested_suffixes
            .iter()
            .map(|a| {
                let suffix = a.suffix.to_lowercase();
                AttestedSuffix::dns(suffix.clone(), suffix)
            })
            .collect();
        // `validate` refuses a repeated suffix; a message names each once.
        ours.dedup_by(|a, b| a.suffix == b.suffix);
        ours
    }

    /// A suffix in `theirs` that this server attests under another authority.
    fn suffix_conflict(&self, theirs: &[AttestedSuffix]) -> Option<String> {
        let ours = self.attested();
        theirs
            .iter()
            .find(|t| ours.iter().any(|o| o.conflicts_with(t)))
            .map(|t| t.suffix.clone())
    }

    /// Send `body` to `peer` on its live connection. A peer with none gets
    /// it on a later try: the owner resends its unanswered offers, and an
    /// answer goes out again when the offer comes again.
    fn send(&self, peer: &str, kind: &str, body: Vec<u8>) {
        let Ok(did) = Did::from_did_jig_string(peer) else {
            return;
        };
        match self.peers.sender_for(&did) {
            Some(sender) => {
                if let Err(e) = sender.send(kind, body) {
                    tracing::info!(peer, kind, "contract frame not sent: {e}");
                }
            }
            None => tracing::debug!(peer, kind, "no live connection to the peer"),
        }
    }

    /// Send every unanswered offer again.
    pub fn resend_offers(&self) {
        match self
            .store()
            .contract_offers_in(Side::Owner, OfferState::Offered)
        {
            Ok(offers) => {
                for offer in offers {
                    if self.may_offer(&offer.channel_id, &offer.peer_did) {
                        self.push_move_for(&offer);
                        let links = ContractOffer::from_envelope(&offer.offer)
                            .ok()
                            .and_then(|o| self.key_links_for(&o));
                        self.send_offer(&offer.peer_did, offer.offer, links);
                    }
                }
            }
            Err(e) => tracing::warn!("listing unanswered offers: {e}"),
        }
    }

    /// A re-offer after a move (JEP-0005 rule 11a) goes with its
    /// `sequencer-set` each time it is sent: a follower that was not
    /// connected when the set was first pushed judges the re-offer by it,
    /// and has no share yet to pull it by.
    fn push_move_for(&self, offer: &StoredOffer) {
        let Some(share_cid) = offer.share_cid.as_deref() else {
            return;
        };
        match self.store().get_block(share_cid) {
            Ok(Some(block)) if block.block_kind == BlockKind::SequencerSet.as_str() => {
                match self
                    .stream
                    .push_to(&block, std::slice::from_ref(&offer.peer_did))
                {
                    Ok(unreached) if !unreached.is_empty() => {
                        tracing::debug!(peer = %offer.peer_did, "the move not queued with its re-offer");
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::info!(peer = %offer.peer_did, "the move not sent with its re-offer: {e:#}");
                    }
                }
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(peer = %offer.peer_did, "reading a re-offer's share: {e}"),
        }
    }

    // ---- The owner's side --------------------------------------------------

    /// Act on a `channel-share` or `channel-unshare` that has landed, if this
    /// server sequences its channel.
    async fn on_share_block(&self, block: &StoredBlock) -> anyhow::Result<()> {
        let Some(channel_id) = block.channel_id.as_deref() else {
            return Ok(());
        };
        let Some(channel) = self.store().get_channel_by_id(channel_id)? else {
            return Ok(());
        };
        if jig_pipeline::effect::canonical_did_string(&channel.sequencer_did) != self.me() {
            return Ok(());
        }
        let kind: BlockKind = block.block_kind.parse()?;
        if kind == BlockKind::SequencerSet {
            return self.reoffer(&channel, &block.cid).await;
        }
        let request = contracts::share_request(kind, &manifest_of(&block.bundle_bytes)?)?;
        match request.grant {
            Some(grant) => self.offer(&channel, &block.cid, &request.to, grant).await,
            None => self.unshare(&channel, &request.to).await,
        }
    }

    /// This server took `channel` over by the `sequencer-set` `set_cid`
    /// (JEP-0005 rule 11a): offer each server that held a live share of it
    /// the same grant again, now from this server. A follower that already
    /// carries the channel accepts a re-offer of the same grant or less
    /// without its operator.
    ///
    /// Each follower is offered on its own: one that fails is logged and the
    /// rest are still offered, and the channel stays in [`Self::reoffers`]
    /// until every follower has its offer. A follower offered already for
    /// `set_cid` is not offered again.
    async fn reoffer(&self, channel: &StoredChannel, set_cid: &str) -> anyhow::Result<()> {
        if !self.reoffer_each(channel, set_cid).await {
            self.keep_reoffer(channel.id.clone(), set_cid.to_string());
        }
        Ok(())
    }

    /// Offer each live follower of `channel` that has no offer for `set_cid`
    /// yet; whether every one now has it.
    async fn reoffer_each(&self, channel: &StoredChannel, set_cid: &str) -> bool {
        let me = self.me();
        let followers = match self.live_followers(&channel.id) {
            Ok(followers) => followers,
            Err(e) => {
                tracing::warn!(channel = %channel.id, "listing the followers to re-offer: {e:#}");
                return false;
            }
        };
        let mut all = true;
        // The move first, to the followers and to the sequencer it moves
        // from: a follower judges the re-offer by the move in its chain.
        let pushed = (|| -> anyhow::Result<Vec<String>> {
            if let Some(block) = self.store().get_block(set_cid)? {
                let mut to: Vec<String> = followers
                    .iter()
                    .map(|(f, _)| f.clone())
                    .filter(|f| !jig_pipeline::handshake::same_did(f, &me))
                    .collect();
                if let Some(moved) = self.store().channel_moves(&channel.id)?.last() {
                    to.push(moved.previous.clone());
                }
                return self.stream.push_to(&block, &to);
            }
            Ok(Vec::new())
        })();
        match pushed {
            // A peer the move did not reach gets it when it next connects
            // ([`Self::replay_moves`]), or with its re-offer's resend.
            Ok(unreached) if !unreached.is_empty() => {
                tracing::debug!(channel = %channel.id, ?unreached, "the move waits for peers to connect");
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(channel = %channel.id, "the move not pushed to the followers: {e:#}");
                all = false;
            }
        }
        for (to, grant) in followers {
            if jig_pipeline::handshake::same_did(&to, &me) {
                continue;
            }
            match self.store().has_owner_offer_for(&channel.id, &to, set_cid) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(channel = %channel.id, peer = %to, "re-offer not checked: {e}");
                    all = false;
                    continue;
                }
            }
            if let Err(e) = self.offer(channel, set_cid, &to, grant).await {
                tracing::warn!(channel = %channel.id, peer = %to, "re-offer not made: {e:#}");
                all = false;
            }
        }
        all
    }

    /// The re-offers still to make, filled on first use from every channel
    /// this server sequences whose newest move names it.
    fn reoffers_due(&self) -> std::sync::MutexGuard<'_, Option<DueReoffers>> {
        let mut due = self.reoffers.lock().expect("poisoned");
        if due.is_none() {
            let me = self.me();
            let store = self.store();
            let mut seeded = std::collections::BTreeSet::new();
            match store.list_channels_including_archived() {
                Ok(channels) => {
                    for channel in channels {
                        if jig_pipeline::effect::canonical_did_string(&channel.sequencer_did) != me
                        {
                            continue;
                        }
                        // A channel whose moves do not read leaves the set
                        // unfilled, so the next tick reads them all again.
                        let moves = match store.channel_moves(&channel.id) {
                            Ok(moves) => moves,
                            Err(e) => {
                                tracing::warn!(channel = %channel.id, "reading moves to resume re-offers: {e}");
                                return due;
                            }
                        };
                        if let Some(last) = moves.into_iter().last()
                            && jig_pipeline::handshake::same_did(&last.sequencer, &me)
                        {
                            seeded.insert((channel.id, last.block_cid));
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("listing channels to resume re-offers: {e}");
                    return due;
                }
            }
            *due = Some(seeded);
        }
        due
    }

    /// Keep a re-offer to make again. If the set is not filled yet, the
    /// fill finds the channel from its move.
    fn keep_reoffer(&self, channel_id: String, set_cid: String) {
        if let Some(due) = self.reoffers_due().as_mut() {
            due.insert((channel_id, set_cid));
        }
    }

    /// Make the re-offers a failure or a restart left unmade.
    async fn resume_reoffers(&self) {
        let pending: Vec<(String, String)> = match self.reoffers_due().as_mut() {
            Some(due) => std::mem::take(due).into_iter().collect(),
            None => return,
        };
        for (channel_id, set_cid) in pending {
            let channel = match self.store().get_channel_by_id(&channel_id) {
                Ok(Some(channel)) => channel,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(channel = %channel_id, "resuming re-offers: {e}");
                    self.keep_reoffer(channel_id, set_cid);
                    continue;
                }
            };
            if jig_pipeline::effect::canonical_did_string(&channel.sequencer_did) != self.me() {
                continue;
            }
            if !self.reoffer_each(&channel, &set_cid).await {
                self.keep_reoffer(channel_id, set_cid);
            }
        }
    }

    /// The servers holding a live share of `channel_id`, each with its
    /// grant, as the channel's chain records them (rule 10)
    /// ([`live_followers_before`]).
    fn live_followers(&self, channel_id: &str) -> anyhow::Result<Vec<(String, Grant)>> {
        live_followers_before(self.store(), channel_id, u64::MAX)
    }

    async fn offer(
        &self,
        channel: &StoredChannel,
        share_cid: &str,
        to: &str,
        grant: Grant,
    ) -> anyhow::Result<()> {
        // Design 5.7: a share naming a server that is not a configured peer
        // fails visibly in the channel's log. The owner's signature never
        // adds a peer; an operator does.
        if self.peer(to).is_none() {
            self.record(
                channel,
                BlockKind::ContractRefuse,
                serde_json::json!({
                    contracts::TO_KEY: to,
                    contracts::CODE_KEY: RefuseCode::NotAPeer.as_str(),
                }),
            )
            .await?;
            return Ok(());
        }
        let creation = self
            .store()
            .get_block(&channel.id)?
            .context("the channel has no creation block")?;
        let head = self
            .store()
            .latest_ingest_record(&channel.id)?
            .context("the channel has no ingest record")?;
        let offer = ContractOffer::sign(
            &self.ctx.server_key,
            to,
            channel.id.parse()?,
            grant,
            creation.bundle_bytes,
            head.encode(),
            self.manifest_ref()?,
            self.attested(),
        );
        self.store().put_contract_offer(&StoredOffer {
            offer_id: offer.offer_id,
            channel_id: channel.id.clone(),
            side: Side::Owner,
            peer_did: to.to_string(),
            grant,
            state: OfferState::Offered,
            offer: offer.envelope.clone(),
            answer: None,
            share_cid: Some(share_cid.to_string()),
        })?;
        if self.may_offer(&channel.id, to) {
            let links = self.key_links_for(&offer);
            self.send_offer(to, offer.envelope, links);
        }
        Ok(())
    }

    /// Send an offer to `peer`, with the key-link chain it needs, if any,
    /// just before it.
    /// Both go on one connection, and the offer goes only if its chain was
    /// queued: an offer that arrived without its chain would be refused.
    fn send_offer(&self, peer: &str, offer: Vec<u8>, links: Option<OwnerKeyLinks>) {
        let Ok(did) = Did::from_did_jig_string(peer) else {
            return;
        };
        let Some(sender) = self.peers.sender_for(&did) else {
            tracing::debug!(peer, "no live connection to the peer");
            return;
        };
        if let Some(links) = links
            && let Err(e) = sender.send(KEY_LINKS_FRAME, links.to_bytes())
        {
            tracing::info!(peer, "key links not sent, so the offer waits: {e}");
            return;
        }
        if let Err(e) = sender.send(OFFER_FRAME, offer) {
            tracing::info!(peer, kind = OFFER_FRAME, "contract frame not sent: {e}");
        }
    }

    /// The links from the DID `offer`'s creation block names as the
    /// channel's sequencer to this server's DID, which signs the offer:
    /// `None` when they are the same DID, or this server serves no chain
    /// from the named one (it then cannot prove it, and the offer is refused
    /// as before).
    fn key_links_for(&self, offer: &ContractOffer) -> Option<OwnerKeyLinks> {
        let named = named_sequencer(&offer.creation_block)?;
        if jig_pipeline::handshake::same_did(&named, &offer.owner) {
            return None;
        }
        let from = self.key_chain.iter().position(|bytes| {
            jig_core::key_link::SignedKeyLink::from_envelope(bytes)
                .is_ok_and(|l| jig_pipeline::handshake::same_did(&l.link().old, &named))
        })?;
        Some(OwnerKeyLinks {
            offer_id: offer.offer_id,
            links: self.key_chain[from..].to_vec(),
        })
    }

    /// Whether `channel`'s offer may go to `peer` now. A `shared` channel's
    /// offer waits for a connection whose handshake says the peer implements
    /// tiers (JEP-0014): a server without them would carry it as an untiered
    /// channel. It stays unanswered, and goes out on a later resend once the
    /// peer has upgraded.
    fn may_offer(&self, channel_id: &str, peer: &str) -> bool {
        use jig_core::tier::{StoredTier, Tier};
        let shared = self
            .store()
            .get_channel_by_id(channel_id)
            .ok()
            .flatten()
            .is_some_and(|c| c.tiering.tier == StoredTier::Tier(Tier::Shared));
        if !shared {
            return true;
        }
        let Ok(did) = Did::from_did_jig_string(peer) else {
            return false;
        };
        match self.peers.sender_for(&did) {
            Some(sender) if !sender.tiers() => {
                tracing::info!(
                    peer,
                    channel_id,
                    "a shared channel's offer waits: the peer does not implement tiers"
                );
                false
            }
            _ => true,
        }
    }

    /// End the live share with `to`, and withdraw any offer to it not yet
    /// answered.
    async fn unshare(&self, channel: &StoredChannel, to: &str) -> anyhow::Result<()> {
        let channel_id: Cid = channel.id.parse()?;
        let store = self.store();
        for live in store.contract_offers_for(&channel.id, to, Side::Owner, OfferState::Accepted)? {
            store.move_contract_offer(
                &live.offer_id,
                OfferState::Accepted,
                OfferState::Ending,
                None,
            )?;
        }
        self.deliver_ends().await;
        for pending in
            store.contract_offers_for(&channel.id, to, Side::Owner, OfferState::Offered)?
        {
            if store.move_contract_offer(
                &pending.offer_id,
                OfferState::Offered,
                OfferState::Withdrawn,
                None,
            )? {
                let end = ContractEnd::sign(&self.ctx.server_key, channel_id, pending.offer_id);
                self.send(to, END_FRAME, end.envelope);
            }
        }
        Ok(())
    }

    /// Record what an answer says, once: an answer that arrives twice, or
    /// after the offer was withdrawn, changes nothing.
    async fn on_answer(&self, kept: StoredOffer, answer: Answer) -> anyhow::Result<()> {
        let Some(channel) = self.store().get_channel_by_id(&kept.channel_id)? else {
            return Ok(());
        };
        let to = kept.peer_did.as_str();
        match answer {
            Answer::Accept(accept) => {
                // The contract is refused when the two servers claim one
                // suffix under different authorities, whichever side found
                // it (JEP-0004 rule 7).
                if self.suffix_conflict(&accept.attested_suffixes).is_some() {
                    if self.store().move_contract_offer(
                        &kept.offer_id,
                        OfferState::Offered,
                        OfferState::Refused,
                        None,
                    )? {
                        let end = ContractEnd::sign(
                            &self.ctx.server_key,
                            accept.channel_id,
                            kept.offer_id,
                        );
                        self.send(to, END_FRAME, end.envelope);
                        self.record(
                            &channel,
                            BlockKind::ContractRefuse,
                            serde_json::json!({
                                contracts::TO_KEY: to,
                                contracts::CODE_KEY: RefuseCode::SuffixConflict.as_str(),
                            }),
                        )
                        .await?;
                    }
                    return Ok(());
                }
                if self.store().move_contract_offer(
                    &kept.offer_id,
                    OfferState::Offered,
                    OfferState::Accepted,
                    Some(&accept.envelope),
                )? {
                    self.record(
                        &channel,
                        BlockKind::ContractAccept,
                        serde_json::json!({
                            contracts::TO_KEY: to,
                            contracts::OFFER_KEY: b64(&kept.offer),
                            contracts::ACCEPT_KEY: b64(&accept.envelope),
                        }),
                    )
                    .await?;
                    // The follower carries nothing of the channel yet, so a
                    // block pushed from here on is not one it can land: send
                    // it the chain from its start. The pull on its timer
                    // stays the fallback.
                    self.stream.push_from(to, &channel.id, 0)?;
                } else if matches!(
                    kept.state,
                    OfferState::Withdrawn | OfferState::Ending | OfferState::Ended
                ) {
                    // Accepted after this side let it go: tell the follower,
                    // so it does not carry a share the owner does not.
                    let end =
                        ContractEnd::sign(&self.ctx.server_key, accept.channel_id, kept.offer_id);
                    self.send(to, END_FRAME, end.envelope);
                }
            }
            Answer::Refuse(refuse) => {
                if self.store().move_contract_offer(
                    &kept.offer_id,
                    OfferState::Offered,
                    OfferState::Refused,
                    Some(&refuse.envelope),
                )? {
                    self.record(
                        &channel,
                        BlockKind::ContractRefuse,
                        serde_json::json!({
                            contracts::TO_KEY: to,
                            contracts::CODE_KEY: refuse.code.as_str(),
                            contracts::OFFER_KEY: b64(&kept.offer),
                            contracts::REFUSE_KEY: b64(&refuse.envelope),
                        }),
                    )
                    .await?;
                }
            }
        }
        Ok(())
    }

    async fn record_end(
        &self,
        channel: &StoredChannel,
        to: &str,
        end: &ContractEnd,
    ) -> anyhow::Result<()> {
        self.record(
            channel,
            BlockKind::ContractEnd,
            serde_json::json!({
                contracts::TO_KEY: to,
                contracts::END_KEY: b64(&end.envelope),
            }),
        )
        .await
    }

    /// Append a contract record to `channel`'s log, signed by this server,
    /// its sequencer (rule 10).
    async fn record(
        &self,
        channel: &StoredChannel,
        kind: BlockKind,
        fields: serde_json::Value,
    ) -> anyhow::Result<()> {
        use ed25519_dalek::Signer as _;
        let mut builder = BlockManifest::builder()
            .version(semver::Version::new(0, 1, 0))
            .author(Author {
                did: self.me().into(),
                public_key: None,
                roles: vec!["jig-server".to_string()],
            })
            .metadata_entry("channel_id", serde_json::json!(channel.id));
        if let serde_json::Value::Object(fields) = fields {
            for (key, value) in fields {
                builder = builder.metadata_entry(&key, value);
            }
        }
        let manifest_bytes = builder.build()?.with_kind(kind).to_canonical_bytes()?;
        let code_bytes: Vec<u8> = Vec::new();
        let sig = self
            .ctx
            .server_key
            .sign(&serde_json::to_vec(&(&manifest_bytes, &code_bytes))?)
            .to_bytes()
            .to_vec();
        let bundle = BlockBundle {
            manifest_bytes: &manifest_bytes,
            code_bytes: &code_bytes,
            resources: vec![],
        };
        ingest(&self.ctx, bundle, sig, IngestSource::AdminEndpoint)
            .await
            .with_context(|| format!("recording a {kind:?} in {}", channel.id))?;
        Ok(())
    }

    // ---- The offered side --------------------------------------------------

    /// Answer `offer` from `owner`, or hold it. An offer already kept is
    /// answered as it was before, if it has been.
    ///
    /// `links` is the key-link chain the owner sent beside the offer, if it
    /// sent one. It is kept with the offer when it leads from the DID the
    /// creation block names to the offer's signer; one that does not is
    /// dropped, and the offer is judged without it.
    fn on_offer(
        &self,
        offer: ContractOffer,
        links: Option<Vec<Vec<u8>>>,
        out: &PeerSender,
    ) -> anyhow::Result<()> {
        if let Some(kept) = self.store().get_contract_offer(&offer.offer_id)? {
            if let Some(answer) = kept.answer {
                send_on(out, ANSWER_FRAME, answer);
            }
            return Ok(());
        }
        if let Some(links) = links.and_then(|links| proven_key_links(&offer, &links)) {
            self.store().put_offer_key_links(&OwnerKeyLinks {
                offer_id: offer.offer_id,
                links,
            })?;
        }
        self.store().put_contract_offer(&StoredOffer {
            offer_id: offer.offer_id,
            channel_id: offer.channel_id.to_string(),
            side: Side::Follower,
            peer_did: offer.owner.clone(),
            grant: offer.grant,
            state: OfferState::Held,
            offer: offer.envelope.clone(),
            answer: None,
            share_cid: None,
        })?;
        let answer = match self.judge(&offer) {
            // A channel this server carries, offered by another server: a
            // re-offer after a move whose `sequencer-set` has not landed here
            // yet (JEP-0005 rule 11a). Held, and judged again once it has
            // ([`Self::rejudge_reoffers`]), rather than refused now.
            Err(RefuseCode::PolicyRefused) if self.carries(&offer) => {
                tracing::info!(
                    owner = %offer.owner,
                    channel = %offer.channel_id,
                    "holding an offer of a carried channel until its move lands"
                );
                return Ok(());
            }
            Err(code) => self.refuse(&offer, code, OfferState::Held)?,
            Ok(OfferPolicy::Accept) => self.accept(&offer, OfferState::Held)?,
            Ok(OfferPolicy::Hold) => {
                tracing::info!(
                    owner = %offer.owner,
                    channel = %offer.channel_id,
                    grant = offer.grant.as_str(),
                    "holding a contract offer for the operator"
                );
                return Ok(());
            }
        };
        send_on(out, ANSWER_FRAME, answer);
        Ok(())
    }

    /// Whether this server can honour `offer`, and if so, what its owner's
    /// peer entry says to do with it.
    fn judge(&self, offer: &ContractOffer) -> Result<OfferPolicy, RefuseCode> {
        // Rule 17: only a configured peer.
        let policy = self.peer(&offer.owner).ok_or(RefuseCode::NotAPeer)?.offers;
        // The creation block is the channel's, and names its owner as the
        // sequencer.
        let (manifest, cid) =
            creation_of(&offer.creation_block).ok_or(RefuseCode::PolicyRefused)?;
        if cid != offer.channel_id || manifest.kind != Some(BlockKind::ChannelCreate) {
            return Err(RefuseCode::PolicyRefused);
        }
        // The creator names the server that orders the channel; a creation
        // block from before sequencers names none, and binds to no server,
        // so no client could prove the carried channel either.
        if manifest
            .metadata
            .get(jig_pipeline::ingest::SEQUENCER_KEY)
            .and_then(|v| v.as_str())
            .is_none()
        {
            return Err(RefuseCode::PolicyRefused);
        }
        // The named server, or the DID it moved to along the key links kept
        // with the offer (#375): a link moves the sequencer role (JEP-0012).
        let mut predecessors = self
            .store()
            .offer_key_links(&offer.offer_id)
            .unwrap_or_default()
            .iter()
            .filter_map(|bytes| jig_core::key_link::SignedKeyLink::from_envelope(bytes).ok())
            .map(|link| link.link().old.clone())
            .collect::<Vec<_>>();
        // A re-offer after a sequencer move (JEP-0005 rule 11a): this server
        // carries the channel, and the owner moved it to the offering server
        // in its chain. The creation block names a sequencer the channel has
        // moved from, and the move is what makes the offerer its sequencer.
        let reoffer = self.reoffer_of(offer);
        if let Some(earlier) = &reoffer {
            predecessors.push(earlier.named.clone());
        }
        let terms =
            jig_pipeline::ingest::channel_terms_from(&manifest, &offer.owner, &predecessors)
                .map_err(|_| RefuseCode::PolicyRefused)?;
        if terms.sequencer != offer.owner {
            return Err(RefuseCode::PolicyRefused);
        }
        // A tier that stays on its owner's server is not carried here,
        // whatever its owner offers.
        if let Some(tiering) = &terms.tiering
            && !contracts::crosses_servers(tiering.tier)
        {
            return Err(RefuseCode::PolicyRefused);
        }
        // Rule 9: a suite this server carries, and no fallback.
        let suite = jig_pipeline::mls_gate::requested_suite(&manifest)
            .map_err(|_| RefuseCode::UnsupportedSuite)?;
        if !suite.is_implemented() {
            return Err(RefuseCode::UnsupportedSuite);
        }
        if self.suffix_conflict(&offer.attested_suffixes).is_some() {
            return Err(RefuseCode::SuffixConflict);
        }
        // The takeover's re-offer of the grant this server held, or less, is
        // accepted without its operator; a wider one, or any later offer from
        // the new sequencer, waits as any offer does (DJ 2026-11-26).
        if let Some(earlier) = reoffer {
            return Ok(if !earlier.first {
                policy
            } else if offer.grant.within(earlier.grant) {
                OfferPolicy::Accept
            } else {
                OfferPolicy::Hold
            });
        }
        // A channel of this server's own under the offered id: it cannot
        // follow another sequencer for it. A copy the federation relay made
        // is not one; accepting sets it aside.
        let local = self.store().local_sequencer().to_string();
        let owned_here = self
            .store()
            .get_channel_by_id_including_archived(&offer.channel_id.to_string())
            .ok()
            .flatten()
            .is_some_and(|c| c.sequencer_did.is_empty() || c.sequencer_did == local);
        if owned_here
            && !self
                .store()
                .relayed_copies()
                .unwrap_or_default()
                .contains(&offer.channel_id.to_string())
        {
            return Err(RefuseCode::PolicyRefused);
        }
        Ok(policy)
    }

    /// Whether this server carries `offer`'s channel for another server.
    fn carries(&self, offer: &ContractOffer) -> bool {
        let me = self.me();
        self.store()
            .get_channel_by_id_including_archived(&offer.channel_id.to_string())
            .ok()
            .flatten()
            .is_some_and(|c| {
                !c.sequencer_did.is_empty()
                    && !jig_pipeline::handshake::same_did(&c.sequencer_did, &me)
            })
    }

    /// Accept each held offer that is now a re-offer of the same grant or
    /// less: its channel's move has landed here since it came (JEP-0005 rule
    /// 11a). Others stay held for the operator.
    fn rejudge_reoffers(&self) {
        let held = match self
            .store()
            .contract_offers_in(Side::Follower, OfferState::Held)
        {
            Ok(held) => held,
            Err(e) => {
                tracing::warn!("listing held offers: {e}");
                return;
            }
        };
        for kept in held {
            let Ok(offer) = ContractOffer::from_envelope(&kept.offer) else {
                continue;
            };
            if self.reoffer_of(&offer).is_none() || self.judge(&offer) != Ok(OfferPolicy::Accept) {
                continue;
            }
            match self.accept(&offer, OfferState::Held) {
                Ok(answer) => self.send(&kept.peer_did, ANSWER_FRAME, answer),
                Err(e) => tracing::warn!("re-offer not accepted: {e:#}"),
            }
        }
    }

    /// What `offer` re-offers, if it is a re-offer after a sequencer move
    /// (JEP-0005 rule 11a): this server carries the channel, the owner moved
    /// it to the offering server in the chain this server holds, and this
    /// server held a share of it with the sequencer it moved from.
    fn reoffer_of(&self, offer: &ContractOffer) -> Option<Reoffer> {
        let store = self.store();
        let channel_id = offer.channel_id.to_string();
        let moved = store.channel_moves(&channel_id).ok()?.into_iter().last()?;
        if !jig_pipeline::handshake::same_did(&moved.sequencer, &offer.owner) {
            return None;
        }
        let earlier = [OfferState::Accepted, OfferState::Ending, OfferState::Ended]
            .into_iter()
            .find_map(|state| {
                store
                    .contract_offers_for(&channel_id, &moved.previous, Side::Follower, state)
                    .ok()?
                    .into_iter()
                    .next()
            })?;
        // The re-offer is the first share with the new sequencer. A later
        // offer from it changes a share this server holds with it: the move
        // still names the sequencer, and the operator decides the offer
        // (rule 11).
        let held_with_new = [OfferState::Accepted, OfferState::Ending, OfferState::Ended]
            .into_iter()
            .any(|state| {
                store
                    .contract_offers_for(&channel_id, &moved.sequencer, Side::Follower, state)
                    .map(|offers| !offers.is_empty())
                    .unwrap_or(true)
            });
        let named = named_sequencer(&offer.creation_block)?;
        Some(Reoffer {
            grant: earlier.grant,
            named,
            first: !held_with_new,
        })
    }

    /// Accept an offer in `from`: sign, record, and return the accept.
    fn accept(&self, offer: &ContractOffer, from: OfferState) -> anyhow::Result<Vec<u8>> {
        let accept = ContractAccept::sign(
            &self.ctx.server_key,
            offer,
            self.manifest_ref()?,
            self.attested(),
            Vec::new(),
        );
        // Moved by something else meanwhile (an operator's decision): no
        // accept is sent, and nothing is set aside.
        if !self.store().move_contract_offer(
            &offer.offer_id,
            from,
            OfferState::Accepted,
            Some(&accept.envelope),
        )? {
            anyhow::bail!(
                "offer {} changed while it was accepted",
                hex(&offer.offer_id)
            );
        }
        quarantine_relayed_copy(self.store(), &offer.channel_id.to_string());
        Ok(accept.envelope)
    }

    /// Refuse an offer in `from` with `code`: sign, record, and return the
    /// refusal.
    fn refuse(
        &self,
        offer: &ContractOffer,
        code: RefuseCode,
        from: OfferState,
    ) -> anyhow::Result<Vec<u8>> {
        tracing::info!(owner = %offer.owner, channel = %offer.channel_id, code = code.as_str(), "refusing a contract offer");
        let refuse = ContractRefuse::sign(&self.ctx.server_key, offer, code);
        self.store().move_contract_offer(
            &offer.offer_id,
            from,
            OfferState::Refused,
            Some(&refuse.envelope),
        )?;
        Ok(refuse.envelope)
    }

    /// Act on what the operator decided ([`operate`]):
    /// - an offer to accept is accepted if this server can still honour it,
    ///   and refused with the reason otherwise. What made it acceptable may
    ///   have changed while it waited;
    /// - an offer to refuse is refused (`POLICY_REFUSED`);
    /// - a share to end is ended once the other side is connected.
    ///
    /// An answer goes to the owner now if it is connected, and otherwise when
    /// the owner sends the offer again.
    pub async fn act_on_decisions(&self) {
        self.rejudge_reoffers();
        let store = self.store();
        let decided = |state| {
            store
                .contract_offers_in(Side::Follower, state)
                .unwrap_or_else(|e| {
                    tracing::warn!("listing decided offers: {e}");
                    Vec::new()
                })
        };
        for (state, accepting) in [(OfferState::Accepting, true), (OfferState::Refusing, false)] {
            for kept in decided(state) {
                let answer = ContractOffer::from_envelope(&kept.offer)
                    .map_err(anyhow::Error::from)
                    .and_then(|offer| match self.judge(&offer) {
                        Ok(_) if accepting => self.accept(&offer, state),
                        Ok(_) => self.refuse(&offer, RefuseCode::PolicyRefused, state),
                        Err(code) => self.refuse(&offer, code, state),
                    });
                match answer {
                    Ok(answer) => self.send(&kept.peer_did, ANSWER_FRAME, answer),
                    Err(e) => tracing::warn!("contract offer not answered: {e:#}"),
                }
            }
        }
        self.deliver_ends().await;
        self.resume_reoffers().await;
        self.replay_moves();
    }

    /// Send each server that connected since the last call the moves that
    /// took a channel away from it to this server (JEP-0005 rule 11a). A
    /// sequencer that missed its move, or lost it with a connection that
    /// dropped, learns of it on its next connection; the receiver keeps a
    /// record it holds once.
    fn replay_moves(&self) {
        use std::sync::atomic::Ordering;
        let mark = self.seen_registrations.load(Ordering::Relaxed);
        let (peers, next) = self.peers.registered_since(mark);
        self.seen_registrations.store(next, Ordering::Relaxed);
        let me = self.me();
        for peer in peers {
            let peer = peer.to_did_jig_string();
            let moves = match self.store().moves_away_from(&peer) {
                Ok(moves) => moves,
                Err(e) => {
                    tracing::warn!(peer, "listing the moves to replay: {e}");
                    continue;
                }
            };
            for (channel_id, moved) in moves {
                if !jig_pipeline::handshake::same_did(&moved.sequencer, &me) {
                    continue;
                }
                match self.store().get_block(&moved.block_cid) {
                    Ok(Some(block)) => {
                        if let Err(e) = self.stream.push_to(&block, std::slice::from_ref(&peer)) {
                            tracing::info!(peer, channel = %channel_id, "the move not replayed: {e:#}");
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(channel = %channel_id, "reading a move to replay: {e}")
                    }
                }
            }
        }
    }

    /// Send each end this server decided on to the other side, and once it
    /// is on a live connection, count the share ended. The owner records the
    /// end in the channel's log.
    async fn deliver_ends(&self) {
        let store = self.store();
        for side in [Side::Owner, Side::Follower] {
            let ending = store
                .contract_offers_in(side, OfferState::Ending)
                .unwrap_or_default();
            for kept in ending {
                if let Err(e) = self.deliver_end(&kept).await {
                    tracing::warn!(peer = %kept.peer_did, "contract end not delivered: {e:#}");
                }
            }
        }
    }

    async fn deliver_end(&self, kept: &StoredOffer) -> anyhow::Result<()> {
        let peer = Did::from_did_jig_string(&kept.peer_did)?;
        let Some(sender) = self.peers.sender_for(&peer) else {
            return Ok(());
        };
        let end = ContractEnd::sign(
            &self.ctx.server_key,
            kept.channel_id.parse()?,
            kept.offer_id,
        );
        sender.send(END_FRAME, end.envelope.clone())?;
        if self.store().move_contract_offer(
            &kept.offer_id,
            OfferState::Ending,
            OfferState::Ended,
            None,
        )? && kept.side == Side::Owner
            && let Some(channel) = self.store().get_channel_by_id(&kept.channel_id)?
        {
            self.record_end(&channel, &kept.peer_did, &end).await?;
        }
        Ok(())
    }

    /// The other side's end of a share, or the owner's withdrawal of an offer
    /// this server holds. The owner records an end in the channel's log.
    async fn on_end(&self, kept: StoredOffer, end: ContractEnd) -> anyhow::Result<()> {
        let store = self.store();
        // A live share, or one this side was ending too.
        for live in [OfferState::Accepted, OfferState::Ending] {
            if store.move_contract_offer(&kept.offer_id, live, OfferState::Ended, None)? {
                if kept.side == Side::Owner
                    && let Some(channel) = store.get_channel_by_id(&kept.channel_id)?
                {
                    self.record_end(&channel, &kept.peer_did, &end).await?;
                }
                return Ok(());
            }
        }
        // An offer withdrawn before this side answered it.
        if kept.side == Side::Follower {
            for waiting in [
                OfferState::Held,
                OfferState::Accepting,
                OfferState::Refusing,
            ] {
                store.move_contract_offer(&kept.offer_id, waiting, OfferState::Withdrawn, None)?;
            }
        }
        Ok(())
    }
}

/// A re-offer after a sequencer move: the grant held before it, and the
/// sequencer the channel's creation block names.
struct Reoffer {
    grant: Grant,
    named: String,
    /// No share with the new sequencer yet: this is the takeover's re-offer,
    /// which a grant within the earlier one accepts without the operator.
    first: bool,
}

/// A `contract-answer`'s message.
enum Answer {
    Accept(ContractAccept),
    Refuse(ContractRefuse),
}

impl PeerFrames for Contracts {
    fn on_peer_frame(
        &self,
        peer: &Did,
        kind: &str,
        body: &[u8],
        out: &PeerSender,
    ) -> Result<(), CloseReason> {
        // Any DID that proves itself may hold a peer connection, so that an
        // offer from one this server does not list is answered `NOT_A_PEER`
        // (rule 17). It streams and relays nothing (DJ 2026-11-26): its other
        // frames are dropped before any work, a peer delisted while its share
        // is accepted included. The share stays as it is, for the operator.
        if !matches!(kind, OFFER_FRAME | ANSWER_FRAME | END_FRAME) {
            let did = peer.to_did_jig_string();
            if self.peer(&did).is_none() {
                // Bounded: anyone can mint DIDs to connect with.
                let first = {
                    let mut logged = self.delisted.lock().unwrap_or_else(|p| p.into_inner());
                    logged.len() < MAX_DELISTED_LOGGED && logged.insert(did.clone())
                };
                if first {
                    tracing::info!(
                        peer = did,
                        kind,
                        "frames from a server that is not a configured peer are dropped"
                    );
                }
                return Ok(());
            }
        }
        if let Some(handled) = self.stream.on_peer_frame(peer, kind, body, out) {
            return handled;
        }
        if let Some(handled) = self.relay.on_peer_frame(peer, kind, body, out) {
            return handled;
        }
        let peer = peer.to_did_jig_string();
        match kind {
            OFFER_FRAME => {
                let offer = ContractOffer::from_envelope(body).map_err(violation)?;
                if offer.owner != peer {
                    return Err(violation("an offer signed by a server other than the peer"));
                }
                if offer.to != self.me() {
                    return Err(violation("an offer made to another server"));
                }
                let links = self
                    .pending_key_links
                    .lock()
                    .expect("poisoned")
                    .remove(&(peer.clone(), offer.offer_id))
                    .filter(|(at, _)| at.elapsed() < PENDING_KEY_LINKS_TTL)
                    .map(|(_, links)| links);
                if let Err(e) = self.on_offer(offer, links, out) {
                    tracing::warn!(peer, "contract offer not answered: {e:#}");
                }
            }
            KEY_LINKS_FRAME => {
                let chain = OwnerKeyLinks::from_bytes(body).map_err(violation)?;
                let mut pending = self.pending_key_links.lock().expect("poisoned");
                pending.retain(|_, (at, _)| at.elapsed() < PENDING_KEY_LINKS_TTL);
                // Bounded per peer: one peer's chains never push out another's.
                let held = pending.keys().filter(|(from, _)| *from == peer).count();
                if held >= MAX_PENDING_KEY_LINKS {
                    pending.retain(|(from, _), _| *from != peer);
                }
                let key = (peer.clone(), chain.offer_id);
                if pending.len() >= MAX_PENDING_KEY_LINKS_TOTAL && !pending.contains_key(&key) {
                    tracing::debug!(peer, "key-link chain dropped: too many held");
                    return Ok(());
                }
                pending.insert(key, (tokio::time::Instant::now(), chain.links));
            }
            ANSWER_FRAME => {
                let answer = match ContractAccept::from_envelope(body) {
                    Ok(accept) => Answer::Accept(accept),
                    Err(_) => {
                        Answer::Refuse(ContractRefuse::from_envelope(body).map_err(violation)?)
                    }
                };
                let (offer_id, server) = match &answer {
                    Answer::Accept(a) => (a.offer_id, a.server.clone()),
                    Answer::Refuse(r) => (r.offer_id, r.server.clone()),
                };
                if server != peer {
                    return Err(violation(
                        "an answer signed by a server other than the peer",
                    ));
                }
                let Some(kept) = self.kept(&offer_id, Side::Owner, &peer) else {
                    return Ok(());
                };
                let offer = ContractOffer::from_envelope(&kept.offer).map_err(violation)?;
                match &answer {
                    Answer::Accept(a) => a.answers(&offer),
                    Answer::Refuse(r) => r.answers(&offer),
                }
                .map_err(violation)?;
                let contracts = self.clone();
                tokio::spawn(async move {
                    if let Err(e) = contracts.on_answer(kept, answer).await {
                        tracing::warn!("contract answer not recorded: {e:#}");
                    }
                });
            }
            END_FRAME => {
                let end = ContractEnd::from_envelope(body).map_err(violation)?;
                if end.server != peer {
                    return Err(violation("an end signed by a server other than the peer"));
                }
                let kept = [Side::Owner, Side::Follower]
                    .into_iter()
                    .find_map(|side| self.kept(&end.offer_id, side, &peer));
                let Some(kept) = kept else {
                    return Ok(());
                };
                if kept.channel_id != end.channel_id.to_string() {
                    return Err(violation("an end for another channel"));
                }
                let contracts = self.clone();
                tokio::spawn(async move {
                    if let Err(e) = contracts.on_end(kept, end).await {
                        tracing::warn!("contract end not recorded: {e:#}");
                    }
                });
            }
            crate::v0_0_2_heads::HEAD_FRAME => {
                if let Some(heads) = self.heads.get()
                    && let Ok(peer) = Did::from_did_jig_string(&peer)
                {
                    heads.on_peer_frame(&peer, body);
                }
            }
            // A frame for a later slice of the contract, or another
            // extension: not this handler's to judge.
            other => tracing::debug!(peer, kind = other, "peer frame this server does not speak"),
        }
        Ok(())
    }
}

impl Contracts {
    /// The offer `offer_id` on `side`, if it was made with `peer`.
    fn kept(&self, offer_id: &[u8; 32], side: Side, peer: &str) -> Option<StoredOffer> {
        match self.store().get_contract_offer(offer_id) {
            Ok(kept) => kept.filter(|o| o.side == side && o.peer_did == peer),
            Err(e) => {
                tracing::warn!("reading a contract offer: {e}");
                None
            }
        }
    }
}

// ---- The new sequencer's move accept (JEP-0005 rule 11a) ---------------------

/// What [`issue_move_accept`] answers: the move accept, and the head it is
/// for, which the owner cites in its `sequencer-set`.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct MoveAcceptBody {
    /// This server's DID: the sequencer the owner moves the channel to.
    pub sequencer: String,
    /// The move accept, base64 COSE_Sign1.
    pub accept: String,
    /// The newest record of the channel this server holds.
    pub head_seq: u64,
    /// That record's hash, hex, as the next record's `prev` names it.
    pub head_hash: String,
}

/// POST /api/v1/channels/{channel}/move-accept
///
/// A root owner of a channel this server carries asks it for a move accept
/// (JEP-0005 rule 11a): this server's `contract-accept` of the share it holds,
/// naming itself as the channel's sequencer, to carry in a `sequencer-set`.
/// The request MUST carry a request proof (`jig-request-auth-v2`) bound to
/// this server, by a root owner of the channel; nothing is said to anyone
/// else, and this server signs nothing for them.
pub async fn issue_move_accept(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    axum::extract::Path(channel_id): axum::extract::Path<String>,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
) -> Result<
    axum::Json<MoveAcceptBody>,
    (
        axum::http::StatusCode,
        axum::Json<crate::v0_0_2_blocks::ErrorBody>,
    ),
> {
    use crate::v0_0_2_blocks::{err, persist_err, refuse, verify_proof};
    use axum::http::StatusCode;
    let started = std::time::Instant::now();
    let caller = verify_proof(&state, &headers, "POST", uri.path(), b"", started)?
        .ok_or_else(|| refuse(&state, &crate::auth::GateOutcome::AuthMissing, started))?;
    state
        .auth
        .admit_and_charge(caller.as_str())
        .map_err(|outcome| refuse(&state, &outcome, started))?;
    let store = &state.ingest_ctx.store;
    let not_owner = || {
        err(
            StatusCode::FORBIDDEN,
            "NOT_CHANNEL_OWNER",
            "only a root owner of a channel this server carries may ask it for a move accept",
        )
    };
    // A channel this server carries, of which the caller is a root owner. A
    // stranger is told the same whether or not the channel is here.
    let channel = store
        .get_channel_by_id(&channel_id)
        .map_err(persist_err)?
        .ok_or_else(not_owner)?;
    // An owner now, the creator rule carried across its key links (rule 7b).
    let caller_did = jig_pipeline::effect::canonical_did_string(caller.as_str());
    if !jig_pipeline::roles::rights_at_channel(
        store,
        &channel,
        &caller_did,
        jig_pipeline::roles::NEXT,
    )
    .map_err(persist_err)?
    .owner
    {
        return Err(not_owner());
    }
    let me = state.server_did.to_did_jig_string();
    let current = jig_pipeline::effect::canonical_did_string(&channel.sequencer_did);
    if channel.sequencer_did.is_empty() || jig_pipeline::handshake::same_did(&current, &me) {
        return Err(err(
            StatusCode::CONFLICT,
            "ALREADY_SEQUENCED_HERE",
            "this server sequences the channel already",
        ));
    }
    // Rule 11a: a slug names one channel per sequencer. This server orders
    // another channel of this slug, archived or not, so the channel cannot
    // move here under it; its owner renames it first.
    if store
        .slug_held_by(store.local_sequencer(), &channel.slug, &channel.id)
        .map_err(persist_err)?
        || store
            .slug_held_by(&me, &channel.slug, &channel.id)
            .map_err(persist_err)?
    {
        return Err(err(
            StatusCode::CONFLICT,
            "SLUG_TAKEN",
            format!(
                "this server already orders a channel `{}`, archived or not; \
                 rename the channel before moving it here",
                channel.slug
            ),
        ));
    }
    let held = store
        .contract_offers_for(&channel.id, &current, Side::Follower, OfferState::Accepted)
        .map_err(persist_err)?
        .into_iter()
        .next()
        .ok_or_else(|| {
            err(
                StatusCode::CONFLICT,
                "NO_SHARE",
                "this server holds no accepted share of the channel to move",
            )
        })?;
    let offer = ContractOffer::from_envelope(&held.offer).map_err(persist_err)?;
    let head_seq = store
        .chain_head_seq(&channel.id)
        .map_err(persist_err)?
        .ok_or_else(|| {
            err(
                StatusCode::CONFLICT,
                "NO_CHAIN",
                "this server holds none of the channel",
            )
        })?;
    let head = store
        .ingest_record_bytes(&channel.id, head_seq)
        .map_err(persist_err)?
        .and_then(|b| jig_pipeline::ingest_record::IngestRecord::decode(&b).ok())
        .ok_or_else(|| persist_err("the head record does not read"))?;
    let contracts = Contracts::new(&state);
    let manifest = contracts.manifest_ref().map_err(persist_err)?;
    let accept = ContractAccept::sign_move(
        &state.ingest_ctx.server_key,
        &offer,
        manifest,
        contracts.attested(),
        // Bot DIDs and policy approvals come with lane C's installs (rule
        // 11b); until then a moved channel has neither.
        Vec::new(),
        Vec::new(),
    );
    Ok(axum::Json(MoveAcceptBody {
        sequencer: me,
        accept: b64(&accept.envelope),
        head_seq,
        head_hash: hex::encode(head.hash()),
    }))
}

/// The routes of a sequencer move.
pub fn build_move_router(state: Arc<AppState>) -> axum::Router {
    axum::Router::new()
        .route(
            "/api/v1/channels/{channel}/move-accept",
            axum::routing::post(issue_move_accept),
        )
        .with_state(state)
}

/// What the operator asks of this server's contracts, as
/// `jig-server contracts ...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// Every offer this server made or received.
    List,
    /// Accept a held offer.
    Accept(String),
    /// Refuse a held offer.
    Refuse(String),
    /// End a live share, on either side.
    End(String),
}

/// Record the operator's decision in `store`, and say what was done. The
/// running server acts on it within [`DECIDE_EVERY`]: it holds the key that
/// signs, and the connection to the other side, so this needs neither.
///
/// An offer is named by its id in hex, or by a prefix of it that names one
/// offer. `federation` is the server's configured federation: listing names
/// a moved channel that waits on a server not among its peers.
pub fn operate(
    store: &SqliteStore,
    federation: &FederationSection,
    operation: Operation,
) -> anyhow::Result<String> {
    let (id, side, from, to, verb) = match operation {
        Operation::List => return list(store, federation),
        Operation::Accept(id) => (
            id,
            Some(Side::Follower),
            OfferState::Held,
            OfferState::Accepting,
            "accepted",
        ),
        Operation::Refuse(id) => (
            id,
            Some(Side::Follower),
            OfferState::Held,
            OfferState::Refusing,
            "refused",
        ),
        Operation::End(id) => (id, None, OfferState::Accepted, OfferState::Ending, "ended"),
    };
    let offer = find(store, &id)?;
    if side.is_some_and(|side| side != offer.side) || offer.state != from {
        anyhow::bail!(
            "offer {} is {} on the {} side; only {} offers{} can be {verb}",
            hex(&offer.offer_id),
            offer.state.as_str(),
            offer.side.as_str(),
            from.as_str(),
            if side.is_some() {
                " this server received"
            } else {
                ""
            },
        );
    }
    if !store.move_contract_offer(&offer.offer_id, from, to, None)? {
        anyhow::bail!(
            "offer {} changed while this ran; list it again",
            hex(&offer.offer_id)
        );
    }
    Ok(format!(
        "offer {} will be {verb} by the running server within {} seconds",
        hex(&offer.offer_id),
        DECIDE_EVERY.as_secs()
    ))
}

fn list(store: &SqliteStore, federation: &FederationSection) -> anyhow::Result<String> {
    let offers = store.list_contract_offers()?;
    if offers.is_empty() {
        return Ok("no contract offers".to_string());
    }
    let mut lines = offers
        .iter()
        .map(|o| {
            format!(
                "{}  {:<8} {:<10} {:<6} peer {}  channel {}",
                hex(&o.offer_id),
                o.side.as_str(),
                o.state.as_str(),
                o.grant.as_str(),
                o.peer_did,
                o.channel_id
            )
        })
        .collect::<Vec<_>>();
    // A carried channel that cannot take its owner's next record, and why
    // (deploy/README.md, "A stalled carried channel").
    lines.extend(
        store
            .carried_stalls()?
            .iter()
            .map(|stall| format!("stalled: {stall}")),
    );
    // A carried channel stopped at a block kind this version does not
    // implement (JEP-0005 rule 14c): upgrading takes it on again.
    lines.extend(
        store
            .carried_upgrades()?
            .iter()
            .map(|stop| format!("needs upgrade: {stop}")),
    );
    // A carried channel whose owner moved it to a server this one does not
    // take records from (JEP-0005 rule 11a): adding that server as a peer
    // takes it on again. A channel stopped at a fork (rule 14) takes
    // nothing for the move, so it waits on no peer.
    lines.extend(
        store
            .pending_moves()?
            .iter()
            .filter(|(channel_id, moved)| {
                crate::v0_0_2_stream::move_peer(federation, &moved.sequencer).is_none()
                    && store.chain_evidence(channel_id).is_ok_and(|e| e.is_empty())
            })
            .map(|(channel_id, moved)| {
                format!(
                    "needs peer: channel {channel_id} moved to {}, which is not a \
                     configured peer; add it to [federation] peers",
                    moved.sequencer
                )
            }),
    );
    Ok(lines.join("\n"))
}

/// The one offer whose hex id starts with `prefix`.
fn find(store: &SqliteStore, prefix: &str) -> anyhow::Result<StoredOffer> {
    let prefix = prefix.trim().to_ascii_lowercase();
    if prefix.len() < 8 || !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("`{prefix}` is not an offer id: give at least 8 of its hex digits");
    }
    let mut found = store
        .list_contract_offers()?
        .into_iter()
        .filter(|o| hex(&o.offer_id).starts_with(&prefix));
    match (found.next(), found.next()) {
        (Some(offer), None) => Ok(offer),
        (None, _) => anyhow::bail!("no offer id starts with {prefix}"),
        (Some(_), Some(_)) => anyhow::bail!("more than one offer id starts with {prefix}"),
    }
}

fn hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn violation(why: impl std::fmt::Display) -> CloseReason {
    CloseReason {
        code: jig_pipeline::handshake::close::PROTOCOL_VIOLATION,
        reason: format!("contract: {why}"),
    }
}

fn send_on(out: &PeerSender, kind: &str, body: Vec<u8>) {
    if let Err(e) = out.send(kind, body) {
        tracing::info!(kind, "contract frame not sent: {e}");
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The manifest of a stored block's bundle.
fn manifest_of(bundle_bytes: &[u8]) -> anyhow::Result<BlockManifest> {
    let (manifest_bytes, _code): (Vec<u8>, Vec<u8>) = serde_json::from_slice(bundle_bytes)?;
    Ok(serde_json::from_slice(&manifest_bytes)?)
}

/// The servers holding a live share of `channel_id` before record `seq` of
/// its chain, each with its grant, as the chain records them (rule 10): a
/// `contract-accept` with no later `contract-end` for the same server.
pub(crate) fn live_followers_before(
    store: &SqliteStore,
    channel_id: &str,
    seq: u64,
) -> anyhow::Result<Vec<(String, Grant)>> {
    let mut live: std::collections::BTreeMap<String, ([u8; 32], Grant)> = Default::default();
    let mut from = 0;
    'chain: loop {
        let page = store.list_ingest_records_by_id(channel_id, from, 200)?;
        let Some(last) = page.last() else { break };
        from = last.seq + 1;
        for record in &page {
            if record.seq >= seq {
                break 'chain;
            }
            let Some(block) = store.get_block(&record.block_cid)? else {
                continue;
            };
            let kind = block.block_kind.parse::<BlockKind>().ok();
            if !matches!(
                kind,
                Some(BlockKind::ContractAccept | BlockKind::ContractEnd)
            ) {
                continue;
            }
            let manifest = manifest_of(&block.bundle_bytes)?;
            let Some(to) = manifest
                .metadata
                .get(contracts::TO_KEY)
                .and_then(|v| v.as_str())
                .map(jig_pipeline::effect::canonical_did_string)
            else {
                continue;
            };
            if kind == Some(BlockKind::ContractEnd) {
                // An end closes the share it names, and only that one: an
                // end of an older offer leaves a later accept live.
                let ended = contracts::envelope(&manifest, contracts::END_KEY)
                    .ok()
                    .and_then(|e| ContractEnd::from_envelope(&e).ok())
                    .map(|e| e.offer_id);
                if let Some(ended) = ended
                    && live.get(&to).is_some_and(|(id, _)| *id == ended)
                {
                    live.remove(&to);
                }
                continue;
            }
            let offer = manifest
                .metadata
                .get(contracts::OFFER_KEY)
                .and_then(|v| v.as_str())
                .and_then(|o| base64::engine::general_purpose::STANDARD.decode(o).ok())
                .and_then(|o| ContractOffer::from_envelope(&o).ok());
            if let Some(offer) = offer {
                live.insert(to, (offer.offer_id, offer.grant));
            }
        }
    }
    Ok(live
        .into_iter()
        .map(|(to, (_, grant))| (to, grant))
        .collect())
}

/// The DID a creation block names as its channel's sequencer, canonical.
fn named_sequencer(creation_block: &[u8]) -> Option<String> {
    let (manifest, _) = creation_of(creation_block)?;
    manifest
        .metadata
        .get(jig_pipeline::ingest::SEQUENCER_KEY)
        .and_then(|v| v.as_str())
        .map(jig_pipeline::effect::canonical_did_string)
}

/// `links` cut to the part that leads from the DID `offer`'s creation block
/// names to the offer's signer (JEP-0012, as a welcome's chain is checked):
/// `None` when they do not, or the block names its signer already.
fn proven_key_links(offer: &ContractOffer, links: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let named = named_sequencer(&offer.creation_block)?;
    if jig_pipeline::handshake::same_did(&named, &offer.owner) {
        return None;
    }
    let chain: Vec<String> = links.iter().map(|l| b64(l)).collect();
    match jig_pipeline::handshake::chain_moves(&chain, &named, &offer.owner) {
        Ok(kept) => Some(links[links.len() - kept.len()..].to_vec()),
        Err(reason) => {
            tracing::info!(
                owner = %offer.owner,
                channel = %offer.channel_id,
                "an offer's key links do not lead from its channel's sequencer: {reason}"
            );
            None
        }
    }
}

/// A creation block as an offer carries it, and the CID it hashes to.
fn creation_of(bundle_bytes: &[u8]) -> Option<(BlockManifest, Cid)> {
    let (manifest_bytes, code_bytes): (Vec<u8>, Vec<u8>) =
        serde_json::from_slice(bundle_bytes).ok()?;
    let cid = BlockBundle {
        manifest_bytes: &manifest_bytes,
        code_bytes: &code_bytes,
        resources: vec![],
    }
    .block_cid()
    .ok()?;
    Some((serde_json::from_slice(&manifest_bytes).ok()?, cid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use jig_config::v0_0_2_server::{AttestedSuffixConfig, JigServerConfig};
    use jig_pipeline::ingest::IngestError;

    fn did_of(key: &SigningKey) -> String {
        Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string()
    }

    fn peer(url: &str, expected_did: String, offers: OfferPolicy) -> FederationPeer {
        FederationPeer {
            url: url.trim_end_matches("/api/v1/ws").to_string(),
            expected_did,
            alias: None,
            publish: false,
            quota: None,
            offers,
        }
    }

    fn state_with(peers: Vec<FederationPeer>, attested: &[&str]) -> AppState {
        state_tuned(peers, attested, |_| {})
    }

    /// [`state_with`], with `tune` applied to the configuration first.
    fn state_tuned(
        peers: Vec<FederationPeer>,
        attested: &[&str],
        tune: impl FnOnce(&mut JigServerConfig),
    ) -> AppState {
        let mut config = JigServerConfig::default();
        config.federation.dangerously_allow_plaintext_federation = true;
        config.federation.peers = peers;
        config.federation.attested_suffixes = attested
            .iter()
            .map(|s| AttestedSuffixConfig {
                suffix: s.to_string(),
                root: "dns".to_string(),
            })
            .collect();
        tune(&mut config);
        AppState::for_test_with_config(config).unwrap()
    }

    async fn serve(state: AppState) -> (Arc<AppState>, String) {
        let state = Arc::new(state);
        let app = axum::Router::new()
            .route(
                "/api/v1/ws",
                axum::routing::get(crate::v0_0_2_ws::ws_handler),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/api/v1/ws", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (state, url)
    }

    async fn eventually<T>(what: &str, f: impl Fn() -> Option<T>) -> T {
        for _ in 0..500 {
            if let Some(t) = f() {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}");
    }

    /// An owning server and a follower, connected, each running its side of
    /// the contract. The follower takes the owner's offers as `offers` says.
    struct Pair {
        owner: Arc<AppState>,
        follower: Arc<AppState>,
        follows: Contracts,
        user: SigningKey,
        /// The owner's dial to the follower.
        dial: tokio::task::JoinHandle<anyhow::Result<()>>,
    }

    async fn pair(offers: OfferPolicy) -> Pair {
        pair_with(offers, None).await
    }

    /// [`pair`], with the follower holding the owner to `quota`.
    async fn pair_with(
        offers: OfferPolicy,
        quota: Option<jig_config::v0_0_2_server::PeerQuotaConfig>,
    ) -> Pair {
        pair_tuned(offers, quota, |_| {}).await
    }

    /// [`pair_with`], with `tune` applied to the owner's configuration.
    async fn pair_tuned(
        offers: OfferPolicy,
        quota: Option<jig_config::v0_0_2_server::PeerQuotaConfig>,
        tune: impl FnOnce(&mut JigServerConfig),
    ) -> Pair {
        let mut owner = state_tuned(vec![], &[], tune);
        let follower = state_with(
            vec![FederationPeer {
                quota,
                ..peer(
                    "ws://127.0.0.1:1",
                    owner.server_did.to_did_jig_string(),
                    offers,
                )
            }],
            &[],
        );
        let (follower, url) = serve(follower).await;
        let to_follower = peer(
            &url,
            follower.server_did.to_did_jig_string(),
            OfferPolicy::Hold,
        );
        owner.config.federation.peers = vec![to_follower.clone()];
        let owner = Arc::new(owner);
        crate::v0_0_2_manifest_log::publish(&owner).await.unwrap();
        crate::v0_0_2_manifest_log::publish(&follower)
            .await
            .unwrap();
        // No timers: each test acts on decisions when it means to.
        handle(&owner);
        let follows = handle(&follower);
        let dial = tokio::spawn({
            let owner = owner.clone();
            async move { crate::v0_0_2_federation::connect_and_relay(&owner, &to_follower).await }
        });
        eventually("the connection", || {
            (owner.peers.sender_for(&follower.server_did).is_some()
                && follower.peers.sender_for(&owner.server_did).is_some())
            .then_some(())
        })
        .await;
        Pair {
            owner,
            follower,
            follows,
            user: SigningKey::from_bytes(&rand::random()),
            dial,
        }
    }

    /// Sign a block as `key` and ingest it on `state`, as a client would.
    async fn post(
        state: &AppState,
        key: &SigningKey,
        kind: BlockKind,
        meta: serde_json::Value,
    ) -> Result<String, IngestError> {
        post_at(state, key, kind, meta, None).await
    }

    /// [`post`], with the author's clock at `hlc`.
    async fn post_at(
        state: &AppState,
        key: &SigningKey,
        kind: BlockKind,
        mut meta: serde_json::Value,
        hlc: Option<jig_core::HlcTimestamp>,
    ) -> Result<String, IngestError> {
        use ed25519_dalek::Signer as _;
        // A channel-create names the server it is created on.
        if kind == BlockKind::ChannelCreate
            && meta.get(jig_pipeline::ingest::SEQUENCER_KEY).is_none()
        {
            meta[jig_pipeline::ingest::SEQUENCER_KEY] =
                serde_json::json!(state.server_did.to_did_jig_string());
        }
        let mut builder = BlockManifest::builder()
            .version(semver::Version::new(0, 1, 0))
            .author(Author {
                did: did_of(key).into(),
                public_key: None,
                roles: vec![],
            });
        if let serde_json::Value::Object(map) = meta {
            for (k, v) in map {
                builder = builder.metadata_entry(&k, v);
            }
        }
        let mut manifest = builder.build().unwrap().with_kind(kind);
        if let Some(hlc) = hlc {
            manifest = manifest.with_hlc(hlc);
        }
        let manifest_bytes = manifest.to_canonical_bytes().unwrap();
        let code_bytes: Vec<u8> = Vec::new();
        let sig = key
            .sign(&serde_json::to_vec(&(&manifest_bytes, &code_bytes)).unwrap())
            .to_bytes()
            .to_vec();
        let bundle = BlockBundle {
            manifest_bytes: &manifest_bytes,
            code_bytes: &code_bytes,
            resources: vec![],
        };
        ingest(
            &state.ingest_ctx,
            bundle,
            sig,
            IngestSource::LocalClient {
                conn_id: 1,
                tiers: true,
            },
        )
        .await
    }

    impl Pair {
        async fn channel(&self) -> String {
            post(
                &self.owner,
                &self.user,
                BlockKind::ChannelCreate,
                serde_json::json!({"slug": "#shared", "tier": "public"}),
            )
            .await
            .unwrap()
        }

        async fn share(&self, channel: &str, grant: &str) {
            post(
                &self.owner,
                &self.user,
                BlockKind::ChannelShare,
                serde_json::json!({
                    "channel_id": channel,
                    "to": self.follower.server_did.to_did_jig_string(),
                    "grant": grant,
                }),
            )
            .await
            .unwrap();
        }

        /// The follower's operator decides.
        fn decide(&self, operation: Operation) -> Result<String, String> {
            operate(
                &self.follower.ingest_ctx.store,
                &self.follower.config.federation,
                operation,
            )
            .map_err(|e| e.to_string())
        }

        /// The offers on `side` of `channel` in `state`.
        fn offers(&self, side: Side, channel: &str, state: OfferState) -> Vec<StoredOffer> {
            let (store, peer) = match side {
                Side::Owner => (&self.owner.ingest_ctx.store, &self.follower.server_did),
                Side::Follower => (&self.follower.ingest_ctx.store, &self.owner.server_did),
            };
            store
                .contract_offers_for(channel, &peer.to_did_jig_string(), side, state)
                .unwrap()
        }

        /// Wait for one offer on each side of `channel` in `state`.
        async fn both(&self, channel: &str, state: OfferState) -> (StoredOffer, StoredOffer) {
            eventually(&format!("an offer {state:?} on both sides"), || {
                let ours = self.offers(Side::Owner, channel, state);
                let theirs = self.offers(Side::Follower, channel, state);
                match (ours.as_slice(), theirs.as_slice()) {
                    ([o], [t]) => Some((o.clone(), t.clone())),
                    _ => None,
                }
            })
            .await
        }
    }

    /// The kinds of `channel`'s blocks on `state`, in chain order.
    fn kinds_in(state: &AppState, channel: &str) -> Vec<(String, BlockManifest)> {
        let store = &state.ingest_ctx.store;
        store
            .list_ingest_records_by_id(channel, 0, 100)
            .unwrap()
            .iter()
            .map(|r| {
                let block = store.get_block(&r.block_cid).unwrap().unwrap();
                (block.block_kind, manifest_of(&block.bundle_bytes).unwrap())
            })
            .collect()
    }

    async fn record_of(state: &AppState, channel: &str, kind: BlockKind) -> BlockManifest {
        eventually(&format!("a {kind:?} record"), || {
            kinds_in(state, channel)
                .into_iter()
                .rev()
                .find(|(k, _)| k == kind.as_str())
                .map(|(_, m)| m)
        })
        .await
    }

    #[tokio::test]
    async fn a_share_with_a_peer_is_offered_accepted_and_recorded() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.channel().await;
        p.share(&channel, "write").await;

        let (ours, theirs) = p.both(&channel, OfferState::Accepted).await;
        assert_eq!(ours.offer_id, theirs.offer_id);
        assert_eq!((ours.grant, theirs.grant), (Grant::Write, Grant::Write));
        assert_eq!(
            ours.answer, theirs.answer,
            "both hold the follower's signed accept"
        );

        // The owner's log shows which server carries the channel, with the
        // signed messages a member can check (rule 10).
        let record = record_of(&p.owner, &channel, BlockKind::ContractAccept).await;
        assert_eq!(
            contracts::check_record(
                BlockKind::ContractAccept,
                &record,
                &channel.parse().unwrap(),
                &p.owner.server_did.to_did_jig_string(),
            ),
            Ok(())
        );
        let accept = ContractAccept::from_envelope(
            &contracts::envelope(&record, contracts::ACCEPT_KEY).unwrap(),
        )
        .unwrap();
        assert_eq!(accept.server, p.follower.server_did.to_did_jig_string());
        // The offer carried the channel's creation block and its head.
        let offer = ContractOffer::from_envelope(&ours.offer).unwrap();
        assert_eq!(
            creation_of(&offer.creation_block).unwrap().1.to_string(),
            channel
        );
        let cited = p.follower.manifest.read().unwrap().clone().unwrap();
        assert_eq!(
            (accept.manifest.cid.to_string(), accept.manifest.seq),
            (cited.cid, cited.seq),
            "the follower cites its own manifest"
        );
    }

    /// A share goes to the server it names and to no one else: another peer
    /// connected to the owner receives nothing of it.
    #[tokio::test]
    async fn a_share_reaches_only_the_server_it_names() {
        let p = pair(OfferPolicy::Accept).await;
        let bystander = Did::from_ed25519_pubkey(&[11; 32]);
        let (to_bystander, mut bystander_rx) = PeerSender::new(bystander);
        p.owner.peers.register(to_bystander);
        let channel = p.channel().await;
        p.share(&channel, "write").await;
        p.both(&channel, OfferState::Accepted).await;
        record_of(&p.owner, &channel, BlockKind::ContractAccept).await;
        assert!(
            bystander_rx.try_recv().is_err(),
            "the other peer was sent nothing"
        );
    }

    /// Design 5.7: a share naming a server that is not a configured peer
    /// fails visibly in the channel's log, and nothing is sent.
    #[tokio::test]
    async fn a_share_naming_an_unlisted_server_is_refused_in_the_log() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.channel().await;
        let stranger = did_of(&SigningKey::from_bytes(&[7; 32]));
        post(
            &p.owner,
            &p.user,
            BlockKind::ChannelShare,
            serde_json::json!({"channel_id": channel, "to": stranger, "grant": "read"}),
        )
        .await
        .unwrap();
        let record = record_of(&p.owner, &channel, BlockKind::ContractRefuse).await;
        assert_eq!(record.metadata["code"], "NOT_A_PEER");
        assert_eq!(record.metadata["to"], stranger.as_str());
        assert!(!record.metadata.contains_key("offer"), "no offer was made");
        assert!(
            p.owner
                .ingest_ctx
                .store
                .contract_offers_in(Side::Owner, OfferState::Offered)
                .unwrap()
                .is_empty()
        );
    }

    /// JEP-0014 rules 12 and 13: a `private` channel never leaves its
    /// owner's server. Its share is refused when posted, and nothing is sent.
    #[tokio::test]
    async fn a_private_channel_is_not_offered() {
        let p = pair(OfferPolicy::Accept).await;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let did = jig_core::did::Did::from_ed25519_pubkey(p.user.verifying_key().as_bytes());
        let creator = jig_mls::member::Member::new(&p.user.to_bytes(), &did).unwrap();
        let created = creator.create_group().unwrap();
        let channel = post(
            &p.owner,
            &p.user,
            BlockKind::ChannelCreate,
            serde_json::json!({
                "slug": "#private",
                "tier": "private",
                "suite": "mls",
                "mls_group_info": b64(&created.group_info),
                "mls_ratchet_tree": b64(&created.ratchet_tree),
            }),
        )
        .await
        .unwrap();
        let shared = post(
            &p.owner,
            &p.user,
            BlockKind::ChannelShare,
            serde_json::json!({
                "channel_id": channel,
                "to": p.follower.server_did.to_did_jig_string(),
                "grant": "read",
            }),
        )
        .await;
        match shared {
            Err(e) => assert!(e.to_string().contains("stays on the server"), "{e}"),
            Ok(cid) => panic!("the share landed: {cid}"),
        }
        assert!(
            p.owner
                .ingest_ctx
                .store
                .contract_offers_in(Side::Owner, OfferState::Offered)
                .unwrap()
                .is_empty(),
            "no offer was made"
        );
    }

    /// The default: an offer waits for the operator, who may accept it.
    #[tokio::test]
    async fn an_offer_is_held_until_the_operator_answers() {
        let p = pair(OfferPolicy::Hold).await;
        let channel = p.channel().await;
        p.share(&channel, "read").await;
        let held = eventually("a held offer", || {
            p.offers(Side::Follower, &channel, OfferState::Held).pop()
        })
        .await;
        assert_eq!(
            p.offers(Side::Owner, &channel, OfferState::Offered).len(),
            1
        );
        let id = hex(&held.offer_id);
        let error = p.decide(Operation::End(id.clone())).unwrap_err();
        assert!(
            error.contains("only accepted offers can be ended"),
            "{error}"
        );

        // The operator's decision, by a prefix of the id; the running server
        // acts on it.
        p.decide(Operation::Accept(id[..12].to_string())).unwrap();
        assert_eq!(
            p.offers(Side::Follower, &channel, OfferState::Accepting)
                .len(),
            1
        );
        p.follows.act_on_decisions().await;
        p.both(&channel, OfferState::Accepted).await;
        record_of(&p.owner, &channel, BlockKind::ContractAccept).await;
        let error = p.decide(Operation::Refuse(id)).unwrap_err();
        assert!(error.contains("is accepted"), "answered once: {error}");
    }

    /// An offer the operator moved on while it was being accepted (a
    /// re-offer read as held, then refused) gets no accept: the accept is
    /// sent only when the offer itself moves to accepted.
    #[tokio::test]
    async fn an_offer_moved_meanwhile_is_not_accepted() {
        let p = pair(OfferPolicy::Hold).await;
        let channel = p.channel().await;
        p.share(&channel, "read").await;
        let held = eventually("a held offer", || {
            p.offers(Side::Follower, &channel, OfferState::Held).pop()
        })
        .await;
        p.decide(Operation::Refuse(hex(&held.offer_id))).unwrap();
        let offer = ContractOffer::from_envelope(&held.offer).unwrap();
        assert!(p.follows.accept(&offer, OfferState::Held).is_err());
        assert_eq!(
            p.offers(Side::Follower, &channel, OfferState::Refusing)
                .len(),
            1,
            "still the operator's refusal"
        );
    }

    #[tokio::test]
    async fn an_operator_refusal_is_recorded_by_the_owner() {
        let p = pair(OfferPolicy::Hold).await;
        let channel = p.channel().await;
        p.share(&channel, "member").await;
        let held = eventually("a held offer", || {
            p.offers(Side::Follower, &channel, OfferState::Held).pop()
        })
        .await;
        p.decide(Operation::Refuse(hex(&held.offer_id))).unwrap();
        p.follows.act_on_decisions().await;
        p.both(&channel, OfferState::Refused).await;
        let record = record_of(&p.owner, &channel, BlockKind::ContractRefuse).await;
        assert_eq!(record.metadata["code"], "POLICY_REFUSED");
        let refuse = ContractRefuse::from_envelope(
            &contracts::envelope(&record, contracts::REFUSE_KEY).unwrap(),
        )
        .unwrap();
        assert_eq!(refuse.server, p.follower.server_did.to_did_jig_string());
    }

    /// Rule 11: either side ends a live share, and the owner records it.
    #[tokio::test]
    async fn either_side_ends_a_share() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.channel().await;

        // The follower ends it.
        p.share(&channel, "write").await;
        let (_, theirs) = p.both(&channel, OfferState::Accepted).await;
        p.decide(Operation::End(hex(&theirs.offer_id))).unwrap();
        p.follows.act_on_decisions().await;
        p.both(&channel, OfferState::Ended).await;
        let record = record_of(&p.owner, &channel, BlockKind::ContractEnd).await;
        let end =
            ContractEnd::from_envelope(&contracts::envelope(&record, contracts::END_KEY).unwrap())
                .unwrap();
        assert_eq!(end.server, p.follower.server_did.to_did_jig_string());

        // The owner ends the next one, on a `channel-unshare`.
        p.share(&channel, "read").await;
        eventually("the second share", || {
            (p.offers(Side::Owner, &channel, OfferState::Accepted).len() == 1
                && p.offers(Side::Follower, &channel, OfferState::Accepted)
                    .len()
                    == 1)
                .then_some(())
        })
        .await;
        post(
            &p.owner,
            &p.user,
            BlockKind::ChannelUnshare,
            serde_json::json!({
                "channel_id": channel,
                "to": p.follower.server_did.to_did_jig_string(),
            }),
        )
        .await
        .unwrap();
        eventually("both shares ended on both sides", || {
            (p.offers(Side::Owner, &channel, OfferState::Ended).len() == 2
                && p.offers(Side::Follower, &channel, OfferState::Ended).len() == 2)
                .then_some(())
        })
        .await;
        let ends = eventually("two end records", || {
            let ends: Vec<_> = kinds_in(&p.owner, &channel)
                .into_iter()
                .filter(|(k, _)| k == "contract-end")
                .collect();
            (ends.len() == 2).then_some(ends)
        })
        .await;
        let last = ContractEnd::from_envelope(
            &contracts::envelope(&ends[1].1, contracts::END_KEY).unwrap(),
        )
        .unwrap();
        assert_eq!(last.server, p.owner.server_did.to_did_jig_string());
    }

    /// Rule 11: a grant changes by a new offer and accept, which replaces
    /// the old grant on both sides.
    #[tokio::test]
    async fn a_new_offer_with_another_grant_replaces_the_old() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.channel().await;
        p.share(&channel, "read").await;
        let (first, _) = p.both(&channel, OfferState::Accepted).await;
        p.share(&channel, "member").await;
        let (ours, theirs) = eventually("the second share accepted", || {
            let ours = p.offers(Side::Owner, &channel, OfferState::Accepted);
            let theirs = p.offers(Side::Follower, &channel, OfferState::Accepted);
            match (ours.as_slice(), theirs.as_slice()) {
                ([o], [t]) if o.offer_id != first.offer_id && t.offer_id == o.offer_id => {
                    Some((o.clone(), t.clone()))
                }
                _ => None,
            }
        })
        .await;
        assert_eq!((ours.grant, theirs.grant), (Grant::Member, Grant::Member));
        assert_eq!(
            p.offers(Side::Owner, &channel, OfferState::Superseded)
                .iter()
                .map(|o| o.offer_id)
                .collect::<Vec<_>>(),
            [first.offer_id]
        );
        assert_eq!(
            p.offers(Side::Follower, &channel, OfferState::Superseded)
                .len(),
            1
        );
    }

    // ---- Offers a follower cannot honour ------------------------------------

    /// A follower that lists `owner` as a peer (accepting its offers) and
    /// attests `Names.Example.org`.
    fn follower_of(owner: &SigningKey) -> (AppState, Contracts) {
        let state = state_with(
            vec![peer("ws://127.0.0.1:1", did_of(owner), OfferPolicy::Accept)],
            &["Names.Example.org"],
        );
        let contracts = Contracts::new(&state);
        (state, contracts)
    }

    /// A creation block, as an offer carries it, and its CID.
    fn creation(owner: &SigningKey, meta: serde_json::Value) -> (Vec<u8>, Cid) {
        let mut builder = BlockManifest::builder()
            .version(semver::Version::new(0, 1, 0))
            .author(Author {
                did: "did:jig:zCreator".into(),
                public_key: None,
                roles: vec![],
            })
            .metadata_entry("slug", serde_json::json!("#theirs"))
            .metadata_entry("sequencer", serde_json::json!(did_of(owner)));
        if let serde_json::Value::Object(map) = meta {
            for (k, v) in map {
                builder = builder.metadata_entry(&k, v);
            }
        }
        let manifest_bytes = builder
            .build()
            .unwrap()
            .with_kind(BlockKind::ChannelCreate)
            .to_canonical_bytes()
            .unwrap();
        let bytes = serde_json::to_vec(&(&manifest_bytes, Vec::<u8>::new())).unwrap();
        let cid = creation_of(&bytes).unwrap().1;
        (bytes, cid)
    }

    fn offer_to(
        follower: &AppState,
        owner: &SigningKey,
        (creation_block, channel_id): (Vec<u8>, Cid),
        attested_suffixes: &[AttestedSuffix],
    ) -> ContractOffer {
        ContractOffer::sign(
            owner,
            &follower.server_did.to_did_jig_string(),
            channel_id,
            Grant::Write,
            creation_block,
            b"head".to_vec(),
            ManifestRef {
                cid: channel_id,
                seq: 0,
            },
            attested_suffixes.to_vec(),
        )
    }

    /// Offer `offer` from `owner` to `contracts` on a connection, and return
    /// the code of the refusal it answers with, if it refuses.
    fn answer_to(
        contracts: &Contracts,
        owner: &SigningKey,
        offer: &ContractOffer,
    ) -> Option<String> {
        let (out, mut rx) =
            PeerSender::new(Did::from_ed25519_pubkey(owner.verifying_key().as_bytes()));
        contracts
            .on_peer_frame(out.peer(), OFFER_FRAME, &offer.envelope, &out)
            .unwrap();
        let jig_pipeline::Frame::Peer { kind, body } = rx.try_recv().ok()?.frame else {
            panic!("a peer frame");
        };
        assert_eq!(kind, ANSWER_FRAME);
        ContractRefuse::from_envelope(&body)
            .ok()
            .map(|r| r.code.as_str().to_string())
    }

    #[tokio::test]
    async fn offers_a_follower_cannot_honour_are_refused() {
        let owner = SigningKey::from_bytes(&[3; 32]);
        let (follower, contracts) = follower_of(&owner);
        crate::v0_0_2_manifest_log::publish(&Arc::new(follower.clone()))
            .await
            .unwrap();
        let none = serde_json::json!({});

        // Honourable: accepted (no refusal), and answered again the same way.
        let good = offer_to(&follower, &owner, creation(&owner, none.clone()), &[]);
        assert_eq!(answer_to(&contracts, &owner, &good), None);
        assert_eq!(answer_to(&contracts, &owner, &good), None, "answered again");

        // A creation block naming no sequencer binds to no server: no client
        // could prove the channel carried.
        let unbound = creation(&owner, serde_json::json!({"sequencer": null}));
        assert_eq!(
            answer_to(
                &contracts,
                &owner,
                &offer_to(&follower, &owner, unbound, &[])
            )
            .as_deref(),
            Some("POLICY_REFUSED")
        );
        // Rule 9: a suite this server does not carry, with no fallback.
        let suite = creation(&owner, serde_json::json!({"suite": "pq-mls-2"}));
        assert_eq!(
            answer_to(&contracts, &owner, &offer_to(&follower, &owner, suite, &[])).as_deref(),
            Some("UNSUPPORTED_SUITE")
        );
        // JEP-0014 rules 12 and 13: `private` and `server` stay on their
        // owner's server; `shared` crosses.
        for (tier, refused) in [("private", true), ("server", true), ("shared", false)] {
            let offered = creation(&owner, serde_json::json!({"tier": tier, "suite": "mls"}));
            assert_eq!(
                answer_to(
                    &contracts,
                    &owner,
                    &offer_to(&follower, &owner, offered, &[])
                )
                .as_deref(),
                refused.then_some("POLICY_REFUSED"),
                "{tier}"
            );
        }
        // A suffix this server attests (`dns`, as `Names.Example.org`): the
        // same claim from the owner is no conflict, and the same suffix under
        // another authority is.
        let same = offer_to(
            &follower,
            &owner,
            creation(&owner, serde_json::json!({"v": 3})),
            &[AttestedSuffix::dns(
                "names.example.org",
                "names.example.org",
            )],
        );
        assert_eq!(
            answer_to(&contracts, &owner, &same),
            None,
            "one claim, accepted"
        );
        let other = offer_to(
            &follower,
            &owner,
            creation(&owner, serde_json::json!({"v": 1})),
            &[AttestedSuffix::config(
                "names.example.org",
                [did_of(&owner)],
            )],
        );
        assert_eq!(
            answer_to(&contracts, &owner, &other).as_deref(),
            Some("SUFFIX_CONFLICT")
        );
        // A creation block that is not the channel's, and one naming another
        // sequencer.
        let (bytes, _) = creation(&owner, serde_json::json!({"v": 2}));
        let wrong_id = offer_to(&follower, &owner, (bytes, good.channel_id), &[]);
        assert_eq!(
            answer_to(&contracts, &owner, &wrong_id).as_deref(),
            Some("POLICY_REFUSED")
        );
        let elsewhere = creation(
            &owner,
            serde_json::json!({"sequencer": did_of(&SigningKey::from_bytes(&[8; 32]))}),
        );
        assert_eq!(
            answer_to(
                &contracts,
                &owner,
                &offer_to(&follower, &owner, elsewhere, &[])
            )
            .as_deref(),
            Some("POLICY_REFUSED")
        );

        // Rule 17: an owner that is not a configured peer.
        let stranger = SigningKey::from_bytes(&[4; 32]);
        let unlisted = offer_to(&follower, &stranger, creation(&stranger, none), &[]);
        assert_eq!(
            answer_to(&contracts, &stranger, &unlisted).as_deref(),
            Some("NOT_A_PEER")
        );
    }

    /// Only a configured peer is a source of a channel's records: an entry
    /// from any other DID lands nothing, even for a channel this server
    /// follows, so the owner's signature on a move never makes an unlisted
    /// server a source (JEP-0005 rule 11a).
    #[tokio::test]
    async fn records_from_a_peer_that_is_not_configured_land_nothing() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        // Caught up, then the link cut, so nothing else lands meanwhile.
        let head = p.caught_up(&channel).await;
        p.dial.abort();
        eventually("the link down", || {
            p.follower
                .peers
                .sender_for(&p.owner.server_did)
                .is_none()
                .then_some(())
        })
        .await;
        p.text(&channel, "past the head").await;
        let records = Contracts::new(&p.owner)
            .stream
            .records_from(&channel, head + 1)
            .unwrap()
            .unwrap();
        // The owner's own records, which pass every other check, from a
        // follower whose operator no longer lists the owner.
        let mut unlisted = (*p.follower).clone();
        unlisted.config.federation.peers.clear();
        Contracts::new(&unlisted)
            .stream
            .land(&p.owner.server_did, records.clone())
            .await;
        assert_eq!(Pair::head(&p.follower, &channel), Some(head));
        p.follows.stream.land(&p.owner.server_did, records).await;
        assert_eq!(Pair::head(&p.follower, &channel), Some(head + 1));
    }

    /// A follower holding a move to a server that is not one of its peers
    /// takes nothing from it, and says so: a warning once per channel and
    /// move, and a line in `contracts list`. Once the operator adds the
    /// server as a peer, the next pull asks it (JEP-0005 rule 11a).
    #[tokio::test]
    async fn a_move_to_a_server_that_is_not_a_peer_waits_and_says_so() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(2).await;
        // The channel moved to another server, kept until the follower holds
        // the head the move cites. That server is connected, but the
        // follower's operator has not listed it.
        let key = SigningKey::from_bytes(&[46; 32]);
        let new = did_of(&key);
        let (out, mut rx) = PeerSender::new(Did::from_did_jig_string(&new).unwrap());
        let _registration = p.follower.peers.register(out);
        let asked = |rx: &mut tokio::sync::mpsc::Receiver<jig_pipeline::envelope::Envelope>| {
            sent(rx)
                .into_iter()
                .filter(|(k, _)| k == crate::v0_0_2_stream::RECORDS_FROM_FRAME)
                .filter_map(|(_, body)| {
                    let value = jig_core::dcbor::decode(&body).ok()?;
                    Some(value.get("channel_id")?.as_text()?.to_string())
                })
                .collect::<Vec<_>>()
        };
        let store = &p.follower.ingest_ctx.store;
        store
            .keep_pending_move_for_tests(&channel, u64::MAX >> 1, &new)
            .unwrap();

        let first = p.follows.stream.move_pulls();
        assert_eq!(first.ask, vec![]);
        assert_eq!(first.reported, vec![(channel.clone(), new.clone())]);
        // Reported once, however often it pulls, and asked nothing.
        p.follows.stream.pull_all();
        p.follows.stream.pull_all();
        assert_eq!(p.follows.stream.move_pulls(), Default::default());
        assert_eq!(asked(&mut rx), Vec::<String>::new());
        let listed = p.decide(Operation::List).unwrap();
        assert!(
            listed.contains(&format!(
                "needs peer: channel {channel} moved to {new}, which is not a configured peer"
            )),
            "{listed}"
        );

        // The operator adds it: the next pull asks it, and nothing is
        // reported or listed as waiting.
        let mut added = (*p.follower).clone();
        added.config.federation.peers.push(peer(
            "ws://127.0.0.1:1/new",
            new.clone(),
            OfferPolicy::Hold,
        ));
        let follows = Contracts::new(&added);
        let pulls = follows.stream.move_pulls();
        assert_eq!(pulls.ask, vec![(channel.clone(), new.clone())]);
        assert_eq!(pulls.reported, vec![]);
        follows.stream.pull_all();
        assert_eq!(asked(&mut rx), vec![channel.clone()]);
        let listed = operate(store, &added.config.federation, Operation::List).unwrap();
        assert!(!listed.contains("needs peer"), "{listed}");
    }

    /// A channel stopped at a fork takes nothing for a kept move, so a move
    /// to a server that is not a peer is not reported as waiting on it.
    #[tokio::test]
    async fn a_forked_channel_reports_no_move_waiting_on_a_peer() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        let new = did_of(&SigningKey::from_bytes(&[47; 32]));
        let store = &p.follower.ingest_ctx.store;
        store
            .keep_pending_move_for_tests(&channel, u64::MAX >> 1, &new)
            .unwrap();
        store
            .execute_for_tests(&format!(
                "INSERT INTO chain_evidence (channel_id, seq, held, offered, found_at)
                 VALUES ('{channel}', 1, x'01', x'02', 0);"
            ))
            .unwrap();
        assert_eq!(p.follows.stream.move_pulls(), Default::default());
        let listed = p.decide(Operation::List).unwrap();
        assert!(!listed.contains("needs peer"), "{listed}");
    }

    /// A whole move between two servers (JEP-0005 rule 11a): the owner asks
    /// the server that carries its channel for a move accept, signs the
    /// `sequencer-set` citing the head it names, and submits it there. That
    /// server takes the channel over and sends the move to the server it
    /// moved from, which from then on refuses writes to the channel with
    /// `SEQUENCER_MOVED`, naming the new sequencer.
    #[tokio::test]
    async fn an_owner_moves_a_channel_to_the_server_that_carries_it() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        p.follows.stream.pull_all();
        p.caught_up(&channel).await;
        let new = p.follower.server_did.to_did_jig_string();

        let (status, body) = ask_move_accept(&p.follower, &channel, &p.user, &new).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        let moved: MoveAcceptBody = serde_json::from_value(body).unwrap();
        let set = jig_core::sequencer_move::SequencerSet {
            channel_id: channel.clone(),
            sequencer: moved.sequencer.clone(),
            head: jig_core::sequencer_move::CitedHead {
                seq: moved.head_seq,
                hash: hex::decode(&moved.head_hash).unwrap().try_into().unwrap(),
            },
            accept: ContractAccept::from_envelope(
                &base64::engine::general_purpose::STANDARD
                    .decode(&moved.accept)
                    .unwrap(),
            )
            .unwrap(),
            reinstalls: vec![],
        };
        let meta = serde_json::Value::Object(set.to_metadata().into_iter().collect());
        let cid = post(&p.follower, &p.user, BlockKind::SequencerSet, meta)
            .await
            .unwrap();
        let record = p
            .follower
            .ingest_ctx
            .store
            .get_ingest_record(&cid)
            .unwrap()
            .unwrap();
        assert_eq!(record.seq, moved.head_seq + 1);
        assert_eq!(record.sequencer, new);

        // The server it moved from learns of it, and refuses writes.
        let old = &p.owner.ingest_ctx.store;
        eventually("the move at the old sequencer", || {
            (!old.channel_moves(&channel).unwrap().is_empty()).then_some(())
        })
        .await;
        let refused = post(
            &p.owner,
            &p.user,
            BlockKind::TextRender,
            serde_json::json!({"channel_id": channel, "body": "too late"}),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&refused, IngestError::SequencerMoved { sequencer, .. } if *sequencer == new),
            "{refused:?}"
        );
        // And the new one sequences it.
        let after = p.text_on(&p.follower, &channel, "after the move").await;
        let next = p
            .follower
            .ingest_ctx
            .store
            .get_ingest_record(&after)
            .unwrap()
            .unwrap();
        assert_eq!(next.seq, record.seq + 1);
    }

    /// A move the old sequencer fails to take for a store error is taken
    /// again there, without waiting for a new connection to bring it again
    /// (JEP-0005 rule 11a).
    #[tokio::test]
    async fn a_move_the_old_sequencer_fails_to_store_is_taken_again() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        p.follows.stream.pull_all();
        p.caught_up(&channel).await;
        let new = p.follower.server_did.to_did_jig_string();
        let (status, body) = ask_move_accept(&p.follower, &channel, &p.user, &new).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        let moved: MoveAcceptBody = serde_json::from_value(body).unwrap();
        let set = jig_core::sequencer_move::SequencerSet {
            channel_id: channel.clone(),
            sequencer: moved.sequencer.clone(),
            head: jig_core::sequencer_move::CitedHead {
                seq: moved.head_seq,
                hash: hex::decode(&moved.head_hash).unwrap().try_into().unwrap(),
            },
            accept: ContractAccept::from_envelope(
                &base64::engine::general_purpose::STANDARD
                    .decode(&moved.accept)
                    .unwrap(),
            )
            .unwrap(),
            reinstalls: vec![],
        };
        // The old sequencer's store refuses the move's first write.
        let old = &p.owner.ingest_ctx.store;
        old.execute_for_tests(
            "CREATE TRIGGER no_moves BEFORE INSERT ON channel_moves
             BEGIN SELECT RAISE(ABORT, 'refused for the test'); END;",
        )
        .unwrap();
        let meta = serde_json::Value::Object(set.to_metadata().into_iter().collect());
        post(&p.follower, &p.user, BlockKind::SequencerSet, meta)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(old.channel_moves(&channel).unwrap().is_empty());
        old.execute_for_tests("DROP TRIGGER no_moves;").unwrap();
        // Taken on the same connection, from the try again.
        eventually("the move at the old sequencer", || {
            (!old.channel_moves(&channel).unwrap().is_empty()).then_some(())
        })
        .await;
    }

    /// A move that arrives while the old sequencer cannot read the channel
    /// is taken as a move, tried again, and not as a follower's frame.
    #[tokio::test]
    async fn a_move_the_old_sequencer_cannot_look_up_is_taken_again() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        p.follows.stream.pull_all();
        p.caught_up(&channel).await;
        let new = p.follower.server_did.to_did_jig_string();
        let (status, body) = ask_move_accept(&p.follower, &channel, &p.user, &new).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        let moved: MoveAcceptBody = serde_json::from_value(body).unwrap();
        let set = jig_core::sequencer_move::SequencerSet {
            channel_id: channel.clone(),
            sequencer: moved.sequencer.clone(),
            head: jig_core::sequencer_move::CitedHead {
                seq: moved.head_seq,
                hash: hex::decode(&moved.head_hash).unwrap().try_into().unwrap(),
            },
            accept: ContractAccept::from_envelope(
                &base64::engine::general_purpose::STANDARD
                    .decode(&moved.accept)
                    .unwrap(),
            )
            .unwrap(),
            reinstalls: vec![],
        };
        // The old sequencer's channel lookup fails while the move arrives.
        let old = &p.owner.ingest_ctx.store;
        old.execute_for_tests("ALTER TABLE channels RENAME TO channels_away;")
            .unwrap();
        let meta = serde_json::Value::Object(set.to_metadata().into_iter().collect());
        post(&p.follower, &p.user, BlockKind::SequencerSet, meta)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(old.channel_moves(&channel).unwrap().is_empty());
        old.execute_for_tests("ALTER TABLE channels_away RENAME TO channels;")
            .unwrap();
        eventually("the move at the old sequencer", || {
            (!old.channel_moves(&channel).unwrap().is_empty()).then_some(())
        })
        .await;

        // Taken once: with the channel back at the old sequencer, the same
        // move sent again moves nothing, as a move at its seq is kept.
        let me = p.owner.server_did.to_did_jig_string();
        old.execute_for_tests(&format!(
            "UPDATE channels SET sequencer_did = '{me}' WHERE id = '{channel}';"
        ))
        .unwrap();
        let seq = Pair::head(&p.follower, &channel).unwrap();
        let frame = Contracts::new(&p.follower)
            .stream
            .records_from(&channel, seq)
            .unwrap()
            .unwrap();
        Contracts::new(&p.owner)
            .stream
            .land(&p.follower.server_did, frame)
            .await;
        let sequencer = old
            .get_channel_by_id(&channel)
            .unwrap()
            .unwrap()
            .sequencer_did;
        assert!(jig_pipeline::handshake::same_did(&sequencer, &me));
    }

    /// A move reaches the servers that were away when it landed (JEP-0005
    /// rule 11a), without the decider sending it again while they are away:
    /// the sequencer it moved from on each new connection, and a follower
    /// with each resend of its re-offer, before the re-offer it judges by
    /// the move.
    #[tokio::test]
    async fn a_move_reaches_the_servers_that_were_away() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        p.follows.stream.pull_all();
        p.caught_up(&channel).await;
        let new = p.follower.server_did.to_did_jig_string();
        let (status, body) = ask_move_accept(&p.follower, &channel, &p.user, &new).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        let moved: MoveAcceptBody = serde_json::from_value(body).unwrap();
        let set = jig_core::sequencer_move::SequencerSet {
            channel_id: channel.clone(),
            sequencer: moved.sequencer.clone(),
            head: jig_core::sequencer_move::CitedHead {
                seq: moved.head_seq,
                hash: hex::decode(&moved.head_hash).unwrap().try_into().unwrap(),
            },
            accept: ContractAccept::from_envelope(
                &base64::engine::general_purpose::STANDARD
                    .decode(&moved.accept)
                    .unwrap(),
            )
            .unwrap(),
            reinstalls: vec![],
        };
        let meta = serde_json::Value::Object(set.to_metadata().into_iter().collect());
        let cid = post(&p.follower, &p.user, BlockKind::SequencerSet, meta)
            .await
            .unwrap();

        // The sequencer it moved from, away: the move stays due for it until
        // a connection to it takes the move. It is a configured peer, as the
        // server a channel was shared from is: a stream sends nothing to any
        // other (DJ 2026-11-26).
        let gone = Did::from_did_jig_string(&did_of(&SigningKey::from_bytes(&[45; 32]))).unwrap();
        let mut follower = (*p.follower).clone();
        follower.config.federation.peers.push(peer(
            "ws://127.0.0.1:1/gone",
            gone.to_did_jig_string(),
            OfferPolicy::Hold,
        ));
        // So is the follower that was away, further down.
        follower.config.federation.peers.push(peer(
            "ws://127.0.0.1:1/away",
            did_of(&SigningKey::from_bytes(&[44; 32])),
            OfferPolicy::Hold,
        ));
        p.follower
            .ingest_ctx
            .store
            .record_move_for_tests(
                &channel,
                &jig_pipeline::follow::ChannelMove {
                    seq: u64::MAX >> 1,
                    sequencer: new.clone(),
                    previous: gone.to_did_jig_string(),
                    block_cid: cid.clone(),
                },
            )
            .unwrap();
        let contracts = Contracts::new(&follower);
        let row = p
            .follower
            .ingest_ctx
            .store
            .get_channel_by_id(&channel)
            .unwrap()
            .unwrap();
        // Away: the move is not queued to it, and nothing keeps the channel
        // due, so tick after tick sends nothing to the followers again.
        contracts.replay_moves();
        assert!(contracts.reoffer_each(&row, &cid).await);
        for _ in 0..3 {
            contracts.resume_reoffers().await;
        }
        assert!(
            contracts
                .reoffers_due()
                .as_ref()
                .is_none_or(|due| due.iter().all(|(c, _)| *c != channel)),
            "the channel is not due again"
        );
        // It connects: the move goes on its new connection.
        let (sender, mut gone_rx) = crate::v0_0_2_peer::PeerSender::new(gone);
        p.follower.peers.register(sender);
        contracts.replay_moves();
        assert!(matches!(
            gone_rx.try_recv().map(|e| e.frame),
            Ok(jig_pipeline::envelope::Frame::Peer { kind, .. }) if kind == crate::v0_0_2_stream::RECORDS_FRAME
        ));

        // It drops and connects again: the move is sent on the new
        // connection too, as a queued frame may have been lost with the old.
        contracts.replay_moves();
        let (again, mut again_rx) = crate::v0_0_2_peer::PeerSender::new(
            Did::from_did_jig_string(&did_of(&SigningKey::from_bytes(&[45; 32]))).unwrap(),
        );
        p.follower.peers.register(again);
        contracts.replay_moves();
        assert!(matches!(
            again_rx.try_recv().map(|e| e.frame),
            Ok(jig_pipeline::envelope::Frame::Peer { kind, .. }) if kind == crate::v0_0_2_stream::RECORDS_FRAME
        ));
        contracts.replay_moves();
        assert!(again_rx.try_recv().is_err(), "once per connection");

        // A follower that was away: its re-offer is kept, unanswered.
        let away = Did::from_did_jig_string(&did_of(&SigningKey::from_bytes(&[44; 32]))).unwrap();
        let away_did = away.to_did_jig_string();
        p.follower
            .ingest_ctx
            .store
            .put_contract_offer(&StoredOffer {
                offer_id: [44; 32],
                channel_id: channel.clone(),
                side: Side::Owner,
                peer_did: away_did.clone(),
                grant: Grant::Read,
                state: OfferState::Offered,
                offer: b"the re-offer".to_vec(),
                answer: None,
                share_cid: Some(cid.clone()),
            })
            .unwrap();
        // It connects, and the resend reaches it.
        let (sender, mut rx) = crate::v0_0_2_peer::PeerSender::with_tiers(away, true);
        p.follower.peers.register(sender);
        Contracts::new(&follower).resend_offers();
        let mut kinds = Vec::new();
        while let Ok(envelope) = rx.try_recv() {
            if let jig_pipeline::envelope::Frame::Peer { kind, .. } = envelope.frame {
                kinds.push(kind);
            }
        }
        assert_eq!(
            kinds,
            vec![
                crate::v0_0_2_stream::RECORDS_FRAME.to_string(),
                OFFER_FRAME.to_string()
            ]
        );
    }

    /// After a move (JEP-0005 rule 11a), the new sequencer re-offers the
    /// channel to its followers: a follower that carries it, holding a share
    /// with the sequencer it moved from, accepts a re-offer of that grant or
    /// less from a configured peer without its operator, and holds a wider
    /// one. An offer from a server the channel did not move to is judged as
    /// any other: the creation block names another server.
    #[tokio::test]
    async fn a_follower_accepts_a_reoffer_of_the_same_grant_or_less() {
        // A wider first re-offer is held whatever the peer's policy; a later
        // offer from the new sequencer follows it.
        for policy in [OfferPolicy::Hold, OfferPolicy::Accept] {
            let (old, new) = (
                SigningKey::from_bytes(&[3; 32]),
                SigningKey::from_bytes(&[6; 32]),
            );
            let state = state_with(vec![peer("ws://127.0.0.1:1", did_of(&new), policy)], &[]);
            crate::v0_0_2_manifest_log::publish(&Arc::new(state.clone()))
                .await
                .unwrap();
            let contracts = Contracts::new(&state);
            let store = &state.ingest_ctx.store;
            let created = creation(&old, serde_json::json!({}));
            let channel = created.1.to_string();
            let offer_with = |key: &SigningKey, grant: Grant| {
                ContractOffer::sign(
                    key,
                    &state.server_did.to_did_jig_string(),
                    created.1,
                    grant,
                    created.0.clone(),
                    b"head".to_vec(),
                    ManifestRef {
                        cid: created.1,
                        seq: 0,
                    },
                    vec![],
                )
            };
            // The share this server held with the old sequencer.
            let held = offer_with(&old, Grant::Write);
            store
                .put_contract_offer(&StoredOffer {
                    offer_id: held.offer_id,
                    channel_id: channel.clone(),
                    side: Side::Follower,
                    peer_did: did_of(&old),
                    grant: Grant::Write,
                    state: OfferState::Accepted,
                    offer: held.envelope.clone(),
                    answer: None,
                    share_cid: None,
                })
                .unwrap();

            // Before the move: the creation block names another server.
            assert_eq!(
                contracts.judge(&offer_with(&new, Grant::Read)),
                Err(RefuseCode::PolicyRefused)
            );
            store
                .record_move_for_tests(
                    &channel,
                    &jig_pipeline::follow::ChannelMove {
                        seq: 4,
                        sequencer: did_of(&new),
                        previous: did_of(&old),
                        block_cid: "bafkmove".to_string(),
                    },
                )
                .unwrap();
            for (grant, expected) in [
                (Grant::Read, OfferPolicy::Accept),
                (Grant::Write, OfferPolicy::Accept),
                (Grant::Member, OfferPolicy::Hold),
            ] {
                assert_eq!(
                    contracts.judge(&offer_with(&new, grant)),
                    Ok(expected),
                    "{grant:?}"
                );
            }
            // A server the channel did not move to.
            let third = SigningKey::from_bytes(&[8; 32]);
            assert!(contracts.judge(&offer_with(&third, Grant::Read)).is_err());

            // Once this server holds a share with the new sequencer, a later
            // offer from it is a change of that share: its operator decides it.
            let reoffered = offer_with(&new, Grant::Write);
            store
                .put_contract_offer(&StoredOffer {
                    offer_id: reoffered.offer_id,
                    channel_id: channel.clone(),
                    side: Side::Follower,
                    peer_did: did_of(&new),
                    grant: Grant::Write,
                    state: OfferState::Accepted,
                    offer: reoffered.envelope.clone(),
                    answer: None,
                    share_cid: None,
                })
                .unwrap();
            assert_eq!(contracts.judge(&offer_with(&new, Grant::Read)), Ok(policy));
        }
    }

    /// A re-offer that came before its move landed here is held, then
    /// accepted on the next tick once the move is in this server's chain, with
    /// no operator: the gap a client sees (`CarriedUnproven`) closes by
    /// itself. A wider grant stays held for the operator (decision 4).
    #[tokio::test]
    async fn a_reoffer_held_before_its_move_is_accepted_on_the_next_tick() {
        let (old, new) = (
            SigningKey::from_bytes(&[3; 32]),
            SigningKey::from_bytes(&[6; 32]),
        );
        let state = state_with(
            vec![peer("ws://127.0.0.1:1", did_of(&new), OfferPolicy::Hold)],
            &[],
        );
        crate::v0_0_2_manifest_log::publish(&Arc::new(state.clone()))
            .await
            .unwrap();
        let contracts = Contracts::new(&state);
        let store = &state.ingest_ctx.store;
        let created = creation(&old, serde_json::json!({}));
        let channel = created.1.to_string();
        let offer_with = |key: &SigningKey, grant: Grant| {
            ContractOffer::sign(
                key,
                &state.server_did.to_did_jig_string(),
                created.1,
                grant,
                created.0.clone(),
                b"head".to_vec(),
                ManifestRef {
                    cid: created.1,
                    seq: 0,
                },
                vec![],
            )
        };
        let put = |offer: &ContractOffer, peer: &SigningKey, grant, state| {
            store
                .put_contract_offer(&StoredOffer {
                    offer_id: offer.offer_id,
                    channel_id: channel.clone(),
                    side: Side::Follower,
                    peer_did: did_of(peer),
                    grant,
                    state,
                    offer: offer.envelope.clone(),
                    answer: None,
                    share_cid: None,
                })
                .unwrap()
        };
        put(
            &offer_with(&old, Grant::Write),
            &old,
            Grant::Write,
            OfferState::Accepted,
        );
        let same = offer_with(&new, Grant::Write);
        let wider = offer_with(&new, Grant::Member);
        put(&same, &new, Grant::Write, OfferState::Held);
        put(&wider, &new, Grant::Member, OfferState::Held);
        let held = |offer: &ContractOffer| {
            store
                .contract_offers_in(Side::Follower, OfferState::Held)
                .unwrap()
                .iter()
                .any(|o| o.offer_id == offer.offer_id)
        };

        // Before the move: nothing to re-judge.
        contracts.act_on_decisions().await;
        assert!(held(&same) && held(&wider));

        store
            .record_move_for_tests(
                &channel,
                &jig_pipeline::follow::ChannelMove {
                    seq: 4,
                    sequencer: did_of(&new),
                    previous: did_of(&old),
                    block_cid: "bafkmove".to_string(),
                },
            )
            .unwrap();
        contracts.act_on_decisions().await;
        assert!(!held(&same), "the same grant is accepted on the tick");
        assert!(
            store.has_accepted_share(&channel, &did_of(&new)).unwrap(),
            "the new sequencer's share is accepted"
        );
        assert!(held(&wider), "a wider grant waits for the operator");
    }

    /// A follower that was away while a channel it carries moved gets the
    /// new sequencer's re-offer before the move (JEP-0005 rule 11a): it holds
    /// the re-offer rather than refusing it, and accepts it once the move
    /// lands.
    #[tokio::test]
    async fn a_reoffer_held_until_its_move_lands_is_then_accepted() {
        let (old, new) = (
            SigningKey::from_bytes(&[3; 32]),
            SigningKey::from_bytes(&[6; 32]),
        );
        let state = state_with(
            vec![peer("ws://127.0.0.1:1", did_of(&new), OfferPolicy::Hold)],
            &[],
        );
        crate::v0_0_2_manifest_log::publish(&Arc::new(state.clone()))
            .await
            .unwrap();
        let contracts = Contracts::new(&state);
        let store = &state.ingest_ctx.store;
        let created = creation(&old, serde_json::json!({}));
        let channel = created.1.to_string();
        let offer_with = |key: &SigningKey, grant: Grant| {
            ContractOffer::sign(
                key,
                &state.server_did.to_did_jig_string(),
                created.1,
                grant,
                created.0.clone(),
                b"head".to_vec(),
                ManifestRef {
                    cid: created.1,
                    seq: 0,
                },
                vec![],
            )
        };
        // The channel this server carries for the old sequencer, and its share.
        store
            .upsert_channel(&StoredChannel {
                id: channel.clone(),
                slug: "#theirs".to_string(),
                visibility: "open".to_string(),
                created_at: 0,
                owner_did: did_of(&old),
                suite: jig_core::EncryptionSuite::Unencrypted.as_str().to_string(),
                sequencer_did: did_of(&old),
                co_owners: vec![],
                tiering: jig_pipeline::persist::ChannelTiering::current(
                    "open",
                    jig_core::EncryptionSuite::Unencrypted.as_str(),
                ),
            })
            .unwrap();
        let held = offer_with(&old, Grant::Write);
        store
            .put_contract_offer(&StoredOffer {
                offer_id: held.offer_id,
                channel_id: channel.clone(),
                side: Side::Follower,
                peer_did: did_of(&old),
                grant: Grant::Write,
                state: OfferState::Accepted,
                offer: held.envelope.clone(),
                answer: None,
                share_cid: None,
            })
            .unwrap();

        // The re-offer, before the move: held, unanswered.
        let reoffer = offer_with(&new, Grant::Write);
        let (out, _rx) = PeerSender::new(Did::from_ed25519_pubkey(new.verifying_key().as_bytes()));
        contracts.on_offer(reoffer.clone(), None, &out).unwrap();
        let kept = store
            .get_contract_offer(&reoffer.offer_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            (kept.state, kept.answer.is_some()),
            (OfferState::Held, false)
        );
        contracts.rejudge_reoffers();
        let kept = store
            .get_contract_offer(&reoffer.offer_id)
            .unwrap()
            .unwrap();
        assert_eq!(kept.state, OfferState::Held, "still held without the move");

        // The move lands: the held re-offer is accepted.
        store
            .record_move_for_tests(
                &channel,
                &jig_pipeline::follow::ChannelMove {
                    seq: 4,
                    sequencer: did_of(&new),
                    previous: did_of(&old),
                    block_cid: "bafkmove".to_string(),
                },
            )
            .unwrap();
        contracts.rejudge_reoffers();
        let kept = store
            .get_contract_offer(&reoffer.offer_id)
            .unwrap()
            .unwrap();
        assert_ne!(kept.state, OfferState::Held, "{:?}", kept.state);
        assert!(
            matches!(kept.state, OfferState::Accepting | OfferState::Accepted),
            "{:?}",
            kept.state
        );
    }

    /// The re-offers still to make after a restart come from the moves to
    /// this server. If the moves do not read, the set stays unfilled and the
    /// next tick reads them again, rather than dropping the channel.
    #[tokio::test]
    async fn the_reoffers_due_after_a_restart_come_from_the_moves() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        let me = p.owner.server_did.to_did_jig_string();
        let store = &p.owner.ingest_ctx.store;
        store
            .record_move_for_tests(
                &channel,
                &jig_pipeline::follow::ChannelMove {
                    seq: 9,
                    sequencer: me.clone(),
                    previous: did_of(&SigningKey::from_bytes(&[8; 32])),
                    block_cid: "bafkmove".to_string(),
                },
            )
            .unwrap();
        let contracts = Contracts::new(&p.owner);
        store
            .execute_for_tests("ALTER TABLE channel_moves RENAME TO channel_moves_away")
            .unwrap();
        assert!(
            contracts.reoffers_due().is_none(),
            "a failed read fills nothing"
        );
        contracts.keep_reoffer(channel.clone(), "bafkother".to_string());
        assert!(contracts.reoffers_due().is_none());
        store
            .execute_for_tests("ALTER TABLE channel_moves_away RENAME TO channel_moves")
            .unwrap();
        let due = contracts.reoffers_due().clone().unwrap();
        assert_eq!(
            due.into_iter().collect::<Vec<_>>(),
            vec![(channel, "bafkmove".to_string())]
        );
    }

    /// The servers a sequencer re-offers a channel to are the ones the
    /// chain says hold a live share: a `contract-accept` with no later
    /// `contract-end`.
    #[tokio::test]
    async fn the_live_followers_are_the_accepts_not_ended() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        let follower = p.follower.server_did.to_did_jig_string();
        let owner = Contracts::new(&p.owner);
        eventually("the accept in the owner's chain", || {
            (!owner.live_followers(&channel).unwrap().is_empty()).then_some(())
        })
        .await;
        assert_eq!(
            owner.live_followers(&channel).unwrap(),
            vec![(follower, Grant::Read)]
        );
        // Counted only from the accept on: at the start of the chain, no
        // server held a share. This is what limits who a new sequencer
        // serves records to before its re-offer is accepted.
        assert!(
            live_followers_before(&p.owner.ingest_ctx.store, &channel, 1)
                .unwrap()
                .is_empty()
        );
    }

    /// Ask `state` for a move accept of `channel` as `asker`, with a proof
    /// bound to `audience`.
    async fn ask_move_accept(
        state: &Arc<AppState>,
        channel: &str,
        asker: &SigningKey,
        audience: &str,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        use tower::ServiceExt as _;
        let path = format!("/api/v1/channels/{channel}/move-accept");
        let identity = jig_client::identity::Identity::from_signing_key(asker.clone());
        let mut req = axum::http::Request::builder().method("POST").uri(&path);
        for (name, value) in
            jig_client::read_auth::ReadProof::sign(&identity, audience, "POST", &path).headers()
        {
            req = req.header(name, value);
        }
        let resp = build_move_router(state.clone())
            .oneshot(req.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// A server that carries a channel signs a move accept (JEP-0005 rule
    /// 11a) only for a root owner of it, under a request proof bound to this
    /// server: it names itself as the sequencer, answers the share it holds,
    /// and cites the newest record it holds.
    #[tokio::test]
    async fn a_carrier_issues_a_move_accept_only_to_the_channels_owner() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        p.follows.stream.pull_all();
        let head = p.caught_up(&channel).await;
        let follower = p.follower.server_did.to_did_jig_string();
        let owner = p.owner.server_did.to_did_jig_string();

        let (status, body) = ask_move_accept(&p.follower, &channel, &p.user, &follower).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        let moved: MoveAcceptBody = serde_json::from_value(body).unwrap();
        assert_eq!(moved.sequencer, follower);
        assert_eq!(moved.head_seq, head);
        let held = p
            .follower
            .ingest_ctx
            .store
            .ingest_record_bytes(&channel, head)
            .unwrap()
            .and_then(|b| jig_pipeline::ingest_record::IngestRecord::decode(&b).ok())
            .unwrap();
        assert_eq!(moved.head_hash, hex::encode(held.hash()));
        let accept = ContractAccept::from_envelope(
            &base64::engine::general_purpose::STANDARD
                .decode(&moved.accept)
                .unwrap(),
        )
        .unwrap();
        assert!(accept.is_move());
        assert_eq!(accept.server, follower);
        assert_eq!(accept.channel_id.to_string(), channel);

        // Someone who is not a root owner of the channel.
        let stranger = SigningKey::from_bytes(&[77; 32]);
        let (status, body) = ask_move_accept(&p.follower, &channel, &stranger, &follower).await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "NOT_CHANNEL_OWNER");

        // The owner, with a proof meant for another server.
        let (status, body) = ask_move_accept(&p.follower, &channel, &p.user, &owner).await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "{body}");

        // No proof at all.
        let path = format!("/api/v1/channels/{channel}/move-accept");
        use tower::ServiceExt as _;
        let resp = build_move_router(p.follower.clone())
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(&path)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);

        // The server that sequences the channel has no move accept to give.
        let (status, body) = ask_move_accept(&p.owner, &channel, &p.user, &owner).await;
        assert_eq!(status, axum::http::StatusCode::CONFLICT, "{body}");

        // A carrier that orders a channel of the slug itself, archived
        // included, gives none either (rule 11a): the slug would name two.
        let store = &p.follower.ingest_ctx.store;
        let carried = store.get_channel_by_id(&channel).unwrap().unwrap();
        let mine = jig_pipeline::ingest_record::label_cid("the carrier's own");
        store
            .upsert_channel(&jig_pipeline::persist::StoredChannel {
                id: mine.clone(),
                sequencer_did: store.local_sequencer().to_string(),
                ..carried
            })
            .unwrap();
        assert!(store.archive_channel_by_id(&mine, 1).unwrap());
        let (status, body) = ask_move_accept(&p.follower, &channel, &p.user, &follower).await;
        assert_eq!(status, axum::http::StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "SLUG_TAKEN");
    }

    /// A public key link from `old` to `new` (JEP-0012), as a welcome serves
    /// it.
    fn public_link(old: &SigningKey, new: &SigningKey) -> Vec<u8> {
        jig_core::key_link::SignedKeyLink::sign(
            old,
            new,
            jig_core::key_link::Audience::Public,
            1_700_000_000,
        )
        .unwrap()
        .envelope()
        .to_vec()
    }

    /// Configured peers for `keys`, each at its own address.
    fn listed(keys: &[&SigningKey]) -> Vec<FederationPeer> {
        keys.iter()
            .enumerate()
            .map(|(i, key)| {
                peer(
                    &format!("ws://127.0.0.1:1/{i}"),
                    did_of(key),
                    OfferPolicy::Hold,
                )
            })
            .collect()
    }

    /// A server that is not a configured peer holds no chain here: its offer
    /// is refused `NOT_A_PEER` (rule 17), and its frames are dropped before
    /// any work, so minted DIDs fill nothing.
    #[tokio::test]
    async fn a_chain_from_a_server_that_is_not_a_peer_is_dropped() {
        let (stranger, next) = (
            SigningKey::from_bytes(&[3; 32]),
            SigningKey::from_bytes(&[4; 32]),
        );
        let state = state_with(vec![], &[]);
        let contracts = Contracts::new(&state);
        let chain = OwnerKeyLinks {
            offer_id: [0; 32],
            links: vec![public_link(&stranger, &next)],
        };
        send_key_links(&contracts, &stranger, &chain).unwrap();
        assert!(contracts.pending_key_links.lock().unwrap().is_empty());
    }

    /// Send `contracts` the owner's key-link chain for an offer, as `owner`.
    fn send_key_links(
        contracts: &Contracts,
        owner: &SigningKey,
        chain: &OwnerKeyLinks,
    ) -> Result<(), CloseReason> {
        let (out, _rx) =
            PeerSender::new(Did::from_ed25519_pubkey(owner.verifying_key().as_bytes()));
        contracts.on_peer_frame(out.peer(), KEY_LINKS_FRAME, &chain.to_bytes(), &out)
    }

    /// #375: an owner that changed its key after it created a channel offers
    /// it under its new DID. The creation block still names the old one, so
    /// the offer is accepted only with the key links from that DID to the
    /// offer's signer, sent just before it; they are kept with the offer.
    #[tokio::test]
    async fn an_offer_from_an_owner_that_changed_its_key_needs_the_links_from_the_named_did() {
        let (old, between, new) = (
            SigningKey::from_bytes(&[3; 32]),
            SigningKey::from_bytes(&[4; 32]),
            SigningKey::from_bytes(&[6; 32]),
        );
        let stranger = SigningKey::from_bytes(&[5; 32]);
        let (follower, contracts) = follower_of(&new);
        crate::v0_0_2_manifest_log::publish(&Arc::new(follower.clone()))
            .await
            .unwrap();
        let store = &follower.ingest_ctx.store;
        let offered = |v: u32| {
            offer_to(
                &follower,
                &new,
                creation(&old, serde_json::json!({ "v": v })),
                &[],
            )
        };
        let chain = |offer: &ContractOffer, links: Vec<Vec<u8>>| OwnerKeyLinks {
            offer_id: offer.offer_id,
            links,
        };

        // No links: the block names another server, as before.
        let bare = offered(1);
        assert_eq!(
            answer_to(&contracts, &new, &bare).as_deref(),
            Some("POLICY_REFUSED")
        );

        // Two hops from the named DID to the signer: accepted, and kept.
        let linked = offered(2);
        let hops = vec![public_link(&old, &between), public_link(&between, &new)];
        send_key_links(&contracts, &new, &chain(&linked, hops.clone())).unwrap();
        assert_eq!(answer_to(&contracts, &new, &linked), None);
        assert_eq!(store.offer_key_links(&linked.offer_id).unwrap(), hops);
        assert_eq!(
            store
                .owner_predecessors(&linked.channel_id.to_string(), &did_of(&new))
                .unwrap(),
            vec![did_of(&old), did_of(&between)]
        );

        // Links that leave another DID, or stop short of the signer, prove
        // nothing: refused, and not kept.
        for (v, links) in [
            (3, vec![public_link(&stranger, &new)]),
            (4, vec![public_link(&old, &between)]),
        ] {
            let offer = offered(v);
            send_key_links(&contracts, &new, &chain(&offer, links)).unwrap();
            assert_eq!(
                answer_to(&contracts, &new, &offer).as_deref(),
                Some("POLICY_REFUSED")
            );
            assert!(store.offer_key_links(&offer.offer_id).unwrap().is_empty());
        }

        // A chain sent for another offer is not this one's.
        let (meant, sent) = (offered(7), offered(8));
        send_key_links(
            &contracts,
            &new,
            &chain(&meant, vec![public_link(&old, &new)]),
        )
        .unwrap();
        assert_eq!(
            answer_to(&contracts, &new, &sent).as_deref(),
            Some("POLICY_REFUSED")
        );

        // A frame that is not a chain closes the connection.
        let (out, _rx) = PeerSender::new(Did::from_ed25519_pubkey(new.verifying_key().as_bytes()));
        assert!(
            contracts
                .on_peer_frame(out.peer(), KEY_LINKS_FRAME, b"not a chain", &out)
                .is_err()
        );
    }

    /// Held chains are bounded per peer: one peer that fills its share
    /// drops only its own, never another peer's chain for an offer to come.
    #[tokio::test]
    async fn one_peer_filling_its_held_chains_keeps_another_peers() {
        let (a, b) = (
            SigningKey::from_bytes(&[3; 32]),
            SigningKey::from_bytes(&[4; 32]),
        );
        let state = state_with(listed(&[&a, &b]), &[]);
        let contracts = Contracts::new(&state);
        let chain = |id: u8| OwnerKeyLinks {
            offer_id: [id; 32],
            links: vec![public_link(&a, &b)],
        };
        send_key_links(&contracts, &a, &chain(0)).unwrap();
        for id in 1..=(MAX_PENDING_KEY_LINKS as u8 + 1) {
            send_key_links(&contracts, &b, &chain(id)).unwrap();
        }
        let pending = contracts.pending_key_links.lock().unwrap();
        assert!(pending.contains_key(&(did_of(&a), [0; 32])));
        let held_for_b = pending
            .keys()
            .filter(|(from, _)| *from == did_of(&b))
            .count();
        assert!(held_for_b <= MAX_PENDING_KEY_LINKS, "{held_for_b}");
    }

    /// Chains from many DIDs never hold more than the total, and a full map
    /// drops the incoming chain, not one already held.
    #[tokio::test]
    async fn chains_from_many_dids_stay_within_the_total() {
        let first = SigningKey::from_bytes(&[3; 32]);
        let others: Vec<SigningKey> = (0..(MAX_PENDING_KEY_LINKS_TOTAL + 8) as u32)
            .map(|i| {
                let mut seed = [9; 32];
                seed[..4].copy_from_slice(&i.to_le_bytes());
                SigningKey::from_bytes(&seed)
            })
            .collect();
        let senders: Vec<&SigningKey> = std::iter::once(&first).chain(&others).collect();
        let state = state_with(listed(&senders), &[]);
        let contracts = Contracts::new(&state);
        let chain = OwnerKeyLinks {
            offer_id: [0; 32],
            links: vec![public_link(&first, &SigningKey::from_bytes(&[4; 32]))],
        };
        send_key_links(&contracts, &first, &chain).unwrap();
        for other in &others {
            send_key_links(&contracts, other, &chain).unwrap();
        }
        let pending = contracts.pending_key_links.lock().unwrap();
        assert_eq!(pending.len(), MAX_PENDING_KEY_LINKS_TOTAL);
        assert!(pending.contains_key(&(did_of(&first), [0; 32])));
    }

    /// A chain held longer than its time is not used for its offer, and is
    /// swept when the next chain arrives.
    #[tokio::test(start_paused = true)]
    async fn a_chain_held_too_long_is_gone() {
        let (old, new) = (
            SigningKey::from_bytes(&[3; 32]),
            SigningKey::from_bytes(&[6; 32]),
        );
        let (follower, contracts) = follower_of(&new);
        crate::v0_0_2_manifest_log::publish(&Arc::new(follower.clone()))
            .await
            .unwrap();
        let offered = |v: u32| {
            offer_to(
                &follower,
                &new,
                creation(&old, serde_json::json!({ "v": v })),
                &[],
            )
        };
        let chain = |offer: &ContractOffer| OwnerKeyLinks {
            offer_id: offer.offer_id,
            links: vec![public_link(&old, &new)],
        };

        // Its offer comes after the chain's time: judged without it.
        let late = offered(1);
        send_key_links(&contracts, &new, &chain(&late)).unwrap();
        tokio::time::advance(PENDING_KEY_LINKS_TTL).await;
        assert_eq!(
            answer_to(&contracts, &new, &late).as_deref(),
            Some("POLICY_REFUSED")
        );

        // A chain past its time is swept when the next arrives; a fresh
        // chain still proves its offer.
        let (stale, fresh) = (offered(2), offered(3));
        send_key_links(&contracts, &new, &chain(&stale)).unwrap();
        tokio::time::advance(PENDING_KEY_LINKS_TTL).await;
        send_key_links(&contracts, &new, &chain(&fresh)).unwrap();
        assert!(
            !contracts
                .pending_key_links
                .lock()
                .unwrap()
                .contains_key(&(did_of(&new), stale.offer_id))
        );
        assert_eq!(answer_to(&contracts, &new, &fresh), None);
    }

    /// The owner sends the links from the DID a channel's creation block
    /// names to its own, cut from the chain it serves: none when the block
    /// names it already, or it serves none from the named DID.
    #[test]
    fn the_owner_sends_the_links_from_the_named_did_to_its_own() {
        let (oldest, older) = (
            SigningKey::from_bytes(&[3; 32]),
            SigningKey::from_bytes(&[4; 32]),
        );
        let state = state_with(vec![], &[]);
        let mut contracts = Contracts::new(&state);
        let me = state.ingest_ctx.server_key.clone();
        let served = vec![public_link(&oldest, &older), public_link(&older, &me)];
        contracts.key_chain = Arc::new(served.clone());
        let offer_naming = |named: &SigningKey| {
            ContractOffer::sign(
                &me,
                "did:jig:zFollower",
                creation(named, serde_json::json!({})).1,
                Grant::Read,
                creation(named, serde_json::json!({})).0,
                b"head".to_vec(),
                ManifestRef {
                    cid: creation(named, serde_json::json!({})).1,
                    seq: 0,
                },
                vec![],
            )
        };
        let sent = |named: &SigningKey| {
            let offer = offer_naming(named);
            contracts.key_links_for(&offer).map(|chain| {
                assert_eq!(chain.offer_id, offer.offer_id);
                chain.links
            })
        };
        assert_eq!(sent(&oldest), Some(served.clone()));
        assert_eq!(sent(&older), Some(served[1..].to_vec()));
        assert_eq!(sent(&me), None, "the block names this server");
        assert_eq!(
            sent(&SigningKey::from_bytes(&[9; 32])),
            None,
            "no link from it"
        );
    }

    /// A frame that is not the contract, or not the proven peer's, closes the
    /// connection.
    #[test]
    fn a_frame_not_signed_by_the_peer_closes_the_connection() {
        let owner = SigningKey::from_bytes(&[3; 32]);
        let (follower, contracts) = follower_of(&owner);
        let offer = offer_to(
            &follower,
            &owner,
            creation(&owner, serde_json::json!({})),
            &[],
        );
        let someone = Did::from_ed25519_pubkey(&[5; 32]);
        let (out, _rx) = PeerSender::new(someone.clone());
        for (kind, body) in [
            (OFFER_FRAME, offer.envelope.as_slice()),
            (OFFER_FRAME, b"not a contract".as_slice()),
            (ANSWER_FRAME, b"not a contract".as_slice()),
            (END_FRAME, offer.envelope.as_slice()),
        ] {
            let closed = contracts
                .on_peer_frame(&someone, kind, body, &out)
                .unwrap_err();
            assert_eq!(
                closed.code,
                jig_pipeline::handshake::close::PROTOCOL_VIOLATION,
                "{kind}"
            );
        }
        // An offer made to another server.
        let elsewhere = ContractOffer::sign(
            &owner,
            &did_of(&SigningKey::from_bytes(&[6; 32])),
            offer.channel_id,
            Grant::Read,
            offer.creation_block.clone(),
            vec![],
            offer.manifest.clone(),
            vec![],
        );
        let (out, _rx) =
            PeerSender::new(Did::from_ed25519_pubkey(owner.verifying_key().as_bytes()));
        assert!(
            contracts
                .on_peer_frame(out.peer(), OFFER_FRAME, &elsewhere.envelope, &out)
                .is_err()
        );
        // A kind this server does not speak is left alone.
        assert!(
            contracts
                .on_peer_frame(out.peer(), "a-later-slice", b"", &out)
                .is_ok()
        );
    }

    /// The owner refuses an accept claiming a suffix it attests under another authority: the
    /// contract is refused whichever side finds the conflict.
    #[tokio::test]
    async fn an_accept_claiming_the_owners_suffix_is_refused_only_under_another_authority() {
        let follower = SigningKey::from_bytes(&[9; 32]);
        let owner = state_with(
            vec![peer(
                "ws://127.0.0.1:1",
                did_of(&follower),
                OfferPolicy::Hold,
            )],
            &["names.example.org"],
        );
        let owner = Arc::new(owner);
        crate::v0_0_2_manifest_log::publish(&owner).await.unwrap();
        let contracts = Contracts::new(&owner);
        let user = SigningKey::from_bytes(&[10; 32]);
        let channel = post(
            &owner,
            &user,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#c", "tier": "public"}),
        )
        .await
        .unwrap();
        let cid: Cid = channel.parse().unwrap();
        // The follower claims the owner's suffix under another authority,
        // then, on a second offer, under the same one.
        for (grant, claim, state) in [
            (
                Grant::Read,
                AttestedSuffix::config("names.example.org", [did_of(&follower)]),
                OfferState::Refused,
            ),
            (
                Grant::Write,
                AttestedSuffix::dns("names.example.org", "names.example.org"),
                OfferState::Accepted,
            ),
        ] {
            let offer = ContractOffer::sign(
                &owner.ingest_ctx.server_key,
                &did_of(&follower),
                cid,
                grant,
                vec![],
                vec![],
                ManifestRef { cid, seq: 1 },
                vec![],
            );
            owner
                .ingest_ctx
                .store
                .put_contract_offer(&StoredOffer {
                    offer_id: offer.offer_id,
                    channel_id: channel.clone(),
                    side: Side::Owner,
                    peer_did: did_of(&follower),
                    grant,
                    state: OfferState::Offered,
                    offer: offer.envelope.clone(),
                    answer: None,
                    share_cid: None,
                })
                .unwrap();
            let accept = ContractAccept::sign(
                &follower,
                &offer,
                ManifestRef { cid, seq: 1 },
                vec![claim],
                vec![],
            );
            let (out, _rx) = PeerSender::new(Did::from_ed25519_pubkey(
                follower.verifying_key().as_bytes(),
            ));
            contracts
                .on_peer_frame(out.peer(), ANSWER_FRAME, &accept.envelope, &out)
                .unwrap();
            let store = &owner.ingest_ctx.store;
            eventually(&format!("the {grant:?} offer {state:?}"), || {
                (store
                    .get_contract_offer(&offer.offer_id)
                    .unwrap()
                    .unwrap()
                    .state
                    == state)
                    .then_some(())
            })
            .await;
        }
        let record = record_of(&owner, &channel, BlockKind::ContractRefuse).await;
        assert_eq!(record.metadata["code"], "SUFFIX_CONFLICT");
        record_of(&owner, &channel, BlockKind::ContractAccept).await;
    }

    /// An end waits for the other side to be connected: it is not counted
    /// done, or recorded, until it is on a live connection.
    #[tokio::test]
    async fn an_end_waits_for_a_connection() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.channel().await;
        p.share(&channel, "read").await;
        let (ours, _) = p.both(&channel, OfferState::Accepted).await;

        // The owner's operator ends it while the follower is not connected.
        let unconnected = Contracts {
            peers: Arc::new(PeerRegistry::default()),
            ..Contracts::new(&p.owner)
        };
        operate(
            &p.owner.ingest_ctx.store,
            &p.owner.config.federation,
            Operation::End(hex(&ours.offer_id)),
        )
        .unwrap();
        unconnected.act_on_decisions().await;
        assert_eq!(p.offers(Side::Owner, &channel, OfferState::Ending).len(), 1);
        assert!(
            !kinds_in(&p.owner, &channel)
                .iter()
                .any(|(k, _)| k == "contract-end"),
            "not recorded before it is sent"
        );

        // Connected again: sent, counted, recorded, on both sides.
        Contracts::new(&p.owner).act_on_decisions().await;
        p.both(&channel, OfferState::Ended).await;
        record_of(&p.owner, &channel, BlockKind::ContractEnd).await;
    }

    #[test]
    fn the_operator_lists_offers_and_names_one_by_a_prefix() {
        let store = SqliteStore::open_in_memory().unwrap();
        assert_eq!(
            operate(&store, &FederationSection::default(), Operation::List).unwrap(),
            "no contract offers"
        );
        let owner = SigningKey::from_bytes(&[3; 32]);
        let (follower, _) = follower_of(&owner);
        let offer = offer_to(
            &follower,
            &owner,
            creation(&owner, serde_json::json!({})),
            &[],
        );
        let row = StoredOffer {
            offer_id: offer.offer_id,
            channel_id: offer.channel_id.to_string(),
            side: Side::Follower,
            peer_did: offer.owner.clone(),
            grant: Grant::Write,
            state: OfferState::Held,
            offer: offer.envelope.clone(),
            answer: None,
            share_cid: None,
        };
        store.put_contract_offer(&row).unwrap();
        let id = hex(&offer.offer_id);
        let listed = operate(&store, &FederationSection::default(), Operation::List).unwrap();
        assert!(
            listed.starts_with(&id) && listed.contains("follower") && listed.contains("held"),
            "{listed}"
        );
        for bad in ["abc", "zzzzzzzzzz", "00000000"] {
            assert!(
                operate(
                    &store,
                    &FederationSection::default(),
                    Operation::Accept(bad.into())
                )
                .is_err(),
                "{bad}"
            );
        }
        operate(
            &store,
            &FederationSection::default(),
            Operation::Accept(id[..8].to_uppercase()),
        )
        .unwrap();
        assert_eq!(
            store
                .get_contract_offer(&offer.offer_id)
                .unwrap()
                .unwrap()
                .state,
            OfferState::Accepting
        );
    }

    // ---- The owner's stream (JEP-0005 rules 12-14, 22a) --------------------

    impl Pair {
        /// A post to `channel` on `state`, by this pair's user.
        async fn text_on(&self, state: &AppState, channel: &str, body: &str) -> String {
            post(
                state,
                &self.user,
                BlockKind::TextRender,
                serde_json::json!({"channel_id": channel, "body": body}),
            )
            .await
            .unwrap()
        }

        async fn text(&self, channel: &str, body: &str) -> String {
            post(
                &self.owner,
                &self.user,
                BlockKind::TextRender,
                serde_json::json!({"channel_id": channel, "body": body}),
            )
            .await
            .unwrap()
        }

        /// A shared channel, accepted on both sides, with `texts` posts
        /// before the share.
        async fn shared(&self, texts: usize) -> String {
            let channel = self.channel().await;
            for i in 0..texts {
                self.text(&channel, &format!("before {i}")).await;
            }
            self.share(&channel, "read").await;
            self.both(&channel, OfferState::Accepted).await;
            channel
        }

        /// The head of `channel`'s chain on `state`.
        fn head(state: &AppState, channel: &str) -> Option<u64> {
            state
                .ingest_ctx
                .store
                .latest_ingest_record(channel)
                .unwrap()
                .map(|r| r.seq)
        }

        /// Wait for the follower's chain to reach the owner's head.
        async fn caught_up(&self, channel: &str) -> u64 {
            let want = Self::head(&self.owner, channel).unwrap();
            eventually("the follower at the owner's head", || {
                (Self::head(&self.follower, channel) == Some(want)).then_some(want)
            })
            .await
        }
    }

    // ---- A copy the legacy relay left, set aside by a share -----------------

    /// `follower`'s copy of `owner`'s `channel`, holding `blocks` (the
    /// channel-create first), as the legacy relay of a release before
    /// v0.2.0-alpha.6 left it on a server peered with the owner: a row the
    /// follower sequences, blocks marked as taken from the owner, and records
    /// the follower signed (by the backfill an upgrade runs at boot). Made in
    /// the store, not by a relay.
    fn relayed_copy(owner: &AppState, follower: &AppState, channel: &str, blocks: &[&str]) {
        let from = &owner.ingest_ctx.store;
        let store = &follower.ingest_ctx.store;
        let mut row = from.get_channel_by_id(channel).unwrap().unwrap();
        row.sequencer_did = follower.server_did.to_did_jig_string();
        store.upsert_channel(&row).unwrap();
        for cid in blocks {
            let block = from.get_block(cid).unwrap().unwrap();
            store
                .insert_block(&StoredBlock {
                    origin_server: owner.server_url.clone(),
                    federated_from: Some(owner.server_url.clone()),
                    ..block
                })
                .unwrap();
        }
        store
            .backfill_ingest_records(&follower.ingest_ctx.server_key)
            .unwrap();
        assert!(
            store
                .relayed_copies()
                .unwrap()
                .contains(&channel.to_string())
        );
    }

    /// A post in `channel` that only `state` holds, by `key`: its user posted
    /// it in the copy, and the owner never took it.
    fn own_post(state: &AppState, key: &SigningKey, channel: &str) -> String {
        let parts = signed(key, BlockKind::TextRender, text_in(channel, "only here"));
        let bundle_bytes = serde_json::to_vec(&(&parts.0, &parts.1)).unwrap();
        let (manifest_bytes, code_bytes): (Vec<u8>, Vec<u8>) =
            serde_json::from_slice(&bundle_bytes).unwrap();
        let cid = jig_core::BlockBundle {
            manifest_bytes: &manifest_bytes,
            code_bytes: &code_bytes,
            resources: vec![],
        }
        .block_cid()
        .unwrap()
        .to_string();
        state
            .ingest_ctx
            .store
            .insert_block(&StoredBlock {
                cid: cid.clone(),
                channel_id: Some(channel.to_string()),
                block_kind: BlockKind::TextRender.as_str().to_string(),
                sender_did: did_of(key),
                sender_sig: parts.2,
                bundle_bytes,
                is_synthetic: false,
                hlc_wall_ms: 0,
                hlc_logical: 0,
                hlc_origin: String::new(),
                posted_at: 0,
                origin_server: state.server_url.clone(),
                federated_from: None,
            })
            .unwrap();
        cid
    }

    /// A follower that holds an older relay's copy of a channel, when it
    /// accepts the channel's share, sets the copy aside whole under its own
    /// id, never acts as the channel's owner, and carries the owner's chain
    /// byte for byte. What the owner's chain lands comes back into the
    /// channel; what only the copy held stays in it.
    #[tokio::test]
    async fn a_relayed_copy_is_set_aside_when_its_share_is_accepted() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.channel().await;
        let first = p.text(&channel, "before the share").await;
        relayed_copy(&p.owner, &p.follower, &channel, &[&channel, &first]);
        let own = own_post(&p.follower, &p.user, &channel);

        p.share(&channel, "write").await;
        p.both(&channel, OfferState::Accepted).await;

        let store = &p.follower.ingest_ctx.store;
        let f_did = p.follower.server_did.to_did_jig_string();
        let o_did = p.owner.server_did.to_did_jig_string();
        assert!(store.relayed_copies().unwrap().is_empty());
        let copy_id = jig_pipeline::ingest_record::label_cid(&format!("relayed-copy:{channel}"));
        let copy = store.get_channel_by_id(&copy_id).unwrap().unwrap();
        assert!(copy.slug.starts_with("#jig/relayed-"), "{}", copy.slug);
        assert_eq!(
            store.quarantined_records(&copy_id).unwrap().len(),
            2,
            "the follower's records of its copy, kept: the create and the post"
        );
        for state in [OfferState::Held, OfferState::Accepted, OfferState::Refused] {
            assert!(
                store
                    .contract_offers_for(&channel, &f_did, Side::Owner, state)
                    .unwrap()
                    .is_empty()
            );
        }

        for i in 0..3 {
            p.text(&channel, &format!("after the share {i}")).await;
        }
        p.follows.stream.pull_all();
        let want = p.caught_up(&channel).await;
        let row = store.get_channel_by_id(&channel).unwrap().unwrap();
        assert_eq!(row.sequencer_did, o_did);
        for seq in 0..=want {
            assert_eq!(
                store.ingest_record_bytes(&channel, seq).unwrap(),
                p.owner
                    .ingest_ctx
                    .store
                    .ingest_record_bytes(&channel, seq)
                    .unwrap(),
                "seq {seq}"
            );
        }
        let kinds: Vec<String> = kinds_in(&p.owner, &channel)
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert!(
            !kinds
                .iter()
                .any(|k| k == BlockKind::ContractRefuse.as_str()),
            "no refusal of the follower's in the owner's log: {kinds:?}"
        );
        let own_block = store.get_block(&own).unwrap().unwrap();
        assert_eq!(own_block.channel_id.as_deref(), Some(copy_id.as_str()));
        let back = store.get_block(&first).unwrap().unwrap();
        assert_eq!(back.channel_id.as_deref(), Some(channel.as_str()));

        // A post on the follower goes to the owner under the share's grant
        // (JEP-0005 rule 15) and comes back in the owner's chain.
        let parts = signed(
            &p.user,
            BlockKind::TextRender,
            text_in(&channel, "on the follower"),
        );
        let on_f = client_post(&p.follower, &parts).await.unwrap();
        p.follows.stream.pull_all();
        let want = p.caught_up(&channel).await;
        for seq in 0..=want {
            assert_eq!(
                store.ingest_record_bytes(&channel, seq).unwrap(),
                p.owner
                    .ingest_ctx
                    .store
                    .ingest_record_bytes(&channel, seq)
                    .unwrap(),
                "seq {seq}, after the follower's post"
            );
        }
        let landed = store.get_block(&on_f).unwrap().unwrap();
        assert_eq!(landed.channel_id.as_deref(), Some(channel.as_str()));
    }

    /// A server that accepted a share while it held an older relay's copy of
    /// the channel (as one running the release before the repair did) sets
    /// the copy aside at boot, keeping all of it. A copy it does not follow
    /// stays.
    #[tokio::test]
    async fn a_relayed_copy_of_a_followed_channel_is_set_aside_at_boot() {
        let p = pair(OfferPolicy::Hold).await;
        let followed = p.channel().await;
        let text = p.text(&followed, "in the copy").await;
        let other = post(
            &p.owner,
            &p.user,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#other", "tier": "public"}),
        )
        .await
        .unwrap();
        relayed_copy(&p.owner, &p.follower, &followed, &[&followed, &text]);
        relayed_copy(&p.owner, &p.follower, &other, &[&other]);
        let store = &p.follower.ingest_ctx.store;
        // The accept, as the release before the repair kept it: the copy stays.
        store
            .put_contract_offer(&StoredOffer {
                offer_id: rand::random(),
                channel_id: followed.clone(),
                side: Side::Follower,
                peer_did: p.owner.server_did.to_did_jig_string(),
                grant: Grant::Read,
                state: OfferState::Accepted,
                offer: vec![],
                answer: None,
                share_cid: None,
            })
            .unwrap();
        let records = store
            .list_ingest_records_by_id(&followed, 0, 100)
            .unwrap()
            .len();
        assert_eq!(records, 2);

        repair_relayed_copies(store);
        assert!(store.get_channel_by_id(&followed).unwrap().is_none());
        let copy_id = jig_pipeline::ingest_record::label_cid(&format!("relayed-copy:{followed}"));
        assert!(store.get_channel_by_id(&copy_id).unwrap().is_some());
        assert_eq!(store.quarantined_records(&copy_id).unwrap().len(), records);
        for cid in [&followed, &text] {
            let block = store.get_block(cid).unwrap().unwrap();
            assert_eq!(
                block.channel_id.as_deref(),
                Some(copy_id.as_str()),
                "kept, aside"
            );
        }
        assert_eq!(
            store.relayed_copies().unwrap(),
            [other],
            "a copy not followed stays"
        );
    }

    /// Two servers that each have their own `#general`: a share carries the
    /// owner's to the follower's head beside the follower's own, which keeps
    /// only its own posts. Nothing stalls (#357).
    #[tokio::test]
    async fn a_same_slug_channel_is_carried_beside_the_followers_own() {
        let p = pair(OfferPolicy::Accept).await;
        // The follower's own `#general`, made by another user: the same
        // author's create of the same slug is the same block.
        let ours = post(
            &p.follower,
            &SigningKey::from_bytes(&rand::random()),
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#general", "tier": "public"}),
        )
        .await
        .unwrap();
        let channel = post(
            &p.owner,
            &p.user,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#general", "tier": "public"}),
        )
        .await
        .unwrap();
        let text = post(
            &p.owner,
            &p.user,
            BlockKind::TextRender,
            serde_json::json!({"channel": "#general", "body": "by slug"}),
        )
        .await
        .unwrap();
        p.share(&channel, "read").await;
        p.both(&channel, OfferState::Accepted).await;
        p.follows.stream.pull_all();
        p.caught_up(&channel).await;

        let store = &p.follower.ingest_ctx.store;
        assert!(store.carried_stalls().unwrap().is_empty(), "nothing stalls");
        let landed = store.get_block(&text).unwrap().unwrap();
        assert_eq!(landed.channel_id.as_deref(), Some(channel.as_str()));
        assert_eq!(
            store.get_channel_by_slug("#general").unwrap().map(|c| c.id),
            Some(ours.clone()),
            "the slug names the follower's own"
        );
        assert_eq!(
            store
                .list_ingest_records_by_id(&ours, 0, 100)
                .unwrap()
                .len(),
            1,
            "the follower's own #general holds only its create"
        );
    }

    /// A carried channel an older relay stalled (#357, #427): the owner's
    /// slug-named post sits in the follower's own `#general`, under a record
    /// the follower signed. The share now lands it in the carried channel
    /// too: the block stays in the follower's channel, whose chain is
    /// unchanged; the carried chain names it under the owner's record, byte
    /// for byte; and the carried channel's subscribers get it live, the
    /// follower's own channel's do not.
    #[tokio::test]
    async fn a_channel_an_older_relay_stalled_lands_beside_the_followers_own() {
        use jig_pipeline::fanout::{SubscriberIdentity, SubscriptionScope};
        let p = pair(OfferPolicy::Accept).await;
        let ours = post(
            &p.follower,
            &SigningKey::from_bytes(&rand::random()),
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#general", "tier": "public"}),
        )
        .await
        .unwrap();
        let channel = post(
            &p.owner,
            &p.user,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#general", "tier": "public"}),
        )
        .await
        .unwrap();
        let text = post(
            &p.owner,
            &p.user,
            BlockKind::TextRender,
            serde_json::json!({"channel": "#general", "body": "by slug"}),
        )
        .await
        .unwrap();
        // As an older relay left it, signed into the follower's own chain by
        // the backfill an upgrade runs at boot.
        let store = &p.follower.ingest_ctx.store;
        let block = p.owner.ingest_ctx.store.get_block(&text).unwrap().unwrap();
        store
            .insert_block(&StoredBlock {
                channel_id: Some(ours.clone()),
                origin_server: p.owner.server_url.clone(),
                federated_from: Some(p.owner.server_url.clone()),
                ..block
            })
            .unwrap();
        store
            .backfill_ingest_records(&p.follower.ingest_ctx.server_key)
            .unwrap();
        let ours_chain = || {
            (0..3)
                .map(|seq| store.ingest_record_bytes(&ours, seq).unwrap())
                .collect::<Vec<_>>()
        };
        let before = ours_chain();
        assert!(before[1].is_some(), "the follower's record of the post");

        let fanout = &p.follower.ingest_ctx.fanout;
        let reader = SubscriberIdentity::Did(did_of(&SigningKey::from_bytes(&rand::random())));
        let (to_carried, mut carried_rx) = tokio::sync::mpsc::unbounded_channel();
        fanout
            .subscribe_local(
                SubscriptionScope::Channel(channel.clone()),
                reader.clone(),
                to_carried,
            )
            .await;
        let (to_ours, mut ours_rx) = tokio::sync::mpsc::unbounded_channel();
        fanout
            .subscribe_local(SubscriptionScope::Channel(ours.clone()), reader, to_ours)
            .await;

        p.share(&channel, "read").await;
        p.both(&channel, OfferState::Accepted).await;
        p.follows.stream.pull_all();
        let want = p.caught_up(&channel).await;

        assert!(store.carried_stalls().unwrap().is_empty(), "nothing stalls");
        assert_eq!(
            ours_chain(),
            before,
            "the follower's own chain is unchanged"
        );
        assert_eq!(
            store
                .get_block(&text)
                .unwrap()
                .unwrap()
                .channel_id
                .as_deref(),
            Some(ours.as_str()),
            "the block stays in the follower's channel"
        );
        for seq in 0..=want {
            assert_eq!(
                store.ingest_record_bytes(&channel, seq).unwrap(),
                p.owner
                    .ingest_ctx
                    .store
                    .ingest_record_bytes(&channel, seq)
                    .unwrap(),
                "seq {seq}"
            );
        }
        let carried: Vec<String> = store
            .list_blocks_by_channel_id(&channel, 50, None)
            .unwrap()
            .into_iter()
            .map(|b| b.cid)
            .collect();
        assert!(carried.contains(&text), "{carried:?}");
        // Read through the carried channel, the block comes with the owner's
        // record, not the one the follower's own chain holds it by.
        let path = format!("/api/v1/channels/{channel}/blocks");
        let reader = jig_client::identity::Identity::from_signing_key(SigningKey::from_bytes(
            &rand::random(),
        ));
        let mut headers = axum::http::HeaderMap::new();
        for (name, value) in jig_client::read_auth::ReadProof::sign(
            &reader,
            &p.follower.server_did.to_did_jig_string(),
            "GET",
            &path,
        )
        .headers()
        {
            headers.insert(name, value.parse().unwrap());
        }
        let uri: axum::http::Uri = path.parse().unwrap();
        let page = crate::v0_0_2_blocks::get_channel_history(
            axum::extract::State(p.follower.clone()),
            axum::extract::Path(channel.clone()),
            axum::extract::Query::try_from_uri(&uri).unwrap(),
            uri,
            headers,
        )
        .await
        .map_err(|(status, body)| (status, body.0.code.clone()))
        .unwrap();
        let owners = p.owner.ingest_ctx.store.get_ingest_record(&text).unwrap();
        assert!(owners.is_some());
        assert!(
            page.0.iter().any(|entry| entry.ingest == owners),
            "the timeline places it by the owner's record"
        );

        let mut live = Vec::new();
        while let Ok((block, _)) = carried_rx.try_recv() {
            live.push((block.cid, block.channel_id));
        }
        assert!(
            live.contains(&(text.clone(), Some(channel.clone()))),
            "the carried channel's subscribers get it: {live:?}"
        );
        while let Ok((block, _)) = ours_rx.try_recv() {
            assert_ne!(
                block.cid, text,
                "the follower's own channel does not get it again"
            );
        }
    }

    /// A peer on a release before this one asks, on each connection, for a
    /// catch-up of the legacy relay (`federation-catch-up`). Nothing here
    /// speaks that frame any more: it is logged and dropped, and the link,
    /// which carries the peer's shares too, goes on. A share offered after it
    /// is accepted, streamed and caught up, both ways round.
    #[tokio::test]
    async fn an_older_peers_catch_up_ask_leaves_the_link_and_its_shares() {
        let p = pair(OfferPolicy::Accept).await;
        let ask = b"{\"after\":\"\"}".to_vec();
        p.follower
            .peers
            .sender_for(&p.owner.server_did)
            .expect("the owner is live on the follower")
            .send("federation-catch-up", ask.clone())
            .unwrap();
        p.owner
            .peers
            .sender_for(&p.follower.server_did)
            .expect("the follower is live on the owner")
            .send("federation-catch-up", ask)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!p.dial.is_finished(), "the link is still up");

        let channel = p.shared(1).await;
        p.follows.stream.pull_all();
        p.caught_up(&channel).await;
        assert!(!p.dial.is_finished());
    }

    /// A follower lists a channel it carries as ordered by its owner, with
    /// the owner's offer: what lets a client hold the channel's records to
    /// the owner without taking the follower's word for it.
    #[tokio::test]
    async fn a_follower_lists_a_carried_channel_with_its_owners_offer() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        p.follows.stream.pull_all();
        p.caught_up(&channel).await;
        let owner = p.owner.server_did.to_did_jig_string();
        let follower = p.follower.server_did.to_did_jig_string();

        let row = p
            .follower
            .ingest_ctx
            .store
            .get_channel_by_id(&channel)
            .unwrap()
            .unwrap();
        let view = crate::v0_0_2_blocks::view_of(&p.follower, row).unwrap();
        assert_eq!(view.sequencer, owner);
        let proven = jig_client::pins::prove_carried(
            "wss://follower",
            &view.slug,
            &view.id,
            &view.sequencer,
            std::slice::from_ref(&follower),
            view.share.as_deref(),
            &view.share_key_links,
        )
        .unwrap();
        assert_eq!(proven.did, owner);
        assert!(proven.links.is_empty());

        // The owner lists its own channel as its own, with nothing to prove.
        let row = p
            .owner
            .ingest_ctx
            .store
            .get_channel_by_id(&channel)
            .unwrap()
            .unwrap();
        let view = crate::v0_0_2_blocks::view_of(&p.owner, row).unwrap();
        assert_eq!(view.sequencer, owner);
        assert!(view.share.is_none());
    }

    #[tokio::test]
    async fn a_follower_carries_the_owners_chain_as_signed() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(3).await;
        // Catch-up from nothing, then each new block as it lands.
        p.follows.stream.pull_all();
        let head = p.caught_up(&channel).await;
        p.text(&channel, "live").await;
        assert_eq!(p.caught_up(&channel).await, head + 1, "pushed, not pulled");

        let follower = &p.follower.ingest_ctx.store;
        let owner = &p.owner.ingest_ctx.store;
        let row = follower.get_channel_by_id(&channel).unwrap().unwrap();
        assert_eq!(row.sequencer_did, p.owner.server_did.to_did_jig_string());
        for seq in 0..=head + 1 {
            assert_eq!(
                follower.ingest_record_bytes(&channel, seq).unwrap(),
                owner.ingest_record_bytes(&channel, seq).unwrap(),
                "seq {seq}, byte for byte"
            );
        }
        // The follower signed nothing of its own into it.
        let records = follower
            .list_ingest_records_by_id(&channel, 0, 100)
            .unwrap();
        assert!(
            records
                .iter()
                .all(|r| r.sequencer == p.owner.server_did.to_did_jig_string())
        );
    }

    #[tokio::test]
    async fn a_follower_catches_up_across_frames() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(crate::v0_0_2_stream::MAX_ENTRIES + 6).await;
        // One pull: the rest follows on the owner's `more`.
        p.follows.stream.pull_all();
        let head = p.caught_up(&channel).await;
        assert!(head as usize > crate::v0_0_2_stream::MAX_ENTRIES);
    }

    /// A carried channel stopped at a block kind this server does not
    /// implement (JEP-0005 rule 14c) asks its owner for nothing: what the
    /// owner sends past its head is not a gap to fill, and the periodic pull
    /// skips it. Before the stop, the same pull asks.
    #[tokio::test]
    async fn a_channel_stopped_for_an_upgrade_is_not_pulled_again() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        p.follows.stream.pull_all();
        let head = p.caught_up(&channel).await;
        // Whatever the follower asks the owner for from here comes to `rx`.
        let (out, mut rx) = PeerSender::new(p.owner.server_did.clone());
        let _registration = p.follower.peers.register(out);
        let asked = |rx: &mut tokio::sync::mpsc::Receiver<jig_pipeline::envelope::Envelope>| {
            sent(rx)
                .into_iter()
                .filter(|(k, _)| k == crate::v0_0_2_stream::RECORDS_FROM_FRAME)
                .filter_map(|(_, body)| {
                    let value = jig_core::dcbor::decode(&body).ok()?;
                    Some((
                        value.get("channel_id")?.as_text()?.to_string(),
                        value.get("from_seq")?.as_u64()?,
                    ))
                })
                .collect::<Vec<_>>()
        };
        p.follows.stream.pull_all();
        assert_eq!(asked(&mut rx), vec![(channel.clone(), head + 1)]);

        // Stopped at the next record, as a critical block of an unknown kind
        // stops it.
        p.follower
            .ingest_ctx
            .store
            .stop_for_upgrade_for_tests(&jig_pipeline::follow::UpgradeStop {
                channel_id: channel.clone(),
                seq: head + 1,
                block_cid: "bafkstop".to_string(),
                kind: "future-kind".to_string(),
                found_at: 0,
            })
            .unwrap();
        for i in 0..3 {
            p.text(&channel, &format!("after {i}")).await;
        }
        // The owner's records from two past the head: before rule 14c, a gap
        // that asked for the block it stopped at, again and again.
        let past_head = Contracts::new(&p.owner)
            .stream
            .records_from(&channel, head + 2)
            .unwrap()
            .unwrap();
        p.follows.stream.land(&p.owner.server_did, past_head).await;
        p.follows.stream.pull_all();
        assert!(
            asked(&mut rx).is_empty(),
            "nothing asked for the stopped channel"
        );
        assert_eq!(Pair::head(&p.follower, &channel), Some(head));
        // And the operator's listing says why.
        let listing = list(&p.follower.ingest_ctx.store, &p.follower.config.federation).unwrap();
        assert!(
            listing.contains(&format!(
                "needs upgrade: channel {channel} at seq {} uses block kind `future-kind`",
                head + 1
            )),
            "{listing}"
        );
    }

    /// A channel stopped at a fork (JEP-0005 rule 14) takes nothing for a
    /// kept move either (rule 11a): its new sequencer is asked for nothing,
    /// and the move stays kept.
    #[tokio::test]
    async fn a_channel_stopped_at_a_fork_takes_nothing_for_a_kept_move() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        let head = p.caught_up(&channel).await;
        // The new sequencer is a configured peer, so a pull would reach it.
        let (out, mut rx) = PeerSender::new(p.owner.server_did.clone());
        let _registration = p.follower.peers.register(out);
        let store = &p.follower.ingest_ctx.store;
        store
            .execute_for_tests(&format!(
                "INSERT INTO pending_moves (channel_id, seq, sequencer, manifest, code, sig, record)
                 VALUES ('{channel}', {}, '{}', x'00', x'00', x'00', x'00');
                 INSERT INTO chain_evidence (channel_id, seq, held, offered, found_at)
                 VALUES ('{channel}', {head}, x'01', x'02', 0);",
                head + 1,
                p.owner.server_did.to_did_jig_string()
            ))
            .unwrap();
        sent(&mut rx);
        p.follows.stream.pull_all();
        assert!(
            !sent(&mut rx)
                .iter()
                .any(|(k, _)| k == crate::v0_0_2_stream::RECORDS_FROM_FRAME),
            "a stopped channel asks no sequencer for records"
        );
        assert!(
            store.pending_move(&channel).unwrap().is_some(),
            "still kept"
        );
    }

    #[tokio::test]
    async fn only_the_connections_peer_sequences_what_it_streams() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(1).await;
        // The owner sends an accepted follower the channel at once; wait for
        // it, then cut the link so nothing more is pushed.
        let head = p.caught_up(&channel).await;
        p.dial.abort();
        eventually("the link down", || {
            p.follower
                .peers
                .sender_for(&p.owner.server_did)
                .is_none()
                .then_some(())
        })
        .await;
        // One more block on the owner: records the follower doesn't have.
        p.text(&channel, "after the link").await;
        let records = Contracts::new(&p.owner)
            .stream
            .records_from(&channel, head + 1)
            .unwrap()
            .unwrap();
        let follower = &p.follower.ingest_ctx.store;
        let count = |store: &jig_pipeline::persist::SqliteStore| {
            store
                .list_ingest_records_by_id(&channel, 0, usize::MAX)
                .unwrap()
                .len()
        };
        let before = count(follower);
        // The owner's own blocks and records, landed as if another server
        // sent them: the sequencer is the connection's peer, and this one
        // holds no share and sequences nothing.
        let stranger = Did::from_ed25519_pubkey(
            SigningKey::from_bytes(&rand::random())
                .verifying_key()
                .as_bytes(),
        );
        p.follows.stream.land(&stranger, records.clone()).await;
        assert_eq!(Pair::head(&p.follower, &channel), Some(head));
        assert_eq!(
            count(follower),
            before,
            "a stream from a server that does not own the channel lands nothing"
        );
        // From the owner, the same frame lands.
        p.follows.stream.land(&p.owner.server_did, records).await;
        assert!(Pair::head(&p.follower, &channel) > Some(head));
    }

    #[tokio::test]
    async fn a_channel_pushed_without_an_accepted_share_makes_no_row() {
        let p = pair(OfferPolicy::Hold).await;
        let channel = p.channel().await;
        p.share(&channel, "read").await;
        eventually("the offer held", || {
            (p.offers(Side::Follower, &channel, OfferState::Held).len() == 1).then_some(())
        })
        .await;
        let ours = p
            .offers(Side::Owner, &channel, OfferState::Offered)
            .remove(0);
        // The owner takes the offer as accepted, though the follower holds it
        // still, and streams the channel.
        let owner = &p.owner.ingest_ctx.store;
        assert!(
            owner
                .move_contract_offer(
                    &ours.offer_id,
                    OfferState::Offered,
                    OfferState::Accepted,
                    None
                )
                .unwrap()
        );
        p.text(&channel, "pushed").await;
        p.follows.stream.pull_all();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            p.follower
                .ingest_ctx
                .store
                .get_channel_by_id_including_archived(&channel)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn what_a_peer_streams_counts_against_its_quota() {
        let quota = jig_config::v0_0_2_server::PeerQuotaConfig {
            blocks_per_min: 3,
            bytes_per_min: 8 * 1024 * 1024,
        };
        let p = pair_with(OfferPolicy::Accept, Some(quota)).await;
        let channel = p.shared(5).await;
        // Three entries a minute, whichever frames carry them: the owner's
        // push of its accept counts too, so two or three land.
        p.follows.stream.pull_all();
        let head = eventually("the blocks the quota allows", || {
            Pair::head(&p.follower, &channel).filter(|h| *h >= 1)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        p.follows.stream.pull_all();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let now = Pair::head(&p.follower, &channel).unwrap();
        assert!(now <= 2, "at most three blocks: seq {now}");
        assert!(now >= head);
        assert!(
            now < Pair::head(&p.owner, &channel).unwrap(),
            "nothing past the quota this minute"
        );
    }

    // ---- The owner's limit on records-from ---------------------------------

    /// What a peer connection carried: each frame's kind and body.
    fn sent(
        rx: &mut tokio::sync::mpsc::Receiver<jig_pipeline::envelope::Envelope>,
    ) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        while let Ok(envelope) = rx.try_recv() {
            if let jig_pipeline::envelope::Frame::Peer { kind, body } = envelope.frame {
                out.push((kind, body));
            }
        }
        out
    }

    fn ask(channel: &str) -> Vec<u8> {
        let body = jig_core::dcbor::Value::text_map([
            ("channel_id", jig_core::dcbor::Value::text(channel)),
            ("from_seq", jig_core::dcbor::Value::Unsigned(0)),
        ]);
        jig_core::dcbor::encode(&body).unwrap()
    }

    /// An owner with one channel, shared with every DID in `followers`.
    async fn owner_sharing(followers: &[&Did]) -> (AppState, String) {
        let owner = state_with(vec![], &[]);
        let user = SigningKey::from_bytes(&rand::random());
        let channel = post(
            &owner,
            &user,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#limited", "tier": "public"}),
        )
        .await
        .unwrap();
        for follower in followers {
            owner
                .ingest_ctx
                .store
                .put_contract_offer(&StoredOffer {
                    offer_id: rand::random(),
                    channel_id: channel.clone(),
                    side: Side::Owner,
                    peer_did: follower.to_did_jig_string(),
                    grant: Grant::Read,
                    state: OfferState::Accepted,
                    offer: vec![],
                    answer: None,
                    share_cid: None,
                })
                .unwrap();
        }
        (owner, channel)
    }

    fn a_did() -> Did {
        Did::from_ed25519_pubkey(
            SigningKey::from_bytes(&rand::random())
                .verifying_key()
                .as_bytes(),
        )
    }

    /// Any server that proves its DID may hold a peer connection, but only a
    /// configured peer streams or relays (DJ 2026-11-26). A server delisted
    /// while its share is accepted gets nothing more, and the share stays
    /// accepted for the operator to end. Contract frames still pass, so an
    /// unlisted server's offer is answered `NOT_A_PEER` (rule 17).
    #[tokio::test]
    async fn only_a_configured_peer_streams_or_relays() {
        let (listed, delisted) = (a_did(), a_did());
        let owner = state_with(
            vec![peer(
                "ws://127.0.0.1:1",
                listed.to_did_jig_string(),
                OfferPolicy::Hold,
            )],
            &[],
        );
        let user = SigningKey::from_bytes(&rand::random());
        let channel = post(
            &owner,
            &user,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#limited", "tier": "public"}),
        )
        .await
        .unwrap();
        for follower in [&listed, &delisted] {
            owner
                .ingest_ctx
                .store
                .put_contract_offer(&StoredOffer {
                    offer_id: rand::random(),
                    channel_id: channel.clone(),
                    side: Side::Owner,
                    peer_did: follower.to_did_jig_string(),
                    grant: Grant::Write,
                    state: OfferState::Accepted,
                    offer: vec![],
                    answer: None,
                    share_cid: None,
                })
                .unwrap();
        }
        let contracts = Contracts::new(&owner);
        let relay_submit = Submit {
            request_id: 1,
            channel_id: channel.clone(),
            bundle: vec![0; 10],
            sig: vec![0; 64],
        }
        .encode();

        let (out, mut rx) = PeerSender::new(listed.clone());
        contracts
            .on_peer_frame(
                &listed,
                crate::v0_0_2_stream::RECORDS_FROM_FRAME,
                &ask(&channel),
                &out,
            )
            .unwrap();
        assert_eq!(sent(&mut rx)[0].0, crate::v0_0_2_stream::RECORDS_FRAME);

        let (out, mut rx) = PeerSender::new(delisted.clone());
        for (kind, body) in [
            (crate::v0_0_2_stream::RECORDS_FROM_FRAME, ask(&channel)),
            (crate::v0_0_2_relay::RELAY_SUBMIT_FRAME, relay_submit),
            // Malformed: dropped before it is read, not a violation.
            (crate::v0_0_2_stream::RECORDS_FRAME, b"junk".to_vec()),
            (crate::v0_0_2_heads::HEAD_FRAME, b"junk".to_vec()),
        ] {
            contracts
                .on_peer_frame(&delisted, kind, &body, &out)
                .unwrap();
        }
        tokio::task::yield_now().await;
        assert!(sent(&mut rx).is_empty(), "nothing answered or relayed");
        assert_eq!(
            owner
                .ingest_ctx
                .store
                .contract_offers_for(
                    &channel,
                    &delisted.to_did_jig_string(),
                    Side::Owner,
                    OfferState::Accepted
                )
                .unwrap()
                .len(),
            1,
            "the share is left for the operator"
        );

        // Pushes reach configured peers only: a block posted now goes to the
        // listed follower's connection, and nothing to the delisted one's,
        // though both are connected and both shares are accepted.
        let (listed_out, mut listed_rx) = PeerSender::new(listed.clone());
        let (delisted_out, mut delisted_rx) = PeerSender::new(delisted.clone());
        let _listed = owner.peers.register(listed_out);
        let _delisted = owner.peers.register(delisted_out);
        let cid = post(
            &owner,
            &user,
            BlockKind::TextRender,
            serde_json::json!({"channel_id": channel, "body": "after the delisting"}),
        )
        .await
        .unwrap();
        let block = owner.ingest_ctx.store.get_block(&cid).unwrap().unwrap();
        contracts.stream.on_block(&block).unwrap();
        let pushed = sent(&mut listed_rx);
        assert_eq!(pushed.len(), 1, "{pushed:?}");
        assert_eq!(pushed[0].0, crate::v0_0_2_stream::RECORDS_FRAME);
        assert!(sent(&mut delisted_rx).is_empty(), "nothing pushed");
    }

    /// Once the owner records a follower's accept, it sends the follower the
    /// channel from its start, so the follower carries it at once: the pair
    /// runs no pull timer, and nothing here pulls.
    #[tokio::test]
    async fn an_accepted_share_is_carried_without_waiting_for_a_pull() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(3).await;
        let want = p.caught_up(&channel).await;
        assert_eq!(
            want,
            4 + 1,
            "the create, three posts, the share and the accept"
        );
        let row = p
            .follower
            .ingest_ctx
            .store
            .get_channel_by_id(&channel)
            .unwrap()
            .unwrap();
        assert_eq!(row.sequencer_did, p.owner.server_did.to_did_jig_string());
    }

    #[tokio::test(start_paused = true)]
    async fn a_follower_looping_on_records_from_is_cut_off_at_the_limit() {
        let (looping, polite) = (a_did(), a_did());
        let (owner, channel) = owner_sharing(&[&looping, &polite]).await;
        let stream = Contracts::new(&owner).stream;
        let limit = owner.config.federation.records_from;

        // One follower asks in a loop: its burst is answered, the rest are
        // refused with when to ask again, none dropped.
        let (out, mut rx) = PeerSender::new(looping.clone());
        for _ in 0..50 {
            stream
                .on_peer_frame(
                    &looping,
                    crate::v0_0_2_stream::RECORDS_FROM_FRAME,
                    &ask(&channel),
                    &out,
                )
                .unwrap()
                .unwrap();
        }
        let frames = sent(&mut rx);
        assert_eq!(frames.len(), 50, "every request answered");
        let records = frames
            .iter()
            .filter(|(k, _)| k == crate::v0_0_2_stream::RECORDS_FRAME)
            .count();
        assert_eq!(records, limit.burst as usize);
        let refusals: Vec<_> = frames
            .iter()
            .filter(|(k, _)| k == crate::v0_0_2_stream::RECORDS_LATER_FRAME)
            .collect();
        assert_eq!(refusals.len(), 50 - limit.burst as usize);
        let retry_after = jig_core::dcbor::decode(&refusals[0].1)
            .unwrap()
            .get("retry_after_ms")
            .and_then(|v| v.as_u64())
            .unwrap();
        assert_eq!(retry_after, 60_000 / u64::from(limit.per_min));

        // Meanwhile a follower polling every 10 s is answered every time.
        let (out, mut polite_rx) = PeerSender::new(polite.clone());
        for _ in 0..30 {
            stream
                .on_peer_frame(
                    &polite,
                    crate::v0_0_2_stream::RECORDS_FROM_FRAME,
                    &ask(&channel),
                    &out,
                )
                .unwrap()
                .unwrap();
            tokio::time::advance(crate::v0_0_2_stream::PULL_EVERY).await;
        }
        assert!(
            sent(&mut polite_rx)
                .iter()
                .all(|(k, _)| k == crate::v0_0_2_stream::RECORDS_FRAME),
            "a polling follower is never refused"
        );

        // And the looping one, once it waits, is answered again.
        let (out, mut rx) = PeerSender::new(looping.clone());
        stream
            .on_peer_frame(
                &looping,
                crate::v0_0_2_stream::RECORDS_FROM_FRAME,
                &ask(&channel),
                &out,
            )
            .unwrap()
            .unwrap();
        assert_eq!(sent(&mut rx)[0].0, crate::v0_0_2_stream::RECORDS_FRAME);
    }

    #[tokio::test(start_paused = true)]
    async fn a_follower_waits_as_long_as_the_owner_says() {
        let follower = state_with(vec![], &[]);
        let stream = Contracts::new(&follower).stream;
        let owner = a_did();
        let channel = jig_pipeline::ingest_record::label_cid("a channel");
        let later = jig_core::dcbor::encode(&jig_core::dcbor::Value::text_map([
            ("channel_id", jig_core::dcbor::Value::text(&channel)),
            ("retry_after_ms", jig_core::dcbor::Value::Unsigned(3_000)),
        ]))
        .unwrap();
        let (out, _rx) = PeerSender::new(owner.clone());
        stream
            .on_peer_frame(
                &owner,
                crate::v0_0_2_stream::RECORDS_LATER_FRAME,
                &later,
                &out,
            )
            .unwrap()
            .unwrap();
        let owner = owner.to_did_jig_string();
        let at = stream.retry_at(&owner, &channel).expect("held back");
        assert_eq!(at - tokio::time::Instant::now(), Duration::from_secs(3));
        tokio::time::advance(Duration::from_secs(3)).await;
        assert_eq!(stream.retry_at(&owner, &channel), None, "free to ask again");

        // A wait past the cap is held to it.
        let long = jig_core::dcbor::encode(&jig_core::dcbor::Value::text_map([
            ("channel_id", jig_core::dcbor::Value::text(&channel)),
            ("retry_after_ms", jig_core::dcbor::Value::Unsigned(u64::MAX)),
        ]))
        .unwrap();
        let owner_did = Did::from_did_jig_string(&owner).unwrap();
        stream
            .on_peer_frame(
                &owner_did,
                crate::v0_0_2_stream::RECORDS_LATER_FRAME,
                &long,
                &out,
            )
            .unwrap()
            .unwrap();
        let at = stream.retry_at(&owner, &channel).unwrap();
        assert_eq!(
            at - tokio::time::Instant::now(),
            crate::v0_0_2_stream::MAX_RETRY_AFTER
        );
    }

    /// The contract path across a restart of the follower while the owner
    /// streams to it: the owner's records past the follower's head arrive
    /// once it is back.
    #[tokio::test]
    async fn a_follower_restarted_mid_stream_catches_up() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.shared(0).await;
        p.follows.stream.pull_all();
        p.caught_up(&channel).await;
        for i in 0..5 {
            p.text(&channel, &format!("live {i}")).await;
        }
        p.dial.abort();
        // Down: the owner takes more, past one frame.
        for i in 0..crate::v0_0_2_stream::MAX_ENTRIES + 6 {
            p.text(&channel, &format!("while down {i}")).await;
        }

        // Back, on the same store and key, at a new address.
        let (follower, url) = serve(
            AppState::for_test_from(
                p.follower.config.clone(),
                p.follower.ingest_ctx.store.clone(),
                p.follower.ingest_ctx.server_key.clone(),
            )
            .unwrap(),
        )
        .await;
        crate::v0_0_2_manifest_log::publish(&follower)
            .await
            .unwrap();
        let follows = handle(&follower);
        let to_follower = peer(
            &url,
            follower.server_did.to_did_jig_string(),
            OfferPolicy::Hold,
        );
        tokio::spawn({
            let owner = p.owner.clone();
            async move { crate::v0_0_2_federation::connect_and_relay(&owner, &to_follower).await }
        });
        eventually("the connection", || {
            (p.owner.peers.sender_for(&follower.server_did).is_some()
                && follower.peers.sender_for(&p.owner.server_did).is_some())
            .then_some(())
        })
        .await;

        // What a follower does every `PULL_EVERY`.
        follows.stream.pull_all();
        let want = Pair::head(&p.owner, &channel).unwrap();
        eventually("the restarted follower at the owner's head", || {
            (Pair::head(&follower, &channel) == Some(want)).then_some(())
        })
        .await;
        for seq in 0..=want {
            assert_eq!(
                follower
                    .ingest_ctx
                    .store
                    .ingest_record_bytes(&channel, seq)
                    .unwrap(),
                p.owner
                    .ingest_ctx
                    .store
                    .ingest_record_bytes(&channel, seq)
                    .unwrap(),
                "seq {seq}"
            );
        }
    }

    // ---- A channel crosses servers by a share ------------------------------

    /// #454: a member of a shared channel whose DID a bridge on the follower
    /// manages gets the owner's posts at that bridge's sink, as from a
    /// channel the follower sequences. The delivery says it was not sequenced
    /// on the follower and carries no receipt of its own.
    #[tokio::test]
    async fn a_shared_channels_post_reaches_a_bridged_member_on_the_follower() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = post(
            &p.owner,
            &p.user,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#bridged", "tier": "public"}),
        )
        .await
        .unwrap();
        let managed = Did::from_ed25519_pubkey(
            SigningKey::from_bytes(&rand::random())
                .verifying_key()
                .as_bytes(),
        )
        .to_did_jig_string();
        post(
            &p.owner,
            &p.user,
            BlockKind::MemberAdd,
            serde_json::json!({"channel_id": channel, "member_did": managed}),
        )
        .await
        .unwrap();
        let (tx, sink) = tokio::sync::mpsc::unbounded_channel();
        let sink = std::sync::Mutex::new(sink);
        p.follower
            .ingest_ctx
            .fanout
            .register_bridge_did(managed.clone(), tx);
        post(
            &p.owner,
            &p.user,
            BlockKind::ChannelShare,
            serde_json::json!({
                "channel_id": channel,
                "to": p.follower.server_did.to_did_jig_string(),
                "grant": "read",
            }),
        )
        .await
        .unwrap();
        let a_did = p.owner.server_did.to_did_jig_string();
        eventually("the share accepted", || {
            p.follower
                .ingest_ctx
                .store
                .has_accepted_share(&channel, &a_did)
                .unwrap()
                .then_some(())
        })
        .await;

        let text = p.text(&channel, "to the bridged member").await;
        let got = eventually("the post at the follower's bridge sink", || {
            p.follows.stream.pull_all();
            while let Ok(d) = sink.lock().unwrap().try_recv() {
                if d.block.cid == text {
                    return Some(d);
                }
            }
            None
        })
        .await;
        assert!(!got.sequenced_here, "the owner sequenced it");
        assert!(got.receipt.is_none(), "the follower executed nothing");
        assert!(
            p.owner
                .ingest_ctx
                .store
                .get_receipts_for_block(&text)
                .unwrap()
                .iter()
                .all(|r| r.server_id == a_did),
            "the only receipt is the owner's"
        );
    }

    /// The v0.0.2 acceptance case (once `integration-tests` H3), on the one
    /// path a channel now crosses servers by (JEP-0014 rule 37, #357): Alice
    /// posts on `a`, and `b`, following `a`'s shared channel, holds the same
    /// block under the same CID, in `a`'s records byte for byte.
    ///
    /// `b` executed nothing: a carried block has no receipt of the follower's
    /// (JEP-0005 rule 12; `crate::follow`). H3 compared two servers'
    /// `render_hash`es, which only the legacy relay, re-running each block on
    /// the receiver, could give. Cross-server render agreement is
    /// `integration-tests/tests/federated_render_agrees.rs`. This fails if a
    /// follower starts executing carried blocks without that being decided.
    #[tokio::test]
    async fn a_post_crosses_by_a_share_and_runs_only_on_its_owner() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = post(
            &p.owner,
            &p.user,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#hello", "tier": "public"}),
        )
        .await
        .unwrap();
        post(
            &p.owner,
            &p.user,
            BlockKind::ChannelShare,
            serde_json::json!({
                "channel_id": channel,
                "to": p.follower.server_did.to_did_jig_string(),
                "grant": "read",
            }),
        )
        .await
        .unwrap();
        let a_did = p.owner.server_did.to_did_jig_string();
        let b_store = &p.follower.ingest_ctx.store;
        eventually("the share accepted", || {
            b_store
                .has_accepted_share(&channel, &a_did)
                .unwrap()
                .then_some(())
        })
        .await;

        let text = p.text(&channel, "hi from alice").await;
        // `a`'s head moves on as the contract's own records land: compare
        // with it as it stands, past the post.
        let posted = p
            .owner
            .ingest_ctx
            .store
            .get_ingest_record(&text)
            .unwrap()
            .unwrap()
            .seq;
        let want = eventually("b at a's head", || {
            p.follows.stream.pull_all();
            let a_head = Pair::head(&p.owner, &channel);
            (a_head >= Some(posted) && Pair::head(&p.follower, &channel) == a_head)
                .then_some(a_head.unwrap())
        })
        .await;
        let landed = b_store.get_block(&text).unwrap().unwrap();
        assert_eq!(landed.channel_id.as_deref(), Some(channel.as_str()));
        for seq in 0..=want {
            assert_eq!(
                b_store.ingest_record_bytes(&channel, seq).unwrap(),
                p.owner
                    .ingest_ctx
                    .store
                    .ingest_record_bytes(&channel, seq)
                    .unwrap(),
                "seq {seq}"
            );
        }

        let on_a = p
            .owner
            .ingest_ctx
            .store
            .get_receipts_for_block(&text)
            .unwrap();
        assert!(
            on_a.iter().any(|r| r.render_hash.is_some()),
            "a executed the block: {on_a:?}"
        );
        let on_b = b_store.get_receipts_for_block(&text).unwrap();
        assert!(
            on_b.is_empty(),
            "b carries the block and executed nothing: {on_b:?}"
        );
    }

    // ---- Writes through a follower (JEP-0005 rules 7a, 15) -----------------

    use crate::v0_0_2_relay::{Refusal, Submit};

    /// A block signed by `key`: its manifest, code and signature.
    fn signed(
        key: &SigningKey,
        kind: BlockKind,
        meta: serde_json::Value,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use ed25519_dalek::Signer as _;
        let mut builder = BlockManifest::builder()
            .version(semver::Version::new(0, 1, 0))
            .author(Author {
                did: did_of(key).into(),
                public_key: None,
                roles: vec![],
            });
        if let serde_json::Value::Object(map) = meta {
            for (k, v) in map {
                builder = builder.metadata_entry(&k, v);
            }
        }
        let manifest = builder
            .build()
            .unwrap()
            .with_kind(kind)
            .to_canonical_bytes()
            .unwrap();
        let code: Vec<u8> = Vec::new();
        let sig = key
            .sign(&serde_json::to_vec(&(&manifest, &code)).unwrap())
            .to_bytes()
            .to_vec();
        (manifest, code, sig)
    }

    /// Post `parts` as a client of `state` would.
    async fn client_post(
        state: &AppState,
        parts: &(Vec<u8>, Vec<u8>, Vec<u8>),
    ) -> Result<String, Refusal> {
        crate::v0_0_2_relay::post(
            state,
            &parts.0,
            &parts.1,
            parts.2.clone(),
            7,
            &crate::v0_0_2_relay::ws_caller(7, None, None),
            true,
        )
        .await
    }

    /// The submit a follower would send for `parts`, into `channel`.
    fn submit_of(channel: &str, parts: &(Vec<u8>, Vec<u8>, Vec<u8>)) -> Submit {
        Submit {
            request_id: 1,
            channel_id: channel.to_string(),
            bundle: serde_json::to_vec(&(&parts.0, &parts.1)).unwrap(),
            sig: parts.2.clone(),
        }
    }

    fn text_in(channel: &str, body: &str) -> serde_json::Value {
        serde_json::json!({"channel_id": channel, "body": body})
    }

    impl Pair {
        /// A channel shared with `grant`, accepted, and carried by the
        /// follower.
        async fn carried(&self, grant: &str) -> String {
            let channel = self.channel().await;
            self.share(&channel, grant).await;
            self.both(&channel, OfferState::Accepted).await;
            self.follows.stream.pull_all();
            self.caught_up(&channel).await;
            channel
        }

        fn owner_relay(&self) -> Arc<Relay> {
            self.owner.relay.get().unwrap().clone()
        }
    }

    /// A `shared` MLS channel on `p`'s owner, created by its user: the
    /// channel, the user's MLS member and the group's id.
    async fn shared_mls_channel(p: &Pair) -> (String, jig_mls::member::Member, Vec<u8>) {
        shared_mls_channel_with(p, "#across", serde_json::json!({})).await
    }

    /// [`shared_mls_channel`] as `slug`, its creation block carrying `terms`
    /// too (`join`, `join_servers`).
    async fn shared_mls_channel_with(
        p: &Pair,
        slug: &str,
        terms: serde_json::Value,
    ) -> (String, jig_mls::member::Member, Vec<u8>) {
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let did = jig_core::did::Did::from_ed25519_pubkey(p.user.verifying_key().as_bytes());
        let creator = jig_mls::member::Member::new(&p.user.to_bytes(), &did).unwrap();
        let created = creator.create_group().unwrap();
        let mut meta = serde_json::json!({
            "slug": slug,
            "tier": "shared",
            "suite": "mls",
            "mls_group_info": b64(&created.group_info),
            "mls_ratchet_tree": b64(&created.ratchet_tree),
        });
        if let (Some(meta), serde_json::Value::Object(terms)) = (meta.as_object_mut(), terms) {
            meta.extend(terms);
        }
        let channel = post(&p.owner, &p.user, BlockKind::ChannelCreate, meta)
            .await
            .unwrap();
        (channel, creator, created.group_id)
    }

    /// JEP-0014 rule 13: a self-join through a follower, by an MLS external
    /// commit against the group the follower mirrors. The follower checks
    /// the joiner's role on its side and relays it under its `member` grant
    /// only if the channel lets granted servers' roles count; the owner then
    /// takes it on that grant.
    #[tokio::test]
    async fn a_self_join_through_a_follower_needs_granted_servers_and_the_followers_role() {
        use jig_mls::member::Member;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let p = pair(OfferPolicy::Accept).await;
        // A joiner on the follower is a guest there: admitted, not recorded.
        let cases = [
            (
                "#granted",
                serde_json::json!({"join": "guest", "join_servers": "granted"}),
                None,
            ),
            (
                "#owners",
                serde_json::json!({"join": "guest"}),
                Some("join there"),
            ),
            (
                "#members",
                serde_json::json!({"join": "member", "join_servers": "granted"}),
                Some("below"),
            ),
        ];
        for (slug, terms, refused) in cases {
            let (channel, _, _) = shared_mls_channel_with(&p, slug, terms).await;
            p.share(&channel, "member").await;
            p.both(&channel, OfferState::Accepted).await;
            p.follows.stream.pull_all();
            p.caught_up(&channel).await;

            let key = SigningKey::from_bytes(&rand::random());
            let did = jig_core::did::Did::from_ed25519_pubkey(key.verifying_key().as_bytes());
            let joiner = Member::new(&key.to_bytes(), &did).unwrap();
            let mirrored = p
                .follower
                .ingest_ctx
                .store
                .get_mls_group_by_id(&channel)
                .unwrap()
                .unwrap();
            let (_, commit) = joiner.join_external(&mirrored.group_info.unwrap()).unwrap();
            let did = did.to_did_jig_string();
            let parts = signed(
                &key,
                BlockKind::MemberAdd,
                serde_json::json!({
                    "channel_id": channel,
                    "member_did": did,
                    "mls_commit": b64(&commit.commit),
                }),
            );
            let joined = client_post(&p.follower, &parts).await;
            let at_owner = p
                .owner
                .ingest_ctx
                .store
                .is_member_by_id(&channel, &did)
                .unwrap();
            match refused {
                None => {
                    joined.unwrap();
                    assert!(at_owner, "{slug}: the owner took the join");
                }
                Some(why) => {
                    let refusal = joined.unwrap_err();
                    assert_eq!(refusal.code, "JOIN_REFUSED", "{slug}: {refusal:?}");
                    assert!(refusal.message.contains(why), "{slug}: {}", refusal.message);
                    assert!(!at_owner, "{slug}: nothing reached the owner");
                    // A follower that relays it anyway meets the owner's own
                    // check where only the owner's roles count.
                    if slug == "#owners" {
                        let answer = p
                            .owner_relay()
                            .accept(&p.follower.server_did, submit_of(&channel, &parts))
                            .await;
                        let (_, expected, _) = crate::v0_0_2_ingest_error::classify_ingest_error(
                            &IngestError::NotChannelOwner {
                                kind: "member-add".into(),
                                slug: String::new(),
                                sender: did.clone(),
                            },
                        );
                        assert_eq!(answer.code, expected, "{answer:?}");
                        assert!(
                            !p.owner
                                .ingest_ctx
                                .store
                                .is_member_by_id(&channel, &did)
                                .unwrap()
                        );
                    }
                }
            }
        }
    }

    /// A `shared` channel's offer goes only to a peer whose handshake says
    /// it implements tiers: one without them would carry it untiered. The
    /// offer waits, unanswered.
    #[tokio::test]
    async fn a_shared_channel_is_not_offered_to_a_peer_without_tiers() {
        let p = pair(OfferPolicy::Accept).await;
        let (channel, _, _) = shared_mls_channel(&p).await;
        // The follower's newest connection is one that did not ask for tiers.
        let (old, mut old_rx) = PeerSender::new(p.follower.server_did.clone());
        let _registration = p.owner.peers.register(old);
        p.share(&channel, "write").await;
        let offered = eventually("the owner's offer", || {
            p.offers(Side::Owner, &channel, OfferState::Offered).pop()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(old_rx.try_recv().is_err(), "nothing sent to the old peer");
        assert!(
            p.offers(Side::Follower, &channel, OfferState::Accepted)
                .is_empty(),
            "the follower never saw it"
        );
        assert_eq!(
            p.offers(Side::Owner, &channel, OfferState::Offered),
            vec![offered],
            "the offer waits"
        );
    }

    /// JEP-0014 rule 13 across servers: a `shared` MLS channel on its owner,
    /// shared with a follower. A member whose client is on the follower joins
    /// by Welcome and posts through it; the owner's member reads the post.
    /// Neither server ever holds the plaintext.
    #[tokio::test]
    async fn a_shared_mls_channel_is_written_through_its_follower_and_read_at_its_owner() {
        use jig_mls::member::Member;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let did = |key: &SigningKey| {
            jig_core::did::Did::from_ed25519_pubkey(key.verifying_key().as_bytes())
        };
        let p = pair(OfferPolicy::Accept).await;
        let (channel, creator, gid) = shared_mls_channel(&p).await;
        p.share(&channel, "write").await;
        p.both(&channel, OfferState::Accepted).await;

        // A member whose client is on the follower, added on the owner. Its
        // key package reaches the creator directly (custodians: Task 8).
        let remote_key = SigningKey::from_bytes(&rand::random());
        let remote = Member::new(&remote_key.to_bytes(), &did(&remote_key)).unwrap();
        let kp = remote.key_packages(1, false).unwrap().remove(0);
        let remote_did = did(&remote_key).to_did_jig_string();
        let commit = creator.add(&gid, &kp, &remote_did).unwrap();
        post(
            &p.owner,
            &p.user,
            BlockKind::MemberAdd,
            serde_json::json!({
                "channel_id": channel,
                "member_did": remote_did,
                "mls_commit": b64(&commit.commit),
                "mls_welcome": b64(commit.welcome.as_ref().unwrap()),
            }),
        )
        .await
        .unwrap();
        creator.confirm(&gid).unwrap();
        assert_eq!(
            remote
                .join_welcome(commit.welcome.as_ref().unwrap())
                .unwrap(),
            gid
        );
        p.follows.stream.pull_all();
        p.caught_up(&channel).await;
        assert_eq!(
            p.follower
                .ingest_ctx
                .store
                .get_mls_group_by_id(&channel)
                .unwrap()
                .unwrap()
                .epoch,
            1,
            "the follower's mirror moved with the commit"
        );

        // The remote member posts through the follower.
        let secret = "the meeting moved to thursday";
        let (ct, epoch) = remote.encrypt(&gid, secret.as_bytes()).unwrap();
        let parts = {
            use ed25519_dalek::Signer as _;
            let manifest = BlockManifest::builder()
                .version(semver::Version::new(0, 1, 0))
                .author(Author {
                    did: did(&remote_key),
                    public_key: None,
                    roles: vec![],
                })
                .privacy(jig_core::Privacy {
                    encryption: jig_core::EncryptionSuite::Mls,
                    recipients: vec![],
                    metadata_visibility: Default::default(),
                })
                .metadata_entry("channel_id", serde_json::json!(channel))
                .metadata_entry("mls_message", serde_json::json!(b64(&ct)))
                .metadata_entry("mls_epoch", serde_json::json!(epoch))
                .build()
                .unwrap()
                .with_kind(BlockKind::TextRender)
                .to_canonical_bytes()
                .unwrap();
            let code: Vec<u8> = Vec::new();
            let sig = remote_key
                .sign(&serde_json::to_vec(&(&manifest, &code)).unwrap())
                .to_bytes()
                .to_vec();
            (manifest, code, sig)
        };
        let cid = client_post(&p.follower, &parts).await.unwrap();
        let at_owner = p
            .owner
            .ingest_ctx
            .store
            .get_block(&cid)
            .unwrap()
            .expect("landed at the owner");
        assert_eq!(at_owner.channel_id.as_deref(), Some(channel.as_str()));
        p.caught_up(&channel).await;
        // The owner knows which server relayed the member's latest write:
        // the hint `jig channel members --via` lists after a contract ends.
        let via = p
            .owner
            .ingest_ctx
            .store
            .last_relay_by_sender(&channel)
            .unwrap();
        assert_eq!(
            via.get(&remote_did).cloned().flatten(),
            Some(p.follower.server_did.to_did_jig_string())
        );
        assert_eq!(via.get(&did(&p.user).to_did_jig_string()), Some(&None));

        // The owner's member reads it from what the owner stored.
        let (stored, _): (Vec<u8>, Vec<u8>) =
            serde_json::from_slice(&at_owner.bundle_bytes).unwrap();
        let stored: BlockManifest = serde_json::from_slice(&stored).unwrap();
        let ct = base64::engine::general_purpose::STANDARD
            .decode(stored.metadata["mls_message"].as_str().unwrap())
            .unwrap();
        let read = creator.decrypt(&gid, &ct).unwrap();
        assert_eq!(read.plaintext, secret.as_bytes());

        // Neither server holds the plaintext, in any block of the channel.
        for state in [&p.owner, &p.follower] {
            for (_, manifest) in kinds_in(state, &channel) {
                assert!(
                    !serde_json::to_string(&manifest).unwrap().contains(secret),
                    "a server holds the plaintext"
                );
            }
        }
    }

    /// The client's side of the test above: jig-client's own builders and
    /// MLS sessions, as `jig` runs them. The owner's member names the
    /// channel by slug on its server; the member on the follower names it by
    /// id, the only name it has there, and files its group under the id. Its
    /// `send` reaches the owner, and the owner's member reads it.
    #[tokio::test]
    async fn a_member_on_the_follower_sends_to_a_shared_mls_channel_by_its_id() {
        use jig_client::Identity;
        use jig_client::blocks::{BuiltBlock, build_sealed_text, build_with_metadata};
        use jig_client::secure::{ReadIn, Seen, Session};
        const OWNER: &str = "wss://owner";
        const FOLLOWER: &str = "wss://follower";
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let parts = |b: &BuiltBlock| {
            (
                b.manifest_bytes.clone(),
                b.code_bytes.clone(),
                b.sender_sig.clone(),
            )
        };
        // A block as a server serves it to a client, from what it stored.
        let served = |state: &AppState, cid: &str| {
            let block = state.ingest_ctx.store.get_block(cid).unwrap().unwrap();
            jig_client::open::open(&jig_client::DeliveredBlock {
                bundle_b64: b64(&block.bundle_bytes),
                sig_b64: Some(b64(&block.sender_sig)),
                receipts: vec![],
                delivery_cid: format!("delivery:{cid}"),
                ingest: None,
            })
            .unwrap()
        };
        let homes = tempfile::tempdir().unwrap();
        let p = pair(OfferPolicy::Accept).await;

        // The owner's member creates the channel on the owner.
        let alice = Identity::from_signing_key(p.user.clone());
        let alice_mls = Session::open(
            &homes.path().join("alice"),
            Identity::from_signing_key(p.user.clone()),
        )
        .unwrap();
        let created = alice_mls.create_group(OWNER, "#across").unwrap();
        let channel = post(
            &p.owner,
            &p.user,
            BlockKind::ChannelCreate,
            serde_json::json!({
                "slug": "#across",
                "tier": "shared",
                "suite": "mls",
                "mls_group_info": b64(&created.group_info),
                "mls_ratchet_tree": b64(&created.ratchet_tree),
            }),
        )
        .await
        .unwrap();
        p.share(&channel, "write").await;
        p.both(&channel, OfferState::Accepted).await;

        // She adds bob, whose client is on the follower, by slug.
        let bob_key = SigningKey::from_bytes(&rand::random());
        let bob = Identity::from_signing_key(bob_key.clone());
        let bob_mls = Session::open(
            &homes.path().join("bob"),
            Identity::from_signing_key(bob_key),
        )
        .unwrap();
        let kp = bob_mls.key_packages(1, false).unwrap().remove(0);
        let commit = alice_mls
            .prepare_add(OWNER, "#across", &kp, bob_mls.did())
            .unwrap();
        let add = build_with_metadata(
            &alice,
            BlockKind::MemberAdd,
            jig_core::HlcTimestamp::now_wall(alice.did().clone()),
            serde_json::json!({
                "channel": "#across",
                "member_did": bob_mls.did(),
                "mls_commit": b64(&commit.commit),
                "mls_welcome": b64(commit.welcome.as_ref().unwrap()),
                "mls_epoch": commit.epoch,
            }),
        );
        let add = client_post(&p.owner, &parts(&add)).await.unwrap();
        alice_mls.confirm(OWNER, "#across").unwrap();
        p.follows.stream.pull_all();
        p.caught_up(&channel).await;

        // Bob reads the add from the follower, under the id.
        let at_follower = ReadIn {
            key: &channel,
            id: &channel,
            slug: "#across",
        };
        assert_eq!(
            bob_mls.observe_in(FOLLOWER, Some(&at_follower), &served(&p.follower, &add)),
            Seen::Joined
        );

        // `jig send <id>` on the follower.
        let secret = "the meeting moved to thursday";
        let (message, epoch) = bob_mls.encrypt(FOLLOWER, &channel, secret).unwrap();
        let sent = build_sealed_text(
            &bob,
            &channel,
            &message,
            epoch,
            jig_core::HlcTimestamp::now_wall(bob.did().clone()),
        );
        let cid = client_post(&p.follower, &parts(&sent))
            .await
            .expect("the follower takes a post to the channel by its id");

        // The owner's member reads it from what the owner stored.
        let at_owner = ReadIn {
            key: "#across",
            id: &channel,
            slug: "#across",
        };
        assert_eq!(
            alice_mls.observe_in(OWNER, Some(&at_owner), &served(&p.owner, &cid)),
            Seen::Text {
                sender: bob_mls.did().to_string(),
                text: secret.to_string(),
            }
        );
    }

    #[tokio::test]
    async fn a_write_through_a_write_follower_lands_at_the_owner_and_comes_back() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.carried("write").await;
        let author = SigningKey::from_bytes(&rand::random());
        let parts = signed(&author, BlockKind::TextRender, text_in(&channel, "hello"));

        let cid = client_post(&p.follower, &parts).await.unwrap();
        let owner = &p.owner.ingest_ctx.store;
        let block = owner.get_block(&cid).unwrap().expect("landed at the owner");
        assert_eq!(block.channel_id.as_deref(), Some(channel.as_str()));
        assert_eq!(
            block.federated_from.as_deref(),
            Some(p.follower.server_did.to_did_jig_string().as_str()),
            "the owner records the relaying server"
        );
        // Back through the owner's stream, with the owner's record.
        let head = p.caught_up(&channel).await;
        let record = p
            .follower
            .ingest_ctx
            .store
            .get_ingest_record(&cid)
            .unwrap()
            .unwrap();
        assert_eq!(record.seq, head);
        assert_eq!(record.sequencer, p.owner.server_did.to_did_jig_string());

        // The same signed block again is the block already taken.
        assert_eq!(client_post(&p.follower, &parts).await.unwrap(), cid);
        assert_eq!(Pair::head(&p.owner, &channel), Some(head), "it landed once");
    }

    /// An author over the owner's rate is told the owner's wait, which the
    /// follower passes on rather than its own.
    #[tokio::test]
    async fn an_author_over_the_owners_rate_is_told_the_owners_wait() {
        let p = pair_tuned(OfferPolicy::Accept, None, |config| {
            // The owner's user creates and shares; the author gets two.
            config.auth.rate_limit.per_did_burst = 2;
            config.auth.rate_limit.per_did_per_second = 1;
        })
        .await;
        let channel = p.carried("write").await;
        let author = SigningKey::from_bytes(&rand::random());
        for body in ["one", "two"] {
            let parts = signed(&author, BlockKind::TextRender, text_in(&channel, body));
            client_post(&p.follower, &parts).await.unwrap();
        }
        let third = signed(&author, BlockKind::TextRender, text_in(&channel, "three"));
        let refused = client_post(&p.follower, &third).await.unwrap_err();
        assert_eq!(refused.code, "RATE_LIMITED", "{refused:?}");
        assert_eq!(refused.retry_after_ms, Some(1_000), "{refused:?}");
    }

    /// `jig send` on a follower: the client's own block builder names the
    /// carried channel by the id it was given, and the write lands at the
    /// owner. A slug names the channel only at its owner.
    #[tokio::test]
    async fn a_client_on_a_follower_posts_to_a_carried_channel_by_its_id() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.carried("write").await;
        let user = jig_client::identity::Identity::from_signing_key(SigningKey::from_bytes(
            &rand::random(),
        ));
        let hlc = jig_core::HlcTimestamp {
            wall_ms: 1_747_680_000_000,
            logical: 0,
            server_did: user.did().clone(),
        };
        let parts = |block: jig_client::blocks::BuiltBlock| {
            (block.manifest_bytes, block.code_bytes, block.sender_sig)
        };

        let by_slug = parts(jig_client::blocks::build_text_render(
            &user,
            "#shared",
            "by slug",
            hlc.clone(),
        ));
        let refused = client_post(&p.follower, &by_slug).await.unwrap_err();
        assert_eq!(refused.code, "UNKNOWN_CHANNEL", "{refused:?}");

        let by_id = parts(jig_client::blocks::build_text_render(
            &user, &channel, "by id", hlc,
        ));
        let cid = client_post(&p.follower, &by_id).await.unwrap();
        let block = p
            .owner
            .ingest_ctx
            .store
            .get_block(&cid)
            .unwrap()
            .expect("the owner records it");
        assert_eq!(block.channel_id.as_deref(), Some(channel.as_str()));
    }

    #[tokio::test]
    async fn a_read_follower_relays_no_content_and_the_owner_refuses_it_too() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.carried("read").await;
        let author = SigningKey::from_bytes(&rand::random());
        let parts = signed(&author, BlockKind::TextRender, text_in(&channel, "hi"));
        let refused = client_post(&p.follower, &parts).await.unwrap_err();
        assert_eq!(refused.code, "GRANT_REFUSED", "{refused:?}");

        // A follower that relays it anyway meets the owner's own check.
        let answer = p
            .owner_relay()
            .accept(&p.follower.server_did, submit_of(&channel, &parts))
            .await;
        assert_eq!(answer.code, "GRANT_REFUSED", "{answer:?}");
        assert!(
            p.owner
                .ingest_ctx
                .store
                .get_block(&answer.block_cid)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn membership_goes_only_through_a_member_follower() {
        let member = did_of(&SigningKey::from_bytes(&rand::random()));
        let add = |channel: &str| serde_json::json!({"channel_id": channel, "member_did": member});

        let p = pair(OfferPolicy::Accept).await;
        let channel = p.carried("write").await;
        let parts = signed(&p.user, BlockKind::MemberAdd, add(&channel));
        let refused = client_post(&p.follower, &parts).await.unwrap_err();
        assert_eq!(refused.code, "GRANT_REFUSED", "{refused:?}");

        let p = pair(OfferPolicy::Accept).await;
        let channel = p.carried("member").await;
        let parts = signed(&p.user, BlockKind::MemberAdd, add(&channel));
        client_post(&p.follower, &parts).await.unwrap();
        assert!(
            p.owner
                .ingest_ctx
                .store
                .is_member_by_id(&channel, &member)
                .unwrap()
        );
        // As the channel's rule allows: a stranger may not add members.
        let stranger = SigningKey::from_bytes(&rand::random());
        let parts = signed(&stranger, BlockKind::MemberAdd, add(&channel));
        let refused = client_post(&p.follower, &parts).await.unwrap_err();
        assert_ne!(
            refused.code, "GRANT_REFUSED",
            "the owner's gate, not the grant"
        );
    }

    use axum::http::StatusCode;

    /// `parts` posted to the channel-op route a client's `jig channel join`
    /// and `jig channel add` use, `POST /api/v1/channels/:ref/members`.
    async fn members_post(
        state: &Arc<AppState>,
        channel: &str,
        parts: &(Vec<u8>, Vec<u8>, Vec<u8>),
    ) -> Result<String, (StatusCode, String)> {
        use axum::extract::{Path, State};
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let body = crate::v0_0_2_admin::BundleSubmission {
            bundle_b64: b64(&serde_json::to_vec(&(&parts.0, &parts.1)).unwrap()),
            sig_b64: b64(&parts.2),
        };
        crate::v0_0_2_admin::add_member(
            State(state.clone()),
            Path(channel.to_string()),
            axum::http::Extensions::new(),
            axum::Json(body),
        )
        .await
        .map(|ok| ok.0.block_cid)
        .map_err(|(status, body)| (status, body.0.code.clone()))
    }

    /// `parts` posted to `POST /api/v1/blocks` from `ip`, as the listener
    /// records a caller's address.
    async fn rest_post(
        state: &Arc<AppState>,
        parts: &(Vec<u8>, Vec<u8>, Vec<u8>),
        ip: &str,
    ) -> Result<String, (StatusCode, String)> {
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let body = crate::v0_0_2_blocks::SubmitBody {
            bundle_b64: b64(&serde_json::to_vec(&(&parts.0, &parts.1)).unwrap()),
            sig_b64: b64(&parts.2),
        };
        let mut extensions = axum::http::Extensions::new();
        let addr: std::net::SocketAddr = format!("{ip}:40000").parse().unwrap();
        extensions.insert(axum::extract::ConnectInfo(addr));
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            crate::v0_0_2_blocks::CAPABILITIES_HEADER,
            jig_core::tier::TIERS_FEATURE.parse().unwrap(),
        );
        crate::v0_0_2_blocks::submit_block(
            axum::extract::State(state.clone()),
            headers,
            extensions,
            axum::Json(body),
        )
        .await
        .map(|ok| ok.0.block_cid)
        .map_err(|(status, body)| (status, body.0.code.clone()))
    }

    /// A REST write's relay slots are its caller's: whoever replays an
    /// author's signed blocks from their own address fills their own
    /// [`crate::v0_0_2_relay::MAX_CLIENT_IN_FLIGHT`] (each request is its
    /// own connection, and the address is the client), and the author, from
    /// theirs, still gets through.
    #[tokio::test]
    async fn a_replayer_fills_its_own_client_slots_not_the_authors() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.carried("write").await;
        let (silent, mut swallowed) = PeerSender::new(p.owner.server_did.clone());
        let _registration = p.follower.peers.register(silent);
        let author = SigningKey::from_bytes(&rand::random());
        let mut waiting = Vec::new();
        for i in 0..crate::v0_0_2_relay::MAX_CLIENT_IN_FLIGHT {
            let parts = signed(
                &author,
                BlockKind::TextRender,
                text_in(&channel, &format!("{i}")),
            );
            let follower = p.follower.clone();
            waiting.push(tokio::spawn(async move {
                rest_post(&follower, &parts, "192.0.2.1").await
            }));
        }
        let ten_s = std::time::Duration::from_secs(10);
        for _ in 0..crate::v0_0_2_relay::MAX_CLIENT_IN_FLIGHT {
            tokio::time::timeout(ten_s, swallowed.recv())
                .await
                .expect("a replayed write is relayed")
                .expect("a relay sent");
        }
        let more = signed(&author, BlockKind::TextRender, text_in(&channel, "more"));
        assert_eq!(
            rest_post(&p.follower, &more, "192.0.2.1")
                .await
                .unwrap_err(),
            (StatusCode::TOO_MANY_REQUESTS, "RELAY_BUSY".to_string()),
            "the replayer's own slots are full"
        );

        let own = signed(&author, BlockKind::TextRender, text_in(&channel, "mine"));
        let mine = {
            let follower = p.follower.clone();
            tokio::spawn(async move { rest_post(&follower, &own, "198.51.100.7").await })
        };
        tokio::time::timeout(ten_s, swallowed.recv())
            .await
            .expect("the author's write is relayed, not RELAY_BUSY")
            .expect("a relay sent");
        mine.abort();
        for task in waiting {
            task.abort();
        }
    }

    /// A block the owner holds, resubmitted by anyone, is answered with its
    /// CID and spends none of its author's per-DID rate; a block that has not
    /// landed still does.
    #[tokio::test]
    async fn a_held_block_resubmitted_spends_none_of_its_authors_rate() {
        let p = pair_tuned(OfferPolicy::Accept, None, |c| {
            c.auth.rate_limit.per_did_burst = 4;
            c.auth.rate_limit.per_did_per_second = 1;
        })
        .await;
        let channel = p.channel().await;
        let parts = signed(&p.user, BlockKind::TextRender, text_in(&channel, "once"));
        let cid = rest_post(&p.owner, &parts, "198.51.100.7").await.unwrap();
        for _ in 0..12 {
            assert_eq!(rest_post(&p.owner, &parts, "192.0.2.1").await.unwrap(), cid);
        }
        assert_eq!(
            rest_post(&p.owner, &parts, "198.51.100.7").await.unwrap(),
            cid,
            "the author's own retry succeeds"
        );
        let next = signed(&p.user, BlockKind::TextRender, text_in(&channel, "next"));
        rest_post(&p.owner, &next, "198.51.100.7")
            .await
            .expect("the replays spent none of the author's rate");

        // Never landed: refused at the write gate, and charged every time.
        let stranger = SigningKey::from_bytes(&rand::random());
        let refused = signed(
            &stranger,
            BlockKind::ChannelShare,
            serde_json::json!({
                "channel_id": channel,
                "to": p.follower.server_did.to_did_jig_string(),
                "grant": "write",
            }),
        );
        let codes: Vec<String> =
            futures::future::join_all((0..8).map(|_| rest_post(&p.owner, &refused, "192.0.2.1")))
                .await
                .into_iter()
                .map(|r| r.unwrap_err().1)
                .collect();
        assert!(
            codes.iter().any(|c| c == "RATE_LIMITED"),
            "a block that never landed is charged: {codes:?}"
        );
    }

    /// The members route relays a carried channel's membership like any
    /// client write: under a `member` grant a join and an add land at the
    /// owner; under `write` (or `read`) they are `GRANT_REFUSED`, not
    /// `CARRIED_CHANNEL`. On the owner the route is unchanged.
    #[tokio::test]
    async fn the_members_route_relays_a_carried_channels_membership_under_its_grant() {
        let joiner = SigningKey::from_bytes(&rand::random());
        let joiner_did = did_of(&joiner);
        let added = did_of(&SigningKey::from_bytes(&rand::random()));
        let member = |channel: &str, did: &str| serde_json::json!({"channel_id": channel, "member_did": did});

        for grant in ["write", "read"] {
            let p = pair(OfferPolicy::Accept).await;
            let channel = p.carried(grant).await;
            let join = signed(&joiner, BlockKind::MemberAdd, member(&channel, &joiner_did));
            assert_eq!(
                members_post(&p.follower, &channel, &join)
                    .await
                    .unwrap_err(),
                (StatusCode::FORBIDDEN, "GRANT_REFUSED".to_string()),
                "a join under `{grant}`"
            );
            let add = signed(&p.user, BlockKind::MemberAdd, member(&channel, &added));
            assert_eq!(
                members_post(&p.follower, &channel, &add).await.unwrap_err(),
                (StatusCode::FORBIDDEN, "GRANT_REFUSED".to_string()),
                "an add under `{grant}`"
            );
            let at_owner = |did: &str| {
                p.owner
                    .ingest_ctx
                    .store
                    .is_member_by_id(&channel, did)
                    .unwrap()
            };
            assert!(
                !at_owner(&joiner_did) && !at_owner(&added),
                "nothing landed"
            );
        }

        let p = pair(OfferPolicy::Accept).await;
        let channel = p.carried("member").await;
        let is_member = |did: &str| {
            p.owner
                .ingest_ctx
                .store
                .is_member_by_id(&channel, did)
                .unwrap()
        };
        let join = signed(&joiner, BlockKind::MemberAdd, member(&channel, &joiner_did));
        members_post(&p.follower, &channel, &join).await.unwrap();
        assert!(is_member(&joiner_did), "the join landed at the owner");
        let via = p
            .owner
            .ingest_ctx
            .store
            .last_relay_by_sender(&channel)
            .unwrap();
        assert_eq!(
            via.get(&joiner_did).cloned().flatten(),
            Some(p.follower.server_did.to_did_jig_string()),
            "the owner took the join as relayed by the follower"
        );
        let add = signed(&p.user, BlockKind::MemberAdd, member(&channel, &added));
        members_post(&p.follower, &channel, &add).await.unwrap();
        assert!(is_member(&added), "the add landed at the owner");

        // On the owner, the route ingests directly, as before.
        let local = did_of(&SigningKey::from_bytes(&rand::random()));
        let add = signed(&p.user, BlockKind::MemberAdd, member(&channel, &local));
        members_post(&p.owner, &channel, &add).await.unwrap();
        assert!(is_member(&local), "an owner-side add");
        // And the owner's own gate still decides: a stranger adding someone
        // else is refused by it, not by the grant.
        let stranger = SigningKey::from_bytes(&rand::random());
        let other = did_of(&SigningKey::from_bytes(&rand::random()));
        let add = signed(&stranger, BlockKind::MemberAdd, member(&channel, &other));
        let (_, code) = members_post(&p.follower, &channel, &add).await.unwrap_err();
        assert_ne!(code, "GRANT_REFUSED", "the owner's gate, not the grant");
        assert!(!is_member(&other));
    }

    #[tokio::test]
    async fn a_relayed_block_needs_its_authors_signature_whatever_the_grant() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.carried("member").await;
        let author = SigningKey::from_bytes(&rand::random());
        let mut parts = signed(&author, BlockKind::TextRender, text_in(&channel, "forged"));
        parts.2[0] ^= 1;
        let refused = client_post(&p.follower, &parts).await.unwrap_err();
        assert_eq!(refused.code, "INVALID_SIG", "{refused:?}");
        let answer = p
            .owner_relay()
            .accept(&p.follower.server_did, submit_of(&channel, &parts))
            .await;
        assert_eq!(answer.code, "INVALID_SIG", "{answer:?}");
    }

    #[tokio::test]
    async fn a_follower_relays_only_into_the_channel_it_shares_and_never_a_banned_author() {
        let banned = SigningKey::from_bytes(&rand::random());
        let banned_did = did_of(&banned);
        let p = pair_tuned(OfferPolicy::Accept, None, |c| {
            c.auth.admission.banned_dids = vec![banned_did.clone()];
        })
        .await;
        let channel = p.carried("write").await;
        let unshared = post(
            &p.owner,
            &p.user,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#unshared", "tier": "public"}),
        )
        .await
        .unwrap();
        let author = SigningKey::from_bytes(&rand::random());
        let relay = p.owner_relay();
        let follower = &p.follower.server_did;

        // A block for another channel, sent under this share.
        let elsewhere = signed(&author, BlockKind::TextRender, text_in(&unshared, "in"));
        let answer = relay
            .accept(follower, submit_of(&channel, &elsewhere))
            .await;
        assert_eq!(answer.code, "RELAY_OUTSIDE_SHARE", "{answer:?}");
        // A channel the share does not cover.
        let answer = relay
            .accept(follower, submit_of(&unshared, &elsewhere))
            .await;
        assert_eq!(answer.code, "NOT_SHARED", "{answer:?}");
        // A channel-create is outside every share.
        let create = signed(
            &author,
            BlockKind::ChannelCreate,
            serde_json::json!({"slug": "#new", "tier": "public"}),
        );
        let answer = relay.accept(follower, submit_of(&channel, &create)).await;
        assert_eq!(answer.code, "RELAY_OUTSIDE_SHARE", "{answer:?}");
        assert!(
            p.owner
                .ingest_ctx
                .store
                .get_block(&unshared)
                .unwrap()
                .is_some()
        );

        // An author the owner bans, admitted by the follower.
        let parts = signed(&banned, BlockKind::TextRender, text_in(&channel, "banned"));
        let refused = client_post(&p.follower, &parts).await.unwrap_err();
        assert_eq!(refused.code, "NOT_ADMITTED", "{refused:?}");
    }

    /// A share ended while a relayed block waits for its channel's gate
    /// ends it for that block too: the share is read again under the gate.
    #[tokio::test]
    async fn a_share_ended_while_a_relayed_block_waits_is_not_used() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.carried("write").await;
        let relay = p.owner_relay();
        let follower = &p.follower.server_did;
        let store = &p.owner.ingest_ctx.store;
        let share = store
            .contract_offers_for(
                &channel,
                &follower.to_did_jig_string(),
                Side::Owner,
                OfferState::Accepted,
            )
            .unwrap()
            .pop()
            .expect("the follower's share");
        let author = SigningKey::from_bytes(&rand::random());
        let parts = signed(&author, BlockKind::TextRender, text_in(&channel, "late"));
        let gate = store.gate_channel(&channel, true).await;
        let (answer, ()) =
            tokio::join!(relay.accept(follower, submit_of(&channel, &parts)), async {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                assert!(
                    store
                        .move_contract_offer(
                            &share.offer_id,
                            OfferState::Accepted,
                            OfferState::Ending,
                            None
                        )
                        .unwrap()
                );
                drop(gate);
            });
        assert_eq!(answer.code, "RELAY_OUTSIDE_SHARE", "{answer:?}");
    }

    #[tokio::test]
    async fn a_follower_relaying_too_fast_is_told_to_wait() {
        let p = pair_tuned(OfferPolicy::Accept, None, |c| {
            c.federation.relayed_writes = jig_config::v0_0_2_server::RateLimit {
                burst: 2,
                per_min: 6,
            };
        })
        .await;
        let channel = p.carried("write").await;
        let author = SigningKey::from_bytes(&rand::random());
        for i in 0..2 {
            let parts = signed(
                &author,
                BlockKind::TextRender,
                text_in(&channel, &format!("{i}")),
            );
            client_post(&p.follower, &parts).await.unwrap();
        }
        let parts = signed(&author, BlockKind::TextRender, text_in(&channel, "third"));
        let refused = client_post(&p.follower, &parts).await.unwrap_err();
        assert_eq!(refused.code, "RELAY_RATE_LIMITED", "{refused:?}");
        assert!(
            refused.retry_after_ms.is_some_and(|ms| ms > 0),
            "{refused:?}"
        );
        assert!(
            refused.message.contains("retry_after_ms="),
            "{}",
            refused.message
        );
    }

    #[tokio::test]
    async fn a_relay_the_owner_does_not_answer_is_pending_and_held_to_a_cap() {
        let p = pair(OfferPolicy::Accept).await;
        let channel = p.carried("write").await;
        // The follower's newest connection to the owner swallows every frame.
        let (silent, mut swallowed) = PeerSender::new(p.owner.server_did.clone());
        let _registration = p.follower.peers.register(silent);
        let follower = p.follower.clone();
        let author = SigningKey::from_bytes(&rand::random());
        let mut waiting = Vec::new();
        for i in 0..crate::v0_0_2_relay::MAX_IN_FLIGHT {
            let parts = signed(
                &author,
                BlockKind::TextRender,
                text_in(&channel, &format!("{i}")),
            );
            let follower = follower.clone();
            waiting.push(tokio::spawn(
                async move { client_post(&follower, &parts).await },
            ));
        }
        for _ in 0..crate::v0_0_2_relay::MAX_IN_FLIGHT {
            swallowed.recv().await.expect("a relay sent");
        }
        let parts = signed(
            &author,
            BlockKind::TextRender,
            text_in(&channel, "one more"),
        );
        let refused = client_post(&p.follower, &parts).await.unwrap_err();
        assert_eq!(refused.code, "RELAY_BUSY", "{refused:?}");

        // A client that goes away while it waits leaves nothing waiting.
        let relay = p.follower.relay.get().unwrap().clone();
        let parts = signed(&author, BlockKind::TextRender, text_in(&channel, "gone"));
        let gone = {
            let follower = follower.clone();
            tokio::spawn(async move {
                crate::v0_0_2_relay::post(
                    &follower,
                    &parts.0,
                    &parts.1,
                    parts.2,
                    8,
                    &crate::v0_0_2_relay::ws_caller(8, None, None),
                    true,
                )
                .await
            })
        };
        swallowed.recv().await.expect("its relay sent");
        assert_eq!(relay.waiting(), crate::v0_0_2_relay::MAX_IN_FLIGHT + 1);
        gone.abort();
        let _ = gone.await;
        assert_eq!(relay.waiting(), crate::v0_0_2_relay::MAX_IN_FLIGHT);

        // Unanswered, each is pending: the outcome is unknown, and resending
        // is safe.
        tokio::time::pause();
        for task in waiting {
            let refused = task.await.unwrap().unwrap_err();
            assert_eq!(refused.code, "RELAY_PENDING", "{refused:?}");
            assert!(
                refused.message.contains("again is safe"),
                "{}",
                refused.message
            );
        }
        assert_eq!(relay.waiting(), 0, "nothing left waiting");
    }

    /// A follower relays nothing to an owner it no longer lists as a peer,
    /// though its share is accepted: the write is refused as for a carried
    /// channel with no live share, and nothing waits on that owner.
    #[tokio::test]
    async fn a_write_for_an_owner_no_longer_configured_is_not_relayed() {
        let follower = state_with(vec![], &[]);
        handle(&follower);
        let owner = did_of(&SigningKey::from_bytes(&rand::random()));
        let channel = jig_pipeline::ingest_record::label_cid("carried");
        let store = &follower.ingest_ctx.store;
        store
            .upsert_channel(&StoredChannel {
                id: channel.clone(),
                slug: "#carried".to_string(),
                visibility: "open".to_string(),
                created_at: 0,
                owner_did: owner.clone(),
                suite: jig_core::EncryptionSuite::Unencrypted.as_str().to_string(),
                sequencer_did: owner.clone(),
                co_owners: vec![],
                tiering: jig_pipeline::persist::ChannelTiering::current(
                    "open",
                    jig_core::EncryptionSuite::Unencrypted.as_str(),
                ),
            })
            .unwrap();
        store
            .put_contract_offer(&StoredOffer {
                offer_id: rand::random(),
                channel_id: channel.clone(),
                side: Side::Follower,
                peer_did: owner.clone(),
                grant: Grant::Write,
                state: OfferState::Accepted,
                offer: vec![],
                answer: None,
                share_cid: None,
            })
            .unwrap();
        let author = SigningKey::from_bytes(&rand::random());
        let parts = signed(&author, BlockKind::TextRender, text_in(&channel, "hello"));
        let refused = client_post(&follower, &parts).await.unwrap_err();
        assert_eq!(refused.code, "CARRIED_CHANNEL", "{refused:?}");
        assert_eq!(follower.relay.get().unwrap().waiting(), 0);
    }

    #[tokio::test]
    async fn a_write_for_an_owner_not_connected_is_refused_with_when_to_retry() {
        let owner = did_of(&SigningKey::from_bytes(&rand::random()));
        // A configured peer, but not connected.
        let follower = state_with(
            vec![peer("ws://127.0.0.1:1", owner.clone(), OfferPolicy::Hold)],
            &[],
        );
        handle(&follower);
        let channel = jig_pipeline::ingest_record::label_cid("carried");
        let store = &follower.ingest_ctx.store;
        store
            .upsert_channel(&StoredChannel {
                id: channel.clone(),
                slug: "#carried".to_string(),
                visibility: "open".to_string(),
                created_at: 0,
                owner_did: owner.clone(),
                suite: jig_core::EncryptionSuite::Unencrypted.as_str().to_string(),
                sequencer_did: owner.clone(),
                co_owners: vec![],
                tiering: jig_pipeline::persist::ChannelTiering::current(
                    "open",
                    jig_core::EncryptionSuite::Unencrypted.as_str(),
                ),
            })
            .unwrap();
        store
            .put_contract_offer(&StoredOffer {
                offer_id: rand::random(),
                channel_id: channel.clone(),
                side: Side::Follower,
                peer_did: owner.clone(),
                grant: Grant::Write,
                state: OfferState::Accepted,
                offer: vec![],
                answer: None,
                share_cid: None,
            })
            .unwrap();
        let author = SigningKey::from_bytes(&rand::random());
        let parts = signed(&author, BlockKind::TextRender, text_in(&channel, "hello"));
        let refused = client_post(&follower, &parts).await.unwrap_err();
        assert_eq!(refused.code, "OWNER_UNREACHABLE", "{refused:?}");
        // 5 s, spread over half to one and a half times that.
        let wait = refused.retry_after_ms.expect("a wait");
        assert!((2_500..=7_500).contains(&wait), "{wait}");
        assert!(
            refused.message.contains(&format!("retry_after_ms={wait}")),
            "{}",
            refused.message
        );
    }
}
