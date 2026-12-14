//! SQLite persist layer for jig-pipeline.
//!
//! Schema per v0.0.2 spec §4.1. The 8 tables capture block-shaped state
//! mutations (`blocks` + `receipts`), denormalized derived state for fast
//! reads (`channels`, `memberships`, `peers`, `alias_attestations`,
//! `tofu_keys`), and federation catch-up state (`subscription_cursors`).
//!
//! `bundle_bytes` and `receipt_bytes` are stored as canonical bytes — the
//! denormalized columns (`render_hash`, `sender_did`, `block_kind`, etc.)
//! are read-optimization indexes whose source of truth is the canonical bytes.

use jig_core::tier::{
    HistoryPolicy, JoinRole, JoinServers, LegacyTier, StoredTier, Tier, legacy_tier,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::ingest_record::{GENESIS_PREV, IngestRecord, RecordSigner};

#[derive(Debug, thiserror::Error)]
pub enum PersistError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A stored value this version cannot read back.
    #[error("corrupt store: {0}")]
    Corrupt(String),
    /// [`SqliteStore::normalize_alias_case`] would hand one alias to two DIDs.
    #[error(
        "lowercasing aliases would give `{0}` to more than one DID; \
         resolve the conflicting alias_attestations rows by hand"
    )]
    AliasCaseClash(String),
    /// The owner moved the channel from this server to `sequencer` while a
    /// write was on its way to landing (JEP-0005 rule 11a): nothing was
    /// written, as for a write that came after the move.
    #[error("channel {channel_id} moved to {sequencer}")]
    SequencerMoved {
        channel_id: String,
        sequencer: String,
    },
    /// A `key-link` whose author's membership could not move to the new DID
    /// at landing (JEP-0005 rule 7b): nothing was written.
    #[error("the key link is refused: {detail}")]
    KeyLinkNotMoved { detail: String },
}

pub type Result<T> = std::result::Result<T, PersistError>;

/// How a package left the server, as the release log records it (JEP-0017
/// rule 32): to another server's member through custody, or by this server's
/// own key-package route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseKind {
    Custody,
    Local,
}

impl ReleaseKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ReleaseKind::Custody => "custody",
            ReleaseKind::Local => "local",
        }
    }

    /// Strict: an unknown value is an error, never a default. A misread
    /// `custody` row taken as `local` would keep a released package's init key
    /// alive through R1's rotation (JEP-0017 rule 32).
    fn parse(s: &str) -> Option<Self> {
        match s {
            "custody" => Some(ReleaseKind::Custody),
            "local" => Some(ReleaseKind::Local),
            _ => None,
        }
    }
}

/// What [`SqliteStore::release_key_package`] is asked: one verified request,
/// and the limits to hold it to.
#[derive(Debug, Clone)]
pub struct ReleaseAsk<'a> {
    pub did: &'a str,
    pub requester: &'a str,
    pub channel_id: &'a str,
    /// A digest of the signed request, unique per request.
    pub request_hash: &'a [u8],
    /// The signed request, kept in the log.
    pub request: &'a [u8],
    pub now: i64,
    /// Seconds within which the same requester, DID and channel get the
    /// package they were already given. Ignored without `repeat`.
    pub repeat_window: i64,
    /// Whether a repeat of an earlier request gets its earlier answer. Off
    /// for a take that names no channel: two channels must never share a
    /// package.
    pub repeat: bool,
    /// Whether a new package may be released. Without it, only a repeat is
    /// answered, and anything else is [`Release::NotARepeat`]: a custodian
    /// asks this way for a requester it would otherwise hold (JEP-0005 rule
    /// 21c), so a lost answer is still answered (21a).
    pub fresh: bool,
    /// Most releases of one DID per hour.
    pub per_did: u64,
    /// Most releases to one requester per hour.
    pub per_requester: u64,
    /// For a custodian release: the reachability record envelope the caller
    /// verified as listing this server. The release happens only if it is
    /// still the record kept, checked in the same transaction, so a
    /// withdrawal stored meanwhile wins. `None` for a server's own take.
    pub listing: Option<&'a [u8]>,
    /// Which route this release is for, as the log records it.
    pub kind: ReleaseKind,
    /// This server's DID, which a channel it sequences names, so that a
    /// release for one can be refused under the DID's local-adds marker.
    pub server_did: &'a str,
}

/// Which hourly limit a release hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitHit {
    Did,
    Requester,
}

/// What [`SqliteStore::release_key_package`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Release {
    /// A package released now, and logged.
    Released { package: Vec<u8>, last_resort: bool },
    /// The package this requester was already given for this DID and
    /// channel, again; nothing new was consumed or logged.
    Again { package: Vec<u8>, last_resort: bool },
    /// Nothing released: a limit was reached.
    Limited(LimitHit),
    /// The DID has no package here at all.
    Empty,
    /// The record `listing` named is no longer the one kept: custody was
    /// withdrawn or replaced since it was checked. Nothing was released.
    NotListed,
    /// The DID has ended local adds here (JEP-0017 R2), and this release was
    /// for a channel this server sequences, or by this server's own route.
    /// Nothing was released.
    LocalAddsEnded,
    /// Asked without [`ReleaseAsk::fresh`], and not a repeat. Nothing was
    /// released.
    NotARepeat,
}

/// A DID's newest `jig-local-adds-v1` marker kept here (JEP-0017 R2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAddsMarker {
    pub seq: u64,
    pub allow: bool,
    /// The DID's own COSE_Sign1, kept as it was sent.
    pub envelope: Vec<u8>,
}

/// What [`SqliteStore::stock_key_packages`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stocked {
    /// This many packages were stored.
    Accepted(u64),
    /// The DID has ended both custody and local adds here (JEP-0017 rule
    /// 19): its stock has no use, so nothing was stored.
    NotStockedHere,
}

/// One entry of a custodian's release log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseLogEntry {
    /// The entry's own identity: the hash of the request it answered, unique
    /// per row (a local take's is a fresh random one).
    pub id: Vec<u8>,
    /// The released package's hash reference, so its owner can delete that
    /// package's private init key (JEP-0017 rule 32).
    pub reference: Vec<u8>,
    pub requester: String,
    pub channel_id: String,
    pub last_resort: bool,
    pub request: Vec<u8>,
    pub released_at: i64,
    pub kind: ReleaseKind,
}

/// SQLite-backed store. Internally serializes all access via `Mutex<Connection>`.
/// For higher concurrency in v0.0.3+ consider replacing with a connection pool.
pub struct SqliteStore {
    pub(crate) conn: Mutex<Connection>,
    /// The DID of the server this store belongs to: the sequencer of its
    /// local channels. Set once, by [`SqliteStore::adopt_local_sequencer`].
    /// Until then only rows whose `sequencer_did` is still the empty
    /// placeholder count as local.
    local_sequencer: OnceLock<String>,
    /// One gate per channel, held by ingest from a block's rights check to
    /// its landing ([`Self::gate_channel`]).
    channel_gates: ChannelGates,
}

type ChannelGates =
    Mutex<std::collections::HashMap<String, std::sync::Arc<tokio::sync::RwLock<()>>>>;

/// How many channel gates the map keeps before it drops the idle ones
/// ([`SqliteStore::gate_channel`]).
const IDLE_GATES: usize = 256;

/// A channel's gate, held ([`SqliteStore::gate_channel`]).
#[derive(Debug)]
pub enum ChannelGate {
    /// A content block: many at once, none while a control block holds it.
    Shared(tokio::sync::OwnedRwLockReadGuard<()>),
    /// A control block: alone.
    Exclusive(tokio::sync::OwnedRwLockWriteGuard<()>),
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredBlock {
    pub cid: String,
    pub channel_id: Option<String>,
    pub block_kind: String,
    pub sender_did: String,
    pub sender_sig: Vec<u8>,
    pub bundle_bytes: Vec<u8>,
    pub is_synthetic: bool,
    pub hlc_wall_ms: u64,
    pub hlc_logical: u32,
    pub hlc_origin: String,
    pub posted_at: i64,
    pub origin_server: String,
    pub federated_from: Option<String>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredReceipt {
    pub cid: String,
    pub block_cid: String,
    pub server_id: String,
    pub receipt_bytes: Vec<u8>,
    pub render_hash: Option<String>,
    pub produced_at: i64,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredChannel {
    pub id: String,
    pub slug: String,
    pub visibility: String,
    pub created_at: i64,
    pub owner_did: String,
    /// The encryption suite fixed at creation (`none` or `mls`). Every post
    /// is checked against it; see `jig_pipeline::mls_gate`.
    pub suite: String,
    /// The DID of the server that sequences the channel (JEP-0005 rules 5
    /// and 6), in canonical text. Empty only for a row written before
    /// channels had terms and not yet adopted at boot
    /// ([`SqliteStore::adopt_local_sequencer`]); empty means "this server".
    pub sequencer_did: String,
    /// The co-owners the `channel-create` listed, canonical, fixed for the
    /// channel's life. With `owner_did` (the creator) they are the channel's
    /// root owners: every right, never unassigned (JEP-0005 rule 7b).
    pub co_owners: Vec<String>,
    /// The channel's tier and the terms that go with it (JEP-0014), fixed at
    /// creation. A channel from before tiers holds what rule 21 maps it to.
    pub tiering: ChannelTiering,
}

/// A channel's tier and its tier terms, as stored (JEP-0014). Fixed for the
/// channel's life, like its suite.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ChannelTiering {
    pub tier: StoredTier,
    /// The lowest server role that may self-join: set for `server` and
    /// `shared` channels only (rules 12 and 13).
    pub join: Option<JoinRole>,
    /// Whose roles count for a self-join: set for `shared` channels only
    /// (rule 13).
    pub join_servers: Option<JoinServers>,
    /// Whether members may re-share history (rule 17, reserved).
    pub history: HistoryPolicy,
    /// The 1:1 a group was grown from (rule 19), as a channel id.
    pub from_dm: Option<String>,
    /// The frozen channel this one succeeds (rule 23), as a channel id.
    pub successor_of: Option<String>,
}

impl ChannelTiering {
    /// Whether the channel's tier takes self-joins on a join rule: `server`
    /// and `shared` (JEP-0014 rules 12 and 13).
    pub fn takes_self_join(&self) -> bool {
        use jig_core::tier::{StoredTier, Tier};
        matches!(self.tier, StoredTier::Tier(Tier::Server | Tier::Shared))
    }

    /// `tier`, with the defaults its creation block would carry: `join =
    /// member` for `server` and `shared`, `join_servers = owner` for `shared`.
    pub fn of(tier: Tier) -> Self {
        Self {
            tier: tier.into(),
            join: tier.takes_join().then_some(JoinRole::default()),
            join_servers: tier.takes_join_servers().then_some(JoinServers::default()),
            history: HistoryPolicy::default(),
            from_dm: None,
            successor_of: None,
        }
    }

    /// The tier a channel with this stored visibility and suite has when it
    /// was created with one: `open` plaintext is `public`, `open` `mls` is
    /// `server` with `join = guest`, `restricted` `mls` is `private`. A
    /// `restricted` plaintext channel has no tier and is frozen. For rows a
    /// caller writes directly, such as fixtures; ingest reads the block's own
    /// terms instead.
    pub fn current(visibility: &str, suite: &str) -> Self {
        let open = crate::visibility::is_open(visibility);
        match (suite, open) {
            ("none", true) => Self::of(Tier::Public),
            ("mls", true) => Self {
                join: Some(JoinRole::Guest),
                ..Self::of(Tier::Server)
            },
            ("mls", false) => Self::of(Tier::Private),
            _ => Self::legacy("", visibility, suite),
        }
    }

    /// What a channel created before tiers is read as (rule 21).
    pub fn legacy(slug: &str, visibility: &str, suite: &str) -> Self {
        let LegacyTier { tier, join } = legacy_tier(slug, visibility, suite);
        Self {
            tier,
            join,
            join_servers: None,
            history: HistoryPolicy::default(),
            from_dm: None,
            successor_of: None,
        }
    }
}

impl StoredChannel {
    /// Whether `did` is one of the channel's root owners: its creator or a
    /// co-owner the creation block listed. An empty DID is nobody's owner:
    /// "we don't know who owns this" is not permission.
    pub fn is_root_owner(&self, did: &str) -> bool {
        !did.is_empty() && (self.owner_did == did || self.co_owners.iter().any(|c| c == did))
    }
}

/// An encrypted channel's MLS public state, as the delivery service tracks it.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredMlsGroup {
    /// The channel's id: the CID of its channel-create block (JEP-0005
    /// rule 1), never its slug.
    pub channel_id: String,
    pub group_id: Vec<u8>,
    /// `jig_mls::snapshot` bytes of the channel's `PublicGroup`.
    pub state: Vec<u8>,
    pub epoch: u64,
    /// The newest group info a committer published, for external joiners.
    pub group_info: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredMembership {
    pub channel_id: String,
    pub member_did: String,
    pub role: String,
    pub joined_at: i64,
    pub source_block_cid: String,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredPeer {
    pub server_url: String,
    pub server_did: String,
    pub last_handshake_cid: Option<String>,
    pub status: String,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredAliasAttestation {
    pub did: String,
    pub alias: String,
    pub ns_did: String,
    pub valid_from: i64,
    pub valid_until: i64,
    pub attestation_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredTofuKey {
    pub local_nickname: String,
    pub did: String,
    pub first_seen_at: i64,
    pub locked: bool,
}

/// An alias attestation this server acted on or refused as an equivocation
/// (JEP-0004 rule 20): the signed bytes, kept as evidence.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredNameEvidence {
    pub name: String,
    pub root_id: String,
    pub attestation_bytes: Vec<u8>,
    pub first_seen: i64,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct StoredCursor {
    pub peer_server_url: String,
    pub origin_did: String,
    pub last_hlc_wall_ms: i64,
    pub last_hlc_logical: i64,
}

/// Hard ceiling on how many blocks one history read returns, matching the
/// v0.0.1 store's clamp. Callers pass a caller-supplied `limit` straight
/// through from a query string, so the clamp lives here rather than at the
/// edge — no REST handler can turn `?limit=` into a whole-channel dump.
pub const MAX_HISTORY_LIMIT: usize = 200;

/// A point on a channel's HLC timeline, used as an exclusive read cursor by
/// [`SqliteStore::list_blocks_by_channel`].
///
/// `hlc_origin` is deliberately absent: it only breaks ties between blocks
/// that share a `(wall_ms, logical)` pair, and a cursor that resumes from
/// "strictly after this point" does not need that resolution.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct HlcPoint {
    pub wall_ms: u64,
    pub logical: u32,
}

/// Every column of `blocks`, in the order [`row_to_stored_block`] reads them.
const BLOCK_COLUMNS: &str = "cid, channel_id, block_kind, sender_did, sender_sig, \
     bundle_bytes, is_synthetic, hlc_wall_ms, hlc_logical, hlc_origin, posted_at, \
     origin_server, federated_from";

fn row_to_stored_block(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredBlock> {
    Ok(StoredBlock {
        cid: r.get(0)?,
        channel_id: r.get(1)?,
        block_kind: r.get(2)?,
        sender_did: r.get(3)?,
        sender_sig: r.get(4)?,
        bundle_bytes: r.get(5)?,
        is_synthetic: r.get::<_, i64>(6)? != 0,
        hlc_wall_ms: r.get::<_, i64>(7)? as u64,
        hlc_logical: r.get::<_, i64>(8)? as u32,
        hlc_origin: r.get(9)?,
        posted_at: r.get(10)?,
        origin_server: r.get(11)?,
        federated_from: r.get(12)?,
    })
}

/// The statement behind [`SqliteStore::list_blocks_by_channel`]. Factored out
/// so the `EXPLAIN QUERY PLAN` test asserts against the exact SQL that runs
/// and cannot drift away from it.
///
/// Both variants are shaped to ride the `blocks_channel_hlc_cid` index end to
/// end: equality on the leading `channel_id`, then an ordered walk of the
/// trailing columns (backwards for the no-cursor case) so SQLite never
/// materialises a sort.
///
/// History order is (HLC wall, logical, origin, CID). The CID makes it total:
/// one author's blocks in the same millisecond share the rest, and without it
/// a page boundary between two of them could skip one.
/// What a window of history selects: its rows, or each row's id and the
/// bytes it stores (bundle, signature and receipts), which is enough to
/// choose the rows of a page before loading any of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Select {
    Rows,
    Sizes,
}

impl Select {
    /// The select list, with each column qualified by `table` (`b.` or
    /// `blocks.`). Never empty: the receipt subquery's `receipts` has a
    /// `cid` of its own, which an unqualified `cid` would name.
    fn list(self, table: &str) -> String {
        match self {
            Select::Rows => BLOCK_COLUMNS
                .split(", ")
                .map(|c| format!("{table}{}", c.trim()))
                .collect::<Vec<_>>()
                .join(", "),
            Select::Sizes => format!(
                "{table}cid, length({table}bundle_bytes) + ifnull(length({table}sender_sig), 0) \
                 + ifnull((SELECT SUM(length(rc.receipt_bytes)) FROM receipts rc \
                 WHERE rc.block_cid = {table}cid), 0)"
            ),
        }
    }
}

/// The newest `?2` blocks of channel `?1`, by the authors' clocks.
fn history_newest_sql(select: Select) -> String {
    let columns = select.list("blocks.");
    format!(
        "SELECT {columns} FROM blocks \
         WHERE channel_id = ?1 \
         ORDER BY hlc_wall_ms DESC, hlc_logical DESC, hlc_origin DESC, cid DESC \
         LIMIT ?2"
    )
}

fn history_sql(with_cursor: bool) -> String {
    if with_cursor {
        format!(
            "SELECT {BLOCK_COLUMNS} FROM blocks \
             WHERE channel_id = ?1 AND (hlc_wall_ms, hlc_logical) > (?2, ?3) \
             ORDER BY hlc_wall_ms ASC, hlc_logical ASC, hlc_origin ASC, cid ASC \
             LIMIT ?4"
        )
    } else {
        history_newest_sql(Select::Rows)
    }
}

/// History of a sequenced channel, newest first: by the sequencer's `seq`,
/// not the authors' clocks (TM-02). `before_seq` bounds it for paging.
fn sequenced_history_sql(with_before: bool) -> String {
    sequenced_window_sql(with_before, Select::Rows)
}

/// A sequenced channel's window by `seq`, newest first, selecting `select`.
fn sequenced_window_sql(with_before: bool, select: Select) -> String {
    let columns = select.list("b.");
    let bound = if with_before { "AND r.seq < ?3" } else { "" };
    format!(
        "SELECT {columns} FROM chain_records r JOIN blocks b ON b.cid = r.block_cid \
         WHERE r.channel_id = ?1 {bound} ORDER BY r.seq DESC LIMIT ?2"
    )
}

/// A sequenced channel's history just after the block at `seq` ?3, oldest
/// first: forward paging along the chain.
fn sequenced_history_after_sql() -> String {
    sequenced_after_window_sql(Select::Rows)
}

/// A sequenced channel's window just after a cursor's `seq`, oldest first,
/// selecting `select`.
fn sequenced_after_window_sql(select: Select) -> String {
    let columns = select.list("b.");
    format!(
        "SELECT {columns} FROM chain_records r JOIN blocks b ON b.cid = r.block_cid \
         WHERE r.channel_id = ?1 AND r.seq > ?3 ORDER BY r.seq ASC LIMIT ?2"
    )
}

/// The statement behind [`SqliteStore::list_blocks_after_by_channel_id`] on a
/// channel with no chain: the page just newer than a cursor block, oldest
/// first, in history's total order, on the same index.
fn history_after_sql() -> String {
    history_after_window_sql(Select::Rows)
}

/// The window just newer than a cursor block, by the authors' clocks,
/// oldest first, selecting `select`.
fn history_after_window_sql(select: Select) -> String {
    let columns = select.list("blocks.");
    format!(
        "SELECT {columns} FROM blocks \
         WHERE channel_id = ?1 \
           AND (hlc_wall_ms, hlc_logical, hlc_origin, cid) > (?2, ?3, ?4, ?5) \
         ORDER BY hlc_wall_ms ASC, hlc_logical ASC, hlc_origin ASC, cid ASC \
         LIMIT ?6"
    )
}

/// The statement behind [`SqliteStore::list_blocks_before`]: the page just
/// older than a cursor block, newest first, on the same index and order.
fn history_before_sql() -> String {
    history_before_window_sql(Select::Rows)
}

/// The window just older than a cursor block, by the authors' clocks,
/// newest first, selecting `select`.
fn history_before_window_sql(select: Select) -> String {
    let columns = select.list("blocks.");
    format!(
        "SELECT {columns} FROM blocks \
         WHERE channel_id = ?1 \
           AND (hlc_wall_ms, hlc_logical, hlc_origin, cid) < (?2, ?3, ?4, ?5) \
         ORDER BY hlc_wall_ms DESC, hlc_logical DESC, hlc_origin DESC, cid DESC \
         LIMIT ?6"
    )
}

/// Additively add `column` to `table` when an older database predates it.
///
/// SQLite has no `ADD COLUMN IF NOT EXISTS`, so probe `pragma_table_info`
/// first. Only nullable / defaulted columns are safe to add this way, which is
/// all v0.0.2 needs.
fn add_column_if_missing(conn: &Connection, table: &str, column: &str, decl: &str) -> Result<bool> {
    let present: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
        params![table, column],
        |r| r.get(0),
    )?;
    if present {
        return Ok(false);
    }
    // Table/column names are compile-time constants at every call site, so the
    // format! is not an injection vector — SQLite forbids binding identifiers.
    conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
    Ok(true)
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
        params![table, column],
        |r| r.get(0),
    )?)
}

/// Re-key channel-scoped rows written before channels were keyed by
/// `channel_id` (JEP-0005 rule 1: a server keys channels by the CID of the
/// channel-create block, never by slug).
///
/// - `mls_groups` used to have `slug` as its primary key. A table that still
///   has that column is rebuilt keyed by `channel_id`, each row's slug mapped
///   to its channel's id through `channels`. A group whose slug names no
///   channel row cannot be keyed, and is left out: no block can reach it.
/// - `blocks.channel_id` used to hold the slug. A value that is some
///   channel's slug becomes that channel's id. Slugs start with `#` and CIDs
///   never do, so a migrated value never matches again.
///
/// - `ingest_records` used to carry a `slug` column beside `channel_id`. A
///   table that still has it is rebuilt without it. Rows are copied as they
///   are: each record's `channel_id` is already the creation CID it signs,
///   so no record is re-signed and no record byte changes.
///
/// All steps run in one transaction and are no-ops on a migrated database.
/// Boot runs this (inside [`SqliteStore::open`]) before
/// [`SqliteStore::backfill_ingest_records`], so the backfill finds blocks
/// already keyed by id and leaves their existing records alone.
fn rekey_channels_by_id(conn: &Connection) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    if column_exists(&tx, "mls_groups", "slug")? {
        let unkeyable: i64 = tx.query_row(
            "SELECT COUNT(*) FROM mls_groups g
              WHERE NOT EXISTS (SELECT 1 FROM channels c WHERE c.slug = g.slug)",
            [],
            |r| r.get(0),
        )?;
        tx.execute_batch(
            "CREATE TABLE mls_groups_by_channel_id (
                 channel_id  TEXT PRIMARY KEY,
                 group_id    BLOB NOT NULL,
                 state       BLOB NOT NULL,
                 epoch       INTEGER NOT NULL,
                 group_info  BLOB
             );
             INSERT INTO mls_groups_by_channel_id
                 (channel_id, group_id, state, epoch, group_info)
             SELECT c.id, g.group_id, g.state, g.epoch, g.group_info
               FROM mls_groups g JOIN channels c ON c.slug = g.slug;
             DROP TABLE mls_groups;
             ALTER TABLE mls_groups_by_channel_id RENAME TO mls_groups;",
        )?;
        if unkeyable > 0 {
            tracing::warn!(
                dropped = unkeyable,
                "mls_groups rows naming no channel were left out when re-keying by channel_id"
            );
        }
    }
    if column_exists(&tx, "ingest_records", "slug")? {
        tx.execute_batch(
            "CREATE TABLE ingest_records_by_channel_id (
                 block_cid  TEXT PRIMARY KEY REFERENCES blocks(cid),
                 channel_id TEXT NOT NULL,
                 seq        INTEGER NOT NULL,
                 record     BLOB NOT NULL,
                 UNIQUE (channel_id, seq)
             );
             INSERT INTO ingest_records_by_channel_id (block_cid, channel_id, seq, record)
             SELECT block_cid, channel_id, seq, record FROM ingest_records;
             DROP TABLE ingest_records;
             ALTER TABLE ingest_records_by_channel_id RENAME TO ingest_records;",
        )?;
    }
    // The range test is `channel_id LIKE '#%'` in a form the
    // `blocks_channel_hlc_cid` index can serve, so this stays cheap on every
    // open. `c.id <> c.slug` keeps a row whose id happens to equal its slug
    // from being rewritten to itself forever.
    tx.execute(
        "UPDATE blocks
            SET channel_id = (SELECT c.id FROM channels c WHERE c.slug = blocks.channel_id)
          WHERE channel_id >= '#' AND channel_id < '$'
            AND EXISTS (SELECT 1 FROM channels c
                         WHERE c.slug = blocks.channel_id AND c.id <> c.slug)",
        [],
    )?;
    tx.commit()?;
    Ok(())
}

/// [`SqliteStore::upsert_alias_attestation`] on `conn`, which may be a
/// transaction.
fn upsert_alias_attestation_on(conn: &Connection, a: &StoredAliasAttestation) -> Result<()> {
    conn.execute(
        "INSERT INTO alias_attestations
             (did, alias, ns_did, valid_from, valid_until, attestation_bytes, suffix)
         VALUES (?,?,?,?,?,?,?)
         ON CONFLICT(did, ns_did, suffix) DO UPDATE SET
            alias = excluded.alias,
            valid_from = excluded.valid_from,
            valid_until = excluded.valid_until,
            attestation_bytes = excluded.attestation_bytes",
        params![
            a.did,
            a.alias,
            a.ns_did,
            a.valid_from,
            a.valid_until,
            a.attestation_bytes,
            alias_suffix_of(&a.alias)
        ],
    )?;
    Ok(())
}

/// [`SqliteStore::expire_alias_attestation`] on `conn`, which may be a
/// transaction.
fn expire_alias_attestation_on(
    conn: &Connection,
    did: &str,
    ns_did: &str,
    alias: &str,
    as_of: i64,
) -> Result<()> {
    conn.execute(
        "UPDATE alias_attestations SET valid_until = ?
         WHERE did = ? AND ns_did = ? AND suffix = ?",
        rusqlite::params![as_of, did, ns_did, alias_suffix_of(alias)],
    )?;
    Ok(())
}

/// The suffix an `alias_attestations` row is keyed by: the lowercased text
/// after the last `@` of its alias, or `''` for a bare alias (an ingested
/// `ns-attestation` block may carry one). Lowercased so `Bob@B.example` and
/// `bob@b.example` share one key: one name per DID per suffix whatever the
/// case.
fn alias_suffix_of(alias: &str) -> String {
    alias
        .rsplit_once('@')
        .map_or("", |(_, suffix)| suffix)
        .to_ascii_lowercase()
}

/// Re-key `alias_attestations` from `(did, ns_did)` to `(did, ns_did, suffix)`
/// so one DID can hold a name under each suffix a nameserver serves.
///
/// SQLite cannot change a primary key in place, so a database that predates
/// the `suffix` column has its table rebuilt in one transaction, with each
/// row's suffix derived from its alias. A table that already has the column is
/// left alone, which makes this idempotent.
fn rebuild_alias_attestations_with_suffix(conn: &Connection) -> Result<bool> {
    let present: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('alias_attestations') WHERE name = 'suffix')",
        [],
        |r| r.get(0),
    )?;
    if present {
        return Ok(false);
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(
        "CREATE TABLE alias_attestations_new (
             did                  TEXT NOT NULL,
             alias                TEXT NOT NULL,
             ns_did               TEXT NOT NULL,
             valid_from           INTEGER NOT NULL,
             valid_until          INTEGER NOT NULL,
             attestation_bytes    BLOB NOT NULL,
             suffix               TEXT NOT NULL DEFAULT '',
             PRIMARY KEY (did, ns_did, suffix)
         );",
    )?;
    {
        let mut read = tx.prepare(
            "SELECT did, alias, ns_did, valid_from, valid_until, attestation_bytes
             FROM alias_attestations",
        )?;
        let mut write = tx.prepare(
            "INSERT INTO alias_attestations_new
                 (did, alias, ns_did, valid_from, valid_until, attestation_bytes, suffix)
             VALUES (?,?,?,?,?,?,?)",
        )?;
        let rows = read
            .query_map([], row_to_stored_alias_attestation)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for a in rows {
            write.execute(params![
                a.did,
                a.alias,
                a.ns_did,
                a.valid_from,
                a.valid_until,
                a.attestation_bytes,
                alias_suffix_of(&a.alias)
            ])?;
        }
    }
    tx.execute_batch(
        "DROP TABLE alias_attestations;
         ALTER TABLE alias_attestations_new RENAME TO alias_attestations;",
    )?;
    tx.commit()?;
    Ok(true)
}

fn row_to_stored_alias_attestation(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<StoredAliasAttestation> {
    Ok(StoredAliasAttestation {
        did: r.get(0)?,
        alias: r.get(1)?,
        ns_did: r.get(2)?,
        valid_from: r.get(3)?,
        valid_until: r.get(4)?,
        attestation_bytes: r.get(5)?,
    })
}

/// Parse a stored identifier, or fail the row: a value this build does not know
/// is corruption, never a default.
fn parse_column<T: std::str::FromStr>(r: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<T>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    let text: String = r.get(idx)?;
    text.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn parse_optional_column<T: std::str::FromStr>(
    r: &rusqlite::Row<'_>,
    idx: usize,
) -> rusqlite::Result<Option<T>>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    match r.get::<_, Option<String>>(idx)? {
        None => Ok(None),
        Some(text) => text.parse().map(Some).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Text, Box::new(e))
        }),
    }
}

fn row_to_stored_channel(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredChannel> {
    let co_owners: String = r.get(7)?;
    let co_owners: Vec<String> = serde_json::from_str(&co_owners).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let tiering = ChannelTiering {
        tier: parse_column(r, 8)?,
        join: parse_optional_column(r, 9)?,
        join_servers: parse_optional_column(r, 10)?,
        history: parse_column(r, 11)?,
        from_dm: r.get(12)?,
        successor_of: r.get(13)?,
    };
    Ok(StoredChannel {
        id: r.get(0)?,
        slug: r.get(1)?,
        visibility: r.get(2)?,
        created_at: r.get(3)?,
        owner_did: r.get(4)?,
        suite: r.get(5)?,
        sequencer_did: r.get(6)?,
        co_owners,
        tiering,
    })
}

const CHANNEL_COLUMNS: &str = "id, slug, visibility, created_at, owner_did, suite, sequencer_did, \
     co_owners, tier, join_role, join_servers, history, from_dm, successor_of";

/// Add the tier columns (JEP-0014) and give every row without a tier the one
/// rule 21 maps it to: `open` `#jig/` plaintext channels are `public`, `restricted`
/// `mls` ones `private`, `open` `mls` ones `server` with `join = guest`, and
/// plaintext channels otherwise `frozen`.
///
/// `tier` is added as `NOT NULL DEFAULT ''`, and `''` means "not yet mapped":
/// the backfill runs on every open, so a row can never keep it. Runs after
/// [`rebuild_channels_slug_per_sequencer`], which rebuilds the table without
/// these columns.
fn add_channel_tiers(conn: &Connection) -> Result<()> {
    add_column_if_missing(conn, "channels", "tier", "TEXT NOT NULL DEFAULT ''")?;
    add_column_if_missing(conn, "channels", "join_role", "TEXT")?;
    add_column_if_missing(conn, "channels", "join_servers", "TEXT")?;
    add_column_if_missing(conn, "channels", "history", "TEXT NOT NULL DEFAULT 'none'")?;
    add_column_if_missing(conn, "channels", "from_dm", "TEXT")?;
    add_column_if_missing(conn, "channels", "successor_of", "TEXT")?;
    let tx = conn.unchecked_transaction()?;
    let untiered: Vec<(String, String, String, String)> = {
        let mut stmt =
            tx.prepare("SELECT id, slug, visibility, suite FROM channels WHERE tier = ''")?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (id, slug, visibility, suite) in untiered {
        let mapped = ChannelTiering::legacy(&slug, &visibility, &suite);
        tx.execute(
            "UPDATE channels SET tier = ?2, join_role = ?3 WHERE id = ?1",
            params![id, mapped.tier.as_str(), mapped.join.map(JoinRole::as_str)],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// The `WHERE` term that keeps a slug lookup to the channels this server
/// sequences: a slug is unique only per sequencer (JEP-0005 rule 1), and
/// the slug routes name local channels. `?2` is bound to
/// [`SqliteStore::local_sequencer`] (empty when none was adopted). The
/// empty placeholder is always local: it is what a row from before terms
/// holds until boot adopts it.
const LOCAL_SEQUENCER: &str = "(sequencer_did = '' OR sequencer_did = ?2)";

/// Rebuild `channels` so a slug is unique per sequencer, not per server
/// (JEP-0005 rule 1), adding the channel's terms columns on the way.
///
/// - `UNIQUE(slug)` becomes `UNIQUE(sequencer_did, slug)`. SQLite cannot drop
///   a constraint in place, so the table is rebuilt and its rows copied.
/// - `sequencer_did` is added as `NOT NULL DEFAULT ''`. The store cannot know
///   the server's DID here, so existing rows get the empty placeholder,
///   which every local lookup reads as "this server", and boot replaces it
///   with the server's DID ([`SqliteStore::adopt_local_sequencer`]).
/// - `co_owners` is added as a JSON array of DIDs, `'[]'` for existing rows:
///   a channel created before terms listed none.
///
/// One transaction; a no-op on a table that already has the per-sequencer
/// constraint and both columns.
fn rebuild_channels_slug_per_sequencer(conn: &Connection) -> Result<()> {
    let has_sequencer = column_exists(conn, "channels", "sequencer_did")?;
    let has_co_owners = column_exists(conn, "channels", "co_owners")?;
    if has_sequencer && has_co_owners && !has_unique_slug_alone(conn)? {
        return Ok(());
    }
    let sequencer = if has_sequencer { "sequencer_did" } else { "''" };
    let co_owners = if has_co_owners { "co_owners" } else { "'[]'" };
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(&format!(
        "CREATE TABLE channels_by_sequencer (
             id            TEXT PRIMARY KEY,
             slug          TEXT NOT NULL,
             visibility    TEXT NOT NULL,
             created_at    INTEGER NOT NULL,
             owner_did     TEXT NOT NULL,
             archived_at   INTEGER,
             suite         TEXT NOT NULL DEFAULT 'none',
             sequencer_did TEXT NOT NULL DEFAULT '',
             co_owners     TEXT NOT NULL DEFAULT '[]',
             UNIQUE (sequencer_did, slug)
         );
         INSERT INTO channels_by_sequencer
             (id, slug, visibility, created_at, owner_did, archived_at, suite,
              sequencer_did, co_owners)
         SELECT id, slug, visibility, created_at, owner_did, archived_at, suite,
                {sequencer}, {co_owners}
           FROM channels;
         DROP TABLE channels;
         ALTER TABLE channels_by_sequencer RENAME TO channels;"
    ))?;
    tx.commit()?;
    Ok(())
}

/// Whether `channels` still carries a unique index on `slug` alone (the
/// column constraint `slug TEXT UNIQUE` of the old schema).
fn has_unique_slug_alone(conn: &Connection) -> Result<bool> {
    let unique: Vec<String> = {
        let mut stmt =
            conn.prepare("SELECT name FROM pragma_index_list('channels') WHERE \"unique\" = 1")?;
        stmt.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for index in unique {
        let columns: Vec<String> = {
            let mut stmt = conn.prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")?;
            stmt.query_map([&index], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if columns == ["slug"] {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The membership change a commit-carrying block makes, applied inside
/// [`SqliteStore::land_mls_commit`]'s transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MembershipChange {
    None,
    Upsert(StoredMembership),
    Remove {
        channel_id: String,
        member_did: String,
    },
    /// A `key-link`'s (JEP-0005 rule 7b): `old`'s membership, if it has
    /// one, is `new`'s. A member whose membership cannot move (`new` is a
    /// member already) refuses the link; a DID with standing and no
    /// membership moves nothing.
    Move {
        channel_id: String,
        old: String,
        new: String,
    },
}

/// Give `block_cid` the next entry of its channel's chain, signed by
/// `signer`, inside the caller's transaction. `seq` and `prev` are read from
/// the chain as stored under the same lock, so two blocks can never share one.
/// Refuse to sequence onto `signer`'s channel if its newest move that names
/// the signer moved the channel away from it (JEP-0005 rule 11a): read in
/// the landing transaction, so a move that lands while a write awaits its
/// effect still refuses that write.
fn refuse_if_moved_away_on(conn: &Connection, signer: &RecordSigner<'_>) -> Result<()> {
    let me = jig_core::Did::from_ed25519_pubkey(signer.key.verifying_key().as_bytes())
        .to_did_jig_string();
    let mut stmt = conn.prepare(
        "SELECT sequencer, previous FROM channel_moves WHERE channel_id = ?1 ORDER BY seq DESC",
    )?;
    let moves = stmt
        .query_map([signer.channel_id.as_str()], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let newest = moves.into_iter().find(|(to, from)| {
        crate::handshake::same_did(to, &me) || crate::handshake::same_did(from, &me)
    });
    match newest {
        Some((to, from)) if crate::handshake::same_did(&from, &me) => {
            Err(PersistError::SequencerMoved {
                channel_id: signer.channel_id.clone(),
                sequencer: to,
            })
        }
        _ => Ok(()),
    }
}

fn sequence_on(
    conn: &Connection,
    block_cid: &str,
    signer: &RecordSigner<'_>,
) -> Result<IngestRecord> {
    let last: Option<Vec<u8>> = conn
        .query_row(
            // The chain as this server holds it: a channel it took over
            // (JEP-0005 rule 11a) goes on from the head it carried.
            "SELECT record FROM chain_records WHERE channel_id = ? ORDER BY seq DESC LIMIT 1",
            [signer.channel_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    let (seq, prev, after) = match last {
        None => (0, GENESIS_PREV, None),
        Some(bytes) => {
            let last = IngestRecord::decode(&bytes)
                .map_err(|e| PersistError::Corrupt(format!("ingest record: {e}")))?;
            (
                last.seq + 1,
                last.hash(),
                Some((last.ingest_wall_ms, last.ingest_logical)),
            )
        }
    };
    // The clock was read before this transaction, so a block sequenced
    // after another can carry an earlier reading than it. Its record must
    // still come after the last one in clock order too (JEP-0002 rule 9),
    // or every client holds the chain to be a clock running backwards.
    let (ingest_wall_ms, ingest_logical) =
        clock_after((signer.ingest_wall_ms, signer.ingest_logical), after);
    let signer = RecordSigner {
        channel_id: signer.channel_id.clone(),
        key: signer.key,
        ingest_wall_ms,
        ingest_logical,
    };
    let record = signer
        .sign(seq, block_cid, prev)
        .map_err(|e| PersistError::Corrupt(format!("cannot sequence {block_cid}: {e}")))?;
    conn.execute(
        "INSERT INTO ingest_records (block_cid, channel_id, seq, record)
         VALUES (?,?,?,?)",
        params![block_cid, record.channel_id, seq as i64, record.encode()],
    )?;
    Ok(record)
}

/// `reading`, or, when it is not strictly after `last` (the channel's last
/// record's clock), the next clock after `last`: its logical counter plus
/// one, or the next millisecond once the counter is spent.
fn clock_after(reading: (u64, u32), last: Option<(u64, u32)>) -> (u64, u32) {
    match last {
        Some(last) if reading <= last => match last.1.checked_add(1) {
            Some(logical) => (last.0, logical),
            None => (last.0.saturating_add(1), 0),
        },
        _ => reading,
    }
}

/// A right a block's signer must still hold at the block's own position in
/// the chain, checked inside the transaction that gives it that position.
#[derive(Debug, Clone, Copy)]
pub struct RightGuard<'a> {
    /// The channel the block lands in: its root owners, and its chain.
    pub channel: &'a StoredChannel,
    /// The signer, canonical.
    pub did: &'a str,
    pub right: crate::roles::Right,
}

/// How a guarded landing ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Landing {
    /// Written, with the record it was given, if any.
    Landed(Option<IngestRecord>),
    /// Another commit moved the MLS group first; nothing was written.
    LostRace,
    /// The guarded right no longer held at the block's seq; nothing was
    /// written.
    Unauthorized,
    /// A `member-add` of a DID that has ended local adds here (JEP-0017
    /// R2), read in the landing's transaction; nothing was written.
    Declined,
}

/// A `member-add` refused because its member has ended local adds here
/// (JEP-0017 rule 16). The error the plain landing path returns, so ingest
/// can tell it from any other.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("{member} has asked this server not to be added to the channels it sequences")]
pub struct MemberDeclined {
    pub member: String,
}

/// Whether `block` adds a DID other than its signer that has ended local
/// adds here (JEP-0017 rule 16). A DID's own join is its act, not an add by
/// others, so it is never declined. Read on the landing's transaction.
fn declined_on(
    conn: &Connection,
    block: &StoredBlock,
    membership: &MembershipChange,
) -> Result<bool> {
    let MembershipChange::Upsert(m) = membership else {
        return Ok(false);
    };
    if block.block_kind != "member-add" {
        return Ok(false);
    }
    let member = crate::effect::canonical_did_string(&m.member_did);
    if member == crate::effect::canonical_did_string(&block.sender_did) {
        return Ok(false);
    }
    local_adds_ended_on(conn, &member)
}

fn role_blocks_before_on(
    conn: &Connection,
    channel_id: &str,
    before_seq: u64,
) -> Result<Vec<(jig_core::BlockKind, jig_core::BlockManifest)>> {
    let rows: Vec<(String, Vec<u8>)> = {
        let mut stmt = conn.prepare(
            "SELECT b.block_kind, b.bundle_bytes
               FROM chain_records r JOIN blocks b ON b.cid = r.block_cid
              WHERE r.channel_id = ?1 AND r.seq < ?2
                AND b.block_kind IN ('role-assign', 'role-unassign', 'key-link')
              ORDER BY r.seq ASC",
        )?;
        let before = i64::try_from(before_seq).unwrap_or(i64::MAX);
        stmt.query_map(params![channel_id, before], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    rows.into_iter()
        .map(|(kind, bundle)| {
            let kind = kind
                .parse::<jig_core::BlockKind>()
                .map_err(|e| PersistError::Corrupt(format!("role block kind: {e}")))?;
            let (manifest_bytes, _code): (Vec<u8>, Vec<u8>) = serde_json::from_slice(&bundle)
                .map_err(|e| PersistError::Corrupt(format!("role block bundle: {e}")))?;
            let manifest = serde_json::from_slice(&manifest_bytes)
                .map_err(|e| PersistError::Corrupt(format!("role block manifest: {e}")))?;
            Ok((kind, manifest))
        })
        .collect()
}

/// Whether `guard`'s right holds at position `seq` of its channel's chain.
fn guard_holds_on(conn: &Connection, guard: &RightGuard<'_>, seq: u64) -> Result<bool> {
    let blocks = role_blocks_before_on(conn, &guard.channel.id, seq)?;
    Ok(crate::roles::fold(guard.channel, guard.did, blocks).has(guard.right))
}

fn apply_membership_on(conn: &Connection, membership: &MembershipChange) -> Result<()> {
    match membership {
        MembershipChange::None => {}
        MembershipChange::Upsert(m) => upsert_membership_on(conn, m)?,
        MembershipChange::Remove {
            channel_id,
            member_did,
        } => {
            conn.execute(
                "DELETE FROM memberships WHERE channel_id = ? AND member_did = ?",
                [channel_id.as_str(), member_did.as_str()],
            )?;
        }
        MembershipChange::Move {
            channel_id,
            old,
            new,
        } => {
            let member: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM memberships WHERE channel_id = ?1 AND member_did = ?2)",
                [channel_id.as_str(), old.as_str()],
                |r| r.get(0),
            )?;
            if member && !move_membership_on(conn, channel_id, old, new)? {
                return Err(PersistError::KeyLinkNotMoved {
                    detail: format!("{new} is a member of the channel already"),
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn insert_block_on(conn: &Connection, b: &StoredBlock) -> Result<()> {
    conn.execute(
        "INSERT INTO blocks
         (cid, channel_id, block_kind, sender_did, sender_sig, bundle_bytes,
          is_synthetic, hlc_wall_ms, hlc_logical, hlc_origin, posted_at,
          origin_server, federated_from)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            b.cid,
            b.channel_id,
            b.block_kind,
            b.sender_did,
            b.sender_sig,
            b.bundle_bytes,
            b.is_synthetic as i64,
            b.hlc_wall_ms as i64,
            b.hlc_logical as i64,
            b.hlc_origin,
            b.posted_at,
            b.origin_server,
            b.federated_from,
        ],
    )?;
    Ok(())
}

fn insert_receipt_on(conn: &Connection, r: &StoredReceipt) -> Result<()> {
    conn.execute(
        "INSERT INTO receipts (cid, block_cid, server_id, receipt_bytes, render_hash, produced_at)
         VALUES (?,?,?,?,?,?)",
        params![
            r.cid,
            r.block_cid,
            r.server_id,
            r.receipt_bytes,
            r.render_hash,
            r.produced_at
        ],
    )?;
    Ok(())
}

pub(crate) fn upsert_membership_on(conn: &Connection, m: &StoredMembership) -> Result<()> {
    conn.execute(
        "INSERT INTO memberships (channel_id, member_did, role, joined_at, source_block_cid)
         VALUES (?,?,?,?,?)
         ON CONFLICT(channel_id, member_did) DO UPDATE SET
            role = excluded.role,
            joined_at = excluded.joined_at,
            source_block_cid = excluded.source_block_cid",
        params![
            m.channel_id,
            m.member_did,
            m.role,
            m.joined_at,
            m.source_block_cid
        ],
    )?;
    Ok(())
}

fn row_to_stored_mls_group(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMlsGroup> {
    Ok(StoredMlsGroup {
        channel_id: r.get(0)?,
        group_id: r.get(1)?,
        state: r.get(2)?,
        epoch: r.get::<_, i64>(3)? as u64,
        group_info: r.get(4)?,
    })
}

impl SqliteStore {
    /// Hold `channel_id`'s gate (JEP-0005 rule 7b) from a block's rights
    /// check to its landing. A block that changes the channel holds it
    /// `exclusive`: no other block of the channel is judged or sequenced
    /// meanwhile. A content block holds it shared, alongside other content.
    ///
    /// So a block's rights, read under the gate, are its rights at the `seq`
    /// it is given. A key link waits for content already in flight, and
    /// content that comes after the link is judged by the moved standing: no
    /// block signed by the old key can be checked before the link and land
    /// after it.
    ///
    /// The gate is in this process's memory. It holds for one server process
    /// writing its own SQLite store, which is every deployment today. Several
    /// writers against one store would need a lock in the database instead.
    ///
    /// An entry no holder or waiter shares (the map owns its last strong
    /// reference) is dropped, under the map's lock, once the map holds more
    /// than [`IDLE_GATES`]: a refused `channel-create` or carried block
    /// leaves no gate behind for good, and a gate in use is never replaced.
    ///
    /// Taken by [`crate::ingest::ingest`] and by
    /// [`crate::follow::ingest_sequenced`], so a carried record and a
    /// takeover of its channel are judged one after the other.
    pub async fn gate_channel(&self, channel_id: &str, exclusive: bool) -> ChannelGate {
        let gate = {
            let mut gates = self.channel_gates.lock().expect("poisoned");
            if gates.len() > IDLE_GATES {
                gates.retain(|_, gate| std::sync::Arc::strong_count(gate) > 1);
            }
            gates.entry(channel_id.to_string()).or_default().clone()
        };
        if exclusive {
            ChannelGate::Exclusive(gate.write_owned().await)
        } else {
            ChannelGate::Shared(gate.read_owned().await)
        }
    }

    /// Whether a shared hold of `channel_id`'s gate could be taken now,
    /// without waiting: for tests that look inside a held gate.
    #[cfg(test)]
    pub(crate) fn gate_free_for_content(&self, channel_id: &str) -> bool {
        let gate = self
            .channel_gates
            .lock()
            .expect("poisoned")
            .entry(channel_id.to_string())
            .or_default()
            .clone();
        gate.try_read_owned().is_ok()
    }

    /// Open (or create) a SQLite file at `path` and run migrations.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        // WAL so the history readers (REST replay, CLI catch-up) and the
        // ingest writer can hold the same file open concurrently; the busy
        // timeout absorbs the brief writer-vs-writer overlap that remains.
        // The v0.0.1 store (jig-server/src/storage.rs) has done this since
        // day one — without it, concurrent readers hit SQLITE_BUSY.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "busy_timeout", 5_000)?;
        Self::migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            local_sequencer: OnceLock::new(),
            channel_gates: Default::default(),
        })
    }

    /// Open an in-memory store (used for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            local_sequencer: OnceLock::new(),
            channel_gates: Default::default(),
        })
    }

    /// Record `server_did` as the sequencer of this store's local channels,
    /// and give every row still holding the pre-terms placeholder (`''`)
    /// that DID. Returns how many rows it adopted.
    ///
    /// Boot calls this once the server key is loaded; ingest calls it too
    /// (a no-op after the first time), so a store is never read with a
    /// sequencer that disagrees with the server writing to it. A store
    /// belongs to one server: a second, different DID is refused.
    pub fn adopt_local_sequencer(&self, server_did: &str) -> Result<usize> {
        let mut first = false;
        let local = self.local_sequencer.get_or_init(|| {
            first = true;
            server_did.to_string()
        });
        if local != server_did {
            return Err(PersistError::Corrupt(format!(
                "this store's channels are sequenced by `{local}`, not `{server_did}`"
            )));
        }
        if !first {
            return Ok(0);
        }
        let adopted = self.conn.lock().expect("poisoned").execute(
            "UPDATE channels SET sequencer_did = ?1 WHERE sequencer_did = ''",
            [server_did],
        )?;
        Ok(adopted)
    }

    /// Move the channels this server sequenced under an earlier DID of its
    /// own to the DID it adopted ([`Self::adopt_local_sequencer`]), after a
    /// key change: a key link moves a DID's standing, the sequencer role
    /// included (JEP-0012). `predecessors` are the DIDs the server's own
    /// verified key-link chain leaves. A row sequenced by any other DID is
    /// carried, and stays as it is.
    ///
    /// `predecessors` are oldest first, as the chain is served; where two of
    /// them hold one slug, the newer one's channel takes it.
    ///
    /// Returns how many rows moved, and how many could not: an earlier DID's
    /// channel whose slug the current DID already sequences, which a server
    /// that rotated without this step can have created. Those keep their old
    /// sequencer, reached by id only, for the operator to resolve.
    pub fn adopt_predecessor_sequencers(&self, predecessors: &[String]) -> Result<(usize, usize)> {
        let local = self.local_sequencer();
        if local.is_empty() {
            return Err(PersistError::Corrupt(
                "no sequencer adopted yet, so there is nothing to move channels to".to_string(),
            ));
        }
        let old: Vec<&String> = predecessors.iter().filter(|d| *d != local).collect();
        if old.is_empty() {
            return Ok((0, 0));
        }
        let conn = self.conn.lock().expect("poisoned");
        let tx = conn.unchecked_transaction()?;
        // Newest DID first, one at a time: where two earlier DIDs hold one
        // slug, the newer one's channel is the one clients reached by it
        // last, so it takes the slug. OR IGNORE skips a row whose slug the
        // current DID already holds (`UNIQUE(sequencer_did, slug)`).
        let mut moved = 0;
        for did in old.iter().rev() {
            moved += tx.execute(
                "UPDATE OR IGNORE channels SET sequencer_did = ?1 WHERE sequencer_did = ?2",
                params![local, did],
            )?;
        }
        let placeholders = vec!["?"; old.len()].join(", ");
        let stuck: i64 = tx.query_row(
            &format!("SELECT COUNT(*) FROM channels WHERE sequencer_did IN ({placeholders})"),
            rusqlite::params_from_iter(old.iter()),
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok((moved, usize::try_from(stuck).unwrap_or(usize::MAX)))
    }

    /// The DID adopted by [`Self::adopt_local_sequencer`], or `""` before it.
    pub fn local_sequencer(&self) -> &str {
        self.local_sequencer.get().map(String::as_str).unwrap_or("")
    }

    fn migrate(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS blocks (
                cid            TEXT PRIMARY KEY,
                channel_id     TEXT,
                block_kind     TEXT NOT NULL,
                sender_did     TEXT NOT NULL,
                sender_sig     BLOB NOT NULL,
                bundle_bytes   BLOB NOT NULL,
                is_synthetic   INTEGER NOT NULL,
                hlc_wall_ms    INTEGER NOT NULL,
                hlc_logical    INTEGER NOT NULL,
                hlc_origin     TEXT NOT NULL,
                posted_at      INTEGER NOT NULL,
                origin_server  TEXT NOT NULL,
                federated_from TEXT
            );
            DROP INDEX IF EXISTS blocks_channel_hlc;
            CREATE INDEX IF NOT EXISTS blocks_channel_hlc_cid
                ON blocks(channel_id, hlc_wall_ms, hlc_logical, hlc_origin, cid);
            -- The legacy relay's catch-up started from the newest block a peer
            -- relayed; nothing asks that now.
            DROP INDEX IF EXISTS blocks_federated_from;

            CREATE TABLE IF NOT EXISTS receipts (
                cid            TEXT PRIMARY KEY,
                block_cid      TEXT NOT NULL REFERENCES blocks(cid),
                server_id      TEXT NOT NULL,
                receipt_bytes  BLOB NOT NULL,
                render_hash    TEXT,
                produced_at    INTEGER NOT NULL,
                UNIQUE(block_cid, server_id)
            );
            CREATE INDEX IF NOT EXISTS receipts_block_hash
                ON receipts(block_cid, render_hash);

            CREATE TABLE IF NOT EXISTS channels (
                id            TEXT PRIMARY KEY,
                slug          TEXT NOT NULL,
                visibility    TEXT NOT NULL,
                created_at    INTEGER NOT NULL,
                owner_did     TEXT NOT NULL,
                -- NULL = live. Set by the channel-archive effect (soft delete);
                -- see `add_column_if_missing` below for why it is also applied
                -- as an ALTER for databases created before this column existed.
                archived_at   INTEGER,
                -- Encryption suite fixed at creation. Same ALTER story.
                suite         TEXT NOT NULL DEFAULT 'none',
                -- The sequencing server's DID (JEP-0005 rules 5-6); '' until
                -- boot adopts a row from before terms. See
                -- `rebuild_channels_slug_per_sequencer`.
                sequencer_did TEXT NOT NULL DEFAULT '',
                -- JSON array of the co-owner DIDs the channel-create listed.
                co_owners     TEXT NOT NULL DEFAULT '[]',
                -- A slug is unique per sequencer, not per server (rule 1).
                UNIQUE (sequencer_did, slug)
            );

            -- One row per encrypted channel: the delivery service's view of
            -- its MLS group. `epoch` is duplicated out of `state` so a commit
            -- can be applied with a compare-and-swap on it.
            -- Keyed by the channel's id (its creation-block CID), never its
            -- slug; `rekey_channels_by_id` rebuilds an older slug-keyed table.
            CREATE TABLE IF NOT EXISTS mls_groups (
                channel_id  TEXT PRIMARY KEY,
                group_id    BLOB NOT NULL,
                state       BLOB NOT NULL,
                epoch       INTEGER NOT NULL,
                group_info  BLOB
            );

            -- Published MLS key packages. Consumed rows are kept (with
            -- `consumed_at`) so the same package cannot be uploaded again
            -- after it was handed out.
            CREATE TABLE IF NOT EXISTS mls_key_packages (
                reference     BLOB PRIMARY KEY,
                did           TEXT NOT NULL,
                package       BLOB NOT NULL,
                last_resort   INTEGER NOT NULL,
                published_at  INTEGER NOT NULL,
                consumed_at   INTEGER
            );
            CREATE INDEX IF NOT EXISTS mls_key_packages_did
                ON mls_key_packages(did, consumed_at, last_resort);

            -- Reachability records (JEP-0004 rule 21) of DIDs that list this
            -- server: the highest `seq` each DID signed. The envelope is the
            -- DID's own COSE_Sign1, served back unchanged.
            -- `seq` is the record's u64 as 8 big-endian bytes, so SQLite's
            -- byte-wise BLOB order is numeric order over the whole range.
            CREATE TABLE IF NOT EXISTS reachability_records (
                did        TEXT PRIMARY KEY,
                seq        BLOB NOT NULL,
                envelope   BLOB NOT NULL,
                stored_at  INTEGER NOT NULL
            );

            -- Each DID's newest local-adds marker (JEP-0017 R2): whether
            -- others may add it to the channels this server sequences. The
            -- envelope is the DID's own `jig-local-adds-v1`. `seq` is 8
            -- big-endian bytes, as in `reachability_records`.
            CREATE TABLE IF NOT EXISTS local_adds (
                did        TEXT PRIMARY KEY,
                seq        BLOB NOT NULL,
                allow      INTEGER NOT NULL,
                envelope   BLOB NOT NULL,
                stored_at  INTEGER NOT NULL
            );

            -- Every key package this server released as a custodian
            -- (JEP-0005 rule 21), with the signed request it answered. Also
            -- what the per-DID and per-requester limits count.
            CREATE TABLE IF NOT EXISTS kp_releases (
                request_hash  BLOB PRIMARY KEY,
                did           TEXT NOT NULL,
                requester     TEXT NOT NULL,
                channel_id    TEXT NOT NULL,
                reference     BLOB NOT NULL,
                last_resort   INTEGER NOT NULL,
                request       BLOB NOT NULL,
                released_at   INTEGER NOT NULL,
                -- 0 for a request answered with a package released before:
                -- logged so that request gets the same answer again, but
                -- not counted against the limits.
                counted       INTEGER NOT NULL DEFAULT 1,
                -- `custody` for a release to a signed custody request,
                -- `local` for a take by this server's own key-package route
                -- (JEP-0017 rule 32).
                kind          TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS kp_releases_did
                ON kp_releases(did, released_at);
            CREATE INDEX IF NOT EXISTS kp_releases_requester
                ON kp_releases(requester, released_at);

            -- DIDs that did this server's admission proof of work, and how
            -- much. Kept for good: the work was the price of being known.
            CREATE TABLE IF NOT EXISTS admission_proofs (
                did        TEXT PRIMARY KEY,
                bits       INTEGER NOT NULL,
                proven_at  INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS memberships (
                channel_id        TEXT NOT NULL,
                member_did        TEXT NOT NULL,
                role              TEXT NOT NULL,
                joined_at         INTEGER NOT NULL,
                source_block_cid  TEXT NOT NULL,
                PRIMARY KEY (channel_id, member_did)
            );

            CREATE TABLE IF NOT EXISTS peers (
                server_url           TEXT PRIMARY KEY,
                server_did           TEXT NOT NULL,
                last_handshake_cid   TEXT,
                status               TEXT NOT NULL,
                alias                TEXT
            );

            CREATE TABLE IF NOT EXISTS alias_attestations (
                did                  TEXT NOT NULL,
                alias                TEXT NOT NULL,
                ns_did               TEXT NOT NULL,
                valid_from           INTEGER NOT NULL,
                valid_until          INTEGER NOT NULL,
                attestation_bytes    BLOB NOT NULL,
                suffix               TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (did, ns_did, suffix)
            );

            CREATE TABLE IF NOT EXISTS name_evidence (
                name                 TEXT NOT NULL,
                root_id              TEXT NOT NULL,
                attestation_bytes    BLOB NOT NULL,
                first_seen           INTEGER NOT NULL,
                PRIMARY KEY (name, root_id, attestation_bytes)
            );

            CREATE TABLE IF NOT EXISTS tofu_keys (
                local_nickname  TEXT PRIMARY KEY,
                did             TEXT NOT NULL,
                first_seen_at   INTEGER NOT NULL,
                locked          INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS subscription_cursors (
                peer_server_url  TEXT NOT NULL,
                origin_did       TEXT NOT NULL,
                last_hlc_wall_ms INTEGER NOT NULL,
                last_hlc_logical INTEGER NOT NULL,
                PRIMARY KEY (peer_server_url, origin_did)
            );

            CREATE TABLE IF NOT EXISTS bridge_kv (
                bridge_name  TEXT NOT NULL,
                ns           TEXT NOT NULL,
                key          TEXT NOT NULL,
                value        BLOB NOT NULL,
                expires_at   INTEGER,
                PRIMARY KEY (bridge_name, ns, key)
            );

            -- The legacy relay's catch-up kept, per peer, where it resumed
            -- (`catch_up_cursors`) and the last block it dealt with
            -- (`catch_up_seen`). This server takes no relayed blocks, so both
            -- go. They held peer URLs and block CIDs, nothing a user wrote; a
            -- release before this one creates them again, empty, and resumes
            -- from its newest held block.
            DROP TABLE IF EXISTS catch_up_cursors;
            DROP TABLE IF EXISTS catch_up_seen;
            "#,
        )?;

        // One signed record per block of a channel this server sequences
        // (JEP-0002 rule 9), keyed by `channel_id`: the channel-create CID
        // the record signs, and what `blocks.channel_id` holds. An older
        // table that also carried the slug is rebuilt by
        // `rekey_channels_by_id`.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS ingest_records (
                block_cid  TEXT PRIMARY KEY REFERENCES blocks(cid),
                channel_id TEXT NOT NULL,
                seq        INTEGER NOT NULL,
                record     BLOB NOT NULL,
                UNIQUE (channel_id, seq)
            );
            "#,
        )?;

        // `CREATE TABLE IF NOT EXISTS` is a no-op on a table that already
        // exists, so columns added after a database was first created must be
        // ALTERed in. Every already-deployed server has a `channels` table
        // without `archived_at`.
        add_column_if_missing(conn, "channels", "archived_at", "INTEGER")?;
        // Every channel created before v0.2 was unencrypted.
        add_column_if_missing(conn, "channels", "suite", "TEXT NOT NULL DEFAULT 'none'")?;
        rekey_channels_by_id(conn)?;
        rebuild_channels_slug_per_sequencer(conn)?;
        add_channel_tiers(conn)?;
        // JEP-0017 rule 32: a custody release made before a withdrawal is
        // never repeated after it.
        add_column_if_missing(conn, "kp_releases", "retired", "INTEGER NOT NULL DEFAULT 0")?;
        rebuild_alias_attestations_with_suffix(conn)?;
        crate::contracts::migrate(conn)?;
        crate::follow::migrate(conn)?;
        crate::heads::migrate(conn)?;
        crate::custody_policy::migrate(conn)?;
        Ok(())
    }

    /// List all table names. Used by tests and diagnostic tooling.
    pub fn list_tables(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
        let mut stmt =
            conn.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // --- blocks ---

    pub fn insert_block(&self, b: &StoredBlock) -> Result<()> {
        insert_block_on(&self.conn.lock().expect("poisoned"), b)
    }

    /// Store `b` and the next record of its channel's chain in one
    /// transaction. `b.channel_id` must be the channel's id, the same CID
    /// `signer` signs.
    pub fn insert_block_sequenced(
        &self,
        b: &StoredBlock,
        signer: &RecordSigner<'_>,
    ) -> Result<IngestRecord> {
        if b.channel_id.is_none() {
            return Err(PersistError::Corrupt(
                "a sequenced block names no channel".into(),
            ));
        }
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        refuse_if_moved_away_on(&tx, signer)?;
        insert_block_on(&tx, b)?;
        let record = sequence_on(&tx, &b.cid, signer)?;
        tx.commit()?;
        Ok(record)
    }

    /// [`Self::insert_block_sequenced`], making `effect`'s write in the same
    /// transaction: the block, its record and the write it makes land
    /// together or not at all. A move away that landed first, or any error
    /// storing the block, leaves no change behind. An error from `effect`
    /// itself is returned as the inner `Err`, with nothing written.
    pub fn insert_block_sequenced_with(
        &self,
        b: &StoredBlock,
        signer: &RecordSigner<'_>,
        effect: impl FnOnce(&Connection) -> anyhow::Result<()>,
    ) -> Result<std::result::Result<IngestRecord, anyhow::Error>> {
        if b.channel_id.is_none() {
            return Err(PersistError::Corrupt(
                "a sequenced block names no channel".into(),
            ));
        }
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        refuse_if_moved_away_on(&tx, signer)?;
        // Dropping `tx` on any return below rolls the write back.
        if let Err(e) = effect(&tx) {
            return Ok(Err(e));
        }
        insert_block_on(&tx, b)?;
        let record = sequence_on(&tx, &b.cid, signer)?;
        tx.commit()?;
        Ok(Ok(record))
    }

    /// Land the `sequencer-set` `b` by which this server takes a channel
    /// over (JEP-0005 rule 11a), in one transaction: the block, its record,
    /// the move and the channel's row, which names this server from then on.
    /// What [`crate::follow::check_takeover`] checked before is checked again
    /// under the same lock: the chain's head is still the one the set cites,
    /// and this server orders no other channel of `slug`, archived or not.
    /// If either fails, nothing is written and the refusal is returned.
    pub fn insert_takeover_sequenced(
        &self,
        b: &StoredBlock,
        signer: &RecordSigner<'_>,
        cited: (u64, [u8; 32]),
        slug: &str,
        me: &str,
    ) -> Result<std::result::Result<IngestRecord, String>> {
        let channel_id = signer.channel_id.as_str();
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        let head: Option<Vec<u8>> = tx
            .query_row(
                "SELECT record FROM chain_records WHERE channel_id = ? ORDER BY seq DESC LIMIT 1",
                [channel_id],
                |r| r.get(0),
            )
            .optional()?;
        let head = head
            .map(|bytes| IngestRecord::decode(&bytes))
            .transpose()
            .map_err(|e| PersistError::Corrupt(format!("ingest record: {e}")))?;
        match head {
            Some(head) if head.seq == cited.0 && head.hash() == cited.1 => {}
            Some(head) => {
                return Ok(Err(format!(
                    "it cites seq {}, and this server's newest record is seq {} now",
                    cited.0, head.seq
                )));
            }
            None => return Ok(Err("this server holds none of the channel's chain".into())),
        }
        let taken: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM channels
             WHERE (sequencer_did = ?1 OR sequencer_did = ?2) AND slug = ?3 AND id != ?4)",
            params![self.local_sequencer(), me, slug, channel_id],
            |r| r.get(0),
        )?;
        if taken {
            return Ok(Err(format!(
                "this server already orders a channel `{slug}`"
            )));
        }
        insert_block_on(&tx, b)?;
        let record = sequence_on(&tx, &b.cid, signer)?;
        let previous: String = tx.query_row(
            "SELECT sequencer_did FROM channels WHERE id = ?1",
            [channel_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO channel_moves (channel_id, seq, sequencer, previous, block_cid)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                channel_id,
                record.seq as i64,
                record.sequencer,
                crate::effect::canonical_did_string(&previous),
                b.cid
            ],
        )?;
        tx.execute(
            "UPDATE channels SET sequencer_did = ?1 WHERE id = ?2",
            params![record.sequencer, channel_id],
        )?;
        tx.commit()?;
        Ok(Ok(record))
    }

    /// The record of `block_cid`, when this server sequenced it.
    pub fn get_ingest_record(&self, block_cid: &str) -> Result<Option<IngestRecord>> {
        let conn = self.conn.lock().expect("poisoned");
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM ingest_records WHERE block_cid = ?",
                [block_cid],
                |r| r.get(0),
            )
            .optional()?;
        bytes
            .map(|b| {
                IngestRecord::decode(&b)
                    .map_err(|e| PersistError::Corrupt(format!("ingest record: {e}")))
            })
            .transpose()
    }

    /// The record that places `block_cid` in `channel_id`'s chain. That is
    /// the home record ([`Self::get_ingest_record`]) for a block stored in the
    /// channel, and the carried one for a block a carried channel shares with
    /// another channel here (JEP-0005 rule 13). `None` when the chain does not
    /// hold the block.
    pub fn get_chain_record(
        &self,
        channel_id: &str,
        block_cid: &str,
    ) -> Result<Option<IngestRecord>> {
        let conn = self.conn.lock().expect("poisoned");
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM chain_records WHERE channel_id = ?1 AND block_cid = ?2",
                params![channel_id, block_cid],
                |r| r.get(0),
            )
            .optional()?;
        bytes
            .map(|b| {
                IngestRecord::decode(&b)
                    .map_err(|e| PersistError::Corrupt(format!("ingest record: {e}")))
            })
            .transpose()
    }

    /// Where a history cursor sits in `channel_id`: `None` when the channel
    /// holds no such block, else the block with its `seq` in the channel's
    /// chain, which is `None` in a channel nobody sequences. A block a
    /// carried channel shares with another is a cursor in both.
    fn history_cursor(
        &self,
        channel_id: &str,
        cid: &str,
    ) -> Result<Option<(StoredBlock, Option<u64>)>> {
        let Some(cursor) = self.get_block(cid)? else {
            return Ok(None);
        };
        let seq: Option<i64> = self
            .conn
            .lock()
            .expect("poisoned")
            .query_row(
                "SELECT seq FROM chain_records WHERE channel_id = ?1 AND block_cid = ?2",
                params![channel_id, cid],
                |r| r.get(0),
            )
            .optional()?;
        if seq.is_none() && cursor.channel_id.as_deref() != Some(channel_id) {
            return Ok(None);
        }
        Ok(Some((cursor, seq.map(|s| s.max(0) as u64))))
    }

    /// [`Self::list_ingest_records_by_id`] for the channel with this slug,
    /// archived or not. A slug that names no channel has no records.
    pub fn list_ingest_records(
        &self,
        slug: &str,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<IngestRecord>> {
        match self.get_channel_by_slug_including_archived(slug)? {
            Some(channel) => self.list_ingest_records_by_id(&channel.id, from_seq, limit),
            None => Ok(Vec::new()),
        }
    }

    /// Records of the channel `channel_id` from `from_seq`, in order, at most
    /// `limit` ([`MAX_HISTORY_LIMIT`] at most). Records carry no content, so a
    /// client can check a whole chain without fetching every block.
    pub fn list_ingest_records_by_id(
        &self,
        channel_id: &str,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<IngestRecord>> {
        let limit = limit.min(MAX_HISTORY_LIMIT) as i64;
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(
            "SELECT record FROM chain_records WHERE channel_id = ?1 AND seq >= ?2
             ORDER BY seq ASC LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![channel_id, from_seq as i64, limit], |r| {
                r.get::<_, Vec<u8>>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.iter()
            .map(|b| {
                IngestRecord::decode(b)
                    .map_err(|e| PersistError::Corrupt(format!("ingest record: {e}")))
            })
            .collect()
    }

    /// Give every block of a channel this server holds that has no record
    /// one, signed by `key`, continuing each channel's chain: the
    /// channel-create first, then the rest in their old history order.
    /// Returns how many records it wrote. Run at boot, so a store from
    /// before records existed is sequenced once.
    pub fn backfill_ingest_records(&self, key: &ed25519_dalek::SigningKey) -> Result<usize> {
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        let channels: Vec<String> = {
            let mut stmt = tx.prepare("SELECT id FROM channels")?;
            stmt.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        // A channel holding records in an older format is re-signed whole:
        // its chain cannot mix formats, and pre-release data is re-sequenced
        // rather than migrated.
        let stale: Vec<String> = {
            let mut stmt = tx.prepare("SELECT channel_id, record FROM ingest_records")?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut stale: Vec<String> = rows
                .into_iter()
                .filter(|(_, record)| {
                    IngestRecord::decode(record)
                        .map_or(true, |r| r.format != crate::ingest_record::RECORD_FORMAT)
                })
                .map(|(channel_id, _)| channel_id)
                .collect();
            stale.sort();
            stale.dedup();
            stale
        };
        for channel_id in &stale {
            tx.execute(
                "DELETE FROM ingest_records WHERE channel_id = ?",
                [channel_id],
            )?;
        }
        let mut written = 0;
        for channel_id in channels {
            let unsequenced: Vec<(String, i64)> = {
                let mut stmt = tx.prepare(
                    "SELECT b.cid, b.posted_at FROM blocks b
                       LEFT JOIN ingest_records r ON r.block_cid = b.cid
                      WHERE b.channel_id = ?1 AND r.block_cid IS NULL
                      ORDER BY (b.cid = ?1) DESC, b.hlc_wall_ms, b.hlc_logical,
                               b.hlc_origin, b.cid",
                )?;
                stmt.query_map(params![channel_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            for (cid, posted_at) in unsequenced {
                let signer = RecordSigner {
                    channel_id: channel_id.clone(),
                    key,
                    ingest_wall_ms: u64::try_from(posted_at).unwrap_or(0).saturating_mul(1000),
                    ingest_logical: 0,
                };
                sequence_on(&tx, &cid, &signer)?;
                written += 1;
            }
        }
        tx.commit()?;
        Ok(written)
    }

    /// The `role-assign`, `role-unassign` and `key-link` blocks of
    /// `channel_id` whose ingest record `seq` is strictly below `before_seq`,
    /// in chain order, with their manifests. What [`crate::roles::rights_at`]
    /// folds.
    pub fn list_role_blocks_before(
        &self,
        channel_id: &str,
        before_seq: u64,
    ) -> Result<Vec<(jig_core::BlockKind, jig_core::BlockManifest)>> {
        role_blocks_before_on(&self.conn.lock().expect("poisoned"), channel_id, before_seq)
    }

    /// Store `b` and the next record of its channel's chain, as
    /// [`Self::insert_block_sequenced`] does, applying `membership` in the
    /// same transaction — and, with `guard`, only if the guarded right still
    /// holds at the `seq` this block is given (JEP-0005 rule 7b).
    ///
    /// The guard is the authoritative rights check. It is read under the
    /// store's lock, inside the transaction that assigns the seq, from the
    /// role blocks sequenced before that seq: a role-unassign that lands
    /// between ingest's early check and this call is in the chain by now, so
    /// the block is refused and nothing of it is written.
    pub fn insert_block_sequenced_guarded(
        &self,
        b: &StoredBlock,
        signer: &RecordSigner<'_>,
        membership: &MembershipChange,
        guard: Option<&RightGuard<'_>>,
    ) -> Result<Landing> {
        if b.channel_id.is_none() {
            return Err(PersistError::Corrupt(
                "a sequenced block names no channel".into(),
            ));
        }
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        if declined_on(&tx, b, membership)? {
            return Ok(Landing::Declined);
        }
        refuse_if_moved_away_on(&tx, signer)?;
        insert_block_on(&tx, b)?;
        let record = sequence_on(&tx, &b.cid, signer)?;
        if let Some(guard) = guard
            && !guard_holds_on(&tx, guard, record.seq)?
        {
            // Dropping `tx` rolls back the block and its record.
            return Ok(Landing::Unauthorized);
        }
        apply_membership_on(&tx, membership)?;
        tx.commit()?;
        Ok(Landing::Landed(Some(record)))
    }

    /// Whether the channel's history is sequenced, and so ordered by `seq`.
    fn is_sequenced(conn: &Connection, channel_id: &str) -> Result<bool> {
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM chain_records WHERE channel_id = ?)",
            [channel_id],
            |r| r.get(0),
        )?)
    }

    /// Block `cid`'s position in this store's own order: the order it took
    /// its blocks in. A cursor in this server's terms, whatever clock the
    /// block names.
    pub fn block_position(&self, cid: &str) -> Result<Option<i64>> {
        let conn = self.conn.lock().expect("poisoned");
        Ok(conn
            .query_row("SELECT rowid FROM blocks WHERE cid = ?1", [cid], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Up to `limit` blocks after position `after` ([`Self::block_position`]),
    /// in this store's order: each one's position, CID and channel, without
    /// its bytes.
    pub fn block_ids_after(
        &self,
        after: i64,
        limit: usize,
    ) -> Result<Vec<(i64, String, Option<String>)>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(
            "SELECT rowid, cid, channel_id FROM blocks WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![after, limit as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_block(&self, cid: &str) -> Result<Option<StoredBlock>> {
        let conn = self.conn.lock().expect("poisoned");
        let row = conn
            .query_row(
                &format!("SELECT {BLOCK_COLUMNS} FROM blocks WHERE cid = ?"),
                [cid],
                row_to_stored_block,
            )
            .optional()?;
        Ok(row)
    }

    /// [`Self::list_blocks_by_channel_id`] for the channel with this slug,
    /// archived or not (an archived channel's history stays readable). A slug
    /// that names no channel yields an empty vec, never an error; to a reader
    /// "nothing said yet" and "no such channel" are the same answer.
    pub fn list_blocks_by_channel(
        &self,
        slug: &str,
        limit: usize,
        since_hlc: Option<HlcPoint>,
    ) -> Result<Vec<StoredBlock>> {
        match self.get_channel_by_slug_including_archived(slug)? {
            Some(channel) => self.list_blocks_by_channel_id(&channel.id, limit, since_hlc),
            None => Ok(Vec::new()),
        }
    }

    /// Read one channel's timeline, **oldest-first** — the order a chat client
    /// renders top-to-bottom, so no caller has to reverse it.
    ///
    /// `channel_id` is the channel's id, the CID of its channel-create block,
    /// which is what `blocks.channel_id` holds. An id with no blocks yields an
    /// empty vec, never an error.
    ///
    /// `limit` is clamped to [`MAX_HISTORY_LIMIT`].
    ///
    /// `since_hlc` selects *which* window of at most `limit` blocks:
    /// - `None` → the **newest** `limit` blocks (initial pane fill: a client
    ///   opening a busy channel wants the tail, not the first 200 ever sent).
    /// - `Some(cursor)` → the **oldest** `limit` blocks strictly after
    ///   `cursor` (forward catch-up paging).
    ///
    /// Both windows come back oldest-first.
    pub fn list_blocks_by_channel_id(
        &self,
        channel_id: &str,
        limit: usize,
        since_hlc: Option<HlcPoint>,
    ) -> Result<Vec<StoredBlock>> {
        let limit = limit.min(MAX_HISTORY_LIMIT) as i64;
        let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
        // A sequenced channel's newest window is by `seq`. The HLC cursor
        // keeps its old meaning (forward paging in author-clock order) until
        // its callers move to `seq`.
        if since_hlc.is_none() && Self::is_sequenced(&conn, channel_id)? {
            let mut stmt = conn.prepare(&sequenced_history_sql(false))?;
            let mut newest_first = stmt
                .query_map(params![channel_id, limit], row_to_stored_block)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            newest_first.reverse();
            return Ok(newest_first);
        }
        let mut stmt = conn.prepare(&history_sql(since_hlc.is_some()))?;

        let blocks = match since_hlc {
            Some(cursor) => stmt
                .query_map(
                    params![
                        channel_id,
                        cursor.wall_ms as i64,
                        cursor.logical as i64,
                        limit
                    ],
                    row_to_stored_block,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?,
            None => {
                // The no-cursor query walks the index backwards to take the
                // newest rows; flip it so callers always see oldest-first.
                let mut newest_first = stmt
                    .query_map(params![channel_id, limit], row_to_stored_block)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                newest_first.reverse();
                newest_first
            }
        };
        Ok(blocks)
    }

    /// [`Self::list_blocks_before_by_channel_id`] for the channel with this
    /// slug, archived or not. `None` for a slug that names no channel, as for
    /// a cursor that is not one of its blocks.
    pub fn list_blocks_before(
        &self,
        slug: &str,
        limit: usize,
        before: &str,
    ) -> Result<Option<Vec<StoredBlock>>> {
        match self.get_channel_by_slug_including_archived(slug)? {
            Some(channel) => self.list_blocks_before_by_channel_id(&channel.id, limit, before),
            None => Ok(None),
        }
    }

    /// The newest `limit` blocks of the channel `channel_id` strictly older
    /// than the block `before`, oldest first: one page further back than a
    /// window that starts at `before`. `None` when `before` is not a block of
    /// that channel — whether it is unknown or belongs to another channel, so
    /// a caller cannot use the cursor to learn where a CID lives.
    ///
    /// Older and newer are history order — `seq` on a sequenced channel, else
    /// (HLC wall, logical, origin, CID) — the same total order
    /// [`Self::list_blocks_by_channel_id`] returns, so pages join up with no
    /// gap and no overlap.
    pub fn list_blocks_before_by_channel_id(
        &self,
        channel_id: &str,
        limit: usize,
        before: &str,
    ) -> Result<Option<Vec<StoredBlock>>> {
        let Some((cursor, cursor_seq)) = self.history_cursor(channel_id, before)? else {
            return Ok(None);
        };
        let limit = limit.min(MAX_HISTORY_LIMIT) as i64;
        let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
        if let Some(cursor_seq) = cursor_seq {
            let mut stmt = conn.prepare(&sequenced_history_sql(true))?;
            let mut newest_first = stmt
                .query_map(
                    params![channel_id, limit, cursor_seq as i64],
                    row_to_stored_block,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            newest_first.reverse();
            return Ok(Some(newest_first));
        }
        let mut stmt = conn.prepare(&history_before_sql())?;
        let mut newest_first = stmt
            .query_map(
                params![
                    channel_id,
                    cursor.hlc_wall_ms as i64,
                    cursor.hlc_logical as i64,
                    cursor.hlc_origin,
                    cursor.cid,
                    limit
                ],
                row_to_stored_block,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        newest_first.reverse();
        Ok(Some(newest_first))
    }

    /// The oldest `limit` blocks of the channel `channel_id` strictly newer
    /// than the block `after`, oldest first: the page that continues a window
    /// ending at `after`. `None` when `after` is not a block of that channel,
    /// as for [`Self::list_blocks_before_by_channel_id`].
    ///
    /// Newer is history order: `seq` when the cursor has a record (a
    /// sequenced channel, where it is exact), else (HLC wall, logical,
    /// origin, CID).
    pub fn list_blocks_after_by_channel_id(
        &self,
        channel_id: &str,
        limit: usize,
        after: &str,
    ) -> Result<Option<Vec<StoredBlock>>> {
        let Some((cursor, cursor_seq)) = self.history_cursor(channel_id, after)? else {
            return Ok(None);
        };
        let limit = limit.min(MAX_HISTORY_LIMIT) as i64;
        let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
        if let Some(cursor_seq) = cursor_seq {
            let mut stmt = conn.prepare(&sequenced_history_after_sql())?;
            let blocks = stmt
                .query_map(
                    params![channel_id, limit, cursor_seq as i64],
                    row_to_stored_block,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            return Ok(Some(blocks));
        }
        let mut stmt = conn.prepare(&history_after_sql())?;
        let blocks = stmt
            .query_map(
                params![
                    channel_id,
                    cursor.hlc_wall_ms as i64,
                    cursor.hlc_logical as i64,
                    cursor.hlc_origin,
                    cursor.cid,
                    limit
                ],
                row_to_stored_block,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(blocks))
    }

    /// The window [`Self::list_blocks_by_channel_id`] (no cursor) or
    /// [`Self::list_blocks_before_by_channel_id`] (`before`) would return,
    /// newest first, as each block's CID and the bytes it stores: its bundle,
    /// signature and receipts. Loads none of them, so a caller can choose a
    /// page by size and load only that. `None` exactly when the `before`
    /// cursor is not a block of the channel.
    pub fn history_window_sizes(
        &self,
        channel_id: &str,
        limit: usize,
        before: Option<&str>,
    ) -> Result<Option<Vec<(String, u64)>>> {
        let limit = limit.min(MAX_HISTORY_LIMIT) as i64;
        let row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<(String, u64)> {
            Ok((r.get(0)?, r.get::<_, i64>(1)?.max(0) as u64))
        };
        let Some(before) = before else {
            let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
            let sql = if Self::is_sequenced(&conn, channel_id)? {
                sequenced_window_sql(false, Select::Sizes)
            } else {
                history_newest_sql(Select::Sizes)
            };
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![channel_id, limit], row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            return Ok(Some(rows));
        };
        let Some((cursor, cursor_seq)) = self.history_cursor(channel_id, before)? else {
            return Ok(None);
        };
        let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
        let rows = if let Some(cursor_seq) = cursor_seq {
            conn.prepare(&sequenced_window_sql(true, Select::Sizes))?
                .query_map(params![channel_id, limit, cursor_seq as i64], row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            conn.prepare(&history_before_window_sql(Select::Sizes))?
                .query_map(
                    params![
                        channel_id,
                        cursor.hlc_wall_ms as i64,
                        cursor.hlc_logical as i64,
                        cursor.hlc_origin,
                        cursor.cid,
                        limit
                    ],
                    row,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        Ok(Some(rows))
    }

    /// The window [`Self::list_blocks_after_by_channel_id`] would return,
    /// oldest first, as each block's CID and the bytes it stores, as
    /// [`Self::history_window_sizes`] gives them for the other windows.
    /// `None` exactly when `after` is not a block of the channel.
    pub fn history_after_window_sizes(
        &self,
        channel_id: &str,
        limit: usize,
        after: &str,
    ) -> Result<Option<Vec<(String, u64)>>> {
        let Some((cursor, cursor_seq)) = self.history_cursor(channel_id, after)? else {
            return Ok(None);
        };
        let limit = limit.min(MAX_HISTORY_LIMIT) as i64;
        let row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<(String, u64)> {
            Ok((r.get(0)?, r.get::<_, i64>(1)?.max(0) as u64))
        };
        let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
        let rows = if let Some(cursor_seq) = cursor_seq {
            conn.prepare(&sequenced_after_window_sql(Select::Sizes))?
                .query_map(params![channel_id, limit, cursor_seq as i64], row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            conn.prepare(&history_after_window_sql(Select::Sizes))?
                .query_map(
                    params![
                        channel_id,
                        cursor.hlc_wall_ms as i64,
                        cursor.hlc_logical as i64,
                        cursor.hlc_origin,
                        cursor.cid,
                        limit
                    ],
                    row,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        Ok(Some(rows))
    }

    // --- receipts ---

    pub fn insert_receipt(&self, r: &StoredReceipt) -> Result<()> {
        insert_receipt_on(&self.conn.lock().expect("poisoned"), r)
    }

    /// Store `r` unless this server already holds a receipt for its block, and say whether it
    /// was stored. Keyed by `(block_cid, server_id)`, so ingest and the boot backfill can both
    /// write a block's receipt without ever producing two.
    pub fn insert_receipt_once(&self, r: &StoredReceipt) -> Result<bool> {
        let changed = self.conn.lock().expect("poisoned").execute(
            "INSERT OR IGNORE INTO receipts
                 (cid, block_cid, server_id, receipt_bytes, render_hash, produced_at)
             VALUES (?,?,?,?,?,?)",
            params![
                r.cid,
                r.block_cid,
                r.server_id,
                r.receipt_bytes,
                r.render_hash,
                r.produced_at
            ],
        )?;
        Ok(changed == 1)
    }

    /// Delete a block's receipts. Tests only: it simulates a server that stopped between landing
    /// a block and writing its receipt.
    #[cfg(test)]
    pub(crate) fn delete_receipts_for_block(&self, block_cid: &str) -> Result<()> {
        self.conn
            .lock()
            .expect("poisoned")
            .execute("DELETE FROM receipts WHERE block_cid = ?", [block_cid])?;
        Ok(())
    }

    /// Replace a block's stored bundle with bytes that do not parse. Tests only.
    #[cfg(test)]
    pub(crate) fn corrupt_bundle_for_test(&self, block_cid: &str) -> Result<()> {
        self.conn.lock().expect("poisoned").execute(
            "UPDATE blocks SET bundle_bytes = x'00' WHERE cid = ?",
            [block_cid],
        )?;
        Ok(())
    }

    /// Blocks of `kind` that landed without a receipt from `server_id`: ones whose receipt was
    /// still to be written after landing when the server stopped.
    pub fn blocks_missing_receipt(&self, kind: &str, server_id: &str) -> Result<Vec<StoredBlock>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(&format!(
            "SELECT {BLOCK_COLUMNS} FROM blocks b
             WHERE b.block_kind = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM receipts r WHERE r.block_cid = b.cid AND r.server_id = ?2
               )
               -- A block of a channel another server sequences is carried,
               -- not executed here (JEP-0005 rule 12): it gets no receipt
               -- of this server's.
               AND NOT EXISTS (
                   SELECT 1 FROM channels c
                    WHERE c.id = b.channel_id AND c.sequencer_did NOT IN ('', ?2)
               )
             ORDER BY b.posted_at, b.cid"
        ))?;
        let rows = stmt
            .query_map(params![kind, server_id], row_to_stored_block)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_receipts_for_block(&self, block_cid: &str) -> Result<Vec<StoredReceipt>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(
            "SELECT cid, block_cid, server_id, receipt_bytes, render_hash, produced_at
             FROM receipts WHERE block_cid = ? ORDER BY produced_at ASC",
        )?;
        let rows = stmt
            .query_map([block_cid], |r| {
                Ok(StoredReceipt {
                    cid: r.get(0)?,
                    block_cid: r.get(1)?,
                    server_id: r.get(2)?,
                    receipt_bytes: r.get(3)?,
                    render_hash: r.get(4)?,
                    produced_at: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Count distinct render_hash values for a block. Used by the read-time
    /// parity check: a value > 1 means federated servers disagreed about
    /// the rendered output.
    pub fn count_distinct_render_hashes(&self, block_cid: &str) -> Result<i64> {
        let conn = self.conn.lock().expect("poisoned");
        let count: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT render_hash) FROM receipts
             WHERE block_cid = ? AND render_hash IS NOT NULL",
            [block_cid],
            |r| r.get(0),
        )?;
        Ok(count)
    }

    // --- channels ---

    /// Insert or update a channel row. Deliberately does NOT touch
    /// `archived_at`: re-applying a channel-create block (federation replay,
    /// restart catch-up) must never resurrect a channel an owner archived.
    /// Nor the terms (`suite`, `sequencer_did`, `co_owners`): they are fixed
    /// for the channel's life (JEP-0005 rule 6).
    pub fn upsert_channel(&self, c: &StoredChannel) -> Result<()> {
        upsert_channel_on(&self.conn.lock().expect("poisoned"), c)
    }

    /// Look up a live channel. Archived channels read as absent so ops that
    /// mutate an active channel (member-add, channel-promote) fail loudly
    /// instead of silently editing a retired one.
    ///
    /// A slug names a channel only among those this server sequences: a
    /// carried channel with the same slug is reached by its id.
    pub fn get_channel_by_slug(&self, slug: &str) -> Result<Option<StoredChannel>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            &format!(
                "SELECT {CHANNEL_COLUMNS} FROM channels
                  WHERE slug = ?1 AND {LOCAL_SEQUENCER} AND archived_at IS NULL"
            ),
            params![slug, self.local_sequencer()],
            row_to_stored_channel,
        )
        .optional()
        .map_err(Into::into)
    }

    /// A live open channel another server orders under `slug`, which a slug
    /// lookup ([`Self::get_channel_by_slug`]) never finds: a slug names a
    /// channel only on the server that orders it (JEP-0005 rule 1), so this
    /// one is reached by its id.
    pub fn carried_channel_by_slug(&self, slug: &str) -> Result<Option<StoredChannel>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            &format!(
                "SELECT {CHANNEL_COLUMNS} FROM channels
                  WHERE slug = ?1 AND NOT {LOCAL_SEQUENCER} AND archived_at IS NULL
                    AND visibility = 'open'
                  ORDER BY rowid LIMIT 1"
            ),
            params![slug, self.local_sequencer()],
            row_to_stored_channel,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Look up a channel whether or not it is archived. Used by the archive
    /// path itself (which must distinguish "no such channel" from "already
    /// archived") and by diagnostics.
    pub fn get_channel_by_slug_including_archived(
        &self,
        slug: &str,
    ) -> Result<Option<StoredChannel>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            &format!(
                "SELECT {CHANNEL_COLUMNS} FROM channels WHERE slug = ?1 AND {LOCAL_SEQUENCER}"
            ),
            params![slug, self.local_sequencer()],
            row_to_stored_channel,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Look up a live channel by its id (the CID of its channel-create
    /// block). Archived channels read as absent, as in
    /// [`Self::get_channel_by_slug`].
    pub fn get_channel_by_id(&self, channel_id: &str) -> Result<Option<StoredChannel>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            &format!("SELECT {CHANNEL_COLUMNS} FROM channels WHERE id = ? AND archived_at IS NULL"),
            [channel_id],
            row_to_stored_channel,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Look up a channel by its id whether or not it is archived.
    pub fn get_channel_by_id_including_archived(
        &self,
        channel_id: &str,
    ) -> Result<Option<StoredChannel>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            &format!("SELECT {CHANNEL_COLUMNS} FROM channels WHERE id = ?"),
            [channel_id],
            row_to_stored_channel,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Resolve a channel reference from a route or frame: the canonical text of
    /// a channel id, or a `#` slug. A slug is a sequencer-local hint, so it
    /// resolves only among the channels this server sequences
    /// ([`Self::get_channel_by_slug`]); only the id names a channel across
    /// sequencers, so a carried channel is reached by its id alone. Anything
    /// else is no channel. Archived channels read as absent.
    pub fn get_channel_by_ref(&self, r: &str) -> Result<Option<StoredChannel>> {
        if jig_core::canonical_cid::is_canonical_text(r) {
            self.get_channel_by_id(r)
        } else if r.starts_with('#') {
            self.get_channel_by_slug(r)
        } else {
            Ok(None)
        }
    }

    /// [`Self::get_channel_by_ref`], whether or not the channel is archived.
    pub fn get_channel_by_ref_including_archived(&self, r: &str) -> Result<Option<StoredChannel>> {
        if jig_core::canonical_cid::is_canonical_text(r) {
            self.get_channel_by_id_including_archived(r)
        } else if r.starts_with('#') {
            self.get_channel_by_slug_including_archived(r)
        } else {
            Ok(None)
        }
    }

    /// List live channels — what `jig channel list` shows.
    pub fn list_channels(&self) -> Result<Vec<StoredChannel>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(&format!(
            "SELECT {CHANNEL_COLUMNS} FROM channels WHERE archived_at IS NULL ORDER BY slug"
        ))?;
        let rows = stmt
            .query_map([], row_to_stored_channel)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// List every channel row, archived ones included. For operator
    /// diagnostics — an archived channel is retired, not erased.
    pub fn list_channels_including_archived(&self) -> Result<Vec<StoredChannel>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(&format!(
            "SELECT {CHANNEL_COLUMNS} FROM channels ORDER BY slug"
        ))?;
        let rows = stmt
            .query_map([], row_to_stored_channel)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Soft-delete a channel: mark it archived so it drops out of
    /// [`list_channels`] and [`get_channel_by_slug`].
    ///
    /// Returns `false` when nothing changed — the slug is unknown, or the
    /// channel was already archived — so callers can report that instead of
    /// claiming a delete that did not happen. Already-archived rows keep their
    /// original timestamp (`archived_at IS NULL` guard), which makes this the
    /// audit record of when the channel was actually retired.
    ///
    /// [`list_channels`]: SqliteStore::list_channels
    /// [`get_channel_by_slug`]: SqliteStore::get_channel_by_slug
    pub fn archive_channel(&self, slug: &str, archived_at: i64) -> Result<bool> {
        match self.get_channel_by_slug_including_archived(slug)? {
            Some(channel) => self.archive_channel_by_id(&channel.id, archived_at),
            None => Ok(false),
        }
    }

    /// [`Self::archive_channel`] for the channel with this id.
    pub fn archive_channel_by_id(&self, channel_id: &str, archived_at: i64) -> Result<bool> {
        archive_channel_by_id_on(
            &self.conn.lock().expect("poisoned"),
            channel_id,
            archived_at,
        )
    }

    /// Move channel `from` to slug `to`, and archive it there, in one
    /// transaction: its blocks, records, members and MLS group, keyed by its
    /// id, go with it, and nothing is deleted. For a channel that holds a slug the server
    /// has since reserved. Fails, changing nothing, if `to` is taken.
    pub fn quarantine_channel(&self, from: &str, to: &str, archived_at: i64) -> Result<()> {
        let conn = self.conn.lock().expect("poisoned");
        let tx = conn.unchecked_transaction()?;
        let taken: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM channels WHERE slug = ?1)",
            [to],
            |r| r.get(0),
        )?;
        if taken {
            return Err(PersistError::Corrupt(format!(
                "cannot move {from} to {to}: {to} exists"
            )));
        }
        // Blocks, records, members and MLS groups are keyed by the channel's
        // id, so they follow the row.
        tx.execute(
            "UPDATE channels SET slug = ?2 WHERE slug = ?1",
            params![from, to],
        )?;
        tx.execute(
            "UPDATE channels SET archived_at = ?2 WHERE slug = ?1 AND archived_at IS NULL",
            params![to, archived_at],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// When a channel was archived, or `None` if it is live or unknown.
    pub fn channel_archived_at(&self, slug: &str) -> Result<Option<i64>> {
        match self.get_channel_by_slug_including_archived(slug)? {
            Some(channel) => self.channel_archived_at_by_id(&channel.id),
            None => Ok(None),
        }
    }

    /// [`Self::channel_archived_at`] for the channel with this id.
    pub fn channel_archived_at_by_id(&self, channel_id: &str) -> Result<Option<i64>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            "SELECT archived_at FROM channels WHERE id = ?",
            [channel_id],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()
        .map(Option::flatten)
        .map_err(Into::into)
    }

    // --- memberships ---

    pub fn upsert_membership(&self, m: &StoredMembership) -> Result<()> {
        upsert_membership_on(&self.conn.lock().expect("poisoned"), m)
    }

    /// Whether `member_did` is a member of the channel with this slug.
    ///
    /// Resolves the slug to the channel's **id (its CID)** first, because
    /// memberships are keyed by CID and not by slug. Passing a slug straight to
    /// the memberships table compiles, matches nothing, and silently denies
    /// every real member — see the CID-keying regression at `ingest.rs:1076`.
    ///
    /// An archived or unknown channel yields `false`: `get_channel_by_slug`
    /// excludes archived rows, so nobody is a member of a channel that is no
    /// longer live. Failing closed is the right direction for an authorization
    /// input.
    pub fn is_member(&self, slug: &str, member_did: &str) -> Result<bool> {
        // `get_channel_by_slug` takes and releases the lock before returning, so
        // acquiring it in `is_member_by_id` is safe. Do NOT inline its body here
        // while holding the guard: `Mutex` is not reentrant and it would
        // deadlock.
        let Some(channel) = self.get_channel_by_slug(slug)? else {
            return Ok(false);
        };
        self.is_member_by_id(&channel.id, member_did)
    }

    /// Whether `member_did` is a member of the channel with this id. An
    /// archived or unknown channel yields `false`, as in [`Self::is_member`].
    pub fn is_member_by_id(&self, channel_id: &str, member_did: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("poisoned");
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM memberships m
                   JOIN channels c ON c.id = m.channel_id AND c.archived_at IS NULL
                  WHERE m.channel_id = ? AND m.member_did = ? LIMIT 1",
                [channel_id, member_did],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// `member_did`'s membership of the channel with this id: `None` when it
    /// is not a member, or the channel is archived or unknown, as in
    /// [`Self::is_member_by_id`].
    pub fn get_membership_by_id(
        &self,
        channel_id: &str,
        member_did: &str,
    ) -> Result<Option<StoredMembership>> {
        let conn = self.conn.lock().expect("poisoned");
        Ok(conn
            .query_row(
                "SELECT m.channel_id, m.member_did, m.role, m.joined_at, m.source_block_cid
                   FROM memberships m
                   JOIN channels c ON c.id = m.channel_id AND c.archived_at IS NULL
                  WHERE m.channel_id = ? AND m.member_did = ?",
                [channel_id, member_did],
                |r| {
                    Ok(StoredMembership {
                        channel_id: r.get(0)?,
                        member_did: r.get(1)?,
                        role: r.get(2)?,
                        joined_at: r.get(3)?,
                        source_block_cid: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn list_members(&self, channel_id: &str) -> Result<Vec<StoredMembership>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(
            "SELECT channel_id, member_did, role, joined_at, source_block_cid
             FROM memberships WHERE channel_id = ? ORDER BY joined_at ASC",
        )?;
        let rows = stmt
            .query_map([channel_id], |r| {
                Ok(StoredMembership {
                    channel_id: r.get(0)?,
                    member_did: r.get(1)?,
                    role: r.get(2)?,
                    joined_at: r.get(3)?,
                    source_block_cid: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The server that relayed each sender's latest block in `channel_id`
    /// (`federated_from`), by sender DID: `None` for one that wrote here
    /// directly. A hint at where a member's client is, no more: a member who
    /// only reads, or writes from two servers, is not told apart.
    pub fn last_relay_by_sender(
        &self,
        channel_id: &str,
    ) -> Result<std::collections::HashMap<String, Option<String>>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(
            // One pass over the channel's blocks: each sender's latest row,
            // then its relay. A subquery per block would be quadratic.
            "SELECT sender_did, federated_from FROM blocks
              WHERE rowid IN (SELECT MAX(rowid) FROM blocks
                               WHERE channel_id = ?1 GROUP BY sender_did)",
        )?;
        let rows = stmt
            .query_map([channel_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Remove `member_did` from the channel at `slug`. Returns whether a row
    /// was removed.
    ///
    /// The primitive a `member-remove` block will need. There is no such
    /// block kind yet, so today this is reached only by operators and tests —
    /// but the delivery-time authorization check exists precisely so that
    /// when a membership goes away, delivery stops with it.
    pub fn remove_membership(&self, slug: &str, member_did: &str) -> Result<bool> {
        // Same lock discipline as `is_member`: resolve the slug first, then
        // take the connection.
        let Some(channel) = self.get_channel_by_slug(slug)? else {
            return Ok(false);
        };
        self.remove_membership_by_id(&channel.id, member_did)
    }

    /// [`Self::remove_membership`] for the channel with this id. Like the
    /// slug form, it touches only a live channel.
    pub fn remove_membership_by_id(&self, channel_id: &str, member_did: &str) -> Result<bool> {
        remove_membership_by_id_on(&self.conn.lock().expect("poisoned"), channel_id, member_did)
    }

    // --- MLS delivery service ---

    /// Record an encrypted channel's epoch-0 public state under
    /// `g.channel_id`. Replaces any row for that channel: a channel-create
    /// that failed after this write leaves a row the retry must be able to
    /// overwrite.
    pub fn put_mls_group(&self, g: &StoredMlsGroup) -> Result<()> {
        self.conn.lock().expect("poisoned").execute(
            "INSERT OR REPLACE INTO mls_groups (channel_id, group_id, state, epoch, group_info)
             VALUES (?,?,?,?,?)",
            params![
                g.channel_id,
                g.group_id,
                g.state,
                g.epoch as i64,
                g.group_info
            ],
        )?;
        Ok(())
    }

    /// The MLS group of the channel with this slug, archived or not.
    pub fn get_mls_group(&self, slug: &str) -> Result<Option<StoredMlsGroup>> {
        match self.get_channel_by_slug_including_archived(slug)? {
            Some(channel) => self.get_mls_group_by_id(&channel.id),
            None => Ok(None),
        }
    }

    /// The MLS group of the channel with this id.
    pub fn get_mls_group_by_id(&self, channel_id: &str) -> Result<Option<StoredMlsGroup>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            "SELECT channel_id, group_id, state, epoch, group_info
               FROM mls_groups WHERE channel_id = ?",
            [channel_id],
            row_to_stored_mls_group,
        )
        .optional()
        .map_err(Into::into)
    }

    /// [`Self::land_mls_commit_by_id`] for the channel with this slug,
    /// archived or not. A slug that names no channel lands nothing and
    /// returns `None`, as a lost race does.
    #[allow(clippy::too_many_arguments)]
    pub fn land_mls_commit(
        &self,
        slug: &str,
        from_epoch: u64,
        state: &[u8],
        to_epoch: u64,
        group_info: Option<&[u8]>,
        membership: &MembershipChange,
        block: &StoredBlock,
        receipt: &StoredReceipt,
        signer: Option<&RecordSigner<'_>>,
    ) -> Result<Option<Option<IngestRecord>>> {
        let Some(channel) = self.get_channel_by_slug_including_archived(slug)? else {
            return Ok(None);
        };
        self.land_mls_commit_by_id(
            &channel.id,
            from_epoch,
            state,
            to_epoch,
            group_info,
            membership,
            block,
            receipt,
            signer,
        )
    }

    /// Land a commit-carrying block on an encrypted channel: advance the
    /// group from `from_epoch`, apply the membership change, and store the
    /// block and its receipt — all in one transaction, or none of it.
    ///
    /// One transaction because clients learn of a commit only from the stored
    /// block. A group advanced without its block (a write failing in between)
    /// is at an epoch no member can reach, and every later commit is refused
    /// as stale; a block stored without the advance is a commit members apply
    /// and the server never did. Either wedges the channel for good.
    ///
    /// With `signer`, the block also gets the next record of the channel's
    /// chain in the same transaction.
    ///
    /// Returns `None` — with nothing written — when another commit moved the
    /// group off `from_epoch` first, else the record written, if any. The
    /// compare-and-swap is keyed by the channel's id, the CID of its
    /// channel-create block.
    #[allow(clippy::too_many_arguments)]
    pub fn land_mls_commit_by_id(
        &self,
        channel_id: &str,
        from_epoch: u64,
        state: &[u8],
        to_epoch: u64,
        group_info: Option<&[u8]>,
        membership: &MembershipChange,
        block: &StoredBlock,
        receipt: &StoredReceipt,
        signer: Option<&RecordSigner<'_>>,
    ) -> Result<Option<Option<IngestRecord>>> {
        Ok(
            match self.land_mls_commit_guarded(
                channel_id, from_epoch, state, to_epoch, group_info, membership, block, receipt,
                signer, None,
            )? {
                Landing::Landed(record) => Some(record),
                Landing::LostRace | Landing::Unauthorized | Landing::Declined => None,
            },
        )
    }

    /// [`Self::land_mls_commit_by_id`], and with `guard`, only if the
    /// guarded right still holds at the block's position, checked in the
    /// same transaction as the epoch compare-and-swap and the record (see
    /// [`Self::insert_block_sequenced_guarded`]). A block landed without a
    /// record is checked against every role block stored so far.
    #[allow(clippy::too_many_arguments)]
    pub fn land_mls_commit_guarded(
        &self,
        channel_id: &str,
        from_epoch: u64,
        state: &[u8],
        to_epoch: u64,
        group_info: Option<&[u8]>,
        membership: &MembershipChange,
        block: &StoredBlock,
        receipt: &StoredReceipt,
        signer: Option<&RecordSigner<'_>>,
        guard: Option<&RightGuard<'_>>,
    ) -> Result<Landing> {
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        if declined_on(&tx, block, membership)? {
            return Ok(Landing::Declined);
        }
        if let Some(signer) = signer {
            refuse_if_moved_away_on(&tx, signer)?;
        }
        // `group_info` replaces the stored one even when `None`: a group info
        // describes one epoch, and serving the previous epoch's under the new
        // one would send every external joiner into a stale commit.
        let advanced = tx.execute(
            "UPDATE mls_groups SET state = ?3, epoch = ?4, group_info = ?5
              WHERE channel_id = ?1 AND epoch = ?2",
            params![
                channel_id,
                from_epoch as i64,
                state,
                to_epoch as i64,
                group_info
            ],
        )?;
        if advanced == 0 {
            return Ok(Landing::LostRace);
        }
        apply_membership_on(&tx, membership)?;
        insert_block_on(&tx, block)?;
        insert_receipt_on(&tx, receipt)?;
        let record = signer
            .map(|signer| sequence_on(&tx, &block.cid, signer))
            .transpose()?;
        if let Some(guard) = guard {
            let at = record.as_ref().map_or(crate::roles::NEXT, |r| r.seq);
            if !guard_holds_on(&tx, guard, at)? {
                // Dropping `tx` rolls back the advance, the membership
                // change, the block and its record.
                return Ok(Landing::Unauthorized);
            }
        }
        tx.commit()?;
        Ok(Landing::Landed(record))
    }

    /// Store a validated key package. Returns `false` if this package (by
    /// reference) was ever stored before, consumed or not.
    pub fn insert_key_package(
        &self,
        reference: &[u8],
        did: &str,
        package: &[u8],
        last_resort: bool,
        published_at: i64,
    ) -> Result<bool> {
        let inserted = self.conn.lock().expect("poisoned").execute(
            "INSERT OR IGNORE INTO mls_key_packages
                (reference, did, package, last_resort, published_at)
             VALUES (?,?,?,?,?)",
            params![reference, did, package, last_resort, published_at],
        )?;
        Ok(inserted > 0)
    }

    /// After `did` withdrew custody here: mark every custody release of its
    /// packages retired, so none is answered again as a repeat. Its owner
    /// deletes those packages' keys (JEP-0017 rule 32). The rows stay in the
    /// log, and still count against the limits.
    pub fn retire_custody_releases(&self, did: &str) -> Result<usize> {
        let changed = self.conn.lock().expect("poisoned").execute(
            "UPDATE kp_releases SET retired = 1
              WHERE did = ?1 AND kind = 'custody' AND retired = 0",
            [did],
        )?;
        Ok(changed)
    }

    /// Store `did`'s new last-resort package and retire any it had: they are
    /// no longer released, and their rows stay, marked `consumed_at`, so
    /// nobody holding one can upload it again to bring it back (JEP-0017
    /// rule 32). Returns whether the package was new.
    pub fn replace_last_resort(
        &self,
        reference: &[u8],
        did: &str,
        package: &[u8],
        now: i64,
    ) -> Result<bool> {
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO mls_key_packages
                (reference, did, package, last_resort, published_at)
             VALUES (?,?,?,1,?)",
            params![reference, did, package, now],
        )? > 0;
        if inserted {
            retire_last_resorts_on(&tx, did, reference, now)?;
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// Keep `envelope`, `did`'s reachability record at `seq`, unless a record
    /// with this `seq` or a higher one is kept already. Returns whether it was
    /// stored. The caller verifies the record.
    ///
    /// In the same transaction: if the record kept now withdraws custody from
    /// `server_did` while `did` has ended local adds here, `did`'s stock has
    /// no use and is deleted (JEP-0017 rule 19).
    pub fn put_reachability(
        &self,
        did: &str,
        seq: u64,
        envelope: &[u8],
        server_did: &str,
        now: i64,
    ) -> Result<bool> {
        self.put_reachability_retiring(did, seq, envelope, server_did, now, false)
    }

    /// [`Self::put_reachability`]; with `withdrawal`, a stored record also
    /// retires `did`'s custody releases ([`Self::retire_custody_releases`])
    /// in the same transaction, so a crash cannot keep the record and leave
    /// the releases repeatable.
    pub fn put_reachability_retiring(
        &self,
        did: &str,
        seq: u64,
        envelope: &[u8],
        server_did: &str,
        now: i64,
        withdrawal: bool,
    ) -> Result<bool> {
        // Big-endian bytes compare as the numbers do, across all of u64.
        let seq = seq.to_be_bytes().to_vec();
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "INSERT INTO reachability_records (did, seq, envelope, stored_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(did) DO UPDATE
                SET seq = excluded.seq, envelope = excluded.envelope,
                    stored_at = excluded.stored_at
              WHERE excluded.seq > reachability_records.seq",
            params![did, seq, envelope, now],
        )?;
        if changed > 0 && withdrawal {
            tx.execute(
                "UPDATE kp_releases SET retired = 1
                  WHERE did = ?1 AND kind = 'custody' AND retired = 0",
                [did],
            )?;
        }
        if stock_ended_on(&tx, did, server_did)? {
            purge_stock_on(&tx, did, now)?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Keep `envelope`, `did`'s local-adds marker at `seq` (JEP-0017 R2),
    /// unless one with this `seq` or a higher one is kept already. Returns the
    /// marker kept afterwards, whichever it is. The caller verifies the
    /// marker.
    ///
    /// In the same transaction, as [`Self::put_reachability`]: once custody
    /// and local adds are both ended here, `did`'s stock is deleted.
    pub fn put_local_adds(
        &self,
        did: &str,
        seq: u64,
        allow: bool,
        envelope: &[u8],
        server_did: &str,
        now: i64,
    ) -> Result<LocalAddsMarker> {
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO local_adds (did, seq, allow, envelope, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(did) DO UPDATE
                SET seq = excluded.seq, allow = excluded.allow,
                    envelope = excluded.envelope, stored_at = excluded.stored_at
              WHERE excluded.seq > local_adds.seq",
            params![did, seq.to_be_bytes().to_vec(), allow, envelope, now],
        )?;
        let kept = local_adds_on(&tx, did)?.expect("a marker was just kept");
        if stock_ended_on(&tx, did, server_did)? {
            purge_stock_on(&tx, did, now)?;
        }
        tx.commit()?;
        Ok(kept)
    }

    /// `did`'s kept local-adds marker, if it sent one.
    pub fn local_adds(&self, did: &str) -> Result<Option<LocalAddsMarker>> {
        local_adds_on(&self.conn.lock().expect("poisoned"), did)
    }

    /// Whether `did` has ended local adds here: its kept marker says
    /// `allow = false`.
    pub fn local_adds_ended(&self, did: &str) -> Result<bool> {
        local_adds_ended_on(&self.conn.lock().expect("poisoned"), did)
    }

    /// Whether `did` has ended both custody and local adds at `server_did`
    /// (JEP-0017 rule 19): its stock is ended here, and nothing of it is
    /// handed out any more.
    pub fn stock_ended(&self, did: &str, server_did: &str) -> Result<bool> {
        stock_ended_on(&self.conn.lock().expect("poisoned"), did, server_did)
    }

    /// Store `did`'s validated packages, `(reference, bytes, last_resort)`,
    /// in one transaction: at most one last-resort package, and ordinary ones
    /// up to `max_stock` unconsumed. Nothing is stored while `did` has ended
    /// both custody and local adds at `server_did` (JEP-0017 rule 19).
    pub fn stock_key_packages(
        &self,
        did: &str,
        packages: &[(Vec<u8>, Vec<u8>, bool)],
        max_stock: u64,
        server_did: &str,
        owner_signed: bool,
        now: i64,
    ) -> Result<Stocked> {
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        if stock_ended_on(&tx, did, server_did)? {
            return Ok(Stocked::NotStockedHere);
        }
        let mut available: i64 = tx.query_row(
            "SELECT COUNT(*) FROM mls_key_packages
              WHERE did = ? AND consumed_at IS NULL AND last_resort = 0",
            [did],
            |r| r.get(0),
        )?;
        let has_last_resort: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM mls_key_packages
                            WHERE did = ? AND last_resort = 1 AND consumed_at IS NULL)",
            [did],
            |r| r.get(0),
        )?;
        let mut accepted = 0;
        let mut last_resort_seen = false;
        for (reference, package, last_resort) in packages {
            // One last-resort package per DID is in use at a time. A new one
            // replaces the old, which its owner rotates out after withdrawing
            // custody (JEP-0017 rule 32); only the DID can sign a new one, and
            // a batch replaces it at most once.
            if *last_resort {
                if last_resort_seen {
                    continue;
                }
                last_resort_seen = true;
                // A package signature is not fresh: anyone released an old
                // last-resort package could upload it to retire a usable one.
                // Only an upload the DID signed replaces the one held.
                if has_last_resort && !owner_signed {
                    continue;
                }
            } else if available as u64 >= max_stock {
                continue;
            }
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO mls_key_packages
                    (reference, did, package, last_resort, published_at)
                 VALUES (?,?,?,?,?)",
                params![reference, did, package, last_resort, now],
            )? > 0;
            if !inserted {
                continue;
            }
            accepted += 1;
            if *last_resort {
                // The rows retired stay, marked consumed, so the package is
                // never released or accepted again.
                if has_last_resort {
                    retire_last_resorts_on(&tx, did, reference, now)?;
                }
            } else {
                available += 1;
            }
        }
        tx.commit()?;
        Ok(Stocked::Accepted(accepted))
    }

    /// `did`'s kept reachability record, as its envelope.
    pub fn reachability(&self, did: &str) -> Result<Option<Vec<u8>>> {
        self.conn
            .lock()
            .expect("poisoned")
            .query_row(
                "SELECT envelope FROM reachability_records WHERE did = ?",
                [did],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Release one of `ask.did`'s key packages to `ask.requester` as a
    /// custodian, in one transaction with its log entry and the limits:
    ///
    /// - the same requester asking again for the same DID and channel within
    ///   `ask.repeat_window` seconds, or resending the same request, gets the
    ///   package it was already given, so a lost answer costs no second
    ///   package;
    /// - otherwise, at `ask.per_did` releases of the DID or `ask.per_requester`
    ///   releases to the requester in the hour before `ask.now`, nothing is
    ///   released;
    /// - otherwise the oldest ordinary package is consumed, or failing that
    ///   the newest last-resort one is handed out and kept.
    pub fn release_key_package(&self, ask: &ReleaseAsk<'_>) -> Result<Release> {
        let mut conn = self.conn.lock().expect("poisoned");
        let tx = conn.transaction()?;
        if let Some(listing) = ask.listing {
            let kept: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT envelope FROM reachability_records WHERE did = ?",
                    [ask.did],
                    |r| r.get(0),
                )
                .optional()?;
            if kept.as_deref() != Some(listing) {
                return Ok(Release::NotListed);
            }
        }
        // JEP-0017 R2, in the same transaction as the release: a marker
        // stored meanwhile wins. Custody for channels other servers sequence,
        // or that this server does not know, is unaffected.
        if local_adds_ended_on(&tx, ask.did)?
            && (ask.kind == ReleaseKind::Local
                || channel_sequenced_here_on(&tx, ask.channel_id, ask.server_did)?)
        {
            return Ok(Release::LocalAddsEnded);
        }
        let earlier: Option<(Vec<u8>, Vec<u8>, bool)> = if ask.repeat {
            tx.query_row(
                // The exact request first: its own answer, even when a later
                // request for the same tuple got another package.
                // A replaced last-resort package is dead (its owner deleted
                // its key): a repeat gets a fresh release instead.
                "SELECT k.package, r.reference, r.last_resort
                   FROM kp_releases r JOIN mls_key_packages k ON k.reference = r.reference
                  WHERE (k.last_resort = 0 OR k.consumed_at IS NULL) AND r.retired = 0
                    AND (r.request_hash = ?5
                         OR (r.did = ?1 AND r.requester = ?2 AND r.channel_id = ?3
                             AND r.released_at > ?4))
                  ORDER BY (r.request_hash = ?5) DESC, r.released_at DESC LIMIT 1",
                params![
                    ask.did,
                    ask.requester,
                    ask.channel_id,
                    ask.now.saturating_sub(ask.repeat_window),
                    ask.request_hash
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
        } else {
            None
        };
        if let Some((package, reference, last_resort)) = earlier {
            // Remember this request's answer too, uncounted, so resending it
            // after the first request has left the window still gets it.
            tx.execute(
                "INSERT OR IGNORE INTO kp_releases
                    (request_hash, did, requester, channel_id, reference, last_resort,
                     request, released_at, counted, kind)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)",
                params![
                    ask.request_hash,
                    ask.did,
                    ask.requester,
                    ask.channel_id,
                    reference,
                    last_resort,
                    ask.request,
                    ask.now,
                    ask.kind.as_str()
                ],
            )?;
            tx.commit()?;
            return Ok(Release::Again {
                package,
                last_resort,
            });
        }
        if !ask.fresh {
            return Ok(Release::NotARepeat);
        }
        // Which package, before the limits: a DID with none here is told so
        // (`Empty`), never `Limited`, so an adder falls back to its
        // custodians instead of waiting out a limit for nothing.
        let ordinary: Option<(Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT reference, package FROM mls_key_packages
                  WHERE did = ? AND consumed_at IS NULL AND last_resort = 0
                  ORDER BY published_at ASC, reference ASC LIMIT 1",
                [ask.did],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (reference, package, last_resort) = match ordinary {
            Some((reference, package)) => (reference, package, false),
            None => {
                let resort: Option<(Vec<u8>, Vec<u8>)> = tx
                    .query_row(
                        "SELECT reference, package FROM mls_key_packages
                          WHERE did = ? AND last_resort = 1 AND consumed_at IS NULL
                          ORDER BY published_at DESC, reference DESC LIMIT 1",
                        [ask.did],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                match resort {
                    Some((reference, package)) => (reference, package, true),
                    None => return Ok(Release::Empty),
                }
            }
        };
        let hour_ago = ask.now - 3600;
        let by_did: i64 = tx.query_row(
            "SELECT COUNT(*) FROM kp_releases
              WHERE did = ?1 AND released_at > ?2 AND counted = 1",
            params![ask.did, hour_ago],
            |r| r.get(0),
        )?;
        if by_did as u64 >= ask.per_did {
            return Ok(Release::Limited(LimitHit::Did));
        }
        let by_requester: i64 = tx.query_row(
            "SELECT COUNT(*) FROM kp_releases
              WHERE requester = ?1 AND released_at > ?2 AND counted = 1",
            params![ask.requester, hour_ago],
            |r| r.get(0),
        )?;
        if by_requester as u64 >= ask.per_requester {
            return Ok(Release::Limited(LimitHit::Requester));
        }
        if !last_resort {
            tx.execute(
                "UPDATE mls_key_packages SET consumed_at = ? WHERE reference = ?",
                params![ask.now, reference],
            )?;
        }
        tx.execute(
            // The same request can be here already only if the package it
            // got was a last-resort one since replaced, or it was retired by
            // a withdrawal (the repeat lookup above skips both): it now
            // names the new one.
            "INSERT INTO kp_releases
                (request_hash, did, requester, channel_id, reference, last_resort,
                 request, released_at, kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(request_hash) DO UPDATE
                SET reference = excluded.reference, last_resort = excluded.last_resort,
                    released_at = excluded.released_at, counted = 1, retired = 0",
            params![
                ask.request_hash,
                ask.did,
                ask.requester,
                ask.channel_id,
                reference,
                last_resort,
                ask.request,
                ask.now,
                ask.kind.as_str()
            ],
        )?;
        tx.commit()?;
        Ok(Release::Released {
            package,
            last_resort,
        })
    }

    /// The custodian's log of `did`'s releases, newest first, at most `limit`.
    pub fn key_package_releases(&self, did: &str, limit: u32) -> Result<Vec<ReleaseLogEntry>> {
        self.key_package_releases_page(did, limit, 0)
    }

    /// [`Self::key_package_releases`], skipping the `offset` newest entries.
    /// A release logged between two pages shifts the next page by one, so a
    /// reader paging through sees an entry twice, never misses one.
    pub fn key_package_releases_page(
        &self,
        did: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<ReleaseLogEntry>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(
            "SELECT requester, channel_id, last_resort, request, released_at, kind, reference,
                    request_hash
               FROM kp_releases WHERE did = ?1 AND counted = 1
              ORDER BY released_at DESC, request_hash ASC LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt
            .query_map(params![did, limit, offset], |r| {
                Ok(ReleaseLogEntry {
                    id: r.get(7)?,
                    reference: r.get(6)?,
                    requester: r.get(0)?,
                    channel_id: r.get(1)?,
                    last_resort: r.get(2)?,
                    request: r.get(3)?,
                    released_at: r.get(4)?,
                    kind: {
                        let raw: String = r.get(5)?;
                        ReleaseKind::parse(&raw).ok_or_else(|| {
                            rusqlite::Error::FromSqlConversionFailure(
                                5,
                                rusqlite::types::Type::Text,
                                format!("unknown release kind `{raw}`").into(),
                            )
                        })?
                    },
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Whether `did` has done this server's admission proof of work.
    pub fn admission_proven(&self, did: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("poisoned");
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM admission_proofs WHERE did = ?)",
            [did],
            |r| r.get(0),
        )?)
    }

    /// When `did` first did this server's admission proof of work, in Unix
    /// seconds on this server's clock; `None` when it has not.
    pub fn admission_proven_at(&self, did: &str) -> Result<Option<i64>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            "SELECT proven_at FROM admission_proofs WHERE did = ?",
            [did],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    /// Record that `did` did `bits` of admission proof of work. A later,
    /// larger proof replaces a smaller one.
    pub fn record_admission_proof(&self, did: &str, bits: u8) -> Result<()> {
        self.conn.lock().expect("poisoned").execute(
            "INSERT INTO admission_proofs (did, bits, proven_at) VALUES (?, ?, ?)
             ON CONFLICT(did) DO UPDATE SET bits = MAX(bits, excluded.bits)",
            params![did, bits, chrono::Utc::now().timestamp()],
        )?;
        Ok(())
    }

    /// How many ordinary (consumable) key packages `did` has left, and whether
    /// it has a last-resort one.
    pub fn key_package_stock(&self, did: &str) -> Result<(u64, bool)> {
        let conn = self.conn.lock().expect("poisoned");
        let ordinary: i64 = conn.query_row(
            "SELECT COUNT(*) FROM mls_key_packages
              WHERE did = ? AND consumed_at IS NULL AND last_resort = 0",
            [did],
            |r| r.get(0),
        )?;
        let last_resort: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM mls_key_packages
                            WHERE did = ? AND last_resort = 1 AND consumed_at IS NULL)",
            [did],
            |r| r.get(0),
        )?;
        Ok((ordinary as u64, last_resort))
    }

    // --- peers ---

    pub fn upsert_peer(&self, p: &StoredPeer) -> Result<()> {
        self.conn.lock().expect("poisoned").execute(
            "INSERT INTO peers (server_url, server_did, last_handshake_cid, status, alias)
             VALUES (?,?,?,?,?)
             ON CONFLICT(server_url) DO UPDATE SET
                server_did = excluded.server_did,
                last_handshake_cid = excluded.last_handshake_cid,
                status = excluded.status,
                alias = excluded.alias",
            params![
                p.server_url,
                p.server_did,
                p.last_handshake_cid,
                p.status,
                p.alias
            ],
        )?;
        Ok(())
    }

    pub fn list_peers(&self) -> Result<Vec<StoredPeer>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(
            "SELECT server_url, server_did, last_handshake_cid, status, alias FROM peers",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(StoredPeer {
                    server_url: r.get(0)?,
                    server_did: r.get(1)?,
                    last_handshake_cid: r.get(2)?,
                    status: r.get(3)?,
                    alias: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // --- alias attestations ---

    /// Insert or replace `a.did`'s binding under `a.alias`'s suffix at
    /// `a.ns_did`. One DID holds at most one name per suffix per nameserver.
    pub fn upsert_alias_attestation(&self, a: &StoredAliasAttestation) -> Result<()> {
        upsert_alias_attestation_on(&self.conn.lock().expect("poisoned"), a)
    }

    /// Move a name from `old_did` to `new.did`: expire `old_did`'s binding
    /// under `new.alias`'s suffix at `new.ns_did` as of `as_of`, and store
    /// `new`, in one transaction. A rotation cut between the two (a crash, or
    /// a shutdown drain that runs out) leaves the old binding or the new one,
    /// never neither.
    pub fn rotate_alias_attestation(
        &self,
        old_did: &str,
        as_of: i64,
        new: &StoredAliasAttestation,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("poisoned");
        let tx = conn.unchecked_transaction()?;
        expire_alias_attestation_on(&tx, old_did, &new.ns_did, &new.alias, as_of)?;
        upsert_alias_attestation_on(&tx, new)?;
        tx.commit()?;
        Ok(())
    }

    pub fn find_alias_attestation(
        &self,
        alias: &str,
        as_of: i64,
    ) -> Result<Option<StoredAliasAttestation>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            "SELECT did, alias, ns_did, valid_from, valid_until, attestation_bytes
             FROM alias_attestations
             WHERE alias = ? AND valid_from <= ? AND valid_until > ?
             ORDER BY valid_from DESC LIMIT 1",
            params![alias, as_of, as_of],
            row_to_stored_alias_attestation,
        )
        .optional()
        .map_err(Into::into)
    }

    /// The alias `did` holds under `suffix` at `ns_did` with a binding valid at
    /// `as_of`, if any. `suffix` is matched case-insensitively, like the key.
    pub fn alias_held_by(
        &self,
        did: &str,
        ns_did: &str,
        suffix: &str,
        as_of: i64,
    ) -> Result<Option<String>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            "SELECT alias FROM alias_attestations
             WHERE did = ? AND ns_did = ? AND suffix = ? AND valid_from <= ? AND valid_until > ?",
            params![did, ns_did, suffix.to_ascii_lowercase(), as_of, as_of],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    /// Immediately expire `did`'s binding under `alias`'s suffix at `ns_did`
    /// by setting valid_until = as_of. Called during key rotation so the
    /// old-DID row no longer appears as a current binding for its alias; the
    /// same DID's names under other suffixes are untouched.
    pub fn expire_alias_attestation(
        &self,
        did: &str,
        ns_did: &str,
        alias: &str,
        as_of: i64,
    ) -> Result<()> {
        expire_alias_attestation_on(
            &self.conn.lock().expect("poisoned"),
            did,
            ns_did,
            alias,
            as_of,
        )
    }

    /// Lowercase `alias` on the rows `is_legacy` selects by their
    /// `attestation_bytes`, in one transaction. Returns how many rows changed.
    ///
    /// This store does not know any nameserver's formats: the caller decides
    /// which rows are safe to rewrite, namely those it re-signs from their
    /// columns on read. A row's key cannot change, since `suffix` is already
    /// stored lowercase. Fails, changing nothing, when a lowercased alias
    /// would then be held by two different DIDs at the same `ns_did` with
    /// bindings valid at `as_of`. Only the aliases this call rewrote are
    /// checked, so an unrelated existing conflict does not block it.
    pub fn normalize_alias_case(
        &self,
        is_legacy: impl Fn(&[u8]) -> bool,
        as_of: i64,
    ) -> Result<usize> {
        let conn = self.conn.lock().expect("poisoned");
        let tx = conn.unchecked_transaction()?;
        let rows = tx
            .prepare(
                "SELECT did, alias, ns_did, valid_from, valid_until, attestation_bytes
                 FROM alias_attestations",
            )?
            .query_map([], row_to_stored_alias_attestation)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut rewritten = Vec::new();
        for a in rows {
            let lower = a.alias.to_ascii_lowercase();
            if lower == a.alias || !is_legacy(&a.attestation_bytes) {
                continue;
            }
            tx.execute(
                "UPDATE alias_attestations SET alias = ?
                 WHERE did = ? AND ns_did = ? AND suffix = ?",
                params![lower, a.did, a.ns_did, alias_suffix_of(&a.alias)],
            )?;
            rewritten.push((a.ns_did, lower));
        }
        for (ns_did, alias) in &rewritten {
            let holders: i64 = tx.query_row(
                "SELECT COUNT(DISTINCT did) FROM alias_attestations
                 WHERE ns_did = ?1 AND alias = ?2 AND valid_from <= ?3 AND valid_until > ?3",
                params![ns_did, alias, as_of],
                |r| r.get(0),
            )?;
            if holders > 1 {
                return Err(PersistError::AliasCaseClash(alias.clone()));
            }
        }
        tx.commit()?;
        Ok(rewritten.len())
    }

    /// List all currently-valid attestations (valid_from <= as_of < valid_until).
    /// Used by the debug-gated /v1/handles enumeration.
    pub fn list_alias_attestations(&self, as_of: i64) -> Result<Vec<StoredAliasAttestation>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(
            "SELECT did, alias, ns_did, valid_from, valid_until, attestation_bytes
             FROM alias_attestations
             WHERE valid_from <= ? AND valid_until > ?
             ORDER BY alias ASC",
        )?;
        let rows = stmt
            .query_map(
                rusqlite::params![as_of, as_of],
                row_to_stored_alias_attestation,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // --- TOFU keys ---

    /// Returns the existing locked DID if present, else None.
    pub fn get_tofu_key(&self, nickname: &str) -> Result<Option<StoredTofuKey>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            "SELECT local_nickname, did, first_seen_at, locked FROM tofu_keys WHERE local_nickname = ?",
            [nickname],
            |r| {
                Ok(StoredTofuKey {
                    local_nickname: r.get(0)?,
                    did: r.get(1)?,
                    first_seen_at: r.get(2)?,
                    locked: r.get::<_, i64>(3)? != 0,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn insert_tofu_key(&self, t: &StoredTofuKey) -> Result<()> {
        self.conn.lock().expect("poisoned").execute(
            "INSERT INTO tofu_keys (local_nickname, did, first_seen_at, locked) VALUES (?,?,?,?)",
            params![t.local_nickname, t.did, t.first_seen_at, t.locked as i64],
        )?;
        Ok(())
    }

    // --- name evidence ---

    /// Keep an attestation as evidence. Recording the same bytes again keeps
    /// the first `first_seen`.
    pub fn record_name_evidence(&self, e: &StoredNameEvidence) -> Result<()> {
        self.conn.lock().expect("poisoned").execute(
            "INSERT OR IGNORE INTO name_evidence (name, root_id, attestation_bytes, first_seen)
             VALUES (?,?,?,?)",
            params![e.name, e.root_id, e.attestation_bytes, e.first_seen],
        )?;
        Ok(())
    }

    pub fn list_name_evidence(&self, name: &str) -> Result<Vec<StoredNameEvidence>> {
        let conn = self.conn.lock().expect("poisoned");
        let mut stmt = conn.prepare(
            "SELECT name, root_id, attestation_bytes, first_seen FROM name_evidence
             WHERE name = ? ORDER BY first_seen, attestation_bytes",
        )?;
        let rows = stmt
            .query_map([name], |r| {
                Ok(StoredNameEvidence {
                    name: r.get(0)?,
                    root_id: r.get(1)?,
                    attestation_bytes: r.get(2)?,
                    first_seen: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // --- subscription cursors ---

    pub fn upsert_cursor(&self, c: &StoredCursor) -> Result<()> {
        self.conn.lock().expect("poisoned").execute(
            "INSERT INTO subscription_cursors (peer_server_url, origin_did, last_hlc_wall_ms, last_hlc_logical)
             VALUES (?,?,?,?)
             ON CONFLICT(peer_server_url, origin_did) DO UPDATE SET
                last_hlc_wall_ms = excluded.last_hlc_wall_ms,
                last_hlc_logical = excluded.last_hlc_logical",
            params![
                c.peer_server_url,
                c.origin_did,
                c.last_hlc_wall_ms,
                c.last_hlc_logical
            ],
        )?;
        Ok(())
    }

    pub fn get_cursor(
        &self,
        peer_server_url: &str,
        origin_did: &str,
    ) -> Result<Option<StoredCursor>> {
        let conn = self.conn.lock().expect("poisoned");
        conn.query_row(
            "SELECT peer_server_url, origin_did, last_hlc_wall_ms, last_hlc_logical
             FROM subscription_cursors
             WHERE peer_server_url = ? AND origin_did = ?",
            [peer_server_url, origin_did],
            |r| {
                Ok(StoredCursor {
                    peer_server_url: r.get(0)?,
                    origin_did: r.get(1)?,
                    last_hlc_wall_ms: r.get(2)?,
                    last_hlc_logical: r.get(3)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    // --- bridge KV (namespaced, per-bridge-scoped, optional TTL) ---

    pub fn bridge_kv_put(
        &self,
        bridge: &str,
        ns: &str,
        key: &str,
        value: &[u8],
        expires_at: Option<i64>,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
        conn.execute(
            "INSERT INTO bridge_kv (bridge_name, ns, key, value, expires_at) VALUES (?,?,?,?,?)
             ON CONFLICT(bridge_name, ns, key) DO UPDATE SET value=excluded.value, expires_at=excluded.expires_at",
            rusqlite::params![bridge, ns, key, value, expires_at],
        )?;
        Ok(())
    }

    pub fn bridge_kv_get(
        &self,
        bridge: &str,
        ns: &str,
        key: &str,
        now: i64,
    ) -> Result<Option<Vec<u8>>> {
        let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
        let row = conn
            .query_row(
                "SELECT value, expires_at FROM bridge_kv WHERE bridge_name=? AND ns=? AND key=?",
                rusqlite::params![bridge, ns, key],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .optional()?;
        Ok(match row {
            Some((_, Some(exp))) if exp <= now => None, // expired
            Some((v, _)) => Some(v),
            None => None,
        })
    }

    pub fn bridge_kv_delete(&self, bridge: &str, ns: &str, key: &str) -> Result<()> {
        let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
        conn.execute(
            "DELETE FROM bridge_kv WHERE bridge_name=? AND ns=? AND key=?",
            rusqlite::params![bridge, ns, key],
        )?;
        Ok(())
    }

    pub fn bridge_kv_sweep(&self, bridge: &str, ns: &str, now: i64) -> Result<u64> {
        let conn = self.conn.lock().expect("SqliteStore mutex poisoned");
        let n = conn.execute(
            "DELETE FROM bridge_kv WHERE bridge_name=? AND ns=? AND expires_at IS NOT NULL AND expires_at <= ?",
            rusqlite::params![bridge, ns, now],
        )?;
        Ok(n as u64)
    }
}

/// [`SqliteStore::upsert_channel`] on `conn`, inside a caller's transaction.
pub(crate) fn upsert_channel_on(conn: &Connection, c: &StoredChannel) -> Result<()> {
    conn.execute(
        "INSERT INTO channels
             (id, slug, visibility, created_at, owner_did, suite, sequencer_did, co_owners,
              tier, join_role, join_servers, history, from_dm, successor_of)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT(id) DO UPDATE SET
            slug = excluded.slug,
            visibility = excluded.visibility,
            owner_did = excluded.owner_did",
        params![
            c.id,
            c.slug,
            c.visibility,
            c.created_at,
            c.owner_did,
            c.suite,
            c.sequencer_did,
            serde_json::to_string(&c.co_owners)
                .map_err(|e| PersistError::Corrupt(format!("co_owners: {e}")))?,
            c.tiering.tier.as_str(),
            c.tiering.join.map(JoinRole::as_str),
            c.tiering.join_servers.map(JoinServers::as_str),
            c.tiering.history.as_str(),
            c.tiering.from_dm,
            c.tiering.successor_of,
        ],
    )?;
    Ok(())
}

/// [`SqliteStore::remove_membership_by_id`] on `conn`.
/// Move `old`'s membership of `channel_id` to `new` (JEP-0005 rule 7b): the
/// row keeps its role, join time and the block that made it. A DID that is
/// not a member moves nothing. Returns whether a row moved.
pub(crate) fn move_membership_on(
    conn: &Connection,
    channel_id: &str,
    old: &str,
    new: &str,
) -> Result<bool> {
    let moved = conn.execute(
        "UPDATE memberships SET member_did = ?3
          WHERE channel_id = ?1 AND member_did = ?2
            AND NOT EXISTS (SELECT 1 FROM memberships
                             WHERE channel_id = ?1 AND member_did = ?3)",
        [channel_id, old, new],
    )?;
    Ok(moved > 0)
}

pub(crate) fn remove_membership_by_id_on(
    conn: &Connection,
    channel_id: &str,
    member_did: &str,
) -> Result<bool> {
    let removed = conn.execute(
        "DELETE FROM memberships
          WHERE channel_id = ?1 AND member_did = ?2
            AND EXISTS (SELECT 1 FROM channels
                         WHERE id = ?1 AND archived_at IS NULL)",
        [channel_id, member_did],
    )?;
    Ok(removed > 0)
}

/// [`SqliteStore::archive_channel_by_id`] on `conn`.
pub(crate) fn archive_channel_by_id_on(
    conn: &Connection,
    channel_id: &str,
    archived_at: i64,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE channels SET archived_at = ?2 WHERE id = ?1 AND archived_at IS NULL",
        params![channel_id, archived_at],
    )?;
    Ok(changed > 0)
}
/// `did`'s kept local-adds marker, read on `conn` (a transaction's, so the
/// caller's checks see what it will commit against).
fn local_adds_on(conn: &Connection, did: &str) -> Result<Option<LocalAddsMarker>> {
    conn.query_row(
        "SELECT seq, allow, envelope FROM local_adds WHERE did = ?",
        [did],
        |r| {
            let seq: Vec<u8> = r.get(0)?;
            Ok((seq, r.get::<_, bool>(1)?, r.get::<_, Vec<u8>>(2)?))
        },
    )
    .optional()?
    .map(|(seq, allow, envelope)| {
        let seq: [u8; 8] = seq
            .try_into()
            .map_err(|_| PersistError::Corrupt("a local-adds seq is not 8 bytes".into()))?;
        Ok(LocalAddsMarker {
            seq: u64::from_be_bytes(seq),
            allow,
            envelope,
        })
    })
    .transpose()
}

/// Whether `did`'s kept marker ends local adds here (JEP-0017 R2).
pub(crate) fn local_adds_ended_on(conn: &Connection, did: &str) -> Result<bool> {
    Ok(local_adds_on(conn, did)?.is_some_and(|m| !m.allow))
}

/// Whether `did`'s kept reachability record withdraws custody from
/// `server_did` (JEP-0005 rule 21a): one is kept and it does not list this
/// server. A record that does not parse was verified when kept, so this
/// does not happen; it is read as not withdrawing.
fn custody_withdrawn_on(conn: &Connection, did: &str, server_did: &str) -> Result<bool> {
    let kept: Option<Vec<u8>> = conn
        .query_row(
            "SELECT envelope FROM reachability_records WHERE did = ?",
            [did],
            |r| r.get(0),
        )
        .optional()?;
    let Some(envelope) = kept else {
        return Ok(false);
    };
    let ours = crate::effect::canonical_did_string(server_did);
    Ok(
        jig_core::naming::ReachabilityRecord::from_envelope(&envelope).is_ok_and(|record| {
            !record
                .servers
                .iter()
                .any(|(server, _)| crate::effect::canonical_did_string(server) == ours)
        }),
    )
}

/// Whether `did` has ended both custody and local adds at `server_did`, so
/// its stock there has no use (JEP-0017 rule 19).
fn stock_ended_on(conn: &Connection, did: &str, server_did: &str) -> Result<bool> {
    Ok(local_adds_ended_on(conn, did)? && custody_withdrawn_on(conn, did, server_did)?)
}

/// Retire every last-resort package of `did` in use but `reference`: never
/// released or accepted again, its row kept, marked consumed (JEP-0017
/// rule 32).
fn retire_last_resorts_on(conn: &Connection, did: &str, reference: &[u8], now: i64) -> Result<()> {
    conn.execute(
        "UPDATE mls_key_packages SET consumed_at = ?
          WHERE did = ? AND last_resort = 1 AND consumed_at IS NULL
            AND reference != ?",
        params![now, did, reference],
    )?;
    Ok(())
}

/// End `did`'s stock (JEP-0017 rule 19): delete its ordinary packages never
/// released, which nobody else holds, and retire its last-resort one in use.
/// Rows of released or retired packages stay, marked consumed, so their
/// references cannot be stored again: whoever was released one could
/// otherwise upload it once uploads resume, and the server would hand out a
/// package whose key its owner deleted.
fn purge_stock_on(conn: &Connection, did: &str, now: i64) -> Result<usize> {
    let deleted = conn.execute(
        "DELETE FROM mls_key_packages
          WHERE did = ? AND consumed_at IS NULL AND last_resort = 0",
        [did],
    )?;
    let retired = conn.execute(
        "UPDATE mls_key_packages SET consumed_at = ?
          WHERE did = ? AND consumed_at IS NULL AND last_resort = 1",
        params![now, did],
    )?;
    Ok(deleted + retired)
}

/// Whether the channel `channel_id` names is one this server sequences: a
/// channel it holds whose sequencer is `server_did`, or names none (a
/// channel from before sequencers were recorded is this server's own). A
/// channel it does not hold is not.
fn channel_sequenced_here_on(
    conn: &Connection,
    channel_id: &str,
    server_did: &str,
) -> Result<bool> {
    let sequencer: Option<String> = conn
        .query_row(
            "SELECT sequencer_did FROM channels WHERE id = ?",
            [channel_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(sequencer.is_some_and(|s| {
        s.is_empty()
            || crate::effect::canonical_did_string(&s)
                == crate::effect::canonical_did_string(server_did)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_block(cid: &str, channel: Option<&str>) -> StoredBlock {
        StoredBlock {
            cid: cid.to_string(),
            channel_id: channel.map(String::from),
            block_kind: "text-render".to_string(),
            sender_did: "did:jig:zSender".to_string(),
            sender_sig: vec![0u8; 64],
            bundle_bytes: b"{\"test\":true}".to_vec(),
            is_synthetic: false,
            hlc_wall_ms: 1747680000000,
            hlc_logical: 0,
            hlc_origin: "did:jig:zOrigin".to_string(),
            posted_at: 1747680001,
            origin_server: "ws://127.0.0.1:7117".to_string(),
            federated_from: None,
        }
    }

    fn test_signer(key: &ed25519_dalek::SigningKey, wall: u64) -> RecordSigner<'_> {
        RecordSigner {
            channel_id: c("bafy_create"),
            key,
            ingest_wall_ms: wall,
            ingest_logical: 0,
        }
    }

    /// A real CIDv1 standing for `label`: records sign only CIDs.
    fn c(label: &str) -> String {
        crate::ingest_record::label_cid(label)
    }

    /// A block of the `#seq` channel, keyed by its id `bafy_create`.
    fn at_hlc(cid: &str, wall: u64) -> StoredBlock {
        StoredBlock {
            hlc_wall_ms: wall,
            ..sample_block(cid, Some(&c("bafy_create")))
        }
    }

    /// The channel row `at_hlc` blocks belong to.
    fn seq_channel() -> StoredChannel {
        StoredChannel {
            id: c("bafy_create"),
            slug: "#seq".to_string(),
            visibility: "open".to_string(),
            created_at: 0,
            owner_did: "did:jig:zOwner".to_string(),
            suite: "none".to_string(),
            sequencer_did: String::new(),
            co_owners: Vec::new(),
            tiering: ChannelTiering::current("open", "none"),
        }
    }

    /// A sequenced channel's chain starts at 0, links each record to the
    /// last, and orders history by `seq` whatever the authors' clocks say.
    #[test]
    fn a_sequenced_channel_is_ordered_by_its_chain() {
        let store = SqliteStore::open_in_memory().unwrap();
        store.upsert_channel(&seq_channel()).unwrap();
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let did =
            jig_core::Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string();
        // Each author claims an earlier time than the last.
        let order = [c("bafy_create"), c("bafy_b"), c("bafy_c"), c("bafy_d")];
        let mut records = Vec::new();
        for (i, cid) in order.iter().enumerate() {
            let block = at_hlc(cid, 1_000 - i as u64 * 10);
            records.push(
                store
                    .insert_block_sequenced(&block, &test_signer(&key, 5_000 + i as u64))
                    .unwrap(),
            );
        }
        assert!(records[0].is_genesis());
        for pair in records.windows(2) {
            assert!(pair[1].follows(&pair[0]));
        }
        for record in &records {
            record.verify(&did).unwrap();
        }
        assert_eq!(
            store.get_ingest_record(&order[2]).unwrap().as_ref(),
            Some(&records[2])
        );

        let history = block_cids(store.list_blocks_by_channel("#seq", 50, None).unwrap());
        assert_eq!(history, order.to_vec(), "history follows seq, not hlc_ts");
        let newest_two = block_cids(store.list_blocks_by_channel("#seq", 2, None).unwrap());
        assert_eq!(newest_two, order[2..].to_vec());
        let older = block_cids(
            store
                .list_blocks_before("#seq", 2, &order[2])
                .unwrap()
                .unwrap(),
        );
        assert_eq!(older, order[..2].to_vec(), "paging back follows seq too");
        let channel_id = c("bafy_create");
        let after = |cursor: &str, limit| {
            block_cids(
                store
                    .list_blocks_after_by_channel_id(&channel_id, limit, cursor)
                    .unwrap()
                    .unwrap(),
            )
        };
        assert_eq!(after(&order[0], 2), order[1..3].to_vec(), "and forward");
        assert_eq!(after(&order[2], 50), order[3..].to_vec());
        assert_eq!(after(&order[3], 50), Vec::<String>::new(), "the head");

        let from_one = store.list_ingest_records("#seq", 1, 2).unwrap();
        assert_eq!(from_one, records[1..3].to_vec());
        assert_eq!(
            store
                .list_ingest_records_by_id(&c("bafy_create"), 1, 2)
                .unwrap(),
            from_one
        );
    }

    /// A block whose clock was read before another's, but sequenced after
    /// it, still gets a record strictly after the last in clock order: the
    /// order clients hold a chain to (`chain-clock-backwards`).
    #[test]
    fn a_record_signed_with_an_earlier_reading_still_comes_after_the_last() {
        let store = SqliteStore::open_in_memory().unwrap();
        store.upsert_channel(&seq_channel()).unwrap();
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let did =
            jig_core::Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string();
        let reading = |wall, logical| RecordSigner {
            ingest_logical: logical,
            ..test_signer(&key, wall)
        };
        let clock = |r: &IngestRecord| (r.ingest_wall_ms, r.ingest_logical);
        let land = |cid: &str, signer: &RecordSigner<'_>| {
            store
                .insert_block_sequenced(&at_hlc(cid, 1), signer)
                .unwrap()
        };
        let create = land(&c("bafy_create"), &reading(100, 1));
        // Read at logical 0, landing after the one read at logical 1.
        let late = land(&c("bafy_late"), &reading(100, 0));
        assert_eq!(clock(&late), (100, 2));
        // The same reading again, and one from a millisecond before.
        let same = land(&c("bafy_same"), &reading(100, 2));
        assert_eq!(clock(&same), (100, 3));
        let behind = land(&c("bafy_behind"), &reading(99, 7));
        assert_eq!(clock(&behind), (100, 4));
        // A reading ahead of the chain is kept as it is.
        let ahead = land(&c("bafy_ahead"), &reading(101, 0));
        assert_eq!(clock(&ahead), (101, 0));
        let records = [create, late, same, behind, ahead];
        for pair in records.windows(2) {
            assert!(pair[1].follows(&pair[0]));
            assert!(clock(&pair[1]) > clock(&pair[0]), "{:?}", pair);
        }
        for record in &records {
            record.verify(&did).unwrap();
        }
        // The counter spent: the next millisecond.
        assert_eq!(clock_after((5, 0), Some((5, u32::MAX))), (6, 0));
        assert_eq!(clock_after((5, 0), None), (5, 0));
    }

    fn block_cids(blocks: Vec<StoredBlock>) -> Vec<String> {
        blocks.into_iter().map(|b| b.cid).collect()
    }

    /// Blocks stored before records existed get them once, continuing any
    /// chain already there, with the channel-create first.
    #[test]
    fn backfill_sequences_a_store_once() {
        let store = SqliteStore::open_in_memory().unwrap();
        let key = jig_core::crypto::ed25519::generate_signing_key();
        store.upsert_channel(&seq_channel()).unwrap();
        // A post whose author's clock runs before the channel's creation.
        store
            .insert_block(&at_hlc(&c("bafy_early_post"), 10))
            .unwrap();
        store.insert_block(&at_hlc(&c("bafy_create"), 500)).unwrap();
        store
            .insert_block(&at_hlc(&c("bafy_late_post"), 900))
            .unwrap();

        assert_eq!(store.backfill_ingest_records(&key).unwrap(), 3);
        assert_eq!(store.backfill_ingest_records(&key).unwrap(), 0, "only once");
        let chain = store.list_ingest_records("#seq", 0, 50).unwrap();
        let order: Vec<String> = chain.iter().map(|r| r.block_cid.clone()).collect();
        assert_eq!(
            order,
            [c("bafy_create"), c("bafy_early_post"), c("bafy_late_post")]
        );
        assert!(chain[0].is_genesis());
        assert!(chain[1].follows(&chain[0]) && chain[2].follows(&chain[1]));

        // A later block continues the same chain.
        let next = store
            .insert_block_sequenced(&at_hlc(&c("bafy_next"), 1_000), &test_signer(&key, 9_000))
            .unwrap();
        assert!(next.follows(&chain[2]));
    }

    /// A store from before channels were keyed by id — slug-keyed `blocks`,
    /// `mls_groups` and `ingest_records` — that already holds a sequenced
    /// chain keeps that chain byte for byte through the migration and the
    /// boot backfill: same seqs, same record bytes, nothing re-signed. The
    /// chain is then read by channel id.
    #[test]
    fn a_sequenced_chain_survives_the_channel_id_migration_byte_for_byte() {
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let did =
            jig_core::Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string();
        let order = [c("bafy_create"), c("bafy_b"), c("bafy_c"), c("bafy_d")];
        let channel_id = &order[0];
        // The records as the older server signed them, in the current
        // format: over the creation CID, which records have always carried.
        let mut signed: Vec<IngestRecord> = Vec::new();
        for (i, cid) in order.iter().enumerate() {
            let prev = signed.last().map(|r| r.hash()).unwrap_or(GENESIS_PREV);
            signed.push(
                test_signer(&key, 5_000 + i as u64)
                    .sign(i as u64, cid, prev)
                    .unwrap(),
            );
        }

        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE channels (
                 id          TEXT PRIMARY KEY,
                 slug        TEXT UNIQUE NOT NULL,
                 visibility  TEXT NOT NULL,
                 created_at  INTEGER NOT NULL,
                 owner_did   TEXT NOT NULL,
                 archived_at INTEGER,
                 suite       TEXT NOT NULL DEFAULT 'none'
             );
             CREATE TABLE blocks (
                 cid            TEXT PRIMARY KEY,
                 channel_id     TEXT,
                 block_kind     TEXT NOT NULL,
                 sender_did     TEXT NOT NULL,
                 sender_sig     BLOB NOT NULL,
                 bundle_bytes   BLOB NOT NULL,
                 is_synthetic   INTEGER NOT NULL,
                 hlc_wall_ms    INTEGER NOT NULL,
                 hlc_logical    INTEGER NOT NULL,
                 hlc_origin     TEXT NOT NULL,
                 posted_at      INTEGER NOT NULL,
                 origin_server  TEXT NOT NULL,
                 federated_from TEXT
             );
             CREATE TABLE mls_groups (
                 slug        TEXT PRIMARY KEY,
                 group_id    BLOB NOT NULL,
                 state       BLOB NOT NULL,
                 epoch       INTEGER NOT NULL,
                 group_info  BLOB
             );
             CREATE TABLE ingest_records (
                 block_cid  TEXT PRIMARY KEY REFERENCES blocks(cid),
                 channel_id TEXT NOT NULL,
                 slug       TEXT NOT NULL,
                 seq        INTEGER NOT NULL,
                 record     BLOB NOT NULL,
                 UNIQUE (channel_id, seq)
             );
             CREATE INDEX ingest_records_slug_seq ON ingest_records(slug, seq);
             INSERT INTO mls_groups VALUES ('#seq', x'01', x'02', 0, NULL);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO channels (id, slug, visibility, created_at, owner_did, suite)
                 VALUES (?1, '#seq', 'open', 0, 'did:jig:zOwner', 'none')",
            [channel_id],
        )
        .unwrap();
        for (i, (cid, record)) in order.iter().zip(&signed).enumerate() {
            // Author clocks run backwards, so only `seq` gives this order.
            conn.execute(
                "INSERT INTO blocks VALUES (?1, '#seq', 'text-render', 'did:jig:zO', x'00',
                     x'00', 0, ?2, 0, 'o', 0, 's', NULL)",
                params![cid, 1_000 - i as i64 * 10],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ingest_records VALUES (?1, ?2, '#seq', ?3, ?4)",
                params![cid, channel_id, i as i64, record.encode()],
            )
            .unwrap();
        }
        let stored_bytes = |conn: &Connection| -> Vec<(String, i64, Vec<u8>)> {
            conn.prepare("SELECT block_cid, seq, record FROM ingest_records ORDER BY seq")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let before = stored_bytes(&conn);

        // Boot: `open` migrates, then the server backfills.
        SqliteStore::migrate(&conn).unwrap();
        let store = SqliteStore {
            conn: Mutex::new(conn),
            local_sequencer: Default::default(),
            channel_gates: Default::default(),
        };
        assert_eq!(
            store.backfill_ingest_records(&key).unwrap(),
            0,
            "every block already has its record; nothing is re-signed"
        );
        SqliteStore::migrate(&store.conn.lock().unwrap()).unwrap();
        assert_eq!(store.backfill_ingest_records(&key).unwrap(), 0);

        assert_eq!(
            stored_bytes(&store.conn.lock().unwrap()),
            before,
            "byte for byte"
        );
        let cols: Vec<String> = store
            .conn
            .lock()
            .unwrap()
            .prepare("SELECT name FROM pragma_table_info('ingest_records') ORDER BY cid")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(cols, ["block_cid", "channel_id", "seq", "record"]);

        let chain = store.list_ingest_records_by_id(channel_id, 0, 50).unwrap();
        assert_eq!(chain, signed, "same seqs, hashes and signatures");
        for record in &chain {
            record.verify(&did).unwrap();
        }
        assert_eq!(store.list_ingest_records("#seq", 0, 50).unwrap(), signed);
        let history = block_cids(
            store
                .list_blocks_by_channel_id(channel_id, 50, None)
                .unwrap(),
        );
        assert_eq!(history, order.to_vec(), "history follows the surviving seq");
        assert!(store.get_mls_group_by_id(channel_id).unwrap().is_some());

        // The chain continues where it left off.
        let next = store
            .insert_block_sequenced(&at_hlc(&c("bafy_next"), 2_000), &test_signer(&key, 9_000))
            .unwrap();
        assert_eq!(next.seq, 4);
        assert!(next.follows(&signed[3]));
    }

    /// Records left in an older format re-sign the channel's whole chain at
    /// boot, so no chain mixes formats.
    #[test]
    fn backfill_re_signs_a_chain_in_an_older_format() {
        let store = SqliteStore::open_in_memory().unwrap();
        let key = jig_core::crypto::ed25519::generate_signing_key();
        store.upsert_channel(&seq_channel()).unwrap();
        store.insert_block(&at_hlc(&c("bafy_create"), 500)).unwrap();
        store.insert_block(&at_hlc(&c("bafy_post"), 900)).unwrap();
        assert_eq!(store.backfill_ingest_records(&key).unwrap(), 2);

        let mut old = store.list_ingest_records("#seq", 1, 1).unwrap().remove(0);
        old.format = "jig-ingest-v1".to_string();
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE ingest_records SET record = ?1 WHERE block_cid = ?2",
                rusqlite::params![old.encode(), c("bafy_post")],
            )
            .unwrap();

        assert_eq!(store.backfill_ingest_records(&key).unwrap(), 2);
        let chain = store.list_ingest_records("#seq", 0, 50).unwrap();
        let did =
            jig_core::Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string();
        for record in &chain {
            assert_eq!(record.format, crate::ingest_record::RECORD_FORMAT);
            record.verify(&did).unwrap();
        }
        assert!(chain[1].follows(&chain[0]));
    }

    fn sample_receipt(
        cid: &str,
        block_cid: &str,
        server: &str,
        render_hash: Option<&str>,
    ) -> StoredReceipt {
        StoredReceipt {
            cid: cid.to_string(),
            block_cid: block_cid.to_string(),
            server_id: server.to_string(),
            receipt_bytes: b"{\"v\":\"0.2\"}".to_vec(),
            render_hash: render_hash.map(String::from),
            produced_at: 1747680001,
        }
    }

    #[test]
    fn schema_creates_all_v002_tables() {
        let store = SqliteStore::open_in_memory().unwrap();
        let tables = store.list_tables().unwrap();
        for required in [
            "alias_attestations",
            "blocks",
            "channels",
            "memberships",
            "peers",
            "receipts",
            "subscription_cursors",
            "tofu_keys",
        ] {
            assert!(
                tables.contains(&required.to_string()),
                "missing table: {required}"
            );
        }
    }

    /// A store from a release that ran the legacy relay's catch-up opens
    /// without its two tables and its index on `blocks.federated_from`:
    /// nothing reads them, and what they held was only where that catch-up
    /// resumed.
    #[test]
    fn migrate_drops_the_legacy_relays_catch_up_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jig.db");
        drop(SqliteStore::open(&path).unwrap());
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE catch_up_cursors (peer_server_url TEXT PRIMARY KEY, after_cid TEXT NOT NULL);
                 CREATE TABLE catch_up_seen (peer_server_url TEXT PRIMARY KEY, last_cid TEXT NOT NULL);
                 INSERT INTO catch_up_cursors VALUES ('wss://peer', 'bafy-a');
                 INSERT INTO catch_up_seen VALUES ('wss://peer', 'bafy-b');
                 CREATE INDEX blocks_federated_from ON blocks(federated_from);",
            )
            .unwrap();
        }
        let store = SqliteStore::open(&path).unwrap();
        let tables = store.list_tables().unwrap();
        for gone in ["catch_up_cursors", "catch_up_seen"] {
            assert!(!tables.contains(&gone.to_string()), "{gone} is still there");
        }
        let index: i64 = Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'blocks_federated_from'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(index, 0, "blocks_federated_from is still there");
    }

    /// `CREATE TABLE IF NOT EXISTS` never adds columns to a table that already
    /// exists, so a live server's `jig.db` would keep the pre-archive
    /// `channels` shape. Migration must backfill the column.
    #[test]
    fn migrate_adds_archived_at_to_a_pre_existing_channels_table() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE channels (
                 id          TEXT PRIMARY KEY,
                 slug        TEXT UNIQUE NOT NULL,
                 visibility  TEXT NOT NULL,
                 created_at  INTEGER NOT NULL,
                 owner_did   TEXT NOT NULL
             );
             INSERT INTO channels VALUES ('ch_1', '#legacy', 'open', 0, 'did:jig:zOwner');",
        )
        .unwrap();

        SqliteStore::migrate(&conn).unwrap();
        // Idempotent: running it twice must not error on a duplicate column.
        SqliteStore::migrate(&conn).unwrap();

        let cols: Vec<String> = conn
            .prepare("SELECT name FROM pragma_table_info('channels')")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            cols.contains(&"archived_at".to_string()),
            "channels must gain archived_at; got {cols:?}"
        );

        let store = SqliteStore {
            conn: Mutex::new(conn),
            local_sequencer: Default::default(),
            channel_gates: Default::default(),
        };
        assert_eq!(
            store.list_channels().unwrap().len(),
            1,
            "pre-existing rows must read as un-archived"
        );
        assert_eq!(
            store.list_channels().unwrap()[0].suite,
            "none",
            "channels created before v0.2 were unencrypted"
        );
    }

    fn unique_index_columns(conn: &Connection) -> Vec<Vec<String>> {
        let names: Vec<String> = conn
            .prepare(
                "SELECT name FROM pragma_index_list('channels')
                  WHERE \"unique\" = 1 AND origin <> 'pk'",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let mut out: Vec<Vec<String>> = names
            .iter()
            .map(|n| {
                conn.prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")
                    .unwrap()
                    .query_map([n], |r| r.get(0))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            })
            .collect();
        out.sort();
        out
    }

    /// Every column of a `channels` row, in table order.
    type ChannelDump = (
        String,
        String,
        String,
        i64,
        String,
        Option<i64>,
        String,
        String,
        String,
    );

    /// A store from before tiers: every row gets the tier rule 21 maps it to,
    /// the `#jig/` row first, and opening the store again changes nothing.
    #[test]
    fn channels_from_before_tiers_get_their_rule_21_tier_once() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE channels (
                 id          TEXT PRIMARY KEY,
                 slug        TEXT UNIQUE NOT NULL,
                 visibility  TEXT NOT NULL,
                 created_at  INTEGER NOT NULL,
                 owner_did   TEXT NOT NULL,
                 archived_at INTEGER,
                 suite       TEXT NOT NULL DEFAULT 'none'
             );
             INSERT INTO channels VALUES ('bafy_log', '#jig/manifest', 'open', 1, 'did:jig:zS', NULL, 'none');
             INSERT INTO channels VALUES ('bafy_priv', '#team', 'restricted', 2, 'did:jig:zA', NULL, 'mls');
             INSERT INTO channels VALUES ('bafy_srv', '#lobby', 'open', 3, 'did:jig:zA', NULL, 'mls');
             INSERT INTO channels VALUES ('bafy_open', '#general', 'open', 4, 'did:jig:zA', NULL, 'none');
             INSERT INTO channels VALUES ('bafy_old', '#secret', 'restricted', 5, 'did:jig:zA', 9, 'none');",
        )
        .unwrap();
        SqliteStore::migrate(&conn).unwrap();
        let tiers = |conn: &Connection| -> Vec<(String, String, Option<String>, String)> {
            conn.prepare("SELECT id, tier, join_role, history FROM channels ORDER BY id")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let row = |id: &str, tier: &str, join: Option<&str>| {
            (
                id.to_string(),
                tier.to_string(),
                join.map(str::to_string),
                "none".to_string(),
            )
        };
        let mapped = tiers(&conn);
        assert_eq!(
            mapped,
            vec![
                row("bafy_log", "public", None),
                row("bafy_old", "frozen", None),
                row("bafy_open", "frozen", None),
                row("bafy_priv", "private", None),
                row("bafy_srv", "server", Some("guest")),
            ]
        );
        SqliteStore::migrate(&conn).unwrap();
        assert_eq!(tiers(&conn), mapped, "the backfill runs once per row");
        // Every row reads back as a channel.
        let stored = conn
            .prepare(&format!(
                "SELECT {CHANNEL_COLUMNS} FROM channels ORDER BY id"
            ))
            .unwrap()
            .query_map([], row_to_stored_channel)
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(stored[0].tiering, ChannelTiering::of(Tier::Public));
        assert!(stored[1].tiering.tier.is_frozen());
    }

    /// A tier this build does not know fails the row, never reads as another.
    #[test]
    fn an_unknown_stored_tier_is_corruption() {
        let conn = Connection::open_in_memory().unwrap();
        SqliteStore::migrate(&conn).unwrap();
        conn.execute(
            "INSERT INTO channels (id, slug, visibility, created_at, owner_did, suite, tier)
             VALUES ('bafy_x', '#x', 'open', 1, 'did:jig:zA', 'none', 'secret')",
            [],
        )
        .unwrap();
        let read = conn.query_row(
            &format!("SELECT {CHANNEL_COLUMNS} FROM channels"),
            [],
            row_to_stored_channel,
        );
        assert!(read.is_err(), "{read:?}");
    }

    /// A store from before channel terms: `channels` with `UNIQUE(slug)` and
    /// no `sequencer_did`. The migration rebuilds it with
    /// `UNIQUE(sequencer_did, slug)`, keeps every row and column value, gives
    /// old rows the "this server" placeholder until boot adopts them, and is
    /// a no-op the second time.
    #[test]
    fn the_channels_rebuild_is_idempotent_and_keeps_every_row() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE channels (
                 id          TEXT PRIMARY KEY,
                 slug        TEXT UNIQUE NOT NULL,
                 visibility  TEXT NOT NULL,
                 created_at  INTEGER NOT NULL,
                 owner_did   TEXT NOT NULL,
                 archived_at INTEGER,
                 suite       TEXT NOT NULL DEFAULT 'none'
             );
             INSERT INTO channels VALUES ('bafy_a', '#a', 'open', 11, 'did:jig:zA', NULL, 'none');
             INSERT INTO channels VALUES ('bafy_b', '#b', 'restricted', 12, 'did:jig:zB', 99, 'mls');",
        )
        .unwrap();
        assert_eq!(unique_index_columns(&conn), vec![vec!["slug".to_string()]]);

        SqliteStore::migrate(&conn).unwrap();
        assert_eq!(
            unique_index_columns(&conn),
            vec![vec!["sequencer_did".to_string(), "slug".to_string()]],
            "a slug is unique per sequencer, not per server"
        );
        let dump = |conn: &Connection| -> Vec<ChannelDump> {
            conn.prepare(
                "SELECT id, slug, visibility, created_at, owner_did, archived_at, suite,
                        sequencer_did, co_owners FROM channels ORDER BY id",
            )
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        let once = dump(&conn);
        assert_eq!(
            once,
            vec![
                (
                    "bafy_a".into(),
                    "#a".into(),
                    "open".into(),
                    11,
                    "did:jig:zA".into(),
                    None,
                    "none".into(),
                    String::new(),
                    "[]".into()
                ),
                (
                    "bafy_b".into(),
                    "#b".into(),
                    "restricted".into(),
                    12,
                    "did:jig:zB".into(),
                    Some(99),
                    "mls".into(),
                    String::new(),
                    "[]".into()
                ),
            ]
        );
        let schema = |conn: &Connection| -> String {
            conn.query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'channels'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        let schema_once = schema(&conn);
        SqliteStore::migrate(&conn).unwrap();
        assert_eq!(dump(&conn), once, "a second run changes no row");
        assert_eq!(schema(&conn), schema_once, "and does not rebuild again");

        let store = SqliteStore {
            conn: Mutex::new(conn),
            local_sequencer: Default::default(),
            channel_gates: Default::default(),
        };
        assert_eq!(
            store.get_channel_by_slug("#a").unwrap().map(|c| c.id),
            Some("bafy_a".to_string()),
            "a placeholder row is local before boot adopts it"
        );
        assert_eq!(store.adopt_local_sequencer("did:jig:zServer").unwrap(), 2);
        assert_eq!(store.adopt_local_sequencer("did:jig:zServer").unwrap(), 0);
        assert!(store.adopt_local_sequencer("did:jig:zSomeoneElse").is_err());
        let a = store.get_channel_by_slug("#a").unwrap().unwrap();
        assert_eq!(a.sequencer_did, "did:jig:zServer");
        assert!(a.co_owners.is_empty());
    }

    /// After a key change, the channels sequenced under the server's
    /// earlier DIDs are its own again; a carried channel stays carried, and
    /// one whose slug the new DID already holds stays where it is.
    #[test]
    fn a_rotated_server_takes_back_the_channels_its_earlier_dids_sequenced() {
        let store = SqliteStore::open_in_memory().unwrap();
        let first = "did:jig:zFirst".to_string();
        let second = "did:jig:zSecond".to_string();
        let channel = |id: &str, slug: &str, sequencer: &str| {
            let mut c = sample_channel(id, slug);
            c.sequencer_did = sequencer.to_string();
            c
        };
        for c in [
            channel("bafy_one", "#one", &first),
            channel("bafy_two", "#two", &second),
            channel("bafy_clash", "#clash", &first),
            channel("bafy_carried", "#carried", "did:jig:zElsewhere"),
        ] {
            store.upsert_channel(&c).unwrap();
        }
        assert!(
            store
                .adopt_predecessor_sequencers(std::slice::from_ref(&first))
                .is_err(),
            "nothing to move to before a sequencer is adopted"
        );
        store.adopt_local_sequencer("did:jig:zNow").unwrap();
        // Created at the new DID before this step existed.
        store
            .upsert_channel(&channel("bafy_clash_now", "#clash", "did:jig:zNow"))
            .unwrap();
        assert_eq!(store.get_channel_by_slug("#one").unwrap(), None);

        let moved = store
            .adopt_predecessor_sequencers(&[first.clone(), second.clone()])
            .unwrap();
        assert_eq!(moved, (2, 1));
        for slug in ["#one", "#two"] {
            let c = store.get_channel_by_slug(slug).unwrap().unwrap();
            assert_eq!(c.sequencer_did, "did:jig:zNow", "{slug}");
        }
        assert_eq!(
            store.get_channel_by_slug("#clash").unwrap().unwrap().id,
            "bafy_clash_now"
        );
        assert_eq!(
            store
                .get_channel_by_id("bafy_clash")
                .unwrap()
                .unwrap()
                .sequencer_did,
            first,
            "kept, by id"
        );
        assert_eq!(
            store
                .get_channel_by_id("bafy_carried")
                .unwrap()
                .unwrap()
                .sequencer_did,
            "did:jig:zElsewhere"
        );
        assert_eq!(
            store
                .adopt_predecessor_sequencers(&[first, second])
                .unwrap(),
            (0, 1),
            "a second boot moves nothing more"
        );
        assert_eq!(store.adopt_predecessor_sequencers(&[]).unwrap(), (0, 0));
    }

    /// Two earlier DIDs hold one slug and the current one none: the newer
    /// DID's channel, the one clients reached by the slug last, takes it.
    #[test]
    fn of_two_earlier_dids_with_one_slug_the_newer_ones_channel_takes_it() {
        let store = SqliteStore::open_in_memory().unwrap();
        for (id, sequencer) in [
            ("bafy_older", "did:jig:zFirst"),
            ("bafy_newer", "did:jig:zSecond"),
        ] {
            let mut c = sample_channel(id, "#general");
            c.sequencer_did = sequencer.to_string();
            store.upsert_channel(&c).unwrap();
        }
        store.adopt_local_sequencer("did:jig:zNow").unwrap();
        let predecessors = ["did:jig:zFirst".to_string(), "did:jig:zSecond".to_string()];
        assert_eq!(
            store.adopt_predecessor_sequencers(&predecessors).unwrap(),
            (1, 1)
        );
        assert_eq!(
            store.get_channel_by_slug("#general").unwrap().unwrap().id,
            "bafy_newer"
        );
        assert_eq!(
            store
                .get_channel_by_id("bafy_older")
                .unwrap()
                .unwrap()
                .sequencer_did,
            "did:jig:zFirst",
            "kept, by id"
        );
    }

    /// JEP-0005 rule 1: a slug is unique only per sequencer. A carried
    /// channel (sequenced by another server) may share a local channel's
    /// slug; the slug routes, which name local channels, resolve only the
    /// one this server sequences, and the carried one is reached by its id.
    #[test]
    fn two_sequencers_may_share_a_slug_and_the_slug_route_resolves_the_local_one() {
        let store = SqliteStore::open_in_memory().unwrap();
        store.adopt_local_sequencer("did:jig:zHere").unwrap();
        let mut carried = sample_channel("bafy_carried", "#shared");
        carried.sequencer_did = "did:jig:zElsewhere".to_string();
        store.upsert_channel(&carried).unwrap();
        assert_eq!(
            store.get_channel_by_slug("#shared").unwrap(),
            None,
            "a carried channel is not this server's #shared"
        );
        let mut local = sample_channel("bafy_local", "#shared");
        local.sequencer_did = "did:jig:zHere".to_string();
        local.co_owners = vec!["did:jig:zCo".to_string()];
        store.upsert_channel(&local).unwrap();

        assert_eq!(
            store.get_channel_by_slug("#shared").unwrap(),
            Some(local.clone())
        );
        assert_eq!(
            store
                .get_channel_by_slug_including_archived("#shared")
                .unwrap()
                .map(|c| c.id),
            Some("bafy_local".to_string())
        );
        assert_eq!(
            store.get_channel_by_id("bafy_carried").unwrap(),
            Some(carried),
            "the carried channel is still there, by id"
        );
        assert_eq!(store.list_channels().unwrap().len(), 2);

        let mut twin = sample_channel("bafy_twin", "#shared");
        twin.sequencer_did = "did:jig:zHere".to_string();
        assert!(
            store.upsert_channel(&twin).is_err(),
            "one sequencer still has one #shared"
        );
    }

    /// A route's channel reference: the id reaches any channel, a slug only
    /// the one this server sequences, and anything else nothing.
    #[test]
    fn a_channel_ref_is_an_id_or_a_local_slug() {
        let store = SqliteStore::open_in_memory().unwrap();
        store.adopt_local_sequencer("did:jig:zHere").unwrap();
        let local_id = jig_core::canonical_cid::of(b"local").to_string();
        let carried_id = jig_core::canonical_cid::of(b"carried").to_string();
        let mut local = sample_channel(&local_id, "#shared");
        local.sequencer_did = "did:jig:zHere".to_string();
        store.upsert_channel(&local).unwrap();
        let mut carried = sample_channel(&carried_id, "#shared");
        carried.sequencer_did = "did:jig:zElsewhere".to_string();
        store.upsert_channel(&carried).unwrap();

        assert_eq!(
            store.get_channel_by_ref(&local_id).unwrap(),
            store.get_channel_by_ref("#shared").unwrap(),
        );
        assert_eq!(
            store.get_channel_by_ref("#shared").unwrap().map(|c| c.id),
            Some(local_id.clone()),
            "the slug names the local channel, never the carried one"
        );
        assert_eq!(
            store.get_channel_by_ref(&carried_id).unwrap(),
            Some(carried.clone())
        );
        assert_eq!(
            store
                .get_channel_by_ref_including_archived(&carried_id)
                .unwrap(),
            Some(carried)
        );
        for garbage in ["notacid", "", "shared", &carried_id.to_uppercase()] {
            assert_eq!(
                store.get_channel_by_ref(garbage).unwrap(),
                None,
                "{garbage}"
            );
            assert_eq!(
                store
                    .get_channel_by_ref_including_archived(garbage)
                    .unwrap(),
                None,
                "{garbage}"
            );
        }

        store.archive_channel_by_id(&local_id, 1).unwrap();
        assert_eq!(store.get_channel_by_ref("#shared").unwrap(), None);
        assert_eq!(store.get_channel_by_ref(&local_id).unwrap(), None);
        assert_eq!(
            store
                .get_channel_by_ref_including_archived("#shared")
                .unwrap()
                .map(|c| c.id),
            Some(local_id)
        );
    }

    /// The pre-JEP-0005 shapes: `blocks.channel_id` held the slug and
    /// `mls_groups` was keyed by it. Both are re-keyed by the channel's id in
    /// place, and a second run changes nothing.
    #[test]
    fn migrate_rekeys_slug_keyed_blocks_and_mls_groups_by_channel_id() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE channels (
                 id          TEXT PRIMARY KEY,
                 slug        TEXT UNIQUE NOT NULL,
                 visibility  TEXT NOT NULL,
                 created_at  INTEGER NOT NULL,
                 owner_did   TEXT NOT NULL,
                 archived_at INTEGER,
                 suite       TEXT NOT NULL DEFAULT 'none'
             );
             CREATE TABLE blocks (
                 cid            TEXT PRIMARY KEY,
                 channel_id     TEXT,
                 block_kind     TEXT NOT NULL,
                 sender_did     TEXT NOT NULL,
                 sender_sig     BLOB NOT NULL,
                 bundle_bytes   BLOB NOT NULL,
                 is_synthetic   INTEGER NOT NULL,
                 hlc_wall_ms    INTEGER NOT NULL,
                 hlc_logical    INTEGER NOT NULL,
                 hlc_origin     TEXT NOT NULL,
                 posted_at      INTEGER NOT NULL,
                 origin_server  TEXT NOT NULL,
                 federated_from TEXT
             );
             CREATE TABLE mls_groups (
                 slug        TEXT PRIMARY KEY,
                 group_id    BLOB NOT NULL,
                 state       BLOB NOT NULL,
                 epoch       INTEGER NOT NULL,
                 group_info  BLOB
             );
             INSERT INTO channels (id, slug, visibility, created_at, owner_did, suite)
                 VALUES ('bafy_create_sealed', '#sealed', 'restricted', 0, 'did:jig:zO', 'mls'),
                        ('bafy_create_open', '#open', 'open', 0, 'did:jig:zO', 'none');
             INSERT INTO mls_groups VALUES ('#sealed', x'01', x'02', 3, x'04');
             INSERT INTO mls_groups VALUES ('#vanished', x'01', x'02', 0, NULL);
             INSERT INTO blocks VALUES
                 ('bafy_create_sealed', '#sealed', 'channel-create', 'did:jig:zO', x'00', x'00', 1, 1, 0, 'o', 0, 's', NULL),
                 ('bafy_post', '#open', 'text-render', 'did:jig:zO', x'00', x'00', 0, 2, 0, 'o', 0, 's', NULL),
                 ('bafy_orphan', '#nowhere', 'text-render', 'did:jig:zO', x'00', x'00', 0, 3, 0, 'o', 0, 's', NULL),
                 ('bafy_hello', NULL, 'fed-hello', 'did:jig:zO', x'00', x'00', 1, 4, 0, 'o', 0, 's', NULL);",
        )
        .unwrap();

        SqliteStore::migrate(&conn).unwrap();

        let snapshot = |conn: &Connection| -> (Vec<(String, Option<String>)>, Vec<String>) {
            let blocks = conn
                .prepare("SELECT cid, channel_id FROM blocks ORDER BY cid")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let cols = conn
                .prepare("SELECT name FROM pragma_table_info('mls_groups') ORDER BY cid")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (blocks, cols)
        };
        let first = snapshot(&conn);
        assert_eq!(
            first.0,
            vec![
                (
                    "bafy_create_sealed".into(),
                    Some("bafy_create_sealed".into())
                ),
                ("bafy_hello".into(), None),
                // A slug naming no channel has no id to map to; it is left
                // as it was.
                ("bafy_orphan".into(), Some("#nowhere".into())),
                ("bafy_post".into(), Some("bafy_create_open".into())),
            ]
        );
        assert_eq!(
            first.1,
            vec!["channel_id", "group_id", "state", "epoch", "group_info"]
        );

        // Idempotent: a second run is a no-op.
        SqliteStore::migrate(&conn).unwrap();
        assert_eq!(snapshot(&conn), first);

        let store = SqliteStore {
            conn: Mutex::new(conn),
            local_sequencer: Default::default(),
            channel_gates: Default::default(),
        };
        let g = store
            .get_mls_group_by_id("bafy_create_sealed")
            .unwrap()
            .unwrap();
        assert_eq!(
            (g.group_id, g.state, g.epoch, g.group_info),
            (vec![1], vec![2], 3, Some(vec![4]))
        );
        assert_eq!(
            store.get_mls_group("#sealed").unwrap(),
            Some(StoredMlsGroup {
                channel_id: "bafy_create_sealed".into(),
                group_id: vec![1],
                state: vec![2],
                epoch: 3,
                group_info: Some(vec![4]),
            })
        );
        let groups: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM mls_groups", [], |r| r.get(0))
            .unwrap();
        assert_eq!(groups, 1, "a group whose slug names no channel is left out");
        let cids: Vec<String> = store
            .list_blocks_by_channel("#open", 10, None)
            .unwrap()
            .into_iter()
            .map(|b| b.cid)
            .collect();
        assert_eq!(cids, vec!["bafy_post"]);
    }

    /// The commit compare-and-swap is keyed by the channel's id. With id and
    /// slug deliberately unequal, a CAS that still keyed by slug would match
    /// nothing.
    #[test]
    fn the_mls_compare_and_swap_is_keyed_by_channel_id() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_channel(&sample_channel("bafy_create_sealed", "#sealed"))
            .unwrap();
        store
            .put_mls_group(&StoredMlsGroup {
                channel_id: "bafy_create_sealed".to_string(),
                group_id: b"g".to_vec(),
                state: b"s0".to_vec(),
                epoch: 0,
                group_info: None,
            })
            .unwrap();
        let receipt = |block: &StoredBlock| StoredReceipt {
            cid: format!("r_{}", block.cid),
            block_cid: block.cid.clone(),
            server_id: "did:jig:zServer".to_string(),
            receipt_bytes: b"{}".to_vec(),
            render_hash: None,
            produced_at: 0,
        };

        let by_slug = sample_block("bafy_c1", Some("bafy_create_sealed"));
        assert!(
            store
                .land_mls_commit_by_id(
                    "#sealed",
                    0,
                    b"s1",
                    1,
                    None,
                    &MembershipChange::None,
                    &by_slug,
                    &receipt(&by_slug),
                    None,
                )
                .unwrap()
                .is_none(),
            "the slug is not the key"
        );
        assert!(store.get_block("bafy_c1").unwrap().is_none());

        assert!(
            store
                .land_mls_commit_by_id(
                    "bafy_create_sealed",
                    0,
                    b"s1",
                    1,
                    None,
                    &MembershipChange::None,
                    &by_slug,
                    &receipt(&by_slug),
                    None,
                )
                .unwrap()
                .is_some()
        );
        assert_eq!(
            store
                .get_mls_group_by_id("bafy_create_sealed")
                .unwrap()
                .unwrap()
                .epoch,
            1
        );

        // The slug-taking wrapper resolves the slug to the id first.
        let next = sample_block("bafy_c2", Some("bafy_create_sealed"));
        assert!(
            store
                .land_mls_commit(
                    "#sealed",
                    1,
                    b"s2",
                    2,
                    None,
                    &MembershipChange::None,
                    &next,
                    &receipt(&next),
                    None,
                )
                .unwrap()
                .is_some()
        );
        assert_eq!(store.get_mls_group("#sealed").unwrap().unwrap().epoch, 2);
        assert!(store.get_mls_group_by_id("#sealed").unwrap().is_none());
    }

    /// Every slug-taking function is a wrapper over its by-id form.
    #[test]
    fn slug_wrappers_resolve_to_the_by_id_forms() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_channel(&sample_channel("bafy_create_c", "#c"))
            .unwrap();
        store
            .upsert_membership(&sample_membership("bafy_create_c", "did:jig:zM"))
            .unwrap();
        store
            .insert_block(&sample_block("bafy_b", Some("bafy_create_c")))
            .unwrap();

        assert_eq!(
            store
                .get_channel_by_id("bafy_create_c")
                .unwrap()
                .unwrap()
                .slug,
            "#c"
        );
        assert!(
            store
                .is_member_by_id("bafy_create_c", "did:jig:zM")
                .unwrap()
        );
        assert!(store.is_member("#c", "did:jig:zM").unwrap());
        assert_eq!(
            store.list_blocks_by_channel("#c", 10, None).unwrap(),
            store
                .list_blocks_by_channel_id("bafy_create_c", 10, None)
                .unwrap()
        );
        assert!(
            store
                .list_blocks_by_channel_id("#c", 10, None)
                .unwrap()
                .is_empty(),
            "blocks are keyed by id, not slug"
        );
        assert!(
            store
                .remove_membership_by_id("bafy_create_c", "did:jig:zM")
                .unwrap()
        );
        assert!(!store.is_member("#c", "did:jig:zM").unwrap());

        assert!(store.archive_channel_by_id("bafy_create_c", 7).unwrap());
        assert!(!store.archive_channel("#c", 8).unwrap(), "already archived");
        assert_eq!(store.channel_archived_at("#c").unwrap(), Some(7));
        assert_eq!(
            store.channel_archived_at_by_id("bafy_create_c").unwrap(),
            Some(7)
        );
        assert!(store.get_channel_by_id("bafy_create_c").unwrap().is_none());
        assert!(
            store
                .get_channel_by_id_including_archived("bafy_create_c")
                .unwrap()
                .is_some()
        );
        // An archived channel's history stays readable through the slug.
        assert_eq!(
            store.list_blocks_by_channel("#c", 10, None).unwrap().len(),
            1
        );
    }

    /// A commit that cannot be stored must not advance the group either —
    /// otherwise the server sits at an epoch no member can reach.
    #[test]
    fn a_commit_lands_whole_or_not_at_all() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .put_mls_group(&StoredMlsGroup {
                channel_id: "bafy_sealed".to_string(),
                group_id: b"g".to_vec(),
                state: b"s0".to_vec(),
                epoch: 0,
                group_info: Some(b"i0".to_vec()),
            })
            .unwrap();
        let block = sample_block("bafy_commit", Some("bafy_sealed"));
        let receipt = StoredReceipt {
            cid: "r_commit".to_string(),
            block_cid: block.cid.clone(),
            server_id: "did:jig:zServer".to_string(),
            receipt_bytes: b"{}".to_vec(),
            render_hash: None,
            produced_at: 0,
        };
        let add = MembershipChange::Upsert(StoredMembership {
            channel_id: "ch".to_string(),
            member_did: "did:jig:zBob".to_string(),
            role: "member".to_string(),
            joined_at: 0,
            source_block_cid: block.cid.clone(),
        });
        // The block is already stored, so the insert fails part-way through.
        store.insert_block(&block).unwrap();
        assert!(
            store
                .land_mls_commit_by_id(
                    "bafy_sealed",
                    0,
                    b"s1",
                    1,
                    None,
                    &add,
                    &block,
                    &receipt,
                    None
                )
                .is_err()
        );
        let g = store.get_mls_group_by_id("bafy_sealed").unwrap().unwrap();
        assert_eq!(
            (g.epoch, g.state.as_slice()),
            (0, &b"s0"[..]),
            "rolled back"
        );
        assert!(store.list_members("ch").unwrap().is_empty(), "rolled back");

        let fresh = sample_block("bafy_commit2", Some("bafy_sealed"));
        let receipt = StoredReceipt {
            cid: "r_commit2".to_string(),
            block_cid: fresh.cid.clone(),
            ..receipt
        };
        assert!(
            store
                .land_mls_commit_by_id(
                    "bafy_sealed",
                    0,
                    b"s1",
                    1,
                    None,
                    &add,
                    &fresh,
                    &receipt,
                    None
                )
                .unwrap()
                .is_some()
        );
        let g = store.get_mls_group_by_id("bafy_sealed").unwrap().unwrap();
        assert_eq!(g.epoch, 1);
        assert_eq!(
            g.group_info, None,
            "an epoch-0 group info is not served as epoch 1's"
        );
        assert_eq!(store.list_members("ch").unwrap().len(), 1);
        assert!(
            store
                .land_mls_commit_by_id(
                    "bafy_sealed",
                    0,
                    b"sX",
                    1,
                    None,
                    &add,
                    &fresh,
                    &receipt,
                    None
                )
                .unwrap()
                .is_none(),
            "a commit from a passed epoch writes nothing"
        );
    }

    fn ask<'a>(did: &'a str, requester: &'a str, hash: &'a [u8], now: i64) -> ReleaseAsk<'a> {
        ReleaseAsk {
            did,
            requester,
            channel_id: "chan",
            request_hash: hash,
            request: b"signed request",
            now,
            repeat_window: 600,
            repeat: true,
            fresh: true,
            per_did: 3,
            per_requester: 2,
            listing: None,
            kind: ReleaseKind::Custody,
            server_did: "did:jig:zserver",
        }
    }

    #[test]
    fn a_custodian_releases_once_repeats_the_same_answer_and_logs_it() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        store
            .insert_key_package(b"r1", did, b"kp1", false, 1)
            .unwrap();
        store
            .insert_key_package(b"r2", did, b"kp2", false, 2)
            .unwrap();
        store
            .insert_key_package(b"lr", did, b"kpL", true, 3)
            .unwrap();
        assert_eq!(
            store
                .release_key_package(&ask(did, "did:jig:zA", b"h1", 100))
                .unwrap(),
            Release::Released {
                package: b"kp1".to_vec(),
                last_resort: false
            }
        );
        // A second request from the same requester, for the same DID and
        // channel, within the window: the same package, nothing consumed.
        assert_eq!(
            store
                .release_key_package(&ask(did, "did:jig:zA", b"h2", 200))
                .unwrap(),
            Release::Again {
                package: b"kp1".to_vec(),
                last_resort: false
            }
        );
        // The same request resent much later is still answered the same way.
        assert_eq!(
            store
                .release_key_package(&ask(did, "did:jig:zA", b"h1", 5000))
                .unwrap(),
            Release::Again {
                package: b"kp1".to_vec(),
                last_resort: false
            }
        );
        assert_eq!(store.key_package_stock(did).unwrap(), (1, true));
        let log = store.key_package_releases(did, 10).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].requester, "did:jig:zA");
        assert_eq!(log[0].request, b"signed request");
    }

    #[test]
    fn a_new_last_resort_package_retires_the_old_for_good() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        store
            .insert_key_package(b"old", did, b"kpOld", true, 1)
            .unwrap();
        assert_eq!(
            store
                .release_key_package(&ask(did, "did:jig:zA", b"h1", 100))
                .unwrap(),
            Release::Released {
                package: b"kpOld".to_vec(),
                last_resort: true
            }
        );
        assert!(
            store
                .replace_last_resort(b"new", did, b"kpNew", 200)
                .unwrap()
        );
        assert_eq!(store.key_package_stock(did).unwrap(), (0, true));
        // A repeat of the earlier request gets the new package, not the dead one.
        assert_eq!(
            store
                .release_key_package(&ask(did, "did:jig:zA", b"h1", 300))
                .unwrap(),
            Release::Released {
                package: b"kpNew".to_vec(),
                last_resort: true
            }
        );
        // The old one cannot be brought back, by either route.
        assert!(
            !store
                .replace_last_resort(b"old", did, b"kpOld", 400)
                .unwrap()
        );
        assert!(
            !store
                .insert_key_package(b"old", did, b"kpOld", true, 400)
                .unwrap()
        );
        let resort = store
            .release_key_package(&ask(did, "did:jig:zB", b"h2", 500))
            .unwrap();
        assert_eq!(
            resort,
            Release::Released {
                package: b"kpNew".to_vec(),
                last_resort: true
            }
        );
    }

    /// Replacing a held last-resort package takes an upload the DID signed:
    /// an unsigned one, perhaps replaying an old package released elsewhere,
    /// is skipped and the held one stays in use. With none held, an unsigned
    /// upload stocks one as before.
    #[test]
    fn an_unsigned_upload_does_not_replace_the_last_resort_package() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        let stock = |r: &[u8], p: &[u8], signed, now| {
            store
                .stock_key_packages(
                    did,
                    &[(r.to_vec(), p.to_vec(), true)],
                    10,
                    "did:jig:zS",
                    signed,
                    now,
                )
                .unwrap()
        };
        assert_eq!(stock(b"held", b"kpHeld", false, 1), Stocked::Accepted(1));
        assert_eq!(
            stock(b"replay", b"kpReplay", false, 2),
            Stocked::Accepted(0)
        );
        assert_eq!(
            store
                .release_key_package(&ask(did, "did:jig:zA", b"h1", 100))
                .unwrap(),
            Release::Released {
                package: b"kpHeld".to_vec(),
                last_resort: true
            }
        );
        assert_eq!(stock(b"fresh", b"kpFresh", true, 200), Stocked::Accepted(1));
        assert_eq!(
            store
                .release_key_package(&ask(did, "did:jig:zB", b"h2", 300))
                .unwrap(),
            Release::Released {
                package: b"kpFresh".to_vec(),
                last_resort: true
            }
        );
    }

    /// The same through an upload batch (`stock_key_packages`), which is
    /// what the key-package route runs: a repeat after a replacement never
    /// gets the replaced package, and the replaced one is never taken back.
    #[test]
    fn an_uploaded_last_resort_package_retires_the_old_for_good() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        let stock = |r: &[u8], p: &[u8], now| {
            store
                .stock_key_packages(
                    did,
                    &[(r.to_vec(), p.to_vec(), true)],
                    10,
                    "did:jig:zS",
                    true,
                    now,
                )
                .unwrap()
        };
        assert_eq!(stock(b"old", b"kpOld", 1), Stocked::Accepted(1));
        let released = |requester, hash: &[u8], now| {
            store
                .release_key_package(&ask(did, requester, hash, now))
                .unwrap()
        };
        let got = |p: &[u8]| Release::Released {
            package: p.to_vec(),
            last_resort: true,
        };
        assert_eq!(released("did:jig:zA", b"h1", 100), got(b"kpOld"));
        assert_eq!(stock(b"new", b"kpNew", 200), Stocked::Accepted(1));
        assert_eq!(store.key_package_stock(did).unwrap(), (0, true));
        assert_eq!(released("did:jig:zA", b"h1", 300), got(b"kpNew"));
        assert_eq!(stock(b"old", b"kpOld", 400), Stocked::Accepted(0));
        // Two in one batch: the first replaces, the second is ignored.
        let batch = [
            (b"n2".to_vec(), b"kpN2".to_vec(), true),
            (b"n3".to_vec(), b"kpN3".to_vec(), true),
        ];
        assert_eq!(
            store
                .stock_key_packages(did, &batch, 10, "did:jig:zS", true, 500)
                .unwrap(),
            Stocked::Accepted(1)
        );
        assert_eq!(released("did:jig:zB", b"h2", 600), got(b"kpN2"));
        assert_eq!(released("did:jig:zA", b"h1", 700), got(b"kpN2"));
    }

    #[test]
    fn a_withdrawal_retires_custody_releases_so_no_repeat_returns_them() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        store
            .insert_key_package(b"r1", did, b"kp1", false, 1)
            .unwrap();
        store
            .insert_key_package(b"r2", did, b"kp2", false, 2)
            .unwrap();
        let first = store
            .release_key_package(&ask(did, "did:jig:zA", b"h1", 100))
            .unwrap();
        assert!(matches!(first, Release::Released { ref package, .. } if package == b"kp1"));
        // Stored with the withdrawal, in one transaction.
        assert!(
            store
                .put_reachability_retiring(did, 2, b"w", "did:jig:zserver", 120, true)
                .unwrap()
        );
        // Within the repeat window, a new request and the same request
        // resent both get a fresh package, never the retired one.
        let again = store
            .release_key_package(&ask(did, "did:jig:zA", b"h2", 150))
            .unwrap();
        assert!(matches!(again, Release::Released { ref package, .. } if package == b"kp2"));
        assert_eq!(store.retire_custody_releases(did).unwrap(), 1);
        let resent = store
            .release_key_package(&ask(did, "did:jig:zA", b"h1", 160))
            .unwrap();
        assert_eq!(resent, Release::Empty);
    }

    #[test]
    fn a_withdrawal_whose_retirement_fails_is_not_kept() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        store
            .insert_key_package(b"r1", did, b"kp1", false, 1)
            .unwrap();
        let _ = store
            .release_key_package(&ask(did, "did:jig:zA", b"h1", 100))
            .unwrap();
        assert!(
            store
                .put_reachability(did, 1, b"listing", "did:jig:zserver", 100)
                .unwrap()
        );
        // Make the retirement step fail inside the transaction.
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_retire BEFORE UPDATE OF retired ON kp_releases
                 BEGIN SELECT RAISE(ABORT, 'retirement fails'); END;",
            )
            .unwrap();
        assert!(
            store
                .put_reachability_retiring(did, 2, b"withdrawal", "did:jig:zserver", 120, true)
                .is_err()
        );
        // Rolled back whole: the listing is still the kept record.
        assert_eq!(
            store.reachability(did).unwrap().as_deref(),
            Some(&b"listing"[..])
        );
    }

    #[test]
    fn the_release_log_names_each_package_and_pages_newest_first() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        for (n, r) in [b"r1", b"r2", b"r3"].iter().enumerate() {
            store
                .insert_key_package(*r, did, b"kp", false, n as i64)
                .unwrap();
        }
        for (n, h) in [b"h1", b"h2", b"h3"].iter().enumerate() {
            let requester = format!("did:jig:zA{n}");
            let released = store
                .release_key_package(&ask(did, &requester, *h, 100 + n as i64 * 10_000))
                .unwrap();
            assert!(matches!(released, Release::Released { .. }));
        }
        let first = store.key_package_releases_page(did, 2, 0).unwrap();
        let rest = store.key_package_releases_page(did, 2, 2).unwrap();
        let refs: Vec<_> = first
            .iter()
            .chain(&rest)
            .map(|e| e.reference.clone())
            .collect();
        // Oldest package released first, so the newest entry names r3.
        assert_eq!(refs, [b"r3".to_vec(), b"r2".to_vec(), b"r1".to_vec()]);
        assert!(
            store
                .key_package_releases_page(did, 2, 3)
                .unwrap()
                .is_empty()
        );
        // Each entry has its own id, even where package and time could repeat.
        let mut ids: Vec<_> = first.iter().chain(&rest).map(|e| e.id.clone()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 3);
    }

    #[test]
    fn a_custodian_hands_out_last_resort_without_consuming_it() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        store
            .insert_key_package(b"lr", did, b"kpL", true, 3)
            .unwrap();
        for (i, who) in ["did:jig:zA", "did:jig:zB"].into_iter().enumerate() {
            let hash = [i as u8];
            assert_eq!(
                store
                    .release_key_package(&ask(did, who, &hash, 100))
                    .unwrap(),
                Release::Released {
                    package: b"kpL".to_vec(),
                    last_resort: true
                }
            );
        }
        assert_eq!(store.key_package_stock(did).unwrap(), (0, true));
        assert_eq!(
            store
                .release_key_package(&ask("did:jig:zNobody", "did:jig:zA", b"x", 100))
                .unwrap(),
            Release::Empty
        );
    }

    #[test]
    fn a_custodian_holds_releases_to_the_hourly_limits() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        for i in 0..10u8 {
            store
                .insert_key_package(&[b'r', i], did, &[b'k', i], false, i64::from(i))
                .unwrap();
        }
        // per_requester is 2: a third DID-and-channel pair from one requester
        // is refused, though the DID has packages left.
        let mut a = ask(did, "did:jig:zA", b"a1", 100);
        a.channel_id = "c1";
        assert!(matches!(
            store.release_key_package(&a).unwrap(),
            Release::Released { .. }
        ));
        a.channel_id = "c2";
        a.request_hash = b"a2";
        assert!(matches!(
            store.release_key_package(&a).unwrap(),
            Release::Released { .. }
        ));
        a.channel_id = "c3";
        a.request_hash = b"a3";
        assert_eq!(
            store.release_key_package(&a).unwrap(),
            Release::Limited(LimitHit::Requester)
        );
        // per_did is 3: one more requester is served, the next is not.
        let b = ask(did, "did:jig:zB", b"b1", 100);
        assert!(matches!(
            store.release_key_package(&b).unwrap(),
            Release::Released { .. }
        ));
        let c = ask(did, "did:jig:zC", b"c1", 100);
        assert_eq!(
            store.release_key_package(&c).unwrap(),
            Release::Limited(LimitHit::Did)
        );
        // An hour later the limits have room again.
        let c = ask(did, "did:jig:zC", b"c2", 100 + 3601);
        assert!(matches!(
            store.release_key_package(&c).unwrap(),
            Release::Released { .. }
        ));
    }

    #[test]
    fn a_reachability_record_above_i64_max_still_replaces_a_lower_one() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        let edge = i64::MAX as u64;
        assert!(
            store
                .put_reachability(did, edge, b"edge", "did:jig:zserver", 1)
                .unwrap()
        );
        assert!(
            store
                .put_reachability(did, edge + 1, b"past", "did:jig:zserver", 2)
                .unwrap()
        );
        assert!(
            store
                .put_reachability(did, u64::MAX, b"top", "did:jig:zserver", 3)
                .unwrap()
        );
        assert!(
            !store
                .put_reachability(did, edge + 1, b"older", "did:jig:zserver", 4)
                .unwrap()
        );
        assert_eq!(store.reachability(did).unwrap().unwrap(), b"top");
    }

    #[test]
    fn a_repeated_request_keeps_its_answer_after_the_first_leaves_the_window() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        for i in 0..3u8 {
            store
                .insert_key_package(&[b'r', i], did, &[b'k', i], false, i64::from(i))
                .unwrap();
        }
        let first = Release::Released {
            package: vec![b'k', 0],
            last_resort: false,
        };
        let again = Release::Again {
            package: vec![b'k', 0],
            last_resort: false,
        };
        assert_eq!(
            store
                .release_key_package(&ask(did, "did:jig:zA", b"h1", 10_000))
                .unwrap(),
            first
        );
        // h2 inside h1's window: h1's package, and h2 is remembered.
        assert_eq!(
            store
                .release_key_package(&ask(did, "did:jig:zA", b"h2", 10_599))
                .unwrap(),
            again
        );
        // h2 resent once h1 has left the window: still h1's package.
        assert_eq!(
            store
                .release_key_package(&ask(did, "did:jig:zA", b"h2", 10_601))
                .unwrap(),
            again
        );
        assert_eq!(store.key_package_stock(did).unwrap(), (2, false));
        assert_eq!(
            store.key_package_releases(did, 10).unwrap().len(),
            1,
            "one release logged"
        );
    }

    #[test]
    fn a_resent_request_gets_its_own_answer_not_a_later_one() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        for i in 0..3u8 {
            store
                .insert_key_package(&[b'r', i], did, &[b'k', i], false, i64::from(i))
                .unwrap();
        }
        let p = |i: u8| vec![b'k', i];
        assert!(
            matches!(store.release_key_package(&ask(did, "did:jig:zA", b"h1", 1_000)).unwrap(),
            Release::Released { package, .. } if package == p(0))
        );
        // h3 is past h1's window: a new package.
        assert!(
            matches!(store.release_key_package(&ask(did, "did:jig:zA", b"h3", 1_700)).unwrap(),
            Release::Released { package, .. } if package == p(1))
        );
        // h1 resent inside h3's window: h1's own package, not h3's.
        assert!(
            matches!(store.release_key_package(&ask(did, "did:jig:zA", b"h1", 1_701)).unwrap(),
            Release::Again { package, .. } if package == p(0))
        );
    }

    #[test]
    fn a_take_without_repeat_never_hands_one_package_out_twice() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        for i in 0..2u8 {
            store
                .insert_key_package(&[b'r', i], did, &[b'k', i], false, i64::from(i))
                .unwrap();
        }
        let mut a = ask(did, "did:jig:zA", b"t1", 100);
        a.repeat = false;
        a.channel_id = "";
        let one = store.release_key_package(&a).unwrap();
        a.request_hash = b"t2";
        let two = store.release_key_package(&a).unwrap();
        assert_ne!(one, two);
        assert_eq!(store.key_package_stock(did).unwrap(), (0, false));
    }

    #[test]
    fn an_empty_stock_is_reported_as_empty_even_past_a_limit() {
        let store = SqliteStore::open_in_memory().unwrap();
        let full = "did:jig:zFull";
        for i in 0..3u8 {
            store
                .insert_key_package(&[b'r', i], full, &[b'k', i], false, i64::from(i))
                .unwrap();
        }
        // Spend the requester's limit (2) on another DID.
        for (i, c) in ["c1", "c2"].into_iter().enumerate() {
            let hash = [b'h', i as u8];
            let mut a = ask(full, "did:jig:zA", &hash, 100);
            a.channel_id = c;
            assert!(matches!(
                store.release_key_package(&a).unwrap(),
                Release::Released { .. }
            ));
        }
        let mut over = ask(full, "did:jig:zA", b"h9", 100);
        over.channel_id = "c3";
        assert_eq!(
            store.release_key_package(&over).unwrap(),
            Release::Limited(LimitHit::Requester)
        );
        // A DID with nothing here is Empty for the same requester, not Limited.
        let empty = ask("did:jig:zNone", "did:jig:zA", b"h10", 100);
        assert_eq!(store.release_key_package(&empty).unwrap(), Release::Empty);
    }

    #[test]
    fn a_custodian_release_needs_the_listing_it_was_checked_under() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        store
            .insert_key_package(b"r1", did, b"kp1", false, 1)
            .unwrap();
        store
            .put_reachability(did, 1, b"listing", "did:jig:zserver", 1)
            .unwrap();
        // A withdrawal lands between the handler's check and the release.
        store
            .put_reachability(did, 2, b"withdrawal", "did:jig:zserver", 2)
            .unwrap();
        let mut a = ask(did, "did:jig:zA", b"h1", 100);
        a.listing = Some(b"listing");
        assert_eq!(store.release_key_package(&a).unwrap(), Release::NotListed);
        assert_eq!(
            store.key_package_stock(did).unwrap(),
            (1, false),
            "nothing consumed"
        );
        assert!(store.key_package_releases(did, 10).unwrap().is_empty());
        a.listing = Some(b"withdrawal");
        assert!(matches!(
            store.release_key_package(&a).unwrap(),
            Release::Released { .. }
        ));
    }

    /// A member, the server, and a record of the member's that lists or
    /// withdraws the server, signed as they are on the wire (JEP-0017 R2).
    struct R2 {
        did: String,
        server: String,
        key: ed25519_dalek::SigningKey,
    }

    impl R2 {
        fn new() -> Self {
            let key = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
            let did_of = |k: &ed25519_dalek::SigningKey| {
                jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
            };
            let server = did_of(&ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]));
            Self {
                did: did_of(&key),
                server,
                key,
            }
        }

        /// Store a record at `seq` that lists this server, or withdraws it.
        fn reach(&self, store: &SqliteStore, seq: u64, lists_here: bool) {
            let servers = if lists_here {
                vec![(self.server.clone(), "https://here.example".to_string())]
            } else {
                vec![]
            };
            let record = jig_core::naming::ReachabilityRecord::sign(&self.key, servers, seq);
            store
                .put_reachability(&self.did, seq, &record.envelope, &self.server, 1)
                .unwrap();
        }

        fn local_adds(&self, store: &SqliteStore, seq: u64, allow: bool) -> LocalAddsMarker {
            store
                .put_local_adds(&self.did, seq, allow, b"marker", &self.server, 1)
                .unwrap()
        }

        fn stock(&self, store: &SqliteStore) -> Stocked {
            store
                .stock_key_packages(
                    &self.did,
                    &[
                        (b"r1".to_vec(), b"kp1".to_vec(), false),
                        (b"lr".to_vec(), b"kplr".to_vec(), true),
                    ],
                    200,
                    &self.server,
                    true,
                    1,
                )
                .unwrap()
        }

        fn ask<'a>(&'a self, channel_id: &'a str, kind: ReleaseKind) -> ReleaseAsk<'a> {
            ReleaseAsk {
                did: &self.did,
                requester: "did:jig:zA",
                channel_id,
                request_hash: b"h",
                request: b"signed request",
                now: 100,
                repeat_window: 0,
                repeat: false,
                fresh: true,
                per_did: 10,
                per_requester: 10,
                listing: None,
                kind,
                server_did: &self.server,
            }
        }
    }

    #[test]
    fn a_local_adds_marker_is_kept_only_at_a_higher_seq() {
        let store = SqliteStore::open_in_memory().unwrap();
        let r2 = R2::new();
        assert_eq!(store.local_adds(&r2.did).unwrap(), None);
        assert!(!store.local_adds_ended(&r2.did).unwrap());
        let kept = r2.local_adds(&store, 5, false);
        assert_eq!((kept.seq, kept.allow), (5, false));
        // A lower or equal seq changes nothing, and the answer is what holds.
        let kept = r2.local_adds(&store, 5, true);
        assert_eq!((kept.seq, kept.allow), (5, false));
        let kept = r2.local_adds(&store, 4, true);
        assert_eq!((kept.seq, kept.allow), (5, false));
        assert!(store.local_adds_ended(&r2.did).unwrap());
        // `allow = true` at a higher seq undoes it.
        let kept = r2.local_adds(&store, u64::MAX, true);
        assert_eq!((kept.seq, kept.allow), (u64::MAX, true));
        assert!(!store.local_adds_ended(&r2.did).unwrap());
    }

    #[test]
    fn ending_local_adds_alone_keeps_the_stock_for_custody() {
        let store = SqliteStore::open_in_memory().unwrap();
        let r2 = R2::new();
        r2.reach(&store, 1, true);
        assert_eq!(r2.stock(&store), Stocked::Accepted(2));
        r2.local_adds(&store, 1, false);
        assert_eq!(store.key_package_stock(&r2.did).unwrap(), (1, true));
        // Uploads are still accepted: custody may use them.
        assert_eq!(r2.stock(&store), Stocked::Accepted(0), "already held");
    }

    #[test]
    fn custody_and_local_adds_both_ended_delete_the_stock_whichever_comes_second() {
        for r1_first in [true, false] {
            let store = SqliteStore::open_in_memory().unwrap();
            let r2 = R2::new();
            r2.reach(&store, 1, true);
            assert_eq!(r2.stock(&store), Stocked::Accepted(2));
            if r1_first {
                r2.reach(&store, 2, false);
                assert_eq!(store.key_package_stock(&r2.did).unwrap(), (1, true));
                r2.local_adds(&store, 1, false);
            } else {
                r2.local_adds(&store, 1, false);
                assert_eq!(store.key_package_stock(&r2.did).unwrap(), (1, true));
                r2.reach(&store, 2, false);
            }
            assert_eq!(
                store.key_package_stock(&r2.did).unwrap(),
                (0, false),
                "the stock has no use (r1_first = {r1_first})"
            );
            assert_eq!(r2.stock(&store), Stocked::NotStockedHere);
            assert_eq!(store.key_package_stock(&r2.did).unwrap(), (0, false));
        }
    }

    #[test]
    fn uploads_resume_when_either_side_is_undone() {
        for undo_r1 in [true, false] {
            let store = SqliteStore::open_in_memory().unwrap();
            let r2 = R2::new();
            r2.reach(&store, 1, false);
            r2.local_adds(&store, 1, false);
            assert_eq!(r2.stock(&store), Stocked::NotStockedHere);
            if undo_r1 {
                r2.reach(&store, 2, true);
            } else {
                r2.local_adds(&store, 2, true);
            }
            // Nothing was stocked before both were ended: both references
            // are fresh.
            assert_eq!(
                r2.stock(&store),
                Stocked::Accepted(2),
                "undo_r1 = {undo_r1}"
            );
        }
    }

    /// Ending the stock keeps the rows of last-resort packages, the retired
    /// and the one in use, as consumed: both went out to requesters, whose
    /// copies must not be uploadable once uploads resume, since their owner
    /// deleted the keys (rule 32). A fresh one is taken.
    #[test]
    fn last_resort_packages_stay_retired_through_an_ended_stock() {
        let store = SqliteStore::open_in_memory().unwrap();
        let r2 = R2::new();
        let upload = |r: &[u8], p: &[u8], signed| {
            store
                .stock_key_packages(
                    &r2.did,
                    &[(r.to_vec(), p.to_vec(), true)],
                    200,
                    &r2.server,
                    signed,
                    1,
                )
                .unwrap()
        };
        assert_eq!(upload(b"L0", b"kpL0", false), Stocked::Accepted(1));
        assert_eq!(upload(b"L1", b"kpL1", true), Stocked::Accepted(1));
        r2.reach(&store, 1, false);
        r2.local_adds(&store, 1, false);
        assert_eq!(store.key_package_stock(&r2.did).unwrap(), (0, false));
        r2.local_adds(&store, 2, true);
        for (r, p) in [(b"L0", b"kpL0"), (b"L1", b"kpL1")] {
            assert_eq!(upload(r, p, false), Stocked::Accepted(0));
            assert_eq!(upload(r, p, true), Stocked::Accepted(0));
        }
        assert_eq!(store.key_package_stock(&r2.did).unwrap(), (0, false));
        assert_eq!(upload(b"L2", b"kpL2", false), Stocked::Accepted(1));
        assert_eq!(store.key_package_stock(&r2.did).unwrap(), (0, true));
    }

    #[test]
    fn a_local_take_under_ended_local_adds_releases_nothing() {
        let store = SqliteStore::open_in_memory().unwrap();
        let r2 = R2::new();
        r2.stock(&store);
        r2.local_adds(&store, 1, false);
        assert_eq!(
            store
                .release_key_package(&r2.ask("", ReleaseKind::Local))
                .unwrap(),
            Release::LocalAddsEnded
        );
        assert_eq!(store.key_package_stock(&r2.did).unwrap(), (1, true));
        assert!(store.key_package_releases(&r2.did, 10).unwrap().is_empty());
        r2.local_adds(&store, 2, true);
        assert!(matches!(
            store
                .release_key_package(&r2.ask("", ReleaseKind::Local))
                .unwrap(),
            Release::Released { .. }
        ));
    }

    /// Custody under R2 is refused only for a channel this server sequences:
    /// one another server sequences, or one it does not know, is released
    /// (JEP-0017 rule 16). A `member-add` to a channel sequenced here is
    /// refused at ingest whatever the package's source.
    #[test]
    fn custody_under_ended_local_adds_is_refused_only_for_channels_sequenced_here() {
        let store = SqliteStore::open_in_memory().unwrap();
        let r2 = R2::new();
        let mut here = sample_channel("chan-here", "#here");
        here.sequencer_did = r2.server.clone();
        store.upsert_channel(&here).unwrap();
        store
            .upsert_channel(&sample_channel("chan-legacy", "#legacy"))
            .unwrap();
        let mut elsewhere = sample_channel("chan-elsewhere", "#elsewhere");
        elsewhere.sequencer_did = "did:jig:zelsewhere".to_string();
        store.upsert_channel(&elsewhere).unwrap();
        r2.stock(&store);
        r2.local_adds(&store, 1, false);
        for channel in ["chan-here", "chan-legacy"] {
            assert_eq!(
                store
                    .release_key_package(&r2.ask(channel, ReleaseKind::Custody))
                    .unwrap(),
                Release::LocalAddsEnded,
                "{channel}"
            );
        }
        for channel in ["chan-elsewhere", "chan-unknown"] {
            let mut ask = r2.ask(channel, ReleaseKind::Custody);
            let hash = format!("h-{channel}");
            ask.request_hash = hash.as_bytes();
            assert!(
                matches!(
                    store.release_key_package(&ask).unwrap(),
                    Release::Released { .. } | Release::Again { .. }
                ),
                "{channel}"
            );
        }
    }

    #[test]
    fn a_release_kind_parses_strictly() {
        assert_eq!(ReleaseKind::parse("custody"), Some(ReleaseKind::Custody));
        assert_eq!(ReleaseKind::parse("local"), Some(ReleaseKind::Local));
        for bad in ["", "Custody", "remote", "local "] {
            assert_eq!(ReleaseKind::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_release_row_of_unknown_kind_is_an_error_not_a_default() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        store
            .insert_key_package(b"r1", did, b"kp1", false, 1)
            .unwrap();
        store
            .release_key_package(&ask(did, "did:jig:zA", b"h1", 100))
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute("UPDATE kp_releases SET kind = 'remote'", [])
            .unwrap();
        assert!(store.key_package_releases(did, 10).is_err());
    }

    #[test]
    fn a_reachability_record_is_replaced_only_by_a_higher_seq() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zD";
        assert_eq!(store.reachability(did).unwrap(), None);
        assert!(
            store
                .put_reachability(did, 5, b"five", "did:jig:zserver", 1)
                .unwrap()
        );
        assert!(
            !store
                .put_reachability(did, 5, b"other five", "did:jig:zserver", 2)
                .unwrap()
        );
        assert!(
            !store
                .put_reachability(did, 4, b"four", "did:jig:zserver", 3)
                .unwrap()
        );
        assert_eq!(store.reachability(did).unwrap().unwrap(), b"five");
        assert!(
            store
                .put_reachability(did, 6, b"six", "did:jig:zserver", 4)
                .unwrap()
        );
        assert_eq!(store.reachability(did).unwrap().unwrap(), b"six");
    }

    #[test]
    fn key_packages_are_consumed_once_and_last_resort_never() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zBob";
        assert!(
            store
                .insert_key_package(b"r1", did, b"kp1", false, 1)
                .unwrap()
        );
        assert!(
            store
                .insert_key_package(b"r2", did, b"kp2", false, 2)
                .unwrap()
        );
        assert!(
            store
                .insert_key_package(b"lr", did, b"kpL", true, 3)
                .unwrap()
        );
        assert!(
            !store
                .insert_key_package(b"r1", did, b"kp1", false, 9)
                .unwrap(),
            "a package is stored once"
        );
        assert_eq!(store.key_package_stock(did).unwrap(), (2, true));
        // Every take goes through the release path; these are a server's own.
        let take = |hash: &[u8], now: i64| {
            let mut a = ask(did, "did:jig:zAsker", hash, now);
            a.repeat = false;
            a.channel_id = "";
            a.per_did = 100;
            a.per_requester = 100;
            match store.release_key_package(&a).unwrap() {
                Release::Released { package, .. } => Some(package),
                Release::Empty => None,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(take(b"t1", 10).unwrap(), b"kp1");
        assert_eq!(take(b"t2", 11).unwrap(), b"kp2");
        assert_eq!(take(b"t3", 12).unwrap(), b"kpL");
        assert_eq!(take(b"t4", 13).unwrap(), b"kpL");
        assert_eq!(store.key_package_stock(did).unwrap(), (0, true));
        assert!(
            !store
                .insert_key_package(b"r1", did, b"kp1", false, 14)
                .unwrap(),
            "a consumed package cannot be uploaded again"
        );
        let mut a = ask("did:jig:zNobody", "did:jig:zAsker", b"t5", 15);
        a.repeat = false;
        assert_eq!(store.release_key_package(&a).unwrap(), Release::Empty);
    }

    #[test]
    fn insert_and_get_block_round_trip() {
        let store = SqliteStore::open_in_memory().unwrap();
        let b = sample_block("bafy_test", Some("ch_hello"));
        store.insert_block(&b).unwrap();
        let fetched = store.get_block(&b.cid).unwrap().unwrap();
        assert_eq!(fetched, b);
    }

    #[test]
    fn get_block_returns_none_for_unknown_cid() {
        let store = SqliteStore::open_in_memory().unwrap();
        assert!(store.get_block("bafy_missing").unwrap().is_none());
    }

    #[test]
    fn count_distinct_render_hashes_supports_parity_query() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .insert_block(&sample_block("bafy_x", Some("#h")))
            .unwrap();
        store
            .insert_receipt(&sample_receipt(
                "r1",
                "bafy_x",
                "did:jig:zA",
                Some("hash-1"),
            ))
            .unwrap();
        store
            .insert_receipt(&sample_receipt(
                "r2",
                "bafy_x",
                "did:jig:zB",
                Some("hash-1"),
            ))
            .unwrap();
        store
            .insert_receipt(&sample_receipt(
                "r3",
                "bafy_x",
                "did:jig:zC",
                Some("hash-2"),
            ))
            .unwrap();
        // 2 distinct hashes — divergent!
        assert_eq!(store.count_distinct_render_hashes("bafy_x").unwrap(), 2);
    }

    #[test]
    fn count_distinct_render_hashes_ignores_synthetic_null_receipts() {
        let store = SqliteStore::open_in_memory().unwrap();
        store.insert_block(&sample_block("bafy_y", None)).unwrap();
        // 3 receipts, but all have render_hash = NULL (synthetic)
        store
            .insert_receipt(&sample_receipt("r1", "bafy_y", "did:jig:zA", None))
            .unwrap();
        store
            .insert_receipt(&sample_receipt("r2", "bafy_y", "did:jig:zB", None))
            .unwrap();
        store
            .insert_receipt(&sample_receipt("r3", "bafy_y", "did:jig:zC", None))
            .unwrap();
        assert_eq!(store.count_distinct_render_hashes("bafy_y").unwrap(), 0);
    }

    #[test]
    fn receipts_unique_per_block_and_server() {
        let store = SqliteStore::open_in_memory().unwrap();
        store.insert_block(&sample_block("bafy_z", None)).unwrap();
        store
            .insert_receipt(&sample_receipt("r1", "bafy_z", "did:jig:zA", Some("h")))
            .unwrap();
        // Same (block_cid, server_id) — must fail uniqueness
        let dup = sample_receipt("r2", "bafy_z", "did:jig:zA", Some("h"));
        assert!(store.insert_receipt(&dup).is_err());
    }

    #[test]
    fn upsert_and_get_channel_by_slug() {
        let store = SqliteStore::open_in_memory().unwrap();
        let ch = StoredChannel {
            id: "ch_id_1".to_string(),
            slug: "#hello".to_string(),
            visibility: "open".to_string(),
            created_at: 0,
            owner_did: "did:jig:zOwner".to_string(),
            suite: "none".to_string(),
            sequencer_did: String::new(),
            co_owners: Vec::new(),
            tiering: ChannelTiering::current("open", "none"),
        };
        store.upsert_channel(&ch).unwrap();
        let fetched = store.get_channel_by_slug("#hello").unwrap().unwrap();
        assert_eq!(fetched, ch);
    }

    fn sample_membership(channel_id: &str, member_did: &str) -> StoredMembership {
        StoredMembership {
            channel_id: channel_id.to_string(),
            member_did: member_did.to_string(),
            role: "member".to_string(),
            joined_at: 0,
            source_block_cid: "bafyseed".to_string(),
        }
    }

    #[test]
    fn is_member_finds_a_member_and_refuses_a_stranger() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_channel(&sample_channel("bafychannelcid", "#private"))
            .unwrap();
        store
            .upsert_membership(&sample_membership("bafychannelcid", "did:jig:zMember"))
            .unwrap();

        assert!(store.is_member("#private", "did:jig:zMember").unwrap());
        assert!(!store.is_member("#private", "did:jig:zStranger").unwrap());
    }

    /// The regression this method exists to prevent: memberships are keyed by
    /// the channel's CID, not its slug. A lookup that forwards the slug straight
    /// to the memberships table compiles, matches nothing, and denies every
    /// legitimate member — a silent wrong answer, the worst kind.
    #[test]
    fn remove_membership_deletes_the_row_and_reports_it() {
        let s = SqliteStore::open_in_memory().unwrap();
        s.upsert_channel(&StoredChannel {
            id: "bafy-c".into(),
            slug: "#c".into(),
            visibility: "restricted".into(),
            created_at: 0,
            owner_did: "did:jig:zOwner".into(),
            suite: "none".to_string(),
            sequencer_did: String::new(),
            co_owners: Vec::new(),
            tiering: ChannelTiering::current("restricted", "none"),
        })
        .unwrap();
        s.upsert_membership(&StoredMembership {
            channel_id: "bafy-c".into(),
            member_did: "did:jig:zM".into(),
            role: "member".into(),
            joined_at: 0,
            source_block_cid: "bafy-add".into(),
        })
        .unwrap();
        assert!(s.is_member("#c", "did:jig:zM").unwrap());

        assert!(s.remove_membership("#c", "did:jig:zM").unwrap());
        assert!(!s.is_member("#c", "did:jig:zM").unwrap());
        assert!(
            !s.remove_membership("#c", "did:jig:zM").unwrap(),
            "removing twice reports that nothing was there"
        );
        assert!(!s.remove_membership("#nope", "did:jig:zM").unwrap());
    }

    #[test]
    fn is_member_resolves_slug_to_channel_id_first() {
        let store = SqliteStore::open_in_memory().unwrap();
        // The id and the slug are deliberately unequal, so a lookup that used
        // the slug would find nothing.
        store
            .upsert_channel(&sample_channel("bafyrealcid", "#private"))
            .unwrap();
        store
            .upsert_membership(&sample_membership("bafyrealcid", "did:jig:zMember"))
            .unwrap();

        assert!(
            store.is_member("#private", "did:jig:zMember").unwrap(),
            "is_member must resolve the slug to the channel id before querying \
             memberships — see the CID-keying regression at ingest.rs:1076"
        );
    }

    #[test]
    fn is_member_is_false_for_an_unknown_channel() {
        let store = SqliteStore::open_in_memory().unwrap();
        assert!(!store.is_member("#nope", "did:jig:zAnyone").unwrap());
    }

    /// An archived channel has no members. `get_channel_by_slug` excludes
    /// archived rows, and failing closed is right for an authorization input.
    #[test]
    fn is_member_is_false_once_the_channel_is_archived() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_channel(&sample_channel("bafycid", "#doomed"))
            .unwrap();
        store
            .upsert_membership(&sample_membership("bafycid", "did:jig:zMember"))
            .unwrap();
        assert!(
            store.is_member("#doomed", "did:jig:zMember").unwrap(),
            "precondition: membership holds while the channel is live"
        );

        store.archive_channel("#doomed", 1).unwrap();
        assert!(
            !store.is_member("#doomed", "did:jig:zMember").unwrap(),
            "an archived channel must have no members"
        );
    }

    fn sample_channel(id: &str, slug: &str) -> StoredChannel {
        StoredChannel {
            id: id.to_string(),
            slug: slug.to_string(),
            visibility: "open".to_string(),
            created_at: 0,
            owner_did: "did:jig:zOwner".to_string(),
            suite: "none".to_string(),
            sequencer_did: String::new(),
            co_owners: Vec::new(),
            tiering: ChannelTiering::current("open", "none"),
        }
    }

    #[test]
    fn archive_channel_hides_it_from_list_channels() {
        // The user-visible symptom of "there is no way to delete a channel" is
        // that the row stays in `jig channel list` forever. Archiving must fix
        // exactly that.
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_channel(&sample_channel("ch_1", "#keep"))
            .unwrap();
        store
            .upsert_channel(&sample_channel("ch_2", "#scratch"))
            .unwrap();

        assert!(store.archive_channel("#scratch", 1_747_680_000).unwrap());

        let slugs: Vec<String> = store
            .list_channels()
            .unwrap()
            .into_iter()
            .map(|c| c.slug)
            .collect();
        assert_eq!(slugs, vec!["#keep".to_string()]);
    }

    #[test]
    fn archive_channel_keeps_the_row_and_records_when() {
        // Soft delete: the row survives so receipts/blocks referencing the
        // channel CID stay resolvable, and the decision is auditable.
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_channel(&sample_channel("ch_1", "#scratch"))
            .unwrap();

        store.archive_channel("#scratch", 4_242).unwrap();

        assert_eq!(store.channel_archived_at("#scratch").unwrap(), Some(4_242));
        let row = store
            .get_channel_by_slug_including_archived("#scratch")
            .unwrap()
            .expect("archived channel row must still exist");
        assert_eq!(row.id, "ch_1");
        assert_eq!(
            store.list_channels_including_archived().unwrap().len(),
            1,
            "archived channels must remain visible to diagnostics"
        );
    }

    #[test]
    fn archived_channel_is_not_resolvable_as_an_active_channel() {
        // member-add / channel-promote resolve via get_channel_by_slug; an
        // archived channel must read as absent so those ops fail loudly.
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_channel(&sample_channel("ch_1", "#scratch"))
            .unwrap();
        store.archive_channel("#scratch", 1).unwrap();
        assert!(store.get_channel_by_slug("#scratch").unwrap().is_none());
    }

    #[test]
    fn archive_channel_reports_false_for_an_unknown_slug() {
        // A silent Ok on a nonexistent channel would let the CLI print
        // "deleted" for a typo'd slug.
        let store = SqliteStore::open_in_memory().unwrap();
        assert!(!store.archive_channel("#never-existed", 1).unwrap());
        assert_eq!(store.channel_archived_at("#never-existed").unwrap(), None);
    }

    #[test]
    fn archive_channel_reports_false_when_already_archived() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_channel(&sample_channel("ch_1", "#scratch"))
            .unwrap();
        assert!(store.archive_channel("#scratch", 10).unwrap());
        assert!(!store.archive_channel("#scratch", 20).unwrap());
        assert_eq!(
            store.channel_archived_at("#scratch").unwrap(),
            Some(10),
            "re-archiving must not rewrite the original timestamp"
        );
    }

    /// Pins the history decision: archiving a channel destroys NO blocks.
    /// If a future change makes delete cascade to `blocks`, this fails.
    #[test]
    fn archiving_a_channel_destroys_no_message_history() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_channel(&sample_channel("ch_1", "#scratch"))
            .unwrap();
        store
            .insert_block(&sample_block("bafy_msg_1", Some("ch_1")))
            .unwrap();
        store
            .insert_receipt(&sample_receipt("r_1", "bafy_msg_1", "srv", None))
            .unwrap();

        store.archive_channel("#scratch", 1).unwrap();

        assert!(store.get_block("bafy_msg_1").unwrap().is_some());
        assert_eq!(
            store
                .list_blocks_by_channel("#scratch", 100, None)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(store.get_receipts_for_block("bafy_msg_1").unwrap().len(), 1);
    }

    #[test]
    fn upsert_channel_does_not_resurrect_an_archived_channel() {
        // upsert_channel is the channel-create effect path; it must not be an
        // accidental un-archive, or replaying an old create block would undo
        // a deliberate delete.
        let store = SqliteStore::open_in_memory().unwrap();
        let ch = sample_channel("ch_1", "#scratch");
        store.upsert_channel(&ch).unwrap();
        store.archive_channel("#scratch", 7).unwrap();
        store.upsert_channel(&ch).unwrap();
        assert_eq!(store.channel_archived_at("#scratch").unwrap(), Some(7));
    }

    #[test]
    fn upsert_membership_idempotent() {
        let store = SqliteStore::open_in_memory().unwrap();
        let m = StoredMembership {
            channel_id: "ch_id_1".to_string(),
            member_did: "did:jig:zDj".to_string(),
            role: "owner".to_string(),
            joined_at: 100,
            source_block_cid: "bafy_create".to_string(),
        };
        store.upsert_membership(&m).unwrap();
        store.upsert_membership(&m).unwrap(); // idempotent
        let members = store.list_members("ch_id_1").unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0], m);
    }

    #[test]
    fn upsert_peer_updates_status_on_conflict() {
        let store = SqliteStore::open_in_memory().unwrap();
        let p1 = StoredPeer {
            server_url: "wss://peer-a".to_string(),
            server_did: "did:jig:zA".to_string(),
            last_handshake_cid: Some("bafy_hello1".to_string()),
            status: "active".to_string(),
            alias: Some("a.jig".to_string()),
        };
        store.upsert_peer(&p1).unwrap();
        let p2 = StoredPeer {
            status: "disconnected".to_string(),
            ..p1.clone()
        };
        store.upsert_peer(&p2).unwrap();
        let peers = store.list_peers().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].status, "disconnected");
    }

    #[test]
    fn find_alias_attestation_respects_validity_window() {
        let store = SqliteStore::open_in_memory().unwrap();
        let a = StoredAliasAttestation {
            did: "did:jig:zDj".to_string(),
            alias: "dj@dj.jig".to_string(),
            ns_did: "did:jig:zNs".to_string(),
            valid_from: 1000,
            valid_until: 2000,
            attestation_bytes: b"{}".to_vec(),
        };
        store.upsert_alias_attestation(&a).unwrap();
        assert!(
            store
                .find_alias_attestation("dj@dj.jig", 1500)
                .unwrap()
                .is_some()
        );
        // Before the window
        assert!(
            store
                .find_alias_attestation("dj@dj.jig", 500)
                .unwrap()
                .is_none()
        );
        // After the window (valid_until is exclusive)
        assert!(
            store
                .find_alias_attestation("dj@dj.jig", 2000)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn list_alias_attestations_returns_only_valid_window_rows() {
        let store = SqliteStore::open_in_memory().unwrap();
        let now = 1000_i64;

        // Valid (now is between valid_from and valid_until)
        store
            .upsert_alias_attestation(&StoredAliasAttestation {
                did: "did:jig:zA".into(),
                alias: "a@dj.jig".into(),
                ns_did: "did:jig:zNs".into(),
                valid_from: 500,
                valid_until: 2000,
                attestation_bytes: b"{}".to_vec(),
            })
            .unwrap();

        // Expired (valid_until <= now)
        store
            .upsert_alias_attestation(&StoredAliasAttestation {
                did: "did:jig:zB".into(),
                alias: "b@dj.jig".into(),
                ns_did: "did:jig:zNs".into(),
                valid_from: 100,
                valid_until: 500,
                attestation_bytes: b"{}".to_vec(),
            })
            .unwrap();

        // Future (valid_from > now)
        store
            .upsert_alias_attestation(&StoredAliasAttestation {
                did: "did:jig:zC".into(),
                alias: "c@dj.jig".into(),
                ns_did: "did:jig:zNs".into(),
                valid_from: 2000,
                valid_until: 3000,
                attestation_bytes: b"{}".to_vec(),
            })
            .unwrap();

        let valid = store.list_alias_attestations(now).unwrap();
        assert_eq!(valid.len(), 1);
        assert_eq!(valid[0].alias, "a@dj.jig");
    }

    #[test]
    fn tofu_keys_lock_on_first_insert() {
        let store = SqliteStore::open_in_memory().unwrap();
        let key = StoredTofuKey {
            local_nickname: "dj".to_string(),
            did: "did:jig:zDj".to_string(),
            first_seen_at: 100,
            locked: true,
        };
        store.insert_tofu_key(&key).unwrap();
        let fetched = store.get_tofu_key("dj").unwrap().unwrap();
        assert_eq!(fetched, key);
        // Inserting a different DID for same nickname — must fail (PRIMARY KEY)
        let conflict = StoredTofuKey {
            local_nickname: "dj".to_string(),
            did: "did:jig:zOther".to_string(),
            first_seen_at: 200,
            locked: true,
        };
        assert!(store.insert_tofu_key(&conflict).is_err());
    }

    #[test]
    fn cursor_upsert_and_get_round_trip() {
        let store = SqliteStore::open_in_memory().unwrap();
        let c = StoredCursor {
            peer_server_url: "wss://peer-a".to_string(),
            origin_did: "did:jig:zOrigin".to_string(),
            last_hlc_wall_ms: 1747680000000,
            last_hlc_logical: 7,
        };
        store.upsert_cursor(&c).unwrap();
        // Update
        let c2 = StoredCursor {
            last_hlc_logical: 9,
            ..c.clone()
        };
        store.upsert_cursor(&c2).unwrap();
        let fetched = store
            .get_cursor("wss://peer-a", "did:jig:zOrigin")
            .unwrap()
            .unwrap();
        assert_eq!(fetched.last_hlc_logical, 9);
    }

    #[test]
    fn bridge_kv_put_get_expiry_delete_sweep() {
        let s = SqliteStore::open_in_memory().unwrap();
        // put + get (no expiry)
        s.bridge_kv_put(
            "email",
            "addrbook",
            "alice@example.com",
            b"did:jig:zS",
            None,
        )
        .unwrap();
        assert_eq!(
            s.bridge_kv_get("email", "addrbook", "alice@example.com", 0)
                .unwrap()
                .as_deref(),
            Some(&b"did:jig:zS"[..])
        );
        // expiry: now past expires_at -> None
        s.bridge_kv_put("email", "addrbook", "bob@example.com", b"x", Some(50))
            .unwrap();
        assert!(
            s.bridge_kv_get("email", "addrbook", "bob@example.com", 100)
                .unwrap()
                .is_none()
        );
        // but readable before expiry
        assert!(
            s.bridge_kv_get("email", "addrbook", "bob@example.com", 10)
                .unwrap()
                .is_some()
        );
        // sweep removes expired
        let removed = s.bridge_kv_sweep("email", "addrbook", 100).unwrap();
        assert_eq!(removed, 1);
        // delete
        s.bridge_kv_delete("email", "addrbook", "alice@example.com")
            .unwrap();
        assert!(
            s.bridge_kv_get("email", "addrbook", "alice@example.com", 0)
                .unwrap()
                .is_none()
        );
    }

    // ---- bundled SQLite ----------------------------------------------------

    /// The bundled SQLite must be at least 3.54.1, the release that carries
    /// the CVE-2026-119375 / RUSTSEC-2026-0459 fix (#381). The workspace pins
    /// rusqlite with `bundled`, so a later rusqlite or libsqlite3-sys bump that
    /// shipped an older SQLite would regress that fix with nothing else failing.
    /// Every crate here links this one SQLite, so one check covers them all.
    #[test]
    fn bundled_sqlite_carries_the_381_fix() {
        const FLOOR: i32 = 3_054_001;
        let linked = rusqlite::version_number();
        assert!(
            linked >= FLOOR,
            "bundled SQLite {} is older than 3.54.1 ({FLOOR}); see #381",
            rusqlite::version(),
        );
        // The engine a connection actually runs, not only the library constant.
        let conn = rusqlite::Connection::open_in_memory().expect("open");
        let reported: String = conn
            .query_row("SELECT sqlite_version()", [], |row| row.get(0))
            .expect("sqlite_version()");
        assert_eq!(reported, rusqlite::version());
    }

    // ---- connection pragmas ---------------------------------------------

    #[test]
    fn file_backed_store_opens_in_wal_mode_with_busy_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("jig.sqlite")).unwrap();
        let conn = store.conn.lock().unwrap();

        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        let busy_ms: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert!(busy_ms >= 1000, "busy_timeout too small: {busy_ms}ms");
    }

    #[test]
    fn writer_is_not_blocked_by_a_concurrent_open_reader() {
        // Under the default rollback journal an open read transaction holds a
        // SHARED lock, so a second connection's commit fails with SQLITE_BUSY.
        // WAL lets the two coexist — this is the regression this test pins.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jig.sqlite");
        let reader = SqliteStore::open(&path).unwrap();
        let writer = SqliteStore::open(&path).unwrap();

        let rconn = reader.conn.lock().unwrap();
        rconn.execute_batch("BEGIN").unwrap();
        let _: i64 = rconn
            .query_row("SELECT COUNT(*) FROM blocks", [], |r| r.get(0))
            .unwrap();

        writer
            .insert_block(&sample_block("bafy_concurrent", Some("#h")))
            .expect("write must succeed while a reader transaction is open");

        rconn.execute_batch("COMMIT").unwrap();
        drop(rconn);

        assert!(reader.get_block("bafy_concurrent").unwrap().is_some());
    }

    // ---- list_blocks_by_channel ------------------------------------------

    /// Blocks share a wall clock so ordering is decided by `hlc_logical` —
    /// exactly the tie-break the `blocks_channel_hlc_cid` index encodes.
    fn timeline_block(cid: &str, channel: &str, logical: u32) -> StoredBlock {
        StoredBlock {
            hlc_logical: logical,
            ..sample_block(cid, Some(&timeline_channel_id(channel)))
        }
    }

    /// The id the timeline tests give the channel with this slug: blocks are
    /// keyed by it, and the slug-taking readers resolve to it.
    fn timeline_channel_id(slug: &str) -> String {
        format!("bafy_create_{}", slug.trim_start_matches('#'))
    }

    fn seed_timeline_channel(store: &SqliteStore, slug: &str) {
        store
            .upsert_channel(&sample_channel(&timeline_channel_id(slug), slug))
            .unwrap();
    }

    fn seed_two_channel_timeline(store: &SqliteStore) {
        seed_timeline_channel(store, "#hello");
        seed_timeline_channel(store, "#other");
        for (cid, channel, logical) in [
            ("bafy_h1", "#hello", 0),
            ("bafy_o1", "#other", 0),
            ("bafy_h2", "#hello", 1),
            ("bafy_o2", "#other", 1),
            ("bafy_h3", "#hello", 2),
        ] {
            store
                .insert_block(&timeline_block(cid, channel, logical))
                .unwrap();
        }
    }

    #[test]
    fn list_blocks_by_channel_returns_only_that_channel_oldest_first() {
        let store = SqliteStore::open_in_memory().unwrap();
        seed_two_channel_timeline(&store);

        let cids: Vec<String> = store
            .list_blocks_by_channel("#hello", 50, None)
            .unwrap()
            .into_iter()
            .map(|b| b.cid)
            .collect();
        assert_eq!(cids, vec!["bafy_h1", "bafy_h2", "bafy_h3"]);
    }

    #[test]
    fn list_blocks_by_channel_keeps_the_newest_blocks_when_limit_truncates() {
        // A chat pane wants the tail of the timeline, rendered oldest-at-top.
        let store = SqliteStore::open_in_memory().unwrap();
        seed_two_channel_timeline(&store);

        let cids: Vec<String> = store
            .list_blocks_by_channel("#hello", 2, None)
            .unwrap()
            .into_iter()
            .map(|b| b.cid)
            .collect();
        assert_eq!(cids, vec!["bafy_h2", "bafy_h3"]);
    }

    #[test]
    fn list_blocks_by_channel_clamps_limit_to_max_history_limit() {
        let store = SqliteStore::open_in_memory().unwrap();
        seed_timeline_channel(&store, "#hello");
        for i in 0..(MAX_HISTORY_LIMIT + 25) {
            store
                .insert_block(&timeline_block(&format!("bafy_{i:04}"), "#hello", i as u32))
                .unwrap();
        }
        let got = store
            .list_blocks_by_channel("#hello", usize::MAX, None)
            .unwrap();
        assert_eq!(got.len(), MAX_HISTORY_LIMIT);
        // Clamping keeps the newest window, so the last block is the newest one.
        assert_eq!(got.last().unwrap().cid, format!("bafy_{:04}", 224));
    }

    #[test]
    fn list_blocks_by_channel_returns_empty_for_unknown_slug() {
        let store = SqliteStore::open_in_memory().unwrap();
        seed_two_channel_timeline(&store);
        assert!(
            store
                .list_blocks_by_channel("#nope", 50, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn list_blocks_by_channel_since_hlc_pages_forward_from_the_cursor() {
        let store = SqliteStore::open_in_memory().unwrap();
        seed_two_channel_timeline(&store);
        let first = store.list_blocks_by_channel("#hello", 50, None).unwrap();
        let cursor = HlcPoint {
            wall_ms: first[0].hlc_wall_ms,
            logical: first[0].hlc_logical,
        };

        let cids: Vec<String> = store
            .list_blocks_by_channel("#hello", 50, Some(cursor))
            .unwrap()
            .into_iter()
            .map(|b| b.cid)
            .collect();
        assert_eq!(cids, vec!["bafy_h2", "bafy_h3"], "cursor is exclusive");
    }

    #[test]
    fn list_blocks_before_pages_backwards_without_gaps_or_overlap() {
        let store = SqliteStore::open_in_memory().unwrap();
        seed_two_channel_timeline(&store);
        let page = |before: &str, limit| -> Option<Vec<String>> {
            store
                .list_blocks_before("#hello", limit, before)
                .unwrap()
                .map(|blocks| blocks.into_iter().map(|b| b.cid).collect())
        };
        assert_eq!(page("bafy_h3", 1), Some(vec!["bafy_h2".to_string()]));
        assert_eq!(
            page("bafy_h3", 50),
            Some(vec!["bafy_h1".to_string(), "bafy_h2".to_string()])
        );
        assert_eq!(page("bafy_h1", 50), Some(vec![]), "the start of history");
        assert_eq!(page("bafy_o2", 50), None, "another channel's block");
        assert_eq!(page("bafy_nope", 50), None, "an unknown block");
    }

    /// The size window names the blocks the history window would load, in
    /// the same order, with what each stores: so a page chosen from it is a
    /// prefix of the page the full query returns.
    #[test]
    fn the_size_window_is_the_history_window_without_the_blocks() {
        let store = SqliteStore::open_in_memory().unwrap();
        seed_timeline_channel(&store, "#tie");
        for cid in ["bafy_t1", "bafy_t2", "bafy_t3", "bafy_t4", "bafy_t5"] {
            store.insert_block(&timeline_block(cid, "#tie", 0)).unwrap();
        }
        let id = store
            .get_channel_by_slug_including_archived("#tie")
            .unwrap()
            .unwrap()
            .id;
        // A receipt counts toward its block's size, on every path.
        store
            .insert_receipt(&sample_receipt("bafy_r4", "bafy_t4", "srv", None))
            .unwrap();
        let receipt_len = sample_receipt("", "", "", None).receipt_bytes.len();
        let stored = |block: &StoredBlock| {
            let receipts = if block.cid == "bafy_t4" {
                receipt_len
            } else {
                0
            };
            block.bundle_bytes.len() + block.sender_sig.len() + receipts
        };
        let check = |rows: Vec<StoredBlock>, sizes: Vec<(String, u64)>| {
            let newest_first: Vec<&StoredBlock> = rows.iter().rev().collect();
            assert_eq!(
                sizes
                    .iter()
                    .map(|(cid, _)| cid.as_str())
                    .collect::<Vec<_>>(),
                newest_first
                    .iter()
                    .map(|b| b.cid.as_str())
                    .collect::<Vec<_>>(),
            );
            for ((_, size), block) in sizes.iter().zip(newest_first) {
                assert_eq!(*size as usize, stored(block), "{}", block.cid);
            }
        };
        check(
            store.list_blocks_by_channel_id(&id, 3, None).unwrap(),
            store.history_window_sizes(&id, 3, None).unwrap().unwrap(),
        );
        for before in ["bafy_t5", "bafy_t3", "bafy_t1"] {
            check(
                store
                    .list_blocks_before_by_channel_id(&id, 2, before)
                    .unwrap()
                    .unwrap(),
                store
                    .history_window_sizes(&id, 2, Some(before))
                    .unwrap()
                    .unwrap(),
            );
        }
        assert_eq!(
            store
                .history_window_sizes(&id, 2, Some("bafy_nope"))
                .unwrap(),
            None
        );
        // Forward from a cursor (`after`), the window is oldest first: the
        // same rows as the forward list; `check` takes rows oldest first and
        // sizes newest first, so the sizes are reversed for it.
        for after in ["bafy_t1", "bafy_t3"] {
            let rows = store
                .list_blocks_after_by_channel_id(&id, 2, after)
                .unwrap()
                .unwrap();
            let mut sizes = store
                .history_after_window_sizes(&id, 2, after)
                .unwrap()
                .unwrap();
            sizes.reverse();
            check(rows, sizes);
        }
        assert_eq!(
            store
                .history_after_window_sizes(&id, 2, "bafy_nope")
                .unwrap(),
            None
        );

        // The same channel, sequenced: the window goes by `seq`. The size
        // query reads no record, so placeholder records will do.
        {
            let conn = store.conn.lock().unwrap();
            for (seq, cid) in ["bafy_t1", "bafy_t2", "bafy_t3", "bafy_t4", "bafy_t5"]
                .iter()
                .enumerate()
            {
                conn.execute(
                    "INSERT INTO ingest_records (block_cid, channel_id, seq, record) \
                     VALUES (?1, ?2, ?3, x'00')",
                    params![cid, id, seq as i64],
                )
                .unwrap();
            }
        }
        let sizes = store.history_window_sizes(&id, 3, None).unwrap().unwrap();
        assert_eq!(
            sizes.iter().map(|(c, _)| c.as_str()).collect::<Vec<_>>(),
            ["bafy_t5", "bafy_t4", "bafy_t3"]
        );
        let t4 = store.get_block("bafy_t4").unwrap().unwrap();
        assert_eq!(sizes[1].1 as usize, stored(&t4));
    }

    #[test]
    fn list_blocks_after_pages_forwards_without_gaps_or_overlap() {
        let store = SqliteStore::open_in_memory().unwrap();
        seed_two_channel_timeline(&store);
        let id = store
            .get_channel_by_slug_including_archived("#hello")
            .unwrap()
            .unwrap()
            .id;
        let page = |after: &str, limit| -> Option<Vec<String>> {
            store
                .list_blocks_after_by_channel_id(&id, limit, after)
                .unwrap()
                .map(|blocks| blocks.into_iter().map(|b| b.cid).collect())
        };
        assert_eq!(page("bafy_h1", 1), Some(vec!["bafy_h2".to_string()]));
        assert_eq!(
            page("bafy_h1", 50),
            Some(vec!["bafy_h2".to_string(), "bafy_h3".to_string()])
        );
        assert_eq!(page("bafy_h3", 50), Some(vec![]), "the newest block");
        assert_eq!(page("bafy_o2", 50), None, "another channel's block");
        assert_eq!(page("bafy_nope", 50), None, "an unknown block");
    }

    #[test]
    fn a_page_boundary_between_identical_hlcs_skips_nothing() {
        // One author, one millisecond: every block shares (wall, logical,
        // origin), and only the CID orders them.
        let store = SqliteStore::open_in_memory().unwrap();
        seed_timeline_channel(&store, "#tie");
        for cid in ["bafy_t1", "bafy_t2", "bafy_t3", "bafy_t4", "bafy_t5"] {
            store.insert_block(&timeline_block(cid, "#tie", 0)).unwrap();
        }
        let cids = |blocks: Vec<StoredBlock>| -> Vec<String> {
            blocks.into_iter().map(|b| b.cid).collect()
        };
        let mut seen = cids(store.list_blocks_by_channel("#tie", 2, None).unwrap());
        assert_eq!(seen, vec!["bafy_t4", "bafy_t5"]);
        loop {
            let older = cids(
                store
                    .list_blocks_before("#tie", 2, &seen[0])
                    .unwrap()
                    .unwrap(),
            );
            if older.is_empty() {
                break;
            }
            seen.splice(0..0, older);
        }
        assert_eq!(
            seen,
            vec!["bafy_t1", "bafy_t2", "bafy_t3", "bafy_t4", "bafy_t5"]
        );
        // Forward from the first, two at a time, meets the same five.
        let id = store
            .get_channel_by_slug_including_archived("#tie")
            .unwrap()
            .unwrap()
            .id;
        let mut forward = vec!["bafy_t1".to_string()];
        loop {
            let newer = cids(
                store
                    .list_blocks_after_by_channel_id(&id, 2, forward.last().unwrap())
                    .unwrap()
                    .unwrap(),
            );
            if newer.is_empty() {
                break;
            }
            forward.extend(newer);
        }
        assert_eq!(forward, seen);
    }

    #[test]
    fn list_blocks_by_channel_since_hlc_takes_the_oldest_page_after_the_cursor() {
        let store = SqliteStore::open_in_memory().unwrap();
        seed_two_channel_timeline(&store);
        let cursor = HlcPoint {
            wall_ms: 1747680000000,
            logical: 0,
        };
        let cids: Vec<String> = store
            .list_blocks_by_channel("#hello", 1, Some(cursor))
            .unwrap()
            .into_iter()
            .map(|b| b.cid)
            .collect();
        assert_eq!(cids, vec!["bafy_h2"]);
    }

    #[test]
    fn list_blocks_by_channel_queries_use_the_blocks_channel_hlc_index() {
        // The index exists precisely for this read path; a regression to a
        // full table scan or a TEMP B-TREE sort would be invisible otherwise.
        let store = SqliteStore::open_in_memory().unwrap();
        let conn = store.conn.lock().unwrap();

        // EXPLAIN QUERY PLAN keeps the statement's bound parameters, so each
        // variant has to be given its full arity before it will step.
        let variants: [(String, Vec<i64>); 4] = [
            (history_sql(false), vec![0, 50]),
            (history_sql(true), vec![0, 0, 0, 50]),
            (history_before_sql(), vec![0, 0, 0, 0, 0, 50]),
            (history_after_sql(), vec![0, 0, 0, 0, 0, 50]),
        ];
        for (sql, args) in variants {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let plan: String = stmt
                .query_map(rusqlite::params_from_iter(args), |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
                .join(" | ");
            assert!(
                plan.contains("blocks_channel_hlc"),
                "query does not use the channel/HLC index: {plan}\nsql: {sql}"
            );
            assert!(
                !plan.contains("TEMP B-TREE"),
                "ORDER BY is not satisfied by the index: {plan}\nsql: {sql}"
            );
        }
    }

    fn att(did: &str, alias: &str, bytes: &[u8]) -> StoredAliasAttestation {
        StoredAliasAttestation {
            did: did.into(),
            alias: alias.into(),
            ns_did: "did:jig:zNs".into(),
            valid_from: 0,
            valid_until: 2000,
            attestation_bytes: bytes.to_vec(),
        }
    }

    fn alias_rows(conn: &Connection) -> Vec<(String, String, String)> {
        conn.prepare("SELECT did, alias, suffix FROM alias_attestations ORDER BY did, suffix")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    /// A nameserver database from before suffixes keyed its aliases by
    /// `(did, ns_did)`. Migration rebuilds the table keyed by suffix and keeps
    /// every row, and running it again changes nothing.
    #[test]
    fn migrate_rekeys_a_pre_existing_alias_table_by_suffix() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE alias_attestations (
                 did TEXT NOT NULL, alias TEXT NOT NULL, ns_did TEXT NOT NULL,
                 valid_from INTEGER NOT NULL, valid_until INTEGER NOT NULL,
                 attestation_bytes BLOB NOT NULL,
                 PRIMARY KEY (did, ns_did)
             );
             INSERT INTO alias_attestations VALUES
                 ('did:jig:zA', 'Alice@dj.jig', 'did:jig:zNs', 0, 2000, x'7b7d'),
                 ('did:jig:zB', 'bare', 'did:jig:zNs', 0, 2000, x'7b7d');",
        )
        .unwrap();

        SqliteStore::migrate(&conn).unwrap();
        let once = alias_rows(&conn);
        SqliteStore::migrate(&conn).unwrap();
        assert_eq!(alias_rows(&conn), once, "a second run is a no-op");
        assert_eq!(
            once,
            [
                ("did:jig:zA".into(), "Alice@dj.jig".into(), "dj.jig".into()),
                ("did:jig:zB".into(), "bare".into(), "".into()),
            ]
        );

        let pk: Vec<String> = conn
            .prepare(
                "SELECT name FROM pragma_table_info('alias_attestations') WHERE pk > 0 ORDER BY pk",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(pk, ["did", "ns_did", "suffix"]);
    }

    #[test]
    fn one_did_holds_a_name_per_suffix() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zA", "dj@a.example", b"1"))
            .unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zA", "dj@b.example", b"2"))
            .unwrap();
        // Same suffix again replaces that suffix's row only.
        store
            .upsert_alias_attestation(&att("did:jig:zA", "deejay@a.example", b"3"))
            .unwrap();

        assert!(
            store
                .find_alias_attestation("dj@a.example", 1000)
                .unwrap()
                .is_none()
        );
        let a = store
            .find_alias_attestation("deejay@a.example", 1000)
            .unwrap()
            .unwrap();
        assert_eq!(a.attestation_bytes, b"3");
        let b = store
            .find_alias_attestation("dj@b.example", 1000)
            .unwrap()
            .unwrap();
        assert_eq!(b.attestation_bytes, b"2");

        let held = |suffix| {
            store
                .alias_held_by("did:jig:zA", "did:jig:zNs", suffix, 1000)
                .unwrap()
        };
        assert_eq!(held("a.example").as_deref(), Some("deejay@a.example"));
        assert_eq!(held("b.example").as_deref(), Some("dj@b.example"));
        assert_eq!(held("c.example"), None);
        assert_eq!(held("B.Example").as_deref(), Some("dj@b.example"));
    }

    #[test]
    fn expiring_a_name_leaves_the_same_did_s_other_suffixes() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zA", "dj@a.example", b"1"))
            .unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zA", "dj@b.example", b"2"))
            .unwrap();
        store
            .expire_alias_attestation("did:jig:zA", "did:jig:zNs", "dj@a.example", 500)
            .unwrap();
        assert!(
            store
                .find_alias_attestation("dj@a.example", 1000)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .find_alias_attestation("dj@b.example", 1000)
                .unwrap()
                .is_some()
        );
    }

    /// A rotation expires the old binding and stores the new one together:
    /// when the second write fails, the first is rolled back, and the name
    /// still resolves to the old DID.
    #[test]
    fn rotating_a_name_is_one_transaction() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zA", "dj@a.example", b"1"))
            .unwrap();
        store
            .rotate_alias_attestation("did:jig:zA", 500, &att("did:jig:zB", "dj@a.example", b"2"))
            .unwrap();
        let held = store.find_alias_attestation("dj@a.example", 1000).unwrap();
        assert_eq!(held.map(|a| a.did).as_deref(), Some("did:jig:zB"));

        // The new binding's write fails: nothing changes.
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER refuse_c BEFORE INSERT ON alias_attestations
                 WHEN NEW.did = 'did:jig:zC'
                 BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            )
            .unwrap();
        assert!(
            store
                .rotate_alias_attestation(
                    "did:jig:zB",
                    700,
                    &att("did:jig:zC", "dj@a.example", b"3")
                )
                .is_err()
        );
        let held = store.find_alias_attestation("dj@a.example", 1000).unwrap();
        assert_eq!(held.map(|a| a.did).as_deref(), Some("did:jig:zB"));
    }

    #[test]
    fn normalize_alias_case_rewrites_only_the_rows_the_caller_selects() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zA", "Alice@A.example", b"legacy"))
            .unwrap();
        // Signed rows are never rewritten, even if their alias had capitals.
        store
            .upsert_alias_attestation(&att("did:jig:zB", "Bob@b.example", b"signed"))
            .unwrap();
        let before = store.find_alias_attestation("Bob@b.example", 1000).unwrap();

        let changed = store
            .normalize_alias_case(|bytes| bytes == b"legacy", 1000)
            .unwrap();
        assert_eq!(changed, 1);
        let alice = store
            .find_alias_attestation("alice@a.example", 1000)
            .unwrap()
            .unwrap();
        assert_eq!(alice.attestation_bytes, b"legacy");
        assert_eq!(
            store.find_alias_attestation("Bob@b.example", 1000).unwrap(),
            before,
            "a signed row comes out byte-identical"
        );
        let conn = store.conn.lock().unwrap();
        assert!(alias_rows(&conn).contains(&(
            "did:jig:zA".into(),
            "alice@a.example".into(),
            "a.example".into()
        )));
        assert!(
            alias_rows(&conn).contains(&(
                "did:jig:zB".into(),
                "Bob@b.example".into(),
                "b.example".into()
            )),
            "the signed row's key is lowercase, its alias untouched"
        );
        drop(conn);
        assert_eq!(
            store.normalize_alias_case(|_| true, 1000).unwrap(),
            1,
            "Bob, once allowed"
        );
        assert_eq!(
            store.normalize_alias_case(|_| true, 1000).unwrap(),
            0,
            "idempotent"
        );
    }

    #[test]
    fn normalize_alias_case_refuses_to_merge_two_holders() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zA", "Alice@a.example", b"x"))
            .unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zB", "alice@a.example", b"x"))
            .unwrap();
        let conn = store.conn.lock().unwrap();
        let before = alias_rows(&conn);
        drop(conn);

        let err = store.normalize_alias_case(|_| true, 1000).unwrap_err();
        assert!(
            matches!(&err, PersistError::AliasCaseClash(a) if a == "alice@a.example"),
            "{err}"
        );
        let conn = store.conn.lock().unwrap();
        assert_eq!(
            alias_rows(&conn),
            before,
            "nothing changed, zB's row included"
        );
    }

    #[test]
    fn normalize_alias_case_ignores_conflicts_it_did_not_create() {
        let store = SqliteStore::open_in_memory().unwrap();
        // The same alias at two different nameservers is not a clash.
        let mut other_ns = att("did:jig:zB", "alice@a.example", b"x");
        other_ns.ns_did = "did:jig:zOtherNs".into();
        store
            .upsert_alias_attestation(&att("did:jig:zA", "Alice@a.example", b"x"))
            .unwrap();
        store.upsert_alias_attestation(&other_ns).unwrap();
        // An existing conflict between two rows it does not rewrite.
        store
            .upsert_alias_attestation(&att("did:jig:zC", "carol@a.example", b"x"))
            .unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zD", "carol@a.example", b"x"))
            .unwrap();

        assert_eq!(store.normalize_alias_case(|_| true, 1000).unwrap(), 1);
    }

    /// The suffix key is lowercase, so a DID's `Bob@B.example` and
    /// `bob@b.example` are one name, not two.
    #[test]
    fn one_name_per_suffix_holds_whatever_the_case() {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zA", "Bob@B.example", b"1"))
            .unwrap();
        store
            .upsert_alias_attestation(&att("did:jig:zA", "bob@b.example", b"2"))
            .unwrap();
        let conn = store.conn.lock().unwrap();
        assert_eq!(
            alias_rows(&conn),
            [(
                "did:jig:zA".into(),
                "bob@b.example".into(),
                "b.example".into()
            )]
        );
    }

    /// TM-01: an admission proof's time is this server's clock when it
    /// recorded the proof. The record takes no time from the caller, so no
    /// field of the subject's proof can set it.
    #[test]
    fn an_admission_proof_is_dated_by_this_servers_clock() {
        let store = SqliteStore::open_in_memory().unwrap();
        let before = chrono::Utc::now().timestamp();
        store.record_admission_proof("did:jig:zProven", 8).unwrap();
        let after = chrono::Utc::now().timestamp();
        let at = store
            .admission_proven_at("did:jig:zProven")
            .unwrap()
            .unwrap();
        assert!(
            (before..=after).contains(&at),
            "{before} <= {at} <= {after}"
        );
        assert_eq!(store.admission_proven_at("did:jig:zOther").unwrap(), None);
    }

    /// TM-01: a later, larger proof raises the bits and keeps the first
    /// proof's time, so a DID's age is not reset by proving again.
    #[test]
    fn a_later_larger_proof_keeps_the_first_proofs_time() {
        let store = SqliteStore::open_in_memory().unwrap();
        let did = "did:jig:zProven";
        store.record_admission_proof(did, 8).unwrap();
        // Back-date the first proof, so a reset to now would show.
        let first = chrono::Utc::now().timestamp() - 86_400;
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE admission_proofs SET proven_at = ? WHERE did = ?",
                params![first, did],
            )
            .unwrap();

        store.record_admission_proof(did, 20).unwrap();
        store.record_admission_proof(did, 4).unwrap();
        assert_eq!(store.admission_proven_at(did).unwrap(), Some(first));
        let bits: u8 = store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT bits FROM admission_proofs WHERE did = ?",
                [did],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bits, 20);
    }
}
