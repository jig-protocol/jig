//! Checking a channel's `ingest` chain (JEP-0002 rule 9; design D11 item 5).
//!
//! Every block of a channel carries a record signed by the channel's
//! sequencer: its `seq`, the sequencer's clock, and the hash of the record
//! before it. A client that keeps the last record it verified can tell, from
//! the next one it sees:
//!
//! - that it is the next entry (`seq` one more, `prev` naming the last);
//! - that entries were skipped (a gap), which it fills from the records
//!   endpoint before it trusts anything after;
//! - that the server rewrote history (a different record at a `seq` this
//!   client already holds, a `prev` that names something else, a clock that
//!   runs backwards, a record for another block or channel, or one signed by
//!   another key).
//!
//! The last kind is a contradiction: the server signed two incompatible
//! things. A gap is not, on its own: the server may simply not have sent the
//! records in between yet.
//!
//! A server that changed its key (JEP-0012) signed its channels' earlier
//! records with its earlier DIDs. A chain built [`ChannelChain::across`] the
//! key links this client followed takes records from each of them, in link
//! order and one way only: once a record from a newer DID is in the chain, a
//! later one from an older DID is a break ([`ChainBreak::RetiredKey`]), so a
//! key the server left cannot add to its history.

/// For tests and tools that need a chain to check against.
pub use jig_pipeline::ingest_record::{GENESIS_PREV, RECORD_FORMAT, RecordSigner, label_cid};
pub use jig_pipeline::ingest_record::{IngestRecord, RecordError};
use serde::{Deserialize, Serialize};

/// The last record this client verified for a channel, as kept between
/// sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainHead {
    /// The record format the head was verified in ([`IngestRecord::format`]).
    /// Empty for a pin written before formats were named.
    #[serde(default)]
    pub format: String,
    pub seq: u64,
    /// Hex hash of the record ([`IngestRecord::hash`]).
    pub hash: String,
    pub ingest_wall_ms: u64,
    pub ingest_logical: u32,
    /// The record itself, exactly as signed, so that a later record which
    /// contradicts it can be shown with both halves ([`ChainProof`]). `None`
    /// in a pin written before heads were kept whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<IngestRecord>,
    /// The record with the highest clock the chain has accepted up to here,
    /// when it is not [`Self::record`]: a small step back (a
    /// [`ClockDefect`]) left the head below it. Every later record is held to
    /// it, so a sequencer cannot walk its clock back step by step, across
    /// sessions too. `None` in a pin written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high: Option<IngestRecord>,
    /// The moves of the channel's sequencer this client verified up to here
    /// (JEP-0005 rule 11a), oldest first: from each one's `seq` on, its
    /// sequencer signs the channel's records. Empty for a channel that never
    /// moved, and in a pin written before moves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub moves: Vec<HeadMove>,
    /// The channel-scoped key links this client verified in the chain up to
    /// here (JEP-0005 rule 7b), oldest first: what carries a root owner to
    /// its new key ([`jig_core::sequencer_move::root_owners`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_links: Vec<HeadKeyLink>,
    /// The runs of records a live stream went past ([`ChannelChain::
    /// accept_live`]), each with the hashes either side of it: a record
    /// filled in later is held to the chain from the record before the run,
    /// in order, so the key link it carries is kept only once it connects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<HeadGap>,
    /// The first `seq` of a run this chain dropped before it connected
    /// ([`MAX_HEAD_GAPS`], [`MAX_GAP_LINKS`], or a run that did not meet the
    /// record after it): the key links in it were never seen, so the
    /// channel's owners are not known past it, and no move after it is
    /// taken (JEP-0005 rules 7b and 11a). `None` while none was dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owners_unknown_from: Option<u64>,
    /// The hashes of the last records this chain accepted in a row, up to
    /// and including the head: what a block's `seen` is compared with when
    /// it names a record behind the head (JEP-0002 rule 10). Empty in a pin
    /// written before they were kept.
    #[serde(default, skip_serializing_if = "RecentHashes::is_empty")]
    pub recent: RecentHashes,
}

/// The most runs a head keeps open ([`ChainHead::gaps`]): past it the
/// oldest is dropped with its provisional links, which then count for
/// nothing. A server that skips a live stream ahead again and again cannot
/// grow the pin without bound.
pub const MAX_HEAD_GAPS: usize = 64;

/// The most provisional key links one run keeps ([`HeadGap::links`]): past
/// it the run is dropped whole.
pub const MAX_GAP_LINKS: usize = 64;

/// A run of records, `from` up to `to` (exclusive), that a chain went past
/// and has not yet filled in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadGap {
    /// The first record of the run, as it was opened.
    #[serde(default)]
    pub start: u64,
    /// The next record to connect.
    pub from: u64,
    /// The record after the run, which the chain holds.
    pub to: u64,
    /// Hex hash the record at `from` must name as its `prev`.
    pub prev: String,
    /// Hex hash the last record of the run must have: the `prev` of the
    /// record at `to`.
    pub end: String,
    /// The key links of the records connected so far, kept once the whole
    /// run meets the record at `to`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<HeadKeyLink>,
}

/// A `key-link` in a channel's chain, as a client keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadKeyLink {
    /// The `seq` of its record: it is in force for the records after it.
    pub seq: u64,
    pub old: String,
    pub new: String,
}

/// The features a request outside a connection declares in its
/// `jig-capabilities` header, as a hello's capabilities say them on a
/// connection: channel tiers (JEP-0014 rule 5), and the block kinds added
/// since v0.2.0 that this client checks (JEP-0005 rule 11a).
pub const REQUEST_FEATURES: &str = "tiers, sequencer-set";

/// Whether `seq` of a channel is one its owner sequenced, `owner` being the
/// DIDs the owner signs as: no move in `moves` is at or before it, or the
/// last such move took the channel to one of `owner`. Past a move to another
/// key (JEP-0005 rule 11a), the owner's records are not the channel's.
pub fn owner_sequenced(moves: &[HeadMove], owner: &[String], seq: u64) -> bool {
    moves.iter().rev().find(|m| m.seq <= seq).is_none_or(|m| {
        owner
            .iter()
            .any(|d| jig_pipeline::handshake::same_did(d, &m.sequencer))
    })
}

/// One move of a channel's sequencer, as a client keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadMove {
    /// The `seq` of the `sequencer-set`'s record: the first the new
    /// sequencer signs.
    pub seq: u64,
    /// The new sequencer's DID.
    pub sequencer: String,
}

/// How many record hashes a chain keeps behind its head for comparing
/// `seen` ([`ChainHead::recent`]): 32 KiB per channel.
pub const RECENT_HASHES: usize = 1024;

/// Consecutive record hashes, from `start`: at most [`RECENT_HASHES`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentHashes {
    /// The `seq` of the first hash.
    pub start: u64,
    /// The hashes, 32 bytes each, as base64.
    #[serde(with = "recent_b64")]
    hashes: Vec<u8>,
}

mod recent_b64 {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        let bytes = STANDARD.decode(text).map_err(serde::de::Error::custom)?;
        // A pin edited or truncated by hand keeps only whole hashes.
        let whole = bytes.len() - bytes.len() % 32;
        Ok(bytes[..whole].to_vec())
    }
}

impl RecentHashes {
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    fn len(&self) -> u64 {
        (self.hashes.len() / 32) as u64
    }

    /// The hash kept for `seq`, if it is.
    pub fn at(&self, seq: u64) -> Option<[u8; 32]> {
        let i = seq.checked_sub(self.start)?;
        if i >= self.len() {
            return None;
        }
        let i = usize::try_from(i).ok()?;
        self.hashes
            .get(i * 32..i * 32 + 32)
            .map(|h| h.try_into().expect("32 bytes"))
    }

    /// Keep `hash` for `seq`: after the last one kept, or, when `seq` does
    /// not follow it, alone.
    fn push(&mut self, seq: u64, hash: [u8; 32]) {
        if self.is_empty() || self.start.checked_add(self.len()) != Some(seq) {
            self.start = seq;
            self.hashes.clear();
        }
        self.hashes.extend_from_slice(&hash);
        if self.hashes.len() > RECENT_HASHES * 32 {
            self.hashes.drain(..32);
            self.start += 1;
        }
    }
}

impl ChainHead {
    /// Whether this head is in the record format this build signs and
    /// verifies. A head in another format cannot be compared with records
    /// in this one: its hash covers different bytes.
    pub fn is_current(&self) -> bool {
        self.format == RECORD_FORMAT
    }

    pub fn of(record: &IngestRecord) -> Self {
        Self {
            format: record.format.clone(),
            seq: record.seq,
            hash: hex::encode(record.hash()),
            ingest_wall_ms: record.ingest_wall_ms,
            ingest_logical: record.ingest_logical,
            record: Some(record.clone()),
            high: None,
            moves: Vec::new(),
            key_links: Vec::new(),
            gaps: Vec::new(),
            owners_unknown_from: None,
            recent: {
                let mut recent = RecentHashes::default();
                recent.push(record.seq, record.hash());
                recent
            },
        }
    }

    /// The highest clock accepted up to this head: [`Self::high`]'s, or the
    /// head's own.
    pub fn clock_high(&self) -> (u64, u32) {
        self.high
            .as_ref()
            .map_or((self.ingest_wall_ms, self.ingest_logical), |r| {
                (r.ingest_wall_ms, r.ingest_logical)
            })
    }

    /// The record that holds [`Self::clock_high`], when it was kept.
    fn high_record(&self) -> Option<&IngestRecord> {
        self.high.as_ref().or(self.record.as_ref())
    }

    /// Its `seq`, or the head's when only the head's clock is known.
    fn high_seq(&self) -> u64 {
        self.high.as_ref().map_or(self.seq, |r| r.seq)
    }

    /// The head at `record`, which comes after this one, keeping the
    /// highest clock accepted so far, and the hashes kept so far with
    /// `record`'s after them.
    /// Owner history is not known past `seq` ([`Self::owners_unknown_from`]).
    fn lose_owners_from(&mut self, seq: u64) {
        self.owners_unknown_from = Some(self.owners_unknown_from.map_or(seq, |s| s.min(seq)));
    }

    /// The first hole in owner history before `seq`, as `(from, to)`: an
    /// open run whose records' blocks this chain has not checked, or, with
    /// `from == to`, history it dropped and cannot check again.
    pub fn owner_hole_before(&self, seq: u64) -> Option<(u64, u64)> {
        if let Some(lost) = self.owners_unknown_from.filter(|&s| s < seq) {
            return Some((lost, lost));
        }
        self.gaps
            .iter()
            .filter(|g| g.from < seq)
            .min_by_key(|g| g.from)
            .map(|g| (g.from, g.to))
    }

    fn after(mut self, record: &IngestRecord) -> Self {
        let mut next = Self::of(record);
        if (record.ingest_wall_ms, record.ingest_logical) < self.clock_high() {
            next.high = self.high_record().cloned();
        }
        next.moves = self.moves.clone();
        next.key_links = self.key_links.clone();
        next.gaps = self.gaps.clone();
        next.owners_unknown_from = self.owners_unknown_from;
        // A head pinned before the ring was kept has none: start it at the
        // head itself, so the record this device last verified stays in it.
        if self.recent.is_empty()
            && let Some(hash) = hex::decode(&self.hash)
                .ok()
                .and_then(|h| <[u8; 32]>::try_from(h).ok())
        {
            self.recent.push(self.seq, hash);
        }
        self.recent.push(record.seq, record.hash());
        next.recent = std::mem::take(&mut self.recent);
        next
    }
}

/// What a record that verified means for the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The next entry. The head moved to it.
    Next,
    /// An entry at or before the head, which this client cannot compare
    /// beyond its signature: a re-delivery or a page of history. The head did
    /// not move.
    Behind,
    /// Entries `from..to` are missing. The head did not move; fetch them and
    /// [`ChannelChain::accept`] each, in order.
    Gap { from: u64, to: u64 },
}

/// Why a record shows the server contradicting itself.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainBreak {
    #[error(transparent)]
    Unsigned(#[from] RecordError),
    #[error("the record names channel {got}, not {expected}")]
    OtherChannel { expected: String, got: String },
    #[error("the record is for block {record}, delivered with block {delivered}")]
    OtherBlock { record: String, delivered: String },
    #[error("record {seq} does not follow record {head}: its prev names another history")]
    Forked { head: u64, seq: u64 },
    #[error("record {seq} is not the record {seq} this device already holds")]
    Rewritten { seq: u64 },
    #[error("record {seq}'s sequencer clock runs backwards from record {head}'s")]
    ClockBackwards { head: u64, seq: u64 },
    #[error("the chain does not start at a channel-create: record 0 names a previous record")]
    BadGenesis,
    /// A record signed by a DID the server linked away from, after records
    /// signed by a newer one: the old key adding to history it handed over.
    #[error(
        "record {seq} is signed by {signer}, a key this server left: record {head} is already \
         signed by {newer}"
    )]
    RetiredKey {
        head: u64,
        seq: u64,
        signer: String,
        newer: String,
    },
    /// A record past a move of the channel's sequencer (JEP-0005 rule 11a),
    /// signed by a sequencer the channel moved away from.
    #[error("record {seq} is signed by {signer}; the channel moved to {sequencer} before it")]
    Superseded {
        seq: u64,
        signer: String,
        sequencer: String,
    },
    /// A `sequencer-set` that does not move this channel: malformed, not
    /// signed by an owner this client knows, or its record not the one the
    /// move names.
    #[error("record {seq}'s block is a sequencer move that does not hold: {why}")]
    BadMove { seq: u64, why: String },
    /// A `sequencer-set` after records whose blocks this client has not
    /// checked, `from..to` (`from == to`: history it can no longer check): a
    /// key link among them may have moved an owner's standing, so who may
    /// move the channel is not known there. Not taken until they are read
    /// (JEP-0005 rules 7b and 11a); not a contradiction.
    #[error(
        "record {seq}'s block is a sequencer move after records {from}..{to}, whose blocks \
         this device has not checked: who may move the channel is not known there"
    )]
    MoveUnverified { seq: u64, from: u64, to: u64 },
}

impl ChainBreak {
    /// A stable name for the break, as evidence bundles file it.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unsigned(_) => "chain-unsigned",
            Self::OtherChannel { .. } => "chain-other-channel",
            Self::OtherBlock { .. } => "chain-other-block",
            Self::Forked { .. } => "chain-forked",
            Self::Rewritten { .. } => "chain-rewritten",
            Self::ClockBackwards { .. } => "chain-clock-backwards",
            Self::BadGenesis => "chain-bad-genesis",
            Self::RetiredKey { .. } => "chain-retired-key",
            Self::Superseded { .. } => "chain-superseded",
            Self::BadMove { .. } => "chain-bad-move",
            Self::MoveUnverified { .. } => "chain-move-unverified",
        }
    }

    /// Whether the break is the sequencer signing two things that cannot both
    /// hold, provable from its records alone: two records at one `seq`, a
    /// `prev` that names another history, a clock that runs backwards, a
    /// record 0 that names a previous one. A record that does not verify, or
    /// one delivered with another block or on another channel, proves nothing
    /// against the sequencer: anyone can sign with their own key, and which
    /// record came with which block is not signed. Nor does a retired key's
    /// record: it is one key's word against another's, and only the key link
    /// ties them.
    pub fn is_signed_proof(&self) -> bool {
        matches!(
            self,
            Self::Forked { .. }
                | Self::Rewritten { .. }
                | Self::ClockBackwards { .. }
                | Self::BadGenesis
        )
    }
}

/// A chain break as anyone can check it later: the records that contradict
/// each other, exactly as the sequencer signed them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainProof {
    pub channel_id: String,
    pub sequencer: String,
    /// The record the chain stood at; `None` for a bad record 0.
    pub head: Option<IngestRecord>,
    pub record: IngestRecord,
}

impl ChainProof {
    /// Re-run the check that broke: both records must verify as the
    /// sequencer's, on the channel, and break in a way
    /// [`ChainBreak::is_signed_proof`] counts.
    pub fn verify(&self) -> Result<ChainBreak, String> {
        let mut chain = ChannelChain::new(&self.channel_id, &self.sequencer, None);
        if let Some(head) = &self.head {
            head.verify(&self.sequencer)
                .map_err(|e| format!("the head record does not verify: {e}"))?;
            if head.channel_id != self.channel_id {
                return Err("the head record is for another channel".to_string());
            }
            // An earlier record than the one just before: the clock of a
            // later record more than the tolerance below an earlier one's
            // is a contradiction whatever lies between (JEP-0002 rule 9).
            if head.seq.saturating_add(1) < self.record.seq {
                self.record
                    .verify(&self.sequencer)
                    .map_err(|e| format!("the record does not verify: {e}"))?;
                if self.record.channel_id != self.channel_id {
                    return Err("the record is for another channel".to_string());
                }
                return if below_tolerance(clock_of(head), &self.record) {
                    Ok(ChainBreak::ClockBackwards {
                        head: head.seq,
                        seq: self.record.seq,
                    })
                } else {
                    Err("the records do not contradict each other".to_string())
                };
            }
            chain.head = Some(ChainHead::of(head));
        }
        match chain.accept(&self.record, None) {
            Err(e) if e.is_signed_proof() => Ok(e),
            Err(e) => Err(format!("the records break, but prove nothing: {e}")),
            Ok(_) => Err("the records do not contradict each other".to_string()),
        }
    }
}

/// What a block's `seen` (JEP-0002 rule 10) shows against this device's
/// chain ([`ChannelChain::check_seen`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeenCheck {
    /// `seen` is not a record of this chain's sequencer for this channel:
    /// the author's word, never evidence against the server.
    NotEvidence(String),
    /// The record this chain holds at that `seq`.
    Agrees,
    /// Past this chain's head: fetch the records up to `to` (inclusive) and
    /// check again.
    Ahead { to: u64 },
    /// This device kept another hash at `seq`: fetch its own record there,
    /// which must hash to what was kept, and [`ChannelChain::seen_fork`]
    /// makes the proof.
    Differs { seq: u64 },
    /// Before the hashes this device keeps ([`RECENT_HASHES`]), or in a gap
    /// it skipped: not checked.
    OutOfReach,
    /// Two records at the head's `seq`: the proof.
    Forked(Box<ChainProof>),
    /// The block's own record is not after the `seen` it carries: the
    /// sequencer placed the block before a record its author had already
    /// verified. [`ReorderProof::of`] makes the proof.
    Reordered { record: u64, seen: u64 },
}

impl ChannelChain {
    /// Compare `seen`, which a block carries, with this chain, and with the
    /// block's own `record` when it has one. Only a `seen` signed by one of
    /// this chain's sequencers, for this channel, counts.
    pub fn check_seen(&self, seen: &IngestRecord, record: Option<&IngestRecord>) -> SeenCheck {
        let signer = self.position(&seen.sequencer);
        let expected = signer.map_or(self.sequencer(), |i| &self.sequencers[i]);
        if let Err(e) = seen.verify(expected) {
            return SeenCheck::NotEvidence(format!("seen: {e}"));
        }
        if seen.channel_id != self.channel_id {
            return SeenCheck::NotEvidence(format!(
                "seen names channel {}, not {}",
                seen.channel_id, self.channel_id
            ));
        }
        if let Some(record) = record
            && record.seq <= seen.seq
            && record.channel_id == seen.channel_id
            && jig_pipeline::handshake::same_did(&record.sequencer, &seen.sequencer)
        {
            return SeenCheck::Reordered {
                record: record.seq,
                seen: seen.seq,
            };
        }
        let Some(head) = &self.head else {
            return SeenCheck::Ahead { to: seen.seq };
        };
        if seen.seq > head.seq {
            return SeenCheck::Ahead { to: seen.seq };
        }
        let held = if seen.seq == head.seq {
            hex::decode(&head.hash).ok().and_then(|h| h.try_into().ok())
        } else {
            head.recent.at(seen.seq)
        };
        match held {
            None => SeenCheck::OutOfReach,
            Some(held) if held == seen.hash() => SeenCheck::Agrees,
            Some(_) => match (&head.record, seen.seq == head.seq) {
                (Some(ours), true) => match self.seen_fork(ours, seen) {
                    Some(proof) => SeenCheck::Forked(Box::new(proof)),
                    None => SeenCheck::Differs { seq: seen.seq },
                },
                _ => SeenCheck::Differs { seq: seen.seq },
            },
        }
    }

    /// [`Self::check_seen`] for a delivered block: `bundle_b64` its bytes,
    /// `record` the record it came with. The record is held against the
    /// block only when it is the block's own: a record for another block
    /// proves no reorder, and would hide a fork of `seen` behind one.
    pub fn check_block_seen(
        &self,
        seen: &IngestRecord,
        bundle_b64: &str,
        record: Option<&IngestRecord>,
    ) -> SeenCheck {
        let bound =
            record.filter(|r| r.seq > seen.seq || ReorderProof::of(bundle_b64, r).is_some());
        self.check_seen(seen, bound)
    }

    /// The proof that `ours`, this device's record at a `seq`, and `seen`,
    /// a block's record at the same `seq`, are two records one sequencer
    /// signed: `None` unless both verify as one key's, for this channel, at
    /// one `seq`, and `ours` hashes to what this chain kept there.
    pub fn seen_fork(&self, ours: &IngestRecord, seen: &IngestRecord) -> Option<ChainProof> {
        if ours.seq != seen.seq || ours.hash() == seen.hash() {
            return None;
        }
        let head = self.head.as_ref()?;
        let kept = if ours.seq == head.seq {
            hex::decode(&head.hash).ok()?.try_into().ok()?
        } else {
            head.recent.at(ours.seq)?
        };
        if kept != ours.hash() {
            return None;
        }
        let proof = ChainProof {
            channel_id: self.channel_id.clone(),
            sequencer: seen.sequencer.clone(),
            head: Some(ours.clone()),
            record: seen.clone(),
        };
        proof.verify().ok()?;
        Some(proof)
    }
}

/// A block whose sequencer record is not after the `seen` it carries, as
/// anyone can check it later (JEP-0002 rule 10): the record names the
/// block, the block embeds `seen`, and `seen` was signed after every record
/// before it. So the record is not on `seen`'s chain: the sequencer signed
/// two histories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorderProof {
    /// base64 of the block's canonical bytes, as delivered
    /// ([`crate::DeliveredBlock::bundle_b64`]).
    pub block: String,
    /// The block's own record.
    pub record: IngestRecord,
    /// The record the block carries as `seen`.
    pub seen: IngestRecord,
}

impl ReorderProof {
    /// The proof for `block` (base64 canonical bytes), delivered with
    /// `record`, that [`ChannelChain::check_seen`] found reordered.
    pub fn of(block: &str, record: &IngestRecord) -> Option<Self> {
        let (manifest, _) = bundle_parts(block)?;
        let seen = jig_pipeline::ingest_record::read_seen(&manifest)?.ok()?;
        let proof = Self {
            block: block.to_string(),
            record: record.clone(),
            seen,
        };
        proof.verify().ok()?;
        Some(proof)
    }

    /// Re-run the check on the items alone. The DID that signed both
    /// records is the one the proof is against.
    pub fn verify(&self) -> Result<String, String> {
        let (manifest, cid) =
            bundle_parts(&self.block).ok_or("the block does not decode".to_string())?;
        if cid != self.record.block_cid {
            return Err("the record is for another block".to_string());
        }
        let carried = jig_pipeline::ingest_record::read_seen(&manifest)
            .ok_or("the block carries no seen".to_string())?
            .map_err(|e| format!("the block's seen does not parse: {e}"))?;
        if carried != self.seen {
            return Err("the seen is not the one the block carries".to_string());
        }
        for (what, r) in [("record", &self.record), ("seen", &self.seen)] {
            r.verify(&self.record.sequencer)
                .map_err(|e| format!("the {what} does not verify: {e}"))?;
        }
        if self.record.channel_id != self.seen.channel_id {
            return Err("the records are for two channels".to_string());
        }
        if self.record.seq > self.seen.seq {
            return Err("the record comes after the seen: nothing is out of order".to_string());
        }
        Ok(format!(
            "record {} names a block that carries record {} as seen",
            self.record.seq, self.seen.seq
        ))
    }
}

/// The `seen` a delivered block carries (`block` is its base64 canonical
/// bytes): `None` when it carries none, or does not decode.
pub fn seen_of_block(block: &str) -> Option<Result<IngestRecord, RecordError>> {
    let (manifest, _) = bundle_parts(block)?;
    jig_pipeline::ingest_record::read_seen(&manifest)
}

/// A block's manifest and CID, from its base64 canonical bytes.
fn bundle_parts(block: &str) -> Option<(jig_core::BlockManifest, String)> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(block)
        .ok()?;
    let (manifest_bytes, code_bytes): (Vec<u8>, Vec<u8>) = serde_json::from_slice(&bytes).ok()?;
    let cid = jig_core::BlockBundle {
        manifest_bytes: &manifest_bytes,
        code_bytes: &code_bytes,
        resources: vec![],
    }
    .block_cid()
    .ok()?
    .to_string();
    // A block of a kind this build does not implement carries `seen` too.
    let manifest = serde_json::from_slice(&manifest_bytes)
        .ok()
        .or_else(|| jig_core::UnknownKindManifest::parse(&manifest_bytes).map(|u| u.manifest))?;
    Some((manifest, cid))
}

/// How far, in milliseconds, a record's clock may be below the highest clock
/// its chain has accepted and still be taken as a defect rather than a
/// contradiction (JEP-0002 rule 9). Servers before the fix for concurrent
/// ingest signed such steps under load, a few milliseconds at most, and those
/// records stay in their chains.
pub const CLOCK_STEP_TOLERANCE_MS: u64 = 1000;

fn clock_of(record: &IngestRecord) -> (u64, u32) {
    (record.ingest_wall_ms, record.ingest_logical)
}

/// Whether `record`'s clock is below `high` by more than
/// [`CLOCK_STEP_TOLERANCE_MS`] of wall time.
fn below_tolerance(high: (u64, u32), record: &IngestRecord) -> bool {
    clock_of(record) < high
        && high.0.saturating_sub(record.ingest_wall_ms) > CLOCK_STEP_TOLERANCE_MS
}

/// A record whose clock stepped back from the one before it by at most
/// [`CLOCK_STEP_TOLERANCE_MS`], signed by the same key, with `seq` and `prev`
/// intact: the server's defect, accepted and reported, not a contradiction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockDefect {
    pub channel_id: String,
    /// The record before it, and the record that stepped back.
    pub head: u64,
    pub seq: u64,
    /// How far back its wall clock went; 0 when only the logical counter did.
    pub back_ms: u64,
}

impl std::fmt::Display for ClockDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "record {} of channel {} is signed with a clock {} ms before record {}'s: a \
             sequencer defect, not a contradiction (at most {CLOCK_STEP_TOLERANCE_MS} ms is \
             reported, not refused)",
            self.seq, self.channel_id, self.back_ms, self.head
        )
    }
}

/// One channel's chain as this client has verified it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelChain {
    channel_id: String,
    /// The DIDs the sequencer signs as, in key-link order: the last is the
    /// one it signs as now. Never empty.
    sequencers: Vec<String>,
    head: Option<ChainHead>,
    /// Small clock steps back accepted since [`Self::take_clock_defects`].
    clock_defects: Vec<ClockDefect>,
    /// The DIDs that may move the channel's sequencer (JEP-0005 rule 11a):
    /// its root owners, as this client pinned them. None, and no move is
    /// taken ([`Self::accept_block`]).
    owners: Vec<String>,
    /// The moves this client verified before it holds a head here: pinned
    /// ([`Self::with_moves`]), or taken from the first record it is given.
    /// A head made from none takes them.
    prior_moves: Vec<HeadMove>,
    /// The record below the head [`Self::fill_gap`] just connected, for its
    /// key link to be kept.
    connected: Option<Connected>,
    /// Whether the record being accepted came with its own block, read: only
    /// such a record fills a run of unread history ([`Self::fill_gap`]), since
    /// any record may be a key link.
    reading_block: bool,
}

/// A record [`ChannelChain::fill_gap`] connected: inside the run ending at
/// `run`, still open, or (`None`) the one that closed its run whole.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Connected {
    seq: u64,
    /// The connected record's hash, hex: only that record keeps a link by
    /// it, not another at the same `seq`.
    hash: String,
    run: Option<u64>,
}

impl ChannelChain {
    /// A chain for `channel_id`, signed by `sequencer`, verified up to
    /// `head` (`None` when this client has seen none of it).
    pub fn new(channel_id: &str, sequencer: &str, head: Option<ChainHead>) -> Self {
        Self::across(channel_id, vec![sequencer.to_string()], head)
    }

    /// [`Self::new`] for a sequencer that changed its key: `sequencers` are
    /// the DIDs it signed as, oldest first, along the key links this client
    /// followed (JEP-0012), the last the one it signs as now. Each may sign
    /// records, but only in that order. An empty list is a chain no record
    /// verifies against.
    pub fn across(channel_id: &str, sequencers: Vec<String>, head: Option<ChainHead>) -> Self {
        let sequencers = if sequencers.is_empty() {
            vec![String::new()]
        } else {
            sequencers
        };
        Self {
            channel_id: channel_id.to_string(),
            sequencers,
            head,
            clock_defects: Vec::new(),
            owners: Vec::new(),
            prior_moves: Vec::new(),
            connected: None,
            reading_block: false,
        }
    }

    /// This chain, taking a sequencer move only when signed by one of
    /// `owners`, the channel's root owners as this client pinned them.
    pub fn with_owners(mut self, owners: Vec<String>) -> Self {
        self.owners = owners;
        self
    }

    /// This chain, knowing the sequencer `moves` this client verified
    /// before (as a pin keeps them), for a chain that starts with no head: a
    /// new connection's records past a move are held to the new sequencer.
    pub fn with_moves(mut self, moves: Vec<HeadMove>) -> Self {
        self.prior_moves = moves;
        self
    }

    /// The moves of the channel's sequencer this chain verified, oldest first.
    pub fn moves(&self) -> &[HeadMove] {
        self.head
            .as_ref()
            .map_or(self.prior_moves.as_slice(), |h| h.moves.as_slice())
    }

    /// A head at `record`, the first this chain holds, with the moves it knew.
    fn first_head(&self, record: &IngestRecord) -> ChainHead {
        let mut head = ChainHead::of(record);
        head.moves = self.prior_moves.clone();
        head
    }

    /// The DID the sequencer signs as now.
    pub fn sequencer(&self) -> &str {
        self.sequencers.last().expect("never empty")
    }

    /// Whether a fork `proof` of this channel is its owner's, for a channel
    /// held to its owner ([`Self::across`] with the owner's DIDs): the
    /// records are signed by one of those DIDs, at positions the owner
    /// sequenced ([`owner_sequenced`]).
    pub fn owner_signed(&self, proof: &crate::evidence::Proof) -> Option<bool> {
        let (signer, seqs): (&str, Vec<u64>) = match proof {
            crate::evidence::Proof::Chain(p) => (
                &p.sequencer,
                p.head.iter().map(|h| h.seq).chain([p.record.seq]).collect(),
            ),
            crate::evidence::Proof::Reordered(p) => {
                (&p.record.sequencer, vec![p.record.seq, p.seen.seq])
            }
            _ => return None,
        };
        self.position(signer)?;
        Some(
            seqs.into_iter()
                .all(|seq| owner_sequenced(self.moves(), &self.sequencers, seq)),
        )
    }

    /// Where `did` is in [`Self::sequencers`], compared by key.
    fn position(&self, did: &str) -> Option<usize> {
        self.sequencers
            .iter()
            .rposition(|s| jig_pipeline::handshake::same_did(s, did))
    }

    /// Where the DID that signed the head is: no record from a DID before
    /// it may follow. `None` for a head kept without its record, or signed
    /// by a DID outside the chain.
    fn head_signer(&self) -> Option<usize> {
        let record = self.head.as_ref()?.record.as_ref()?;
        self.position(&record.sequencer)
    }

    pub fn head(&self) -> Option<&ChainHead> {
        self.head.as_ref()
    }

    /// The clock defects accepted since the last call, oldest first, for the
    /// caller to show.
    pub fn take_clock_defects(&mut self) -> Vec<ClockDefect> {
        std::mem::take(&mut self.clock_defects)
    }

    /// What shows `broke`, which [`Self::accept`] returned for `record`, to
    /// someone who does not trust this client: `None` when the break proves
    /// nothing against the sequencer, or when the head it broke against was
    /// pinned without its record.
    pub fn proof(&self, record: &IngestRecord, broke: &ChainBreak) -> Option<ChainProof> {
        if !broke.is_signed_proof() {
            return None;
        }
        let head = match broke {
            ChainBreak::BadGenesis => None,
            // The record that holds the highest clock: the one the record
            // came too far below.
            ChainBreak::ClockBackwards { head: at, .. } => {
                let head = self.head.as_ref()?;
                match &head.high {
                    Some(high) if high.seq == *at => Some(high.clone()),
                    _ => Some(head.record.clone()?),
                }
            }
            _ => Some(self.head.as_ref()?.record.clone()?),
        };
        // Two records prove something against one key. Across a key change
        // the halves are two keys' words, tied only by a key link the proof
        // does not carry.
        if head
            .as_ref()
            .is_some_and(|h| !jig_pipeline::handshake::same_did(&h.sequencer, &record.sequencer))
        {
            return None;
        }
        Some(ChainProof {
            channel_id: self.channel_id.clone(),
            sequencer: record.sequencer.clone(),
            head,
            record: record.clone(),
        })
    }

    /// Check `record`, delivered with the block whose CID is `block_cid`
    /// (`None` when it came alone, from the records endpoint).
    pub fn accept(
        &mut self,
        record: &IngestRecord,
        block_cid: Option<&str>,
    ) -> Result<Step, ChainBreak> {
        self.connected = None;
        // Which of the sequencer's DIDs signed it; one outside the chain is
        // held to the current DID, and fails as before. Past a move
        // (JEP-0005 rule 11a), the record is the new sequencer's alone, and
        // one by a sequencer the channel moved away from is refused.
        let signer = self.position(&record.sequencer);
        match self.moves().iter().rev().find(|m| m.seq <= record.seq) {
            Some(range) => {
                let same = |a: &str, b: &str| jig_pipeline::handshake::same_did(a, b);
                if !same(&record.sequencer, &range.sequencer)
                    && (signer.is_some()
                        || self
                            .moves()
                            .iter()
                            .any(|m| m.seq < range.seq && same(&m.sequencer, &record.sequencer)))
                {
                    return Err(ChainBreak::Superseded {
                        seq: record.seq,
                        signer: record.sequencer.clone(),
                        sequencer: range.sequencer.clone(),
                    });
                }
                record.verify(&range.sequencer)?;
            }
            None => {
                let expected = signer.map_or(self.sequencer(), |i| &self.sequencers[i]);
                record.verify(expected)?;
            }
        }
        // The retired-key order below is the first range's: a record past a
        // move is not one of its DIDs.
        let signer = match self.moves().iter().any(|m| m.seq <= record.seq) {
            true => None,
            false => signer,
        };
        if record.channel_id != self.channel_id {
            return Err(ChainBreak::OtherChannel {
                expected: self.channel_id.clone(),
                got: record.channel_id.clone(),
            });
        }
        if let Some(delivered) = block_cid
            && delivered != record.block_cid
        {
            return Err(ChainBreak::OtherBlock {
                record: record.block_cid.clone(),
                delivered: delivered.to_string(),
            });
        }
        if record.seq == 0 && !record.is_genesis() {
            return Err(ChainBreak::BadGenesis);
        }
        let Some(head) = &self.head else {
            // First contact with this channel's chain. Trust on first use, as
            // with every pin; from here on the server is held to it.
            return if record.seq == 0 {
                self.head = Some(self.first_head(record));
                Ok(Step::Next)
            } else {
                Ok(Step::Gap {
                    from: 0,
                    to: record.seq,
                })
            };
        };
        if record.seq == head.seq {
            return if hex::encode(record.hash()) == head.hash {
                // The head itself, read again: with its block, it closes an
                // unread run that ends at it ([`Self::accept_unverified`]).
                self.fill_gap(record);
                Ok(Step::Behind)
            } else {
                Err(ChainBreak::Rewritten { seq: record.seq })
            };
        }
        // One way only (JEP-0012): once a newer DID's record is in the
        // chain, an older DID signs nothing after it. Records before the
        // head are history, and may be any DID's up to the head's.
        if let (Some(at), Some(signer)) = (self.head_signer(), signer)
            && record.seq > head.seq
            && signer < at
        {
            return Err(ChainBreak::RetiredKey {
                head: head.seq,
                seq: record.seq,
                signer: record.sequencer.clone(),
                newer: self.sequencers[at].clone(),
            });
        }
        if record.seq < head.seq {
            self.fill_gap(record);
            return Ok(Step::Behind);
        }
        if record.seq > head.seq + 1 {
            // What is missing cannot be checked, but no later record may be
            // further below the highest clock accepted than the tolerance.
            if below_tolerance(head.clock_high(), record) {
                return Err(ChainBreak::ClockBackwards {
                    head: head.high_seq(),
                    seq: record.seq,
                });
            }
            return Ok(Step::Gap {
                from: head.seq + 1,
                to: record.seq,
            });
        }
        if record.prev != head.hash {
            return Err(ChainBreak::Forked {
                head: head.seq,
                seq: record.seq,
            });
        }
        if (record.ingest_wall_ms, record.ingest_logical)
            < (head.ingest_wall_ms, head.ingest_logical)
        {
            // A small step back by the key that signed the head, with `seq`
            // and `prev` already checked, is the sequencer's defect (JEP-0002
            // rule 9): reported, not refused. Small is measured from the
            // highest clock the chain has accepted, not the head's, so steps
            // do not add up. A head kept without its record cannot show who
            // signed it, so it stays strict.
            let back_ms = head.ingest_wall_ms.saturating_sub(record.ingest_wall_ms);
            let same_signer = head.record.as_ref().is_some_and(|signed| {
                jig_pipeline::handshake::same_did(&signed.sequencer, &record.sequencer)
            });
            if !same_signer || below_tolerance(head.clock_high(), record) {
                return Err(ChainBreak::ClockBackwards {
                    head: if same_signer {
                        head.high_seq()
                    } else {
                        head.seq
                    },
                    seq: record.seq,
                });
            }
            self.clock_defects.push(ClockDefect {
                channel_id: self.channel_id.clone(),
                head: head.seq,
                seq: record.seq,
                back_ms,
            });
        }
        let head = self.head.take().expect("checked above");
        self.head = Some(head.after(record));
        Ok(Step::Next)
    }

    /// [`Self::accept`] for a record delivered with its block, `bundle_b64`
    /// and `sig_b64` as the server sent them. A block that is the owner's
    /// `sequencer-set` (JEP-0005 rule 11a) moves the channel's sequencer from
    /// its record on, once checked: signed by one of the owners this chain
    /// was given ([`Self::with_owners`]), naming this channel, and its record
    /// the new sequencer's, right after the head it cites. Any other block is
    /// [`Self::accept`].
    pub fn accept_block(
        &mut self,
        record: &IngestRecord,
        block_cid: Option<&str>,
        bundle_b64: &str,
        sig_b64: Option<&str>,
    ) -> Result<Step, ChainBreak> {
        self.with_move(record, bundle_b64, sig_b64, |chain| {
            chain.accept(record, block_cid)
        })
    }

    /// [`Self::accept_block`], with [`Self::accept_live`]'s gaps.
    pub fn accept_block_live(
        &mut self,
        record: &IngestRecord,
        block_cid: Option<&str>,
        bundle_b64: &str,
        sig_b64: Option<&str>,
    ) -> Result<Step, ChainBreak> {
        self.with_move(record, bundle_b64, sig_b64, |chain| {
            chain.accept_live(record, block_cid)
        })
    }

    /// Run `step` with the move `bundle_b64` makes, if it is one, in force
    /// from `record` on; kept only if the step takes `record` past the head.
    fn with_move(
        &mut self,
        record: &IngestRecord,
        bundle_b64: &str,
        sig_b64: Option<&str>,
        step: impl FnOnce(&mut Self) -> Result<Step, ChainBreak>,
    ) -> Result<Step, ChainBreak> {
        let link = self.key_link_in(record, bundle_b64, sig_b64);
        let Some(moved) = self.move_in(record, bundle_b64, sig_b64)? else {
            let read = Self::block_of(record, bundle_b64, sig_b64);
            self.reading_block = read;
            let result = step(self);
            self.reading_block = false;
            self.keep_key_link(record, link);
            if !read && let Ok(Step::Next | Step::Gap { .. }) = result {
                self.mark_unread(record);
            }
            return result;
        };
        let saved = self.head.clone();
        let saved_prior = self.prior_moves.clone();
        // Whether the move is taken on trust of this step: undone with the
        // head if the step does not take the chain to its record.
        let mut speculative = true;
        match self.head.as_mut() {
            Some(head) => {
                if record.seq > head.seq && !head.moves.iter().any(|m| m.seq == moved.seq) {
                    head.moves.push(moved);
                } else {
                    speculative = false;
                }
            }
            // No head yet: the move is checked as the chain's first, and the
            // record held to the sequencer it names.
            None => {
                if !self.prior_moves.iter().any(|m| m.seq == moved.seq) {
                    self.prior_moves.push(moved);
                }
            }
        }
        self.reading_block = Self::block_of(record, bundle_b64, sig_b64);
        let result = step(self);
        self.reading_block = false;
        let advanced = self
            .head
            .as_ref()
            .is_some_and(|h| h.seq == record.seq && h.hash == hex::encode(record.hash()));
        // A move the head already holds, read again below it, keeps what the
        // read filled in.
        if result.is_err() || (speculative && !advanced) {
            self.head = saved;
        }
        if result.is_err() {
            self.prior_moves = saved_prior;
        }
        result
    }

    /// Whether `bundle_b64` is `record`'s own block, read far enough to say
    /// it is no key link it cannot vouch for: what lets a record fill a run
    /// of unread history. The CID covers the block's kind, so an unsigned
    /// block of another kind (one from before signed delivery) is read; an
    /// unsigned key link is not, nor a block that does not open or is
    /// another record's.
    fn block_of(record: &IngestRecord, bundle_b64: &str, sig_b64: Option<&str>) -> bool {
        crate::open::open(&crate::DeliveredBlock {
            bundle_b64: bundle_b64.to_string(),
            sig_b64: sig_b64.map(str::to_string),
            receipts: Vec::new(),
            delivery_cid: String::new(),
            ingest: None,
        })
        .is_ok_and(|o| {
            o.cid == record.block_cid
                && (o.manifest.kind != Some(jig_core::BlockKind::KeyLink)
                    || o.authenticity == crate::open::Authenticity::Verified)
        })
    }

    /// The `(old, new)` DIDs of `bundle_b64`, if it is the verified block of
    /// `record` and a key link for this channel (JEP-0005 rule 7b).
    fn key_link_in(
        &self,
        record: &IngestRecord,
        bundle_b64: &str,
        sig_b64: Option<&str>,
    ) -> Option<(String, String)> {
        let opened = crate::open::open(&crate::DeliveredBlock {
            bundle_b64: bundle_b64.to_string(),
            sig_b64: sig_b64.map(str::to_string),
            receipts: Vec::new(),
            delivery_cid: String::new(),
            ingest: None,
        })
        .ok()?;
        if opened.manifest.kind != Some(jig_core::BlockKind::KeyLink)
            || opened.authenticity != crate::open::Authenticity::Verified
            || opened.cid != record.block_cid
        {
            return None;
        }
        jig_core::sequencer_move::key_link_dids(
            &opened.manifest.metadata,
            &opened.sender,
            &self.channel_id,
        )
    }

    /// Keep `link`, `record`'s key link, once `record` is in the chain the
    /// head holds: the head itself, or a record [`Self::fill_gap`] connected
    /// below it. A record that does not connect keeps nothing.
    fn keep_key_link(&mut self, record: &IngestRecord, link: Option<(String, String)>) {
        // Taken whatever the record carries: what one record connected is
        // never another's.
        let connected = self
            .connected
            .take()
            .filter(|c| c.seq == record.seq && c.hash == hex::encode(record.hash()));
        let Some((old, new)) = link else {
            return;
        };
        let Some(head) = self.head.as_mut() else {
            return;
        };
        let link = HeadKeyLink {
            seq: record.seq,
            old,
            new,
        };
        let kept = match connected {
            // Inside a run still open: provisional until the run connects.
            Some(Connected { run: Some(to), .. }) => {
                if let Some(at) = head.gaps.iter().position(|g| g.to == to) {
                    if head.gaps[at].links.len() < MAX_GAP_LINKS {
                        head.gaps[at].links.push(link);
                    } else {
                        // More links than a run keeps: the run, and every
                        // link in it, counts for nothing.
                        let dropped = head.gaps.remove(at);
                        head.lose_owners_from(dropped.start);
                    }
                }
                return;
            }
            Some(Connected { run: None, .. }) => true,
            None => head.seq == record.seq && head.hash == hex::encode(record.hash()),
        };
        if kept && !head.key_links.iter().any(|l| l.seq == record.seq) {
            head.key_links.push(link);
            head.key_links.sort_by_key(|l| l.seq);
        }
    }

    /// A record below the head: if it is the next one of a run the chain
    /// went past, and names the one before it, it connects, and the run
    /// moves on past it. A run filled to its end that meets the record after
    /// it is whole: the key links found in it are kept. One that does not
    /// meet it is dropped with them, and so is a record that does not
    /// connect: behind, holding nothing.
    fn fill_gap(&mut self, record: &IngestRecord) {
        // A record without its block may be a key link: it fills nothing.
        // Record 0 is the channel-create, never one.
        if !self.reading_block && record.seq != 0 {
            return;
        }
        let Some(head) = self.head.as_mut() else {
            return;
        };
        let Some(at) = head
            .gaps
            .iter()
            .position(|g| g.from == record.seq && g.prev == record.prev)
        else {
            return;
        };
        let gap = &mut head.gaps[at];
        gap.from += 1;
        gap.prev = hex::encode(record.hash());
        if gap.from < gap.to {
            self.connected = Some(Connected {
                seq: record.seq,
                hash: gap.prev.clone(),
                run: Some(gap.to),
            });
            return;
        }
        let gap = head.gaps.remove(at);
        if gap.prev != gap.end {
            head.lose_owners_from(gap.start);
            return;
        }
        for link in gap.links {
            if !head.key_links.iter().any(|l| l.seq == link.seq) {
                head.key_links.push(link);
            }
        }
        head.key_links.sort_by_key(|l| l.seq);
        self.connected = Some(Connected {
            seq: record.seq,
            hash: hex::encode(record.hash()),
            run: None,
        });
    }

    /// The channel's root owners as of `seq`: the owners this client was
    /// given, carried along the key links it verified before `seq`.
    pub fn owners_at(&self, seq: u64) -> Vec<String> {
        let links = self
            .head
            .as_ref()
            .map(|h| h.key_links.as_slice())
            .unwrap_or_default()
            .iter()
            .filter(|l| l.seq < seq)
            .map(|l| (l.old.clone(), l.new.clone()));
        jig_core::sequencer_move::root_owners(self.owners.clone(), links)
    }

    /// The move `bundle_b64` makes, if it is an owner's `sequencer-set`.
    fn move_in(
        &self,
        record: &IngestRecord,
        bundle_b64: &str,
        sig_b64: Option<&str>,
    ) -> Result<Option<HeadMove>, ChainBreak> {
        let delivered = crate::DeliveredBlock {
            bundle_b64: bundle_b64.to_string(),
            sig_b64: sig_b64.map(str::to_string),
            receipts: Vec::new(),
            delivery_cid: String::new(),
            ingest: None,
        };
        let Ok(opened) = crate::open::open(&delivered) else {
            return Ok(None);
        };
        if opened.manifest.kind != Some(jig_core::BlockKind::SequencerSet) {
            return Ok(None);
        }
        let bad = |why: String| ChainBreak::BadMove {
            seq: record.seq,
            why,
        };
        if opened.authenticity != crate::open::Authenticity::Verified {
            return Err(bad("it carries no signature".into()));
        }
        let set = jig_core::sequencer_move::SequencerSet::from_metadata(&opened.manifest.metadata)
            .map_err(|e| bad(e.to_string()))?;
        if set.channel_id != self.channel_id {
            return Err(bad("it names another channel".into()));
        }
        set.check_record(record.seq, &record.prev, &record.sequencer)
            .map_err(|e| bad(e.to_string()))?;
        // Owners are judged only on whole history: a key link in a run this
        // chain has not read may have moved one, whoever signed the move.
        // That includes the records between the head and the move, and with
        // no head, everything before it.
        let hole = match self.head.as_ref() {
            Some(head) => head
                .owner_hole_before(record.seq)
                .or_else(|| (record.seq > head.seq + 1).then_some((head.seq + 1, record.seq))),
            None => (record.seq > 0).then_some((0, record.seq)),
        };
        if let Some((from, to)) = hole {
            return Err(ChainBreak::MoveUnverified {
                seq: record.seq,
                from,
                to,
            });
        }
        if !self
            .owners_at(record.seq)
            .iter()
            .any(|o| jig_pipeline::handshake::same_did(o, &opened.sender))
        {
            return Err(bad(format!(
                "it is signed by {}, which is not an owner of the channel as of its place in \
                 the chain",
                opened.sender
            )));
        }
        Ok(Some(HeadMove {
            seq: record.seq,
            sequencer: set.sequencer,
        }))
    }

    /// [`Self::accept`], except that a gap moves the head to `record` (which
    /// verified) instead of holding it back. For a live stream, which cannot
    /// stop to fetch what it missed: the caller fills the reported gap later,
    /// and every record after this one is still checked against it.
    pub fn accept_live(
        &mut self,
        record: &IngestRecord,
        block_cid: Option<&str>,
    ) -> Result<Step, ChainBreak> {
        let step = self.accept(record, block_cid)?;
        if let Step::Gap { from, to } = step {
            self.head = Some(match self.head.take() {
                // The run gone past, with the hashes it must connect.
                Some(head) => {
                    let prev = head.hash.clone();
                    let mut next = head.after(record);
                    if next.gaps.len() >= MAX_HEAD_GAPS {
                        let dropped = next.gaps.remove(0);
                        next.lose_owners_from(dropped.start);
                    }
                    next.gaps.push(HeadGap {
                        start: from,
                        from,
                        to,
                        prev,
                        end: record.prev.clone(),
                        links: Vec::new(),
                    });
                    next
                }
                // No head yet: the run from the channel's start, which
                // connects from the genesis record's fixed `prev`.
                None => {
                    let mut first = self.first_head(record);
                    first.gaps.push(HeadGap {
                        start: from,
                        from,
                        to,
                        prev: hex::encode(GENESIS_PREV),
                        end: record.prev.clone(),
                        links: Vec::new(),
                    });
                    first
                }
            });
        }
        Ok(step)
    }

    /// [`Self::accept`] for a record taken without its block, where a chain
    /// that holds the block would read it: the record is in the chain, but a
    /// key link it may carry is not seen. It is kept as a run of unread
    /// history, like one a live stream went past, and filled the same way
    /// ([`Self::accept_block`] below the head); until then no move after it
    /// is taken ([`ChainBreak::MoveUnverified`]).
    pub fn accept_unverified(&mut self, record: &IngestRecord) -> Result<Step, ChainBreak> {
        let step = self.accept(record, None)?;
        if step == Step::Next {
            self.mark_unread(record);
        }
        Ok(step)
    }

    /// Keep `record`, if the head is now at it, as unread history: a run of
    /// its own, or the end of the run the record before it was read into.
    fn mark_unread(&mut self, record: &IngestRecord) {
        let hash = hex::encode(record.hash());
        if let Some(head) = self.head.as_mut()
            && head.seq == record.seq
            && head.hash == hash
        {
            match head.gaps.last_mut() {
                // The run the record before this one was read into.
                Some(run) if run.to == record.seq && run.end == record.prev => {
                    run.to = record.seq + 1;
                    run.end = hash;
                }
                _ => {
                    if head.gaps.len() >= MAX_HEAD_GAPS {
                        let dropped = head.gaps.remove(0);
                        head.lose_owners_from(dropped.start);
                    }
                    head.gaps.push(HeadGap {
                        start: record.seq,
                        from: record.seq,
                        to: record.seq + 1,
                        prev: record.prev.clone(),
                        end: hash,
                        links: Vec::new(),
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jig_core::crypto::ed25519::generate_signing_key;

    struct Seq {
        key: ed25519_dalek::SigningKey,
        records: Vec<IngestRecord>,
    }

    impl Seq {
        fn new() -> Self {
            Self {
                key: generate_signing_key(),
                records: Vec::new(),
            }
        }

        fn did(&self) -> String {
            jig_core::Did::from_ed25519_pubkey(self.key.verifying_key().as_bytes())
                .to_did_jig_string()
        }

        fn push(&mut self, block: &str, wall: u64) -> IngestRecord {
            self.push_at(block, wall, 0)
        }

        fn push_at(&mut self, block: &str, wall: u64, logical: u32) -> IngestRecord {
            let seq = self.records.len() as u64;
            let prev = self.records.last().map_or(GENESIS_PREV, IngestRecord::hash);
            let record = RecordSigner {
                channel_id: label_cid("bafyCreate"),
                key: &self.key,
                ingest_wall_ms: wall,
                ingest_logical: logical,
            }
            .sign(seq, &label_cid(block), prev)
            .unwrap();
            self.records.push(record.clone());
            record
        }
    }

    impl Seq {
        /// The same chain, signed from here on by a new key. Returns the
        /// key it signed with before.
        /// [`Self::push`], for a block named by its real CID.
        fn push_cid(&mut self, block_cid: &str, wall: u64) -> IngestRecord {
            let seq = self.records.len() as u64;
            let prev = self.records.last().map_or(GENESIS_PREV, IngestRecord::hash);
            let record = RecordSigner {
                channel_id: label_cid("bafyCreate"),
                key: &self.key,
                ingest_wall_ms: wall,
                ingest_logical: 0,
            }
            .sign(seq, block_cid, prev)
            .unwrap();
            self.records.push(record.clone());
            record
        }

        fn rotate(&mut self) -> ed25519_dalek::SigningKey {
            std::mem::replace(&mut self.key, generate_signing_key())
        }

        /// This chain so far, signed on by `key`.
        fn fork_with(&self, key: ed25519_dalek::SigningKey) -> Self {
            Self {
                key,
                records: self.records.clone(),
            }
        }
    }

    /// The owner's `sequencer-set` for `server`'s channel, citing its last
    /// record and moving it to `new`, as a server delivers it: bundle and
    /// signature, base64.
    fn move_block(
        server: &Seq,
        new: &ed25519_dalek::SigningKey,
        owner: &ed25519_dalek::SigningKey,
    ) -> (String, String) {
        use base64::Engine as _;
        use jig_core::contract::{ContractAccept, ContractOffer, Grant, ManifestRef};
        let channel: cid::Cid = label_cid("bafyCreate").parse().unwrap();
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let held = ContractOffer::sign(
            &server.key,
            &did(new),
            channel,
            Grant::Read,
            b"create".to_vec(),
            b"head".to_vec(),
            ManifestRef {
                cid: channel,
                seq: 0,
            },
            vec![],
        );
        let cited = server.records.last().unwrap();
        let set = jig_core::sequencer_move::SequencerSet {
            channel_id: label_cid("bafyCreate"),
            sequencer: did(new),
            head: jig_core::sequencer_move::CitedHead {
                seq: cited.seq,
                hash: cited.hash(),
            },
            accept: ContractAccept::sign_move(
                new,
                &held,
                ManifestRef {
                    cid: channel,
                    seq: 1,
                },
                vec![],
                vec![],
                vec![],
            ),
            reinstalls: vec![],
        };
        let block = crate::blocks::build_with_metadata(
            &crate::Identity::from_signing_key(owner.clone()),
            jig_core::BlockKind::SequencerSet,
            jig_core::HlcTimestamp::now_wall(jig_core::Did::from_ed25519_pubkey(&[1; 32])),
            serde_json::Value::Object(set.to_metadata().into_iter().collect()),
        );
        let b64 = base64::engine::general_purpose::STANDARD;
        (
            b64.encode(block.canonical_bytes()),
            b64.encode(&block.sender_sig),
        )
    }

    /// `new`'s `key-link` from `old` for the test channel (JEP-0005 rule 7b),
    /// as a server delivers it: bundle and signature, base64, with its CID
    /// and manifest.
    fn key_link_block(
        old: &ed25519_dalek::SigningKey,
        new: &ed25519_dalek::SigningKey,
    ) -> (String, String, String, jig_core::BlockManifest) {
        use base64::Engine as _;
        let channel: cid::Cid = label_cid("bafyCreate").parse().unwrap();
        let link = jig_core::key_link::SignedKeyLink::sign(
            old,
            new,
            jig_core::key_link::Audience::Channel {
                channel_id: channel.to_bytes(),
            },
            1_700_000_000,
        )
        .unwrap();
        let meta = jig_core::sequencer_move::KeyLinkBlock {
            channel_id: label_cid("bafyCreate"),
            link,
        }
        .to_metadata();
        let block = crate::blocks::build_with_metadata(
            &crate::Identity::from_signing_key(new.clone()),
            jig_core::BlockKind::KeyLink,
            jig_core::HlcTimestamp::now_wall(jig_core::Did::from_ed25519_pubkey(&[1; 32])),
            serde_json::Value::Object(meta.into_iter().collect()),
        );
        let manifest = serde_json::from_slice(&block.manifest_bytes).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        (
            b64.encode(block.canonical_bytes()),
            b64.encode(&block.sender_sig),
            block.cid(),
            manifest,
        )
    }

    /// A plain post into the test channel, as a server delivers it: bundle
    /// and signature, base64, with its CID.
    fn text_block(body: &str) -> (String, String, String) {
        use base64::Engine as _;
        let block = crate::blocks::build_with_metadata(
            &crate::Identity::from_signing_key(generate_signing_key()),
            jig_core::BlockKind::TextRender,
            jig_core::HlcTimestamp::now_wall(jig_core::Did::from_ed25519_pubkey(&[1; 32])),
            serde_json::json!({"channel_id": label_cid("bafyCreate"), "body": body}),
        );
        let b64 = base64::engine::general_purpose::STANDARD;
        (
            b64.encode(block.canonical_bytes()),
            b64.encode(&block.sender_sig),
            block.cid(),
        )
    }

    /// One reading of "owner" (JEP-0005 rule 7b): the same chain, a creator
    /// that linked its key and then moved the sequencer with the new key,
    /// gives the same verdict through the client's chain and the server's
    /// rights. With the link, the new key's move holds and the old key is no
    /// owner; without it, the new key is no owner on either side.
    #[test]
    fn the_client_and_the_server_read_one_owner_across_a_key_link() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, rotated, new) = (
            generate_signing_key(),
            generate_signing_key(),
            generate_signing_key(),
        );
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let (link_bundle, link_sig, link_cid, link_manifest) = key_link_block(&owner, &rotated);
        let linked = server.push_cid(&link_cid, 20);
        let (set_bundle, set_sig) = move_block(&server, &new, &rotated);
        server.key = new.clone();
        let set = server.push("set", 30);

        // The server: the creator's rights folded from the same blocks.
        let channel = jig_pipeline::persist::StoredChannel {
            id: label_cid("bafyCreate"),
            slug: "#team".into(),
            visibility: "open".into(),
            created_at: 0,
            owner_did: did(&owner),
            suite: "none".into(),
            sequencer_did: old.clone(),
            co_owners: Vec::new(),
            tiering: jig_pipeline::persist::ChannelTiering::legacy("#team", "open", "none"),
        };
        let server_owner = |key: &ed25519_dalek::SigningKey, links: bool| {
            let blocks = links
                .then(|| (jig_core::BlockKind::KeyLink, link_manifest.clone()))
                .into_iter();
            jig_pipeline::roles::standing(&channel, &did(key), blocks).root
        };
        // The client: the same chain, told only of the creation block's owner.
        let client = |links: bool| {
            let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &old, None)
                .with_owners(vec![did(&owner)]);
            assert_eq!(chain.accept(&create, None), Ok(Step::Next));
            let step = if links {
                chain.accept_block(&linked, None, &link_bundle, Some(&link_sig))
            } else {
                chain.accept(&linked, None)
            };
            assert_eq!(step, Ok(Step::Next));
            chain
        };

        let mut with_link = client(true);
        assert_eq!(with_link.owners_at(set.seq), [did(&rotated)]);
        assert!(server_owner(&rotated, true) && !server_owner(&owner, true));
        assert_eq!(
            with_link.accept_block(&set, None, &set_bundle, Some(&set_sig)),
            Ok(Step::Next),
            "the rotated owner's move holds"
        );
        assert_eq!(with_link.moves().len(), 1);
        // Kept with the head: a chain picked up from it reads the same owner.
        let resumed = ChannelChain::new(&label_cid("bafyCreate"), &old, with_link.head().cloned())
            .with_owners(vec![did(&owner)]);
        assert_eq!(resumed.owners_at(set.seq + 1), [did(&rotated)]);

        let mut without = client(false);
        assert!(!server_owner(&rotated, false) && server_owner(&owner, false));
        assert!(matches!(
            without.accept_block(&set, None, &set_bundle, Some(&set_sig)),
            Err(ChainBreak::BadMove { .. })
        ));
    }

    /// A record taken without its block may be a key link (JEP-0005 rule
    /// 7b): until its block is read, no move after it is taken, whoever
    /// signed it, not even the owner the chain was given (rule 11a). Read,
    /// the verdict follows the block: the old owner's move is refused, the
    /// linked key's holds.
    #[test]
    fn a_move_after_a_record_read_without_its_block_waits_for_the_block() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, rotated, new) = (
            generate_signing_key(),
            generate_signing_key(),
            generate_signing_key(),
        );
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let (link_bundle, link_sig, link_cid, _) = key_link_block(&owner, &rotated);
        let linked = server.push_cid(&link_cid, 20);
        let by_old = move_block(&server, &new, &owner);
        let by_rotated = move_block(&server, &new, &rotated);
        server.key = new.clone();
        let set = server.push("set", 30);
        let unread = || {
            let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &old, None)
                .with_owners(vec![did(&owner)]);
            assert_eq!(chain.accept(&create, None), Ok(Step::Next));
            assert_eq!(chain.accept_unverified(&linked), Ok(Step::Next));
            chain
        };
        let hole = Err(ChainBreak::MoveUnverified {
            seq: set.seq,
            from: linked.seq,
            to: set.seq,
        });

        for (bundle, sig, holds) in [(&by_old, "old", false), (&by_rotated, "rotated", true)]
            .map(|((b, s), who, holds)| (b.clone(), s.clone(), (who, holds)))
        {
            let mut chain = unread();
            // Before the block: not taken, the head where it was.
            assert_eq!(chain.accept_block(&set, None, &bundle, Some(&sig)), hole);
            assert_eq!(chain.head().unwrap().seq, linked.seq);
            assert!(chain.moves().is_empty());
            // Kept with the head: a chain picked up from it waits too.
            let mut resumed =
                ChannelChain::new(&label_cid("bafyCreate"), &old, chain.head().cloned())
                    .with_owners(vec![did(&owner)]);
            assert_eq!(resumed.accept_block(&set, None, &bundle, Some(&sig)), hole);
            // Read: the link is in, and the verdict is the block's.
            assert_eq!(
                chain.accept_block(&linked, Some(&link_cid), &link_bundle, Some(&link_sig)),
                Ok(Step::Behind)
            );
            assert_eq!(chain.owners_at(set.seq), [did(&rotated)]);
            let got = chain.accept_block(&set, None, &bundle, Some(&sig));
            match holds {
                (_, true) => assert_eq!(got, Ok(Step::Next)),
                (who, false) => assert!(
                    matches!(got, Err(ChainBreak::BadMove { .. })),
                    "the {who} owner's move after its link: {got:?}"
                ),
            }
        }
    }

    /// A key link delivered without a signature that verifies is not read:
    /// its record is in the chain as unread history, and no move after it is
    /// taken, not even the owner's the chain was given (JEP-0005 rules 7b and
    /// 11a), live or not.
    #[test]
    fn a_key_link_delivered_unsigned_is_unread_history() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, rotated, new) = (
            generate_signing_key(),
            generate_signing_key(),
            generate_signing_key(),
        );
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let (link_bundle, link_sig, link_cid, _) = key_link_block(&owner, &rotated);
        let linked = server.push_cid(&link_cid, 20);
        let (bundle, sig) = move_block(&server, &new, &owner);
        server.key = new.clone();
        let set = server.push("set", 30);
        let hole = Err(ChainBreak::MoveUnverified {
            seq: set.seq,
            from: linked.seq,
            to: set.seq,
        });
        for live in [false, true] {
            let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &old, None)
                .with_owners(vec![did(&owner)]);
            assert_eq!(chain.accept(&create, None), Ok(Step::Next));
            let step = match live {
                false => chain.accept_block(&linked, Some(&link_cid), &link_bundle, None),
                true => chain.accept_block_live(&linked, Some(&link_cid), &link_bundle, None),
            };
            assert_eq!(step, Ok(Step::Next));
            assert_eq!(chain.accept_block(&set, None, &bundle, Some(&sig)), hole);
            assert!(chain.moves().is_empty());
            // Read with its signature, the link holds and the old owner's
            // move is refused.
            assert_eq!(
                chain.accept_block(&linked, Some(&link_cid), &link_bundle, Some(&link_sig)),
                Ok(Step::Behind)
            );
            assert_eq!(chain.owners_at(set.seq), [did(&rotated)]);
            assert!(matches!(
                chain.accept_block(&set, None, &bundle, Some(&sig)),
                Err(ChainBreak::BadMove { .. })
            ));
        }
    }

    /// A block of another kind delivered unsigned (one from before signed
    /// delivery) is read: its CID fixes its kind, so it is no key link, and
    /// a move after it is judged, live or not, and also when it fills a
    /// live gap below the move.
    #[test]
    fn an_unsigned_block_of_another_kind_does_not_hold_a_move() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, new) = (generate_signing_key(), generate_signing_key());
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let (b1_bundle, _, b1_cid) = text_block("b1");
        let b1 = server.push_cid(&b1_cid, 20);
        let (bundle, sig) = move_block(&server, &new, &owner);
        server.key = new.clone();
        let set = server.push("set", 30);
        let start = || {
            let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &old, None)
                .with_owners(vec![did(&owner)]);
            assert_eq!(chain.accept(&create, None), Ok(Step::Next));
            chain
        };
        for live in [false, true] {
            let mut chain = start();
            let step = match live {
                false => chain.accept_block(&b1, Some(&b1_cid), &b1_bundle, None),
                true => chain.accept_block_live(&b1, Some(&b1_cid), &b1_bundle, None),
            };
            assert_eq!(step, Ok(Step::Next));
            assert!(chain.head().unwrap().gaps.is_empty());
            assert_eq!(
                chain.accept_block(&set, None, &bundle, Some(&sig)),
                Ok(Step::Next)
            );
        }
        // Skipped live, then filled in unsigned: the gap closes.
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let b1 = server.push_cid(&b1_cid, 20);
        let b2 = server.push("b2", 25);
        let (bundle, sig) = move_block(&server, &new, &owner);
        server.key = new.clone();
        let set = server.push("set", 30);
        let mut chain =
            ChannelChain::new(&label_cid("bafyCreate"), &old, None).with_owners(vec![did(&owner)]);
        assert_eq!(chain.accept_live(&create, None), Ok(Step::Next));
        assert_eq!(
            chain.accept_live(&b2, None),
            Ok(Step::Gap { from: 1, to: 2 })
        );
        assert_eq!(
            chain.accept_block(&b1, Some(&b1_cid), &b1_bundle, None),
            Ok(Step::Behind)
        );
        assert!(chain.head().unwrap().gaps.is_empty());
        assert_eq!(
            chain.accept_block_live(&set, None, &bundle, Some(&sig)),
            Ok(Step::Next)
        );
    }

    /// A move the head already holds, read again below it to fill the run it
    /// sits in, keeps what the read filled in: the run closes and stays
    /// closed, here and in a head picked up from this one.
    #[test]
    fn a_held_move_read_into_its_run_keeps_the_run_filled() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, new) = (generate_signing_key(), generate_signing_key());
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let (b1_bundle, b1_sig, b1_cid) = text_block("b1");
        let b1 = server.push_cid(&b1_cid, 20);
        let (bundle, sig) = move_block(&server, &new, &owner);
        let set_cid = crate::open::open(&crate::DeliveredBlock {
            bundle_b64: bundle.clone(),
            sig_b64: Some(sig.clone()),
            receipts: Vec::new(),
            delivery_cid: String::new(),
            ingest: None,
        })
        .unwrap()
        .cid;
        server.key = new.clone();
        let set = server.push_cid(&set_cid, 30);
        let b3 = server.push("b3", 40);
        let held = vec![HeadMove {
            seq: set.seq,
            sequencer: did(&new),
        }];
        let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &old, None)
            .with_owners(vec![did(&owner)])
            .with_moves(held);
        assert_eq!(chain.accept_live(&create, None), Ok(Step::Next));
        assert_eq!(
            chain.accept_live(&b3, None),
            Ok(Step::Gap { from: 1, to: 3 })
        );
        assert_eq!(
            chain.accept_block(&b1, Some(&b1_cid), &b1_bundle, Some(&b1_sig)),
            Ok(Step::Behind)
        );
        assert_eq!(
            chain.accept_block(&set, None, &bundle, Some(&sig)),
            Ok(Step::Behind)
        );
        assert!(chain.head().unwrap().gaps.is_empty());
        assert_eq!(chain.moves().len(), 1);
        let resumed = ChannelChain::new(&label_cid("bafyCreate"), &old, chain.head().cloned());
        assert!(resumed.head().unwrap().gaps.is_empty());
    }

    /// A key link delivered unsigned right after a live gap is unread too:
    /// filling the gap below it does not make it read.
    #[test]
    fn an_unsigned_key_link_past_a_live_gap_stays_unread_when_the_gap_fills() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, rotated, new) = (
            generate_signing_key(),
            generate_signing_key(),
            generate_signing_key(),
        );
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let (b1_bundle, b1_sig, b1_cid) = text_block("b1");
        let b1 = server.push_cid(&b1_cid, 20);
        let (link_bundle, _, link_cid, _) = key_link_block(&owner, &rotated);
        let linked = server.push_cid(&link_cid, 25);
        let (bundle, sig) = move_block(&server, &new, &owner);
        server.key = new.clone();
        let set = server.push("set", 30);
        let mut chain =
            ChannelChain::new(&label_cid("bafyCreate"), &old, None).with_owners(vec![did(&owner)]);
        assert_eq!(chain.accept_live(&create, None), Ok(Step::Next));
        assert_eq!(
            chain.accept_block_live(&linked, Some(&link_cid), &link_bundle, None),
            Ok(Step::Gap { from: 1, to: 2 })
        );
        assert_eq!(
            chain.accept_block(&b1, None, &b1_bundle, Some(&b1_sig)),
            Ok(Step::Behind)
        );
        assert_eq!(
            chain.accept_block_live(&set, None, &bundle, Some(&sig)),
            Err(ChainBreak::MoveUnverified {
                seq: set.seq,
                from: linked.seq,
                to: set.seq
            })
        );
        assert!(chain.moves().is_empty());
    }

    /// Owner history a chain lost stays lost as the head moves on, and
    /// across a head saved and picked up again: no move after it is taken.
    #[test]
    fn owner_history_lost_stays_lost_past_later_records() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, new) = (generate_signing_key(), generate_signing_key());
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let b1 = server.push("b1", 20);
        let b2 = server.push("b2", 25);
        let (bundle, sig) = move_block(&server, &new, &owner);
        server.key = new.clone();
        let set = server.push("set", 30);
        let mut chain =
            ChannelChain::new(&label_cid("bafyCreate"), &old, None).with_owners(vec![did(&owner)]);
        assert_eq!(chain.accept(&create, None), Ok(Step::Next));
        assert_eq!(chain.accept(&b1, None), Ok(Step::Next));
        let mut lost = chain.head().cloned().unwrap();
        lost.owners_unknown_from = Some(b1.seq);
        let resume = |head: Option<ChainHead>| {
            ChannelChain::new(&label_cid("bafyCreate"), &old, head).with_owners(vec![did(&owner)])
        };
        let mut chain = resume(Some(lost));
        assert_eq!(chain.accept_live(&b2, None), Ok(Step::Next));
        assert_eq!(chain.head().unwrap().owners_unknown_from, Some(b1.seq));
        let hole = Err(ChainBreak::MoveUnverified {
            seq: set.seq,
            from: b1.seq,
            to: b1.seq,
        });
        assert_eq!(
            chain.accept_block_live(&set, None, &bundle, Some(&sig)),
            hole
        );
        let mut resumed = resume(chain.head().cloned());
        assert_eq!(resumed.accept_block(&set, None, &bundle, Some(&sig)), hole);
        assert!(resumed.moves().is_empty());
    }

    /// A move delivered right after a live gap is not taken: the gap may
    /// hold a key link (JEP-0005 rules 7b and 11a). Once the gap is read in
    /// order, it is.
    #[test]
    fn a_move_after_a_live_gap_is_not_taken_until_the_gap_is_filled() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, new) = (generate_signing_key(), generate_signing_key());
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let (b1_bundle, b1_sig, b1_cid) = text_block("b1");
        let b1 = server.push_cid(&b1_cid, 20);
        let b2 = server.push("b2", 25);
        let (bundle, sig) = move_block(&server, &new, &owner);
        server.key = new.clone();
        let set = server.push("set", 30);
        let mut chain =
            ChannelChain::new(&label_cid("bafyCreate"), &old, None).with_owners(vec![did(&owner)]);
        assert_eq!(chain.accept_live(&create, None), Ok(Step::Next));
        assert_eq!(
            chain.accept_live(&b2, None),
            Ok(Step::Gap { from: 1, to: 2 })
        );
        assert_eq!(
            chain.accept_block_live(&set, None, &bundle, Some(&sig)),
            Err(ChainBreak::MoveUnverified {
                seq: set.seq,
                from: 1,
                to: 2
            })
        );
        assert!(chain.moves().is_empty());
        // Read without its block, b1 may be a key link: still not taken.
        assert_eq!(chain.accept(&b1, None), Ok(Step::Behind));
        assert!(matches!(
            chain.accept_block_live(&set, None, &bundle, Some(&sig)),
            Err(ChainBreak::MoveUnverified { .. })
        ));
        assert_eq!(
            chain.accept_block(&b1, None, &b1_bundle, Some(&b1_sig)),
            Ok(Step::Behind)
        );
        assert_eq!(
            chain.accept_block_live(&set, None, &bundle, Some(&sig)),
            Ok(Step::Next)
        );
        assert_eq!(chain.moves().len(), 1);
    }

    /// A key link the live stream went past (JEP-0005 rule 7b): filled in
    /// later, it is kept once the run it sits in connects, in order, from
    /// the record held before the run to the record after it, and then the
    /// linked key's move holds. Filled in out of order, or from a run that
    /// does not meet the record after it, it is kept nowhere.
    #[test]
    fn a_key_link_filled_in_below_the_head_counts_once_its_run_connects() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, rotated, new) = (
            generate_signing_key(),
            generate_signing_key(),
            generate_signing_key(),
        );
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let (b1_bundle, b1_sig, b1_cid) = text_block("b1");
        let b1 = server.push_cid(&b1_cid, 20);
        let (link_bundle, link_sig, link_cid, _) = key_link_block(&owner, &rotated);
        let linked = server.push_cid(&link_cid, 30);
        let b3 = server.push("b3", 40);
        let (set_bundle, set_sig) = move_block(&server, &new, &rotated);
        let old_key = std::mem::replace(&mut server.key, new.clone());
        let set = server.push("set", 50);
        let live = || {
            let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &old, None)
                .with_owners(vec![did(&owner)]);
            assert_eq!(chain.accept(&create, None), Ok(Step::Next));
            assert_eq!(
                chain.accept_live(&b3, None),
                Ok(Step::Gap { from: 1, to: 3 })
            );
            chain
        };

        // In order: the run connects, and the link counts from its seq.
        let mut chain = live();
        assert_eq!(
            chain.accept_block(&b1, None, &b1_bundle, Some(&b1_sig)),
            Ok(Step::Behind)
        );
        assert_eq!(
            chain.accept_block(&linked, None, &link_bundle, Some(&link_sig)),
            Ok(Step::Behind)
        );
        assert_eq!(chain.owners_at(set.seq), [did(&rotated)]);
        assert_eq!(
            chain.accept_block_live(&set, None, &set_bundle, Some(&set_sig)),
            Ok(Step::Next),
            "the linked key's move holds"
        );
        // Kept with the head.
        let resumed = ChannelChain::new(&label_cid("bafyCreate"), &old, chain.head().cloned())
            .with_owners(vec![did(&owner)]);
        assert_eq!(resumed.owners_at(set.seq + 1), [did(&rotated)]);

        // Out of order: the link does not connect, and counts for nothing.
        let mut early = live();
        assert_eq!(
            early.accept_block(&linked, None, &link_bundle, Some(&link_sig)),
            Ok(Step::Behind)
        );
        assert_eq!(early.owners_at(set.seq), [did(&owner)]);
        // Its run is still unread, so the move is not judged at all.
        assert!(matches!(
            early.accept_block_live(&set, None, &set_bundle, Some(&set_sig)),
            Err(ChainBreak::MoveUnverified { .. })
        ));

        // A run that does not meet the record after it: the sequencer's own
        // other record 2, with the link, on top of record 1. It connects from
        // below, but not to record 3, so the run and its link are dropped.
        let mut forked = live();
        assert_eq!(
            forked.accept_block(&b1, None, &b1_bundle, Some(&b1_sig)),
            Ok(Step::Behind)
        );
        let other = Seq {
            key: old_key,
            records: vec![create.clone(), b1.clone()],
        }
        .push_cid(&link_cid, 31);
        assert_ne!(other.hash(), linked.hash());
        assert_eq!(
            forked.accept_block(&other, None, &link_bundle, Some(&link_sig)),
            Ok(Step::Behind)
        );
        assert_eq!(forked.owners_at(set.seq), [did(&owner)]);
        assert!(forked.head().unwrap().gaps.is_empty());
    }

    /// The run filled in below the head holds across the edges: a live
    /// stream's first record past the start, anchored at the genesis
    /// `prev`; a head saved and resumed with a run half filled; and a record
    /// at a seq already connected, which keeps nothing by it.
    #[test]
    fn a_filled_in_run_holds_from_the_start_across_a_resume_and_once_per_record() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, rotated) = (generate_signing_key(), generate_signing_key());
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let (b1_bundle, b1_sig, b1_cid) = text_block("b1");
        let b1 = server.push_cid(&b1_cid, 20);
        let (link_bundle, link_sig, link_cid, _) = key_link_block(&owner, &rotated);
        let linked = server.push_cid(&link_cid, 30);
        let b3 = server.push("b3", 40);
        let fresh = |head: Option<ChainHead>| {
            ChannelChain::new(&label_cid("bafyCreate"), &old, head).with_owners(vec![did(&owner)])
        };

        // A live stream's first record is b3: the run 0..3 connects from
        // the genesis record, and the link in it counts.
        let mut chain = fresh(None);
        assert_eq!(
            chain.accept_live(&b3, None),
            Ok(Step::Gap { from: 0, to: 3 })
        );
        assert_eq!(chain.accept(&create, None), Ok(Step::Behind));
        // Saved and resumed with the run half filled.
        let mut chain = fresh(chain.head().cloned());
        assert_eq!(
            chain.accept_block(&b1, None, &b1_bundle, Some(&b1_sig)),
            Ok(Step::Behind)
        );
        assert_eq!(
            chain.accept_block(&linked, None, &link_bundle, Some(&link_sig)),
            Ok(Step::Behind)
        );
        assert_eq!(chain.owners_at(b3.seq + 1), [did(&rotated)]);

        // Another record 1, carrying the link, after the real record 1
        // connected: it is not the record that connected, and keeps nothing.
        let mut once = fresh(None);
        once.accept_live(&b3, None).unwrap();
        once.accept(&create, None).unwrap();
        once.accept_block(&b1, None, &b1_bundle, Some(&b1_sig))
            .unwrap();
        let stranger = generate_signing_key();
        let (other_bundle, other_sig, other_cid, _) = key_link_block(&owner, &stranger);
        let other_b1 = Seq {
            key: server.key.clone(),
            records: vec![create.clone()],
        }
        .push_cid(&other_cid, 21);
        assert_eq!(
            once.accept_block(&other_b1, None, &other_bundle, Some(&other_sig)),
            Ok(Step::Behind)
        );
        // Read without its block, the real record 2 fills nothing: it may
        // be a key link. With it, the run completes, and only its own link
        // is in: nothing the other record 1 carried.
        assert_eq!(once.accept(&linked, None), Ok(Step::Behind));
        assert_eq!(once.head().unwrap().gaps.len(), 1);
        assert_eq!(
            once.accept_block(&linked, None, &link_bundle, Some(&link_sig)),
            Ok(Step::Behind)
        );
        assert!(once.head().unwrap().gaps.is_empty());
        assert_eq!(once.owners_at(b3.seq + 1), [did(&rotated)]);
    }

    /// The runs a head keeps open are capped ([`MAX_HEAD_GAPS`]): past it the
    /// oldest goes, and a run filled into it afterwards connects nothing and
    /// is no fork; its key link counts for nothing.
    #[test]
    fn a_head_keeps_at_most_max_head_gaps_runs() {
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let (owner, rotated) = (generate_signing_key(), generate_signing_key());
        let mut server = Seq::new();
        let old = server.did();
        let create = server.push("bafyCreate", 10);
        let (link_bundle, link_sig, link_cid, _) = key_link_block(&owner, &rotated);
        let linked = server.push_cid(&link_cid, 20);
        let mut chain =
            ChannelChain::new(&label_cid("bafyCreate"), &old, None).with_owners(vec![did(&owner)]);
        assert_eq!(chain.accept(&create, None), Ok(Step::Next));
        // One gap past the link, then MAX_HEAD_GAPS more, each skipping one.
        for i in 0..=MAX_HEAD_GAPS {
            server.push(&format!("skipped {i}"), 30 + 2 * i as u64);
            let ahead = server.push(&format!("ahead {i}"), 31 + 2 * i as u64);
            assert!(matches!(
                chain.accept_live(&ahead, None),
                Ok(Step::Gap { .. })
            ));
        }
        let head = chain.head().unwrap();
        assert_eq!(head.gaps.len(), MAX_HEAD_GAPS);
        assert!(
            head.gaps.iter().all(|g| g.from > linked.seq),
            "the oldest went"
        );
        // Filled into the dropped run: behind, no fork, and no owner moved.
        assert_eq!(
            chain.accept_block(&linked, None, &link_bundle, Some(&link_sig)),
            Ok(Step::Behind)
        );
        assert_eq!(chain.owners_at(u64::MAX), [did(&owner)]);
    }

    /// A chain that starts with no head (a new connection) does not take a
    /// move as its first delivery: nothing before it is read, so who may move
    /// the channel is not known there (JEP-0005 rules 7b and 11a). One told
    /// of the moves its device verified holds a record past them to the new
    /// sequencer, the move not delivered again. A first record by the pinned
    /// sequencer is still a gap.
    #[test]
    fn a_chain_with_no_head_holds_a_record_past_a_move_to_the_new_sequencer() {
        let mut server = Seq::new();
        let old = server.did();
        server.push("bafyCreate", 10);
        server.push("b1", 20);
        let owner = generate_signing_key();
        let owner_did = jig_core::Did::from_ed25519_pubkey(owner.verifying_key().as_bytes())
            .to_did_jig_string();
        let new = generate_signing_key();
        let (bundle, sig) = move_block(&server, &new, &owner);
        server.key = new.clone();
        let new_did = server.did();
        let set = server.push("set", 30);
        let after = server.push("b3", 40);
        let fresh = || {
            ChannelChain::new(&label_cid("bafyCreate"), &old, None)
                .with_owners(vec![owner_did.clone()])
        };
        let moved = [HeadMove {
            seq: 2,
            sequencer: new_did.clone(),
        }];

        let mut chain = fresh();
        assert_eq!(
            chain.accept_block_live(&set, None, &bundle, Some(&sig)),
            Err(ChainBreak::MoveUnverified {
                seq: 2,
                from: 0,
                to: 2
            })
        );
        assert!(chain.moves().is_empty());
        assert!(chain.head().is_none());

        // A move that does not verify leaves nothing behind.
        let mut refused = fresh();
        assert!(
            refused
                .accept_block_live(&set, None, &bundle, None)
                .is_err()
        );
        assert!(refused.moves().is_empty());

        // Pinned moves: the new sequencer's record, with no move delivered.
        let mut pinned = fresh().with_moves(moved.to_vec());
        assert_eq!(
            pinned.accept_live(&after, None),
            Ok(Step::Gap { from: 0, to: 3 })
        );
        assert_eq!(pinned.moves(), moved);
        // Without them, it is not the pinned sequencer's.
        assert!(fresh().accept_live(&after, None).is_err());
        // The pinned sequencer's own first record is a gap, as ever.
        assert_eq!(
            fresh().accept_live(&server.records[1], None),
            Ok(Step::Gap { from: 0, to: 1 })
        );
    }

    /// The owner moves the channel's sequencer (JEP-0005 rule 11a): its
    /// `sequencer-set`, delivered with the new sequencer's record right after
    /// the head it cites, hands the chain on. From there the new sequencer
    /// signs, and the old one's records are refused. A move not signed by an
    /// owner this client knows, or a chain told of no owner, takes nothing.
    #[test]
    fn a_move_hands_the_chain_to_the_new_sequencer() {
        let mut server = Seq::new();
        let old = server.did();
        server.push("bafyCreate", 10);
        server.push("b1", 20);
        let owner = generate_signing_key();
        let owner_did = jig_core::Did::from_ed25519_pubkey(owner.verifying_key().as_bytes())
            .to_did_jig_string();
        let new = generate_signing_key();
        let (bundle, sig) = move_block(&server, &new, &owner);
        let old_key = std::mem::replace(&mut server.key, new.clone());
        let new_did = server.did();
        let set = server.push("set", 30);
        let after = server.push("b3", 40);
        let stale = {
            let mut forked = server.fork_with(old_key.clone());
            forked.records.truncate(3);
            forked.push("b3 by the old sequencer", 40)
        };

        let read = |owners: Vec<String>| {
            let mut chain =
                ChannelChain::new(&label_cid("bafyCreate"), &old, None).with_owners(owners);
            for r in &server.records[..2] {
                assert_eq!(chain.accept(r, None), Ok(Step::Next));
            }
            chain
        };

        let mut chain = read(vec![owner_did.clone()]);
        assert_eq!(
            chain.accept_block(&set, None, &bundle, Some(&sig)),
            Ok(Step::Next)
        );
        assert_eq!(
            chain.moves(),
            [HeadMove {
                seq: 2,
                sequencer: new_did.clone()
            }]
        );
        assert_eq!(chain.accept(&after, None), Ok(Step::Next));
        assert!(matches!(
            chain.clone().accept(&stale, None),
            Err(ChainBreak::Superseded { seq: 3, .. })
        ));
        // Kept with the head: a chain picked up from it holds the move.
        let resumed = ChannelChain::new(&label_cid("bafyCreate"), &old, chain.head().cloned());
        assert_eq!(resumed.moves(), chain.moves());

        // Without the block, or by someone who is not an owner, or with no
        // owner known: the new key's record is not the old sequencer's.
        assert!(read(vec![owner_did.clone()]).accept(&set, None).is_err());
        assert!(matches!(
            read(vec![owner_did.clone()]).accept_block(&set, None, &bundle, None),
            Err(ChainBreak::BadMove { .. })
        ));
        let stranger = generate_signing_key();
        let mut by_stranger = read(vec![owner_did]);
        let mut at = Seq {
            key: old_key,
            records: server.records[..2].to_vec(),
        };
        let (bundle, sig) = move_block(&at, &new, &stranger);
        at.key = new;
        let refused = by_stranger
            .accept_block(&set, None, &bundle, Some(&sig))
            .unwrap_err();
        assert!(matches!(refused, ChainBreak::BadMove { .. }));
        assert!(
            refused.to_string().contains("not an owner of the channel"),
            "{refused}"
        );
        assert!(matches!(
            read(vec![]).accept_block(&set, None, &bundle, Some(&sig)),
            Err(ChainBreak::BadMove { .. })
        ));
    }

    /// History that spans two key changes verifies across the chain of DIDs,
    /// in order: each key signs its stretch, and once a newer one has
    /// signed, an older one adds nothing.
    #[test]
    fn a_chain_spans_the_key_links_one_way_only() {
        let mut server = Seq::new();
        let first = server.did();
        server.push("bafyCreate", 10);
        server.push("b1", 20);
        let first_key = server.rotate();
        let second = server.did();
        server.push("b2", 30);
        let at_second = server.fork_with(first_key.clone());
        server.rotate();
        let third = server.did();
        server.push("b3", 40);
        let records = server.records.clone();
        let dids = vec![first.clone(), second.clone(), third.clone()];
        let create = label_cid("bafyCreate");

        // Read from the start, again as pages, or on from a pinned head.
        let mut chain = ChannelChain::across(&create, dids.clone(), None);
        for r in &records {
            assert_eq!(chain.accept(r, None), Ok(Step::Next));
        }
        assert_eq!(chain.sequencer(), third);
        for r in &records {
            assert_eq!(chain.accept(r, None), Ok(Step::Behind), "a page of history");
        }
        let mut pinned =
            ChannelChain::across(&create, dids.clone(), Some(ChainHead::of(&records[1])));
        assert_eq!(
            pinned.accept(&records[3], None),
            Ok(Step::Gap { from: 2, to: 3 })
        );
        assert_eq!(pinned.accept(&records[2], None), Ok(Step::Next));
        assert_eq!(pinned.accept(&records[3], None), Ok(Step::Next));

        // After the second DID's first record, the first key signs on.
        let mut chain = ChannelChain::across(&create, dids.clone(), None);
        for r in &records[..3] {
            chain.accept(r, None).unwrap();
        }
        let mut retired = at_second;
        let replay = retired.push("bReplay", 50);
        let broke = chain.clone().accept(&replay, None).unwrap_err();
        assert_eq!(
            broke,
            ChainBreak::RetiredKey {
                head: 2,
                seq: 3,
                signer: first.clone(),
                newer: second.clone(),
            }
        );
        assert_eq!(broke.code(), "chain-retired-key");
        assert!(!broke.is_signed_proof());
        assert_eq!(chain.proof(&replay, &broke), None);
        // Past a gap, and on a live stream, too.
        let further = retired.push("bFurther", 60);
        assert!(matches!(
            chain.clone().accept_live(&further, None),
            Err(ChainBreak::RetiredKey { .. })
        ));

        // A DID outside the chain is refused as before.
        let mut outsider = server.fork_with(generate_signing_key());
        let stranger = outsider.push("bStranger", 70);
        assert!(matches!(
            chain.accept(&stranger, None),
            Err(ChainBreak::Unsigned(RecordError::WrongSequencer { .. }))
        ));

        // A chain that knows only the first DID refuses the later ones.
        let mut unfollowed = ChannelChain::new(&create, &first, None);
        unfollowed.accept(&records[0], None).unwrap();
        unfollowed.accept(&records[1], None).unwrap();
        assert!(matches!(
            unfollowed.accept(&records[2], None),
            Err(ChainBreak::Unsigned(RecordError::WrongSequencer { .. }))
        ));
    }

    /// A rewrite signed by one key across a key change still proves itself;
    /// the proof names the key that signed both halves.
    #[test]
    fn a_rewrite_after_a_key_change_proves_itself_with_the_new_key() {
        let mut server = Seq::new();
        let first = server.did();
        server.push("bafyCreate", 10);
        server.rotate();
        let second = server.did();
        server.push("b1", 20);
        let mut fork = server.fork_with(server.key.clone());
        let honest = server.push("b2", 30);
        let other = fork.push("bOther", 30);
        let mut chain =
            ChannelChain::across(&label_cid("bafyCreate"), vec![first, second.clone()], None);
        for r in &server.records {
            chain.accept(r, None).unwrap();
        }
        assert_eq!(chain.head().unwrap().hash, hex::encode(honest.hash()));
        let broke = chain.accept(&other, None).unwrap_err();
        let proof = chain.proof(&other, &broke).expect("one key signed both");
        assert_eq!(proof.sequencer, second);
        assert_eq!(proof.verify(), Ok(broke));
    }

    #[test]
    fn a_chain_read_in_order_moves_its_head() {
        let mut server = Seq::new();
        let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &server.did(), None);
        let first = server.push("bafyCreate", 10);
        assert_eq!(
            chain.accept(&first, Some(label_cid("bafyCreate").as_str())),
            Ok(Step::Next)
        );
        let second = server.push("bafyPost", 20);
        assert_eq!(
            chain.accept(&second, Some(label_cid("bafyPost").as_str())),
            Ok(Step::Next)
        );
        assert_eq!(chain.head().unwrap().seq, 1);
        assert_eq!(
            chain.accept(&first, None),
            Ok(Step::Behind),
            "a page of history"
        );
        assert_eq!(
            chain.accept(&second, None),
            Ok(Step::Behind),
            "a re-delivery"
        );
    }

    /// A follower that carried a channel as the federation relay's copy, then
    /// follows it from its owner, serves the owner's records under the same
    /// channel and seqs (jig-server sets the copy aside on the accept). A
    /// client that pinned the copy's records cannot make the follower out to
    /// have contradicted itself: the two chains are signed by two keys.
    #[test]
    fn a_new_sequencer_for_a_channel_proves_nothing_against_the_old_one() {
        let (mut copy, mut owner) = (Seq::new(), Seq::new());
        let channel = label_cid("bafyCreate");
        let pinned = [copy.push("bafyCreate", 10), copy.push("bafyPost", 20)];
        let landed = [owner.push("bafyCreate", 10), owner.push("bafyPost", 30)];

        // Held to the follower's key, as a client holds its server's.
        let mut chain = ChannelChain::new(&channel, &copy.did(), None);
        for record in &pinned {
            chain.accept(record, None).unwrap();
        }
        let broke = chain.accept(&landed[1], None).unwrap_err();
        assert!(matches!(broke, ChainBreak::Unsigned(_)), "{broke}");
        assert!(!broke.is_signed_proof());
        assert!(chain.proof(&landed[1], &broke).is_none());

        // Held to the owner's key, over the pinned head: the two records
        // differ at seq 1, but the head is not the owner's, so no proof is
        // built from them, or none that verifies.
        let mut chain = ChannelChain::new(&channel, &owner.did(), chain.head().cloned());
        let broke = chain.accept(&landed[1], None).unwrap_err();
        assert!(
            chain
                .proof(&landed[1], &broke)
                .is_none_or(|proof| proof.verify().is_err())
        );
    }

    #[test]
    fn a_skipped_entry_is_a_gap_to_fill_not_a_contradiction() {
        let mut server = Seq::new();
        let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &server.did(), None);
        let records: Vec<_> = (0..4).map(|i| server.push(&format!("b{i}"), i)).collect();
        chain.accept(&records[0], None).unwrap();
        assert_eq!(
            chain.accept(&records[3], None),
            Ok(Step::Gap { from: 1, to: 3 })
        );
        for r in &records[1..] {
            assert_eq!(chain.accept(r, None), Ok(Step::Next));
        }
        // Joining late: everything before the first record seen is a gap.
        let mut late = ChannelChain::new(&label_cid("bafyCreate"), &server.did(), None);
        assert_eq!(
            late.accept(&records[2], None),
            Ok(Step::Gap { from: 0, to: 2 })
        );
    }

    #[test]
    fn a_live_gap_moves_on_and_keeps_checking() {
        let mut server = Seq::new();
        let records: Vec<_> = (0..4).map(|i| server.push(&format!("b{i}"), i)).collect();
        let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &server.did(), None);
        chain.accept_live(&records[0], None).unwrap();
        assert_eq!(
            chain.accept_live(&records[2], None),
            Ok(Step::Gap { from: 1, to: 2 })
        );
        assert_eq!(chain.head().unwrap().seq, 2);
        assert_eq!(chain.accept_live(&records[3], None), Ok(Step::Next));
    }

    #[test]
    fn a_rewritten_history_is_a_contradiction() {
        let mut honest = Seq::new();
        let did = honest.did();
        let first = honest.push("bafyCreate", 10);
        let second = honest.push("bafyPost", 20);

        // The same key signs another history after the same first entry.
        let mut fork = Seq {
            key: honest.key.clone(),
            records: vec![first.clone()],
        };
        let other_second = fork.push("bafyOther", 20);

        let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &did, None);
        chain.accept(&first, None).unwrap();
        chain.accept(&second, None).unwrap();
        assert_eq!(
            chain.accept(&other_second, None),
            Err(ChainBreak::Rewritten { seq: 1 })
        );
        let third_on_fork = fork.push("bafyMore", 30);
        assert_eq!(
            chain.accept(&third_on_fork, None),
            Err(ChainBreak::Forked { head: 1, seq: 2 })
        );
    }

    #[test]
    fn a_record_that_does_not_fit_is_a_contradiction() {
        let mut server = Seq::new();
        let did = server.did();
        let first = server.push("bafyCreate", 5_000);
        let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &did, None);
        chain.accept(&first, None).unwrap();

        // Further back than a defect is let be.
        let slow = server.push("bafyPost", 10);
        assert_eq!(
            chain.clone().accept(&slow, None),
            Err(ChainBreak::ClockBackwards { head: 0, seq: 1 })
        );
        assert!(matches!(
            chain
                .clone()
                .accept(&slow, Some(label_cid("bafyNotThisOne").as_str())),
            Err(ChainBreak::OtherBlock { .. })
        ));
        let mut stranger_chain =
            ChannelChain::new(&label_cid("bafyCreate"), &Seq::new().did(), None);
        assert!(matches!(
            stranger_chain.accept(&first, None),
            Err(ChainBreak::Unsigned(RecordError::WrongSequencer { .. }))
        ));
        let mut other_channel = ChannelChain::new(&label_cid("bafyElsewhere"), &did, None);
        assert!(matches!(
            other_channel.accept(&first, None),
            Err(ChainBreak::OtherChannel { .. })
        ));
    }

    /// A step back of at most [`CLOCK_STEP_TOLERANCE_MS`], by the key that
    /// signed the head, with `seq` and `prev` intact, is a defect: accepted,
    /// and reported once. Anything more is a contradiction, as before.
    #[test]
    fn a_small_clock_step_back_is_a_reported_defect_not_a_contradiction() {
        let create = label_cid("bafyCreate");
        // Logical only: the same millisecond, counter 1 then 0, as an
        // unfixed server signs two blocks that raced.
        let mut server = Seq::new();
        let did = server.did();
        let mut chain = ChannelChain::new(&create, &did, None);
        chain
            .accept(&server.push_at("bafyCreate", 5_000, 1), None)
            .unwrap();
        let raced = server.push_at("bafyRaced", 5_000, 0);
        assert_eq!(chain.accept(&raced, None), Ok(Step::Next));
        assert_eq!(
            chain.take_clock_defects(),
            [ClockDefect {
                channel_id: create.clone(),
                head: 0,
                seq: 1,
                back_ms: 0,
            }]
        );
        assert!(chain.take_clock_defects().is_empty(), "reported once");
        assert_eq!(chain.head().unwrap().seq, 1, "the head moved");
        // 15 ms back, the most a soak of the unfixed server showed.
        let late = server.push("bafyLate", 4_985);
        assert_eq!(chain.accept(&late, None), Ok(Step::Next));
        assert_eq!(chain.take_clock_defects()[0].back_ms, 15);
        // Live, too, and a re-delivery adds nothing.
        // Exactly the tolerance below the highest clock accepted (5 000).
        let at_limit = server.push("bafyLimit", 5_000 - CLOCK_STEP_TOLERANCE_MS);
        assert_eq!(chain.accept_live(&at_limit, None), Ok(Step::Next));
        assert_eq!(chain.accept(&at_limit, None), Ok(Step::Behind));
        assert_eq!(chain.take_clock_defects().len(), 1);

        // One millisecond more is a contradiction, with its proof.
        let mut strict = Seq::new();
        let did = strict.did();
        let mut chain = ChannelChain::new(&create, &did, None);
        chain
            .accept(&strict.push("bafyCreate", 5_000), None)
            .unwrap();
        let too_far = strict.push("bafyFar", 5_000 - CLOCK_STEP_TOLERANCE_MS - 1);
        let broke = chain.accept(&too_far, None).unwrap_err();
        assert_eq!(broke, ChainBreak::ClockBackwards { head: 0, seq: 1 });
        let proof = chain.proof(&too_far, &broke).expect("a signed proof");
        assert_eq!(proof.verify(), Ok(broke));
        assert!(chain.take_clock_defects().is_empty());

        // A proof of a small step no longer shows a contradiction.
        let mut small = Seq::new();
        let first = small.push("bafyCreate", 5_000);
        let second = small.push("bafySmall", 4_990);
        let kept = ChainProof {
            channel_id: create.clone(),
            sequencer: small.did(),
            head: Some(first),
            record: second,
        };
        assert!(kept.verify().is_err());
    }

    /// The tolerance is measured from the highest clock the chain has
    /// accepted, so a sequencer cannot walk its clock back step by step:
    /// three steps of 600 ms each, the second already 1200 ms below the
    /// highest. The same holds across sessions, from the head as pinned.
    #[test]
    fn steps_back_do_not_add_up_past_the_highest_clock_accepted() {
        let create = label_cid("bafyCreate");
        let mut server = Seq::new();
        let did = server.did();
        let top = server.push("bafyCreate", 5_000);
        let first = server.push("bafyOne", 4_400);
        let second = server.push("bafyTwo", 3_800);

        let mut chain = ChannelChain::new(&create, &did, None);
        chain.accept(&top, None).unwrap();
        assert_eq!(chain.accept(&first, None), Ok(Step::Next));
        assert_eq!(chain.take_clock_defects()[0].back_ms, 600);
        let pinned = chain.head().unwrap().clone();
        assert_eq!(pinned.clock_high(), (5_000, 0), "the highest is kept");
        let broke = chain.clone().accept(&second, None).unwrap_err();
        assert_eq!(broke, ChainBreak::ClockBackwards { head: 0, seq: 2 });
        // The proof is the highest record and this one, and stands alone.
        let proof = chain.proof(&second, &broke).expect("a signed proof");
        assert_eq!(proof.head.as_ref(), Some(&top));
        assert_eq!(proof.verify(), Ok(broke.clone()));

        // A new session, from the head as kept: the same answer.
        let kept: ChainHead =
            serde_json::from_str(&serde_json::to_string(&pinned).unwrap()).unwrap();
        let mut resumed = ChannelChain::new(&create, &did, Some(kept));
        assert_eq!(resumed.clone().accept(&second, None), Err(broke.clone()));
        // Past a gap, and on a live stream, as well.
        let mut gapped = Seq {
            key: server.key.clone(),
            records: server.records[..2].to_vec(),
        };
        gapped.push("bafySkipped", 4_500);
        let far = gapped.push("bafyFar", 3_900);
        assert_eq!(
            resumed.clone().accept_live(&far, None),
            Err(ChainBreak::ClockBackwards { head: 0, seq: 3 })
        );

        // Back up within the tolerance of the highest is fine, and moves
        // nothing but the head.
        let mut climbing = Seq {
            key: server.key.clone(),
            records: server.records[..2].to_vec(),
        };
        let up = climbing.push("bafyUp", 4_600);
        assert_eq!(resumed.accept(&up, None), Ok(Step::Next));
        assert!(resumed.take_clock_defects().is_empty(), "not a step back");
        assert_eq!(resumed.head().unwrap().clock_high(), (5_000, 0));
        let past = climbing.push("bafyPast", 5_100);
        assert_eq!(resumed.accept(&past, None), Ok(Step::Next));
        assert_eq!(resumed.head().unwrap().high, None, "a new highest");

        // Two records far apart in seq prove nothing unless the later one is
        // more than the tolerance below the earlier one.
        let near = ChainProof {
            channel_id: create.clone(),
            sequencer: did.clone(),
            head: Some(top),
            record: first,
        };
        assert!(near.verify().is_err());
    }

    /// The step is let be only when the head's own record shows the same key
    /// signed it. A head signed by another key, or kept without its record,
    /// stays strict.
    #[test]
    fn a_clock_step_back_from_another_key_or_a_bare_head_is_a_contradiction() {
        let create = label_cid("bafyCreate");
        let mut ours = Seq::new();
        let did = ours.did();
        let first = ours.push("bafyCreate", 5_000);
        let step = ours.push("bafyStep", 4_990);

        // The head this device holds was signed by another key.
        let mut theirs = Seq::new();
        let their_head = theirs.push("bafyCreate", 5_000);
        let mut held = ChainHead::of(&first);
        held.record = Some(their_head);
        let mut chain = ChannelChain::new(&create, &did, Some(held));
        assert_eq!(
            chain.accept(&step, None),
            Err(ChainBreak::ClockBackwards { head: 0, seq: 1 })
        );

        // Across a key change: the head is the old DID's, the next record
        // the new one's, 10 ms lower. Two keys' clocks are not one
        // sequencer's defect: a contradiction, which proves nothing alone.
        let mut rotated = Seq::new();
        let old_did = rotated.did();
        let before = rotated.push("bafyCreate", 5_000);
        rotated.rotate();
        let new_did = rotated.did();
        let after = rotated.push("bafyAfter", 4_990);
        let mut chain = ChannelChain::across(&create, vec![old_did, new_did], None);
        chain.accept(&before, None).unwrap();
        let broke = chain.accept(&after, None).unwrap_err();
        assert_eq!(broke, ChainBreak::ClockBackwards { head: 0, seq: 1 });
        assert_eq!(chain.proof(&after, &broke), None);
        assert!(chain.take_clock_defects().is_empty());

        // A record from another key altogether is refused as unsigned.
        let mut chain = ChannelChain::new(&create, &did, None);
        chain.accept(&first, None).unwrap();
        let mut other = Seq {
            key: generate_signing_key(),
            records: vec![first.clone()],
        };
        assert!(matches!(
            chain.accept(&other.push("bafyOther", 4_990), None),
            Err(ChainBreak::Unsigned(_))
        ));
        assert!(chain.take_clock_defects().is_empty());

        // A head kept without its record cannot show who signed it.
        let mut bare = ChainHead::of(&first);
        bare.record = None;
        let mut chain = ChannelChain::new(&create, &did, Some(bare));
        assert_eq!(
            chain.accept(&step, None),
            Err(ChainBreak::ClockBackwards { head: 0, seq: 1 })
        );
    }

    #[test]
    fn a_signed_break_carries_a_proof_anyone_can_check() {
        let mut honest = Seq::new();
        let did = honest.did();
        let first = honest.push("bafyCreate", 10);
        let second = honest.push("bafyPost", 20);
        let mut fork = Seq {
            key: honest.key.clone(),
            records: vec![first.clone()],
        };
        let other_second = fork.push("bafyOther", 20);

        let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &did, None);
        chain.accept(&first, None).unwrap();
        chain.accept(&second, None).unwrap();
        let broke = chain.accept(&other_second, None).unwrap_err();
        let proof = chain
            .proof(&other_second, &broke)
            .expect("two records at seq 1");
        assert_eq!(proof.head.as_ref(), Some(&second));
        assert_eq!(proof.verify(), Ok(broke));

        // Round-trips as kept, and fails once either half is not the
        // sequencer's or the halves agree.
        let kept: ChainProof =
            serde_json::from_str(&serde_json::to_string(&proof).unwrap()).unwrap();
        assert_eq!(kept.verify(), Ok(ChainBreak::Rewritten { seq: 1 }));
        let mut agreeing = proof.clone();
        agreeing.record = second.clone();
        assert!(agreeing.verify().is_err());
        let mut stranger = proof.clone();
        stranger.sequencer = Seq::new().did();
        assert!(stranger.verify().is_err());
        let mut elsewhere = proof;
        elsewhere.channel_id = label_cid("bafyElsewhere");
        assert!(elsewhere.verify().is_err());
    }

    #[test]
    fn a_break_that_proves_nothing_has_no_proof() {
        let mut server = Seq::new();
        let did = server.did();
        let first = server.push("bafyCreate", 50);
        let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &did, None);
        chain.accept(&first, None).unwrap();
        let next = server.push("bafyPost", 60);
        let broke = chain
            .clone()
            .accept(&next, Some(label_cid("bafyNotThisOne").as_str()))
            .unwrap_err();
        assert!(matches!(broke, ChainBreak::OtherBlock { .. }));
        assert_eq!(chain.proof(&next, &broke), None);

        // A head pinned without its record cannot show the other half.
        let mut bare = chain.head().unwrap().clone();
        bare.record = None;
        let mut pinned = ChannelChain::new(&label_cid("bafyCreate"), &did, Some(bare));
        let slow = {
            let mut s = Seq {
                key: server.key.clone(),
                records: vec![first],
            };
            s.push("bafySlow", 10)
        };
        let broke = pinned.accept(&slow, None).unwrap_err();
        assert!(broke.is_signed_proof());
        assert_eq!(pinned.proof(&slow, &broke), None);
    }

    /// A chain accepted from `seq` 0 to `n - 1`, and the sequencer.
    fn chain_of(n: usize) -> (Seq, ChannelChain) {
        let mut server = Seq::new();
        let mut chain = ChannelChain::new(&label_cid("bafyCreate"), &server.did(), None);
        for i in 0..n {
            let r = server.push(&format!("b{i}"), 10 + i as u64);
            assert_eq!(chain.accept(&r, None), Ok(Step::Next));
        }
        (server, chain)
    }

    #[test]
    fn a_seen_this_chain_holds_agrees() {
        let (server, chain) = chain_of(5);
        for r in &server.records {
            assert_eq!(
                chain.check_seen(r, None),
                SeenCheck::Agrees,
                "seq {}",
                r.seq
            );
        }
        let head = chain.head().unwrap();
        assert_eq!(head.recent.start, 0);
        assert_eq!(head.recent.at(4), Some(server.records[4].hash()));
        assert_eq!(head.recent.at(5), None);
    }

    #[test]
    fn the_chain_keeps_only_the_last_hashes() {
        let (server, chain) = chain_of(RECENT_HASHES + 3);
        let head = chain.head().unwrap();
        assert_eq!(head.recent.start, 3);
        assert_eq!(head.recent.at(2), None);
        assert_eq!(
            chain.check_seen(&server.records[2], None),
            SeenCheck::OutOfReach
        );
        assert_eq!(
            chain.check_seen(&server.records[3], None),
            SeenCheck::Agrees
        );
        // And they travel with the pin.
        let pinned: ChainHead =
            serde_json::from_str(&serde_json::to_string(head).unwrap()).unwrap();
        assert_eq!(&pinned, head);
    }

    /// A `seq` far past the hashes kept is not one of them, however large.
    #[test]
    fn a_seq_far_past_the_kept_hashes_is_none() {
        let (_, chain) = chain_of(3);
        let recent = &chain.head().unwrap().recent;
        for seq in [3, 1 << 59, u64::MAX] {
            assert_eq!(recent.at(seq), None, "seq {seq}");
        }
    }

    /// A head pinned before the hashes were kept starts them at itself, so
    /// the record it was stays checkable once the chain moves on.
    #[test]
    fn a_head_pinned_without_hashes_keeps_its_own() {
        let (mut server, chain) = chain_of(3);
        let mut bare = chain.head().unwrap().clone();
        bare.recent = RecentHashes::default();
        let mut pinned = ChannelChain::new(&label_cid("bafyCreate"), &server.did(), Some(bare));
        let next = server.push("b3", 40);
        assert_eq!(pinned.accept(&next, None), Ok(Step::Next));
        let head = pinned.head().unwrap();
        assert_eq!(head.recent.at(2), Some(server.records[2].hash()));
        assert_eq!(head.recent.at(3), Some(next.hash()));
        assert_eq!(
            pinned.check_seen(&server.records[2], None),
            SeenCheck::Agrees
        );
    }

    #[test]
    fn a_seen_past_the_head_asks_for_the_records_up_to_it() {
        let (mut server, chain) = chain_of(3);
        server.push("b3", 40);
        let ahead = server.push("b4", 50);
        assert_eq!(chain.check_seen(&ahead, None), SeenCheck::Ahead { to: 4 });
        let fresh = ChannelChain::new(&label_cid("bafyCreate"), &server.did(), None);
        assert_eq!(fresh.check_seen(&ahead, None), SeenCheck::Ahead { to: 4 });
    }

    /// The sequencer showed this device one history and the author of a
    /// block another: the two records at one `seq` are the proof, at the
    /// head or behind it.
    #[test]
    fn a_seen_from_another_history_is_a_fork() {
        let (server, chain) = chain_of(4);
        let mut other = Seq {
            key: server.key.clone(),
            records: server.records[..2].to_vec(),
        };
        let at_two = other.push("bOther2", 30);
        let at_three = other.push("bOther3", 40);

        // At the head: the proof is at hand.
        let SeenCheck::Forked(proof) = chain.check_seen(&at_three, None) else {
            panic!("a fork at the head");
        };
        assert!(proof.verify().unwrap().is_signed_proof());

        // Behind it: this device kept only the hash, and needs its record.
        assert_eq!(
            chain.check_seen(&at_two, None),
            SeenCheck::Differs { seq: 2 }
        );
        let ours = &server.records[2];
        let proof = chain.seen_fork(ours, &at_two).unwrap();
        assert!(matches!(
            proof.verify(),
            Ok(ChainBreak::Rewritten { seq: 2 })
        ));
        // A record the server serves that is not the one this device kept
        // proves nothing.
        assert_eq!(chain.seen_fork(&at_two, &at_two), None);
        assert_eq!(chain.seen_fork(&server.records[1], &at_two), None);
    }

    #[test]
    fn a_seen_from_anyone_else_is_not_evidence() {
        let (server, chain) = chain_of(3);
        let mut outsider = server.fork_with(generate_signing_key());
        let forged = outsider.push("b3", 40);
        assert!(matches!(
            chain.check_seen(&forged, None),
            SeenCheck::NotEvidence(_)
        ));
        let elsewhere = RecordSigner {
            channel_id: label_cid("bafyElsewhere"),
            key: &server.key,
            ingest_wall_ms: 10,
            ingest_logical: 0,
        }
        .sign(0, &label_cid("bafyElsewhere"), GENESIS_PREV)
        .unwrap();
        assert!(matches!(
            chain.check_seen(&elsewhere, None),
            SeenCheck::NotEvidence(_)
        ));
    }

    /// A block that carries `seen` at `seq` 3, placed by its record at
    /// `seq` 2: the record cannot be on the chain `seen` came from.
    #[test]
    fn a_block_placed_before_its_seen_is_reordered() {
        let (server, chain) = chain_of(4);
        let seen = server.records[3].clone();
        let dir = tempfile::tempdir().unwrap();
        let author = crate::identity::Identity::generate_for_tests(dir.path());
        let block = crate::blocks::build_with_metadata(
            &author,
            jig_core::BlockKind::TextRender,
            jig_core::HlcTimestamp::now_wall(author.did().clone()),
            serde_json::json!({
                "channel": "#c",
                "body": "hi",
                jig_pipeline::ingest_record::SEEN_KEY:
                    jig_pipeline::ingest_record::seen_value(&seen).unwrap(),
            }),
        );
        let block_b64 = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(block.canonical_bytes())
        };
        let placed = |seq: u64| {
            RecordSigner {
                channel_id: label_cid("bafyCreate"),
                key: &server.key,
                ingest_wall_ms: 99,
                ingest_logical: 0,
            }
            .sign(seq, &block.cid(), server.records[seq as usize - 1].hash())
            .unwrap()
        };
        let early = placed(2);
        assert_eq!(
            chain.check_seen(&seen, Some(&early)),
            SeenCheck::Reordered { record: 2, seen: 3 }
        );
        let proof = ReorderProof::of(&block_b64, &early).unwrap();
        proof.verify().unwrap();
        // Placed after it: in order, and no proof.
        let later = RecordSigner {
            channel_id: label_cid("bafyCreate"),
            key: &server.key,
            ingest_wall_ms: 99,
            ingest_logical: 0,
        }
        .sign(4, &block.cid(), server.records[3].hash())
        .unwrap();
        assert_eq!(chain.check_seen(&seen, Some(&later)), SeenCheck::Agrees);
        assert_eq!(ReorderProof::of(&block_b64, &later), None);
        // Another block's record proves nothing about this one.
        let mut wrong = proof.clone();
        wrong.record = server.records[2].clone();
        assert!(wrong.verify().is_err());
        assert_eq!(
            chain.check_block_seen(&seen, &block_b64, Some(&early)),
            SeenCheck::Reordered { record: 2, seen: 3 }
        );
    }

    /// A record delivered with a block that is not the block's own cannot
    /// stand in for a reorder, and so cannot hide a fork of its `seen`.
    #[test]
    fn another_blocks_record_does_not_hide_a_fork() {
        let (server, chain) = chain_of(4);
        let mut other = Seq {
            key: server.key.clone(),
            records: server.records[..3].to_vec(),
        };
        let forked = other.push("bOther3", 40);
        let dir = tempfile::tempdir().unwrap();
        let author = crate::identity::Identity::generate_for_tests(dir.path());
        let block = crate::blocks::build_with_metadata(
            &author,
            jig_core::BlockKind::TextRender,
            jig_core::HlcTimestamp::now_wall(author.did().clone()),
            serde_json::json!({
                "channel": "#c",
                "body": "hi",
                jig_pipeline::ingest_record::SEEN_KEY:
                    jig_pipeline::ingest_record::seen_value(&forked).unwrap(),
            }),
        );
        let block_b64 = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(block.canonical_bytes())
        };
        let unrelated = &server.records[1];
        assert!(matches!(
            chain.check_seen(&forked, Some(unrelated)),
            SeenCheck::Reordered { .. }
        ));
        assert!(matches!(
            chain.check_block_seen(&forked, &block_b64, Some(unrelated)),
            SeenCheck::Forked(_)
        ));
    }
}
