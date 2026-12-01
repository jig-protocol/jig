//! Head gossip, the store's side (JEP-0002 rule 10; design D11 item 6).
//!
//! A client, or another server, hands this server the latest `ingest`
//! record it verified for a channel: a head. This server holds the channel's
//! chain, as its sequencer or as a follower, so it can compare:
//!
//! - the record it holds at that `seq`, byte for byte: the same head again,
//!   which costs no signature check;
//! - another record at that `seq`, signed by the channel's sequencer: two
//!   records one key signed for one `seq`, a fork. A follower keeps them as
//!   the channel's chain evidence, which stops it (JEP-0005 rule 14);
//! - a record past its head: this server is behind, or is being withheld
//!   from. The highest such head is kept, for the server to fetch up to it
//!   and to forward.
//!
//! What the network side does around this (rate limits, who is told) is
//! `jig-server`'s. The order here is the cheap checks first: whether the
//! channel is held, then the bytes against the record held at that `seq`
//! and the head kept, and only then the signature.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rusqlite::{OptionalExtension, params};

use crate::ingest_record::IngestRecord;
use crate::persist::SqliteStore;

pub(crate) fn migrate(conn: &rusqlite::Connection) -> crate::persist::Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS channel_heads (
            channel_id  TEXT PRIMARY KEY,
            seq         INTEGER NOT NULL,
            record      BLOB NOT NULL,
            received_at INTEGER NOT NULL
        );
        "#,
    )?;
    Ok(())
}

/// The refusal of a head past its sender's allowance. It answers no request
/// the client made, so the client handles it apart from the errors that
/// answer a subscribe or a submit, and it is no other refusal's code.
pub const HEADS_RATE_LIMITED: &str = "HEADS_RATE_LIMITED";

/// The answer to a head on a connection whose welcome did not grant `heads`.
/// Like [`HEADS_RATE_LIMITED`], it answers no request.
pub const HEADS_NOT_NEGOTIATED: &str = "HEADS_NOT_NEGOTIATED";

/// What a head showed against this server's chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadCheck {
    /// The channel is not one this server holds: nothing to compare, and
    /// nothing said back, so a head is no way to ask which channels it holds.
    NotHeld,
    /// Not a record of the channel, or too large to be one.
    Malformed(String),
    /// The record this server holds at that `seq`, or the head it keeps:
    /// nothing new. No signature was checked.
    Duplicate,
    /// A record that does not verify as the channel's sequencer's.
    NotSequencer,
    /// Past this server's head. `advanced`: it is the highest head this
    /// server has been handed for the channel, and is now kept.
    Ahead { seq: u64, advanced: bool },
    /// At or behind this server's head, where it holds no record (a gap):
    /// nothing to compare it with.
    Unchecked,
    /// Another record than this server's at that `seq`, signed by the
    /// sequencer. `held` is this server's record there, in its stored form.
    /// `first`: this is the first fork kept for the channel.
    Fork {
        seq: u64,
        held: Vec<u8>,
        first: bool,
    },
}

impl HeadCheck {
    /// Whether the check verified a signature: what a flood of heads costs.
    pub fn verified(&self) -> bool {
        matches!(
            self,
            Self::NotSequencer | Self::Ahead { .. } | Self::Unchecked | Self::Fork { .. }
        )
    }
}

/// What [`SqliteStore::keep_head`] did.
#[derive(Debug, PartialEq, Eq)]
enum Kept {
    /// Kept, or not, against the head kept already: `advanced` if it is now
    /// the highest.
    Kept { advanced: bool },
    /// The chain holds a record at the head's seq, or another head is kept
    /// at it, in its stored form: not kept, and compared instead.
    Landed(Vec<u8>),
}

impl SqliteStore {
    /// Compare `envelope`, a head (a record's COSE_Sign1 envelope) handed in
    /// for `channel_id`, with this server's chain of it, and keep what it
    /// shows ([`HeadCheck`]). The caller has rate-limited whoever handed it
    /// in, before this.
    pub fn check_head(
        &self,
        channel_id: &str,
        envelope: &[u8],
    ) -> crate::persist::Result<HeadCheck> {
        let Some(channel) = self.get_channel_by_id(channel_id)? else {
            return Ok(HeadCheck::NotHeld);
        };
        let head = match IngestRecord::from_cose(envelope) {
            // Stored as SQLite's signed integer, like every record's `seq`:
            // past it, the kept head's order would not be the record's.
            Ok(head) if i64::try_from(head.seq).is_err() => {
                return Ok(HeadCheck::Malformed(format!(
                    "seq {} is past the largest this server stores",
                    head.seq
                )));
            }
            Ok(head) if head.channel_id == channel.id => head,
            Ok(head) => {
                return Ok(HeadCheck::Malformed(format!(
                    "a record of {}, not of {channel_id}",
                    head.channel_id
                )));
            }
            Err(e) => return Ok(HeadCheck::Malformed(e.to_string())),
        };
        let sent = STANDARD.encode(envelope);
        // The chain's end, read before the record at the head's seq: a chain
        // only grows, so a record that lands at that seq after this read is
        // either found below or caught when the head is kept, which reads the
        // chain again under the lock records land under. Read after, it could
        // land between the two and leave the head unchecked.
        let ours = self.latest_ingest_record(channel_id)?;
        // Cheap first: the bytes against what is held, no signature checked.
        let held = self
            .list_ingest_records_by_id(channel_id, head.seq, 1)?
            .into_iter()
            .find(|r| r.seq == head.seq);
        #[cfg(test)]
        tests::AFTER_HELD_READ.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook(self);
            }
        });
        // The kept head again is nothing new only while no other record is
        // held at its `seq`: once the chain lands one there, it is compared.
        let duplicate = match &held {
            Some(h) => h.cose == sent,
            None => self.kept_head(channel_id)?.as_deref() == Some(sent.as_str()),
        };
        if duplicate {
            return Ok(HeadCheck::Duplicate);
        }
        let sequencer = if channel.sequencer_did.is_empty() {
            self.local_sequencer().to_string()
        } else {
            channel.sequencer_did.clone()
        };
        if head.verify(&sequencer).is_err() {
            return Ok(HeadCheck::NotSequencer);
        }
        if let Some(held) = held {
            let held = held.encode();
            let first = self.keep_head_fork(&channel, head.seq, &held, &head.encode())?;
            return Ok(HeadCheck::Fork {
                seq: head.seq,
                held,
                first,
            });
        }
        if ours.is_some_and(|h| h.seq >= head.seq) {
            return Ok(HeadCheck::Unchecked);
        }
        if channel.sequencer_did.is_empty()
            || crate::handshake::same_did(&channel.sequencer_did, self.local_sequencer())
        {
            // Past this server's own chain, by its own key: a record it never
            // signed as its sequencer, or signed and lost.
            tracing::error!(
                channel_id,
                seq = head.seq,
                "a head signed by this server's key is past its own chain"
            );
        }
        match self.keep_head(channel_id, &head, envelope)? {
            Kept::Kept { advanced } => Ok(HeadCheck::Ahead {
                seq: head.seq,
                advanced,
            }),
            // The chain landed a record at that seq since it was read above.
            Kept::Landed(held) => {
                if IngestRecord::decode(&held).is_ok_and(|h| h.cose == sent) {
                    return Ok(HeadCheck::Duplicate);
                }
                let first = self.keep_head_fork(&channel, head.seq, &held, &head.encode())?;
                Ok(HeadCheck::Fork {
                    seq: head.seq,
                    held,
                    first,
                })
            }
        }
    }

    /// The highest head this server has been handed for `channel_id` past
    /// its own chain, as base64 of its envelope.
    pub fn kept_head(&self, channel_id: &str) -> crate::persist::Result<Option<String>> {
        let conn = self.conn.lock().expect("poisoned");
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM channel_heads WHERE channel_id = ?1",
                [channel_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(bytes.map(|b| STANDARD.encode(b)))
    }

    /// The highest head kept for `channel_id`, as its record and `seq`.
    pub fn kept_head_record(
        &self,
        channel_id: &str,
    ) -> crate::persist::Result<Option<IngestRecord>> {
        let conn = self.conn.lock().expect("poisoned");
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM channel_heads WHERE channel_id = ?1",
                [channel_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(bytes.and_then(|b| IngestRecord::from_cose(&b).ok()))
    }

    /// Keep `head` for `channel_id` if it is past the one kept, unless the
    /// chain holds a record at its seq by now. That is read under the same
    /// lock the chain lands under, which compares a landing record with the
    /// kept head ([`SqliteStore::land_carried`]): whichever of the two comes
    /// second sees the other.
    fn keep_head(
        &self,
        channel_id: &str,
        head: &IngestRecord,
        envelope: &[u8],
    ) -> crate::persist::Result<Kept> {
        let conn = self.conn.lock().expect("poisoned");
        let landed: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM chain_records WHERE channel_id = ?1 AND seq = ?2",
                params![channel_id, head.seq as i64],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(held) = landed {
            return Ok(Kept::Landed(held));
        }
        // Another head kept at this very seq: as much a second record there
        // as one the chain landed, and compared the same way.
        let kept: Option<(i64, Vec<u8>)> = conn
            .query_row(
                "SELECT seq, record FROM channel_heads WHERE channel_id = ?1",
                [channel_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((seq, kept)) = kept
            && seq == head.seq as i64
            && kept != envelope
            && let Ok(kept) = IngestRecord::from_cose(&kept)
        {
            return Ok(Kept::Landed(kept.encode()));
        }
        let changed = conn.execute(
            "INSERT INTO channel_heads (channel_id, seq, record, received_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(channel_id) DO UPDATE SET
                seq = excluded.seq, record = excluded.record, received_at = excluded.received_at
             WHERE excluded.seq > channel_heads.seq",
            params![
                channel_id,
                head.seq as i64,
                envelope,
                chrono::Utc::now().timestamp()
            ],
        )?;
        Ok(Kept::Kept {
            advanced: changed > 0,
        })
    }

    /// Keep a fork a head showed. On a channel this server follows, it is the
    /// channel's chain evidence, which stops it, as a fork in the owner's
    /// stream does (JEP-0005 rule 14). On one it sequences, its own key
    /// signed both records: that is logged, and nothing is stopped, since
    /// stopping its own channel would hand whoever holds the key a way to
    /// silence it. Whether this is the first fork kept for the channel.
    fn keep_head_fork(
        &self,
        channel: &crate::persist::StoredChannel,
        seq: u64,
        held: &[u8],
        offered: &[u8],
    ) -> crate::persist::Result<bool> {
        let ours = channel.sequencer_did.is_empty()
            || crate::handshake::same_did(&channel.sequencer_did, self.local_sequencer());
        if ours {
            tracing::error!(
                channel_id = %channel.id,
                seq,
                "a head signed by this server's key is not this server's record at that seq: \
                 the key signed two records for one seq"
            );
            return Ok(false);
        }
        let conn = self.conn.lock().expect("poisoned");
        let kept = conn.execute(
            "INSERT OR IGNORE INTO chain_evidence (channel_id, seq, held, offered, found_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                channel.id,
                seq as i64,
                held,
                offered,
                chrono::Utc::now().timestamp()
            ],
        )?;
        Ok(kept > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest_record::{GENESIS_PREV, RecordSigner, label_cid};
    use crate::persist::{ChannelTiering, StoredChannel};
    use jig_core::crypto::ed25519::generate_signing_key;

    /// A write run inside [`SqliteStore::check_head`].
    type Hook = Box<dyn FnOnce(&SqliteStore)>;

    thread_local! {
        /// Run once inside [`SqliteStore::check_head`], right after it reads
        /// the record at the head's seq: a write that lands in between.
        pub(super) static AFTER_HELD_READ: std::cell::RefCell<Option<Hook>> =
            const { std::cell::RefCell::new(None) };
    }

    fn did(key: &ed25519_dalek::SigningKey) -> String {
        jig_core::Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string()
    }

    /// A store following `channel`, whose owner signs with `owner`, holding
    /// its records 0 and 1.
    fn follower(owner: &ed25519_dalek::SigningKey) -> (SqliteStore, Vec<IngestRecord>) {
        let store = SqliteStore::open_in_memory().unwrap();
        store
            .adopt_local_sequencer(&did(&generate_signing_key()))
            .unwrap();
        let channel = label_cid("Create");
        store
            .upsert_channel(&StoredChannel {
                id: channel.clone(),
                slug: "#c".into(),
                visibility: "open".into(),
                created_at: 0,
                owner_did: did(owner),
                suite: "none".into(),
                sequencer_did: did(owner),
                co_owners: Vec::new(),
                tiering: ChannelTiering::current("open", "none"),
            })
            .unwrap();
        let sign = |seq: u64, block: &str, prev| {
            RecordSigner {
                channel_id: channel.clone(),
                key: owner,
                ingest_wall_ms: 10 + seq,
                ingest_logical: 0,
            }
            .sign(seq, &label_cid(block), prev)
            .unwrap()
        };
        let r0 = sign(0, "Create", GENESIS_PREV);
        let r1 = sign(1, "b1", r0.hash());
        {
            let conn = store.conn.lock().unwrap();
            // The records alone: this is about the chain, not the blocks.
            conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
            for r in [&r0, &r1] {
                conn.execute(
                    "INSERT INTO carried_records (block_cid, channel_id, seq, record)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![r.block_cid, r.channel_id, r.seq as i64, r.encode()],
                )
                .unwrap();
            }
        }
        (store, vec![r0, r1])
    }

    fn sign_at(
        owner: &ed25519_dalek::SigningKey,
        seq: u64,
        block: &str,
        prev: [u8; 32],
    ) -> IngestRecord {
        RecordSigner {
            channel_id: label_cid("Create"),
            key: owner,
            ingest_wall_ms: 50 + seq,
            ingest_logical: 0,
        }
        .sign(seq, &label_cid(block), prev)
        .unwrap()
    }

    #[test]
    fn a_head_this_server_holds_costs_no_signature() {
        let owner = generate_signing_key();
        let (store, held) = follower(&owner);
        let check = store
            .check_head(&label_cid("Create"), &held[1].cose_bytes().unwrap())
            .unwrap();
        assert_eq!(check, HeadCheck::Duplicate);
        assert!(!check.verified());
    }

    #[test]
    fn a_head_for_a_channel_this_server_does_not_hold_says_nothing() {
        let owner = generate_signing_key();
        let (store, held) = follower(&owner);
        let check = store
            .check_head(&label_cid("Elsewhere"), &held[1].cose_bytes().unwrap())
            .unwrap();
        assert_eq!(check, HeadCheck::NotHeld);
        assert!(!check.verified());
    }

    #[test]
    fn a_head_past_the_chain_is_kept_once() {
        let owner = generate_signing_key();
        let (store, held) = follower(&owner);
        let ahead = sign_at(&owner, 3, "b3", [7; 32]);
        let envelope = ahead.cose_bytes().unwrap();
        let channel = label_cid("Create");
        assert_eq!(
            store.check_head(&channel, &envelope).unwrap(),
            HeadCheck::Ahead {
                seq: 3,
                advanced: true
            }
        );
        assert_eq!(store.kept_head_record(&channel).unwrap(), Some(ahead));
        // The same again is a duplicate, unverified; a lower one is kept no
        // longer than the higher.
        assert_eq!(
            store.check_head(&channel, &envelope).unwrap(),
            HeadCheck::Duplicate
        );
        let lower = sign_at(&owner, 2, "b2", held[1].hash());
        assert_eq!(
            store
                .check_head(&channel, &lower.cose_bytes().unwrap())
                .unwrap(),
            HeadCheck::Ahead {
                seq: 2,
                advanced: false
            }
        );
    }

    /// Two heads at one seq past the chain, both the sequencer's: the second
    /// is a fork against the first, kept as evidence, not dropped as no
    /// higher than what is kept.
    #[test]
    fn another_head_at_the_kept_heads_seq_is_a_fork() {
        let owner = generate_signing_key();
        let (store, _) = follower(&owner);
        let channel = label_cid("Create");
        let first = sign_at(&owner, 3, "b3", [7; 32]);
        let second = sign_at(&owner, 3, "b3Other", [7; 32]);
        assert!(matches!(
            store
                .check_head(&channel, &first.cose_bytes().unwrap())
                .unwrap(),
            HeadCheck::Ahead {
                seq: 3,
                advanced: true
            }
        ));
        let check = store
            .check_head(&channel, &second.cose_bytes().unwrap())
            .unwrap();
        assert!(
            matches!(
                check,
                HeadCheck::Fork {
                    seq: 3,
                    first: true,
                    ..
                }
            ),
            "{check:?}"
        );
        let evidence = store.chain_evidence(&channel).unwrap();
        assert_eq!(evidence.len(), 1);
        assert_eq!(IngestRecord::decode(&evidence[0].held).unwrap(), first);
        assert_eq!(IngestRecord::decode(&evidence[0].offered).unwrap(), second);
    }

    /// A head at a `seq` past what SQLite stores as a signed integer is
    /// refused before it is kept: stored, it would sort below the kept one.
    /// The kept head stays, and still advances as before.
    #[test]
    fn a_head_past_the_stored_seq_range_is_refused() {
        let owner = generate_signing_key();
        let (store, _) = follower(&owner);
        let channel = label_cid("Create");
        let three = sign_at(&owner, 3, "b3", [7; 32]);
        store
            .check_head(&channel, &three.cose_bytes().unwrap())
            .unwrap();
        for seq in [1u64 << 63, u64::MAX] {
            let far = RecordSigner {
                channel_id: channel.clone(),
                key: &owner,
                ingest_wall_ms: 60,
                ingest_logical: 0,
            }
            .sign(seq, &label_cid("bFar"), [7; 32])
            .unwrap();
            assert!(matches!(
                store
                    .check_head(&channel, &far.cose_bytes().unwrap())
                    .unwrap(),
                HeadCheck::Malformed(_)
            ));
        }
        assert_eq!(store.kept_head_record(&channel).unwrap(), Some(three));
        let four = sign_at(&owner, 4, "b4", [7; 32]);
        assert!(matches!(
            store
                .check_head(&channel, &four.cose_bytes().unwrap())
                .unwrap(),
            HeadCheck::Ahead {
                seq: 4,
                advanced: true
            }
        ));
    }

    #[test]
    fn the_kept_head_again_is_a_fork_once_another_record_is_held_there() {
        let owner = generate_signing_key();
        let (store, held) = follower(&owner);
        let channel = label_cid("Create");
        let kept = sign_at(&owner, 2, "b2", held[1].hash());
        let envelope = kept.cose_bytes().unwrap();
        assert!(matches!(
            store.check_head(&channel, &envelope).unwrap(),
            HeadCheck::Ahead { advanced: true, .. }
        ));
        // The chain then holds another record at that seq.
        let landed = sign_at(&owner, 2, "b2Other", held[1].hash());
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
            conn.execute(
                "INSERT INTO carried_records (block_cid, channel_id, seq, record)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    landed.block_cid,
                    landed.channel_id,
                    landed.seq as i64,
                    landed.encode()
                ],
            )
            .unwrap();
        }
        let check = store.check_head(&channel, &envelope).unwrap();
        assert!(
            matches!(
                check,
                HeadCheck::Fork {
                    seq: 2,
                    first: true,
                    ..
                }
            ),
            "{check:?}"
        );
        assert_eq!(store.chain_evidence(&channel).unwrap().len(), 1);
    }

    /// The chain can land a record at a head's seq between `check_head`
    /// reading it and keeping the head: keeping it reads the chain again,
    /// under the lock the chain lands under, and the two are compared.
    #[test]
    fn a_record_landed_while_a_head_is_checked_is_compared_not_overwritten() {
        let owner = generate_signing_key();
        let (store, held) = follower(&owner);
        let channel = label_cid("Create");
        let head = sign_at(&owner, 2, "b2", held[1].hash());
        // Landed after the head was found past the chain, before it is kept.
        let landed = sign_at(&owner, 2, "b2Other", held[1].hash());
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
            conn.execute(
                "INSERT INTO carried_records (block_cid, channel_id, seq, record)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    landed.block_cid,
                    landed.channel_id,
                    landed.seq as i64,
                    landed.encode()
                ],
            )
            .unwrap();
        }
        assert_eq!(
            store
                .keep_head(&channel, &head, &head.cose_bytes().unwrap())
                .unwrap(),
            Kept::Landed(landed.encode())
        );
        assert_eq!(store.kept_head(&channel).unwrap(), None, "not kept");
    }

    /// A record that lands at the head's seq after `check_head` found none
    /// there is compared with the head, not taken as the chain having moved
    /// past it unchecked.
    #[test]
    fn a_record_landed_after_the_held_read_is_compared_not_left_unchecked() {
        let owner = generate_signing_key();
        let (store, held) = follower(&owner);
        let channel = label_cid("Create");
        let head = sign_at(&owner, 2, "b2", held[1].hash());
        let landed = sign_at(&owner, 2, "b2Other", held[1].hash());
        let row = landed.clone();
        AFTER_HELD_READ.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |store: &SqliteStore| {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                conn.execute(
                    "INSERT INTO carried_records (block_cid, channel_id, seq, record)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![row.block_cid, row.channel_id, row.seq as i64, row.encode()],
                )
                .unwrap();
            }));
        });
        let check = store
            .check_head(&channel, &head.cose_bytes().unwrap())
            .unwrap();
        assert!(
            matches!(
                check,
                HeadCheck::Fork {
                    seq: 2,
                    first: true,
                    ..
                }
            ),
            "{check:?}"
        );
        let evidence = store.chain_evidence(&channel).unwrap();
        assert_eq!(evidence.len(), 1);
        assert_eq!(IngestRecord::decode(&evidence[0].held).unwrap(), landed);
        assert_eq!(IngestRecord::decode(&evidence[0].offered).unwrap(), head);
    }

    #[test]
    fn another_record_at_a_held_seq_is_a_fork_that_stops_the_channel() {
        let owner = generate_signing_key();
        let (store, held) = follower(&owner);
        let channel = label_cid("Create");
        let other = sign_at(&owner, 1, "bOther", held[0].hash());
        let check = store
            .check_head(&channel, &other.cose_bytes().unwrap())
            .unwrap();
        assert!(
            matches!(
                check,
                HeadCheck::Fork {
                    seq: 1,
                    first: true,
                    ..
                }
            ),
            "{check:?}"
        );
        let evidence = store.chain_evidence(&channel).unwrap();
        assert_eq!(evidence.len(), 1);
        assert_eq!(IngestRecord::decode(&evidence[0].offered).unwrap(), other);
        assert_eq!(IngestRecord::decode(&evidence[0].held).unwrap(), held[1]);
        // Kept once.
        let again = sign_at(&owner, 0, "bOther0", GENESIS_PREV);
        assert!(matches!(
            store
                .check_head(&channel, &again.cose_bytes().unwrap())
                .unwrap(),
            HeadCheck::Fork { first: false, .. }
        ));
    }

    #[test]
    fn a_head_from_another_key_or_channel_proves_nothing() {
        let owner = generate_signing_key();
        let (store, _) = follower(&owner);
        let channel = label_cid("Create");
        let forged = sign_at(&generate_signing_key(), 1, "bOther", [0; 32]);
        assert_eq!(
            store
                .check_head(&channel, &forged.cose_bytes().unwrap())
                .unwrap(),
            HeadCheck::NotSequencer
        );
        assert!(store.chain_evidence(&channel).unwrap().is_empty());
        assert!(matches!(
            store.check_head(&channel, b"not a record").unwrap(),
            HeadCheck::Malformed(_)
        ));
    }
}
