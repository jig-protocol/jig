//! Encrypted channels on the client: MLS group state, and the plaintext a
//! member has read.
//!
//! # Where state lives
//!
//! `~/.jig/mls/<did>/` (mode 0700):
//!
//! - `state.bin` — every group and unused key package this DID holds
//!   (`jig_mls::snapshot` bytes);
//! - `groups.json` — which group backs which channel, keyed by server and slug;
//! - `plaintext.jsonl` — messages already read, by block CID.
//!
//! The plaintext file exists because MLS deletes a message key once it is
//! used: a message decrypts exactly once, and a sender can never decrypt its
//! own. Without it, history would be unreadable the second time a channel is
//! opened.
//!
//! # At rest
//!
//! All three are sealed under keys derived from the identity's `.jigkey`
//! (`jig_core::keystore`): `state.bin` and `groups.json` whole, and
//! `plaintext.jsonl` one record per line, so appends stay appends. Each is
//! bound to the DID and its own file name, so a sealed file cannot be moved
//! to another identity or another role. Files written in clear by an earlier
//! version are sealed when the session opens, once: the identity's key file
//! then records that its state is sealed (`JigKey::state_sealed`, covered by
//! the key file's authentication), and from then on content in clear is an
//! error, so history cannot be slipped in by writing a file in clear. Putting
//! back an older copy of the key file, from before that, undoes it. An identity that is
//! not sealed at rest ([`Identity::from_signing_key`], plaintext key storage)
//! keeps its state in clear.
//!
//! # Concurrency
//!
//! `jig chat` and `jig send` can run for the same DID at once. Every operation
//! takes an exclusive lock on the directory, loads the state, applies itself
//! and saves, so two processes never fork a group by each advancing a stale
//! copy of it. A commit spans several operations and a network round trip, so
//! it also holds a per-channel commit lock throughout ([`Session::commit_lock`]).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use jig_core::{BlockKind, EncryptionSuite};
use jig_mls::member::{Commit, CommitOutcome, CreatedGroup, Member};
use serde::{Deserialize, Serialize};

use crate::Identity;
use crate::open::{Authenticity, OpenedBlock};

#[derive(Debug, thiserror::Error)]
pub enum SecureError {
    #[error(transparent)]
    Mls(#[from] jig_mls::MlsError),
    /// A key link moved `did` to a new key (JEP-0005 rule 7b), and `did`'s
    /// old leaf is still in this member's copy of the group: anything sent
    /// now would be readable with the old key. It is committed out first.
    #[error(
        "{did} moved to a new key, and its old leaf is still in this member's copy of the \
         group; it must be committed out before anything is sent"
    )]
    LinkedLeafInGroup { did: String },
    #[error("MLS state at {path:?}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("no MLS group for {0} on this device; join or be added first")]
    NoGroup(String),
    #[error("malformed MLS field `{0}` in block")]
    Field(&'static str),
    #[error("the block names another channel than {0}")]
    OtherChannel(String),
    #[error("this device already holds a group for {0}")]
    GroupTaken(String),
    #[error("MLS state at {path:?} does not open: {reason}")]
    Sealed { path: PathBuf, reason: String },
    #[error(
        "{}{} is in clear, but this identity's MLS state is sealed (its key file says so), \
         so it was not written by this identity: an older jig, or someone else, wrote it. \
         It is not read. To go on, move it aside: mv '{}' '{}.clear'. {}",
        path.display(),
        line.map(|l| format!(" line {l}")).unwrap_or_default(),
        path.display(),
        path.display(),
        if path.ends_with(PLAINTEXT) {
            "History read before then cannot be decrypted again."
        } else {
            "This device then has no groups and must rejoin its encrypted channels."
        }
    )]
    InClear { path: PathBuf, line: Option<usize> },
    #[error(transparent)]
    Identity(#[from] crate::identity::IdentityError),
}

pub type Result<T> = std::result::Result<T, SecureError>;

/// What a delivered block meant for this member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Seen {
    /// Not encrypted-channel content: display it as it is.
    Plain,
    /// A control block with nothing to show.
    Control,
    /// Encrypted text this member can read.
    Text { sender: String, text: String },
    /// Encrypted text this member cannot read, and why.
    Sealed { reason: String },
    /// Encrypted text sent in an epoch of this member's group before it
    /// joined, or while it was out of the group: MLS gives it no keys for
    /// that epoch, by design (#431). Only ever said of a message this
    /// device could not read, from what it recorded when it joined.
    BeforeJoin,
    /// This member is now in the channel's group.
    Joined,
    /// Someone was added; the local group has followed.
    Added { member: String },
    /// Someone was removed, or a departed member's leaf was cleared.
    Removed { member: String },
    /// Someone left. When `tidy` is set, their leaf is still in this member's
    /// copy of the tree and this member should commit its removal.
    Left { member: String, tidy: bool },
    /// `old` moved to the key `new` by a key link (JEP-0005 rule 7b): `new`
    /// holds `old`'s place in the channel, and `old` none. When `tidy` is
    /// set, this member should commit `old`'s leaf out: a member whose copy
    /// of the tree still holds it, or `new` itself, which first rejoins by
    /// its own external commit ([`Session::linked_from`]).
    Linked {
        old: String,
        new: String,
        tidy: bool,
    },
    /// This member was removed, or left; its copy of the group is gone.
    Gone,
    /// A membership change this member could not follow.
    Broken { reason: String },
}

/// The channel whose history a block is read in ([`Session::observe_in`]):
/// the key its group state is filed under, which is the name the caller uses
/// for every other [`Session`] call on it, and the channel's id and slug, one
/// of which a block of it names. Either may be empty when unknown.
#[derive(Debug, Clone, Copy)]
pub struct ReadIn<'a> {
    pub key: &'a str,
    /// The CID of the channel's `channel-create`.
    pub id: &'a str,
    pub slug: &'a str,
}

impl ReadIn<'_> {
    /// Whether `block` names this channel: by id under `channel_id`, by slug
    /// under `channel`, or as the block that created it, and gives no
    /// other slug.
    fn names(&self, kind: BlockKind, block: &OpenedBlock) -> bool {
        let named_slug = jig_pipeline::ingest::channel_slug_of(kind, &block.manifest);
        if !self.slug.is_empty() && named_slug.is_some_and(|s| s != self.slug) {
            return false;
        }
        if !self.id.is_empty()
            && (block.meta_str(jig_pipeline::ingest::CHANNEL_ID_KEY) == Some(self.id)
                || (kind == BlockKind::ChannelCreate && block.cid == self.id))
        {
            return true;
        }
        !self.slug.is_empty()
            && block
                .meta_str(jig_pipeline::ingest::CHANNEL_ID_KEY)
                .is_none()
            && named_slug == Some(self.slug)
    }
}

/// What [`Session::discard_join_if`] found of the join it was asked to drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinDiscard {
    /// Still pending as read: dropped, with its group.
    Discarded,
    /// Settled meanwhile (its echo was read): its group is kept.
    Settled,
    /// Another join was sent meanwhile: left pending, not yet known.
    AnotherPending,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Groups {
    /// `server|slug` → hex group id.
    groups: HashMap<String, String>,
    /// Membership blocks already applied to a group, by CID, and what each
    /// meant. History is replayed on every read, and a server can deliver an
    /// old block again on purpose: neither may act twice.
    #[serde(default)]
    seen: HashMap<String, Seen>,
    /// `server|slug` → CID of the newest block of the channel's history this
    /// member has processed, every block before it included. A catch-up
    /// starts after it.
    #[serde(default)]
    heads: HashMap<String, String>,
    /// `server|slug` → the sequencer's record of the head block, when it has
    /// one: what a page of history after the head must continue.
    #[serde(default)]
    head_records: HashMap<String, crate::chain::ChainHead>,
    /// Hex group id → the epochs this device has been in that group, oldest
    /// first, as it joined and was removed. Groups joined by a build before
    /// #431 have none: nothing in the MLS state says when they were joined.
    #[serde(default)]
    spans: HashMap<String, Vec<Span>>,
    /// Set once the entries above that named one of a server's own channels
    /// by its slug have been filed under its channel id as well (#432).
    #[serde(default)]
    keyed_by_id: bool,
    /// `server|slug` → the DID this device's key was linked from in that
    /// channel (JEP-0005 rule 7b), until this device has rejoined the group
    /// and the old DID's leaf is out.
    #[serde(default)]
    linked: HashMap<String, String>,
    /// `server|slug` → DIDs a key link moved away from in that channel
    /// (JEP-0005 rule 7b). While one's leaf is still in this member's copy
    /// of the group, nothing is encrypted for it ([`Session::encrypt`]).
    #[serde(default)]
    linked_away: HashMap<String, Vec<String>>,
    /// `server|slug` → CID of the join by external commit this device sent
    /// and has not seen land ([`Session::join_sent`]). While one is here,
    /// the group it prepared is not proof of being in.
    #[serde(default)]
    joining: HashMap<String, String>,
}

/// Epochs `from..until` of one group this device was in; `until` is unset
/// while it is still in, or when it left without this device seeing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Span {
    from: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<u64>,
}

impl Groups {
    /// Forget the channel filed under `key`, and every other name its group
    /// is filed under: the slug an older build filed it under, kept so that
    /// build still finds it ([`Session::key_by_channel_id`]).
    fn drop_group(&mut self, key: &str) {
        if let Some(gid) = self.groups.remove(key) {
            self.groups.retain(|_, other| *other != gid);
        }
    }

    /// This device is in `gid` from `epoch` on.
    fn joined(&mut self, gid: &[u8], epoch: u64) {
        let spans = self.spans.entry(hex::encode(gid)).or_default();
        match spans.last() {
            // The same join, seen again.
            Some(last) if last.until.is_none() && last.from == epoch => {}
            // Joined again without the end of the last span: its end stays
            // unknown, so no epoch before this join is said to be outside.
            _ => spans.push(Span {
                from: epoch,
                until: None,
            }),
        }
    }

    /// This device is out of `gid` from `epoch` on.
    fn left(&mut self, gid: &[u8], epoch: u64) {
        let spans = self.spans.entry(hex::encode(gid)).or_default();
        match spans.last_mut() {
            Some(last) if last.until.is_none() && epoch >= last.from => last.until = Some(epoch),
            Some(_) => {}
            // In a group joined before spans were recorded: since when is
            // unknown, so the span starts at the first epoch, and no epoch
            // before a later join is said to be outside but those after this.
            None => spans.push(Span {
                from: 0,
                until: Some(epoch),
            }),
        }
    }

    /// A join of `gid` the server refused: the span it opened never was.
    fn refused(&mut self, gid: &[u8]) {
        let key = hex::encode(gid);
        if let Some(spans) = self.spans.get_mut(&key)
            && spans.last().is_some_and(|last| last.until.is_none())
        {
            spans.pop();
            if spans.is_empty() {
                self.spans.remove(&key);
            }
        }
    }

    /// Whether `epoch` of `gid` is one this device was never in: before its
    /// first join, or between a removal it saw and the next join. Unknown
    /// is no.
    fn outside(&self, gid: &[u8], epoch: u64) -> bool {
        let Some(spans) = self.spans.get(&hex::encode(gid)) else {
            return false;
        };
        let Some(first) = spans.first() else {
            return false;
        };
        epoch < first.from
            || spans.windows(2).any(|w| {
                w[0].until
                    .is_some_and(|until| until <= epoch && epoch < w[1].from)
            })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Read {
    cid: String,
    sender: String,
    text: String,
}

/// A channel's commit lock, held until dropped. See [`Session::commit_lock`].
#[derive(Debug)]
pub struct CommitLock(#[allow(dead_code)] File);

/// One DID's MLS state on this device.
pub struct Session {
    identity: Identity,
    did: String,
    dir: PathBuf,
    /// Plaintext already read, by block CID. A cache of `plaintext.jsonl`,
    /// re-read from disk on a miss in case another process wrote it.
    read: Mutex<HashMap<String, (String, String)>>,
    /// How much of `plaintext.jsonl` the cache holds: bytes and lines. The
    /// file is only appended to, so a miss reads just what was added since.
    read_upto: Mutex<(u64, usize)>,
    /// This directory has been sealed: content in clear is refused.
    sealed_only: bool,
}

const STATE: &str = "state.bin";
const GROUPS: &str = "groups.json";
const PLAINTEXT: &str = "plaintext.jsonl";
/// The prefix of a sealed `plaintext.jsonl` record. A record in clear is JSON
/// and starts with `{`.
const SEALED_LINE: &str = "s1:";

/// The key-derivation context for one of this module's files.
fn file_context(file: &str) -> String {
    format!("jig mls {file} v1")
}

/// Default root for MLS state: `~/.jig/mls/`.
pub fn default_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".jig")
        .join("mls")
}

/// A server URL as local state files it: `ws(s)` and `http(s)` spellings,
/// case and a trailing slash all name the same server.
pub fn server_key(server: &str) -> String {
    // The scheme is not part of which server it is: a server that moves from
    // `http://` to `https://` keeps its groups and pins.
    let server = server.trim().trim_end_matches('/').to_ascii_lowercase();
    ["https://", "http://", "wss://", "ws://"]
        .iter()
        .find_map(|scheme| server.strip_prefix(scheme))
        .unwrap_or(&server)
        .to_string()
}

/// A `server|slug` key written under an older [`server_key`], as it is now.
fn rekey(key: &str) -> String {
    match key.split_once('|') {
        Some((server, slug)) => format!("{}|{slug}", server_key(server)),
        None => key.to_string(),
    }
}

/// The key a channel's group is filed under: its server and slug. A slug
/// alone would collide between servers that both have a `#general`.
pub fn group_key(server: &str, slug: &str) -> String {
    format!("{}|{slug}", server_key(server))
}

impl Session {
    /// Open (creating if needed) the MLS state for `identity` under `root`.
    pub fn open(root: &Path, identity: Identity) -> Result<Self> {
        let did = identity.did_string();
        let dir = root.join(&did);
        std::fs::create_dir_all(&dir).map_err(|source| SecureError::Io {
            path: dir.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(
                |source| SecureError::Io {
                    path: dir.clone(),
                    source,
                },
            )?;
        }
        let mut session = Self {
            identity,
            did,
            dir,
            read: Mutex::new(HashMap::new()),
            read_upto: Mutex::new((0, 0)),
            sealed_only: false,
        };
        session.sealed_only = session.seal_clear_files()?;
        session.reload_read()?;
        Ok(session)
    }

    /// Seal any file an earlier version wrote in clear, under the lock, and
    /// say whether this identity's state is sealed (so that clear content is
    /// refused from now on).
    ///
    /// Whether it is sealed is recorded in the identity's key file
    /// (`JigKey::state_sealed`), where it is authenticated: someone who can
    /// write files here cannot clear it, as they could a file of its own.
    fn seal_clear_files(&self) -> Result<bool> {
        let _lock = self.lock()?;
        self.remove_stale_temporaries()?;
        if !self.identity.is_sealed() {
            return Ok(false);
        }
        let sealed_already = self.identity.state_sealed()?;
        for file in [STATE, GROUPS] {
            let path = self.dir.join(file);
            match std::fs::read(&path) {
                Ok(bytes) if !jig_core::keystore::is_sealed(&bytes) => {
                    if sealed_already {
                        return Err(SecureError::InClear { path, line: None });
                    }
                    write_atomic(&path, &self.seal(file, &bytes))?;
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(SecureError::Io { path, source }),
            }
        }
        let path = self.dir.join(PLAINTEXT);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => Some(zeroize::Zeroizing::new(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(source) => return Err(SecureError::Io { path, source }),
        };
        if let Some(text) = text {
            let clear = text
                .lines()
                .position(|l| !l.is_empty() && !l.starts_with(SEALED_LINE));
            if let Some(index) = clear {
                if sealed_already {
                    return Err(SecureError::InClear {
                        path,
                        line: Some(index + 1),
                    });
                }
                let mut sealed = String::new();
                for line in text.lines().filter(|l| !l.is_empty()) {
                    if line.starts_with(SEALED_LINE) {
                        sealed.push_str(line);
                    } else {
                        sealed.push_str(&self.seal_line(line));
                    }
                    sealed.push('\n');
                }
                write_atomic(&path, sealed.as_bytes())?;
            }
        }
        if !sealed_already {
            self.identity.mark_state_sealed()?;
        }
        Ok(true)
    }

    /// Remove temporary files a crash left behind: `<file>.tmp.<random>`, and
    /// `state.tmp` and the like from earlier versions. Callers hold the lock,
    /// and every writer here does, so none of them is still being written.
    fn remove_stale_temporaries(&self) -> Result<()> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Ok(());
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.contains(".tmp.") || name.ends_with(".tmp") {
                let path = entry.path();
                std::fs::remove_file(&path).map_err(|source| SecureError::Io { path, source })?;
            }
        }
        Ok(())
    }

    /// `bytes` sealed for `file`, or as they are when this identity is not
    /// sealed at rest.
    fn seal(&self, file: &str, bytes: &[u8]) -> Vec<u8> {
        match self.identity.file_key(&file_context(file)) {
            Some(key) => jig_core::keystore::seal(&key, &self.aad(file), bytes),
            None => bytes.to_vec(),
        }
    }

    fn aad(&self, file: &str) -> Vec<u8> {
        format!("{}|{file}", self.did).into_bytes()
    }

    /// The contents of `file`, opened if sealed. A file in clear is returned
    /// as it is if this directory has not been sealed yet (an earlier version
    /// wrote it, and the next save seals it), and refused once it has.
    fn unseal(
        &self,
        file: &str,
        path: &Path,
        bytes: Vec<u8>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let sealed_err = |reason: String| SecureError::Sealed {
            path: path.to_path_buf(),
            reason,
        };
        if !jig_core::keystore::is_sealed(&bytes) {
            if self.sealed_only {
                return Err(SecureError::InClear {
                    path: path.to_path_buf(),
                    line: None,
                });
            }
            return Ok(zeroize::Zeroizing::new(bytes));
        }
        let key = self.identity.file_key(&file_context(file)).ok_or_else(|| {
            sealed_err("it is sealed, and this identity's key is not sealed at rest".into())
        })?;
        jig_core::keystore::open(&key, &self.aad(file), &bytes)
            .map_err(|e| sealed_err(e.to_string()))
    }

    fn seal_line(&self, line: &str) -> String {
        format!(
            "{SEALED_LINE}{}",
            STANDARD.encode(self.seal(PLAINTEXT, line.as_bytes()))
        )
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// Fresh key packages to publish; their private halves are saved here.
    pub fn key_packages(&self, count: usize, last_resort: bool) -> Result<Vec<Vec<u8>>> {
        self.with_member(|m, _| Ok(m.key_packages(count, last_resort)?))
    }

    /// Delete the private init keys of this device's key packages named by
    /// `references` (hash references, as
    /// `jig_mls::delivery::validate_key_package` gives them). Repeatable:
    /// references already gone are skipped. Returns how many were deleted.
    pub fn forget_key_packages(&self, references: &[Vec<u8>]) -> Result<usize> {
        self.with_member(|m, _| Ok(m.forget_key_packages(references)?))
    }

    /// Whether this device holds the group for `server`/`slug`.
    pub fn has_group(&self, server: &str, slug: &str) -> Result<bool> {
        let key = group_key(server, slug);
        self.with_member(|m, g| Ok(group_of(g, &key).is_some_and(|gid| m.has_group(&gid))))
    }

    /// The DID this device's key was linked from in `server`/`slug`, while
    /// it still has to rejoin the group and commit that DID's leaf out
    /// (JEP-0005 rule 7b).
    pub fn linked_from(&self, server: &str, slug: &str) -> Result<Option<String>> {
        let key = group_key(server, slug);
        self.with_member(|_, g| Ok(g.linked.get(&key).cloned()))
    }

    /// The old leaf is out, or another member took it out: nothing is left
    /// to do for the link in `server`/`slug`.
    pub fn link_settled(&self, server: &str, slug: &str) -> Result<()> {
        let key = group_key(server, slug);
        self.with_member(|_, g| {
            g.linked.remove(&key);
            Ok(())
        })
    }

    /// The id of the MLS group this device holds for `server`/`slug`, if it
    /// holds one: what [`created_group_id`] is compared against.
    pub fn group_id(&self, server: &str, slug: &str) -> Result<Option<Vec<u8>>> {
        let key = group_key(server, slug);
        self.with_member(|m, g| Ok(group_of(g, &key).filter(|gid| m.has_group(gid))))
    }

    /// This device's epoch in the channel's group; `None` with no group here.
    pub fn epoch(&self, server: &str, slug: &str) -> Result<Option<u64>> {
        let key = group_key(server, slug);
        self.with_member(
            |m, g| match group_of(g, &key).filter(|gid| m.has_group(gid)) {
                Some(gid) => Ok(Some(m.epoch(&gid)?)),
                None => Ok(None),
            },
        )
    }

    /// DIDs in this device's copy of the channel's tree.
    pub fn group_members(&self, server: &str, slug: &str) -> Result<Vec<String>> {
        let key = group_key(server, slug);
        self.with_member(|m, g| {
            let gid = group_of(g, &key).ok_or_else(|| SecureError::NoGroup(key.clone()))?;
            Ok(m.members(&gid)?)
        })
    }

    /// Whether this member has a commit for the channel that the server has
    /// neither confirmed nor refused.
    pub fn has_pending_commit(&self, server: &str, slug: &str) -> Result<bool> {
        let key = group_key(server, slug);
        self.with_member(|m, g| {
            Ok(
                group_of(g, &key)
                    .is_some_and(|gid| m.has_group(&gid) && m.has_pending_commit(&gid)),
            )
        })
    }

    /// Start the group for a channel about to be created.
    pub fn create_group(&self, server: &str, slug: &str) -> Result<CreatedGroup> {
        let key = group_key(server, slug);
        self.with_member(|m, g| {
            let created = m.create_group()?;
            g.joined(&created.group_id, m.epoch(&created.group_id)?);
            g.groups.insert(key, hex::encode(&created.group_id));
            Ok(created)
        })
    }

    /// Drop a channel's group: a create or join the server refused, or a
    /// channel this member left.
    pub fn discard_group(&self, server: &str, slug: &str) -> Result<()> {
        let key = group_key(server, slug);
        self.with_member(|m, g| {
            if let Some(gid) = group_of(g, &key) {
                if m.has_group(&gid) {
                    g.left(&gid, m.epoch(&gid)? + 1);
                }
                m.forget(&gid)?;
            }
            g.drop_group(&key);
            Ok(())
        })
    }

    pub fn prepare_add(
        &self,
        server: &str,
        slug: &str,
        key_package: &[u8],
        did: &str,
    ) -> Result<Commit> {
        // The welcome and the new epoch would reach the old key too, and
        // the member added never saw the link to hold back its own sends
        // (JEP-0005 rule 7b). Removing a linked DID stays open: that is the
        // tidy-up.
        let key = group_key(server, slug);
        self.with_member(|m, g| {
            // Judged under the lock the add runs under: a link recorded
            // between the two would otherwise go unseen.
            if let Some(did) = linked_leaves_in(m, g, &key)?.into_iter().next() {
                return Err(SecureError::LinkedLeafInGroup { did });
            }
            let gid = group_of(g, &key)
                .filter(|gid| m.has_group(gid))
                .ok_or_else(|| SecureError::NoGroup(slug.to_string()))?;
            Ok(m.add(&gid, key_package, did)?)
        })
    }

    pub fn prepare_remove(&self, server: &str, slug: &str, did: &str) -> Result<Commit> {
        self.with_group(server, slug, |m, gid| Ok(m.remove(gid, did)?))
    }

    /// Drop the group of a join by external commit the server refused, or
    /// that did not land: as [`Self::discard_group`], and the membership the
    /// join recorded with it.
    pub fn discard_join(&self, server: &str, slug: &str) -> Result<()> {
        let key = group_key(server, slug);
        self.with_member(|m, g| {
            if let Some(gid) = group_of(g, &key) {
                g.refused(&gid);
                m.forget(&gid)?;
            }
            g.drop_group(&key);
            g.joining.remove(&key);
            Ok(())
        })
    }

    /// [`Self::discard_join`], only if the join pending for `server`/`slug`
    /// is still `cid`: read and dropped under one lock, so a join another
    /// process sharing this device's state settled in the meantime (it read
    /// the echo) keeps its group, and one it sent since is left pending.
    pub fn discard_join_if(&self, server: &str, slug: &str, cid: &str) -> Result<JoinDiscard> {
        let key = group_key(server, slug);
        self.with_member(|m, g| match g.joining.get(&key).map(String::as_str) {
            None => Ok(JoinDiscard::Settled),
            Some(pending) if pending != cid => Ok(JoinDiscard::AnotherPending),
            Some(_) => {
                if let Some(gid) = group_of(g, &key) {
                    g.refused(&gid);
                    m.forget(&gid)?;
                }
                g.drop_group(&key);
                g.joining.remove(&key);
                Ok(JoinDiscard::Discarded)
            }
        })
    }

    /// The join by external commit prepared for `server`/`slug` was sent as
    /// the block `cid`; until [`Self::join_landed`] or [`Self::discard_join`],
    /// whether it landed is unknown.
    pub fn join_sent(&self, server: &str, slug: &str, cid: &str) -> Result<()> {
        let key = group_key(server, slug);
        self.with_member(|_, g| {
            g.joining.insert(key, cid.to_string());
            Ok(())
        })
    }

    /// The CID of a join to `server`/`slug` sent and not yet seen to land:
    /// reading its echo in the channel's history clears it, whatever read
    /// does the reading.
    pub fn join_unconfirmed(&self, server: &str, slug: &str) -> Result<Option<String>> {
        let key = group_key(server, slug);
        self.with_member(|_, g| Ok(g.joining.get(&key).cloned()))
    }

    /// The join sent to `server`/`slug` landed: its group is this device's.
    pub fn join_landed(&self, server: &str, slug: &str) -> Result<()> {
        let key = group_key(server, slug);
        self.with_member(|_, g| {
            g.joining.remove(&key);
            Ok(())
        })
    }

    /// Join by external commit from the channel's published group info.
    pub fn prepare_join(&self, server: &str, slug: &str, group_info: &[u8]) -> Result<Commit> {
        let key = group_key(server, slug);
        self.with_member(|m, g| {
            let (gid, commit) = m.join_external(group_info)?;
            // In from the epoch the join commit starts.
            g.joined(&gid, commit.epoch + 1);
            g.groups.insert(key, hex::encode(gid));
            Ok(commit)
        })
    }

    /// The server accepted this member's commit.
    pub fn confirm(&self, server: &str, slug: &str) -> Result<()> {
        self.with_group(server, slug, |m, gid| Ok(m.confirm(gid)?))
    }

    /// The server refused this member's commit.
    pub fn abandon(&self, server: &str, slug: &str) -> Result<()> {
        self.with_group(server, slug, |m, gid| Ok(m.abandon(gid)?))
    }

    /// Encrypt `text` for the channel. Returns the MLS message and its epoch.
    ///
    /// Refused while a DID a key link moved away from still has a leaf in
    /// this member's copy of the group ([`SecureError::LinkedLeafInGroup`]):
    /// the old key would read it. [`Self::linked_leaves`] names them.
    pub fn encrypt(&self, server: &str, slug: &str, text: &str) -> Result<(Vec<u8>, u64)> {
        let key = group_key(server, slug);
        self.with_member(|m, g| {
            // One lock for the check and the encryption, as in `prepare_add`.
            if let Some(did) = linked_leaves_in(m, g, &key)?.into_iter().next() {
                return Err(SecureError::LinkedLeafInGroup { did });
            }
            let gid = group_of(g, &key)
                .filter(|gid| m.has_group(gid))
                .ok_or_else(|| SecureError::NoGroup(slug.to_string()))?;
            Ok(m.encrypt(&gid, text.as_bytes())?)
        })
    }

    /// The DIDs a key link moved away from in `server`/`slug` whose leaves
    /// are still in this member's copy of the group (JEP-0005 rule 7b): what
    /// must be committed out before this member sends.
    pub fn linked_leaves(&self, server: &str, slug: &str) -> Result<Vec<String>> {
        let key = group_key(server, slug);
        self.with_member(|m, g| linked_leaves_in(m, g, &key))
    }

    /// File the plaintext of a block this member sent or read.
    pub fn remember(&self, cid: &str, sender: &str, text: &str) -> Result<()> {
        let path = self.dir.join(PLAINTEXT);
        let _lock = self.lock()?;
        let io = |source| SecureError::Io {
            path: path.clone(),
            source,
        };
        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)
            .map_err(io)?;
        drop_torn_tail(&mut f).map_err(io)?;
        let line = zeroize::Zeroizing::new(
            serde_json::to_string(&Read {
                cid: cid.to_string(),
                sender: sender.to_string(),
                text: text.to_string(),
            })
            .expect("plaintext record serializes"),
        );
        let line = if self.identity.is_sealed() {
            self.seal_line(&line)
        } else {
            line.to_string()
        };
        // One write for the record and its newline: two writes can be cut
        // between them, and the next record would land on the same line.
        let record = zeroize::Zeroizing::new(format!("{line}\n"));
        f.write_all(record.as_bytes()).map_err(io)?;
        self.read
            .lock()
            .expect("plaintext cache poisoned")
            .insert(cid.to_string(), (sender.to_string(), text.to_string()));
        Ok(())
    }

    /// The CID of the newest block of `slug`'s history this member has
    /// processed, every older one included; `None` before its first catch-up.
    pub fn head(&self, server: &str, slug: &str) -> Result<Option<String>> {
        let key = group_key(server, slug);
        self.with_member(|_, g| Ok(g.heads.get(&key).cloned()))
    }

    /// Record that everything in `slug`'s history up to and including the
    /// block `cid` has been processed. `record` is the sequencer's record of
    /// that block, when it came with one.
    pub fn set_head(
        &self,
        server: &str,
        slug: &str,
        cid: &str,
        record: Option<&crate::chain::IngestRecord>,
    ) -> Result<()> {
        self.set_head_with_moves(server, slug, cid, record, &[])
    }

    /// [`Self::set_head`], adding `moves`, the sequencer moves the chain
    /// verified on the way to `record`, to those the head kept: a chain
    /// rebuilt from this head holds a record past a move to the new
    /// sequencer (JEP-0005 rule 11a).
    pub fn set_head_with_moves(
        &self,
        server: &str,
        slug: &str,
        cid: &str,
        record: Option<&crate::chain::IngestRecord>,
        moves: &[crate::chain::HeadMove],
    ) -> Result<()> {
        let key = group_key(server, slug);
        self.with_member(|_, g| {
            g.heads.insert(key.clone(), cid.to_string());
            match record {
                Some(r) => {
                    let mut head = crate::chain::ChainHead::of(r);
                    head.moves = g
                        .head_records
                        .get(&key)
                        .map(|h| h.moves.clone())
                        .unwrap_or_default();
                    for m in moves {
                        if m.seq <= r.seq && !head.moves.iter().any(|h| h.seq == m.seq) {
                            head.moves.push(m.clone());
                        }
                    }
                    head.moves.sort_by_key(|m| m.seq);
                    g.head_records.insert(key, head)
                }
                None => g.head_records.remove(&key),
            };
            Ok(())
        })
    }

    /// The sequencer's record of the head block ([`Self::head`]), if it came
    /// with one.
    pub fn head_record(&self, server: &str, slug: &str) -> Result<Option<crate::chain::ChainHead>> {
        let key = group_key(server, slug);
        self.with_member(|_, g| Ok(g.head_records.get(&key).cloned()))
    }

    /// File the channel `from` names under `to`: its group, its head and the
    /// head's record. For a group started before its channel's id is known,
    /// filed under its id once it is (#432). Refused if `to` is taken.
    pub fn rename_group(&self, server: &str, from: &str, to: &str) -> Result<()> {
        let (from, to) = (group_key(server, from), group_key(server, to));
        self.with_member(|_, g| {
            if g.groups.contains_key(&to) {
                return Err(SecureError::GroupTaken(to.clone()));
            }
            if let Some(gid) = g.groups.remove(&from) {
                g.groups.insert(to.clone(), gid);
            }
            if let Some(head) = g.heads.remove(&from) {
                g.heads.insert(to.clone(), head);
            }
            if let Some(record) = g.head_records.remove(&from) {
                g.head_records.insert(to, record);
            }
            Ok(())
        })
    }

    /// File every channel an older build filed by its slug under its channel
    /// id as well, once (#432): a server can give a slug to a new channel, and
    /// that channel must not find the old one's group. The id is the one the
    /// channel is pinned to in `pins`. The entry under the slug stays, so an
    /// older build opening these files still finds its groups; nothing here
    /// reads it again. Returns, one per slug, what could not be filed: a
    /// channel with no pin, or a pin with no creation block, is left where
    /// it is.
    pub fn key_by_channel_id(&self, pins: &crate::pins::Pins) -> Result<Vec<String>> {
        self.with_member(|_, g| {
            if g.keyed_by_id {
                return Ok(Vec::new());
            }
            let mut left = Vec::new();
            let mut names: Vec<String> = g
                .groups
                .keys()
                .chain(g.heads.keys())
                .chain(g.head_records.keys())
                .cloned()
                .collect();
            names.sort();
            names.dedup();
            for key in names {
                let Some((server, name)) = key.split_once('|') else {
                    continue;
                };
                if jig_core::canonical_cid::is_canonical_text(name) {
                    continue;
                }
                let Some(id) = pins
                    .channel(server, name)
                    .map(|pin| pin.create_cid.clone())
                    .filter(|id| !id.is_empty())
                else {
                    left.push(format!(
                        "{name} on {server}: no channel id pinned for it, so its MLS state \
                         stays filed under the slug, where this build does not look"
                    ));
                    continue;
                };
                let to = group_key(server, &id);
                // An alias an earlier run left (an older build drops the flag
                // when it saves): its group or head is already filed under
                // another channel's id, and the slug has since been pinned to
                // a new channel. Copying it would hand the old channel's
                // state to the new one.
                let filed_elsewhere = |entries: &HashMap<String, String>| {
                    entries.get(&key).is_some_and(|v| {
                        entries.iter().any(|(k, w)| {
                            *k != to
                                && w == v
                                && k.split_once('|').is_some_and(|(s, n)| {
                                    s == server && jig_core::canonical_cid::is_canonical_text(n)
                                })
                        })
                    })
                };
                if filed_elsewhere(&g.groups) || filed_elsewhere(&g.heads) {
                    continue;
                }
                if let Some(gid) = g.groups.get(&key).cloned() {
                    g.groups.entry(to.clone()).or_insert(gid);
                }
                if let Some(head) = g.heads.get(&key).cloned() {
                    g.heads.entry(to.clone()).or_insert(head);
                }
                if let Some(record) = g.head_records.get(&key).cloned() {
                    g.head_records.entry(to).or_insert(record);
                }
            }
            g.keyed_by_id = true;
            Ok(left)
        })
    }

    /// Apply a delivered block to this member's state and say what it meant.
    ///
    /// Blocks must come in the channel's order — history first, sorted with
    /// [`replay_order`], then the live stream. A block from a channel this
    /// member has no group for is not an error: it reads as [`Seen::Sealed`]
    /// or [`Seen::Control`].
    pub fn observe(&self, server: &str, block: &OpenedBlock) -> Seen {
        self.observe_in(server, None, block)
    }

    /// [`Self::observe`] for a block read in `channel`'s history: its group
    /// state is the one filed under `channel.key`, whatever name the block
    /// gives the channel. A channel this server carries for its owner is
    /// filed under its id, while the owner's blocks name it by slug and its
    /// members here name it by id. A block that names neither the channel's
    /// id nor its slug moves no group state.
    pub fn observe_in(
        &self,
        server: &str,
        channel: Option<&ReadIn<'_>>,
        block: &OpenedBlock,
    ) -> Seen {
        let seen = match self.try_observe(server, channel, block) {
            Ok(seen) => seen,
            Err(e) => match block.manifest.kind {
                Some(BlockKind::MemberAdd | BlockKind::MemberRemove) => Seen::Broken {
                    reason: e.to_string(),
                },
                _ => Seen::Sealed {
                    reason: e.to_string(),
                },
            },
        };
        self.before_join(server, channel, block, seen)
    }

    /// `seen` for `block`, or [`Seen::BeforeJoin`] when it is a message this
    /// member could not read ([`Seen::Sealed`]) from an epoch of this
    /// channel's group it was never in, as it recorded its joins. Anything
    /// this cannot tell stays as it was. A replay in epoch order meets the
    /// messages before a welcome before the welcome itself, so those read as
    /// sealed until the next replay; `jig read` syncs before it shows.
    fn before_join(
        &self,
        server: &str,
        channel: Option<&ReadIn<'_>>,
        block: &OpenedBlock,
        seen: Seen,
    ) -> Seen {
        if !matches!(seen, Seen::Sealed { .. }) || !self.outside(server, channel, block) {
            return seen;
        }
        Seen::BeforeJoin
    }

    fn outside(&self, server: &str, channel: Option<&ReadIn<'_>>, block: &OpenedBlock) -> bool {
        let Some(kind) = block.manifest.kind else {
            return false;
        };
        // An application message of this channel, signed by its author, in
        // the one suite this client reads.
        if matches!(kind, BlockKind::MemberAdd | BlockKind::MemberRemove)
            || block.authenticity != Authenticity::Verified
            || block.manifest.content_suite() != EncryptionSuite::Mls
            || channel.is_some_and(|c| !c.names(kind, block))
        {
            return false;
        }
        // Filed as [`Self::try_observe`] files it.
        let key = match channel {
            Some(c) => group_key(server, c.key),
            None => group_key(
                server,
                block
                    .meta_str(jig_pipeline::ingest::CHANNEL_ID_KEY)
                    .or(jig_pipeline::ingest::channel_slug_of(kind, &block.manifest))
                    .unwrap_or_default(),
            ),
        };
        let Some((gid, epoch)) = block
            .meta_str("mls_message")
            .and_then(|m| STANDARD.decode(m).ok())
            .and_then(|m| jig_mls::member::message_group_epoch(&m))
        else {
            return false;
        };
        let Ok(groups) = self.read_groups() else {
            return false;
        };
        // The group this channel is filed under, and no other: epochs of
        // another group say nothing about this one.
        group_of(&groups, &key).is_some_and(|ours| ours == gid) && groups.outside(&gid, epoch)
    }

    fn try_observe(
        &self,
        server: &str,
        channel: Option<&ReadIn<'_>>,
        block: &OpenedBlock,
    ) -> Result<Seen> {
        let Some(kind) = block.manifest.kind else {
            return Ok(Seen::Plain);
        };
        // Nothing vouches for an unsigned block's author, so it must not move
        // group state: a server could otherwise forge a leave and have this
        // member commit someone's removal with its own key.
        if block.authenticity != Authenticity::Verified {
            let reason = "unsigned block; ignored".to_string();
            if matches!(
                kind,
                BlockKind::MemberAdd | BlockKind::MemberRemove | BlockKind::KeyLink
            ) {
                return Ok(Seen::Broken { reason });
            }
            if block.manifest.content_suite().is_encrypted() {
                return Ok(Seen::Sealed { reason });
            }
        }
        let named =
            jig_pipeline::ingest::channel_slug_of(kind, &block.manifest).unwrap_or_default();
        let slug = match channel {
            // Without the caller's name for the channel, a block naming it by
            // id is filed under the id, as one naming it by slug is under
            // the slug.
            None => block
                .meta_str(jig_pipeline::ingest::CHANNEL_ID_KEY)
                .unwrap_or(named)
                .to_string(),
            Some(c) => {
                let moves_group = matches!(kind, BlockKind::MemberAdd | BlockKind::MemberRemove)
                    || block.manifest.content_suite().is_encrypted();
                if moves_group && !c.names(kind, block) {
                    return Err(SecureError::OtherChannel(c.key.to_string()));
                }
                c.key.to_string()
            }
        };
        let key = group_key(server, &slug);
        let me = self.did.clone();
        let commit = block.meta_str("mls_commit");
        let member = block
            .meta_str("member_did")
            .map(jig_pipeline::effect::canonical_did_string)
            .unwrap_or_default();

        match kind {
            BlockKind::ChannelCreate
            | BlockKind::ChannelPromote
            | BlockKind::ChannelArchive
            | BlockKind::RoleAssign
            | BlockKind::RoleUnassign => Ok(Seen::Control),
            BlockKind::KeyLink => {
                // The link is held to the channel its effects are filed
                // under. Read in a channel this device knows only by slug,
                // there is no id to hold it to: it moves nothing here.
                let channel_id = match channel {
                    Some(c) if c.id.is_empty() => return Ok(Seen::Control),
                    Some(c) => c.id.to_string(),
                    None => block
                        .meta_str(jig_pipeline::ingest::CHANNEL_ID_KEY)
                        .unwrap_or_default()
                        .to_string(),
                };
                let Some((old, new)) = jig_core::sequencer_move::key_link_dids(
                    &block.manifest.metadata,
                    &block.sender,
                    &channel_id,
                ) else {
                    return Ok(Seen::Control);
                };
                let canonical = jig_pipeline::effect::canonical_did_string;
                let (old, new) = (canonical(&old), canonical(&new));
                self.once(block, &key, |m, g| {
                    let gid = group_of(g, &key).filter(|gid| m.has_group(gid));
                    let away = g.linked_away.entry(key.clone()).or_default();
                    if !away.contains(&old) {
                        away.push(old.clone());
                    }
                    if new == me {
                        // This device's new key: it rejoins, then commits the
                        // old leaf out, unless it holds the group already.
                        if gid.is_none() {
                            g.linked.insert(key.clone(), old.clone());
                        }
                        return Ok(Seen::Linked {
                            old,
                            new,
                            tidy: true,
                        });
                    }
                    let tidy = match gid {
                        Some(gid) => m.members(&gid)?.contains(&old),
                        None => false,
                    };
                    Ok(Seen::Linked { old, new, tidy })
                })
            }
            BlockKind::MemberAdd => {
                let Some(commit) = commit else {
                    return Ok(Seen::Control);
                };
                let commit = b64(commit, "mls_commit")?;
                self.once(block, &key, |m, g| {
                    let gid = group_of(g, &key).filter(|gid| m.has_group(gid));
                    if member == me {
                        if block.sender == me {
                            // My external join: built and merged locally.
                            return Ok(Seen::Joined);
                        }
                        if gid.is_some() {
                            return Ok(Seen::Control);
                        }
                        let welcome = block
                            .meta_str("mls_welcome")
                            .ok_or(SecureError::Field("mls_welcome"))?;
                        let gid = m.join_welcome(&b64(welcome, "mls_welcome")?)?;
                        g.joined(&gid, m.epoch(&gid)?);
                        g.groups.insert(key.clone(), hex::encode(gid));
                        return Ok(Seen::Joined);
                    }
                    let Some(gid) = gid else {
                        return Ok(Seen::Control);
                    };
                    follow(
                        m,
                        g,
                        &key,
                        &gid,
                        block,
                        &me,
                        &commit,
                        Seen::Added { member },
                    )
                })
            }
            BlockKind::MemberRemove => {
                let Some(commit) = commit else {
                    // A leave: membership is gone, the leaf is not.
                    return self.once(block, &key, |m, g| {
                        let Some(gid) = group_of(g, &key).filter(|gid| m.has_group(gid)) else {
                            return Ok(Seen::Left {
                                member,
                                tidy: false,
                            });
                        };
                        if member == me {
                            g.left(&gid, m.epoch(&gid)? + 1);
                            m.forget(&gid)?;
                            g.drop_group(&key);
                            return Ok(Seen::Gone);
                        }
                        let tidy = m.members(&gid)?.contains(&member);
                        Ok(Seen::Left { member, tidy })
                    });
                };
                let commit = b64(commit, "mls_commit")?;
                self.once(block, &key, |m, g| {
                    let Some(gid) = group_of(g, &key).filter(|gid| m.has_group(gid)) else {
                        return Ok(Seen::Control);
                    };
                    follow(
                        m,
                        g,
                        &key,
                        &gid,
                        block,
                        &me,
                        &commit,
                        Seen::Removed { member },
                    )
                })
            }
            _ => {
                let suite = block.manifest.content_suite();
                if !suite.is_encrypted() {
                    return Ok(Seen::Plain);
                }
                // Another encrypted suite is ciphertext this client cannot
                // read, never something to show as it is.
                if suite != EncryptionSuite::Mls {
                    return Ok(Seen::Sealed {
                        reason: format!("suite `{suite}` is not supported by this client"),
                    });
                }
                if let Some((sender, text)) = self.recall(&block.cid)? {
                    return Ok(Seen::Text { sender, text });
                }
                let message = block
                    .meta_str("mls_message")
                    .ok_or(SecureError::Field("mls_message"))?;
                let message = b64(message, "mls_message")?;
                let decrypted = self.with_member(|m, g| {
                    let gid = group_of(g, &key)
                        .filter(|gid| m.has_group(gid))
                        .ok_or_else(|| SecureError::NoGroup(slug.clone()))?;
                    Ok(m.decrypt(&gid, &message)?)
                })?;
                if decrypted.sender != block.sender {
                    return Ok(Seen::Sealed {
                        reason: format!(
                            "MLS sender {} is not the block's author",
                            decrypted.sender
                        ),
                    });
                }
                let text = String::from_utf8_lossy(&decrypted.plaintext).into_owned();
                self.remember(&block.cid, &block.sender, &text)?;
                Ok(Seen::Text {
                    sender: block.sender.clone(),
                    text,
                })
            }
        }
    }

    /// Apply a membership block at most once. A block already applied gets
    /// back what it meant the first time, minus any action it asked for: a
    /// replayed leave never asks for a tidy-up, since the member may have
    /// been re-added since. Only blocks that touched a group this member
    /// holds, before or after, are remembered.
    fn once(
        &self,
        block: &OpenedBlock,
        key: &str,
        f: impl FnOnce(&Member, &mut Groups) -> Result<Seen>,
    ) -> Result<Seen> {
        self.with_member(|m, g| {
            // The echo of a join this device sent with no answer: proof it
            // landed, kept before any head moves past it, however this read
            // ends ([`Session::join_sent`]).
            if g.joining.get(key) == Some(&block.cid) {
                g.joining.remove(key);
            }
            if let Some(seen) = g.seen.get(&block.cid) {
                return Ok(match seen.clone() {
                    Seen::Left { member, .. } => Seen::Left {
                        member,
                        tidy: false,
                    },
                    Seen::Linked { old, new, .. } => Seen::Linked {
                        old,
                        new,
                        tidy: false,
                    },
                    other => other,
                });
            }
            let held = |g: &Groups| group_of(g, key).is_some_and(|gid| m.has_group(&gid));
            let before = held(g);
            let seen = f(m, g)?;
            if before || held(g) {
                g.seen.insert(block.cid.clone(), seen.clone());
            }
            Ok(seen)
        })
    }

    fn recall(&self, cid: &str) -> Result<Option<(String, String)>> {
        if let Some(hit) = self.read.lock().expect("plaintext cache poisoned").get(cid) {
            return Ok(Some(hit.clone()));
        }
        self.reload_read()?;
        Ok(self
            .read
            .lock()
            .expect("plaintext cache poisoned")
            .get(cid)
            .cloned())
    }

    /// Read into the cache what `plaintext.jsonl` holds past what it has
    /// read already. Re-reading the whole file on every miss made a catch-up
    /// over n new messages cost n² record opens.
    fn reload_read(&self) -> Result<()> {
        use std::io::{Read as _, Seek as _};
        let path = self.dir.join(PLAINTEXT);
        let io = |source| SecureError::Io {
            path: path.clone(),
            source,
        };
        let mut upto = self.read_upto.lock().expect("plaintext cache poisoned");
        let mut file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io(e)),
        };
        // Shorter than what was read: rewritten, so read it all again.
        if file.metadata().map_err(io)?.len() < upto.0 {
            *upto = (0, 0);
        }
        file.seek(std::io::SeekFrom::Start(upto.0)).map_err(io)?;
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        file.read_to_end(&mut bytes).map_err(io)?;
        let text = std::str::from_utf8(&bytes).map_err(|e| SecureError::Sealed {
            path: path.clone(),
            reason: e.to_string(),
        })?;
        // Every record ends in a newline. A last one without it was cut short
        // (a kill, a full disk) and is dropped; the next append removes it.
        let complete = match text.rfind('\n') {
            Some(end) => &text[..=end],
            None => "",
        };
        if complete.len() < text.len() {
            tracing::warn!("{}: ignoring a record that was cut short", path.display());
        }
        let first_line = upto.1;
        let mut read = self.read.lock().expect("plaintext cache poisoned");
        for (index, line) in complete
            .lines()
            .enumerate()
            .map(|(i, l)| (first_line + i, l))
            .filter(|(_, l)| !l.is_empty())
        {
            // A sealed record that does not open is an error, never skipped:
            // skipping would hide tampering, and the next write would bury it.
            let line = match line.strip_prefix(SEALED_LINE) {
                Some(encoded) => {
                    let sealed = STANDARD.decode(encoded).map_err(|e| SecureError::Sealed {
                        path: path.clone(),
                        reason: format!("a record is not base64: {e}"),
                    })?;
                    let opened = self.unseal(PLAINTEXT, &path, sealed)?;
                    zeroize::Zeroizing::new(String::from_utf8(opened.to_vec()).map_err(|e| {
                        SecureError::Sealed {
                            path: path.clone(),
                            reason: e.to_string(),
                        }
                    })?)
                }
                None if self.sealed_only => {
                    return Err(SecureError::InClear {
                        path: path.clone(),
                        line: Some(index + 1),
                    });
                }
                None => zeroize::Zeroizing::new(line.to_string()),
            };
            if let Ok(r) = serde_json::from_str::<Read>(&line) {
                read.insert(r.cid, (r.sender, r.text));
            }
        }
        *upto = (
            upto.0 + complete.len() as u64,
            first_line + complete.matches('\n').count(),
        );
        Ok(())
    }

    fn with_group<T>(
        &self,
        server: &str,
        slug: &str,
        f: impl FnOnce(&Member, &[u8]) -> Result<T>,
    ) -> Result<T> {
        let key = group_key(server, slug);
        self.with_member(|m, g| {
            let gid = group_of(g, &key)
                .filter(|gid| m.has_group(gid))
                .ok_or_else(|| SecureError::NoGroup(slug.to_string()))?;
            f(m, &gid)
        })
    }

    /// Lock, load, apply `f`, save. The one way state changes.
    fn with_member<T>(&self, f: impl FnOnce(&Member, &mut Groups) -> Result<T>) -> Result<T> {
        let _lock = self.lock()?;
        let state_path = self.dir.join(STATE);
        let groups_path = self.dir.join(GROUPS);
        let member = match std::fs::read(&state_path) {
            Ok(bytes) => {
                self.identity
                    .restore_mls_member(&self.unseal(STATE, &state_path, bytes)?)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.identity.mls_member()?,
            Err(source) => {
                return Err(SecureError::Io {
                    path: state_path,
                    source,
                });
            }
        };
        let mut groups = self.read_groups()?;
        let out = f(&member, &mut groups);
        // Save even when `f` failed: openmls may have written state (a staged
        // commit, a consumed key package) before the failure.
        // Both files, then one directory sync: a sync that failed after the
        // first rename must not leave the second file unwritten.
        replace(&state_path, &self.seal(STATE, &member.snapshot()))?;
        replace(
            &groups_path,
            &self.seal(
                GROUPS,
                &serde_json::to_vec_pretty(&groups).expect("groups serialize"),
            ),
        )?;
        crate::identity::sync_parent_dir(&state_path).map_err(|source| SecureError::Io {
            path: self.dir.clone(),
            source,
        })?;
        out
    }

    /// The group mapping on disk, without taking the lock: it is only ever
    /// replaced whole.
    fn read_groups(&self) -> Result<Groups> {
        let groups_path = self.dir.join(GROUPS);
        // Only a missing file means "no groups yet". Anything else would be
        // saved back over the real mapping, orphaning every group.
        let mut groups: Groups = match std::fs::read(&groups_path) {
            Ok(bytes) => serde_json::from_slice(&self.unseal(GROUPS, &groups_path, bytes)?)
                .map_err(|e| SecureError::Io {
                    path: groups_path.clone(),
                    source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
                })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Groups::default(),
            Err(source) => {
                return Err(SecureError::Io {
                    path: groups_path,
                    source,
                });
            }
        };
        // Keys written while the scheme was part of them.
        groups.groups = std::mem::take(&mut groups.groups)
            .into_iter()
            .map(|(key, gid)| (rekey(&key), gid))
            .collect();
        Ok(groups)
    }

    /// Hold the channel's commit lock until the returned guard drops.
    ///
    /// A commit is a round trip: prepare it here, submit it, then confirm or
    /// abandon it on the answer. Each step locks the state only for itself,
    /// so two processes for this DID could otherwise interleave — one drops
    /// as stale a commit the other is still waiting on, the server takes it
    /// anyway, and this device is left an epoch behind for good, since MLS
    /// never applies a member's own commit from the wire. Hold this across the
    /// whole trip. Blocks until it is free.
    pub fn commit_lock(&self, server: &str, slug: &str) -> Result<CommitLock> {
        let (path, f) = self.commit_lock_file(server, slug)?;
        f.lock()
            .map_err(|source| SecureError::Io { path, source })?;
        Ok(CommitLock(f))
    }

    /// [`Session::commit_lock`] without waiting: `None` while another holder
    /// has it.
    pub fn try_commit_lock(&self, server: &str, slug: &str) -> Result<Option<CommitLock>> {
        let (path, f) = self.commit_lock_file(server, slug)?;
        match f.try_lock() {
            Ok(()) => Ok(Some(CommitLock(f))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(source)) => Err(SecureError::Io { path, source }),
        }
    }

    fn commit_lock_file(&self, server: &str, slug: &str) -> Result<(PathBuf, File)> {
        // One file per channel, named by a hash: the key holds a URL and a
        // slug, neither of which is a safe file name.
        let name = blake3::hash(group_key(server, slug).as_bytes()).to_hex();
        let path = self.dir.join(format!("commit-{}.lock", &name[..16]));
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|source| SecureError::Io {
                path: path.clone(),
                source,
            })?;
        Ok((path, f))
    }

    fn lock(&self) -> Result<File> {
        let path = self.dir.join("lock");
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|source| SecureError::Io {
                path: path.clone(),
                source,
            })?;
        f.lock()
            .map_err(|source| SecureError::Io { path, source })?;
        Ok(f)
    }
}

/// Apply a commit someone sent, or confirm one this member sent.
#[allow(clippy::too_many_arguments)]
fn follow(
    m: &Member,
    g: &mut Groups,
    key: &str,
    gid: &[u8],
    block: &OpenedBlock,
    me: &str,
    commit: &[u8],
    done: Seen,
) -> Result<Seen> {
    if block.sender == me {
        // My own commit, echoed back. Merging here as well as after the
        // submit covers a client that exited between the two.
        if m.has_pending_commit(gid)
            && jig_mls::member::message_epoch(commit) == Some(m.epoch(gid)?)
        {
            m.confirm(gid)?;
        }
        return Ok(done);
    }
    match m.apply_commit(gid, commit)? {
        CommitOutcome::Applied { .. } | CommitOutcome::AlreadyApplied => Ok(done),
        CommitOutcome::Removed => {
            // Out from the epoch the removing commit starts.
            if let Some(epoch) = jig_mls::member::message_epoch(commit) {
                g.left(gid, epoch + 1);
            }
            g.drop_group(key);
            Ok(Seen::Gone)
        }
    }
}

fn group_of(g: &Groups, key: &str) -> Option<Vec<u8>> {
    g.groups.get(key).and_then(|h| hex::decode(h).ok())
}

/// The DIDs a key link moved away from in the channel `key` names whose
/// leaves are still in `m`'s copy of its group ([`Session::linked_leaves`]),
/// read under the caller's lock.
fn linked_leaves_in(m: &Member, g: &Groups, key: &str) -> Result<Vec<String>> {
    let Some(away) = g.linked_away.get(key) else {
        return Ok(Vec::new());
    };
    let Some(gid) = group_of(g, key).filter(|gid| m.has_group(gid)) else {
        return Ok(Vec::new());
    };
    let members = m.members(&gid)?;
    Ok(away
        .iter()
        .filter(|d| members.contains(d))
        .cloned()
        .collect())
}

/// The id of the MLS group a channel's creation block starts, from the
/// block's `mls_group_info` field (base64, as the block carries it).
pub fn created_group_id(mls_group_info_b64: &str) -> Result<Vec<u8>> {
    let info = b64(mls_group_info_b64, "mls_group_info")?;
    let (group_id, _) = jig_mls::delivery::group_info_epoch(&info)?;
    Ok(group_id)
}

fn b64(s: &str, field: &'static str) -> Result<Vec<u8>> {
    STANDARD.decode(s).map_err(|_| SecureError::Field(field))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::identity::write_private_atomic(path, bytes).map_err(|source| SecureError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// [`write_atomic`] without the directory sync; see `with_member`.
fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::identity::replace_private(path, bytes).map_err(|source| SecureError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// If `f` does not end in a newline, its last record was cut short: cut it
/// off, so the next record starts a line of its own.
fn drop_torn_tail(f: &mut File) -> std::io::Result<()> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(());
    }
    let mut last = [0u8; 1];
    f.seek(SeekFrom::End(-1))?;
    f.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(());
    }
    f.seek(SeekFrom::Start(0))?;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    f.read_to_end(&mut bytes)?;
    let keep = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    f.set_len(keep as u64)?;
    tracing::warn!("dropped a plaintext record that was cut short");
    Ok(())
}

/// Whether `blocks` — a channel's history from some point up to now — reach
/// back far enough for a member to follow every commit since.
///
/// A member at epoch `e` needs every commit from the one built on `e` to the
/// newest epoch the history shows. History is ordered by the HLC each author
/// stamped, not by epoch, so one block at or below `e` proves nothing: a
/// commit whose author's clock runs slow can sort behind messages sent after
/// it. The chain itself is the test — a commit built on each epoch from `e` up
/// to the newest. A member with no group yet (`epoch` is `None`) starts from
/// the welcome that adds `me`. The channel's creation block is the start of
/// history: there is nothing further back to fetch.
pub fn history_reaches(blocks: &[OpenedBlock], epoch: Option<u64>, me: &str) -> bool {
    if blocks
        .iter()
        .any(|b| b.manifest.kind == Some(BlockKind::ChannelCreate))
    {
        return true;
    }
    let epoch_in = |b: &OpenedBlock, field| {
        b.meta_str(field)
            .and_then(|s| STANDARD.decode(s).ok())
            .and_then(|bytes| jig_mls::member::message_epoch(&bytes))
    };
    let mut commits = std::collections::HashSet::new();
    let mut newest = None;
    let mut welcomed_at = None;
    for b in blocks {
        if let Some(e) = epoch_in(b, "mls_commit") {
            commits.insert(e);
            newest = newest.max(Some(e + 1));
            let welcomes_me = b.manifest.kind == Some(BlockKind::MemberAdd)
                && b.meta_str("mls_welcome").is_some()
                && b.meta_str("member_did")
                    .map(jig_pipeline::effect::canonical_did_string)
                    .is_some_and(|d| d == me);
            if welcomes_me {
                welcomed_at = welcomed_at.max(Some(e + 1));
            }
        }
        if let Some(e) = epoch_in(b, "mls_message") {
            newest = newest.max(Some(e));
        }
    }
    let Some(from) = epoch.or(welcomed_at) else {
        return false;
    };
    (from..newest.unwrap_or(from)).all(|e| commits.contains(&e))
}

/// Order a channel's history for an MLS member.
///
/// History comes back in the order of each block's HLC, which its *author*
/// stamped. MLS needs commits in epoch order and a message after the commit
/// that created its epoch, so blocks carrying MLS data are ordered by the
/// epoch in their framing — read without decrypting — with messages before
/// the commit that leaves their epoch. A block with no MLS data takes the
/// position of the epoch it was posted in — it sorts among that epoch's
/// messages, ahead of the commit that ends it — so it keeps its place
/// relative to its neighbours.
pub fn replay_order(blocks: Vec<OpenedBlock>) -> Vec<OpenedBlock> {
    let mut current = 0u64;
    let mut keyed: Vec<((u64, u8), usize, OpenedBlock)> = blocks
        .into_iter()
        .enumerate()
        .map(|(i, b)| {
            let mls = |field| {
                b.meta_str(field)
                    .and_then(|s| STANDARD.decode(s).ok())
                    .and_then(|bytes| jig_mls::member::message_epoch(&bytes))
            };
            let key = if let Some(e) = mls("mls_message") {
                current = current.max(e);
                (e, 0)
            } else if let Some(e) = mls("mls_commit") {
                current = current.max(e + 1);
                (e, 1)
            } else {
                (current, 0)
            };
            (key, i, b)
        })
        .collect();
    keyed.sort_by_key(|a| (a.0, a.1));
    keyed.into_iter().map(|(_, _, b)| b).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeliveredBlock;
    use crate::blocks::{BuiltBlock, build_sealed_text, build_with_metadata};
    use jig_core::HlcTimestamp;
    use serde_json::json;

    const SERVER: &str = "http://127.0.0.1:7117";

    fn session(root: &Path) -> Session {
        let keys = tempfile::tempdir().unwrap();
        let id = Identity::generate_for_tests(&keys.keep());
        Session::open(root, id).unwrap()
    }

    fn identity_of(s: &Session) -> &Identity {
        &s.identity
    }

    fn deliver(b: &BuiltBlock) -> OpenedBlock {
        crate::open::open(&DeliveredBlock {
            bundle_b64: STANDARD.encode(b.canonical_bytes()),
            sig_b64: Some(STANDARD.encode(&b.sender_sig)),
            receipts: vec![],
            delivery_cid: format!("delivery:{}", b.cid()),
            ingest: None,
        })
        .unwrap()
    }

    fn hlc(s: &Session) -> HlcTimestamp {
        HlcTimestamp::now_wall(identity_of(s).did().clone())
    }

    fn add_block(owner: &Session, slug: &str, who: &Session) -> BuiltBlock {
        let kp = who.key_packages(1, false).unwrap().remove(0);
        let c = owner.prepare_add(SERVER, slug, &kp, who.did()).unwrap();
        owner.confirm(SERVER, slug).unwrap();
        build_with_metadata(
            identity_of(owner),
            BlockKind::MemberAdd,
            hlc(owner),
            json!({"channel": slug, "member_did": who.did(),
                "mls_commit": STANDARD.encode(&c.commit),
                "mls_welcome": STANDARD.encode(c.welcome.unwrap()),
                "mls_epoch": c.epoch}),
        )
    }

    fn say(from: &Session, slug: &str, text: &str) -> BuiltBlock {
        let (msg, epoch) = from.encrypt(SERVER, slug, text).unwrap();
        let b = build_sealed_text(identity_of(from), slug, &msg, epoch, hlc(from));
        from.remember(&b.cid(), from.did(), text).unwrap();
        b
    }

    #[test]
    fn a_member_reads_what_the_owner_sends_and_rereads_it_from_the_cache() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();

        let add = add_block(&alice, "#sealed", &bob);
        assert_eq!(bob.observe(SERVER, &deliver(&add)), Seen::Joined);
        assert_eq!(
            alice.observe(SERVER, &deliver(&add)),
            Seen::Added {
                member: bob.did().to_string()
            },
            "the owner's own commit, echoed back, is already applied"
        );

        let msg = deliver(&say(&alice, "#sealed", "hello bob"));
        let read = Seen::Text {
            sender: alice.did().to_string(),
            text: "hello bob".to_string(),
        };
        assert_eq!(bob.observe(SERVER, &msg), read);
        assert_eq!(
            bob.observe(SERVER, &msg),
            read,
            "second read comes from the cache"
        );
        assert_eq!(
            alice.observe(SERVER, &msg),
            read,
            "the sender reads its own from the cache"
        );

        // A fresh session over the same directory — the next `jig chat` —
        // still has both the group and the plaintext.
        let bob_again = Session::open(root.path(), bob.identity.duplicate()).unwrap();
        assert_eq!(bob_again.observe(SERVER, &msg), read);
        assert!(bob_again.has_group(SERVER, "#sealed").unwrap());
    }

    /// A channel a follower carries for its owner: the owner's blocks name
    /// it by slug, its members on the follower post to it by id, and both
    /// sides read each other's blocks through the group state they file it
    /// under (the slug at the owner, the id at the follower).
    #[test]
    fn a_carried_channel_is_read_under_the_key_its_caller_files_it_by() {
        const FOLLOWER: &str = "http://127.0.0.1:7118";
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        let id = crate::blocks::build_channel_create(
            identity_of(&alice),
            "#shared",
            "open",
            "did:jig:zowner",
            hlc(&alice),
        )
        .cid();
        let at_owner = ReadIn {
            key: "#shared",
            id: &id,
            slug: "#shared",
        };
        let at_follower = ReadIn {
            key: &id,
            id: &id,
            slug: "#shared",
        };
        alice.create_group(SERVER, "#shared").unwrap();

        // The owner's add names the slug; bob, on the follower, files the
        // group under the id he names the channel by there.
        let add = deliver(&add_block(&alice, "#shared", &bob));
        assert_eq!(
            bob.observe_in(FOLLOWER, Some(&at_follower), &add),
            Seen::Joined
        );
        assert!(bob.has_group(FOLLOWER, &id).unwrap());
        assert!(!bob.has_group(FOLLOWER, "#shared").unwrap());

        // Bob posts by id; the block names the id, and alice reads it under
        // the slug.
        let (msg, epoch) = bob.encrypt(FOLLOWER, &id, "hi from the follower").unwrap();
        let sent = build_sealed_text(identity_of(&bob), &id, &msg, epoch, hlc(&bob));
        let sent = deliver(&sent);
        assert_eq!(sent.meta_str("channel_id"), Some(id.as_str()));
        assert_eq!(
            alice.observe_in(SERVER, Some(&at_owner), &sent),
            Seen::Text {
                sender: bob.did().to_string(),
                text: "hi from the follower".to_string(),
            }
        );

        // And alice's reply, named by slug, reads at the follower.
        let reply = deliver(&say(&alice, "#shared", "hi back"));
        assert_eq!(
            bob.observe_in(FOLLOWER, Some(&at_follower), &reply),
            Seen::Text {
                sender: alice.did().to_string(),
                text: "hi back".to_string(),
            }
        );
    }

    /// A block that names another channel than the one whose history it is
    /// read in moves no group state there: a server cannot file one
    /// channel's welcome under another.
    #[test]
    fn a_block_naming_another_channel_moves_no_group_state() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        alice.create_group(SERVER, "#other").unwrap();
        let add = deliver(&add_block(&alice, "#other", &bob));
        let here = ReadIn {
            key: "#here",
            id: "",
            slug: "#here",
        };
        assert!(
            matches!(
                bob.observe_in(SERVER, Some(&here), &add),
                Seen::Broken { ref reason } if reason.contains("another channel")
            ),
            "{:?}",
            bob.observe_in(SERVER, Some(&here), &add)
        );
        assert!(!bob.has_group(SERVER, "#here").unwrap());
        assert!(!bob.has_group(SERVER, "#other").unwrap());

        // The right id with another slug is not this channel either.
        let id = crate::blocks::build_channel_create(
            identity_of(&alice),
            "#other",
            "open",
            "did:jig:zowner",
            hlc(&alice),
        )
        .cid();
        let by_id_elsewhere = ReadIn {
            key: &id,
            id: &id,
            slug: "#here",
        };
        let both = deliver(&build_with_metadata(
            identity_of(&alice),
            BlockKind::MemberAdd,
            hlc(&alice),
            json!({"channel": "#other", "channel_id": id, "member_did": bob.did()}),
        ));
        assert!(!by_id_elsewhere.names(BlockKind::MemberAdd, &both));
    }

    /// Without the caller's name for a channel, a block naming it by id is
    /// read under the id.
    #[test]
    fn a_block_named_by_id_is_filed_under_the_id_without_a_read_context() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        let id = crate::blocks::build_channel_create(
            identity_of(&alice),
            "#c",
            "open",
            "did:jig:zowner",
            hlc(&alice),
        )
        .cid();
        alice.create_group(SERVER, &id).unwrap();
        let kp = bob.key_packages(1, false).unwrap().remove(0);
        let c = alice.prepare_add(SERVER, &id, &kp, bob.did()).unwrap();
        alice.confirm(SERVER, &id).unwrap();
        let add = build_with_metadata(
            identity_of(&alice),
            BlockKind::MemberAdd,
            hlc(&alice),
            json!({"channel": id, "member_did": bob.did(),
                "mls_commit": STANDARD.encode(&c.commit),
                "mls_welcome": STANDARD.encode(c.welcome.unwrap()),
                "mls_epoch": c.epoch}),
        );
        let add = deliver(&add);
        assert_eq!(add.meta_str("channel_id"), Some(id.as_str()));
        assert_eq!(bob.observe(SERVER, &add), Seen::Joined);
        assert!(bob.has_group(SERVER, &id).unwrap());
        let said = deliver(&say(&alice, &id, "by id"));
        assert_eq!(
            bob.observe(SERVER, &said),
            Seen::Text {
                sender: alice.did().to_string(),
                text: "by id".to_string(),
            }
        );
    }

    fn remove_block(owner: &Session, slug: &str, who: &Session) -> BuiltBlock {
        let c = owner.prepare_remove(SERVER, slug, who.did()).unwrap();
        owner.confirm(SERVER, slug).unwrap();
        build_with_metadata(
            identity_of(owner),
            BlockKind::MemberRemove,
            hlc(owner),
            json!({"channel": slug, "member_did": who.did(),
                "mls_commit": STANDARD.encode(&c.commit)}),
        )
    }

    fn sealed() -> Seen {
        Seen::Sealed {
            reason: String::new(),
        }
    }

    /// #431: a member added by welcome reads what was sent before it joined
    /// as that, not as a failure, and what is sent after as text. On a first
    /// read of history the earlier messages come before the welcome, so they
    /// are asked about again once it is in.
    #[test]
    fn a_late_joiner_sees_earlier_messages_as_sent_before_it_joined() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        let early = deliver(&say(&alice, "#sealed", "before bob"));
        let first = bob.observe(SERVER, &early);
        assert!(matches!(first, Seen::Sealed { .. }), "{first:?}");

        let add = add_block(&alice, "#sealed", &bob);
        assert_eq!(bob.observe(SERVER, &deliver(&add)), Seen::Joined);
        assert_eq!(
            bob.before_join(SERVER, None, &early, first),
            Seen::BeforeJoin
        );
        assert_eq!(bob.observe(SERVER, &early), Seen::BeforeJoin);

        let later = deliver(&say(&alice, "#sealed", "hi bob"));
        assert!(matches!(bob.observe(SERVER, &later), Seen::Text { .. }));
        // The creator was in from the start: nothing is before its join.
        let sent = Seen::Text {
            sender: alice.did().to_string(),
            text: "before bob".to_string(),
        };
        assert_eq!(alice.observe(SERVER, &early), sent);
    }

    /// The same for a member that joins by external commit.
    #[test]
    fn a_self_joiner_sees_earlier_messages_as_sent_before_it_joined() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        let carol = session(root.path());
        let created = alice.create_group(SERVER, "#open").unwrap();
        let early = deliver(&say(&alice, "#open", "before bob"));
        // Move the group on an epoch, so the join is not at the start.
        let kp = carol.key_packages(1, false).unwrap().remove(0);
        let c = alice
            .prepare_add(SERVER, "#open", &kp, carol.did())
            .unwrap();
        alice.confirm(SERVER, "#open").unwrap();
        let info = c.group_info.unwrap_or(created.group_info);
        let c = bob.prepare_join(SERVER, "#open", &info).unwrap();
        bob.confirm(SERVER, "#open").unwrap();
        let join = build_with_metadata(
            identity_of(&bob),
            BlockKind::MemberAdd,
            hlc(&bob),
            json!({"channel": "#open", "member_did": bob.did(),
                "mls_commit": STANDARD.encode(&c.commit)}),
        );
        alice.observe(SERVER, &deliver(&join));
        assert_eq!(bob.observe(SERVER, &early), Seen::BeforeJoin);
        let later = deliver(&say(&alice, "#open", "hi bob"));
        assert!(matches!(bob.observe(SERVER, &later), Seen::Text { .. }));
    }

    /// A group joined by a build that recorded no spans, then left and
    /// joined again: what came before the removal stays a failure, since when
    /// this device first joined is unknown; what came after is labelled.
    #[test]
    fn a_group_joined_before_spans_were_recorded_labels_only_after_its_removal() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        bob.observe(SERVER, &deliver(&add_block(&alice, "#sealed", &bob)));
        // State from before #431: the group, no spans.
        bob.with_member(|_, g| {
            g.spans.clear();
            Ok(())
        })
        .unwrap();
        let unread = deliver(&say(&alice, "#sealed", "never fetched"));
        let kick = remove_block(&alice, "#sealed", &bob);
        assert_eq!(bob.observe(SERVER, &deliver(&kick)), Seen::Gone);
        let gap = deliver(&say(&alice, "#sealed", "while bob was out"));
        let back = add_block(&alice, "#sealed", &bob);
        assert_eq!(bob.observe(SERVER, &deliver(&back)), Seen::Joined);

        let lost = bob.observe(SERVER, &unread);
        assert!(matches!(lost, Seen::Sealed { .. }), "{lost:?}");
        assert_eq!(bob.observe(SERVER, &gap), Seen::BeforeJoin);
    }

    /// A refused external join leaves no membership behind: after the join
    /// that lands, what came before it is labelled, the epoch of the refused
    /// attempt included.
    #[test]
    fn a_refused_external_join_records_no_membership() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        let carol = session(root.path());
        let created = alice.create_group(SERVER, "#open").unwrap();
        // Bob's first join, refused: Alice committed first.
        bob.prepare_join(SERVER, "#open", &created.group_info)
            .unwrap();
        let kp = carol.key_packages(1, false).unwrap().remove(0);
        let c = alice
            .prepare_add(SERVER, "#open", &kp, carol.did())
            .unwrap();
        alice.confirm(SERVER, "#open").unwrap();
        bob.discard_join(SERVER, "#open").unwrap();
        let mid = deliver(&say(&alice, "#open", "between the two joins"));

        let info = c.group_info.unwrap();
        let c = bob.prepare_join(SERVER, "#open", &info).unwrap();
        let join = build_with_metadata(
            identity_of(&bob),
            BlockKind::MemberAdd,
            hlc(&bob),
            json!({"channel": "#open", "member_did": bob.did(),
                "mls_commit": STANDARD.encode(&c.commit)}),
        );
        alice.observe(SERVER, &deliver(&join));
        assert_eq!(bob.observe(SERVER, &mid), Seen::BeforeJoin);
        let later = deliver(&say(&alice, "#open", "hi bob"));
        assert!(matches!(bob.observe(SERVER, &later), Seen::Text { .. }));
    }

    /// What this device cannot tell stays a failure, with its reason: a
    /// message from another group under this channel's name, though its
    /// epoch is older than the join, and any message in a group joined by
    /// a build that recorded no join.
    #[test]
    fn a_failure_the_join_does_not_explain_stays_sealed() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        alice.create_group(SERVER, "#other").unwrap();
        let early = deliver(&say(&alice, "#sealed", "before bob"));
        bob.observe(SERVER, &deliver(&add_block(&alice, "#sealed", &bob)));

        // Ciphertext of #other at its epoch 0, in a block that names #sealed.
        let (msg, epoch) = alice.encrypt(SERVER, "#other", "elsewhere").unwrap();
        let moved = deliver(&build_sealed_text(
            identity_of(&alice),
            "#sealed",
            &msg,
            epoch,
            hlc(&alice),
        ));
        assert!(matches!(bob.observe(SERVER, &moved), Seen::Sealed { .. }));
        // Unsigned: nothing vouches for it.
        let forged = unsigned(&say(&alice, "#sealed", "unsigned"));
        assert!(matches!(bob.observe(SERVER, &forged), Seen::Sealed { .. }));

        // State from before #431: the group, but no record of the join.
        bob.with_member(|_, g| {
            g.spans.clear();
            Ok(())
        })
        .unwrap();
        assert!(matches!(bob.observe(SERVER, &early), Seen::Sealed { .. }));
    }

    /// Removed and added again: the messages sent while out read as sent
    /// before the join; the ones read while in come from the cache; and one
    /// sent while in that this device never read stays a failure, since it
    /// was in the group then.
    #[test]
    fn a_rejoined_member_sees_the_gap_as_before_it_joined() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        let before = deliver(&say(&alice, "#sealed", "before"));
        bob.observe(SERVER, &deliver(&add_block(&alice, "#sealed", &bob)));
        let read = deliver(&say(&alice, "#sealed", "read"));
        assert!(matches!(bob.observe(SERVER, &read), Seen::Text { .. }));
        let unread = deliver(&say(&alice, "#sealed", "never fetched"));
        let kick = remove_block(&alice, "#sealed", &bob);
        assert_eq!(bob.observe(SERVER, &deliver(&kick)), Seen::Gone);
        let gap = deliver(&say(&alice, "#sealed", "while bob was out"));

        let back = add_block(&alice, "#sealed", &bob);
        assert_eq!(bob.observe(SERVER, &deliver(&back)), Seen::Joined);
        let after = deliver(&say(&alice, "#sealed", "welcome back"));
        assert!(matches!(bob.observe(SERVER, &after), Seen::Text { .. }));
        assert!(matches!(bob.observe(SERVER, &read), Seen::Text { .. }));
        assert_eq!(bob.observe(SERVER, &gap), Seen::BeforeJoin);
        assert_eq!(bob.observe(SERVER, &before), Seen::BeforeJoin);
        let lost = bob.observe(SERVER, &unread);
        assert!(matches!(lost, Seen::Sealed { .. }), "{lost:?}");
        assert_eq!(bob.before_join(SERVER, None, &unread, sealed()), sealed());
    }

    fn pins_naming(dir: &Path, channels: &[(&str, &str)]) -> crate::pins::Pins {
        let mut pins = crate::pins::Pins::load(&dir.join("pins.json")).unwrap();
        for (slug, id) in channels {
            pins.check_channel(
                SERVER,
                slug,
                crate::pins::ChannelPin {
                    create_cid: id.to_string(),
                    slug: String::new(),
                    suite: "mls".into(),
                    owner_did: "did:jig:zowner".into(),
                    co_owners: Vec::new(),
                    chain_head: None,
                    sequencer: None,
                },
            )
            .unwrap();
        }
        pins
    }

    fn channel_id(name: &[u8]) -> String {
        jig_core::canonical_cid::of(name).to_string()
    }

    /// A head moved on keeps the sequencer moves it held, and takes those
    /// the chain verified on the way (JEP-0005 rule 11a): a later sync's
    /// chain, rebuilt from it, holds records past a move to the new
    /// sequencer.
    #[test]
    fn a_moved_head_keeps_the_sequencer_moves() {
        use crate::chain::{HeadMove, RecordSigner, label_cid};
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.create_group(SERVER, "#team").unwrap();
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let signer = RecordSigner {
            channel_id: label_cid("bafyCreate"),
            key: &key,
            ingest_wall_ms: 1,
            ingest_logical: 0,
        };
        let at = |seq: u64| {
            signer
                .sign(seq, &label_cid(&format!("b{seq}")), [0; 32])
                .unwrap()
        };
        let moved = HeadMove {
            seq: 3,
            sequencer: "did:jig:new".into(),
        };
        alice
            .set_head_with_moves(
                SERVER,
                "#team",
                "b4",
                Some(&at(4)),
                std::slice::from_ref(&moved),
            )
            .unwrap();
        alice.set_head(SERVER, "#team", "b5", Some(&at(5))).unwrap();
        let head = alice.head_record(SERVER, "#team").unwrap().unwrap();
        assert_eq!(head.seq, 5);
        assert_eq!(head.moves, [moved]);
    }

    /// #432: state an older build filed under a server's own channel's slug
    /// is filed under the channel id its pin names, once. The slug entry
    /// stays for that build; a slug with no pin stays where it is, and says
    /// so. Dropping the group drops both names.
    #[test]
    fn a_slug_keyed_group_map_is_filed_by_channel_id_once() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.create_group(SERVER, "#team").unwrap();
        alice.set_head(SERVER, "#team", "bafyhead", None).unwrap();
        alice.create_group(SERVER, "#lost").unwrap();
        let team = channel_id(b"team");
        let pins = pins_naming(root.path(), &[("#team", &team)]);

        let left = alice.key_by_channel_id(&pins).unwrap();
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].contains("#lost"), "{left:?}");
        assert!(alice.has_group(SERVER, &team).unwrap());
        assert_eq!(
            alice.head(SERVER, &team).unwrap().as_deref(),
            Some("bafyhead")
        );
        assert_eq!(
            alice.group_members(SERVER, &team).unwrap(),
            alice.group_members(SERVER, "#team").unwrap()
        );
        // Still there for an older build, and for the slug left unfiled.
        assert!(alice.has_group(SERVER, "#team").unwrap());
        assert!(alice.has_group(SERVER, "#lost").unwrap());

        // Once: a later open files nothing, even with other pins.
        assert!(alice.key_by_channel_id(&pins).unwrap().is_empty());
        let again = Session::open(root.path(), alice.identity.duplicate()).unwrap();
        assert!(again.has_group(SERVER, &team).unwrap());
        assert!(again.key_by_channel_id(&pins).unwrap().is_empty());

        again.discard_group(SERVER, &team).unwrap();
        assert!(!again.has_group(SERVER, &team).unwrap());
        assert!(
            !again.has_group(SERVER, "#team").unwrap(),
            "the slug entry goes with the group"
        );
    }

    /// Opened by an older build after the migration, then by this one again:
    /// that build keeps the groups (it ignores the flag, and drops it when it
    /// saves), so the migration runs a second time. It files nothing over
    /// what is already filed by id: the group stays, and the head the older
    /// build moved under the slug stays there, so the next read starts from
    /// the id's older head and reads a little more.
    #[test]
    fn a_downgrade_and_upgrade_again_keeps_what_is_filed_by_id() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.create_group(SERVER, "#team").unwrap();
        alice.set_head(SERVER, "#team", "bafyold", None).unwrap();
        let team = channel_id(b"team");
        let pins = pins_naming(root.path(), &[("#team", &team)]);
        alice.key_by_channel_id(&pins).unwrap();

        // The older build: reads its group under the slug, moves its head,
        // and saves without the flag it does not know.
        assert!(alice.has_group(SERVER, "#team").unwrap());
        alice.set_head(SERVER, "#team", "bafynewer", None).unwrap();
        alice
            .with_member(|_, g| {
                g.keyed_by_id = false;
                Ok(())
            })
            .unwrap();

        assert!(alice.key_by_channel_id(&pins).unwrap().is_empty());
        assert!(alice.has_group(SERVER, &team).unwrap());
        assert_eq!(
            alice.group_members(SERVER, &team).unwrap(),
            alice.group_members(SERVER, "#team").unwrap()
        );
        assert_eq!(
            alice.head(SERVER, &team).unwrap().as_deref(),
            Some("bafyold")
        );
    }

    /// A slug re-pinned to a new channel after a migration, then an older
    /// build saving without the flag: the next migration finds the slug's
    /// entry already filed under the old channel's id, and does not copy it
    /// to the new one.
    #[test]
    fn an_alias_is_not_migrated_to_the_channel_its_slug_was_repinned_to() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.create_group(SERVER, "#team").unwrap();
        alice.set_head(SERVER, "#team", "bafyold", None).unwrap();
        let (old, new) = (channel_id(b"team, first"), channel_id(b"team, again"));
        alice
            .key_by_channel_id(&pins_naming(root.path(), &[("#team", &old)]))
            .unwrap();
        assert!(alice.has_group(SERVER, &old).unwrap());

        // The older build saves without the flag it does not know.
        alice
            .with_member(|_, g| {
                g.keyed_by_id = false;
                Ok(())
            })
            .unwrap();
        let other = tempfile::tempdir().unwrap();
        let repinned = pins_naming(other.path(), &[("#team", &new)]);
        assert!(alice.key_by_channel_id(&repinned).unwrap().is_empty());

        assert!(!alice.has_group(SERVER, &new).unwrap());
        assert_eq!(alice.head(SERVER, &new).unwrap(), None);
        assert!(matches!(
            alice.encrypt(SERVER, &new, "for the new #team"),
            Err(SecureError::NoGroup(_))
        ));
        assert!(alice.has_group(SERVER, &old).unwrap());
    }

    /// A server that gives a slug to a new channel: the new one's id finds no
    /// group, though the old one's group was filed under that slug, and the
    /// old group is not filed under the new id however the pins change.
    #[test]
    fn a_slug_given_to_a_new_channel_does_not_find_the_old_group() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.create_group(SERVER, "#team").unwrap();
        let (old, new) = (channel_id(b"team, first"), channel_id(b"team, again"));
        alice
            .key_by_channel_id(&pins_naming(root.path(), &[("#team", &old)]))
            .unwrap();
        assert!(alice.has_group(SERVER, &old).unwrap());

        // `#team` re-created as another channel, and pinned to it afresh.
        let other = tempfile::tempdir().unwrap();
        let repinned = pins_naming(other.path(), &[("#team", &new)]);
        assert!(alice.key_by_channel_id(&repinned).unwrap().is_empty());
        assert!(!alice.has_group(SERVER, &new).unwrap());
        assert!(matches!(
            alice.encrypt(SERVER, &new, "for the new #team"),
            Err(SecureError::NoGroup(_))
        ));
        let created = alice.create_group(SERVER, &new).unwrap();
        assert!(alice.has_group(SERVER, &old).unwrap());
        assert_ne!(
            Some(hex::encode(&created.group_id)),
            alice
                .with_member(|_, g| Ok(g.groups.get(&group_key(SERVER, &old)).cloned()))
                .unwrap()
        );
    }

    /// A group started before its channel has an id is filed under the id
    /// once it has one; never over a group already filed there.
    #[test]
    fn a_group_is_renamed_to_its_channel_id() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let id = channel_id(b"new");
        alice.create_group(SERVER, "creating:#new").unwrap();
        alice
            .set_head(SERVER, "creating:#new", "bafyhead", None)
            .unwrap();
        alice.rename_group(SERVER, "creating:#new", &id).unwrap();
        assert!(alice.has_group(SERVER, &id).unwrap());
        assert!(!alice.has_group(SERVER, "creating:#new").unwrap());
        assert_eq!(
            alice.head(SERVER, &id).unwrap().as_deref(),
            Some("bafyhead")
        );

        alice.create_group(SERVER, "creating:#new").unwrap();
        assert!(matches!(
            alice.rename_group(SERVER, "creating:#new", &id),
            Err(SecureError::GroupTaken(_))
        ));
    }

    /// A creation block's `mls_group_info` names the group it starts, the
    /// one [`Session::group_id`] files; anything else is refused.
    #[test]
    fn a_creation_blocks_group_info_names_its_group() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let created = alice.create_group(SERVER, "creating:#new").unwrap();
        let carried = STANDARD.encode(&created.group_info);
        assert_eq!(created_group_id(&carried).unwrap(), created.group_id);
        assert_eq!(
            alice.group_id(SERVER, "creating:#new").unwrap(),
            Some(created.group_id.clone())
        );
        assert_eq!(alice.group_id(SERVER, "#other").unwrap(), None);

        let other = alice.create_group(SERVER, "creating:#other").unwrap();
        assert_ne!(
            created_group_id(&STANDARD.encode(&other.group_info)).unwrap(),
            created.group_id
        );
        assert!(matches!(
            created_group_id("not base64!"),
            Err(SecureError::Field("mls_group_info"))
        ));
        assert!(matches!(
            created_group_id(&STANDARD.encode(b"not a group info")),
            Err(SecureError::Mls(_))
        ));
    }

    #[test]
    fn a_non_member_sees_sealed_text() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let eve = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        let msg = deliver(&say(&alice, "#sealed", "secret"));
        assert!(matches!(eve.observe(SERVER, &msg), Seen::Sealed { .. }));
    }

    #[test]
    fn a_kicked_member_loses_the_group() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        bob.observe(SERVER, &deliver(&add_block(&alice, "#sealed", &bob)));

        let c = alice.prepare_remove(SERVER, "#sealed", bob.did()).unwrap();
        alice.confirm(SERVER, "#sealed").unwrap();
        let kick = build_with_metadata(
            identity_of(&alice),
            BlockKind::MemberRemove,
            hlc(&alice),
            json!({"channel": "#sealed", "member_did": bob.did(),
                "mls_commit": STANDARD.encode(&c.commit)}),
        );
        assert_eq!(bob.observe(SERVER, &deliver(&kick)), Seen::Gone);
        assert!(!bob.has_group(SERVER, "#sealed").unwrap());
        let after = deliver(&say(&alice, "#sealed", "bob is gone"));
        assert!(matches!(bob.observe(SERVER, &after), Seen::Sealed { .. }));
    }

    #[test]
    fn a_leave_asks_remaining_members_to_tidy_up() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        bob.observe(SERVER, &deliver(&add_block(&alice, "#sealed", &bob)));
        let leave = build_with_metadata(
            identity_of(&bob),
            BlockKind::MemberRemove,
            hlc(&bob),
            json!({"channel": "#sealed", "member_did": bob.did()}),
        );
        assert_eq!(
            alice.observe(SERVER, &deliver(&leave)),
            Seen::Left {
                member: bob.did().to_string(),
                tidy: true
            }
        );
        assert_eq!(bob.observe(SERVER, &deliver(&leave)), Seen::Gone);
    }

    /// `new`'s `key-link` from `old` for the channel `channel_id` (JEP-0005
    /// rule 7b).
    fn key_link_block(
        old: &ed25519_dalek::SigningKey,
        new: &ed25519_dalek::SigningKey,
        channel_id: &str,
    ) -> BuiltBlock {
        let id: cid::Cid = channel_id.parse().unwrap();
        let link = jig_core::key_link::SignedKeyLink::sign(
            old,
            new,
            jig_core::key_link::Audience::Channel {
                channel_id: id.to_bytes(),
            },
            1_700_000_000,
        )
        .unwrap();
        let meta = jig_core::sequencer_move::KeyLinkBlock {
            channel_id: channel_id.to_string(),
            link,
        }
        .to_metadata();
        build_with_metadata(
            &Identity::from_signing_key(new.clone()),
            BlockKind::KeyLink,
            HlcTimestamp::now_wall(jig_core::Did::from_ed25519_pubkey(&[1; 32])),
            serde_json::Value::Object(meta.into_iter().collect()),
        )
    }

    /// A member that read a key link sends nothing while the old leaf is in
    /// its copy of the group (JEP-0005 rule 7b): Carol's tidy-up did not land,
    /// so her send is refused rather than encrypted for the old key; once the
    /// leaf is out, she sends.
    #[test]
    fn a_member_sends_nothing_while_a_linked_leaf_is_in_its_group() {
        let root = tempfile::tempdir().unwrap();
        let (bob_key, bob2_key) = (
            jig_core::crypto::ed25519::generate_signing_key(),
            jig_core::crypto::ed25519::generate_signing_key(),
        );
        let alice = session(root.path());
        let carol = session(root.path());
        let bob = Session::open(root.path(), Identity::from_signing_key(bob_key.clone())).unwrap();
        alice.create_group(SERVER, "#sealed").unwrap();
        let add_bob = add_block(&alice, "#sealed", &bob);
        bob.observe(SERVER, &deliver(&add_bob));
        let add_carol = add_block(&alice, "#sealed", &carol);
        carol.observe(SERVER, &deliver(&add_carol));

        let chan = jig_pipeline::ingest_record::label_cid("#sealed-channel");
        let read = ReadIn {
            key: "#sealed",
            id: &chan,
            slug: "#sealed",
        };
        let link = deliver(&key_link_block(&bob_key, &bob2_key, &chan));
        assert!(matches!(
            carol.observe_in(SERVER, Some(&read), &link),
            Seen::Linked { tidy: true, .. }
        ));
        assert_eq!(
            carol.linked_leaves(SERVER, "#sealed").unwrap(),
            vec![bob.did().to_string()]
        );
        // Her tidy-up did not land: nothing is encrypted for the old key.
        assert!(matches!(
            carol.encrypt(SERVER, "#sealed", "hi"),
            Err(SecureError::LinkedLeafInGroup { did }) if did == bob.did()
        ));

        // Alice's lands, and Carol follows it.
        let removed = alice.prepare_remove(SERVER, "#sealed", bob.did()).unwrap();
        alice.confirm(SERVER, "#sealed").unwrap();
        let remove = build_with_metadata(
            identity_of(&alice),
            BlockKind::MemberRemove,
            hlc(&alice),
            json!({"channel": "#sealed", "member_did": bob.did(),
                "mls_commit": STANDARD.encode(&removed.commit)}),
        );
        assert!(matches!(
            carol.observe(SERVER, &deliver(&remove)),
            Seen::Removed { .. }
        ));
        assert!(carol.linked_leaves(SERVER, "#sealed").unwrap().is_empty());
        carol.encrypt(SERVER, "#sealed", "hi").unwrap();
    }

    /// Nor does she add anyone while the old leaf is there (JEP-0005 rule
    /// 7b): the new epoch and the welcome would reach the old key, and the
    /// member added never saw the link. Her removal of the linked DID, the
    /// tidy-up itself, stays open; once the leaf is out, the add goes through.
    #[test]
    fn a_member_adds_no_one_while_a_linked_leaf_is_in_its_group() {
        let root = tempfile::tempdir().unwrap();
        let (bob_key, bob2_key) = (
            jig_core::crypto::ed25519::generate_signing_key(),
            jig_core::crypto::ed25519::generate_signing_key(),
        );
        let carol = session(root.path());
        let erin = session(root.path());
        let bob = Session::open(root.path(), Identity::from_signing_key(bob_key.clone())).unwrap();
        carol.create_group(SERVER, "#sealed").unwrap();
        bob.observe(SERVER, &deliver(&add_block(&carol, "#sealed", &bob)));

        let chan = jig_pipeline::ingest_record::label_cid("#sealed-channel");
        let read = ReadIn {
            key: "#sealed",
            id: &chan,
            slug: "#sealed",
        };
        carol.observe_in(
            SERVER,
            Some(&read),
            &deliver(&key_link_block(&bob_key, &bob2_key, &chan)),
        );
        let kp = erin.key_packages(1, false).unwrap().remove(0);
        assert!(matches!(
            carol.prepare_add(SERVER, "#sealed", &kp, erin.did()),
            Err(SecureError::LinkedLeafInGroup { did }) if did == bob.did()
        ));

        // The tidy-up is allowed, and lands; then the add goes through.
        carol.prepare_remove(SERVER, "#sealed", bob.did()).unwrap();
        carol.confirm(SERVER, "#sealed").unwrap();
        assert!(carol.linked_leaves(SERVER, "#sealed").unwrap().is_empty());
        carol
            .prepare_add(SERVER, "#sealed", &kp, erin.did())
            .unwrap();
    }

    /// JEP-0005 rule 7b on an encrypted channel, as members see it. A
    /// member whose tree still holds the old leaf is asked to commit it out;
    /// so is the new key, which first rejoins ([`Session::linked_from`]);
    /// a replay asks nothing again. Once a member commits the old leaf out,
    /// the old key reads nothing more: if the new device goes silent after
    /// joining, any other member takes the leaf out.
    #[test]
    fn a_key_link_asks_for_the_old_leaf_to_be_taken_out() {
        let root = tempfile::tempdir().unwrap();
        let (bob_key, bob2_key) = (
            jig_core::crypto::ed25519::generate_signing_key(),
            jig_core::crypto::ed25519::generate_signing_key(),
        );
        let alice = session(root.path());
        let bob = Session::open(root.path(), Identity::from_signing_key(bob_key.clone())).unwrap();
        let bob2 =
            Session::open(root.path(), Identity::from_signing_key(bob2_key.clone())).unwrap();
        alice.create_group(SERVER, "#sealed").unwrap();
        bob.observe(SERVER, &deliver(&add_block(&alice, "#sealed", &bob)));

        let chan = jig_pipeline::ingest_record::label_cid("#sealed-channel");
        let read = ReadIn {
            key: "#sealed",
            id: &chan,
            slug: "#sealed",
        };
        let link = deliver(&key_link_block(&bob_key, &bob2_key, &chan));
        let linked = |tidy| Seen::Linked {
            old: bob.did().to_string(),
            new: bob2.did().to_string(),
            tidy,
        };
        assert_eq!(alice.observe_in(SERVER, Some(&read), &link), linked(true));
        assert_eq!(alice.observe_in(SERVER, Some(&read), &link), linked(false));
        assert_eq!(bob2.observe_in(SERVER, Some(&read), &link), linked(true));
        assert_eq!(
            bob2.linked_from(SERVER, "#sealed").unwrap().as_deref(),
            Some(bob.did())
        );

        // Alice, not the new device, takes the old leaf out.
        let removed = alice.prepare_remove(SERVER, "#sealed", bob.did()).unwrap();
        alice.confirm(SERVER, "#sealed").unwrap();
        let remove = build_with_metadata(
            identity_of(&alice),
            BlockKind::MemberRemove,
            hlc(&alice),
            json!({"channel": "#sealed", "member_did": bob.did(),
                "mls_commit": STANDARD.encode(&removed.commit)}),
        );
        assert_eq!(bob.observe(SERVER, &deliver(&remove)), Seen::Gone);
        let after = say(&alice, "#sealed", "after the link");
        assert!(matches!(
            bob.observe(SERVER, &deliver(&after)),
            Seen::Sealed { .. } | Seen::BeforeJoin
        ));
        bob2.link_settled(SERVER, "#sealed").unwrap();
        assert_eq!(bob2.linked_from(SERVER, "#sealed").unwrap(), None);
    }

    /// A key link is held to the channel it is read in: read in a channel
    /// known only by slug, a link for another channel files nothing there.
    #[test]
    fn a_key_link_read_without_the_channels_id_moves_nothing() {
        let root = tempfile::tempdir().unwrap();
        let (bob_key, bob2_key) = (
            jig_core::crypto::ed25519::generate_signing_key(),
            jig_core::crypto::ed25519::generate_signing_key(),
        );
        let alice = session(root.path());
        let bob = Session::open(root.path(), Identity::from_signing_key(bob_key.clone())).unwrap();
        alice.create_group(SERVER, "#sealed").unwrap();
        bob.observe(SERVER, &deliver(&add_block(&alice, "#sealed", &bob)));

        let elsewhere = jig_pipeline::ingest_record::label_cid("#other-channel");
        let by_slug = ReadIn {
            key: "#sealed",
            id: "",
            slug: "#sealed",
        };
        let link = deliver(&key_link_block(&bob_key, &bob2_key, &elsewhere));
        assert_eq!(
            alice.observe_in(SERVER, Some(&by_slug), &link),
            Seen::Control
        );
        assert!(alice.linked_leaves(SERVER, "#sealed").unwrap().is_empty());
        alice.encrypt(SERVER, "#sealed", "hi").unwrap();
    }

    /// A join sent with no answer stays unconfirmed, the group it prepared
    /// with it, until it is seen to land or is dropped; dropping it forgets
    /// both, so the next settle-up joins again.
    #[test]
    fn a_join_without_an_answer_is_unconfirmed_until_settled() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        let created = alice.create_group(SERVER, "#open").unwrap();
        bob.prepare_join(SERVER, "#open", &created.group_info)
            .unwrap();
        bob.join_sent(SERVER, "#open", "the join").unwrap();
        assert_eq!(
            bob.join_unconfirmed(SERVER, "#open").unwrap().as_deref(),
            Some("the join")
        );
        assert!(bob.has_group(SERVER, "#open").unwrap());
        bob.discard_join(SERVER, "#open").unwrap();
        assert_eq!(bob.join_unconfirmed(SERVER, "#open").unwrap(), None);
        assert!(!bob.has_group(SERVER, "#open").unwrap());

        bob.prepare_join(SERVER, "#open", &created.group_info)
            .unwrap();
        bob.join_sent(SERVER, "#open", "the second join").unwrap();
        bob.join_landed(SERVER, "#open").unwrap();
        assert_eq!(bob.join_unconfirmed(SERVER, "#open").unwrap(), None);
        assert!(bob.has_group(SERVER, "#open").unwrap());
    }

    /// Another process sharing this device's state that settles a sent join
    /// (it read the echo) keeps the group: a reconcile here discards only the
    /// join it read as pending, if it still is.
    #[test]
    fn a_join_settled_elsewhere_is_not_discarded() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        // Bob's state, open in two processes.
        let keys = tempfile::tempdir().unwrap();
        let id = Identity::generate_for_tests(keys.path());
        let did = id.did_string();
        let bob = Session::open(root.path(), id).unwrap();
        let elsewhere =
            Session::open(root.path(), Identity::load_for_tests(keys.path(), &did)).unwrap();
        let created = alice.create_group(SERVER, "#open").unwrap();
        bob.prepare_join(SERVER, "#open", &created.group_info)
            .unwrap();
        bob.join_sent(SERVER, "#open", "the join").unwrap();
        elsewhere.join_landed(SERVER, "#open").unwrap();
        assert_eq!(
            bob.discard_join_if(SERVER, "#open", "the join").unwrap(),
            JoinDiscard::Settled
        );
        assert!(bob.has_group(SERVER, "#open").unwrap());

        // Another join sent meanwhile: left pending, its group kept.
        let other = alice.create_group(SERVER, "#other").unwrap();
        bob.prepare_join(SERVER, "#other", &other.group_info)
            .unwrap();
        bob.join_sent(SERVER, "#other", "another join").unwrap();
        elsewhere
            .join_sent(SERVER, "#other", "a later join")
            .unwrap();
        assert_eq!(
            bob.discard_join_if(SERVER, "#other", "another join")
                .unwrap(),
            JoinDiscard::AnotherPending
        );
        assert!(bob.has_group(SERVER, "#other").unwrap());
        assert_eq!(
            bob.join_unconfirmed(SERVER, "#other").unwrap().as_deref(),
            Some("a later join")
        );

        // Still pending as read: dropped.
        assert_eq!(
            bob.discard_join_if(SERVER, "#other", "a later join")
                .unwrap(),
            JoinDiscard::Discarded
        );
        assert!(!bob.has_group(SERVER, "#other").unwrap());
        assert_eq!(bob.join_unconfirmed(SERVER, "#other").unwrap(), None);
    }

    /// A join that landed with its answer lost is settled by any read that
    /// meets its echo, before that read's head moves past it: a later check
    /// that reads only after the head does not see the echo, and must not
    /// take its absence for a join that failed.
    #[test]
    fn reading_a_joins_echo_settles_it() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        let created = alice.create_group(SERVER, "#open").unwrap();
        let c = bob
            .prepare_join(SERVER, "#open", &created.group_info)
            .unwrap();
        let join = build_with_metadata(
            identity_of(&bob),
            BlockKind::MemberAdd,
            hlc(&bob),
            json!({"channel": "#open", "member_did": bob.did(),
                "mls_commit": STANDARD.encode(&c.commit)}),
        );
        bob.join_sent(SERVER, "#open", &join.cid()).unwrap();
        bob.observe(SERVER, &deliver(&join));
        assert_eq!(bob.join_unconfirmed(SERVER, "#open").unwrap(), None);
        assert!(bob.has_group(SERVER, "#open").unwrap());
    }

    fn unsigned(b: &BuiltBlock) -> OpenedBlock {
        crate::open::open(&DeliveredBlock {
            bundle_b64: STANDARD.encode(b.canonical_bytes()),
            sig_b64: None,
            receipts: vec![],
            delivery_cid: format!("delivery:{}", b.cid()),
            ingest: None,
        })
        .unwrap()
    }

    fn leave_block(who: &Session, slug: &str) -> BuiltBlock {
        build_with_metadata(
            identity_of(who),
            BlockKind::MemberRemove,
            hlc(who),
            json!({"channel": slug, "member_did": who.did()}),
        )
    }

    #[test]
    fn unsigned_blocks_do_not_move_group_state() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        bob.observe(SERVER, &deliver(&add_block(&alice, "#sealed", &bob)));

        // A server inventing bob's leave cannot get alice to tidy him out.
        let forged = unsigned(&leave_block(&bob, "#sealed"));
        assert!(matches!(
            alice.observe(SERVER, &forged),
            Seen::Broken { .. }
        ));
        let msg = unsigned(&say(&alice, "#sealed", "hi"));
        assert!(matches!(bob.observe(SERVER, &msg), Seen::Sealed { .. }));
        assert!(
            alice
                .group_members(SERVER, "#sealed")
                .unwrap()
                .contains(&bob.did().to_string())
        );
    }

    #[test]
    fn a_replayed_leave_does_not_ask_for_a_tidy_up_again() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        bob.observe(SERVER, &deliver(&add_block(&alice, "#sealed", &bob)));
        let leave = deliver(&leave_block(&bob, "#sealed"));
        let left = |tidy| Seen::Left {
            member: bob.did().to_string(),
            tidy,
        };
        assert_eq!(alice.observe(SERVER, &leave), left(true));
        assert_eq!(bob.observe(SERVER, &leave), Seen::Gone);
        alice.prepare_remove(SERVER, "#sealed", bob.did()).unwrap();
        alice.confirm(SERVER, "#sealed").unwrap();

        // Bob is added back; the old leave, delivered again, is history.
        bob.observe(SERVER, &deliver(&add_block(&alice, "#sealed", &bob)));
        assert_eq!(alice.observe(SERVER, &leave), left(false));
        assert_eq!(
            bob.observe(SERVER, &leave),
            Seen::Gone,
            "what it meant then, without acting on it now"
        );
        assert!(bob.has_group(SERVER, "#sealed").unwrap());
    }

    /// Every file under the DID's directory, read raw.
    fn files_of(root: &Path, s: &Session) -> Vec<(String, Vec<u8>)> {
        std::fs::read_dir(root.join(s.did()))
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path();
                (
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read(&p).unwrap(),
                )
            })
            .collect()
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn nothing_under_the_mls_directory_is_in_clear() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.create_group(SERVER, "#sealed-at-rest").unwrap();
        alice
            .remember(
                "bafy-cid",
                "did:jig:zsender",
                "a message nobody else may read",
            )
            .unwrap();
        let files = files_of(root.path(), &alice);
        for name in [STATE, GROUPS, PLAINTEXT] {
            assert!(files.iter().any(|(n, _)| n == name), "{name} written");
        }
        for (name, bytes) in &files {
            assert!(
                !contains(bytes, b"a message nobody else may read"),
                "{name}"
            );
            assert!(!contains(bytes, b"#sealed-at-rest"), "{name}");
            assert!(!name.ends_with(".tmp"), "{name} left behind");
        }
        // Whole-file writes are owner-only from the moment they exist.
        #[cfg(unix)]
        for name in [STATE, GROUPS] {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(root.path().join(alice.did()).join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
        // And it reads back, in a fresh session.
        let again = Session::open(root.path(), alice.identity.duplicate()).unwrap();
        assert_eq!(
            again.recall("bafy-cid").unwrap(),
            Some((
                "did:jig:zsender".to_string(),
                "a message nobody else may read".to_string()
            ))
        );
        assert!(again.has_group(SERVER, "#sealed-at-rest").unwrap());
    }

    /// Another process's records, appended after this one read the file, are
    /// found on a miss; reading only what was added must not lose any.
    #[test]
    fn a_miss_reads_what_another_process_appended() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let other = Session::open(root.path(), alice.identity.duplicate()).unwrap();
        alice.remember("cid-1", "did:jig:zs", "one").unwrap();
        assert_eq!(other.recall("cid-1").unwrap().unwrap().1, "one");
        for i in 2..=5 {
            alice
                .remember(&format!("cid-{i}"), "did:jig:zs", &format!("n{i}"))
                .unwrap();
        }
        for i in 2..=5 {
            assert_eq!(
                other.recall(&format!("cid-{i}")).unwrap().unwrap().1,
                format!("n{i}")
            );
        }
        assert_eq!(other.recall("cid-nope").unwrap(), None);
        assert_eq!(
            other.read_upto.lock().unwrap().1,
            5,
            "five records read, each once"
        );
    }

    #[test]
    fn files_an_older_version_wrote_in_clear_are_sealed_on_open() {
        let root = tempfile::tempdir().unwrap();
        let keys = tempfile::tempdir().unwrap();
        // An identity stored raw before, as an earlier version left it: its
        // key is sealed on first load, and its MLS state is still in clear.
        let raw = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let did = Identity::from_signing_key(raw.clone()).did_string();
        let raw_path = keys.path().join(format!("{did}.key"));
        std::fs::write(&raw_path, raw.to_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let sealed = Identity::load_for_tests(keys.path(), &did);
        // The same identity, unsealed: the state an earlier version wrote.
        let clear = Session::open(
            root.path(),
            Identity::from_signing_key(ed25519_dalek::SigningKey::from_bytes(
                &sealed.signing_bytes_for_test(),
            )),
        )
        .unwrap();
        clear.create_group(SERVER, "#old").unwrap();
        clear
            .remember("cid-1", "did:jig:zs", "old history")
            .unwrap();
        drop(clear);
        assert!(
            files_of(root.path(), &session_for(root.path(), sealed.duplicate()))
                .iter()
                .all(|(n, b)| n == "lock" || !contains(b, b"old history") && !contains(b, b"#old"))
        );
        let reopened = session_for(root.path(), sealed);
        assert!(reopened.has_group(SERVER, "#old").unwrap());
        assert_eq!(
            reopened.recall("cid-1").unwrap().map(|(_, t)| t),
            Some("old history".to_string())
        );
    }

    fn session_for(root: &Path, id: Identity) -> Session {
        Session::open(root, id).unwrap()
    }

    #[test]
    fn a_tampered_record_is_an_error_not_a_skipped_line() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.remember("cid-1", "did:jig:zs", "kept").unwrap();
        let path = root.path().join(alice.did()).join(PLAINTEXT);
        let mut text = std::fs::read_to_string(&path).unwrap();
        // Flip one character of the sealed record.
        let at = text.len() - 3;
        let flipped = if &text[at..at + 1] == "A" { "B" } else { "A" };
        text.replace_range(at..at + 1, flipped);
        std::fs::write(&path, text).unwrap();
        assert!(matches!(
            Session::open(root.path(), alice.identity.duplicate()),
            Err(SecureError::Sealed { .. })
        ));
    }

    #[test]
    fn a_record_cut_short_is_dropped_and_the_next_one_still_reads() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.remember("cid-1", "did:jig:zs", "whole").unwrap();
        let path = root.path().join(alice.did()).join(PLAINTEXT);
        // A record killed before its newline was written.
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"s1:AAAAhalf-a-reco").unwrap();
        drop(f);
        let again = Session::open(root.path(), alice.identity.duplicate()).unwrap();
        assert_eq!(
            again.recall("cid-1").unwrap().map(|(_, t)| t),
            Some("whole".into())
        );
        again.remember("cid-2", "did:jig:zs", "after").unwrap();
        let third = Session::open(root.path(), alice.identity.duplicate()).unwrap();
        assert_eq!(
            third.recall("cid-2").unwrap().map(|(_, t)| t),
            Some("after".into())
        );
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("half-a-reco")
        );
    }

    #[test]
    fn once_sealed_content_in_clear_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.create_group(SERVER, "#mine").unwrap();
        alice.remember("cid-1", "did:jig:zs", "real").unwrap();
        let dir = root.path().join(alice.did());

        // A history line slipped in, in clear.
        let plaintext = dir.join(PLAINTEXT);
        let real = std::fs::read(&plaintext).unwrap();
        let mut forged = real.clone();
        forged.extend_from_slice(
            b"{\"cid\":\"cid-2\",\"sender\":\"did:jig:zx\",\"text\":\"forged\"}\n",
        );
        std::fs::write(&plaintext, &forged).unwrap();
        let err = Session::open(root.path(), alice.identity.duplicate())
            .err()
            .expect("a clear line is refused");
        assert!(
            matches!(err, SecureError::InClear { line: Some(2), .. }),
            "{err}"
        );
        assert!(err.to_string().contains("mv "), "{err}");
        std::fs::write(&plaintext, &real).unwrap();

        // A group map in clear.
        let groups = dir.join(GROUPS);
        std::fs::write(&groups, b"{\"groups\":{}}").unwrap();
        assert!(matches!(
            Session::open(root.path(), alice.identity.duplicate()),
            Err(SecureError::InClear { line: None, .. })
        ));

        // Wiping the directory and starting it over in clear does not help:
        // the key file says this identity's state is sealed.
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(PLAINTEXT),
            b"{\"cid\":\"cid-9\",\"sender\":\"did:jig:zx\",\"text\":\"forged\"}\n",
        )
        .unwrap();
        assert!(matches!(
            Session::open(root.path(), alice.identity.duplicate()),
            Err(SecureError::InClear { .. })
        ));
    }

    #[test]
    fn temporary_files_a_crash_left_are_removed_on_open() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let dir = root.path().join(alice.did());
        for stale in ["state.tmp", "groups.tmp", "state.bin.tmp.0123456789abcdef"] {
            std::fs::write(dir.join(stale), b"left by a crash").unwrap();
        }
        drop(Session::open(root.path(), alice.identity.duplicate()).unwrap());
        let names: Vec<_> = files_of(root.path(), &alice)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert!(names.iter().all(|n| !n.contains(".tmp")), "{names:?}");
    }

    #[test]
    fn sealed_state_does_not_open_for_another_identity() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.create_group(SERVER, "#a").unwrap();
        let bob = session(root.path());
        let from = root.path().join(alice.did()).join(GROUPS);
        let to = root.path().join(bob.did()).join(GROUPS);
        std::fs::copy(from, to).unwrap();
        assert!(matches!(
            bob.has_group(SERVER, "#a"),
            Err(SecureError::Sealed { .. })
        ));
    }

    #[test]
    fn a_corrupt_group_map_is_an_error_not_an_empty_map() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        let path = root.path().join(alice.did()).join("groups.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(alice.has_group(SERVER, "#sealed").is_err());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"{not json",
            "left as it was"
        );
    }

    #[test]
    fn replay_puts_commits_before_the_messages_that_need_them() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        let carol = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        let add_bob = add_block(&alice, "#sealed", &bob);
        let m1 = say(&alice, "#sealed", "one");
        let add_carol = add_block(&alice, "#sealed", &carol);
        let m2 = say(&alice, "#sealed", "two");
        // History as a skewed author clock might order it.
        let shuffled = vec![
            deliver(&m2),
            deliver(&add_carol),
            deliver(&m1),
            deliver(&add_bob),
        ];
        let ordered: Vec<String> = replay_order(shuffled).into_iter().map(|b| b.cid).collect();
        assert_eq!(
            ordered,
            vec![add_bob.cid(), m1.cid(), add_carol.cid(), m2.cid()]
        );
    }

    #[test]
    fn history_reaches_back_to_this_members_epoch() {
        let root = tempfile::tempdir().unwrap();
        let alice = session(root.path());
        let bob = session(root.path());
        let carol = session(root.path());
        alice.create_group(SERVER, "#sealed").unwrap();
        let add_bob = deliver(&add_block(&alice, "#sealed", &bob)); // commit at 0
        let m1 = deliver(&say(&alice, "#sealed", "one")); // epoch 1
        let add_carol = deliver(&add_block(&alice, "#sealed", &carol)); // commit at 1
        let m2 = deliver(&say(&alice, "#sealed", "two")); // epoch 2

        let tail = [add_carol.clone(), m2.clone()];
        assert!(
            history_reaches(&tail, Some(1), alice.did()),
            "has the commit at 1"
        );
        assert!(
            !history_reaches(std::slice::from_ref(&m2), Some(1), alice.did()),
            "missing the commit that left epoch 1"
        );
        assert!(history_reaches(
            &[m1.clone(), add_carol.clone(), m2.clone()],
            Some(1),
            alice.did()
        ));

        // A slow clock put the commit that left epoch 1 behind a message sent
        // after it: holding a message at epoch 1 is not enough.
        assert!(
            !history_reaches(&[m1.clone(), m2.clone()], Some(1), alice.did()),
            "the commit at 1 is still missing"
        );

        // Not in the group yet: the welcome that adds us is what is needed.
        assert!(history_reaches(&tail, None, carol.did()));
        assert!(!history_reaches(&tail, None, bob.did()));
        assert!(history_reaches(
            std::slice::from_ref(&add_bob),
            None,
            bob.did()
        ));
        assert!(
            !history_reaches(&[add_bob, m2], None, bob.did()),
            "welcomed at 1, but the commit at 1 is missing"
        );
    }

    #[test]
    fn one_commit_at_a_time_per_channel_across_sessions() {
        let root = tempfile::tempdir().unwrap();
        let first = session(root.path());
        // A second process for the same DID: same directory, its own handles.
        let second = Session::open(root.path(), first.identity.duplicate()).unwrap();

        let held = first.commit_lock(SERVER, "#a").unwrap();
        assert!(second.try_commit_lock(SERVER, "#a").unwrap().is_none());
        assert!(
            second.try_commit_lock(SERVER, "#b").unwrap().is_some(),
            "another channel is not held up"
        );
        drop(held);
        assert!(second.try_commit_lock(SERVER, "#a").unwrap().is_some());
    }

    #[test]
    fn group_keys_ignore_scheme_spelling_but_not_server() {
        assert_eq!(
            group_key("ws://Host:7117/", "#a"),
            group_key("http://host:7117", "#a")
        );
        assert_ne!(group_key("http://a", "#x"), group_key("http://b", "#x"));
        assert_eq!(
            group_key("https://host:7117", "#a"),
            group_key("http://host:7117", "#a"),
            "a server that turns TLS on is the same server"
        );
    }

    /// Group mappings written while the scheme was part of the key are read
    /// back under today's key, so turning TLS on does not orphan a group.
    #[test]
    fn keys_written_with_a_scheme_are_rekeyed() {
        assert_eq!(
            rekey("http://host:7117|#a"),
            group_key("https://host:7117", "#a")
        );
        assert_eq!(rekey("wss://host|#dm/x|y"), "host|#dm/x|y");
        assert_eq!(rekey("host:7117|#a"), "host:7117|#a");
    }
}
