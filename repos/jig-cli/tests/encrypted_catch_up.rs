//! An encrypted channel's history is read once, in order, however far a
//! device falls behind.
//!
//! MLS lets a sender's messages be decrypted only a few generations out of
//! order (openmls keeps 5 behind the newest one read). A device that caught
//! up by reading just the newest page of history could never decrypt the
//! messages before it. This runs the real `jig` binary as the device, against
//! a real server, with an owner posting in-process.
//!
//! It runs three ways: against a server that pages history forward
//! (`after=`) and says so; through a proxy that drops `after` and hides that
//! it can, as a server from before it does; and through one that says it can
//! but drops `after`, as a broken or lying server might.
//!
//! `HOME` points at a tempdir, so the pin store and MLS state are this test's.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use integration_tests::harness::{TestJigServer, load_identity, test_identity_with_dir};
use jig_client::Identity;
use jig_client::blocks::{BuiltBlock, build_sealed_text, build_with_metadata};
use jig_client::read_auth::{ReadProof, signable_path};
use jig_client::secure::Session;
use jig_core::{BlockKind, HlcTimestamp};
use serde_json::{Value, json};

/// More than two pages of the newest-page catch-up this replaces (100), and
/// past what a 200-block page holds.
const AWAY: usize = 250;

fn jig(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_jig"));
    cmd.env("HOME", home)
        // Never the developer's real keychain; seal test keys with a fixed secret.
        .env("JIG_KEYCHAIN", "none")
        .env("JIG_KEY_UNLOCK", "env:JIG_TEST_KEY_SECRET")
        .env(
            "JIG_TEST_KEY_SECRET",
            "jig cli tests: a fixed, public secret",
        )
        .env("JIG_NONINTERACTIVE", "1")
        .env("RUST_BACKTRACE", "0");
    cmd
}

/// A member who posts in-process, through its own MLS session, the way
/// `jig` does: a fresh `jig send` per message replays the channel's history
/// first, which makes a burst of them take minutes.
struct Member {
    id: Identity,
    session: Session,
    _home: tempfile::TempDir,
}

impl Member {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let (id, keys) = test_identity_with_dir();
        let session = Session::open(home.path(), load_identity(&keys, &id.did_string())).unwrap();
        Self {
            id,
            session,
            _home: home,
        }
    }

    fn hlc(&self) -> HlcTimestamp {
        HlcTimestamp::now_wall(self.id.did().clone())
    }
}

async fn post(server: &TestJigServer, path: &str, block: &BuiltBlock) {
    let resp = jig_client::tls::http_client()
        .post(format!("{}{path}", server.http_url()))
        .header("jig-capabilities", "tiers")
        .json(&json!({
            "bundle_b64": STANDARD.encode(block.canonical_bytes()),
            "sig_b64": STANDARD.encode(&block.sender_sig),
        }))
        .send()
        .await
        .expect("POST");
    let status = resp.status();
    assert!(
        status.is_success(),
        "{path}: {status} {}",
        resp.text().await.unwrap_or_default()
    );
}

/// `owner` adds `did` to `slug`: an MLS commit, posted as a member-add.
async fn add(server: &TestJigServer, owner: &Member, slug: &str, did: &str) {
    let url = format!("{}/api/v1/mls/key-packages/{did}", server.http_url());
    let proof = ReadProof::sign(
        &owner.id,
        &server.server_did_string,
        "GET",
        signable_path(&url),
    );
    let mut req = jig_client::tls::http_client().get(&url);
    for (name, value) in proof.headers() {
        req = req.header(name, value);
    }
    let body: Value = req.send().await.unwrap().json().await.unwrap();
    let kp = STANDARD
        .decode(body["key_package_b64"].as_str().expect("a key package"))
        .unwrap();
    let base = server.http_url();
    let c = owner.session.prepare_add(&base, slug, &kp, did).unwrap();
    let mut meta = json!({
        "channel": slug,
        "member_did": did,
        "mls_commit": STANDARD.encode(&c.commit),
        "mls_epoch": c.epoch,
    });
    if let Some(w) = &c.welcome {
        meta["mls_welcome"] = STANDARD.encode(w).into();
    }
    if let Some(i) = &c.group_info {
        meta["mls_group_info"] = STANDARD.encode(i).into();
    }
    let block = build_with_metadata(&owner.id, BlockKind::MemberAdd, owner.hlc(), meta);
    post(server, "/api/v1/blocks", &block).await;
    owner.session.confirm(&base, slug).unwrap();
}

async fn say(server: &TestJigServer, m: &Member, slug: &str, text: &str) {
    let (msg, epoch) = m.session.encrypt(&server.http_url(), slug, text).unwrap();
    let block = build_sealed_text(&m.id, slug, &msg, epoch, m.hlc());
    post(server, "/api/v1/blocks", &block).await;
}

/// How [`proxy`] stands in for a server.
#[derive(Clone, Copy, PartialEq)]
enum Serves {
    /// Passes everything through: a server that pages forward.
    Forward,
    /// Drops `after=` and the `history_after` advertisement: a server from
    /// before `after`.
    Old,
    /// Drops `after=` but keeps the advertisement: it says it pages forward
    /// and sends the newest page instead.
    Lying,
    /// Pages forward, but leaves a block out of the middle of the first
    /// forward page: a hole the device must not keep.
    Skipping,
    /// As [`Serves::Lying`], with no sequencer records in any history page:
    /// the device's head has none, so no chain says the page is later.
    LyingWithoutRecords,
    /// Pages forward honestly, with no sequencer records in any history
    /// page: history from before records, ordered by its authors' clocks.
    WithoutRecords,
    /// Serves no records until the device has read once, as a server did
    /// before records, so the device's head has none. Then it pages forward
    /// with records but leaves out the first block after the head, and,
    /// asked what comes before the page, names the head: consistent on both
    /// sides, so only the head's own record can show the gap.
    SkippingConsistently,
    /// As [`Serves::Old`], and leaves a block out of the middle of the
    /// first page back: a hole there is nothing to refill from.
    SkippingBack,
}

/// What a [`proxy`] counts and carries between its connections.
#[derive(Default)]
struct Shared {
    /// History requests paging forward (`after` without `before`).
    forward_pages: AtomicUsize,
    /// For [`Serves::SkippingConsistently`]: serve no records yet.
    hide_records: std::sync::atomic::AtomicBool,
    /// For [`Serves::SkippingConsistently`]: the block left out, once it is.
    skipped: std::sync::Mutex<Option<String>>,
    /// For [`Serves::SkippingConsistently`]: whether the block before the
    /// page has been asked for, and the head named instead.
    covered: std::sync::atomic::AtomicBool,
}

/// A proxy in front of `server`, serving as `serves` says, that counts the
/// requests paging history forward (`after` without `before`). Read proofs
/// sign the path, not the query, so dropping a parameter breaks nothing
/// else.
///
/// It works on the bytes: each request head is read and its target
/// rewritten, responses are copied back (with the advertisement renamed,
/// keeping its length, for [`Serves::Old`]), and a WebSocket upgrade (the
/// client's handshake) is passed through untouched from then on.
async fn proxy(server: &TestJigServer, serves: Serves) -> (String, Arc<Shared>) {
    let upstream = server.http_url().trim_start_matches("http://").to_string();
    let shared = Arc::new(Shared::default());
    shared
        .hide_records
        .store(serves == Serves::SkippingConsistently, Ordering::SeqCst);
    let counted = shared.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let (upstream, counted) = (upstream.clone(), counted.clone());
            tokio::spawn(async move {
                let _ = relay(client, &upstream, serves, &counted).await;
            });
        }
    });
    (url, shared)
}

/// One client connection through [`proxy`].
async fn relay(
    client: tokio::net::TcpStream,
    upstream: &str,
    serves: Serves,
    shared: &Shared,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let up = tokio::net::TcpStream::connect(upstream).await?;
    let (mut from_client, to_client) = client.into_split();
    let (mut from_up, mut to_up) = up.into_split();
    let to_client = Arc::new(tokio::sync::Mutex::new(to_client));
    let responses = to_client.clone();
    tokio::spawn(async move {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = from_up.read(&mut chunk).await?;
            if n == 0 {
                return Ok::<_, std::io::Error>(());
            }
            let mut out = chunk[..n].to_vec();
            if matches!(serves, Serves::Old | Serves::SkippingBack) {
                const FROM: &[u8] = b"\"history_after\":true";
                const TO: &[u8] = b"\"history_gone_\":true";
                while let Some(at) = out.windows(FROM.len()).position(|w| w == FROM) {
                    out[at..at + FROM.len()].copy_from_slice(TO);
                }
            }
            responses.lock().await.write_all(&out).await?;
        }
    });
    let ignore_after = matches!(
        serves,
        Serves::Old | Serves::Lying | Serves::LyingWithoutRecords | Serves::SkippingBack
    );
    let mut skipped = false;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let n = from_client.read(&mut chunk).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let lower = head.to_ascii_lowercase();
        let body_len = lower
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while buf.len() < head_end + body_len {
            let n = from_client.read(&mut chunk).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let (line, rest) = head.split_once("\r\n").unwrap_or((&head, ""));
        let mut parts = line.splitn(3, ' ');
        let (method, target, version) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let params: Vec<&str> = query.split('&').filter(|p| !p.is_empty()).collect();
        let after = params.iter().any(|p| p.starts_with("after="));
        let before = params.iter().any(|p| p.starts_with("before="));
        if after && !before {
            shared.forward_pages.fetch_add(1, Ordering::SeqCst);
        }
        let kept: Vec<&str> = params
            .into_iter()
            .filter(|p| !(ignore_after && p.starts_with("after=")))
            .collect();
        let mut target = if kept.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{}", kept.join("&"))
        };
        if serves == Serves::SkippingConsistently && path.ends_with("/blocks") {
            let hide = shared.hide_records.load(Ordering::SeqCst);
            let first_forward = after && !before && shared.skipped.lock().unwrap().is_none();
            if hide || first_forward {
                let request = format!("{method} {target} {version}\r\nconnection: close\r\n{rest}");
                let page = rewrite(
                    upstream,
                    request.as_bytes(),
                    &buf[head_end..head_end + body_len],
                    |page| {
                        if hide {
                            return drop_records(page);
                        }
                        // The page after the head, without its first block.
                        if page.len() < 2 {
                            return false;
                        }
                        let left_out = page.remove(0);
                        *shared.skipped.lock().unwrap() = left_out["delivery_cid"]
                            .as_str()
                            .map(|c| c.trim_start_matches("delivery:").to_string());
                        true
                    },
                )
                .await?;
                to_client.lock().await.write_all(&page.0).await?;
                buf.drain(..head_end + body_len);
                continue;
            }
            // Asked what comes before the page: answer as if the left-out
            // block were not there, by asking what comes before it.
            let left_out = shared.skipped.lock().unwrap().clone();
            if let Some(left_out) = left_out
                && before
                && !shared.covered.swap(true, Ordering::SeqCst)
            {
                let query: Vec<String> = query
                    .split('&')
                    .filter(|p| !p.is_empty())
                    .map(|p| {
                        if p.starts_with("before=") {
                            format!("before={left_out}")
                        } else {
                            p.to_string()
                        }
                    })
                    .collect();
                target = format!("{path}?{}", query.join("&"));
            }
        }
        let edit: Option<fn(&mut Vec<Value>) -> bool> = match serves {
            Serves::Skipping if after && !before && !skipped => Some(skip_one),
            Serves::SkippingBack if before && !skipped => Some(skip_one),
            Serves::LyingWithoutRecords | Serves::WithoutRecords if path.ends_with("/blocks") => {
                Some(drop_records)
            }
            _ => None,
        };
        if let Some(edit) = edit {
            // Asked on a connection of its own, so the answer can be changed
            // before the client sees it.
            let request = format!("{method} {target} {version}\r\nconnection: close\r\n{rest}");
            let page = rewrite(
                upstream,
                request.as_bytes(),
                &buf[head_end..head_end + body_len],
                edit,
            )
            .await?;
            skipped |= matches!(serves, Serves::Skipping | Serves::SkippingBack) && page.1;
            to_client.lock().await.write_all(&page.0).await?;
            buf.drain(..head_end + body_len);
            continue;
        }
        to_up
            .write_all(format!("{method} {target} {version}\r\n{rest}").as_bytes())
            .await?;
        to_up.write_all(&buf[head_end..head_end + body_len]).await?;
        buf.drain(..head_end + body_len);
        if lower.contains("upgrade: websocket") {
            to_up.write_all(&buf).await?;
            tokio::io::copy(&mut from_client, &mut to_up).await?;
            return Ok(());
        }
    }
}

/// Leaves the middle entry out of a page of three or more, and says
/// whether it did: the page a server that skips a block would send.
fn skip_one(page: &mut Vec<Value>) -> bool {
    if page.len() < 3 {
        return false;
    }
    page.remove(page.len() / 2);
    true
}

/// Takes every entry's sequencer record out of a page.
#[allow(clippy::ptr_arg)] // the same edit type as `skip_one`, which removes
fn drop_records(page: &mut Vec<Value>) -> bool {
    for entry in page.iter_mut() {
        if let Some(entry) = entry.as_object_mut() {
            entry.remove("ingest");
        }
    }
    true
}

/// Sends `request` (a head with `connection: close`) and `body` upstream,
/// and returns the answer with `edit` applied to its JSON array, and whether
/// `edit` changed it.
async fn rewrite(
    upstream: &str,
    request: &[u8],
    body: &[u8],
    edit: impl FnOnce(&mut Vec<Value>) -> bool,
) -> std::io::Result<(Vec<u8>, bool)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut up = tokio::net::TcpStream::connect(upstream).await?;
    up.write_all(request).await?;
    up.write_all(body).await?;
    let mut answer = Vec::new();
    up.read_to_end(&mut answer).await?;
    let Some(split) = answer.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok((answer, false));
    };
    let head = String::from_utf8_lossy(&answer[..split]).into_owned();
    let Ok(Value::Array(mut page)) = serde_json::from_slice::<Value>(&answer[split + 4..]) else {
        return Ok((answer, false));
    };
    if !edit(&mut page) {
        return Ok((answer, false));
    }
    let body = serde_json::to_vec(&page).unwrap();
    let head: Vec<String> = head
        .split("\r\n")
        .map(|l| {
            if l.to_ascii_lowercase().starts_with("content-length:") {
                format!("content-length: {}", body.len())
            } else {
                l.to_string()
            }
        })
        .collect();
    let mut out = format!("{}\r\n\r\n", head.join("\r\n")).into_bytes();
    out.extend_from_slice(&body);
    Ok((out, true))
}

/// `jig read` as the device, and its output.
fn read(home: &Path, limit: usize) -> String {
    read_with_warnings(home, limit).0
}

/// [`read`], with what `jig read` printed to stderr.
fn read_with_warnings(home: &Path, limit: usize) -> (String, String) {
    let out = jig(home)
        .args(["read", "#sec", "--limit", &limit.to_string()])
        .output()
        .unwrap();
    assert!(out.status.success(), "jig read: {out:?}");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_away_for_more_than_a_page_reads_every_message() {
    let forward_pages = away_and_back(Serves::Forward).await;
    assert!(
        forward_pages > 0,
        "the catch-up must page forward from the head on a server that can"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn on_a_server_without_after_the_device_pages_back_and_reads_every_message() {
    let forward_pages = away_and_back(Serves::Old).await;
    assert_eq!(
        forward_pages, 0,
        "a server that does not advertise `after` must be paged back, never forward"
    );
}

/// The advertisement is unsigned: a server that makes it and then sends the
/// newest page breaks the chain on the first page, and the device pages back
/// instead, missing nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_advertises_after_but_ignores_it_costs_time_not_messages() {
    let forward_pages = away_and_back(Serves::Lying).await;
    assert_eq!(
        forward_pages, 1,
        "one forward page, refused for breaking the chain, then back"
    );
}

/// A server that advertises `after`, ignores it, and serves no records: the
/// device's head has no record, so there is no chain to show the page is
/// later than the head. The device asks for the block before the page's
/// first, finds it is not its head, and reads back instead.
#[tokio::test(flavor = "multi_thread")]
async fn without_records_a_page_that_does_not_follow_the_head_is_refused() {
    let forward_pages = away_and_back(Serves::LyingWithoutRecords).await;
    assert_eq!(
        forward_pages, 1,
        "one forward page, refused for not following the head, then back"
    );
}

/// A device whose head has no record of its own (saved before records, or
/// by an older build), on a server that holds records and lies the same way
/// on both sides: its page after the head leaves out the first block, and
/// asked what comes before that page, it names the head. The position
/// checks out; the head's record, which the server sends with it, does not
/// lead to the page's first, so the device refuses the page and reads back.
#[tokio::test(flavor = "multi_thread")]
async fn a_consistent_skip_after_a_head_without_a_record_is_refused() {
    let forward_pages = away_and_back(Serves::SkippingConsistently).await;
    assert_eq!(
        forward_pages, 1,
        "one forward page, refused at the head's own record, then back"
    );
}

/// History with no records is ordered by its authors' clocks, so a message
/// can come after the commits that left its epoch, and a page at a time
/// could seal it for good. The device asks for one page, finds no record
/// to page by, and reads the rest back as one replay.
#[tokio::test(flavor = "multi_thread")]
async fn history_without_records_is_read_back_not_paged_forward() {
    let forward_pages = away_and_back(Serves::WithoutRecords).await;
    assert_eq!(
        forward_pages, 1,
        "one forward page, set aside for having no records, then back"
    );
}

/// A server that pages forward but leaves a block out of a page would leave
/// a hole in the device's history. The page's records skip one, so the
/// device refuses the page, reads back from its head instead, and misses
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_forward_page_that_skips_a_block_is_refused_and_the_block_is_still_read() {
    let forward_pages = away_and_back(Serves::Skipping).await;
    assert_eq!(
        forward_pages, 1,
        "one forward page, refused for its gap, then back"
    );
}

/// A server that pages back but leaves a block out of a page leaves a hole
/// with nothing to refill it from. The device holds the blocks after its
/// head to the chain from it, whichever way they were read, and says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_back_that_skips_a_block_is_named_as_a_hole() {
    let (_, _, warnings) = away(Serves::SkippingBack).await;
    assert!(
        warnings.contains("is not whole") && warnings.contains("are missing"),
        "the hole must be named; stderr:\n{warnings}"
    );
}

/// The device joins, reads, is away for [`AWAY`] messages, and reads again:
/// every message must show, and none fail to decrypt. Returns how many
/// history requests paged forward.
async fn away_and_back(serves: Serves) -> usize {
    let (forward_pages, shown, warnings) = away(serves).await;
    let missing: Vec<String> = (0..AWAY)
        .map(|i| format!("away-{i:04}"))
        .filter(|m| !shown.contains(m.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "{} of {AWAY} messages unreadable, from {:?}; output:\n{}",
        missing.len(),
        missing.first(),
        shown.lines().take(5).collect::<Vec<_>>().join("\n")
    );
    assert!(!shown.contains("cannot decrypt"), "{shown}");
    assert!(!warnings.contains("is not whole"), "{warnings}");
    forward_pages
}

/// The device joins, reads, and is away for [`AWAY`] messages, then reads
/// again. Returns how many history requests paged forward, and what the
/// second read printed to stdout and stderr.
async fn away(serves: Serves) -> (usize, String, String) {
    let server = TestJigServer::start().await.expect("start");
    let (url, shared) = proxy(&server, serves).await;
    let owner = Member::new();

    let device = tempfile::tempdir().unwrap();
    let out = jig(device.path()).args(["init", "me"]).output().unwrap();
    assert!(out.status.success(), "jig init: {out:?}");
    let out = jig(device.path())
        .args(["server", "set", &url])
        .output()
        .unwrap();
    assert!(out.status.success(), "jig server set: {out:?}");
    let cfg: toml::Table = toml::from_str(
        &std::fs::read_to_string(device.path().join(".jig").join("cli.toml")).unwrap(),
    )
    .unwrap();
    let did = cfg["user"]["did"].as_str().unwrap().to_string();

    let created = owner
        .session
        .create_group(&server.http_url(), "#sec")
        .unwrap();
    let create = build_with_metadata(
        &owner.id,
        BlockKind::ChannelCreate,
        owner.hlc(),
        json!({"slug": "#sec", "suite": "mls", "visibility": "open",
               "sequencer": server.server_did_string,
               "mls_group_info": STANDARD.encode(&created.group_info),
               "mls_ratchet_tree": STANDARD.encode(&created.ratchet_tree)}),
    );
    post(&server, "/api/v1/channels", &create).await;
    add(&server, &owner, "#sec", &did).await;
    say(&server, &owner, "#sec", "before").await;

    // The device joins and reads what there is.
    assert!(read(device.path(), 10).contains("before"));
    shared.hide_records.store(false, Ordering::SeqCst);

    // It is away while the owner says more than a page's worth, with no
    // commit among it: nothing makes it page back to its epoch.
    for i in 0..AWAY {
        say(&server, &owner, "#sec", &format!("away-{i:04}")).await;
    }

    // Back: the next read catches up, and scrolling back shows every message.
    let (shown, warnings) = read_with_warnings(device.path(), AWAY + 10);
    (shared.forward_pages.load(Ordering::SeqCst), shown, warnings)
}

/// #431: added to a channel after messages were sent in it, the device's
/// first read shows those as sent before it joined, not as failures to
/// decrypt, and what was sent after as text. In epoch order those messages
/// come before the welcome that adds the device; `jig read` syncs through
/// the welcome before it shows anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_joiner_reads_what_came_before_as_sent_before_it_joined() {
    let server = TestJigServer::start().await.expect("start");
    let owner = Member::new();
    let device = tempfile::tempdir().unwrap();
    let out = jig(device.path()).args(["init", "me"]).output().unwrap();
    assert!(out.status.success(), "jig init: {out:?}");
    let out = jig(device.path())
        .args(["server", "set", &server.http_url()])
        .output()
        .unwrap();
    assert!(out.status.success(), "jig server set: {out:?}");
    let cfg: toml::Table = toml::from_str(
        &std::fs::read_to_string(device.path().join(".jig").join("cli.toml")).unwrap(),
    )
    .unwrap();
    let did = cfg["user"]["did"].as_str().unwrap().to_string();

    let created = owner
        .session
        .create_group(&server.http_url(), "#sec")
        .unwrap();
    let create = build_with_metadata(
        &owner.id,
        BlockKind::ChannelCreate,
        owner.hlc(),
        json!({"slug": "#sec", "suite": "mls", "visibility": "open",
               "sequencer": server.server_did_string,
               "mls_group_info": STANDARD.encode(&created.group_info),
               "mls_ratchet_tree": STANDARD.encode(&created.ratchet_tree)}),
    );
    post(&server, "/api/v1/channels", &create).await;
    say(&server, &owner, "#sec", "early-one").await;
    say(&server, &owner, "#sec", "early-two").await;
    add(&server, &owner, "#sec", &did).await;
    say(&server, &owner, "#sec", "after-join").await;

    for pass in ["first read", "second read"] {
        let shown = read(device.path(), 20);
        assert!(shown.contains("after-join"), "{pass}:\n{shown}");
        assert_eq!(
            shown.matches("sent before you joined").count(),
            2,
            "{pass}:\n{shown}"
        );
        assert!(!shown.contains("cannot decrypt"), "{pass}:\n{shown}");
        assert!(!shown.contains("early-"), "{pass}:\n{shown}");
    }
}

/// `jig` as the device at `home`, which must succeed; its stdout.
fn ok(home: &Path, args: &[&str]) -> String {
    let out = jig(home).args(args).output().unwrap();
    assert!(out.status.success(), "jig {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A device set up against `url`: initialised, pointed at the server (which
/// publishes its key packages), and its DID.
fn device(url: &str, name: &str) -> (tempfile::TempDir, String) {
    let home = tempfile::tempdir().unwrap();
    ok(home.path(), &["init", name]);
    ok(home.path(), &["server", "set", url]);
    let cfg: toml::Table = toml::from_str(
        &std::fs::read_to_string(home.path().join(".jig").join("cli.toml")).unwrap(),
    )
    .unwrap();
    let did = cfg["user"]["did"].as_str().unwrap().to_string();
    (home, did)
}

/// #432: an encrypted channel made, joined and read through `jig` alone,
/// with each device's group filed under the channel's id. The creator's
/// group starts before the channel has an id and is filed under it once the
/// server takes the create; creating it again finds it.
#[tokio::test(flavor = "multi_thread")]
async fn an_encrypted_channel_is_created_added_to_and_read_through_jig() {
    let server = TestJigServer::start().await.expect("start");
    let url = server.http_url();
    let (alice, _) = device(&url, "alice");
    let (bob, bob_did) = device(&url, "bob");

    ok(alice.path(), &["channel", "create", "#sec"]);
    ok(alice.path(), &["channel", "add", "#sec", &bob_did]);
    ok(alice.path(), &["send", "--channel", "#sec", "from alice"]);
    let shown = read(bob.path(), 20);
    assert!(shown.contains("from alice"), "{shown}");
    ok(bob.path(), &["send", "--channel", "#sec", "from bob"]);
    let shown = read(alice.path(), 20);
    assert!(
        shown.contains("from alice") && shown.contains("from bob"),
        "{shown}"
    );
    assert!(!shown.contains("cannot decrypt"), "{shown}");

    let again = ok(alice.path(), &["channel", "create", "#sec", "--exist-ok"]);
    assert!(again.contains("already exists"), "{again}");
}

/// What [`losing_proxy`] does with the next channel-create it sees.
#[derive(Clone, Copy, PartialEq)]
enum Lose {
    /// Passes it to the server and drops the answer: the server took it.
    Answer,
    /// Drops it before the server sees it: the server never took it.
    Create,
}

/// What a [`losing_proxy`] is set to.
#[derive(Default)]
struct Losing {
    /// What to do with the next channel-create; passed through once used.
    next: std::sync::Mutex<Option<Lose>>,
    /// Set once a create is lost: every connection is refused, so nothing
    /// tells the device how its create went, until the test clears it.
    gone: std::sync::atomic::AtomicBool,
}

/// A proxy in front of `server` that loses one channel-create as
/// [`Losing::next`] says, and then refuses every connection while
/// [`Losing::gone`] is set: a create whose answer never came, as a device
/// sees one over a link that dropped. Everything else passes through, one
/// request per connection; a WebSocket upgrade is relayed both ways.
async fn losing_proxy(server: &TestJigServer) -> (String, Arc<Losing>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let upstream = server.http_url().trim_start_matches("http://").to_string();
    let losing = Arc::new(Losing::default());
    let state = losing.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let (upstream, state) = (upstream.clone(), state.clone());
            tokio::spawn(async move {
                if state.gone.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let mut buf = Vec::new();
                let mut chunk = [0u8; 16 * 1024];
                let head_end = loop {
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    let n = client.read(&mut chunk).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let lower = head.to_ascii_lowercase();
                let body_len = lower
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while buf.len() < head_end + body_len {
                    let n = client.read(&mut chunk).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let mut up = tokio::net::TcpStream::connect(&upstream).await?;
                if lower.contains("upgrade: websocket") {
                    up.write_all(&buf).await?;
                    tokio::io::copy_bidirectional(&mut client, &mut up).await?;
                    return Ok(());
                }
                let line = head.lines().next().unwrap_or_default();
                let create = line.starts_with("POST /api/v1/channels ");
                let lose = if create {
                    state.next.lock().unwrap().take()
                } else {
                    None
                };
                // One request per connection, so each is seen here.
                let rest: String = head
                    .split("\r\n")
                    .skip(1)
                    .filter(|l| !l.to_ascii_lowercase().starts_with("connection:"))
                    .collect::<Vec<_>>()
                    .join("\r\n");
                let request = [
                    format!("{line}\r\nconnection: close\r\n{rest}").as_bytes(),
                    &buf[head_end..],
                ]
                .concat();
                if lose == Some(Lose::Create) {
                    state.gone.store(true, Ordering::SeqCst);
                    return Ok(());
                }
                up.write_all(&request).await?;
                let mut answer = Vec::new();
                up.read_to_end(&mut answer).await?;
                if lose == Some(Lose::Answer) {
                    state.gone.store(true, Ordering::SeqCst);
                    return Ok(());
                }
                client.write_all(&answer).await?;
                Ok::<_, std::io::Error>(())
            });
        }
    });
    (url, losing)
}

/// `jig` with `args`, expected to fail: what it printed, out and err.
fn fails(home: &Path, args: &[&str]) -> (String, String) {
    let out = jig(home).args(args).output().unwrap();
    assert!(!out.status.success(), "jig {args:?} succeeded: {out:?}");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A second device under the same identity: `home` copied as it stands,
/// then pointed at `url` directly.
fn same_identity(home: &Path, url: &str) -> tempfile::TempDir {
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), &target).unwrap();
            }
        }
    }
    let other = tempfile::tempdir().unwrap();
    copy(home, other.path());
    ok(other.path(), &["server", "set", url]);
    other
}

/// #455: a create whose answer was lost, that the server took. The device
/// kept its group, and creating again finds the channel was created with
/// that group and files it under the channel's id.
#[tokio::test(flavor = "multi_thread")]
async fn a_create_retry_adopts_the_group_the_channel_was_created_with() {
    let server = TestJigServer::start().await.expect("start");
    let (url, losing) = losing_proxy(&server).await;
    let (alice, _) = device(&url, "alice");

    *losing.next.lock().unwrap() = Some(Lose::Answer);
    fails(alice.path(), &["channel", "create", "#x"]);
    losing.gone.store(false, Ordering::SeqCst);

    let again = ok(alice.path(), &["channel", "create", "#x", "--exist-ok"]);
    assert!(again.contains("already exists"), "{again}");
    ok(alice.path(), &["send", "--channel", "#x", "kept"]);
}

/// #455: a create whose answer was lost, that the server never took, while
/// another device under the same identity created the slug with its own
/// group. Creating again does not take this device's group for that
/// channel: it says the channel exists and how to join it.
#[tokio::test(flavor = "multi_thread")]
async fn a_create_retry_does_not_adopt_another_devices_channel() {
    let server = TestJigServer::start().await.expect("start");
    let (url, losing) = losing_proxy(&server).await;
    let (alice, _) = device(&url, "alice");
    let laptop = same_identity(alice.path(), &server.http_url());

    *losing.next.lock().unwrap() = Some(Lose::Create);
    fails(alice.path(), &["channel", "create", "#x"]);
    ok(laptop.path(), &["channel", "create", "#x"]);
    losing.gone.store(false, Ordering::SeqCst);

    let (_, said) = fails(alice.path(), &["channel", "create", "#x"]);
    assert!(said.contains("#x already exists"), "{said}");
    assert!(said.contains("jig channel join #x"), "{said}");
    assert!(!said.contains("MLS"), "{said}");
    let (_, said) = fails(alice.path(), &["send", "--channel", "#x", "lost"]);
    assert!(said.contains("no MLS group"), "{said}");
}

/// The same, where the other device created the slug unencrypted: its
/// creation block names no group, so the pending one is discarded rather
/// than failing every retry.
#[tokio::test(flavor = "multi_thread")]
async fn a_create_retry_does_not_adopt_another_devices_public_channel() {
    let server = TestJigServer::start().await.expect("start");
    let (url, losing) = losing_proxy(&server).await;
    let (alice, _) = device(&url, "alice");
    let laptop = same_identity(alice.path(), &server.http_url());

    *losing.next.lock().unwrap() = Some(Lose::Create);
    fails(alice.path(), &["channel", "create", "#x"]);
    ok(
        laptop.path(),
        &["channel", "create", "#x", "--tier", "public", "--yes"],
    );
    losing.gone.store(false, Ordering::SeqCst);

    let (_, said) = fails(alice.path(), &["channel", "create", "#x"]);
    assert!(said.contains("#x already exists"), "{said}");
    assert!(!said.contains("MLS"), "{said}");
    let out = ok(alice.path(), &["channel", "create", "#x", "--exist-ok"]);
    assert!(out.contains("channel already exists: #x"), "{out}");
}
