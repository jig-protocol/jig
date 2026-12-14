//! What this process trusts for a server: the DID this device pinned for it,
//! and the TLS certificate that DID vouches for ([`jig_client::tls`]).
//!
//! The first connection to an `https://` server in a process probes it once:
//! the DID it names must be the pinned one (or is pinned, on first contact),
//! and its certificate must be one that DID vouches for, or one a CA issued.
//! Every later REST and WSS connection in the process gets a config that
//! accepts that certificate and nothing else. A certificate the server rotated
//! is picked up by the next process, as long as the same DID vouches for it.
//!
//! Plaintext REST is refused, except to this machine (D11 item 10): nothing
//! ties a plaintext response to the pinned server, and any response may say
//! what a channel's suite is.
//!
//! A contradiction the server signs is kept as an evidence bundle
//! ([`jig_client::evidence`]). One whose bundle carries a proof that holds
//! makes the refusal sticky: every later connection to the server, REST or
//! WebSocket, stops in [`server_tls`] until `jig trust accept` (D11 item 9).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use jig_client::pins::Pins;
use jig_client::secure::server_key;
use jig_client::tls::{TlsError, probe};

type Config = Option<Arc<jig_client::tls::TlsConfig>>;

static PROBED: Mutex<Option<HashMap<String, Config>>> = Mutex::new(None);

/// The TLS config for connections to `server`: `None` over plaintext, which
/// has nothing to bind.
pub async fn server_tls(server: &str) -> Result<Config> {
    refuse_if_sticky(&Pins::load(&Pins::default_path())?, server)?;
    let key = server_key(server);
    if let Some(config) = PROBED
        .lock()
        .expect("probe cache lock")
        .get_or_insert_with(HashMap::new)
        .get(&key)
    {
        return Ok(config.clone());
    }
    let plaintext = !jig_client::tls::http_base(server)?.starts_with("https://");
    let config = if plaintext {
        refuse_remote_plaintext(server)?;
        hint_if_tls(server).await?;
        None
    } else {
        let mut pins = Pins::load(&Pins::default_path())?;
        let expected = pins.offer(server).pinned_server_did;
        let probed = match probe(server, expected.as_deref()).await {
            Ok(probed) => probed,
            Err(e) => {
                return Err(
                    link_fork_in(&Pins::default_path(), server, &e)?.unwrap_or(refusal(server, e))
                );
            }
        };
        match (&probed.server_did, &probed.moved_from) {
            (Some(did), Some(from)) => {
                // Every link it serves, not only the hops this pin follows: a
                // link before the pin can still fork one the pin followed.
                if let Some(refused) =
                    links_fork_in(&Pins::default_path(), server, &probed.key_links)?
                {
                    return Err(refused);
                }
                pins.move_server(server, from, did, &probed.followed)?;
                // The DIDs are left out: `jig trust show` prints the pin.
                eprintln!(
                    "note: {server} moved to a new key, and both keys signed the move \
                     (JEP-0012); this device's pin follows it. `jig trust show` shows it."
                );
            }
            (Some(did), _) => pins.check_server_did(server, did)?,
            _ => {}
        }
        // The chain it serves to that DID: the DIDs its channels' earlier
        // records are checked against (`check_channel_chain`).
        if probed.server_did.is_some() {
            pins.keep_links(server, &probed.key_links)?;
        }
        probed.config
    };
    PROBED
        .lock()
        .expect("probe cache lock")
        .get_or_insert_with(HashMap::new)
        .insert(key, config.clone());
    Ok(config)
}

/// A REST client for `server` that trusts what [`server_tls`] decided.
pub async fn http(server: &str, timeout: std::time::Duration) -> Result<reqwest::Client> {
    let mut builder = jig_client::tls::http_client_builder().timeout(timeout);
    if let Some(config) = server_tls(server).await? {
        builder = builder.use_preconfigured_tls(config.as_ref().clone());
    }
    builder.build().context("building HTTP client")
}

/// `jig trust evidence list`.
pub fn evidence_list() -> Result<()> {
    let store = jig_client::evidence::EvidenceStore::new(&evidence_dir(&Pins::default_path()));
    let bundles = store.list()?;
    if bundles.is_empty() {
        println!("No evidence kept.");
    }
    for (id, bundle) in bundles {
        println!("{id}\t{}\t{}", status_of(&bundle), bundle.reason);
    }
    Ok(())
}

/// `jig trust evidence show <id>`.
pub fn evidence_show(id: &str) -> Result<()> {
    let store = jig_client::evidence::EvidenceStore::new(&evidence_dir(&Pins::default_path()));
    print!("{}", describe(&store.get(id)?));
    Ok(())
}

/// `jig trust evidence export <id> [--out <file>]`.
pub fn evidence_export(id: &str, out: Option<&std::path::Path>) -> Result<()> {
    let store = jig_client::evidence::EvidenceStore::new(&evidence_dir(&Pins::default_path()));
    let json = serde_json::to_string_pretty(&store.get(id)?)?;
    match out {
        Some(path) => std::fs::write(path, json + "\n")
            .with_context(|| format!("writing {}", path.display()))?,
        None => println!("{json}"),
    }
    Ok(())
}

/// `jig trust evidence import <file>`: check and show, nothing else. Someone
/// else's evidence never refuses a server here (design D11 item 9, rule 4),
/// or one shared report could turn every client against it.
pub fn evidence_import(file: &std::path::Path) -> Result<()> {
    let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let bundle: jig_client::evidence::Bundle = serde_json::from_slice(&bytes)
        .with_context(|| format!("{} is not a bundle", file.display()))?;
    print!("{}", describe(&bundle));
    println!("Imported evidence is only shown: nothing was refused or pinned.");
    Ok(())
}

/// `jig trust accept <server>`.
pub fn accept_server(server: &str) -> Result<()> {
    match Pins::load(&Pins::default_path())?.accept_server(server)? {
        Some(lifted) => println!(
            "{server} is no longer refused (it was for: {}; evidence {} is kept). It is still \
             held to what this device pinned.",
            lifted.reason, lifted.bundle
        ),
        None => println!("{server} was not refused."),
    }
    Ok(())
}

/// `jig trust accept-channel <channel>`.
pub fn accept_channel(channel: &str) -> Result<()> {
    match Pins::load(&Pins::default_path())?.accept_channel(channel)? {
        Some(lifted) => println!(
            "channel {channel} is read again (it was stopped for: {}; evidence {} is kept).",
            lifted.reason, lifted.bundle
        ),
        None => println!("channel {channel} was not stopped."),
    }
    Ok(())
}

/// Refuse the channel `channel_id` if its owner signed a fork of its history
/// this device has not accepted, whichever server serves it.
pub fn refuse_if_stopped(pins: &Pins, channel_id: &str) -> Result<()> {
    if let Some(stop) = pins.channel_stop(channel_id) {
        anyhow::bail!(
            "refusing channel {channel_id}: its owner {} signed a fork of its history ({}). \
             The evidence is `jig trust evidence show {}`. Its history is refused from every \
             server until you run `jig trust accept-channel {channel_id}`",
            stop.owner_did,
            stop.reason,
            stop.bundle
        );
    }
    Ok(())
}

fn status_of(bundle: &jig_client::evidence::Bundle) -> &'static str {
    match jig_client::evidence::verify(bundle) {
        Ok(checked) if checked.proven.is_some() => "proven",
        Ok(_) => "unproven",
        Err(_) => "INVALID",
    }
}

/// A bundle for a person: what it claims, and what checking it found.
fn describe(bundle: &jig_client::evidence::Bundle) -> String {
    let check = match jig_client::evidence::verify(bundle) {
        Ok(checked) => match checked.proven {
            Some(what) => format!("proven from what the server signed: {what}"),
            None => "unproven: it records what this client saw, but nothing in it proves \
                     the server signed a contradiction"
                .to_string(),
        },
        Err(e) => format!("INVALID: {e}"),
    };
    let who = match &bundle.channel_id {
        Some(channel) => format!(
            "channel:  {channel}\nowner:    {} (signed the records)\ncarrier:  {} (carried \
             them; not refused for it)",
            bundle.server_did, bundle.server
        ),
        None => format!("server:   {} ({})", bundle.server, bundle.server_did),
    };
    format!(
        "{who}\ncode:     {} (class {})\nreason:   {}\nseen at:  {} ms (the observer's clock, \
         unsigned)\nitems:    {} frame(s){}\ncheck:    {check}\n",
        bundle.code,
        bundle.class,
        bundle.reason,
        bundle.observed_at_ms,
        bundle.items.len(),
        if bundle.welcome.is_some() {
            ", and the connection's welcome"
        } else {
            ""
        },
    )
}

/// Refuse `server` if it signed a contradiction this device has not accepted.
pub fn refuse_if_sticky(pins: &Pins, server: &str) -> Result<()> {
    if let Some(refused) = pins.refusal(server) {
        anyhow::bail!(
            "refusing {server}: it signed a contradiction ({}). The evidence is \
             `jig trust evidence show {}`. Every connection to it is refused until you run \
             `jig trust accept {server}`; if the server is honest and this is a bug, that \
             bundle is what to report",
            refused.reason,
            refused.bundle
        );
    }
    Ok(())
}

/// The hook a connection to `server` calls when it contradicts itself: keep
/// the evidence and, when it proves the contradiction, refuse the server.
pub fn evidence_hook(server: &str) -> jig_client::connection::ContradictionHook {
    let server = server.to_string();
    Arc::new(move |c: &jig_client::connection::Contradiction| {
        if let Err(e) = keep_evidence_in(&Pins::default_path(), &server, c) {
            eprintln!("warning: could not keep the evidence of {server}'s contradiction: {e:#}");
        }
    })
}

/// The hook a connection to `server` calls when the owner of a channel it
/// carries forks it: keep the evidence against the owner and, when it proves
/// the fork, stop the channel. `server` is not refused for it.
pub fn channel_fork_hook(server: &str) -> jig_client::connection::ChannelForkHook {
    let server = server.to_string();
    Arc::new(move |fork: &jig_client::connection::ChannelFork| {
        match keep_channel_fork_in(
            &Pins::default_path(),
            &server,
            &fork.channel_id,
            fork.code,
            &fork.reason,
            fork.evidence.clone(),
            *fork.proof.clone(),
        ) {
            Ok(kept) if kept.sticky => {}
            // This session stopped the channel, but the bundle does not prove
            // the fork against the owner this device pinned: not kept as a
            // stop, so another process may read the channel again.
            Ok(kept) => eprintln!(
                "warning: the fork of channel {} was kept as `jig trust evidence show {}`, but \
                 it does not hold against the owner pinned now; the channel is not stopped \
                 beyond this session",
                fork.channel_id, kept.id
            ),
            Err(e) => eprintln!(
                "warning: could not keep the evidence of the fork of channel {}: {e:#}",
                fork.channel_id
            ),
        }
    })
}

/// Keep a fork of the carried channel `channel_id`, which `server` carried,
/// as a bundle against the channel's owner: the DID this device proved the
/// owner as on `server`, with the owner's key links to it. Stops the channel
/// when the bundle proves the fork. Never refuses `server`.
fn keep_channel_fork_in(
    pins_path: &std::path::Path,
    server: &str,
    channel_id: &str,
    code: &str,
    reason: &str,
    items: Vec<String>,
    proof: jig_client::evidence::Proof,
) -> Result<Kept> {
    use jig_client::evidence::{BUNDLE_FORMAT, Bundle, EvidenceStore, verify};
    let mut pins = Pins::load(pins_path)?;
    let pin = pins.server(server).cloned().unwrap_or_default();
    let owner_did = pin
        .channels
        .get(channel_id)
        .and_then(|c| c.sequencer.clone())
        .unwrap_or_default();
    let bundle = Bundle {
        format: BUNDLE_FORMAT.to_string(),
        class: 3,
        code: code.to_string(),
        reason: reason.to_string(),
        server: server.to_string(),
        server_did: owner_did.clone(),
        observed_at_ms: now_ms(),
        welcome: None,
        items,
        proof: Some(proof),
        key_links: pin
            .carried_links
            .get(channel_id)
            .cloned()
            .unwrap_or_default(),
        channel_id: Some(channel_id.to_string()),
    };
    let proven = verify(&bundle).ok().and_then(|checked| checked.proven);
    let id = EvidenceStore::new(&evidence_dir(pins_path)).keep(&bundle)?;
    let sticky = proven.is_some();
    if sticky {
        pins.stop_channel(
            channel_id,
            jig_client::pins::ChannelStop {
                bundle: id.clone(),
                owner_did,
                reason: reason.to_string(),
                at_ms: bundle.observed_at_ms,
            },
        )?;
    }
    Ok(Kept { id, sticky })
}

/// What [`keep_evidence_in`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The bundle's id in the evidence store.
    pub id: String,
    /// Whether the server is now refused.
    pub sticky: bool,
}

/// Keep `c` as a bundle against `server`, and refuse `server` from now on
/// when the bundle proves it. A downgrade proof is completed here from the
/// welcome the pin kept, which the connection does not hold.
fn keep_evidence_in(
    pins_path: &std::path::Path,
    server: &str,
    c: &jig_client::connection::Contradiction,
) -> Result<Kept> {
    let server_did = Pins::load(pins_path)?
        .server(server)
        .map(|p| p.server_did.clone())
        .unwrap_or_default();
    keep_bundle_in(pins_path, server, &server_did, c)
}

/// [`keep_evidence_in`], against `server_did`: the DID that signed the
/// evidence, which a key-link fork shows is one the pin has left.
fn keep_bundle_in(
    pins_path: &std::path::Path,
    server: &str,
    server_did: &str,
    c: &jig_client::connection::Contradiction,
) -> Result<Kept> {
    use jig_client::evidence::{BUNDLE_FORMAT, Bundle, EvidenceStore, verify};
    let mut pins = Pins::load(pins_path)?;
    let pin = pins.server(server).cloned().unwrap_or_default();
    let mut proof = c.proof.clone().map(|p| *p);
    if proof.is_none()
        && c.code == "refusal-downgrade"
        && let (Some(pinned_welcome), Some(refusal)) = (&pin.welcome, c.evidence.first())
    {
        proof = jig_client::evidence::downgrade_proof(
            pinned_welcome,
            &pin.suites,
            refusal,
            &pin.server_did,
        );
    }
    let bundle = Bundle {
        format: BUNDLE_FORMAT.to_string(),
        class: 3,
        code: c.code.to_string(),
        reason: c.reason.clone(),
        server: server.to_string(),
        server_did: server_did.to_string(),
        observed_at_ms: now_ms(),
        welcome: c.welcome.clone(),
        items: c.evidence.clone(),
        proof,
        // The pin's links to the DID the evidence is held against: records
        // signed under an earlier key of the server's prove as much as ones
        // signed under the key it has now.
        key_links: jig_client::pins::links_along(&pin.links, server_did),
        channel_id: None,
    };
    // Only a proof that holds here, from the bundle alone, makes it sticky.
    let proven = verify(&bundle).ok().and_then(|checked| checked.proven);
    let id = EvidenceStore::new(&evidence_dir(pins_path)).keep(&bundle)?;
    let sticky = proven.is_some();
    if sticky {
        pins.refuse(
            server,
            jig_client::pins::StickyRefusal {
                bundle: id.clone(),
                reason: c.reason.clone(),
                at_ms: bundle.observed_at_ms,
            },
        )?;
    }
    Ok(Kept { id, sticky })
}

/// A probe refused because `server` named another DID, when the key link it
/// served forks one this pin moved along: the key that signed both is held by
/// someone else, and neither link is to be trusted (JEP-0012). Kept as a
/// bundle, and `server` is refused until its user accepts it again. `None`
/// for any other refusal.
fn link_fork_in(
    pins_path: &std::path::Path,
    server: &str,
    e: &TlsError,
) -> Result<Option<anyhow::Error>> {
    let TlsError::OtherServer { key_links, .. } = e else {
        return Ok(None);
    };
    links_fork_in(pins_path, server, key_links)
}

/// [`link_fork_in`] for the links `server` serves, whether the probe moved
/// the pin or was refused: any one of them that forks a link this pin
/// followed is kept as evidence and refuses `server`.
fn links_fork_in(
    pins_path: &std::path::Path,
    server: &str,
    key_links: &[String],
) -> Result<Option<anyhow::Error>> {
    let kept = Pins::load(pins_path)?
        .server(server)
        .map(|p| p.links.clone())
        .unwrap_or_default();
    // Every hop it serves, each against every link this pin followed.
    let Some((presented, (signer, proof))) = key_links.iter().find_map(|presented| {
        jig_client::evidence::key_link_fork(&kept, presented).map(|fork| (presented, fork))
    }) else {
        return Ok(None);
    };
    let reason = format!(
        "{signer}, a key {server} moved away from, signed a second key link to another DID; \
         someone other than the server holds that key"
    );
    let c = jig_client::connection::Contradiction {
        code: "key-link-fork",
        reason: reason.clone(),
        welcome: None,
        evidence: vec![presented.clone()],
        proof: Some(Box::new(proof)),
    };
    let kept = keep_bundle_in(pins_path, server, &signer, &c)?;
    if !kept.sticky {
        return Ok(None);
    }
    Ok(Some(anyhow::anyhow!(
        "refusing {server}: {reason}. The evidence is `jig trust evidence show {}`. Every \
         connection to it is refused until you run `jig trust accept {server}`",
        kept.id
    )))
}

/// The evidence store beside the pin store `pins_path`: `~/.jig/evidence`
/// for the default `~/.jig/pins.json`.
fn evidence_dir(pins_path: &std::path::Path) -> std::path::PathBuf {
    pins_path.with_file_name("evidence")
}

/// A fork of the carried channel `channel_id` that its owner signed, kept as
/// a bundle against the owner ([`keep_channel_fork_in`]): the error to stop
/// on, which never refuses `server`. `None` when the bundle does not prove
/// it, for the caller to treat as any other contradiction.
#[allow(clippy::too_many_arguments)]
fn owner_fork_error(
    pins_path: &std::path::Path,
    server: &str,
    slug: &str,
    channel_id: &str,
    code: &str,
    reason: &str,
    items: Vec<String>,
    proof: jig_client::evidence::Proof,
) -> Option<anyhow::Error> {
    match keep_channel_fork_in(pins_path, server, channel_id, code, reason, items, proof) {
        Ok(kept) if kept.sticky => Some(anyhow::anyhow!(
            "the owner of {slug} signed a fork of its history: {reason}. Kept as `jig trust \
             evidence show {}`; the channel is refused from every server until `jig trust \
             accept-channel {channel_id}`. {server} only carried it.",
            kept.id
        )),
        Ok(_) => None,
        Err(e) => Some(anyhow::anyhow!(
            "the owner of {slug} signed a fork of its history: {reason}. Refusing to go on. The \
             evidence could not be kept: {e:#}."
        )),
    }
}

/// A contradiction found over REST, kept like one on a connection, as the
/// error to stop on.
fn chain_contradiction(
    pins_path: &std::path::Path,
    server: &str,
    slug: &str,
    carried: bool,
    chain: &jig_client::chain::ChannelChain,
    record: &jig_client::chain::IngestRecord,
    broke: &jig_client::chain::ChainBreak,
) -> anyhow::Error {
    let reason = format!("the history of {slug} broke: {broke}");
    // A carried channel's records are its owner's: a fork they prove is the
    // owner's, and stops the channel, not `server`.
    if carried
        && let Some(proof) = chain
            .proof(record, broke)
            .filter(|p| p.verify().is_ok())
            .map(|p| jig_client::evidence::Proof::Chain(Box::new(p)))
        // Signed by the owner at positions it sequenced: past a move of the
        // sequencer to another key, a record is not the owner's to answer
        // for.
        && chain.owner_signed(&proof) == Some(true)
        && let Some(e) = owner_fork_error(
            pins_path,
            server,
            slug,
            &record.channel_id,
            broke.code(),
            &reason,
            vec![serde_json::to_string(record).unwrap_or_default()],
            proof,
        )
    {
        return e;
    }
    let c = jig_client::connection::Contradiction {
        code: broke.code(),
        reason: reason.clone(),
        welcome: None,
        evidence: vec![serde_json::to_string(record).unwrap_or_default()],
        proof: chain
            .proof(record, broke)
            .map(|p| Box::new(jig_client::evidence::Proof::Chain(Box::new(p)))),
    };
    let kept = match keep_evidence_in(pins_path, server, &c) {
        Ok(kept) => format!(
            " Kept as `jig trust evidence show {}`{}.",
            kept.id,
            if kept.sticky {
                format!("; {server} is refused until `jig trust accept {server}`")
            } else {
                String::new()
            }
        ),
        Err(e) => format!(" The evidence could not be kept: {e:#}."),
    };
    anyhow::anyhow!(
        "{server} contradicted the history of {slug} this device verified: {broke}. \
         Refusing to go on.{kept}"
    )
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// What [`check_channel_chain`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainCheck {
    /// Every record continued the pinned chain, gaps filled; the pin moved.
    Verified,
    /// This device has not pinned the channel (or the server sequences
    /// nothing for it), so there is nothing to hold the server to yet.
    Unpinned,
    /// The server would not serve records `from..to`, so what follows them is
    /// unchecked. Not a contradiction: a member removed and re-added may not
    /// read the gap.
    Unfilled { from: u64, to: u64 },
}

/// Hold `records` (from a page of history or a live stream) to the chain
/// this device pinned for `slug` on `server`: each must continue it, signed
/// by the server's pinned DID or, before it in the chain, one the pin's key
/// links lead from (JEP-0002 rule 9, JEP-0012). Gaps are filled from the
/// records endpoint, signed as `who`. A break is an error naming what the
/// server contradicted; the pin moves forward only over what verified.
pub async fn check_channel_chain(
    who: &jig_client::Identity,
    server: &str,
    slug: &str,
    records: &[jig_client::chain::IngestRecord],
) -> Result<ChainCheck> {
    check_chain_in(
        &Pins::default_path(),
        who,
        None,
        server,
        slug,
        records,
        &Default::default(),
    )
    .await
}

/// How many of a gap's records a chain check reads with their blocks
/// before it reads the rest as records alone ([`check_chain_in`]).
const GAP_BLOCKS: usize = 32;

/// A delivered block's bundle and signature, by block CID: what lets a
/// chain check take the owner's `sequencer-set` in history (JEP-0005 rule
/// 11a) rather than hold the new sequencer's record to the old one.
pub type DeliveredBundles = std::collections::HashMap<String, (String, Option<String>)>;

/// `audience` is the DID gap-filling reads are addressed to, when the caller
/// holds a welcome that proves it; `None` proves it with a handshake, if a
/// gap needs filling.
async fn check_chain_in(
    pins_path: &std::path::Path,
    who: &jig_client::Identity,
    audience: Option<&str>,
    server: &str,
    slug: &str,
    records: &[jig_client::chain::IngestRecord],
    bundles: &DeliveredBundles,
) -> Result<ChainCheck> {
    use jig_client::chain::{ChainBreak, ChannelChain, Step};
    let mut pins = Pins::load(pins_path)?;
    // A channel whose owner signed a fork is refused from every server,
    // pinned there or not.
    for channel_id in records.iter().map(|r| r.channel_id.as_str()) {
        refuse_if_stopped(&pins, channel_id)?;
    }
    // Pinned under its slug; a channel read by its id is found by that.
    let pinned = pins
        .channel_by_ref(server, slug)
        .map(|(slug, pin)| (slug.to_string(), pin.clone()));
    let slug = pinned
        .as_ref()
        .map_or(slug, |(pinned_as, _)| pinned_as.as_str());
    // The server's DID and, along the key links this device holds for it,
    // the DIDs it signed as before (JEP-0012).
    let (Some(channel), Some(sequencers)) = (
        pinned.as_ref().map(|(_, pin)| pin.clone()),
        pins.server(server)
            .filter(|p| !p.server_did.is_empty())
            .map(|p| p.sequencers()),
    ) else {
        return Ok(ChainCheck::Unpinned);
    };
    refuse_if_stopped(&pins, &channel.create_cid)?;
    // A pin in an older record format hashes other bytes, so nothing can be
    // compared with it. Start the chain again from what the server serves
    // now, and say so: only a pin this build wrote is held to.
    let head = match channel.chain_head {
        Some(head) if !head.is_current() => {
            let format = if head.format.is_empty() {
                "an unnamed older format"
            } else {
                head.format.as_str()
            };
            eprintln!(
                "warning: this device pinned {slug} on {server} in {format}, up to record {}. \
                 The server now signs `{}`, so history up to there is NOT checked against \
                 the old pin; re-pinning at what it serves now.",
                head.seq,
                jig_client::chain::RECORD_FORMAT,
            );
            None
        }
        head => head,
    };
    // A channel the server carries for its owner is held to the owner, the
    // DID the pin proved (`Pins::anchor_channel`), and the DIDs its key links
    // lead from (`Pins::carried_signers`), never to the server.
    let sequencers = match &channel.sequencer {
        Some(owner) => pins
            .carried_signers(server)
            .remove(&channel.create_cid)
            .unwrap_or_else(|| vec![owner.clone()]),
        None => sequencers,
    };
    // The pinned owners may move the channel's sequencer; the pinned head
    // keeps the moves this device verified.
    let owners = pins
        .owners(server)
        .remove(&channel.create_cid)
        .unwrap_or_default();
    let mut chain = ChannelChain::across(&channel.create_cid, sequencers, head).with_owners(owners);
    let mut sorted: Vec<_> = records.iter().collect();
    sorted.sort_by_key(|r| r.seq);
    let mut outcome = ChainCheck::Verified;
    // A carried channel's fork is its owner's ([`chain_contradiction`]).
    let carried = channel.sequencer.is_some();
    // A carried channel is named by its id on this server.
    let reference = match channel.sequencer {
        Some(_) => channel.create_cid.clone(),
        None => slug.to_string(),
    };
    // The DID gap-filling reads are addressed to, proven once, when first
    // needed.
    let mut proven: Option<std::result::Result<String, String>> =
        audience.map(|a| Ok(a.to_string()));
    // With its block when this check holds it: a `sequencer-set` is then
    // taken as the move it is (JEP-0005 rule 11a). A move after history this
    // device has not read is the unread run to read, not a contradiction.
    let accept = |chain: &mut ChannelChain,
                  record: &jig_client::chain::IngestRecord,
                  block: Option<&str>,
                  bundle: Option<&(String, Option<String>)>|
     -> Result<std::result::Result<Option<Step>, (u64, u64)>> {
        let before = chain.clone();
        match match bundle {
            // Held to the CID the bundle opens to, not the one the record
            // names: a server that delivers another block is caught here.
            Some((bundle, sig)) => {
                let opened = opened_cid(bundle, sig);
                chain.accept_block(record, opened.as_deref().or(block), bundle, sig.as_deref())
            }
            None => chain.accept_unverified(record),
        } {
            Ok(step) => Ok(Ok(Some(step))),
            Err(ChainBreak::MoveUnverified { from, to, .. }) => Ok(Err((from, to))),
            // Signed, as it says, by a sequencer the channel moved away from,
            // at a position past the move (JEP-0005 rule 11a): not the
            // channel's record, so it is skipped. One that does not verify
            // stays the server's.
            Err(e) if superseded(&e, record) => {
                *chain = before;
                Ok(Ok(None))
            }
            Err(e) => Err(chain_contradiction(
                pins_path, server, slug, carried, &before, record, &e,
            )),
        }
    };
    let contradiction =
        |before: &ChannelChain, record: &jig_client::chain::IngestRecord, e: &ChainBreak| {
            chain_contradiction(pins_path, server, slug, carried, before, record, e)
        };
    // Take `record`; a move after an unread run reads the run first, then is
    // judged again. `None` when the run cannot be read: the move is not
    // taken, and the check stops there.
    macro_rules! take {
        ($record:expr, $block:expr, $bundle:expr) => {{
            let mut read = Vec::new();
            loop {
                match accept(&mut chain, $record, $block, $bundle)? {
                    Ok(step) => break Some(step),
                    Err(hole) => {
                        let audience = match &proven {
                            Some(p) => p.clone(),
                            None => {
                                let p = crate::cmd::request_proof::audience(
                                    server,
                                    who,
                                    crate::cmd::request_proof::Trust::Pinned,
                                )
                                .await
                                .map_err(|e| format!("{e:#}"));
                                proven = Some(p.clone());
                                p
                            }
                        };
                        // Each run is read at most once.
                        if read.contains(&hole)
                            || !match &audience {
                                Ok(audience) => {
                                    read_unread_run(
                                        &mut chain,
                                        who,
                                        audience,
                                        server,
                                        &reference,
                                        hole,
                                        &contradiction,
                                    )
                                    .await?
                                }
                                Err(_) => false,
                            }
                        {
                            outcome = ChainCheck::Unfilled {
                                from: hole.0,
                                to: hole.1,
                            };
                            break None;
                        }
                        read.push(hole);
                    }
                }
            }
        }};
    }
    'records: for record in sorted {
        let Some(step) = take!(
            record,
            Some(&record.block_cid),
            bundles.get(&record.block_cid)
        ) else {
            break 'records;
        };
        let Some(step) = step else {
            continue 'records;
        };
        if let Step::Gap { from, to } = step {
            let audience = match &proven {
                Some(p) => p.clone(),
                None => {
                    let p = crate::cmd::request_proof::audience(
                        server,
                        who,
                        crate::cmd::request_proof::Trust::Pinned,
                    )
                    .await
                    .map_err(|e| format!("{e:#}"));
                    proven = Some(p.clone());
                    p
                }
            };
            // The same audience reads the gap's blocks: proving it again could
            // open another pinned connection, which checks this log again.
            let filled = match &audience {
                Ok(audience) => fetch_records(who, audience, server, &reference, from, to).await,
                Err(e) => Err(anyhow::anyhow!("{e}")),
            };
            match filled {
                Ok(filler) if filler.len() as u64 == to - from => {
                    for (i, missing) in filler.iter().enumerate() {
                        // A gap's records come without their blocks. Up to
                        // `GAP_BLOCKS` of them are checked with their own,
                        // which may carry a key link or be the move the gap
                        // crosses; past that, a record is read with its block
                        // only if the chain does not take it alone, so a
                        // long gap costs no request per record. A record
                        // taken alone is history this device has not read:
                        // no move after it is taken until it is
                        // ([`ChannelChain::accept_unverified`]). The block
                        // must be the one the record names.
                        if i >= GAP_BLOCKS {
                            let mut plain = chain.clone();
                            if plain.accept_unverified(missing).is_ok() {
                                chain = plain;
                                continue;
                            }
                        }
                        let block = match &audience {
                            Ok(audience) => fetch_block(who, audience, server, &missing.block_cid)
                                .await
                                .ok(),
                            Err(_) => None,
                        };
                        let cid = block
                            .as_ref()
                            .and_then(|(bundle, sig)| opened_cid(bundle, sig));
                        let block = block.filter(|_| cid.is_some());
                        if block.is_none() {
                            // Unread: taken alone, as above, or refused.
                            let before = chain.clone();
                            match chain.accept_unverified(missing) {
                                Ok(_) => {}
                                Err(e) if superseded(&e, missing) => chain = before,
                                Err(e) => return Err(contradiction(&before, missing, &e)),
                            }
                            continue;
                        }
                        if take!(missing, cid.as_deref(), block.as_ref()).is_none() {
                            break 'records;
                        }
                    }
                    if take!(
                        record,
                        Some(&record.block_cid),
                        bundles.get(&record.block_cid)
                    )
                    .is_none()
                    {
                        break 'records;
                    }
                }
                // Short, refused or unreachable: what follows stays unchecked.
                _ => {
                    outcome = ChainCheck::Unfilled { from, to };
                    break;
                }
            }
        }
    }
    // Accepted, and the user told: the server signed them out of clock
    // order, which a fixed server never does.
    for defect in chain.take_clock_defects() {
        eprintln!("warning: {server} {slug}: {defect}.");
    }
    if let Some(head) = chain.head() {
        pins.advance_chain(server, &channel.create_cid, head)?;
    }
    Ok(outcome)
}

/// Whether `broke` is `record` signed, as it says, by a sequencer the
/// channel moved away from, at a position past the move (JEP-0005 rule
/// 11a): not the channel's record, to be skipped rather than held against
/// the server.
fn superseded(
    broke: &jig_client::chain::ChainBreak,
    record: &jig_client::chain::IngestRecord,
) -> bool {
    matches!(broke, jig_client::chain::ChainBreak::Superseded { .. })
        && record.verify(&record.sequencer).is_ok()
}

/// The CID of the block `bundle` and `sig` make, if it opens.
fn opened_cid(bundle: &str, sig: &Option<String>) -> Option<String> {
    jig_client::open::open(&jig_client::DeliveredBlock {
        bundle_b64: bundle.to_string(),
        sig_b64: sig.clone(),
        receipts: Vec::new(),
        delivery_cid: String::new(),
        ingest: None,
    })
    .ok()
    .map(|o| o.cid)
}

/// Read `chain`'s unread run `from..to` ([`jig_client::chain::ChainBreak::
/// MoveUnverified`]): its records, each with its block, filled in below the
/// head, so the key links among them count before a move after them is
/// judged (JEP-0005 rules 7b and 11a). Whether the run is now read: `false`
/// when history dropped (`from == to`), when a record or block cannot be
/// read, or when the records do not connect.
async fn read_unread_run(
    chain: &mut jig_client::chain::ChannelChain,
    who: &jig_client::Identity,
    audience: &str,
    server: &str,
    reference: &str,
    (from, to): (u64, u64),
    contradiction: &impl Fn(
        &jig_client::chain::ChannelChain,
        &jig_client::chain::IngestRecord,
        &jig_client::chain::ChainBreak,
    ) -> anyhow::Error,
) -> Result<bool> {
    if from >= to {
        return Ok(false);
    }
    let Ok(records) = fetch_records(who, audience, server, reference, from, to).await else {
        return Ok(false);
    };
    if records.len() as u64 != to - from {
        return Ok(false);
    }
    for record in &records {
        let Ok((bundle, sig)) = fetch_block(who, audience, server, &record.block_cid).await else {
            return Ok(false);
        };
        let Some(cid) = opened_cid(&bundle, &sig) else {
            return Ok(false);
        };
        let before = chain.clone();
        match chain.accept_block(record, Some(&cid), &bundle, sig.as_deref()) {
            Ok(_) => {}
            // A move in the run that history this check cannot read still
            // keeps from being judged: the run is not read, not contradicted.
            Err(jig_client::chain::ChainBreak::MoveUnverified { .. }) => return Ok(false),
            Err(e) if superseded(&e, record) => *chain = before,
            Err(e) => return Err(contradiction(&before, record, &e)),
        }
    }
    Ok(chain
        .head()
        .is_none_or(|h| !h.gaps.iter().any(|g| g.from < to && g.to == to)))
}

/// Hold a fetched page of `slug`'s history to the pinned chain
/// ([`check_channel_chain`]) before any of it is shown. A break is an error;
/// a gap the server will not fill is a warning on stderr.
pub async fn check_history(
    who: &jig_client::Identity,
    server: &str,
    slug: &str,
    blocks: &[jig_client::DeliveredBlock],
) -> Result<()> {
    // A stopped channel is refused even when the server serves no record of
    // it: named by its id, or pinned on `server` under `slug`.
    {
        let pins = Pins::load(&Pins::default_path())?;
        refuse_if_stopped(&pins, slug)?;
        if let Some(pin) = pins.channel(server, slug) {
            refuse_if_stopped(&pins, &pin.create_cid)?;
        }
    }
    let records: Vec<_> = blocks.iter().filter_map(|b| b.ingest.clone()).collect();
    if records.is_empty() {
        return Ok(());
    }
    let bundles: DeliveredBundles = blocks
        .iter()
        .filter_map(|b| {
            let record = b.ingest.as_ref()?;
            Some((
                record.block_cid.clone(),
                (b.bundle_b64.clone(), b.sig_b64.clone()),
            ))
        })
        .collect();
    if let ChainCheck::Unfilled { from, to } = check_chain_in(
        &Pins::default_path(),
        who,
        None,
        server,
        slug,
        &records,
        &bundles,
    )
    .await?
    {
        eprintln!(
            "warning: {server} did not serve records {from}..{to} of {slug}; \
             history after them is not checked against this device's pin."
        );
    }
    check_seen_in(&Pins::default_path(), who, None, server, slug, blocks).await
}

/// Hold the `seen` each of `blocks` carries (JEP-0002 rule 10) to the chain
/// this device pinned for `slug` on `server`, which [`check_chain_in`] has
/// just moved over them. Its author verified that record, so the server
/// showed it a history this device can compare with its own:
///
/// - a record at a `seq` this device holds, with other contents, is a fork:
///   the two records are the proof;
/// - a block placed at or before the `seen` it carries was reordered: the
///   block and the two records are the proof;
/// - a `seen` past this device's head is fetched up to, and checked then;
/// - one older than the hashes this device keeps is not checked, and said so.
///
/// A `seen` that is not the sequencer's is its author's word: a warning,
/// never a refusal of the server.
async fn check_seen_in(
    pins_path: &std::path::Path,
    who: &jig_client::Identity,
    audience: Option<&str>,
    server: &str,
    slug: &str,
    blocks: &[jig_client::DeliveredBlock],
) -> Result<()> {
    use jig_client::chain::{ChannelChain, SeenCheck};
    let mut out_of_reach = 0usize;
    let mut proven: Option<String> = None;
    for block in blocks {
        let Some(seen) = jig_client::chain::seen_of_block(&block.bundle_b64) else {
            continue;
        };
        let seen = match seen {
            Ok(seen) => seen,
            Err(e) => {
                eprintln!(
                    "warning: block {} in {slug} carries a `seen` that does not parse ({e}); \
                     not checked",
                    block.delivery_cid
                );
                continue;
            }
        };
        // The chain as pinned now, with the channel's sequencers.
        let pinned_chain = |pins: &Pins| -> Option<(ChannelChain, String)> {
            let (pinned_as, channel) = pins.channel_by_ref(server, slug)?;
            // A carried channel is held to its owner, along the owner's key
            // links (`Pins::carried_signers`), as `check_chain_in` holds it.
            let sequencers = match &channel.sequencer {
                Some(owner) => pins
                    .carried_signers(server)
                    .remove(&channel.create_cid)
                    .unwrap_or_else(|| vec![owner.clone()]),
                None => pins
                    .server(server)
                    .filter(|p| !p.server_did.is_empty())?
                    .sequencers(),
            };
            let reference = match channel.sequencer {
                Some(_) => channel.create_cid.clone(),
                None => pinned_as.to_string(),
            };
            let head = channel.chain_head.clone().filter(|h| h.is_current());
            Some((
                ChannelChain::across(&channel.create_cid, sequencers, head),
                reference,
            ))
        };
        let Some((mut chain, reference)) = pinned_chain(&Pins::load(pins_path)?) else {
            return Ok(());
        };
        let mut check = chain.check_block_seen(&seen, &block.bundle_b64, block.ingest.as_ref());
        // Proven once, and only when a record must be fetched.
        if matches!(check, SeenCheck::Ahead { .. } | SeenCheck::Differs { .. }) && proven.is_none()
        {
            proven = Some(match audience {
                Some(a) => a.to_string(),
                None => {
                    crate::cmd::request_proof::audience(
                        server,
                        who,
                        crate::cmd::request_proof::Trust::Pinned,
                    )
                    .await?
                }
            });
        }
        let audience = proven.clone().unwrap_or_default();
        if let SeenCheck::Ahead { to } = check {
            // Catch up to it, held to the pin like any other records.
            let from = chain.head().map_or(0, |h| h.seq + 1);
            let fetched = fetch_records(who, &audience, server, &reference, from, to + 1)
                .await
                .unwrap_or_default();
            if !fetched.is_empty() {
                // Records alone: no block of theirs is held here.
                check_chain_in(
                    pins_path,
                    who,
                    Some(&audience),
                    server,
                    slug,
                    &fetched,
                    &DeliveredBundles::new(),
                )
                .await?;
            }
            // The proofs below are drawn from the chain the check is.
            let Some((reloaded, _)) = pinned_chain(&Pins::load(pins_path)?) else {
                return Ok(());
            };
            chain = reloaded;
            check = chain.check_block_seen(&seen, &block.bundle_b64, block.ingest.as_ref());
            if let SeenCheck::Ahead { .. } = check {
                eprintln!(
                    "warning: block {} in {slug} carries record {} of the channel as seen; \
                     {server} did not serve up to it, so it is not checked.",
                    block.delivery_cid, seen.seq
                );
                continue;
            }
        }
        let proof = match check {
            SeenCheck::Agrees | SeenCheck::Ahead { .. } => None,
            SeenCheck::OutOfReach => {
                out_of_reach += 1;
                None
            }
            SeenCheck::NotEvidence(why) => {
                eprintln!(
                    "warning: block {} in {slug} carries a `seen` that proves nothing ({why}); \
                     it is its author's word, not checked.",
                    block.delivery_cid
                );
                None
            }
            SeenCheck::Forked(proof) => Some((
                "chain-seen-forked",
                jig_client::evidence::Proof::Chain(proof),
            )),
            SeenCheck::Differs { seq } => {
                let ours = fetch_records(who, &audience, server, &reference, seq, seq + 1)
                    .await
                    .ok()
                    .and_then(|mut r| r.pop());
                match ours.and_then(|ours| chain.seen_fork(&ours, &seen)) {
                    Some(proof) => Some((
                        "chain-seen-forked",
                        jig_client::evidence::Proof::Chain(Box::new(proof)),
                    )),
                    None => {
                        eprintln!(
                            "warning: block {} in {slug} carries a record {seq} of the channel \
                             that is not the one this device verified, and {server} did not \
                             serve the one it did: a fork is likely, but not proven.",
                            block.delivery_cid
                        );
                        None
                    }
                }
            }
            SeenCheck::Reordered { .. } => block.ingest.as_ref().and_then(|record| {
                jig_client::chain::ReorderProof::of(&block.bundle_b64, record).map(|p| {
                    (
                        "chain-reordered",
                        jig_client::evidence::Proof::Reordered(Box::new(p)),
                    )
                })
            }),
        };
        if let Some((code, proof)) = proof {
            // A carried channel's fork, signed by its owner where it
            // sequenced, is the owner's: it stops the channel, not `server`.
            let carried = Pins::load(pins_path)?
                .channel(server, slug)
                .is_some_and(|c| c.sequencer.is_some());
            match carried.then(|| chain.owner_signed(&proof)).flatten() {
                Some(true) => {
                    if let Some(e) = owner_fork_error(
                        pins_path,
                        server,
                        slug,
                        &seen.channel_id,
                        code,
                        &format!("the history of {slug}: {code} at record {}", seen.seq),
                        vec![
                            block.bundle_b64.clone(),
                            serde_json::to_string(&seen).unwrap_or_default(),
                        ],
                        proof.clone(),
                    ) {
                        return Err(e);
                    }
                }
                // The owner's records past a move of the channel's sequencer
                // to another key: not the channel's, so this `seen` proves
                // nothing against anyone.
                Some(false) => continue,
                None => {}
            }
            return Err(seen_contradiction(
                pins_path, server, slug, block, &seen, code, proof,
            ));
        }
    }
    if out_of_reach > 0 {
        eprintln!(
            "note: {out_of_reach} block(s) in {slug} carry a `seen` older than the records this \
             device keeps; those are not checked."
        );
    }
    Ok(())
}

/// The contradiction a block's `seen` showed ([`check_seen_in`]), kept as
/// evidence like a broken chain.
fn seen_contradiction(
    pins_path: &std::path::Path,
    server: &str,
    slug: &str,
    block: &jig_client::DeliveredBlock,
    seen: &jig_client::chain::IngestRecord,
    code: &'static str,
    proof: jig_client::evidence::Proof,
) -> anyhow::Error {
    let what = match code {
        "chain-reordered" => format!(
            "block {} is placed before record {} of the channel, which its author had already \
             verified",
            block.delivery_cid, seen.seq
        ),
        _ => format!(
            "block {} carries a record {} of the channel that is not the one this device \
             verified: the server showed its author another history",
            block.delivery_cid, seen.seq
        ),
    };
    let c = jig_client::connection::Contradiction {
        code,
        reason: format!("the history of {slug}: {what}"),
        welcome: None,
        evidence: vec![
            block.bundle_b64.clone(),
            serde_json::to_string(seen).unwrap_or_default(),
        ],
        proof: Some(Box::new(proof)),
    };
    let kept = match keep_evidence_in(pins_path, server, &c) {
        Ok(kept) => format!(
            " Kept as `jig trust evidence show {}`{}.",
            kept.id,
            if kept.sticky {
                format!("; {server} is refused until `jig trust accept {server}`")
            } else {
                String::new()
            }
        ),
        Err(e) => format!(" The evidence could not be kept: {e:#}."),
    };
    anyhow::anyhow!(
        "{server} contradicted the history of {slug} this device verified: {what}. \
         Refusing to go on.{kept}"
    )
}

/// Why a live connection to `server` ended, when the server contradicted
/// itself on it (a forked or foreign record, a second welcome): the reason
/// the reader closed with, in place of a bare "connection lost".
pub fn live_contradiction(client: &jig_client::Client, server: &str) -> Option<anyhow::Error> {
    client.contradiction().map(|c| {
        let refused = Pins::load(&Pins::default_path())
            .ok()
            .and_then(|pins| pins.refusal(server).cloned())
            .map_or(String::new(), |r| {
                format!(
                    ". It is refused until `jig trust accept {server}`; the evidence is \
                     `jig trust evidence show {}`",
                    r.bundle
                )
            });
        anyhow::anyhow!(
            "{server} contradicted what it signed: {}. The connection was closed{refused}",
            c.reason
        )
    })
}

/// Hold `welcome` to the `server-manifest` it cites (JEP-0002 rule 12): fetch
/// the block and its record, check that they are the server's and say what
/// the welcome says ([`jig_client::manifest::check_cited`]), and hold the
/// manifest log's chain to this device's pin of it. A manifest already
/// checked is not fetched again. A welcome that cites none is let through
/// with a warning: a server from before manifest logs has none.
pub async fn check_manifest(
    who: &jig_client::Identity,
    server: &str,
    welcome: &jig_client::manifest::VerifiedWelcome,
) -> Result<()> {
    check_manifest_in(&Pins::default_path(), who, server, welcome).await
}

async fn check_manifest_in(
    pins_path: &std::path::Path,
    who: &jig_client::Identity,
    server: &str,
    welcome: &jig_client::manifest::VerifiedWelcome,
) -> Result<()> {
    use jig_client::manifest::{LOG_SLUG, check_cited_asked};
    let Some(cited) = &welcome.manifest else {
        eprintln!(
            "warning: {server}'s welcome cites no manifest log entry, so its claims are not \
             checked against one."
        );
        return Ok(());
    };
    let mut pins = Pins::load(pins_path)?;
    // The ruleset the welcome names is not in the manifest reference, so a
    // cache hit needs both to match what was checked.
    let named = welcome
        .capabilities
        .ruleset
        .then_some(welcome.ruleset.as_deref())
        .flatten();
    if pins.manifest_checked(server, cited, named) {
        return Ok(());
    }
    #[derive(serde::Deserialize)]
    struct Served {
        bundle_b64: String,
        sig_b64: Option<String>,
    }
    // The welcome being checked proves the audience: this runs inside the
    // handshake that pins it, so there is no other to ask.
    let audience = jig_client::read_auth::audience_of(welcome)?;
    let base = crate::cmd::channel::base_http_url(server);
    let url = format!("{base}/api/v1/blocks/{}", cited.cid);
    let proof = jig_client::read_auth::ReadProof::sign(
        who,
        &audience,
        "GET",
        jig_client::read_auth::signable_path(&url),
    );
    let mut req = http(server, std::time::Duration::from_secs(10))
        .await?
        .get(&url);
    for (name, value) in proof.headers() {
        req = req.header(name, value);
    }
    let resp = req.send().await.with_context(|| format!("GET {url}"))?;
    anyhow::ensure!(
        resp.status().is_success(),
        "{server} did not serve the manifest its welcome cites: GET {url} returned {}",
        resp.status()
    );
    let served: Served =
        jig_client::limits::json_capped(resp, jig_client::limits::history_page_bytes(1))
            .await
            .with_context(|| format!("reading {url}"))?;
    let record = fetch_records(who, &audience, server, LOG_SLUG, cited.seq, cited.seq + 1)
        .await?
        .into_iter()
        .next()
        .with_context(|| {
            format!(
                "{server} did not serve record {} of its manifest log",
                cited.seq
            )
        })?;
    let sig_b64 = served.sig_b64.unwrap_or_default();
    // This CLI's hello always asks for the ruleset (`ClientOffer::default`).
    match check_cited_asked(welcome, cited, &served.bundle_b64, &sig_b64, &record) {
        Ok(_) => {}
        Err(
            e @ (jig_client::manifest::ManifestCheck::Unproven(_)
            | jig_client::manifest::ManifestCheck::Withheld(_)),
        ) => {
            anyhow::bail!("{server}: {e}. Refusing to go on")
        }
        // Two things the server signed disagree: kept, and the server
        // refused from now on.
        Err(e @ jig_client::manifest::ManifestCheck::Contradicts(_)) => {
            let c = jig_client::connection::Contradiction {
                code: "manifest-contradiction",
                reason: e.to_string(),
                welcome: Some(welcome.evidence.clone()),
                evidence: vec![],
                proof: Some(Box::new(
                    jig_client::evidence::Proof::ManifestContradiction {
                        welcome: welcome.evidence.clone(),
                        block: served.bundle_b64,
                        sig: sig_b64,
                        record,
                    },
                )),
            };
            let kept = keep_bundle_in(pins_path, server, &welcome.server_did, &c)?;
            anyhow::bail!(
                "{server}: {e}. Refusing to go on. The evidence is `jig trust evidence show {}`{}",
                kept.id,
                if kept.sticky {
                    format!(
                        "; every connection to it is refused until you run `jig trust accept \
                         {server}`"
                    )
                } else {
                    String::new()
                }
            )
        }
    }

    // The log is a channel like any other: pinned at first sight, and held
    // to its chain from then on.
    pins.check_channel(
        server,
        LOG_SLUG,
        jig_client::pins::ChannelPin {
            create_cid: record.channel_id.clone(),
            slug: String::new(),
            suite: "none".into(),
            owner_did: welcome.server_did.clone(),
            co_owners: Vec::new(),
            chain_head: None,
            sequencer: None,
        },
    )?;
    if let ChainCheck::Unfilled { from, to } = check_chain_in(
        pins_path,
        who,
        Some(&audience),
        server,
        LOG_SLUG,
        &[record],
        &Default::default(),
    )
    .await?
    {
        eprintln!(
            "warning: {server} did not serve records {from}..{to} of its manifest log; the \
             entries in between are not checked."
        );
    }
    Pins::load(pins_path)?.set_manifest(server, cited, named)?;
    Ok(())
}

/// `jig trust show <server>`: what this device pinned for `server`, and its
/// manifest log, oldest entry first, each checked as the server's and the
/// chain held to the pin.
pub async fn show(who: &jig_client::Identity, server: &str) -> Result<()> {
    use jig_client::manifest::{LOG_SLUG, read_entry};
    if Pins::load(&Pins::default_path())?.server(server).is_none() {
        println!("{server}: nothing pinned yet. Connect once to pin it.");
        return Ok(());
    }
    #[derive(serde::Deserialize)]
    struct Entry {
        bundle_b64: String,
        sig_b64: Option<String>,
        ingest: Option<jig_client::chain::IngestRecord>,
    }
    let base = crate::cmd::channel::base_http_url(server);
    let url = format!(
        "{base}/api/v1/channels/{}/blocks?limit=200",
        crate::cmd::channel::escape_slug_for_url(LOG_SLUG)
    );
    let client = http(server, std::time::Duration::from_secs(10)).await?;
    let resp =
        crate::cmd::request_proof::send(server, who, "GET", &url, b"", || client.get(&url)).await?;
    // Read only now: proving the request's audience handshakes, which can
    // move the pin along a key link, and everything below is held to it.
    let pin = Pins::load(&Pins::default_path())?
        .server(server)
        .cloned()
        .with_context(|| format!("{server} is no longer pinned"))?;
    println!("server:    {server}");
    println!("DID:       {}", pin.server_did);
    println!(
        "suites:    {}",
        pin.suites.iter().cloned().collect::<Vec<_>>().join(", ")
    );
    if let Some(m) = &pin.manifest {
        println!(
            "manifest:  {} (entry {} of its log, last checked)",
            m.cid, m.seq
        );
    }
    anyhow::ensure!(
        resp.status().is_success(),
        "GET {url} returned {}",
        resp.status()
    );
    let entries: Vec<Entry> =
        jig_client::limits::json_capped(resp, jig_client::limits::history_page_bytes(200))
            .await
            .with_context(|| format!("reading {url}"))?;
    let records: Vec<_> = entries.iter().filter_map(|e| e.ingest.clone()).collect();
    if !records.is_empty() {
        check_channel_chain(who, server, LOG_SLUG, &records).await?;
    }
    println!("manifest log ({LOG_SLUG}):");
    // Entries from before a key change are the earlier DID's, which the
    // chain check above has held to its place in the log.
    let sequencers = pin.sequencers();
    let key = |did: &str| {
        jig_core::Did::from_did_jig_string(did)
            .and_then(|d| d.as_bytes())
            .ok()
    };
    for entry in &entries {
        let seq = entry
            .ingest
            .as_ref()
            .map_or("-".to_string(), |r| r.seq.to_string());
        let author = entry
            .ingest
            .as_ref()
            .map(|r| r.sequencer.as_str())
            .filter(|s| key(s).is_some() && sequencers.iter().any(|d| key(d) == key(s)))
            .unwrap_or(&pin.server_did);
        match read_entry(
            author,
            &entry.bundle_b64,
            entry.sig_b64.as_deref().unwrap_or_default(),
        ) {
            Ok(Some((cid, doc))) => {
                let caps = &doc.capabilities;
                println!(
                    "  {seq:>4}  {cid}\n        versions {:?}, suites {}, kinds {}, execution {}, \
                     federation {}, skew bound {} ms, {} published peer(s)",
                    doc.versions,
                    doc.suites.join(", "),
                    caps.block_kinds.join(", "),
                    caps.execution,
                    caps.federation,
                    caps.max_future_skew_ms,
                    doc.peer_policy.peers.len()
                );
            }
            Ok(None) => println!("  {seq:>4}  (the log's creation)"),
            Err(e) => println!("  {seq:>4}  NOT THE SERVER'S: {e}"),
        }
    }
    Ok(())
}

/// Block `cid` of `server`, its bundle and signature, read with a proof
/// addressed to `audience`, the server's DID as already proven.
async fn fetch_block(
    who: &jig_client::Identity,
    audience: &str,
    server: &str,
    cid: &str,
) -> Result<(String, Option<String>)> {
    #[derive(serde::Deserialize)]
    struct Served {
        bundle_b64: String,
        sig_b64: Option<String>,
    }
    let base = crate::cmd::channel::base_http_url(server);
    let url = format!("{base}/api/v1/blocks/{cid}");
    let proof = jig_client::read_auth::ReadProof::sign(
        who,
        audience,
        "GET",
        jig_client::read_auth::signable_path(&url),
    );
    let mut req = http(server, std::time::Duration::from_secs(10))
        .await?
        .get(&url);
    for (name, value) in proof.headers() {
        req = req.header(name, value);
    }
    let resp = req.send().await.with_context(|| format!("GET {url}"))?;
    anyhow::ensure!(
        resp.status().is_success(),
        "GET {url} returned {}",
        resp.status()
    );
    let served: Served =
        jig_client::limits::json_capped(resp, jig_client::limits::history_page_bytes(1))
            .await
            .with_context(|| format!("reading {url}"))?;
    Ok((served.bundle_b64, served.sig_b64))
}

/// Records `from..to` of `slug`, signed as `who` for `audience`.
async fn fetch_records(
    who: &jig_client::Identity,
    audience: &str,
    server: &str,
    slug: &str,
    from: u64,
    to: u64,
) -> Result<Vec<jig_client::chain::IngestRecord>> {
    let base = crate::cmd::channel::base_http_url(server);
    let mut out = Vec::new();
    let mut next = from;
    while next < to {
        let url = format!(
            "{base}/api/v1/channels/{}/records?from={next}&limit={}",
            crate::cmd::channel::escape_slug_for_url(slug),
            to - next
        );
        let proof = jig_client::read_auth::ReadProof::sign(
            who,
            audience,
            "GET",
            jig_client::read_auth::signable_path(&url),
        );
        let mut req = http(server, std::time::Duration::from_secs(10))
            .await?
            .get(&url);
        for (name, value) in proof.headers() {
            req = req.header(name, value);
        }
        let resp = req.send().await.with_context(|| format!("GET {url}"))?;
        if !resp.status().is_success() {
            anyhow::bail!("GET {url} returned {}", resp.status());
        }
        let page: Vec<jig_client::chain::IngestRecord> = jig_client::limits::json_capped(
            resp,
            // The server serves at most 200 records a page, whatever is asked.
            jig_client::limits::records_page_bytes(((to - next) as usize).min(200)),
        )
        .await
        .with_context(|| format!("reading {url}"))?;
        let Some(last) = page.last() else { break };
        // A page that ends before `next` would be asked for again forever.
        if last.seq < next {
            anyhow::bail!("GET {url} did not advance past record {next}");
        }
        next = last.seq + 1;
        out.extend(page.into_iter().filter(|r| r.seq < to));
    }
    Ok(out)
}

/// Refuse a plaintext server that is not on this machine. Loopback stays
/// allowed for local development; nothing on the wire leaves the host.
fn refuse_remote_plaintext(server: &str) -> Result<()> {
    let base = jig_client::tls::http_base(server)?;
    let host = url::Url::parse(&base)
        .ok()
        .and_then(|url| url.host().map(|host| host.to_owned()));
    let loopback = match host {
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    if loopback {
        return Ok(());
    }
    let tls_url = base.replacen("http://", "https://", 1);
    anyhow::bail!(
        "refusing plaintext {server}: over plaintext nothing ties an answer to the server this \
         device pinned. Use TLS: `jig server set {tls_url}`"
    )
}

fn refusal(server: &str, e: TlsError) -> anyhow::Error {
    match e {
        TlsError::OtherServer {
            rotated_past: Some(_),
            ref presented,
            ..
        } => anyhow::anyhow!(
            "{e}. Confirm {presented} with its operator first; only then run `jig server \
             forget {server}` to drop the pin."
        ),
        TlsError::OtherServer { .. } => anyhow::anyhow!(
            "{e}. If its key really changed, `jig server forget {server}` drops the pin."
        ),
        e => e.into(),
    }
}

/// A configured `http://` URL for a server that has since turned TLS on
/// (the default) fails with a bare "connection closed". Say what to do.
async fn hint_if_tls(server: &str) -> Result<()> {
    let base = jig_client::tls::http_base(server)?;
    let plain = jig_client::tls::http_client_builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .context("building HTTP client")?
        .get(format!("{base}/.well-known/jig"))
        .send()
        .await;
    let Err(e) = plain else {
        return Ok(());
    };
    if e.is_connect() || e.is_timeout() {
        // Down or unreachable: the command reports that in its own terms.
        return Ok(());
    }
    let tls_url = base.replacen("http://", "https://", 1);
    if probe(&tls_url, None).await.is_ok() {
        anyhow::bail!(
            "{server} serves TLS now; run `jig server set {tls_url}` to talk to it over TLS"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jig_client::chain::{GENESIS_PREV, IngestRecord, RecordSigner, label_cid};
    use jig_client::pins::ChannelPin;

    // Port 1 refuses at once, so a gap fill fails fast and offline.
    const SERVER: &str = "http://127.0.0.1:1";

    fn sign(
        key: &ed25519_dalek::SigningKey,
        seq: u64,
        block: &str,
        prev: [u8; 32],
    ) -> IngestRecord {
        sign_in(key, "bafyCreate", seq, block, prev)
    }

    /// [`sign`], in the channel `create` names.
    fn sign_in(
        key: &ed25519_dalek::SigningKey,
        create: &str,
        seq: u64,
        block: &str,
        prev: [u8; 32],
    ) -> IngestRecord {
        RecordSigner {
            channel_id: label_cid(create),
            key,
            ingest_wall_ms: 1_000 + seq,
            ingest_logical: 0,
        }
        .sign(seq, &label_cid(block), prev)
        .unwrap()
    }

    /// [`sign`] for a block whose real CID is `cid`.
    fn sign_cid(
        key: &ed25519_dalek::SigningKey,
        seq: u64,
        cid: &str,
        prev: [u8; 32],
    ) -> IngestRecord {
        RecordSigner {
            channel_id: label_cid("bafyCreate"),
            key,
            ingest_wall_ms: 1_000 + seq,
            ingest_logical: 0,
        }
        .sign(seq, cid, prev)
        .unwrap()
    }

    /// A pin store holding `#ops` on [`SERVER`], sequenced by `key`, verified
    /// up to `head`.
    fn pinned(
        dir: &std::path::Path,
        key: &ed25519_dalek::SigningKey,
        head: Option<&IngestRecord>,
    ) -> std::path::PathBuf {
        let path = dir.join("pins.json");
        let mut pins = Pins::load(&path).unwrap();
        let did =
            jig_core::Did::from_ed25519_pubkey(key.verifying_key().as_bytes()).to_did_jig_string();
        pins.check_server_did(SERVER, &did).unwrap();
        pins.check_channel(
            SERVER,
            "#ops",
            ChannelPin {
                create_cid: label_cid("bafyCreate"),
                slug: String::new(),
                suite: "none".into(),
                owner_did: did,
                co_owners: Vec::new(),
                chain_head: None,
                sequencer: None,
            },
        )
        .unwrap();
        if let Some(r) = head {
            pins.advance_chain(SERVER, "#ops", &jig_client::chain::ChainHead::of(r))
                .unwrap();
        }
        path
    }

    fn head_seq(path: &std::path::Path) -> Option<u64> {
        Pins::load(path)
            .unwrap()
            .channel(SERVER, "#ops")
            .and_then(|c| c.chain_head.as_ref())
            .map(|h| h.seq)
    }

    /// A block `author` writes into `#ops` carrying `seen`, delivered with
    /// the record `record_at(cid)` places it with.
    fn delivered_with_seen(
        author: &jig_client::Identity,
        seen: &IngestRecord,
        record_at: impl FnOnce(&str) -> IngestRecord,
    ) -> jig_client::DeliveredBlock {
        use base64::Engine as _;
        let block = jig_client::blocks::build_text_render_seen(
            author,
            "#ops",
            "hi",
            jig_core::HlcTimestamp::now_wall(author.did().clone()),
            Some(seen),
        );
        let cid = block.cid();
        jig_client::DeliveredBlock {
            bundle_b64: base64::engine::general_purpose::STANDARD.encode(block.canonical_bytes()),
            sig_b64: None,
            receipts: vec![],
            delivery_cid: cid.clone(),
            ingest: Some(record_at(&cid)),
        }
    }

    /// JEP-0002 rule 10: a block whose author was shown another history
    /// than this device was is a fork, kept with both records as the proof;
    /// one placed before the record its author had verified is a reorder.
    /// One that agrees is no contradiction.
    #[tokio::test]
    async fn a_seen_from_another_history_or_out_of_order_is_refused() {
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let r0 = sign(&key, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&key, 1, "b1", r0.hash());
        let r2 = sign(&key, 2, "b2", r1.hash());
        let other2 = sign(&key, 2, "bOther", r1.hash());
        let keys = tempfile::tempdir().unwrap();
        let author = jig_client::Identity::generate_for_tests(keys.path());
        let who = jig_client::Identity::generate_for_tests(keys.path());
        let place = |seq: u64, prev: [u8; 32]| {
            let key = key.clone();
            move |cid: &str| {
                RecordSigner {
                    channel_id: label_cid("bafyCreate"),
                    key: &key,
                    ingest_wall_ms: 2_000,
                    ingest_logical: 0,
                }
                .sign(seq, cid, prev)
                .unwrap()
            }
        };
        let check = |path: std::path::PathBuf, blocks: Vec<jig_client::DeliveredBlock>| {
            let who = &who;
            async move {
                check_seen_in(
                    &path,
                    who,
                    Some("did:jig:zaudience"),
                    SERVER,
                    "#ops",
                    &blocks,
                )
                .await
            }
        };

        // Agrees with the pin, placed after it: nothing to refuse.
        let dir = tempfile::tempdir().unwrap();
        let path = pinned(dir.path(), &key, Some(&r0));
        check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[r1.clone(), r2.clone()],
            &DeliveredBundles::new(),
        )
        .await
        .unwrap();
        let fine = delivered_with_seen(&author, &r2, place(3, r2.hash()));
        check(path.clone(), vec![fine]).await.unwrap();
        assert!(Pins::load(&path).unwrap().refusal(SERVER).is_none());

        // Another record 2: a fork, refused, with a proof that holds.
        let forked = delivered_with_seen(&author, &other2, place(3, r2.hash()));
        let e = check(path.clone(), vec![forked]).await.unwrap_err();
        assert!(e.to_string().contains("another history"), "{e:#}");
        let refused = Pins::load(&path).unwrap().refusal(SERVER).cloned();
        assert!(refused.is_some(), "a fork proven by two records is sticky");

        // Placed at record 1, before the record 2 its author had verified.
        let dir = tempfile::tempdir().unwrap();
        let path = pinned(dir.path(), &key, Some(&r0));
        check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[r1.clone(), r2.clone()],
            &DeliveredBundles::new(),
        )
        .await
        .unwrap();
        let early = delivered_with_seen(&author, &r2, place(1, r0.hash()));
        let e = check(path.clone(), vec![early]).await.unwrap_err();
        assert!(e.to_string().contains("placed before"), "{e:#}");
        assert!(Pins::load(&path).unwrap().refusal(SERVER).is_some());
    }

    /// A fork in records the server signed before it moved to another key,
    /// found after the pin followed it there: kept with the key links that
    /// tie the old key to the new, so the proof holds against the server the
    /// pin names, and the refusal stays for every later connection.
    #[tokio::test]
    async fn a_fork_under_a_key_the_server_left_is_refused_after_the_rotation() {
        use base64::Engine as _;
        use jig_core::key_link::{Audience, SignedKeyLink};
        let (earlier, now) = (
            jig_core::crypto::ed25519::generate_signing_key(),
            jig_core::crypto::ed25519::generate_signing_key(),
        );
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let r0 = sign(&earlier, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&earlier, 1, "b1", r0.hash());
        let r2 = sign(&earlier, 2, "b2", r1.hash());
        let other2 = sign(&earlier, 2, "bOther", r1.hash());
        let keys = tempfile::tempdir().unwrap();
        let author = jig_client::Identity::generate_for_tests(keys.path());
        let who = jig_client::Identity::generate_for_tests(keys.path());

        // The history verified under the earlier key, then the server's move.
        let dir = tempfile::tempdir().unwrap();
        let path = pinned(dir.path(), &earlier, Some(&r0));
        check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[r1.clone(), r2.clone()],
            &DeliveredBundles::new(),
        )
        .await
        .unwrap();
        let link = base64::engine::general_purpose::STANDARD.encode(
            SignedKeyLink::sign(&earlier, &now, Audience::Public, 1)
                .unwrap()
                .envelope(),
        );
        let mut pins = Pins::load(&path).unwrap();
        pins.move_server(
            SERVER,
            &did(&earlier),
            &did(&now),
            std::slice::from_ref(&link),
        )
        .unwrap();

        // A block placed under the new key, carrying the other record 2.
        let forked = delivered_with_seen(&author, &other2, |cid: &str| {
            RecordSigner {
                channel_id: label_cid("bafyCreate"),
                key: &now,
                ingest_wall_ms: 2_000,
                ingest_logical: 0,
            }
            .sign(3, cid, r2.hash())
            .unwrap()
        });
        let e = check_seen_in(
            &path,
            &who,
            Some("did:jig:zaudience"),
            SERVER,
            "#ops",
            &[forked],
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("another history"), "{e:#}");

        // Kept against the DID pinned now, with the link from the earlier
        // one, and it holds from the bundle alone.
        let sticky = Pins::load(&path).unwrap().refusal(SERVER).cloned();
        let sticky = sticky.expect("a fork proven under the earlier key is sticky");
        let bundle = jig_client::evidence::EvidenceStore::new(&evidence_dir(&path))
            .get(&sticky.bundle)
            .unwrap();
        assert_eq!(bundle.server_did, did(&now));
        assert_eq!(bundle.key_links, [link]);
        assert!(
            jig_client::evidence::verify(&bundle)
                .unwrap()
                .proven
                .is_some()
        );

        // Reconnecting, the server is still refused.
        let refused = refuse_if_sticky(&Pins::load(&path).unwrap(), SERVER).unwrap_err();
        assert!(refused.to_string().contains(&sticky.bundle), "{refused}");
    }

    #[test]
    fn a_link_forking_one_the_pin_followed_refuses_the_server() {
        use base64::Engine as _;
        use jig_core::key_link::{Audience, SignedKeyLink};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins.json");
        let server = "https://host:7117";
        let new_key = jig_core::crypto::ed25519::generate_signing_key;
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
        let (old, new, thief) = (new_key(), new_key(), new_key());
        let mut pins = Pins::load(&path).unwrap();
        pins.check_server_did(server, &did(&old)).unwrap();
        pins.move_server(server, &did(&old), &did(&new), &[link(&old, &new)])
            .unwrap();
        let other = |key_links: Vec<String>| TlsError::OtherServer {
            server: server.into(),
            expected: did(&new),
            presented: did(&thief),
            key_links,
            rotated_past: None,
        };

        // No link, or links that fork nothing followed: an ordinary refusal.
        for e in [other(vec![]), other(vec![link(&thief, &new)])] {
            assert!(link_fork_in(&path, server, &e).unwrap().is_none());
        }
        assert!(Pins::load(&path).unwrap().refusal(server).is_none());

        // The key the pin left, linked again to another DID, in the middle of
        // the chain served: every hop is checked, not only the newest.
        let (before, after) = (new_key(), new_key());
        let chain = vec![
            link(&before, &old),
            link(&old, &thief),
            link(&thief, &after),
        ];
        let refused = link_fork_in(&path, server, &other(chain)).unwrap().unwrap();
        let sticky = Pins::load(&path).unwrap().refusal(server).cloned().unwrap();
        assert!(refused.to_string().contains(&sticky.bundle), "{refused}");
        let bundle = jig_client::evidence::EvidenceStore::new(&evidence_dir(&path))
            .get(&sticky.bundle)
            .unwrap();
        assert_eq!(
            (bundle.code.as_str(), bundle.server_did.clone()),
            ("key-link-fork", did(&old))
        );
        assert!(
            jig_client::evidence::verify(&bundle)
                .unwrap()
                .proven
                .is_some()
        );
    }

    /// A chain the pin would follow, whose earlier part forks a link the pin
    /// already followed: refused before the pin moves.
    #[test]
    fn a_followable_chain_with_an_earlier_fork_is_refused() {
        use base64::Engine as _;
        use jig_core::key_link::{Audience, SignedKeyLink};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins.json");
        let server = "https://jig.example";
        let new_key = jig_core::crypto::ed25519::generate_signing_key;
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
        // The pin followed X -> P.
        let (x, p, w, q) = (new_key(), new_key(), new_key(), new_key());
        let mut pins = Pins::load(&path).unwrap();
        pins.check_server_did(server, &did(&x)).unwrap();
        pins.move_server(server, &did(&x), &did(&p), &[link(&x, &p)])
            .unwrap();
        // It now serves X -> W -> P -> Q: one chain, which a client pinned on
        // P would follow to Q, but X -> W forks X -> P.
        let served = vec![link(&x, &w), link(&w, &p), link(&p, &q)];
        let refused = links_fork_in(&path, server, &served).unwrap().unwrap();
        assert!(refused.to_string().contains("refusing"), "{refused}");
        assert!(Pins::load(&path).unwrap().refusal(server).is_some());
        assert_eq!(
            Pins::load(&path)
                .unwrap()
                .server(server)
                .unwrap()
                .server_did,
            did(&p),
            "the pin did not move"
        );
    }

    /// History that crosses the owner's move of the sequencer (JEP-0005 rule
    /// 11a), delivered with its blocks: the `sequencer-set` is taken as the
    /// move, the new sequencer's records after it verify, and the pin keeps
    /// the move. Without the block, the new sequencer's record is not the
    /// pinned one's.
    #[tokio::test]
    async fn history_across_a_move_is_held_to_the_new_sequencer() {
        use base64::Engine as _;
        use jig_core::contract::{ContractAccept, ContractOffer, Grant, ManifestRef};
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let [key, new] = std::array::from_fn(|_| jig_core::crypto::ed25519::generate_signing_key());
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let r0 = sign(&key, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&key, 1, "bafyA", r0.hash());
        let channel: cid::Cid = label_cid("bafyCreate").parse().unwrap();
        let held = ContractOffer::sign(
            &key,
            &did(&new),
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
        let set = jig_core::sequencer_move::SequencerSet {
            channel_id: label_cid("bafyCreate"),
            sequencer: did(&new),
            head: jig_core::sequencer_move::CitedHead {
                seq: 1,
                hash: r1.hash(),
            },
            accept: ContractAccept::sign_move(
                &new,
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
        let block = jig_client::blocks::build_with_metadata(
            &jig_client::Identity::from_signing_key(key.clone()),
            jig_core::BlockKind::SequencerSet,
            jig_core::HlcTimestamp::now_wall(jig_core::Did::from_ed25519_pubkey(&[1; 32])),
            serde_json::Value::Object(set.to_metadata().into_iter().collect()),
        );
        let b64 = base64::engine::general_purpose::STANDARD;
        let r2 = sign_cid(&new, 2, &block.cid(), r1.hash());
        let r3 = sign(&new, 3, "bafyB", r2.hash());
        let bundles: DeliveredBundles = [(
            r2.block_cid.clone(),
            (
                b64.encode(block.canonical_bytes()),
                Some(b64.encode(&block.sender_sig)),
            ),
        )]
        .into_iter()
        .collect();

        let path = pinned(dir.path(), &key, Some(&r1));
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[r3.clone(), r2.clone()],
            &bundles,
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Verified);
        assert_eq!(head_seq(&path), Some(3));
        let pins = Pins::load(&path).unwrap();
        assert_eq!(
            pins.moved_to(SERVER, &label_cid("bafyCreate")),
            Some(did(&new).as_str())
        );

        // Past the move, two records the old sequencer signs at one `seq` are
        // not the channel's: skipped, nothing refused, and the new
        // sequencer's record there still verifies.
        let old_a = sign(&key, 4, "bafyOldA", r3.hash());
        let old_b = sign(&key, 4, "bafyOldB", r3.hash());
        let r4 = sign(&new, 4, "bafyC", r3.hash());
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[old_a, old_b, r4.clone()],
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Verified);
        assert_eq!(head_seq(&path), Some(4));
        assert!(Pins::load(&path).unwrap().refusal(SERVER).is_none());
        // One naming the old sequencer that does not verify is the server's.
        let mut forged = sign(&key, 5, "bafyD", r4.hash());
        forged.ingest_wall_ms += 1;
        let e = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[forged],
            &Default::default(),
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("moved"), "{e:#}");

        // The same move delivered for a record that names another block: the
        // server sent a block that is not the record's, and nothing moves.
        let other = sign(&new, 2, "bafyOther", r1.hash());
        let (move_bundle, move_sig) = bundles.get(&r2.block_cid).cloned().unwrap();
        let misplaced: DeliveredBundles = [(other.block_cid.clone(), (move_bundle, move_sig))]
            .into_iter()
            .collect();
        let wrong = tempfile::tempdir().unwrap();
        let path = pinned(wrong.path(), &key, Some(&r1));
        assert!(
            check_chain_in(&path, &who, None, SERVER, "#ops", &[other], &misplaced)
                .await
                .is_err()
        );
        assert_eq!(head_seq(&path), Some(1));
        assert_eq!(
            Pins::load(&path)
                .unwrap()
                .moved_to(SERVER, &label_cid("bafyCreate")),
            None
        );

        let bare = tempfile::tempdir().unwrap();
        let path = pinned(bare.path(), &key, Some(&r1));
        assert!(
            check_chain_in(
                &path,
                &who,
                None,
                SERVER,
                "#ops",
                &[r2, r3],
                &Default::default()
            )
            .await
            .is_err()
        );
        assert_eq!(head_seq(&path), Some(1));
    }

    /// A move after a record this device took without its block (JEP-0005
    /// rules 7b and 11a): that record may be a key link that moved the
    /// owner's standing, so the move is judged only once its block is read.
    /// When it cannot be read, the move is not taken: the check stops there,
    /// and the pin holds where it was.
    #[tokio::test]
    async fn a_move_after_unread_history_is_not_taken_when_it_cannot_be_read() {
        use base64::Engine as _;
        use jig_core::contract::{ContractAccept, ContractOffer, Grant, ManifestRef};
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let [key, new] = std::array::from_fn(|_| jig_core::crypto::ed25519::generate_signing_key());
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let r0 = sign(&key, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&key, 1, "bafyA", r0.hash());
        let channel: cid::Cid = label_cid("bafyCreate").parse().unwrap();
        let held = ContractOffer::sign(
            &key,
            &did(&new),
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
        let set = jig_core::sequencer_move::SequencerSet {
            channel_id: label_cid("bafyCreate"),
            sequencer: did(&new),
            head: jig_core::sequencer_move::CitedHead {
                seq: 1,
                hash: r1.hash(),
            },
            accept: ContractAccept::sign_move(
                &new,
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
        let block = jig_client::blocks::build_with_metadata(
            &jig_client::Identity::from_signing_key(key.clone()),
            jig_core::BlockKind::SequencerSet,
            jig_core::HlcTimestamp::now_wall(jig_core::Did::from_ed25519_pubkey(&[1; 32])),
            serde_json::Value::Object(set.to_metadata().into_iter().collect()),
        );
        let b64 = base64::engine::general_purpose::STANDARD;
        let r2 = sign_cid(&new, 2, &block.cid(), r1.hash());
        let bundles: DeliveredBundles = [(
            r2.block_cid.clone(),
            (
                b64.encode(block.canonical_bytes()),
                Some(b64.encode(&block.sender_sig)),
            ),
        )]
        .into_iter()
        .collect();

        // The pin holds record 1, taken without its block.
        let path = pinned(dir.path(), &key, Some(&r0));
        let mut chain = jig_client::chain::ChannelChain::new(
            &label_cid("bafyCreate"),
            &did(&key),
            Some(jig_client::chain::ChainHead::of(&r0)),
        );
        chain.accept_unverified(&r1).unwrap();
        let mut pins = Pins::load(&path).unwrap();
        pins.advance_chain(SERVER, "#ops", chain.head().unwrap())
            .unwrap();
        // No server to read record 1's block from: the move is not taken.
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            std::slice::from_ref(&r2),
            &bundles,
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Unfilled { from: 1, to: 2 });
        assert_eq!(head_seq(&path), Some(1));
        let pins = Pins::load(&path).unwrap();
        assert_eq!(pins.moved_to(SERVER, &label_cid("bafyCreate")), None);

        // Record 1 delivered in the same check but without its block: the
        // same.
        let bare = tempfile::tempdir().unwrap();
        let path = pinned(bare.path(), &key, Some(&r0));
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[r1.clone(), r2.clone()],
            &bundles,
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Unfilled { from: 1, to: 2 });
        let pins = Pins::load(&path).unwrap();
        assert_eq!(pins.moved_to(SERVER, &label_cid("bafyCreate")), None);

        // The same move, on a pin that read record 1, is taken.
        let read = tempfile::tempdir().unwrap();
        let path = pinned(read.path(), &key, Some(&r1));
        let got = check_chain_in(&path, &who, None, SERVER, "#ops", &[r2], &bundles)
            .await
            .unwrap();
        assert_eq!(got, ChainCheck::Verified);
        assert_eq!(head_seq(&path), Some(2));
    }

    #[tokio::test]
    async fn history_that_continues_the_pin_moves_it() {
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let r0 = sign(&key, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&key, 1, "bafyA", r0.hash());
        let r2 = sign(&key, 2, "bafyB", r1.hash());
        let path = pinned(dir.path(), &key, Some(&r0));
        // Out of order, with a re-delivery of the pinned head: a page of history.
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[r2, r0, r1],
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Verified);
        assert_eq!(head_seq(&path), Some(2));
    }

    /// A channel the server carries for its owner, pinned as such: its
    /// history is held to the owner. The server's own signature on it
    /// breaks it, and proves nothing against the server, which never
    /// signed that channel's chain.
    #[tokio::test]
    async fn a_carried_channels_history_is_held_to_its_owner() {
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let (server, owner) = (
            jig_core::crypto::ed25519::generate_signing_key(),
            jig_core::crypto::ed25519::generate_signing_key(),
        );
        let path = pinned(dir.path(), &server, None);
        let owner_did = jig_core::Did::from_ed25519_pubkey(owner.verifying_key().as_bytes())
            .to_did_jig_string();
        Pins::load(&path)
            .unwrap()
            .anchor_channel(SERVER, "#ops", &label_cid("bafyCreate"), Some(&owner_did))
            .unwrap();

        let r0 = sign(&owner, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&owner, 1, "bafyA", r0.hash());
        // Read by its id, as a carried channel is on the server carrying it.
        let id = label_cid("bafyCreate");
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            &id,
            &[r0.clone(), r1.clone()],
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Verified);
        assert_eq!(head_seq(&path), Some(1));

        let forged = sign(&server, 2, "bafyB", r1.hash());
        let e = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[forged],
            &Default::default(),
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("contradicted"), "{e}");
        assert_eq!(head_seq(&path), Some(1));
        assert!(
            Pins::load(&path).unwrap().refusal(SERVER).is_none(),
            "nothing signed twice by one key, so no sticky refusal"
        );
    }

    /// The owner of a carried channel signing two records at one `seq`: the
    /// fork is the owner's, and the server only carried it. The channel
    /// stops on this device: its history is refused from that server and
    /// from any other, the bundle names the channel and holds the owner's
    /// records, and it verifies on its own. The server is not refused, and
    /// its own channel still reads. `jig trust accept-channel` lifts it.
    #[tokio::test]
    async fn an_owner_fork_in_a_carried_channel_stops_it_on_every_server() {
        use jig_client::evidence::{EvidenceStore, verify};
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let (server, owner) = (
            jig_core::crypto::ed25519::generate_signing_key(),
            jig_core::crypto::ed25519::generate_signing_key(),
        );
        let path = pinned(dir.path(), &server, None);
        let owner_did = jig_core::Did::from_ed25519_pubkey(owner.verifying_key().as_bytes())
            .to_did_jig_string();
        let server_did = jig_core::Did::from_ed25519_pubkey(server.verifying_key().as_bytes())
            .to_did_jig_string();
        let id = label_cid("bafyCreate");
        let mut pins = Pins::load(&path).unwrap();
        pins.anchor_channel(SERVER, "#ops", &id, Some(&owner_did))
            .unwrap();
        pins.check_channel(
            SERVER,
            "#own",
            ChannelPin {
                create_cid: label_cid("bafyOwn"),
                slug: String::new(),
                suite: "none".into(),
                owner_did: server_did,
                co_owners: Vec::new(),
                chain_head: None,
                sequencer: None,
            },
        )
        .unwrap();

        let r0 = sign(&owner, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&owner, 1, "bafyA", r0.hash());
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            &id,
            &[r0.clone(), r1.clone()],
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Verified);

        // The owner signs another record 1.
        let fork = sign(&owner, 1, "bafyB", r0.hash());
        let e = check_chain_in(&path, &who, None, SERVER, &id, &[fork], &Default::default())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("owner of"), "{e}");

        let pins = Pins::load(&path).unwrap();
        assert!(pins.refusal(SERVER).is_none(), "the carrier is not refused");
        refuse_if_sticky(&pins, SERVER).unwrap();
        let stop = pins
            .channel_stop(&id)
            .expect("the channel is stopped")
            .clone();
        assert_eq!(stop.owner_did, owner_did);
        let kept = EvidenceStore::new(&evidence_dir(&path)).list().unwrap();
        let (_, bundle) = kept.iter().find(|(k, _)| *k == stop.bundle).unwrap();
        assert_eq!(bundle.channel_id.as_deref(), Some(id.as_str()));
        assert_eq!(bundle.server_did, owner_did);
        assert_eq!(bundle.server, SERVER);
        assert!(verify(bundle).unwrap().proven.is_some());

        // Refused from the carrier, by id or slug, and from another server
        // this device has pinned nothing for.
        for (server, reference) in [
            (SERVER, id.as_str()),
            (SERVER, "#ops"),
            ("http://127.0.0.1:2", id.as_str()),
        ] {
            let e = check_chain_in(
                &path,
                &who,
                None,
                server,
                reference,
                std::slice::from_ref(&r0),
                &Default::default(),
            )
            .await
            .unwrap_err();
            assert!(e.to_string().contains("accept-channel"), "{server}: {e}");
        }

        // The carrier's own channel still reads.
        let own = sign_in(&server, "bafyOwn", 0, "bafyOwn", GENESIS_PREV);
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#own",
            &[own],
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Verified);

        // Accepted: no longer stopped. Its pin is held as before.
        let mut pins = Pins::load(&path).unwrap();
        assert_eq!(pins.accept_channel(&id).unwrap(), Some(stop));
        refuse_if_stopped(&pins, &id).unwrap();
    }

    /// A block of a carried channel placed before the `seen` it carries, both
    /// records signed by the channel's owner: the owner's reorder, found by
    /// the `seen` check over REST. The channel stops; the carrier is not
    /// refused.
    #[tokio::test]
    async fn an_owner_reorder_in_a_carried_channel_stops_it_not_the_carrier() {
        use jig_client::evidence::{EvidenceStore, verify};
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let author = jig_client::Identity::generate_for_tests(dir.path());
        let (server, owner) = (
            jig_core::crypto::ed25519::generate_signing_key(),
            jig_core::crypto::ed25519::generate_signing_key(),
        );
        let path = pinned(dir.path(), &server, None);
        let owner_did = jig_core::Did::from_ed25519_pubkey(owner.verifying_key().as_bytes())
            .to_did_jig_string();
        let id = label_cid("bafyCreate");
        Pins::load(&path)
            .unwrap()
            .anchor_channel(SERVER, "#ops", &id, Some(&owner_did))
            .unwrap();
        let r0 = sign(&owner, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&owner, 1, "bafyA", r0.hash());
        let r2 = sign(&owner, 2, "bafyB", r1.hash());
        check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            &id,
            &[r0.clone(), r1.clone(), r2.clone()],
            &Default::default(),
        )
        .await
        .unwrap();

        // A block that carries record 2 as seen, placed by the owner at 1.
        let reordered = delivered_with_seen(&author, &r2, |cid: &str| {
            RecordSigner {
                channel_id: id.clone(),
                key: &owner,
                ingest_wall_ms: 1_001,
                ingest_logical: 0,
            }
            .sign(1, cid, r0.hash())
            .unwrap()
        });
        let e = check_seen_in(
            &path,
            &who,
            Some("did:jig:zaudience"),
            SERVER,
            &id,
            &[reordered],
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("owner of"), "{e:#}");

        let pins = Pins::load(&path).unwrap();
        assert!(pins.refusal(SERVER).is_none(), "the carrier is not refused");
        let stop = pins
            .channel_stop(&id)
            .expect("the channel is stopped")
            .clone();
        assert_eq!(stop.owner_did, owner_did);
        let bundle = EvidenceStore::new(&evidence_dir(&path))
            .get(&stop.bundle)
            .unwrap();
        assert_eq!(bundle.channel_id.as_deref(), Some(id.as_str()));
        assert!(verify(&bundle).unwrap().proven.is_some());
    }

    /// After the owner's channel moved to the carrier, a block carrying a
    /// `seen` the owner signed past the move proves nothing against anyone:
    /// the `seen` check passes over it, refuses no server and stops nothing,
    /// even under the owner's older key.
    #[tokio::test]
    async fn an_owner_seen_past_a_move_is_passed_over() {
        use base64::Engine as _;
        use jig_core::key_link::{Audience, SignedKeyLink};
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let author = jig_client::Identity::generate_for_tests(dir.path());
        let [carrier, before, owner] =
            std::array::from_fn(|_| jig_core::crypto::ed25519::generate_signing_key());
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let path = pinned(dir.path(), &carrier, None);
        let id = label_cid("bafyCreate");
        let link = base64::engine::general_purpose::STANDARD.encode(
            SignedKeyLink::sign(&before, &owner, Audience::Public, 1)
                .unwrap()
                .envelope(),
        );
        let mut pins = Pins::load(&path).unwrap();
        let carried = jig_client::pins::CarriedOwner {
            did: did(&owner),
            links: vec![link],
        };
        pins.anchor_carried(SERVER, "#ops", &id, Some(&carried))
            .unwrap();
        // The channel moved to the carrier at 2; the carrier's record 3 is
        // the head.
        let mut head = jig_client::chain::ChainHead::of(&sign(&carrier, 3, "bafyC", GENESIS_PREV));
        head.moves = vec![jig_client::chain::HeadMove {
            seq: 2,
            sequencer: did(&carrier),
        }];
        assert!(pins.advance_chain(SERVER, &id, &head).unwrap());

        // A block the owner's older key placed at 1, carrying its record 5.
        let seen = sign(&before, 5, "bafyLate", GENESIS_PREV);
        let block = delivered_with_seen(&author, &seen, |cid: &str| {
            RecordSigner {
                channel_id: id.clone(),
                key: &before,
                ingest_wall_ms: 1_001,
                ingest_logical: 0,
            }
            .sign(1, cid, GENESIS_PREV)
            .unwrap()
        });
        check_seen_in(
            &path,
            &who,
            Some("did:jig:zaudience"),
            SERVER,
            &id,
            &[block],
        )
        .await
        .unwrap();
        let pins = Pins::load(&path).unwrap();
        assert!(pins.refusal(SERVER).is_none(), "the carrier is not refused");
        assert!(pins.channel_stop(&id).is_none(), "nothing is stopped");
    }

    /// A carried channel whose owner rotated its key: records signed by the
    /// DID the owner's pinned key links lead from verify, up to the link,
    /// as a live session holds them (`Pins::carried_signers`).
    #[tokio::test]
    async fn a_carried_channels_history_follows_its_owners_key_links() {
        use base64::Engine as _;
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let [server, old, new] =
            std::array::from_fn(|_| jig_core::crypto::ed25519::generate_signing_key());
        let did = |k: &ed25519_dalek::SigningKey| {
            jig_core::Did::from_ed25519_pubkey(k.verifying_key().as_bytes()).to_did_jig_string()
        };
        let path = pinned(dir.path(), &server, None);
        let link = base64::engine::general_purpose::STANDARD.encode(
            jig_core::key_link::SignedKeyLink::sign(
                &old,
                &new,
                jig_core::key_link::Audience::Public,
                1_700_000_000,
            )
            .unwrap()
            .envelope(),
        );
        let id = label_cid("bafyCreate");
        let r0 = sign(&old, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&new, 1, "bafyA", r0.hash());

        // Without the link, the old key's record is not the owner's.
        Pins::load(&path)
            .unwrap()
            .anchor_channel(SERVER, "#ops", &id, Some(&did(&new)))
            .unwrap();
        let e = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            &id,
            std::slice::from_ref(&r0),
            &Default::default(),
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("contradicted"), "{e}");

        let owner = jig_client::pins::CarriedOwner {
            did: did(&new),
            links: vec![link],
        };
        Pins::load(&path)
            .unwrap()
            .anchor_carried(SERVER, "#ops", &id, Some(&owner))
            .unwrap();
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            &id,
            &[r0.clone(), r1.clone()],
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Verified);
        assert_eq!(head_seq(&path), Some(1));

        // Past the new key's record, the old key is retired.
        let late = sign(&old, 2, "bafyB", r1.hash());
        assert!(
            check_chain_in(&path, &who, None, SERVER, &id, &[late], &Default::default())
                .await
                .is_err()
        );
        assert_eq!(head_seq(&path), Some(1));
    }

    #[tokio::test]
    async fn history_that_forks_from_the_pin_is_refused_and_the_pin_holds() {
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let r0 = sign(&key, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&key, 1, "bafyA", r0.hash());
        let path = pinned(dir.path(), &key, Some(&r1));
        // The server signs another entry 1 and builds on it.
        let other = sign(&key, 1, "bafyOther", r0.hash());
        let e = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[other],
            &Default::default(),
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("contradicted"), "{e}");
        assert_eq!(head_seq(&path), Some(1), "a break never moves the pin");

        // Both records are kept, they prove the fork, and the server is
        // refused until accepted.
        let store = jig_client::evidence::EvidenceStore::new(&evidence_dir(&path));
        let [(id, bundle)] = store.list().unwrap().try_into().unwrap();
        assert_eq!(bundle.code, "chain-rewritten");
        assert!(
            jig_client::evidence::verify(&bundle)
                .unwrap()
                .proven
                .is_some()
        );
        assert!(e.to_string().contains(&id), "{e}");
        let pins = Pins::load(&path).unwrap();
        let refused = refuse_if_sticky(&pins, SERVER).unwrap_err().to_string();
        assert!(refused.contains("jig trust accept"), "{refused}");
        assert!(refused.contains(&id), "{refused}");
        let mut pins = pins;
        pins.accept_server(SERVER).unwrap();
        refuse_if_sticky(&pins, SERVER).unwrap();
    }

    #[tokio::test]
    async fn a_break_that_proves_nothing_is_kept_but_not_sticky() {
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let r0 = sign(&key, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&key, 1, "bafyA", r0.hash());
        let path = pinned(dir.path(), &key, Some(&r0));
        // Signed by someone else: anyone can do that.
        let stranger = jig_core::crypto::ed25519::generate_signing_key();
        let forged = sign(&stranger, 1, "bafyA", r0.hash());
        assert!(
            check_chain_in(
                &path,
                &who,
                None,
                SERVER,
                "#ops",
                &[forged],
                &Default::default()
            )
            .await
            .is_err()
        );

        // A fork against a head pinned without its record cannot be shown.
        let mut pins = Pins::load(&path).unwrap();
        let mut bare = jig_client::chain::ChainHead::of(&r1);
        bare.record = None;
        pins.advance_chain(SERVER, "#ops", &bare).unwrap();
        let other = sign(&key, 1, "bafyOther", r0.hash());
        assert!(
            check_chain_in(
                &path,
                &who,
                None,
                SERVER,
                "#ops",
                &[other],
                &Default::default()
            )
            .await
            .is_err()
        );

        let store = jig_client::evidence::EvidenceStore::new(&evidence_dir(&path));
        let codes: Vec<String> = store
            .list()
            .unwrap()
            .into_iter()
            .map(|(_, b)| b.code)
            .collect();
        assert_eq!(codes, ["chain-unsigned", "chain-rewritten"]);
        for (_, bundle) in store.list().unwrap() {
            assert_eq!(jig_client::evidence::verify(&bundle).unwrap().proven, None);
        }
        refuse_if_sticky(&Pins::load(&path).unwrap(), SERVER).unwrap();
    }

    #[tokio::test]
    async fn a_gap_the_server_does_not_fill_is_reported_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let r0 = sign(&key, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&key, 1, "bafyA", r0.hash());
        let r2 = sign(&key, 2, "bafyB", r1.hash());
        let path = pinned(dir.path(), &key, Some(&r0));
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[r2],
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Unfilled { from: 1, to: 2 });
        assert_eq!(head_seq(&path), Some(0));
    }

    #[tokio::test]
    async fn a_pin_in_an_older_format_is_re_pinned_not_called_a_fork() {
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let r0 = sign(&key, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&key, 1, "bafyA", r0.hash());
        let path = pinned(dir.path(), &key, None);
        // What a build before named formats pinned: another hash at seq 3.
        let mut pins = Pins::load(&path).unwrap();
        pins.advance_chain(
            SERVER,
            "#ops",
            &jig_client::chain::ChainHead {
                format: String::new(),
                seq: 3,
                hash: "00".repeat(32),
                ingest_wall_ms: 0,
                ingest_logical: 0,
                record: None,
                high: None,
                moves: Vec::new(),
                key_links: Vec::new(),
                gaps: Vec::new(),
                owners_unknown_from: None,
                recent: Default::default(),
            },
        )
        .unwrap();
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[r0, r1],
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Verified);
        assert_eq!(
            head_seq(&path),
            Some(1),
            "re-pinned at what the server serves"
        );
    }

    #[tokio::test]
    async fn a_current_format_pin_is_never_re_pinned() {
        // The guard is gated on the format: a server cannot use it to escape
        // a pin this build wrote.
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let r0 = sign(&key, 0, "bafyCreate", GENESIS_PREV);
        let r1 = sign(&key, 1, "bafyA", r0.hash());
        let path = pinned(dir.path(), &key, Some(&r1));
        let rewritten = sign(&key, 1, "bafyOther", r0.hash());
        assert!(
            check_chain_in(
                &path,
                &who,
                None,
                SERVER,
                "#ops",
                &[r0, rewritten],
                &Default::default()
            )
            .await
            .is_err()
        );
        assert_eq!(head_seq(&path), Some(1));
    }

    #[tokio::test]
    async fn an_unpinned_channel_has_nothing_to_hold_the_server_to() {
        let dir = tempfile::tempdir().unwrap();
        let who = jig_client::Identity::generate_for_tests(dir.path());
        let key = jig_core::crypto::ed25519::generate_signing_key();
        let r0 = sign(&key, 0, "bafyCreate", GENESIS_PREV);
        let path = dir.path().join("pins.json");
        let got = check_chain_in(
            &path,
            &who,
            None,
            SERVER,
            "#ops",
            &[r0],
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(got, ChainCheck::Unpinned);
    }

    #[test]
    fn plaintext_is_refused_except_on_this_machine() {
        for local in [
            "http://127.0.0.1:7117",
            "http://127.0.0.2:1",
            "http://localhost:7117",
            "http://[::1]:7117",
            "ws://127.0.0.1:7117",
        ] {
            assert!(refuse_remote_plaintext(local).is_ok(), "{local}");
        }
        for remote in [
            "http://example.com:7117",
            "http://10.0.0.5:7117",
            "ws://example.com",
        ] {
            let err = refuse_remote_plaintext(remote).unwrap_err().to_string();
            assert!(err.contains("jig server set https://"), "{remote}: {err}");
        }
    }
}

/// The delegations for resolving `name`. A `--nameserver`/`--authority` pair
/// given on the command line replaces the suffix's entry: the nameservers to
/// ask and the authorities whose attestations count. Without one, it is
/// `cli.toml`'s `[naming.delegations]` (or the built-in `@jig` one), and any
/// other suffix is discovered over `dns`, as for `jig ns resolve`.
pub fn delegations_for(
    cfg: &crate::config::Config,
    name: &str,
    nameservers: Vec<String>,
    authorities: Vec<String>,
) -> Result<jig_client::naming::Delegations> {
    let parsed = jig_core::naming::Name::parse(name)?;
    if nameservers.is_empty() && authorities.is_empty() {
        return crate::cmd::ns::resolve_delegations(cfg, &parsed, None);
    }
    anyhow::ensure!(
        !nameservers.is_empty() && !authorities.is_empty(),
        "a delegation needs both --nameserver and --authority"
    );
    let mut delegations = crate::config::delegations(cfg);
    delegations.config.insert(
        parsed.suffix,
        jig_client::naming::ConfigDelegation {
            authorities,
            nameservers,
        },
    );
    Ok(delegations)
}

/// Resolve `name` and hold it to this device's pin (JEP-0004 rule 17): a new
/// name is pinned, a pinned one must still match, and a change is refused
/// with the reason, both DIDs and the `jig trust accept-name` command that
/// moves the pin. Everything the resolution acted on is kept as evidence; a
/// failure to keep it fails the resolution. Warns when the pinned
/// attestation is close to expiring. Returns the resolver's verdict, after
/// pinning, so a caller can say "first contact" only on [`Verified::New`].
///
/// [`Verified::New`]: jig_client::naming::Verified::New
pub async fn verify_name(
    name: &str,
    delegations: &jig_client::naming::Delegations,
) -> Result<jig_client::naming::Verified> {
    use jig_client::naming::{NameResolver, ResolveError, Verified};
    let mut pins = Pins::load(&Pins::default_path())?;
    let evidence = jig_client::evidence::NameEvidenceDir::new(
        &jig_client::evidence::NameEvidenceDir::default_path(),
    );
    let verified = match NameResolver::new()
        .resolve(name, delegations, &pins, &evidence)
        .await
    {
        Ok(verified) => verified,
        Err(e) => {
            let hint = match &e {
                ResolveError::PinMismatch { new, .. } => Some(format!(
                    "if its holder confirms the change, `jig trust accept-name {name} --did {new}` \
                     moves the pin"
                )),
                ResolveError::SuffixRefused { suffix } => {
                    Some(crate::cmd::ns::refused_message(suffix))
                }
                _ => None,
            };
            let e = anyhow::Error::new(e);
            return Err(match hint {
                Some(hint) => e.context(hint),
                None => e,
            });
        }
    };
    let binding = match &verified {
        Verified::New(binding) | Verified::Pinned(binding) => {
            pins.pin_name(binding)?;
            binding
        }
        Verified::Rotated { binding, from } => {
            pins.accept_name(binding, binding.did())?;
            eprintln!(
                "note: {name} moved from {from} to {} along rotation links its old key signed.",
                binding.did()
            );
            binding
        }
    };
    warn_if_expiring(name, binding, chrono::Utc::now().timestamp());
    Ok(verified)
}

/// Move `name`'s pin to `confirmed`, the DID its holder confirmed out of
/// band (rule 9). The name is resolved afresh and must attest exactly that
/// DID. Returns the DID it was pinned to before.
pub async fn accept_name(
    name: &str,
    confirmed: &str,
    delegations: &jig_client::naming::Delegations,
) -> Result<Option<String>> {
    use jig_client::naming::{NameResolver, Verified};
    // Resolve as if nothing were pinned: the point is to replace the pin.
    struct Unpinned;
    impl jig_client::naming::NamePins for Unpinned {
        fn name_pin(&self, _: &jig_client::naming::NameKey) -> Option<jig_client::naming::NamePin> {
            None
        }
    }
    let evidence = jig_client::evidence::NameEvidenceDir::new(
        &jig_client::evidence::NameEvidenceDir::default_path(),
    );
    let binding = match NameResolver::new()
        .resolve(name, delegations, &Unpinned, &evidence)
        .await
        .map_err(|e| match &e {
            jig_client::naming::ResolveError::SuffixRefused { suffix } => {
                let hint = crate::cmd::ns::refused_message(suffix);
                anyhow::Error::new(e).context(hint)
            }
            _ => anyhow::Error::new(e),
        })? {
        Verified::New(b) | Verified::Pinned(b) | Verified::Rotated { binding: b, .. } => b,
    };
    let mut pins = Pins::load(&Pins::default_path())?;
    let old = pins.accept_name(&binding, confirmed)?;
    warn_if_expiring(name, &binding, chrono::Utc::now().timestamp());
    Ok(old)
}

/// How long before an attestation expires the CLI starts saying so.
const EXPIRY_WARNING_SECS: i64 = 7 * 24 * 3600;

fn warn_if_expiring(name: &str, binding: &jig_client::naming::Binding, now: i64) {
    if let Some(message) = expiry_warning(name, binding.attestation.valid_until, now) {
        eprintln!("warning: {message}");
    }
}

fn expiry_warning(name: &str, valid_until: i64, now: i64) -> Option<String> {
    let left = valid_until - now;
    (left < EXPIRY_WARNING_SECS).then(|| {
        format!(
            "{name}'s attestation expires in {} day(s); its holder should renew it, or it stops \
             resolving",
            left.max(0) / (24 * 3600)
        )
    })
}

#[cfg(test)]
mod name_tests {
    use super::*;

    #[test]
    fn an_attestation_near_expiry_is_warned_about() {
        let day = 24 * 3600;
        assert!(expiry_warning("alice@example.org", 30 * day, 0).is_none());
        let soon = expiry_warning("alice@example.org", 3 * day, 0).unwrap();
        assert!(soon.contains("3 day"), "{soon}");
    }

    #[test]
    fn a_delegation_needs_both_halves() {
        let cfg = crate::config::Config::default();
        assert!(
            !delegations_for(&cfg, "alice@example.org", vec![], vec![])
                .unwrap()
                .config
                .contains_key("example.org"),
            "a dns suffix with no flags is discovered, not configured"
        );
        assert!(
            delegations_for(&cfg, "alice@example.org", vec!["https://ns".into()], vec![]).is_err()
        );
        let d = delegations_for(
            &cfg,
            "alice@example.org",
            vec!["https://ns".into()],
            vec!["did:jig:zNs".into()],
        )
        .unwrap();
        assert_eq!(d.config["example.org"].authorities, ["did:jig:zNs"]);
    }

    #[test]
    fn without_flags_the_configured_delegation_counts() {
        let mut cfg = crate::config::Config::default();
        cfg.naming.delegations.insert(
            "example.org".into(),
            crate::config::DelegationEntry {
                authorities: vec!["did:jig:zCfg".into()],
                nameservers: vec!["https://ns.example.org".into()],
            },
        );
        let d = delegations_for(&cfg, "alice@example.org", vec![], vec![]).unwrap();
        assert_eq!(d.config["example.org"].authorities, ["did:jig:zCfg"]);
        let d = delegations_for(
            &cfg,
            "alice@example.org",
            vec!["https://other".into()],
            vec!["did:jig:zFlag".into()],
        )
        .unwrap();
        assert_eq!(
            d.config["example.org"].authorities,
            ["did:jig:zFlag"],
            "flags replace the entry"
        );
    }
}
