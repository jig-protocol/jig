//! `jig channel create` / `join` / `delete` / `list` — Phase F4 of v0.0.2
//! hello-world, plus the channel delete that F4 shipped without.
//!
//! `create #hello [--visibility open|restricted]` builds a signed
//! `channel-create` block via `jig_client::blocks::build_channel_create`,
//! POSTs it to `/api/v1/channels`, and prints the new slug + CID.
//!
//! `join #hello` builds a signed `member-add` block that adds the caller's
//! own DID and POSTs it to `/api/v1/channels/<url-escaped slug>/members`.
//!
//! `delete #hello [--yes]` builds a signed `channel-archive` block and POSTs it
//! to `/api/v1/channels/<url-escaped slug>/archive`. Owner-only, and a
//! soft delete: the server retires the channel and keeps its history.
//!
//! `list` GETs `/api/v1/channels` and pretty-prints a column-aligned table.
//!
//! ## HLC
//! The CLI has no persistent HLC clock — each invocation uses
//! `HlcTimestamp::now_wall(did)` directly. The server re-bases against its
//! own HLC on ingest (`HlcClock::update_on_receive`), so client-side wall
//! time is sufficient for v0.0.2.
//!
//! ## URL transposition
//! `[server] base_url` may be `http://`, `https://`, `ws://`, or `wss://`.
//! Channel admin endpoints + the channel-list endpoint are HTTP-only, so we
//! rewrite the scheme via [`base_http_url`] before issuing requests.

use anyhow::{Context, Result};
use base64::Engine as _;
use jig_client::blocks::{
    BuiltBlock, build_channel_archive, build_channel_promote, build_member_add,
    build_member_remove, build_with_metadata, ends, merge, seen,
};
use jig_core::tier::{JoinRole, Tier};
use jig_core::{BlockKind, HlcTimestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::cmd::common::CliContext;
use crate::cmd::secure::{ChannelInfo, Refused, Secure, mls_fields, refused};

// ============================================================================
// Helpers
// ============================================================================

/// Transpose `ws://`/`wss://` to `http://`/`https://` so we can hit REST
/// endpoints regardless of how `[server] base_url` is written. Same shape
/// as `cmd::server::well_known_url` but factored to return the base URL
/// (caller appends the path) rather than a specific endpoint.
pub(crate) fn base_http_url(base_url: &str) -> String {
    base_url
        .replace("wss://", "https://")
        .replace("ws://", "http://")
        .trim_end_matches('/')
        .to_string()
}

/// Wire shape for the admin endpoints. Matches
/// `jig_server::v0_0_2_admin::BundleSubmission`. Kept here as a local mirror
/// to avoid pulling jig-server into the CLI's dep graph.
#[derive(Debug, Serialize)]
struct BundleSubmission {
    bundle_b64: String,
    sig_b64: String,
}

fn submission_for(block: &BuiltBlock) -> BundleSubmission {
    BundleSubmission {
        bundle_b64: base64::engine::general_purpose::STANDARD.encode(block.canonical_bytes()),
        sig_b64: base64::engine::general_purpose::STANDARD.encode(&block.sender_sig),
    }
}

#[derive(Debug, Deserialize)]
struct AdminResult {
    block_cid: String,
}

/// A channel-op POST the server answered with a non-2xx status.
#[derive(Debug)]
struct ChannelOpError {
    url: String,
    status: reqwest::StatusCode,
    body: String,
}

impl std::fmt::Display for ChannelOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "POST {} returned {}: {}",
            self.url, self.status, self.body
        )
    }
}

impl std::error::Error for ChannelOpError {}

impl ChannelOpError {
    fn is_channel_exists(&self) -> bool {
        is_channel_exists(self.status, &self.body)
    }

    /// The server's error `code`, if the body carries one.
    fn code(&self) -> Option<String> {
        error_code(&self.body)
    }
}

/// The `code` field of a JSON error body.
fn error_code(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["code"].as_str().map(str::to_string))
}

/// Whether a channel-create refusal means "that slug is already taken".
/// Servers before the `CHANNEL_EXISTS` code answered with a 500 carrying the
/// SQLite constraint text, so that exact shape counts too.
fn is_channel_exists(status: reqwest::StatusCode, body: &str) -> bool {
    let code = error_code(body);
    match status {
        reqwest::StatusCode::CONFLICT => code.as_deref() == Some("CHANNEL_EXISTS"),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR => {
            body.contains("UNIQUE constraint failed: channels.slug")
        }
        _ => false,
    }
}

const CHANNEL_OPS_PREFIX: &str = "/api/v1/channels";

/// POST a signed channel-op block to `<base><prefix><suffix>`, where `suffix`
/// is `""`, `/<slug>/members` or `/<slug>/archive`.
async fn post_channel_op(base: &str, suffix: &str, block: &BuiltBlock) -> Result<AdminResult> {
    let http = crate::cmd::trust::http(base, std::time::Duration::from_secs(15)).await?;
    let submission = submission_for(block);

    let url = format!("{base}{CHANNEL_OPS_PREFIX}{suffix}");
    let resp = http
        .post(&url)
        .json(&submission)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = jig_client::limits::error_text(resp).await;
        return Err(ChannelOpError { url, status, body }.into());
    }
    jig_client::limits::json_capped(resp, jig_client::limits::MAX_DOCUMENT_BYTES)
        .await
        .with_context(|| format!("reading the {url} response"))
}

// ============================================================================
// create
// ============================================================================

/// The tier a new channel gets, and its `join` role for `server` and
/// `shared` (JEP-0014).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierChoice {
    pub tier: Tier,
    pub join: Option<JoinRole>,
}

impl TierChoice {
    pub const PRIVATE: TierChoice = TierChoice {
        tier: Tier::Private,
        join: None,
    };
}

/// Resolve `jig channel create`'s flags to a tier.
///
/// `--tier` names it. Without it, the older flags mean what they always did,
/// as JEP-0014 rule 21 reads such channels: `--visibility restricted` is
/// `private`, `--encrypted` open is `server` with `join = guest`, and
/// `--visibility open` is `public`. With no flag at all a channel is
/// `private`: encrypted, and joined only by being added.
pub fn choose_tier(
    tier: Option<&str>,
    join: Option<&str>,
    visibility: Option<&str>,
    encrypted: bool,
) -> Result<TierChoice> {
    let join = join
        .map(|j| j.trim().to_lowercase().parse::<JoinRole>())
        .transpose()
        .map_err(|e| anyhow::anyhow!("--join must be `member` or `guest`: {e}"))?;
    let choice = match tier {
        Some(tier) => {
            if visibility.is_some() || encrypted {
                anyhow::bail!(
                    "--tier says what --visibility and --encrypted used to; pass --tier alone"
                );
            }
            let tier = tier.trim().to_lowercase().parse::<Tier>().map_err(|_| {
                anyhow::anyhow!(
                    "--tier must be `private`, `server`, `shared` or `public` (got `{tier}`)"
                )
            })?;
            TierChoice {
                tier,
                join: tier.takes_join().then(|| join.unwrap_or_default()),
            }
        }
        None => match (visibility.map(|v| v.trim().to_lowercase()), encrypted) {
            (None, false) => TierChoice::PRIVATE,
            (Some(v), _) if v == "restricted" => TierChoice::PRIVATE,
            (Some(v), _) if v != "open" => {
                anyhow::bail!("--visibility must be `open` or `restricted` (got `{v}`)")
            }
            (_, true) => TierChoice {
                tier: Tier::Server,
                join: Some(join.unwrap_or(JoinRole::Guest)),
            },
            (Some(_), false) => TierChoice {
                tier: Tier::Public,
                join: None,
            },
        },
    };
    if join.is_some() && !choice.tier.takes_join() {
        anyhow::bail!(
            "--join is for `server` and `shared` channels, not `{}`",
            choice.tier
        );
    }
    Ok(choice)
}

/// What a channel of `tier` means to the people in it, shown wherever the
/// channel is (JEP-0014 rule 5 asks it of `public`).
pub fn tier_label(tier: &str) -> String {
    match tier {
        "public" => "public: anyone, including the server operator, can read it".to_string(),
        "private" => "private, end-to-end encrypted".to_string(),
        "server" | "shared" => format!("{tier}, end-to-end encrypted"),
        "frozen" => "frozen: read-only, created unencrypted before channel tiers".to_string(),
        other => other.to_string(),
    }
}

/// The channels a new one links to (JEP-0014): the 1:1 a group grows from
/// (rule 19), or the frozen channel it succeeds (rule 23). Each is a slug this
/// server lists, or a channel id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChannelLinks {
    pub from_dm: Option<String>,
    pub successor_of: Option<String>,
}

/// The channel id `channel` names: a channel id as given, or the id of the
/// channel this server lists under the slug.
async fn channel_id_of(secure: &Secure, channel: &str) -> Result<String> {
    if !channel.starts_with('#') {
        return Ok(channel.to_string());
    }
    secure
        .channel(channel)
        .await?
        .map(|info| info.id)
        .filter(|id| !id.is_empty())
        .with_context(|| format!("{channel} is not a channel this server lists to you"))
}

/// Whether the server granted `tiers` in the welcome of a connection that
/// asked for them (JEP-0014 rule 1).
async fn server_has_tiers(ctx: &CliContext) -> Result<bool> {
    let server = ctx.server_url()?;
    let client = crate::cmd::secure::connect_pinned(&server, ctx.identity()?)
        .await
        .with_context(|| {
            format!("connecting to {server} to see whether it supports channel tiers")
        })?;
    Ok(client.welcome().is_some_and(|w| w.capabilities.tiers))
}

/// JEP-0014 rule 18: a 1:1 stays a pair. It takes the other of its two
/// people (`jig dm` adds them on first use); anyone else means a new group
/// linked to it, which the server would require anyway.
fn refuse_growing_a_dm(slug: &str, me: &str, who: &str) -> Result<()> {
    if jig_core::slug::reserved_class(slug) == Some(jig_core::slug::SlugClass::Dm)
        && jig_core::dm::dm_slug(me, who) != slug
    {
        anyhow::bail!(
            "{slug} is a 1:1 and stays one. To talk as a group, make a new channel linked to it: \
             `jig channel create '#group' --from-dm {slug}`, then `jig channel add '#group'` \
             each of you"
        );
    }
    Ok(())
}

/// Rule 5: the creator confirms a `public` channel before it is signed.
fn public_confirmed(slug: &str, yes: bool, stdin_is_tty: bool) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if !stdin_is_tty {
        anyhow::bail!(
            "{slug} would be public: anyone, including the server operator, can read it. \
             Pass --yes to confirm (stdin is not a terminal, so there is nobody to ask)"
        );
    }
    use std::io::Write;
    print!(
        "{slug} will be public: anyone, including the server operator, can read it. Create it? [y/N] "
    );
    std::io::stdout().flush().ok();
    let mut answer = String::new();
    std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut answer)
        .context("reading confirmation from stdin")?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// Apply `jig channel create <slug> [--tier ...] [--exist-ok]`.
///
/// Builds a signed channel-create block, POSTs it to
/// `/api/v1/channels`, and prints the new channel slug + block CID
/// on success. A taken slug is an error unless `exist_ok`, in which case it
/// is reported and treated as success (the channel's existing tier and
/// owner are left as they are).
pub async fn create(
    ctx: &CliContext,
    slug: String,
    choice: TierChoice,
    exist_ok: bool,
    yes: bool,
    links: ChannelLinks,
) -> Result<()> {
    if choice.tier == Tier::Public {
        use std::io::IsTerminal;
        if !public_confirmed(&slug, yes, std::io::stdin().is_terminal())? {
            anyhow::bail!("not created: {slug} was not confirmed as public");
        }
    }
    let mut extra = json!({});
    if links.from_dm.is_some() || links.successor_of.is_some() {
        let secure = Secure::open(ctx)?;
        if let Some(dm) = &links.from_dm {
            extra["from_dm"] = json!(channel_id_of(&secure, dm).await?);
        }
        if let Some(old) = &links.successor_of {
            extra["successor_of"] = json!(channel_id_of(&secure, old).await?);
        }
    }
    create_with(ctx, &slug, choice, exist_ok, extra).await?;

    // A freshly created channel is almost always the one the operator wants
    // to talk in next; without this, a bare `jig send hi` still goes to
    // `#general` and the message appears to vanish.
    if let Err(e) = remember_default_channel(ctx, &slug) {
        eprintln!("warning: channel created but default_channel not saved: {e:#}");
    } else {
        println!("  default channel is now {slug}");
    }
    Ok(())
}

/// The DID the configured server proved at the handshake, now: a connection
/// checks it against the pin and follows the server's key links, so a
/// rotated key is the current one.
async fn verified_server_did(ctx: &CliContext) -> Result<String> {
    let server = ctx.server_url()?;
    let client = crate::cmd::secure::connect_pinned(&server, ctx.identity()?)
        .await
        .with_context(|| format!("connecting to {server}"))?;
    client
        .welcome()
        .map(|w| w.server_did.clone())
        .with_context(|| format!("{server} sent no welcome to name its DID"))
}

/// Create a channel; `extra` is merged into the creation block's metadata.
/// Returns whether this call created it (`false`: it already existed and
/// `exist_ok` was set).
pub(crate) async fn create_with(
    ctx: &CliContext,
    slug: &str,
    choice: TierChoice,
    exist_ok: bool,
    extra: serde_json::Value,
) -> Result<bool> {
    let visibility = choice.tier.legacy_visibility().to_string();
    let encrypted = choice.tier.is_encrypted();
    // A server that predates tiers ignores `tier` and reads a `server` or
    // `shared` channel as open: any authenticated caller could join it
    // (JEP-0014 rule 1). Only one that granted `tiers` gets those tiers.
    if matches!(choice.tier, Tier::Server | Tier::Shared) && !server_has_tiers(ctx).await? {
        anyhow::bail!(
            "this server does not support channel tiers, so it would let anyone join a `{}` \
             channel; create a `private` one instead",
            choice.tier
        );
    }
    let mut tier = json!({"tier": choice.tier.as_str()});
    if let Some(join) = choice.join {
        tier["join"] = json!(join.as_str());
    }

    let id = ctx.identity()?;
    // The block names the server it is created on, and is valid there only:
    // its DID as this device verified it at the handshake.
    let sequencer = verified_server_did(ctx).await?;
    let hlc = HlcTimestamp::now_wall(id.did().clone());
    let mut meta = json!({
        "slug": slug,
        "visibility": visibility,
        "sequencer": sequencer,
    });
    merge(&mut meta, tier);
    merge(&mut meta, extra);

    // An encrypted channel is one MLS group, started here with the creator
    // alone in it; its epoch-0 public state rides the creation block.
    // The group is filed under its channel's id (#432), which is the CID of
    // the creation block that carries the group's public state: until that
    // block is taken, under a name no channel has.
    let pending = format!("creating:{slug}");
    let (secure, _held) = if encrypted {
        let secure = Secure::open(ctx)?;
        // Held until the create is settled, so a second `create` racing this
        // one cannot discard the group this one is about to publish.
        let held = secure.hold(slug).await?;
        let already = || -> Result<bool> {
            if exist_ok {
                println!("channel already exists: {slug}");
                return Ok(false);
            }
            anyhow::bail!("this device already holds the group for {slug}")
        };
        // The channel this server orders under the slug, not one it carries
        // for another server under the same slug.
        if let Some(own) = secure.own_key(slug)
            && secure.session.has_group(secure.server(), &own)?
        {
            return already();
        }
        if secure.session.has_group(secure.server(), &pending)? {
            // This server's own channel under the slug: one it carries for
            // another server is not the create this device left pending.
            if let Some(info) = secure.own_channel(slug).await? {
                // A create the server never answered, and took: only if the
                // channel was created with this group (#455). Another device
                // under this identity may have created the slug with its own.
                // A channel created unencrypted names no group: not this one.
                let listed = secure.created_group_id(&info).await?;
                let held = secure.session.group_id(secure.server(), &pending)?;
                if listed.is_some() && held == listed {
                    secure
                        .session
                        .rename_group(secure.server(), &pending, &info.id)?;
                    return already();
                }
                secure.session.discard_group(secure.server(), &pending)?;
                let exists = format!(
                    "{slug} already exists, created from another device. To take part in it \
                     here, run `jig channel join {slug}`"
                );
                if exist_ok {
                    println!("channel already exists: {slug}");
                    eprintln!("note: {exists}");
                    return Ok(false);
                }
                anyhow::bail!(exists);
            }
            // Left over from a create the server never answered and never took.
            secure.session.discard_group(secure.server(), &pending)?;
        }
        let created = secure.session.create_group(secure.server(), &pending)?;
        merge(
            &mut meta,
            json!({
                "suite": "mls",
                "mls_group_info": base64::engine::general_purpose::STANDARD.encode(&created.group_info),
                "mls_ratchet_tree": base64::engine::general_purpose::STANDARD.encode(&created.ratchet_tree),
            }),
        );
        if let Err(e) = secure.ensure_key_packages().await {
            eprintln!("warning: MLS key packages not published: {e:#}");
        }
        (Some(secure), Some(held))
    } else {
        (None, None)
    };
    let block = build_with_metadata(&id, BlockKind::ChannelCreate, hlc, meta);

    let base = base_http_url(&ctx.server_url()?);
    let mut outcome = post_channel_op(&base, "", &block).await;
    if let (Err(e), Some(secure)) = (&outcome, &secure) {
        if e.downcast_ref::<ChannelOpError>()
            .is_some_and(|c| c.status.is_client_error())
        {
            secure.session.discard_group(secure.server(), &pending)?;
        } else {
            // No answer, or none to trust: the server may have created it
            // anyway, and then the group is the only copy of the channel's
            // keys. Keep it unless the server says the channel is not ours;
            // if it cannot say, the next create tidies up.
            match member_role(secure, slug, &id.did_string()).await {
                Ok(Some(role)) if role == "owner" => {
                    outcome = Ok(AdminResult {
                        block_cid: block.cid(),
                    })
                }
                Ok(_) => secure.session.discard_group(secure.server(), &pending)?,
                Err(_) => {}
            }
        }
    }
    let label = tier_label(choice.tier.as_str());
    match outcome {
        Ok(result) => {
            if let Some(secure) = &secure {
                secure
                    .session
                    .rename_group(secure.server(), &pending, &result.block_cid)?;
            }
            println!("channel created: {slug} ({label})");
            println!("  block_cid: {}", result.block_cid);
            Ok(true)
        }
        Err(e)
            if e.downcast_ref::<ChannelOpError>()
                .is_some_and(|c| c.code().as_deref() == Some("RESTRICTED_REQUIRES_MLS")) =>
        {
            Err(e.context(format!(
                "the server will not create {slug} unencrypted: restricted channels are \
                 end-to-end encrypted. For plaintext, make it open (`--visibility open`)"
            )))
        }
        Err(e)
            if e.downcast_ref::<ChannelOpError>()
                .is_some_and(ChannelOpError::is_channel_exists) =>
        {
            if !exist_ok {
                anyhow::bail!(
                    "channel {slug} already exists on this server (pass --exist-ok to treat that as success)"
                );
            }
            println!("channel already exists: {slug}");
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Resolve who a command is about to a canonical DID, in order:
/// 1. a `did:jig:` DID;
/// 2. a `[contacts]` name;
/// 3. an `alias@suffix`, verified against the suffix's authority and held to
///    this device's name pin (JEP-0004). A new name is pinned and the DID and
///    the nameserver that vouched for it are printed; a name whose DID
///    changed is refused. There is no fallback to an unverified answer.
pub(crate) async fn resolve_who(ctx: &CliContext, who: &str) -> Result<String> {
    Ok(resolve_who_reachable(ctx, who).await?.0)
}

/// [`resolve_who`], with the DID's reachability record when `who` was a
/// name and the nameserver served one the DID signed.
async fn resolve_who_reachable(
    ctx: &CliContext,
    who: &str,
) -> Result<(String, Option<jig_core::naming::ReachabilityRecord>)> {
    let who = who.trim();
    if who.starts_with("did:jig:") {
        return Ok((canonical_did(who)?, None));
    }
    let matches: Vec<&String> = ctx
        .effective()
        .contacts
        .iter()
        .filter(|(_, name)| name.eq_ignore_ascii_case(who))
        .map(|(did, _)| did)
        .collect();
    match matches.as_slice() {
        // A hand-edited `[contacts]` entry may spell the DID differently;
        // everything downstream (DM slugs, membership) compares canonical ones.
        [did] => {
            let did = canonical_did(did)
                .with_context(|| format!("the `[contacts]` entry for `{who}`"))?;
            return Ok((did, None));
        }
        [] => {}
        _ => anyhow::bail!("more than one contact is called `{who}`; pass the DID"),
    }
    if !who.contains('@') {
        anyhow::bail!(
            "`{who}` is not a did:jig, a name in [contacts] or an alias@suffix; pass the DID"
        );
    }
    let name = jig_core::naming::Name::parse(who)
        .with_context(|| format!("`{who}` is not a valid alias@suffix"))?;
    let delegations = crate::config::delegations(ctx.effective());
    // On a changed DID, verify_name's error already names both DIDs and the
    // `jig trust accept-name` command; this adds only that nothing went out.
    let verified = crate::cmd::trust::verify_name(&name.as_alias(), &delegations)
        .await
        .with_context(|| format!("nothing was sent to {}", name.as_alias()))?;
    let binding = match verified {
        jig_client::naming::Verified::New(binding) => {
            eprintln!(
                "{} is {} (vouched for by {}); pinned on first use",
                name.as_alias(),
                binding.did(),
                binding.attestation.ns_did
            );
            binding
        }
        jig_client::naming::Verified::Pinned(binding)
        | jig_client::naming::Verified::Rotated { binding, .. } => binding,
    };
    let did = canonical_did(binding.did())?;
    // The client kept the record only if the DID signed it; it must also be
    // the record of the DID the name verified to.
    let reach = binding.reachability.filter(|r| r.did == did);
    Ok((did, reach))
}

/// The canonical spelling of a key-derived `did:jig` a person typed: the one
/// the server writes into rows and the one DM slugs are derived from.
fn canonical_did(did: &str) -> Result<String> {
    jig_core::Did::canonicalize(did)
        .map(|d| d.to_did_jig_string())
        .map_err(|_| anyhow::anyhow!("`{did}` is not a valid did:jig"))
}

// ============================================================================
// add / kick / leave / promote / members
// ============================================================================

/// The channel as the caller sees it, or an error saying why not.
async fn visible_channel(secure: &Secure, slug: &str) -> Result<ChannelInfo> {
    secure
        .channel(slug)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no channel {slug} that you can see on this server"))
}

/// Apply `jig channel add <slug> <who> [--via <server-url>]`. Owner only. On
/// an encrypted channel this fetches one of the member's key packages and
/// commits their addition; the welcome rides the same block.
///
/// The package comes from this server when the member stocked it here, and
/// otherwise from a custodian of theirs (JEP-0005 rule 21): a server their
/// reachability record lists, the record coming from the nameserver that
/// verified their name or from the server `via`.
pub async fn add(ctx: &CliContext, slug: String, who: String, via: Option<String>) -> Result<()> {
    let (did, reach) = resolve_who_reachable(ctx, &who).await?;
    refuse_growing_a_dm(&slug, &ctx.identity()?.did_string(), &did)?;
    let secure = Secure::open(ctx)?;
    let info = visible_channel(&secure, &slug).await?;
    let id = secure.identity();
    let added = async {
        if info.encrypted() {
            let kp = member_key_package(&secure, &info, &did, reach, via.as_deref()).await?;
            // No add into a group that still holds a linked-away leaf, one
            // linked since this device last read the channel included.
            secure.sync_and_settle_links(&slug).await?;
            let server = secure.server().to_string();
            secure
                .commit(
                    &slug,
                    |s, key| Ok(s.prepare_add(&server, key, &kp, &did)?),
                    |c| {
                        let mut meta = json!({"channel": slug, "member_did": did});
                        merge(&mut meta, mls_fields(c));
                        build_with_metadata(id, BlockKind::MemberAdd, now(id), meta)
                    },
                )
                .await
        } else {
            let block = build_member_add(id, &slug, &did, now(id));
            secure.submit(&block).await
        }
    };
    // Final for this channel: its sequencer refuses the member-add whichever
    // server the package came from (JEP-0017 rule 18).
    let cid = added.await.map_err(|e| {
        if crate::cmd::secure::local_adds_ended(&e) {
            e.context(format!(
                "{did} ended local adds at the server that sequences {slug}: they can join it \
                 themselves, but nobody can add them; nothing was changed"
            ))
        } else {
            e
        }
    })?;
    println!("added {did} to {slug}");
    println!("  block_cid: {cid}");
    Ok(())
}

/// One of `did`'s key packages to add them to `info`: from this server's
/// stock, or failing that from their custodians ([`Secure::key_package_from_custodians`]).
async fn member_key_package(
    secure: &Secure,
    info: &ChannelInfo,
    did: &str,
    reach: Option<jig_core::naming::ReachabilityRecord>,
    via: Option<&str>,
) -> Result<Vec<u8>> {
    let local = match secure.take_key_package(did).await {
        Ok(kp) => return Ok(kp),
        Err(e) => e,
    };
    let no_package = local
        .downcast_ref::<Refused>()
        .is_some_and(|r| r.code == "NO_KEY_PACKAGE");
    if !no_package {
        return Err(local.context(format!("fetching a key package for {did}")));
    }
    let record = match (via, reach) {
        (Some(via), _) => crate::cmd::secure::custodians_via(via, did, secure.identity())
            .await
            .with_context(|| format!("asking {via} where {did} keeps key packages"))?,
        (None, Some(record)) => record,
        (None, None) => anyhow::bail!(
            "{did} has no key packages on this server, and nothing says where else to ask. \
             Add them by their verified name, or pass `--via <server-url>` naming a server \
             they use"
        ),
    };
    secure
        .key_package_from_custodians(did, &info.id, &record)
        .await
}

/// Apply `jig channel kick <slug> <who>`. Owner only.
pub async fn kick(ctx: &CliContext, slug: String, who: String) -> Result<()> {
    let did = resolve_who(ctx, &who).await?;
    let secure = Secure::open(ctx)?;
    let info = visible_channel(&secure, &slug).await?;
    let cid = remove_member(&secure, &slug, &info, &did).await?;
    println!("removed {did} from {slug}");
    println!("  block_cid: {cid}");
    Ok(())
}

/// Remove `did` from the channel: a `member-remove`, carrying the commit
/// that takes its leaf out of the group on an encrypted channel. It names
/// the membership it ends (`ends`, JEP-0002 rule 11), read from the members
/// listing just before it is written; against a server that lists no
/// `since`, it names none.
async fn remove_member(
    secure: &Secure,
    slug: &str,
    info: &ChannelInfo,
    did: &str,
) -> Result<String> {
    let id = secure.identity();
    let since = member_since(secure, slug, did).await?;
    if info.encrypted() {
        let server = secure.server().to_string();
        secure
            .commit(
                slug,
                |s, key| Ok(s.prepare_remove(&server, key, did)?),
                |c| {
                    let mut extra = mls_fields(c);
                    merge(&mut extra, ends(since.as_deref()));
                    // Read for each attempt: a retry after a stale epoch
                    // carries the head this device holds by then.
                    let seen_record = crate::cmd::secure::seen_for(&server, slug);
                    merge(&mut extra, seen(seen_record.as_ref()));
                    build_member_remove(id, slug, did, extra, now(id))
                },
            )
            .await
    } else {
        let mut meta = ends(since.as_deref());
        merge(
            &mut meta,
            seen(crate::cmd::secure::seen_for(secure.server(), slug).as_ref()),
        );
        secure
            .submit(&build_member_remove(id, slug, did, meta, now(id)))
            .await
    }
}

/// Apply `jig channel prune <channel> --via <server-did> [--yes]`: after
/// `via` stopped carrying the channel, remove the members who reached it only
/// through `via` ([`crate::cmd::prune`]). Without `yes` it only says what it
/// would do. Against the channel's own server, which alone saw which server
/// relayed each member's writes.
pub async fn prune(ctx: &CliContext, slug: String, via: String, yes: bool) -> Result<()> {
    use crate::cmd::prune::{Share, Verdict};
    let via = canonical_did(&via)?;
    let secure = Secure::open(ctx)?;
    let info = visible_channel(&secure, &slug).await?;
    let server_did = secure.server_did().await?;
    // The pin says who orders the channel, proven when it was pinned; the
    // listing alone is the server's word.
    let pins = jig_client::pins::Pins::load(&jig_client::pins::Pins::default_path())?;
    let ordered_here = pins
        .channel(secure.server(), &slug)
        .is_some_and(|pin| pin.sequencer.as_deref().is_none_or(|s| s == server_did));
    if !ordered_here {
        anyhow::bail!(
            "{slug} is ordered by {}, not by this server: run prune against the channel's \
             own server, the one that saw which server relayed each member's writes",
            info.sequencer
        );
    }
    let (records, complete) = secure.contract_records(&slug).await?;
    match crate::cmd::prune::share_with(&records, &info.id, &server_did, &via) {
        Share::Ended => {}
        Share::Live => anyhow::bail!(
            "{via} still carries {slug}; end the share first with \
             `jig channel unshare {} {via}`",
            shell_word(&slug)
        ),
        Share::Never if complete => anyhow::bail!(
            "{slug}'s log holds no share with {via} accepted by this server ({server_did}); \
             nothing removed. If this server's key has rotated or the channel has moved, prune \
             cannot judge its members: remove them with `jig channel kick`"
        ),
        Share::Never => anyhow::bail!(
            "no share of {slug} with {via} accepted by this server in the newest {} blocks of \
             its log; nothing removed. Prune cannot judge its members: remove them with \
             `jig channel kick`",
            crate::cmd::secure::MAX_CATCH_UP_PAGES * crate::cmd::secure::MAX_HISTORY_PAGE
        ),
    }

    let verdicts = judge_now(&secure, &slug, &via, None).await?;
    let contacts = &ctx.effective().contacts;
    let mut removing = Vec::new();
    for (did, verdict) in &verdicts {
        let name = contacts.get(did).map(String::as_str).unwrap_or("");
        match verdict {
            Verdict::Remove(why) => {
                println!("remove  {name:<16}  {did}  ({why})");
                removing.push(did.clone());
            }
            Verdict::Keep(why) => println!("keep    {name:<16}  {did}  ({why})"),
        }
    }
    if removing.is_empty() {
        println!("no one in {slug} reached it only through {via}");
        return Ok(());
    }
    if !yes {
        println!(
            "nothing removed; run `jig channel prune {} --via {via} --yes` to remove {}",
            shell_word(&slug),
            if removing.len() == 1 {
                "them".to_string()
            } else {
                format!("these {}", removing.len())
            }
        );
        return Ok(());
    }
    for did in removing {
        // Judged again just before its removal, from the membership as it is
        // now and this member's own reachability record: a member who has
        // since written here directly, or been listed elsewhere, is kept. The
        // server does not check this on `member-remove`, so a write that
        // lands between this check and the removal is not seen.
        let now = judge_now(&secure, &slug, &via, Some(&did)).await?;
        if !now
            .iter()
            .any(|(d, v)| *d == did && matches!(v, Verdict::Remove(_)))
        {
            println!("kept    {did}  (no longer reached {slug} only through {via})");
            continue;
        }
        let cid = remove_member(&secure, &slug, &info, &did)
            .await
            .with_context(|| {
                format!(
                    "removing {did}; those listed after it were not removed. Each removal \
                     printed above landed; run `jig channel prune {} --via {via} --yes` \
                     again to finish: it judges from the membership as it is now",
                    shell_word(&slug)
                )
            })?;
        println!("removed {did}  (block_cid: {cid})");
    }
    Ok(())
}

/// The prune verdict for each member of `slug`, from its membership and
/// reachability records as this server holds them now. With `only`, the
/// reachability record of that member alone is read, so only its verdict is
/// to be used.
async fn judge_now(
    secure: &Secure,
    slug: &str,
    via: &str,
    only: Option<&str>,
) -> Result<Vec<(String, crate::cmd::prune::Verdict)>> {
    use crate::cmd::prune::Member;
    let body: MembersResponse = secure
        .get_json(&format!(
            "/api/v1/channels/{}/members",
            escape_slug_for_url(slug)
        ))
        .await?;
    let canonical = |d: &str| canonical_did(d).unwrap_or_else(|_| d.to_string());
    let members: Vec<Member> = body
        .members
        .into_iter()
        .map(|m| Member {
            did: canonical(&m.did),
            role: m.role,
            last_via: m.last_via.as_deref().map(canonical),
        })
        .collect();
    let me = secure.identity().did_string();
    let mut reach = std::collections::HashMap::new();
    for m in members
        .iter()
        .filter(|m| m.last_via.as_deref() == Some(via))
        .filter(|m| only.is_none_or(|did| m.did == did))
    {
        if let Some(servers) = reach_servers(secure, &m.did).await? {
            reach.insert(m.did.clone(), servers);
        }
    }
    Ok(crate::cmd::prune::judge(&members, via, &me, &reach))
}

/// `s` as one shell word: as it is when it holds only characters no shell
/// treats specially, else single-quoted. A slug starts with `#`, which a
/// shell reads as the start of a comment.
fn shell_word(s: &str) -> std::borrow::Cow<'_, str> {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:@=+,%".contains(c));
    if plain {
        s.into()
    } else {
        format!("'{}'", s.replace('\'', "'\\''")).into()
    }
}

/// The servers `did`'s reachability record lists, if this server keeps one
/// that `did` signed. `None` when it keeps none.
async fn reach_servers(secure: &Secure, did: &str) -> Result<Option<Vec<String>>> {
    use base64::Engine as _;
    match secure
        .get_json::<crate::cmd::secure::RecordBody>(&format!("/api/v1/reach/{did}"))
        .await
    {
        Ok(body) => Ok(base64::engine::general_purpose::STANDARD
            .decode(body.record_b64)
            .ok()
            .and_then(|e| jig_core::naming::ReachabilityRecord::from_envelope(&e).ok())
            .filter(|r| r.did == did)
            .map(|r| r.servers.into_iter().map(|(server, _)| server).collect())),
        Err(e)
            if e.downcast_ref::<Refused>()
                .is_some_and(|r| matches!(r.status, 403 | 404)) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Apply `jig channel leave <slug>`. The owner archives instead.
///
/// On an encrypted channel this device drops its copy of the group at once,
/// and the server stops delivering to it; the next member online commits the
/// leaf out of the tree (a member cannot commit its own removal in MLS).
pub async fn leave(ctx: &CliContext, slug: String) -> Result<()> {
    let secure = Secure::open(ctx)?;
    let key = secure.pin(&slug).await?;
    let id = secure.identity();
    let me = id.did_string();
    let since = member_since(&secure, &slug, &me).await?;
    let cid = secure
        .submit(&build_member_remove(
            id,
            &slug,
            &me,
            {
                let mut meta = ends(since.as_deref());
                merge(
                    &mut meta,
                    seen(crate::cmd::secure::seen_for(secure.server(), &slug).as_ref()),
                );
                meta
            },
            now(id),
        ))
        .await?;
    secure.session.discard_group(secure.server(), &key)?;
    println!("left {slug}");
    println!("  block_cid: {cid}");
    Ok(())
}

/// Apply `jig channel promote <slug>`: restricted → open. Owner only. On an
/// encrypted channel, newcomers then join by external commit — the content
/// stays end-to-end encrypted, only who may join changes.
pub async fn promote(ctx: &CliContext, slug: String) -> Result<()> {
    let secure = Secure::open(ctx)?;
    let id = secure.identity();
    let cid = secure
        .submit(&build_channel_promote(id, &slug, now(id)))
        .await?;
    println!("{slug} is now open");
    println!("  block_cid: {cid}");
    Ok(())
}

/// The step left to the target server's operator, unless its peer entry for
/// this server accepts offers by itself (`offers = "accept"`).
const ACCEPT_STEP: &str = "its operator accepts with `jig-server contracts list`, then \
                           `jig-server contracts accept <offer-id>`, unless its \
                           [[federation.peers]] entry for this server says offers = \"accept\"";

/// Apply `jig channel share <slug> <server-did> --grant <grant>` (JEP-0005
/// rule 7). The server decides whether the caller may share, and offers the
/// channel only to one of its configured peers; a share naming any other
/// server is refused in the channel's log (`NOT_A_PEER`).
pub async fn share(ctx: &CliContext, slug: String, to: String, grant: String) -> Result<()> {
    let to = canonical_did(&to)?;
    let grant = jig_core::contract::Grant::parse(&grant)
        .map_err(|_| anyhow::anyhow!("--grant is read, write or member, not `{grant}`"))?;
    let secure = Secure::open(ctx)?;
    // Which channels may cross servers is the server's call (JEP-0014 rules
    // 12, 13): it refuses a share of one whose tier keeps it on one server.
    let info = visible_channel(&secure, &slug).await?;
    let id = secure.identity();
    let cid = secure
        .submit(&jig_client::blocks::build_channel_share(
            id,
            &slug,
            &to,
            grant,
            now(id),
        ))
        .await?;
    println!("asked to share {slug} with {to} ({} grant)", grant.as_str());
    println!("  block_cid: {cid}");
    println!(
        "  this server offers it if {to} is one of its [[federation.peers]], and records \
         NOT_A_PEER in the channel otherwise; {ACCEPT_STEP}"
    );
    if !info.id.is_empty() {
        // A slug names a channel only on the server that sequences it
        // (JEP-0005 rule 1): there, the channel is known by its id.
        println!("  on that server, read it by its id: jig read {}", info.id);
    }
    Ok(())
}

/// What the server a channel moves to answers for its move accept
/// (`POST /api/v1/channels/{channel}/move-accept`).
#[derive(Debug, Deserialize)]
struct MoveAccept {
    sequencer: String,
    accept: String,
    head_seq: u64,
    head_hash: String,
}

/// Whether the move may go ahead, given what the channel's current
/// sequencer's welcome lists (`None`: it did not answer). Only a sequencer
/// that answers and lists `sequencer-set` learns of the move. One that does
/// not, or that cannot be told because it did not answer, would go on
/// taking writes the channel then loses (JEP-0005 rule 11a): refused, unless
/// the caller states that server is gone (DJ 2026-11-26). A blip that hides
/// a live server must not split its channel.
fn old_sequencer_allows_the_move(
    server: &str,
    kinds: Option<&[String]>,
    unreachable: bool,
) -> Result<()> {
    let kind = BlockKind::SequencerSet.as_str();
    if unreachable {
        return Ok(());
    }
    match kinds {
        Some(kinds) if kinds.iter().any(|k| k == kind) => Ok(()),
        Some(_) => anyhow::bail!(
            "{server} sequences the channel and answers, but does not implement `{kind}`: it \
             would never learn of the move, and would go on taking writes the channel then \
             loses. Move it once that server is upgraded, or pass \
             --old-sequencer-unreachable if no one can reach it any more"
        ),
        None => anyhow::bail!(
            "{server} sequences the channel and could not be reached, so it cannot be told of \
             the move. Try again, or pass --old-sequencer-unreachable if it is gone: then \
             followers on versions before moves stall at the move without notice"
        ),
    }
}

/// Apply `jig channel move <channel-id> --to <url>` (JEP-0005 rule 11a): ask
/// the server at `to`, which carries the channel, for its move accept; sign
/// the `sequencer-set` naming it and citing the head it holds; and submit it
/// there. The configured server is the channel's current sequencer.
pub async fn move_channel(
    ctx: &CliContext,
    channel_id: String,
    to: String,
    old_sequencer_unreachable: bool,
) -> Result<()> {
    let identity = ctx.identity()?;
    let old = ctx.server_url()?;
    let kinds = match crate::cmd::secure::connect_unpinned(&old, identity.duplicate()).await {
        Ok(client) => client.welcome().map(|w| w.capabilities.block_kinds.clone()),
        Err(e) => {
            eprintln!("note: {old} does not answer: {e:#}");
            None
        }
    };
    old_sequencer_allows_the_move(&old, kinds.as_deref(), old_sequencer_unreachable)?;

    // A destination that asks unknown DIDs for proof of work asks the owner
    // too, before it answers for a move.
    crate::cmd::admission::ensure_for(&to, &identity).await?;
    let base = crate::cmd::channel::base_http_url(&to);
    let http = crate::cmd::trust::http(&to, std::time::Duration::from_secs(15)).await?;
    let url = format!("{base}/api/v1/channels/{channel_id}/move-accept");
    let resp = crate::cmd::request_proof::send_as(
        &to,
        crate::cmd::request_proof::Trust::Unpinned,
        &identity,
        "POST",
        &url,
        b"",
        || http.post(&url),
    )
    .await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        anyhow::bail!(
            "{to} gave no move accept ({status}): {} {}",
            body["code"].as_str().unwrap_or_default(),
            body["message"].as_str().unwrap_or_default()
        );
    }
    let moved: MoveAccept = resp.json().await.context("reading the move accept")?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let accept = jig_core::contract::ContractAccept::from_envelope(
        &b64.decode(&moved.accept)
            .context("the move accept is not base64")?,
    )
    .context("the move accept does not verify")?;
    let hash: [u8; 32] = hex::decode(&moved.head_hash)
        .ok()
        .and_then(|h| h.try_into().ok())
        .context("the head hash is not 32 bytes of hex")?;
    let set = jig_core::sequencer_move::SequencerSet {
        channel_id: channel_id.clone(),
        sequencer: moved.sequencer.clone(),
        head: jig_core::sequencer_move::CitedHead {
            seq: moved.head_seq,
            hash,
        },
        accept,
        reinstalls: Vec::new(),
    };
    // Checked as every reader checks it, before it is signed.
    let metadata: serde_json::Map<String, serde_json::Value> =
        set.to_metadata().into_iter().collect();
    jig_core::sequencer_move::SequencerSet::from_metadata(&set.to_metadata())
        .context("the move accept is not one this channel can move by")?;
    let block = jig_client::blocks::build_with_metadata(
        &identity,
        BlockKind::SequencerSet,
        now(&identity),
        serde_json::Value::Object(metadata),
    );
    let body = json!({
        "bundle_b64": b64.encode(block.canonical_bytes()),
        "sig_b64": b64.encode(&block.sender_sig),
    });
    let resp = http
        .post(format!("{base}/api/v1/blocks"))
        .header("jig-capabilities", jig_core::tier::TIERS_FEATURE)
        .json(&body)
        .send()
        .await
        .context("submitting the move")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        anyhow::bail!(
            "{to} refused the move ({status}): {} {}",
            body["code"].as_str().unwrap_or_default(),
            body["message"].as_str().unwrap_or_default()
        );
    }
    println!(
        "moved {channel_id} to {} at seq {}",
        moved.sequencer,
        moved.head_seq + 1
    );
    println!("  its followers are offered it again; read it there from now on");
    Ok(())
}

/// Apply `jig channel unshare <slug> <server-did>` (JEP-0005 rule 11).
pub async fn unshare(ctx: &CliContext, slug: String, to: String) -> Result<()> {
    let to = canonical_did(&to)?;
    let secure = Secure::open(ctx)?;
    let id = secure.identity();
    let cid = secure
        .submit(&jig_client::blocks::build_channel_unshare(
            id,
            &slug,
            &to,
            now(id),
        ))
        .await?;
    println!("asked to stop sharing {slug} with {to}");
    println!("  block_cid: {cid}");
    Ok(())
}

#[derive(Debug, Deserialize)]
struct MemberView {
    did: String,
    role: String,
    /// The block that began the membership, which a remove names as `ends`
    /// (JEP-0002 rule 11). Absent from a server that predates it.
    #[serde(default)]
    since: Option<String>,
    /// The server that relayed the member's latest write, as the channel's
    /// own server saw it.
    #[serde(default)]
    last_via: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MembersResponse {
    members: Vec<MemberView>,
}

/// Apply `jig channel members <slug>`, or with `via`, only the members whose
/// latest write was relayed by that server: who a follower took with it
/// when its contract ended. A hint from the owner's server, not a proof;
/// remove those it names with `jig channel kick`.
pub async fn members(ctx: &CliContext, slug: String, via: Option<String>) -> Result<()> {
    let secure = Secure::open(ctx)?;
    let body: MembersResponse = secure
        .get_json(&format!(
            "/api/v1/channels/{}/members",
            escape_slug_for_url(&slug)
        ))
        .await?;
    let contacts = &ctx.effective().contacts;
    let via = via.as_deref().map(canonical_did).transpose()?;
    for m in body.members {
        if let Some(via) = &via
            && m.last_via
                .as_deref()
                .and_then(|d| canonical_did(d).ok())
                .as_ref()
                != Some(via)
        {
            continue;
        }
        let name = contacts.get(&m.did).map(String::as_str).unwrap_or("");
        println!("{:<6}  {:<16}  {}", m.role, name, m.did);
    }
    Ok(())
}

/// The block that began `did`'s membership of the channel, as its server
/// lists it, for the remove that ends it to name: `None` when it is not a
/// member, or the server predates `since`, and the remove then names none.
async fn member_since(secure: &Secure, slug: &str, did: &str) -> Result<Option<String>> {
    match secure
        .get_json::<MembersResponse>(&format!(
            "/api/v1/channels/{}/members",
            escape_slug_for_url(slug)
        ))
        .await
    {
        Ok(body) => Ok(body
            .members
            .into_iter()
            .find(|m| m.did == did)
            .and_then(|m| m.since)),
        Err(e)
            if e.downcast_ref::<Refused>()
                .is_some_and(|r| matches!(r.status, 403 | 404)) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// `did`'s role in the channel, as the server has it: `None` when it is not
/// a member, or the channel is not there for the caller to see. An error only
/// when the server could not be asked.
async fn member_role(secure: &Secure, slug: &str, did: &str) -> Result<Option<String>> {
    match secure
        .get_json::<MembersResponse>(&format!(
            "/api/v1/channels/{}/members",
            escape_slug_for_url(slug)
        ))
        .await
    {
        Ok(body) => Ok(body
            .members
            .into_iter()
            .find(|m| m.did == did)
            .map(|m| m.role)),
        Err(e)
            if e.downcast_ref::<Refused>()
                .is_some_and(|r| matches!(r.status, 403 | 404)) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn now(id: &jig_client::Identity) -> HlcTimestamp {
    HlcTimestamp::now_wall(id.did().clone())
}

/// Persist `slug` as `[user] default_channel`.
///
/// Starts from the on-disk config (not the effective one) so a one-shot
/// `--server` / `--did` override never gets written back to `cli.toml`.
fn remember_default_channel(ctx: &CliContext, slug: &str) -> Result<()> {
    let mut cfg = ctx.file_config().clone();
    cfg.user.default_channel = slug.to_string();
    ctx.save_file_config(&cfg)
}

// ============================================================================
// join
// ============================================================================

/// Apply `jig channel join <slug>`.
///
/// Builds a signed member-add block that adds the caller's own DID, then
/// POSTs it to `/api/v1/channels/<url-escaped slug>/members`.
pub async fn join(ctx: &CliContext, slug: String) -> Result<()> {
    // An open encrypted channel is joined by external commit, from the group
    // info its last committer published.
    // Failing to find out is an error, never a plaintext join.
    let secure = Secure::open(ctx)?;
    if secure
        .channel(&slug)
        .await?
        .is_some_and(|info| info.encrypted())
    {
        return join_encrypted(ctx, &secure, &slug).await;
    }
    let id = ctx.identity()?;
    let hlc = HlcTimestamp::now_wall(id.did().clone());
    let my_did = id.did_string();
    let block = build_member_add(&id, &slug, &my_did, hlc);

    let base = base_http_url(&ctx.server_url()?);
    let escaped = escape_slug_for_url(&slug);
    let result = post_channel_op(&base, &format!("/{escaped}/members"), &block).await?;
    println!("joined {slug} as {my_did}");
    println!("  block_cid: {}", result.block_cid);

    // Cheap moment to populate the address book: we know the DID and the
    // name it belongs to. Purely local — nothing about the name goes into
    // the member-add block.
    if let Err(e) = remember_joiner(ctx, &my_did) {
        eprintln!("warning: joined but contact name not saved: {e:#}");
    }
    Ok(())
}

async fn join_encrypted(ctx: &CliContext, secure: &Secure, slug: &str) -> Result<()> {
    let id = secure.identity();
    let me = id.did_string();
    let server = secure.server().to_string();
    let _held = secure.hold(slug).await?;
    let key = secure.key(slug);
    // A join whose answer never came may have landed: then the group held
    // here is the one that works, and joining again would replace it.
    if secure.session.has_group(&server, &key)? && member_role(secure, slug, &me).await?.is_some() {
        println!("already in {slug}");
        return Ok(());
    }
    let joined = |cid: &str| {
        println!("joined {slug} as {me} (end-to-end encrypted)");
        println!("  block_cid: {cid}");
        if let Err(e) = remember_joiner(ctx, &me) {
            eprintln!("warning: joined but contact name not saved: {e:#}");
        }
    };
    for attempt in 0..2 {
        let info = secure.group_info(slug).await?;
        let commit = secure.session.prepare_join(&server, &key, &info)?;
        let mut meta = json!({"channel": slug, "member_did": me});
        merge(&mut meta, mls_fields(&commit));
        let block = build_with_metadata(id, BlockKind::MemberAdd, now(id), meta);
        match secure.submit(&block).await {
            Ok(cid) => {
                joined(&cid);
                return Ok(());
            }
            Err(e) if refused(&e) => {
                secure.session.discard_join(&server, &key)?;
                let stale = e
                    .downcast_ref::<Refused>()
                    .is_some_and(|r| r.code == "STALE_EPOCH");
                if !(stale && attempt == 0) {
                    return Err(e);
                }
            }
            // No answer, or none to trust: keep the group unless the server
            // says the join did not land.
            Err(e) => {
                return match member_role(secure, slug, &me).await {
                    Ok(Some(_)) => {
                        joined(&block.cid());
                        Ok(())
                    }
                    Ok(None) => {
                        secure.session.discard_join(&server, &key)?;
                        Err(e)
                    }
                    Err(_) => Err(e.context(format!(
                        "no answer from the server; run `jig channel join {slug}` again to settle it"
                    ))),
                };
            }
        }
    }
    unreachable!("the loop returns on its second attempt")
}

/// Record the joining DID under the configured display name.
fn remember_joiner(ctx: &CliContext, did: &str) -> Result<()> {
    let display_name = ctx.effective().user.display_name.clone();
    let mut cfg = ctx.file_config().clone();
    crate::config::remember_contact(&mut cfg, did, &display_name);
    ctx.save_file_config(&cfg)
}

/// URL-escape the channel slug so `#hello` becomes `%23hello` and similar.
/// We do not bring in `percent-encoding` for this — a tiny manual escape of
/// the small set of characters channel slugs can contain (`#`, plus
/// alphanumerics + `-` + `_`) is enough for v0.0.2.
pub(crate) fn escape_slug_for_url(slug: &str) -> String {
    let mut out = String::with_capacity(slug.len() + 2);
    for ch in slug.chars() {
        match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | '~' => out.push(ch),
            _ => {
                // Percent-encode each UTF-8 byte.
                let mut buf = [0u8; 4];
                let bytes = ch.encode_utf8(&mut buf).as_bytes();
                for b in bytes {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
        }
    }
    out
}

// ============================================================================
// delete (archive)
// ============================================================================

/// Whether a `channel delete` may proceed without an interactive prompt.
///
/// `--yes` is the only non-interactive way through. When stdin is not a TTY
/// (CI, `ssh host jig ...`, a script) there is nobody to answer the prompt, so
/// refusing is the safe outcome rather than reading EOF as consent.
fn deletion_confirmed(yes: bool, stdin_is_tty: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !stdin_is_tty {
        anyhow::bail!(
            "refusing to delete a channel without confirmation — pass --yes to confirm \
             (stdin is not a terminal, so there is nobody to prompt)"
        );
    }
    Ok(())
}

/// Read a typed confirmation from `reader` and check it against `slug`.
///
/// Typing the slug back, rather than "y", is deliberate: deleting a channel
/// retires shared history for everyone on the server and cannot be undone from
/// the CLI.
fn confirmation_matches(input: &str, slug: &str) -> bool {
    input.trim() == slug
}

/// Apply `jig channel delete <slug> [--yes]`.
///
/// Builds a signed `channel-archive` block and POSTs it to
/// `/api/v1/channels/<url-escaped slug>/archive`. The server accepts it
/// only from the channel's owner DID.
///
/// This is a soft delete: the channel stops appearing in `jig channel list` and
/// stops accepting new blocks, but the server keeps its history. Nothing here
/// erases messages from disk, and copies already federated to peers are
/// unaffected — so this is not a privacy tool.
pub async fn delete(ctx: &CliContext, slug: String, yes: bool) -> Result<()> {
    use std::io::{IsTerminal, Write};

    let stdin = std::io::stdin();
    deletion_confirmed(yes, stdin.is_terminal())?;
    if !yes {
        print!(
            "Delete {slug}? History is kept but the channel is retired. Type the slug to confirm: "
        );
        std::io::stdout().flush().ok();
        let mut answer = String::new();
        std::io::BufRead::read_line(&mut stdin.lock(), &mut answer)
            .context("reading confirmation from stdin")?;
        if !confirmation_matches(&answer, &slug) {
            anyhow::bail!("confirmation did not match `{slug}` — nothing was deleted");
        }
    }

    let id = ctx.identity()?;
    let hlc = HlcTimestamp::now_wall(id.did().clone());
    let block = build_channel_archive(&id, &slug, hlc);

    let base = base_http_url(&ctx.server_url()?);
    let escaped = escape_slug_for_url(&slug);
    let result = post_channel_op(&base, &format!("/{escaped}/archive"), &block).await?;
    println!("channel deleted: {slug}");
    println!("  block_cid: {}", result.block_cid);
    println!("  history is retained server-side; the channel is no longer listed");
    Ok(())
}

// ============================================================================
// list
// ============================================================================

#[derive(Debug, Deserialize)]
struct ChannelView {
    slug: String,
    visibility: String,
    owner_did: String,
    /// Reserved for future column rendering (e.g. `--long`); currently
    /// deserialized but not printed. Kept on the type for wire-shape parity
    /// with the server-side `ChannelView` so a future flag doesn't need a
    /// breaking deserialization change.
    #[serde(default)]
    #[allow(dead_code)]
    created_at: i64,
    /// `none` or `mls`. Absent from servers before v0.2.
    #[serde(default)]
    suite: String,
    /// The channel's tier (JEP-0014), or `frozen`. Absent from servers
    /// before tiers, which show `visibility` instead.
    #[serde(default)]
    tier: Option<String>,
    /// The CID of its creation block. Absent from servers before ids.
    #[serde(default)]
    id: String,
    /// The server that orders it. Absent from servers before JEP-0005.
    #[serde(default)]
    sequencer: String,
}

impl ChannelView {
    /// What the list shows for the channel's kind: its tier, or, from a server
    /// before tiers, its visibility.
    fn kind(&self) -> &str {
        self.tier.as_deref().unwrap_or(&self.visibility)
    }
}

#[derive(Debug, Deserialize)]
struct ChannelsResponse {
    channels: Vec<ChannelView>,
}

/// Apply `jig channel list`. GETs `/api/v1/channels` and renders a table.
///
/// Signed as the caller: the server lists open channels plus the restricted
/// ones this identity owns or belongs to, and nothing at all to an unsigned
/// request.
pub async fn list(ctx: &CliContext) -> Result<()> {
    // Cheap moment to stay reachable for encrypted channels; best effort.
    if let Ok(secure) = Secure::open(ctx) {
        let _ = secure.ensure_key_packages().await;
    }
    let id = ctx.identity()?;
    let base = base_http_url(&ctx.server_url()?);
    let url = format!("{base}/api/v1/channels");
    let http = crate::cmd::trust::http(&base, std::time::Duration::from_secs(10)).await?;
    let resp =
        crate::cmd::request_proof::send(&base, &id, "GET", &url, b"", || http.get(&url)).await?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "GET {url} returned {}: {}",
            resp.status(),
            jig_client::limits::error_text(resp).await
        );
    }
    let body: ChannelsResponse =
        jig_client::limits::json_capped(resp, jig_client::limits::MAX_DOCUMENT_BYTES)
            .await
            .context("reading the /api/v1/channels response")?;
    print_channels(&body.channels);
    Ok(())
}

/// Render the channel list as aligned columns:
///
/// ```text
/// #hello       open        did:jig:zAlice...
/// #devops      restricted  did:jig:zBob...
/// ```
///
/// Empty list prints `(no channels yet)` so operators don't see silence and
/// wonder whether their `list` even ran.
fn print_channels(channels: &[ChannelView]) {
    for line in channel_lines(channels) {
        println!("{line}");
    }
}

/// The lines [`print_channels`] prints.
fn channel_lines(channels: &[ChannelView]) -> Vec<String> {
    if channels.is_empty() {
        return vec!["(no channels yet)".to_string()];
    }
    // Pad slug + visibility to the widest entry so the DID column lines up.
    let slug_w = channels
        .iter()
        .map(|c| c.slug.len())
        .max()
        .unwrap_or(0)
        .max(8);
    let vis_w = channels
        .iter()
        .map(|c| c.kind().len())
        .max()
        .unwrap_or(0)
        .max(10);
    // A slug two listed channels share: this server's own and one it carries
    // for another server (#388). Each such line says which it is, with the
    // link that names it alone. The whole id: every channel id starts with
    // the same CID header, so a prefix would tell them apart by a few
    // characters at best.
    let shared = |slug: &str| channels.iter().filter(|c| c.slug == slug).count() > 1;
    channels
        .iter()
        .map(|c| {
            let collision = if shared(&c.slug) && !c.id.is_empty() {
                format!("  (slug shared: jig:{}, ordered by {})", c.id, c.sequencer)
            } else {
                String::new()
            };
            let sealed = if !matches!(c.suite.as_str(), "" | "none") {
                "🔒"
            } else {
                "  "
            };
            // JEP-0014 rule 5: a public channel says so wherever it is shown.
            let note = match c.tier.as_deref() {
                Some("public") => "  (anyone, including the server operator, can read it)",
                Some("frozen") => "  (read-only: created unencrypted before channel tiers)",
                _ => "",
            };
            format!(
                "{:<slug_w$}  {:<vis_w$}  {sealed}  {}{note}{collision}",
                c.slug,
                c.kind(),
                c.owner_did,
                slug_w = slug_w,
                vis_w = vis_w,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    /// A hint's channel is one shell word: a `#slug` is quoted, so the shell
    /// does not read the rest of the command as a comment.
    #[test]
    fn a_hinted_channel_is_one_shell_word() {
        assert_eq!(super::shell_word("#ops"), "'#ops'");
        assert_eq!(super::shell_word("#it's"), "'#it'\\''s'");
        assert_eq!(super::shell_word("did:jig:z6Mk"), "did:jig:z6Mk");
        assert_eq!(super::shell_word(""), "''");
    }

    use super::*;

    /// `jig channel move` goes ahead only when the current sequencer
    /// answers and implements `sequencer-set`; one that does not, or does not
    /// answer, needs the operator to say it is gone (DJ 2026-11-26).
    #[test]
    fn a_move_off_a_sequencer_that_predates_moves_needs_the_flag() {
        let old = "https://old.example";
        let without = vec!["text-render".to_string(), "channel-create".to_string()];
        let with = vec!["text-render".to_string(), "sequencer-set".to_string()];
        // Answers and implements moves: go ahead.
        assert!(old_sequencer_allows_the_move(old, Some(&with), false).is_ok());
        // Answers without implementing them, or does not answer: only with
        // the flag.
        for kinds in [Some(without.as_slice()), None] {
            let refused = old_sequencer_allows_the_move(old, kinds, false).unwrap_err();
            assert!(
                refused.to_string().contains("--old-sequencer-unreachable"),
                "{refused}"
            );
            assert!(old_sequencer_allows_the_move(old, kinds, true).is_ok());
        }
        assert!(
            old_sequencer_allows_the_move(old, None, false)
                .unwrap_err()
                .to_string()
                .contains("could not be reached")
        );
    }

    #[test]
    fn a_dm_is_not_grown_in_place() {
        let did = |n: u8| jig_core::Did::from_ed25519_pubkey(&[n; 32]).to_did_jig_string();
        let (me, peer, third) = (did(1), did(2), did(3));
        let dm = jig_core::dm::dm_slug(&me, &peer);
        // `jig dm` adds the other of the pair on first use.
        refuse_growing_a_dm(&dm, &me, &peer).unwrap();
        let err = refuse_growing_a_dm(&dm, &me, &third)
            .unwrap_err()
            .to_string();
        assert!(err.contains(&format!("--from-dm {dm}")), "{err}");
        refuse_growing_a_dm("#team", &me, &third).unwrap();
    }

    #[test]
    fn a_bare_create_is_private_and_tier_names_the_rest() {
        let choose = |tier, join, vis, enc| choose_tier(tier, join, vis, enc);
        assert_eq!(
            choose(None, None, None, false).unwrap(),
            TierChoice::PRIVATE
        );
        assert_eq!(
            choose(Some("server"), None, None, false).unwrap(),
            TierChoice {
                tier: Tier::Server,
                join: Some(JoinRole::Member)
            }
        );
        assert_eq!(
            choose(Some("Shared"), Some("guest"), None, false).unwrap(),
            TierChoice {
                tier: Tier::Shared,
                join: Some(JoinRole::Guest)
            }
        );
        assert_eq!(
            choose(Some("public"), None, None, false).unwrap(),
            TierChoice {
                tier: Tier::Public,
                join: None
            }
        );
        // The older flags mean what rule 21 reads them as.
        assert_eq!(
            choose(None, None, Some("restricted"), false).unwrap(),
            TierChoice::PRIVATE
        );
        assert_eq!(
            choose(None, None, Some("restricted"), true).unwrap(),
            TierChoice::PRIVATE
        );
        assert_eq!(
            choose(None, None, Some("open"), false).unwrap(),
            TierChoice {
                tier: Tier::Public,
                join: None
            }
        );
        assert_eq!(
            choose(None, None, None, true).unwrap(),
            TierChoice {
                tier: Tier::Server,
                join: Some(JoinRole::Guest)
            }
        );
        // Refused: an unknown tier or role, --tier with the older flags, a
        // join for a tier without one, an unknown visibility.
        for (tier, join, vis, enc) in [
            (Some("secret"), None, None, false),
            (Some("server"), Some("stranger"), None, false),
            (Some("private"), None, Some("open"), false),
            (Some("private"), None, None, true),
            (Some("private"), Some("guest"), None, false),
            (Some("public"), Some("member"), None, false),
            (None, None, Some("hidden"), false),
        ] {
            assert!(
                choose(tier, join, vis, enc).is_err(),
                "{tier:?} {join:?} {vis:?} {enc}"
            );
        }
    }

    /// #388: when this server's own channel and one it carries share a slug,
    /// the list marks both with their ids and who orders each; a slug only
    /// one channel has is listed as before.
    #[test]
    fn the_list_marks_a_slug_two_channels_share() {
        let view = |slug: &str, id: &str, sequencer: &str| ChannelView {
            slug: slug.to_string(),
            visibility: "open".to_string(),
            owner_did: String::new(),
            created_at: 0,
            suite: String::new(),
            tier: None,
            id: id.to_string(),
            sequencer: sequencer.to_string(),
        };
        let lines = channel_lines(&[
            view("#team", "bafyown", "did:jig:zfollower"),
            view("#team", "bafycarried", "did:jig:zowner"),
            view("#solo", "bafysolo", "did:jig:zfollower"),
        ]);
        assert!(
            lines[0].contains("slug shared: jig:bafyown, ordered by did:jig:zfollower"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("slug shared: jig:bafycarried, ordered by did:jig:zowner"),
            "{lines:?}"
        );
        assert!(!lines[2].contains("slug shared"), "{lines:?}");
    }

    #[test]
    fn a_public_channel_is_confirmed_or_refused_off_a_terminal() {
        assert!(public_confirmed("#news", true, false).unwrap());
        let err = public_confirmed("#news", false, false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("anyone, including the server operator, can read it"),
            "{err}"
        );
        assert!(err.contains("--yes"), "{err}");
    }

    #[test]
    fn the_list_names_a_channels_tier_and_says_public_is_readable_by_anyone() {
        assert!(tier_label("public").contains("anyone, including the server operator"));
        assert!(tier_label("frozen").contains("read-only"));
        let view = |tier: Option<&str>| ChannelView {
            slug: "#x".to_string(),
            visibility: "open".to_string(),
            owner_did: String::new(),
            created_at: 0,
            suite: String::new(),
            tier: tier.map(str::to_string),
            id: String::new(),
            sequencer: String::new(),
        };
        assert_eq!(view(Some("public")).kind(), "public");
        let lines = channel_lines(&[view(Some("public")), view(Some("frozen")), view(None)]);
        assert!(
            lines[0].contains("anyone, including the server operator, can read it"),
            "{lines:?}"
        );
        assert!(lines[1].contains("read-only"), "{lines:?}");
        assert!(!lines[2].contains("anyone"), "{lines:?}");
        assert_eq!(
            view(None).kind(),
            "open",
            "a server before tiers shows its visibility"
        );
    }

    #[test]
    fn a_did_resolves_to_one_spelling_however_it_is_written() {
        let did = jig_core::Did::from_ed25519_pubkey(&[7u8; 32]).to_did_jig_string();
        let shouted = format!("did:jig:z{}", did["did:jig:z".len()..].to_uppercase());
        assert_ne!(shouted, did);
        assert_eq!(canonical_did(&shouted).unwrap(), did);
        assert_eq!(canonical_did(&did).unwrap(), did);
        assert!(canonical_did("did:jig:alice").is_err());
    }

    #[test]
    fn channel_exists_is_recognised_from_new_and_old_servers() {
        use reqwest::StatusCode;
        let new = r##"{"code":"CHANNEL_EXISTS","message":"channel '#hello' already exists"}"##;
        assert!(is_channel_exists(StatusCode::CONFLICT, new));
        let old = r#"{"code":"INGEST_ERROR","message":"UNIQUE constraint failed: channels.slug"}"#;
        assert!(is_channel_exists(StatusCode::INTERNAL_SERVER_ERROR, old));

        let replay = r#"{"code":"DUPLICATE_BLOCK","message":"block `x` was already ingested"}"#;
        assert!(!is_channel_exists(StatusCode::CONFLICT, replay));
        let other_500 = r#"{"code":"PERSIST_ERROR","message":"disk full"}"#;
        assert!(!is_channel_exists(
            StatusCode::INTERNAL_SERVER_ERROR,
            other_500
        ));
        assert!(!is_channel_exists(StatusCode::NOT_FOUND, new));
    }

    #[test]
    fn base_http_url_transposes_ws_and_strips_trailing_slash() {
        assert_eq!(
            base_http_url("ws://127.0.0.1:7117/"),
            "http://127.0.0.1:7117"
        );
        assert_eq!(base_http_url("wss://deji.jig.onl"), "https://deji.jig.onl");
        assert_eq!(
            base_http_url("http://localhost:7117"),
            "http://localhost:7117"
        );
        assert_eq!(base_http_url("https://jig.onl/"), "https://jig.onl");
    }

    #[test]
    fn escape_slug_for_url_encodes_hash() {
        // `#` is the single most-common channel-name prefix and MUST be
        // percent-encoded — leaving it unescaped truncates the path at the
        // fragment delimiter on the server side.
        assert_eq!(escape_slug_for_url("#hello"), "%23hello");
        assert_eq!(escape_slug_for_url("#dev-ops"), "%23dev-ops");
        assert_eq!(
            escape_slug_for_url("#with_underscore"),
            "%23with_underscore"
        );
    }

    #[test]
    fn escape_slug_for_url_preserves_unreserved_chars() {
        // Letters, digits, `-`, `_`, `.`, `~` are unreserved per RFC 3986;
        // we must NOT percent-encode them.
        assert_eq!(escape_slug_for_url("abc123-_.~"), "abc123-_.~");
    }

    #[test]
    fn escape_slug_for_url_encodes_multibyte_utf8() {
        // Defence-in-depth: a slug containing a non-ASCII char must round
        // through percent-encoded UTF-8 bytes, not naively `\u{...}`.
        // `é` is 0xC3 0xA9 in UTF-8 → %C3%A9.
        assert_eq!(escape_slug_for_url("#caf\u{00E9}"), "%23caf%C3%A9");
    }

    fn ctx_over(path: &std::path::Path) -> CliContext {
        std::fs::write(
            path,
            "[server]\nbase_url = \"http://127.0.0.1:7117\"\n\n\
             [user]\ndid = \"did:jig:zFile\"\ndisplay_name = \"dj\"\n\
             default_channel = \"#general\"\n",
        )
        .unwrap();
        CliContext::resolve(&crate::cmd::common::GlobalOverrides {
            config: Some(path.to_path_buf()),
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn creating_a_channel_makes_it_the_default_for_bare_sends() {
        // Without this, `jig channel create '#hello'` followed by
        // `jig send hi` silently posts to `#general`.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cli.toml");
        let ctx = ctx_over(&path);

        remember_default_channel(&ctx, "#hello").unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("default_channel = \"#hello\""),
            "create must persist the new default channel: {written}"
        );
    }

    #[test]
    fn joining_a_channel_records_the_joiner_in_the_address_book() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cli.toml");
        let ctx = ctx_over(&path);

        remember_joiner(&ctx, "did:jig:zJoiner").unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("did:jig:zJoiner") && written.contains("dj"),
            "join must map the joiner's DID to their display name: {written}"
        );
    }

    #[test]
    fn remembering_a_default_channel_does_not_persist_one_shot_overrides() {
        // `--server` is a per-invocation override; it must never be written
        // back to cli.toml as a side effect of `channel create`.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cli.toml");
        ctx_over(&path);
        let ctx = CliContext::resolve(&crate::cmd::common::GlobalOverrides {
            config: Some(path.clone()),
            server: Some("http://127.0.0.1:1".into()),
            ..Default::default()
        })
        .unwrap();

        remember_default_channel(&ctx, "#hello").unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("http://127.0.0.1:7117"),
            "on-disk base_url must survive: {written}"
        );
        assert!(
            !written.contains("127.0.0.1:1\""),
            "the --server override leaked into the file: {written}"
        );
    }

    #[test]
    fn delete_without_yes_is_refused_when_stdin_is_not_a_terminal() {
        // `ssh box jig channel delete '#x'` or a CI step has no terminal to
        // prompt on; reading EOF must not count as "yes".
        let e = deletion_confirmed(false, false).unwrap_err();
        assert!(
            e.to_string().contains("--yes"),
            "error must point at --yes: {e}"
        );
    }

    #[test]
    fn delete_with_yes_needs_no_terminal() {
        deletion_confirmed(true, false).unwrap();
        deletion_confirmed(true, true).unwrap();
    }

    #[test]
    fn delete_without_yes_proceeds_to_the_prompt_on_a_terminal() {
        deletion_confirmed(false, true).unwrap();
    }

    #[test]
    fn confirmation_must_be_the_slug_not_just_yes() {
        // One keystroke must not retire shared history.
        assert!(confirmation_matches("#scratch\n", "#scratch"));
        assert!(confirmation_matches("  #scratch  ", "#scratch"));
        assert!(!confirmation_matches("y\n", "#scratch"));
        assert!(!confirmation_matches("yes\n", "#scratch"));
        assert!(!confirmation_matches("\n", "#scratch"));
        assert!(!confirmation_matches("#other\n", "#scratch"));
    }

    #[test]
    fn print_channels_does_not_panic_on_empty_or_populated() {
        // Smoke: just exercise the path. Captures nothing; assertion is
        // "doesn't panic and renders something sensible".
        print_channels(&[]);
        print_channels(&[
            ChannelView {
                slug: "#hello".into(),
                visibility: "open".into(),
                owner_did: "did:jig:zAlice".into(),
                created_at: 0,
                suite: "none".into(),
                tier: None,
                id: String::new(),
                sequencer: String::new(),
            },
            ChannelView {
                slug: "#devops".into(),
                visibility: "restricted".into(),
                owner_did: "did:jig:zBob".into(),
                created_at: 0,
                suite: "mls".into(),
                tier: None,
                id: String::new(),
                sequencer: String::new(),
            },
        ]);
    }
}
