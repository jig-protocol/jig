//! Jig CLI - block-first command line interface

mod channel_arg;
mod channel_ref;
mod cmd;
mod config;

use anyhow::Result;
use channel_arg::ChannelArg;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::{io, io::IsTerminal};

#[derive(Parser, Debug)]
#[command(
    name = "jig",
    version,
    about = "Command-line client for Jig blocks",
    after_help = "Exit status: 0 on success, 1 on an error, 78 when no key slot can seal a \
                  new identity key, 79 when a channel needs an upgrade to read further (this \
                  jig, or the server it reads through, does not implement a block kind the \
                  channel uses)."
)]
struct Cli {
    /// Config file to use instead of ~/.jig/cli.toml (must exist)
    #[arg(long)]
    config: Option<PathBuf>,

    /// Override server base URL (e.g. https://127.0.0.1:7117)
    #[arg(long)]
    server: Option<String>,

    /// Override DID for the author
    #[arg(long)]
    did: Option<String>,

    /// Override display name
    #[arg(long)]
    display_name: Option<String>,

    /// Override default channel
    #[arg(long, value_parser = channel_ref::parse)]
    channel: Option<String>,

    /// Output JSON when listing blocks
    #[arg(long)]
    json: bool,

    /// Suppress console output (useful for piping)
    #[arg(long)]
    quiet: bool,

    #[command(subcommand)]
    command: Option<Commands>,

    /// Message provided without a subcommand (implicit send)
    message: Vec<String>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate a fresh keypair and write `~/.jig/cli.toml`. Optionally
    /// request an alias attestation from a nameserver.
    Init {
        /// Optional nickname; defaults to whoami::username()
        #[arg()]
        nickname: Option<String>,

        /// Overwrite existing cli.toml if present
        #[arg(long)]
        force: bool,

        /// Request an alias from a nameserver after generating keys
        #[arg(long)]
        request_alias: Option<String>,

        /// Nameserver URL (required with --request-alias)
        #[arg(long)]
        nameserver: Option<String>,
    },

    /// Send a text message block
    Send {
        #[arg()]
        message: Vec<String>,
        /// Flag-only, unlike the other channel-scoped commands: the
        /// positional slot here is the message body, so a positional channel
        /// would be ambiguous. See `channel_arg::ChannelArg`.
        #[arg(long, value_parser = channel_ref::parse)]
        channel: Option<String>,
    },

    /// Direct-message someone: a locked, end-to-end encrypted channel with
    /// the two of you in it, created on first use. With a message, sends it
    /// and exits; without, opens the chat.
    Dm {
        /// A did:jig, a name from `[contacts]` in cli.toml, or an
        /// `alias@suffix`, verified and pinned on first use.
        #[arg()]
        who: String,
        #[arg()]
        message: Vec<String>,
    },

    /// Print a channel's recent messages and exit (decrypting an encrypted
    /// channel you belong to).
    Read {
        #[command(flatten)]
        channel: ChannelArg,
        #[arg(long, default_value = "50")]
        limit: usize,
    },

    /// Follow new blocks in real time
    Tail {
        #[command(flatten)]
        channel: ChannelArg,
    },

    /// Interactive ratatui TUI: scrolling history + input box. The
    /// "demo command" — `install.sh` invokes this at the end of
    /// first-run setup. Enter sends, Ctrl+Q or Esc quits.
    Chat {
        #[command(flatten)]
        channel: ChannelArg,
    },

    /// View and inspect block receipts
    Receipt {
        #[command(subcommand)]
        action: ReceiptAction,
    },

    /// Manage identity keys (renew / rotate alias attestations).
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },

    /// Configure the server this client talks to (`set`) or query its
    /// `/.well-known/jig` advertised capabilities (`info`).
    Server {
        #[command(subcommand)]
        action: ServerAction,
    },

    /// What this device pinned and trusts: verify and pin a name
    /// (`verify-name`), or move its pin after its holder confirms a new DID
    /// (`accept-name`).
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },

    /// Create, join, delete, or list channels on the configured server via
    /// `/api/v1/channels*`.
    Channel {
        #[command(subcommand)]
        action: ChannelAction,
    },

    /// Query a nameserver: resolve an alias to a DID, or list the aliases
    /// it knows about.
    Ns {
        #[command(subcommand)]
        action: NsAction,
    },

    /// Write, build, check and run blocks
    Block {
        #[command(subcommand)]
        action: BlockAction,
    },
}

#[derive(Subcommand, Debug)]
enum ChannelAction {
    /// Create a new channel. Builds a signed channel-create block and
    /// POSTs it to `/api/v1/channels` on the configured server.
    Create {
        /// Channel slug (e.g. `#hello`).
        #[arg()]
        slug: String,

        /// Who joins and whether it is encrypted, fixed for the channel's
        /// life: `private` (the default: members are added, end-to-end
        /// encrypted), `server` (anyone holding the `--join` role on this
        /// server joins, encrypted), `shared` (as `server`, across servers
        /// under a share) or `public` (anyone, including the server operator,
        /// can read it; asks you to confirm).
        #[arg(long)]
        tier: Option<String>,

        /// For `server` and `shared`: the lowest server role that may join,
        /// `member` (default) or `guest`.
        #[arg(long)]
        join: Option<String>,

        /// Confirm a `public` channel without being asked (needed when stdin
        /// is not a terminal).
        #[arg(long)]
        yes: bool,

        /// Grow a group from a 1:1: link the new channel to that DM (a slug or
        /// channel id). The group is `private`; the 1:1 goes on unchanged.
        #[arg(long, value_parser = channel_ref::parse)]
        from_dm: Option<String>,

        /// Continue a frozen channel you own (a slug or channel id) in this
        /// new, encrypted one. No history moves.
        #[arg(long, value_parser = channel_ref::parse)]
        successor_of: Option<String>,

        /// Succeed (exit 0) if the channel already exists instead of failing.
        #[arg(long)]
        exist_ok: bool,

        /// Older form of `--tier`: `restricted` is `private`, `open` is
        /// `public` (or `server` with `--encrypted`).
        #[arg(long, hide = true)]
        visibility: Option<String>,

        /// Older form of `--tier server --join guest`.
        #[arg(long, hide = true)]
        encrypted: bool,
    },

    /// Add someone to a channel you own. On an encrypted channel this also
    /// adds them to its MLS group.
    Add {
        #[arg(value_parser = channel_ref::parse)]
        slug: String,
        /// A did:jig, a name from `[contacts]`, or a verified `alias@suffix`.
        #[arg()]
        who: String,
        /// A server the member uses, to ask for their key package when they
        /// have none on this one. Their verified name usually says where
        /// they can be found; a bare did:jig does not.
        #[arg(long, value_name = "SERVER_URL")]
        via: Option<String>,
    },

    /// Remove someone from a channel you own. On an encrypted channel they
    /// can read nothing sent after this.
    #[command(alias = "remove")]
    Kick {
        #[arg(value_parser = channel_ref::parse)]
        slug: String,
        /// A did:jig, a name from `[contacts]`, or a verified `alias@suffix`.
        #[arg()]
        who: String,
    },

    /// Leave a channel. The owner cannot leave; it deletes the channel instead.
    Leave {
        #[arg(value_parser = channel_ref::parse)]
        slug: String,
    },

    /// Open a restricted channel (or DM) you own to anyone: `restricted` →
    /// `open`. An encrypted channel stays encrypted.
    Promote {
        #[arg(value_parser = channel_ref::parse)]
        slug: String,
    },

    /// Share a channel with another server (JEP-0005): its users then read
    /// it there, as it lands here, in this server's order.
    ///
    /// The owner, or an admin holding the `share` right, may share; the
    /// server checks. It offers the channel only to a server listed in its
    /// own `[[federation.peers]]`, and records `NOT_A_PEER` in the channel
    /// otherwise. The other server's operator then accepts with
    /// `jig-server contracts list` and `jig-server contracts accept
    /// <offer-id>`, unless its peer entry for this server says
    /// `offers = "accept"`.
    ///
    /// On the other server the channel is known by its id, not its slug (a
    /// slug names a channel only on the server that orders it): its users
    /// read it with `jig read <channel-id>`, the id this command prints.
    ///
    /// The server decides which channels may be shared: one whose tier keeps
    /// it on one server is refused (JEP-0014). Under a `write` or `member`
    /// grant, the other server relays its users' writes back here.
    Share {
        #[arg(value_parser = channel_ref::parse)]
        slug: String,
        /// The other server's DID, as its `/.well-known/jig` gives it.
        #[arg()]
        server_did: String,
        /// The grant recorded with the share (JEP-0005 rule 7a). Under any
        /// grant the other server carries the whole channel; the grant says
        /// what it may relay back here: `read`, only protocol traffic;
        /// `write`, also its users' posts; `member`, also membership
        /// changes.
        #[arg(long, value_parser = ["read", "write", "member"])]
        grant: String,
    },

    /// Move a channel's sequencer to another server that carries it
    /// (JEP-0005 rule 11a). The configured server is its sequencer now.
    ///
    /// Only a root owner may. The other server must carry the channel under
    /// an accepted share. A current sequencer that predates moves, or does
    /// not answer, is refused: it would go on taking writes the channel then
    /// loses.
    Move {
        /// The channel's id (the CID of its creation block).
        #[arg()]
        channel_id: String,
        /// The URL of the server to move it to.
        #[arg(long)]
        to: String,
        /// Move it even though the current sequencer predates moves or does
        /// not answer: only when it is gone for everyone who writes to the
        /// channel.
        #[arg(long)]
        old_sequencer_unreachable: bool,
    },

    /// Stop sharing a channel with another server.
    ///
    /// An offer not yet answered is withdrawn. A live share ends at once
    /// here: this server sends that server nothing more of the channel, and
    /// tells it the share is over once they are connected. That server
    /// keeps the copy it holds, up to the last block it landed, and lands
    /// nothing after; the end is recorded in the channel as a
    /// `contract-end`. Same rights as `share`.
    Unshare {
        #[arg(value_parser = channel_ref::parse)]
        slug: String,
        /// The other server's DID.
        #[arg()]
        server_did: String,
    },

    /// List a channel's members.
    Members {
        #[arg(value_parser = channel_ref::parse)]
        slug: String,
        /// Only the members whose latest write the server with this DID
        /// relayed: after its contract ended, those `jig channel prune`
        /// judges.
        #[arg(long, value_name = "SERVER_DID")]
        via: Option<String>,
    },
    /// After a server stopped carrying a channel, remove the members who
    /// reached it only through that server (JEP-0005 rule 11): those whose
    /// latest write it relayed, and whose reachability record lists no other
    /// server. Lists them, and removes them only with `--yes`. Run against
    /// the channel's own server, with the right to remove members.
    Prune {
        #[arg()]
        slug: String,
        /// The DID of the server whose share ended.
        #[arg(long, value_name = "SERVER_DID")]
        via: String,
        /// Remove the members listed, rather than only listing them.
        #[arg(long)]
        yes: bool,
    },

    /// Join an existing channel by adding the caller's DID as a member.
    /// Builds a signed member-add block and POSTs it to
    /// `/api/v1/channels/<slug>/members`.
    ///
    /// Only `open` channels can be joined this way. A `restricted` channel is
    /// invite-only: its owner adds members, and a self-join is refused.
    Join {
        /// Channel slug to join (e.g. `#hello`).
        #[arg(value_parser = channel_ref::parse)]
        slug: String,
    },

    /// Delete (archive) a channel you own. Builds a signed channel-archive
    /// block and POSTs it to `/api/v1/channels/<slug>/archive`.
    ///
    /// Soft delete: the server stops listing the channel but keeps its
    /// history, and only the channel's owner DID may do it.
    #[command(alias = "archive")]
    Delete {
        /// Channel slug to delete (e.g. `#hello`).
        #[arg(value_parser = channel_ref::parse)]
        slug: String,

        /// Skip the interactive confirmation. Required when stdin is not a
        /// terminal, since there is nobody to prompt.
        #[arg(long)]
        yes: bool,
    },

    /// List the channels on the configured server that you may read: every
    /// `open` channel, plus the `restricted` ones you own or belong to.
    /// GETs `/api/v1/channels` and renders an aligned table.
    List,
}

#[derive(Subcommand, Debug)]
enum NsAction {
    /// Resolve a name (e.g. `dj@jig`) to the DID its suffix's authority attests.
    Resolve {
        /// Name to look up, as `alias@suffix`. Only an attestation from the
        /// suffix's delegated authority is printed.
        #[arg()]
        alias: String,

        /// Ask this nameserver instead of the ones the suffix's
        /// `[naming.delegations]` entry lists. The authorities stay the same.
        #[arg(long)]
        nameserver: Option<String>,
    },

    /// List every alias the nameserver currently attests. Debug-gated
    /// server-side behind `[debug] list_handles`.
    List {
        /// Nameserver base URL. Defaults to `[server] nameserver_url`
        /// in cli.toml.
        #[arg(long)]
        nameserver: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum EvidenceAction {
    /// Every bundle kept, oldest first.
    List,
    /// One bundle, checked from what it holds.
    Show { id: String },
    /// One bundle as JSON, to a file or stdout, for someone else to check.
    Export {
        id: String,
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Check a bundle someone else made, and show it. Never refuses a server.
    Import { file: std::path::PathBuf },
}

#[derive(Subcommand, Debug)]
enum TrustAction {
    /// Evidence kept against servers that contradicted what they signed.
    Evidence {
        #[command(subcommand)]
        action: EvidenceAction,
    },
    /// Connect to `server` again after it signed a contradiction. Its pins
    /// stay, and it is held to them.
    Accept { server: String },
    /// Read a channel again after its owner signed a fork of its history.
    /// The evidence is kept.
    AcceptChannel {
        /// The channel's id (the CID of its creation block).
        channel: String,
    },
    /// What this device pinned for a server, and the server's manifest log.
    Show {
        /// The server; the configured one when omitted.
        server: Option<String>,
    },
    /// Resolve `name` (alias@suffix), verify it, and pin it on first sight; a
    /// name that now resolves to another DID than the pinned one is refused.
    VerifyName {
        name: String,
        /// Nameserver to ask (with `--authority`); otherwise the suffix's
        /// `[naming.delegations]` entry, or DNS discovery.
        #[arg(long)]
        nameserver: Vec<String>,
        /// DID whose attestations count for the suffix.
        #[arg(long)]
        authority: Vec<String>,
    },
    /// Move the pin for `name` (alias@suffix) to the DID it resolves to now.
    /// Only after its holder confirms that DID out of band: `--did` must name
    /// exactly what the nameserver attests, or nothing changes.
    AcceptName {
        name: String,
        /// The DID the holder confirmed.
        #[arg(long)]
        did: String,
        /// Nameserver to ask (with `--authority`); otherwise the suffix's
        /// `[naming.delegations]` entry, or DNS discovery.
        #[arg(long)]
        nameserver: Vec<String>,
        /// DID whose attestations count for the suffix.
        #[arg(long)]
        authority: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum ServerAction {
    /// Persist a new server base URL to `~/.jig/cli.toml`. Accepts
    /// `http://`, `https://`, `ws://`, or `wss://`. v0.0.2 stores
    /// whatever the operator supplies (validated for basic URL shape).
    Set {
        /// e.g. `https://127.0.0.1:7117` or `wss://deji.jig.onl`.
        #[arg()]
        url: String,
    },

    /// Fetch `/.well-known/jig` from the configured server (or
    /// `--url <override>`) and pretty-print the response.
    Info {
        /// Query a different server without modifying `cli.toml`. Useful
        /// for diagnostics ("does that peer think it's federated with me?").
        #[arg(long)]
        url: Option<String>,
    },

    /// Drop what this device pinned for the configured server (or
    /// `--url <server>`): the DID that signs its welcome, the suites it
    /// advertised, and the channels seen there. Do this only when you know
    /// why the server changed; the next contact pins it afresh.
    Forget {
        #[arg(long)]
        url: Option<String>,
    },

    /// End (`off`) or restore (`on`) the configured server's custody of
    /// your key packages: whether it releases them to members of other
    /// servers who add you (JEP-0017 R1). Members of this server can still
    /// add you. `off` publishes a record without this server here and to
    /// each other server it lists, and deletes this device's keys for the
    /// packages it already released elsewhere.
    Custody {
        #[arg(value_enum)]
        state: cmd::server::Switch,
    },

    /// End (`off`) or allow again (`on`) others adding you to channels the
    /// configured server sequences (JEP-0017 R2). While off, members there
    /// see `LOCAL_ADDS_ENDED` or `MEMBER_DECLINED`. Channels you are in stay
    /// as they are, and you can still join one yourself.
    LocalAdds {
        #[arg(value_enum)]
        state: cmd::server::Switch,
    },

    /// Set your release policy on the configured server (JEP-0005 rule
    /// 21b): it releases your key packages to the members you name, or to
    /// anyone with `--any`, and holds every other request from another
    /// server's member until you approve it (`jig server held`). Without a
    /// policy of yours, the server's own `[custody] release` applies. Each
    /// run replaces the last.
    Policy {
        /// Release to this member without asking: a did:jig, a `[contacts]`
        /// name or a verified `alias@suffix`. Repeat for each.
        #[arg(long = "release-to", value_name = "WHO")]
        release_to: Vec<String>,
        /// Release to anyone, as an `open` server does.
        #[arg(long, conflicts_with = "release_to")]
        any: bool,
    },

    /// List the requests for your key packages the configured server holds
    /// for your decision (JEP-0005 rule 21c): who asked, for which channel.
    Held,

    /// Approve a held request: the requester's next request for the same
    /// channel is released, once, within a day.
    Approve {
        /// The request's id, as `jig server held` lists it.
        #[arg()]
        request_id: String,
    },

    /// Refuse a held request.
    Refuse {
        /// The request's id, as `jig server held` lists it.
        #[arg()]
        request_id: String,
    },
}

// Parsed once per process; boxing `Run`'s fields would buy nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand, Debug)]
enum BlockAction {
    /// Create a block project from a template
    New {
        /// The block's name: lowercase letters, digits and `-`
        name: String,

        /// The template to start from
        #[arg(long, value_enum, default_value = "renderer")]
        template: cmd::block_new::Template,

        /// Write the project here instead of ./<name>
        #[arg(long)]
        dir: Option<std::path::PathBuf>,
    },

    /// Build the block project in the current directory into a component, then lint it
    Build {
        /// The project directory
        #[arg(default_value = ".")]
        path: std::path::PathBuf,
    },

    /// Check a component against the determinism profile jig-det-1
    Lint {
        /// A block project directory (lints its built component), or a .wasm file
        #[arg(default_value = ".")]
        path: std::path::PathBuf,

        /// The memory limit in 64 KiB pages, when linting a .wasm file directly
        #[arg(long, default_value_t = cmd::block_project::DEFAULT_MEMORY_PAGES)]
        max_memory_pages: u32,
    },

    /// Run a block once, locally: a block project, or a .wasm component, through the same
    /// component path as the server and client. A core module is refused; `jig block build`
    /// makes a component.
    #[cfg(feature = "local-runtime")]
    Run {
        /// A block project directory, or a .wasm file
        #[arg(default_value = ".")]
        wasm: String,

        /// Component input: the message text
        #[arg(long, conflicts_with = "input_file")]
        input: Option<String>,

        /// Component input: read the message body from this file
        #[arg(long)]
        input_file: Option<std::path::PathBuf>,

        /// Component input: the body's media type
        #[arg(long, default_value = "text/plain")]
        media_type: String,

        /// Component input: the sender's DID
        #[arg(long)]
        sender: Option<String>,

        /// Component input: the channel CID
        #[arg(long)]
        channel: Option<String>,

        /// Component input: the ingest sequence number
        #[arg(long)]
        seq: Option<u64>,

        /// Maximum fuel budget
        #[arg(long)]
        fuel: Option<u64>,

        /// Execution timeout in milliseconds
        #[arg(long)]
        timeout: Option<u64>,

        /// Output as JSON instead of pretty format
        #[arg(long)]
        json: bool,
    },

    /// Run a block project's vectors (tests/vectors/*.toml) and compare their outcomes
    #[cfg(feature = "local-runtime")]
    Test {
        /// The project directory
        #[arg(default_value = ".")]
        path: std::path::PathBuf,

        /// Record the outcome of every vector that has none, or whose outcome changed
        #[arg(long)]
        bless: bool,

        /// Maximum fuel per run
        #[arg(long)]
        fuel: Option<u64>,

        /// Wall-clock limit per run, in milliseconds
        #[arg(long)]
        timeout: Option<u64>,
    },
}

#[derive(Subcommand, Debug)]
enum KeysAction {
    /// Register an alias for this identity (`--did` or `[user] did`), not a
    /// new one: how a DID a closed suffix's allowlist names registers there.
    Register {
        /// The alias to register, e.g. `deji@dj.jig`, or `deji` when the
        /// nameserver serves one suffix.
        #[arg()]
        alias: String,

        /// Nameserver base URL (e.g. http://127.0.0.1:7070).
        #[arg(long)]
        nameserver: String,
    },

    /// Renew the validity window of an existing alias attestation
    /// (same DID, extended TTL).
    Renew {
        /// Fully-qualified alias to renew, e.g. `dj@dj.jig`.
        #[arg()]
        alias: String,

        /// Nameserver base URL (e.g. http://127.0.0.1:7070).
        #[arg(long)]
        nameserver: String,
    },

    /// List what opens this identity's key, or add or remove one way.
    /// Adding opens the key first, as any command does. Removing the last
    /// way is refused.
    Protect {
        /// Add a slot: `passphrase` (asked twice, or JIG_KEY_NEW_PASSPHRASE),
        /// `keychain`, `env:NAME` or `credential:PATH`.
        #[arg(long, conflicts_with = "remove")]
        add: Option<String>,
        /// Remove the slot with this number, as the list shows it.
        #[arg(long)]
        remove: Option<usize>,
    },

    /// Write a recovery kit: a copy of this identity's key file opened by one
    /// passphrase of its own (12+ characters, full-strength Argon2id). Keep
    /// it offline; with its passphrase it is the identity.
    Export {
        /// Where to write the kit. Never overwritten.
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Restore an identity from a recovery kit into ~/.jig/keys, opened with
    /// the kit's passphrase (JIG_KEY_KIT_PASSPHRASE, else asked).
    Import {
        /// The kit file.
        kit: std::path::PathBuf,
    },
    /// Check that a recovery kit opens with its passphrase, and print its DID.
    Verify {
        /// The kit file.
        kit: std::path::PathBuf,
    },

    /// Mint a fresh keypair and rotate the alias binding from the
    /// current DID to the new one. The old keyfile is preserved, still
    /// sealed, as `<old_did>.jigkey.rotated` for offline recovery.
    Rotate {
        /// Fully-qualified alias whose DID binding is being rotated.
        #[arg()]
        alias: String,

        /// Nameserver base URL.
        #[arg(long)]
        nameserver: String,
    },
}

#[derive(Subcommand, Debug)]
enum ReceiptAction {
    /// Show a v0.3 block receipt from a file, once its signature verifies, with its signer and
    /// whether that DID is a server this device pinned. The file holds the receipt's bytes, raw
    /// or base64 (as the server delivers them in `receipt_bytes_b64`).
    View {
        /// Path to the receipt
        #[arg(long)]
        file: String,
    },

    /// Compare two exec receipts on component, world, invocation and outcome, with each
    /// signer's pin; a divergence exits non-zero
    Compare {
        /// First receipt file
        first: String,

        /// Second receipt file
        second: String,
    },
}

/// `jig block new`, `build` and `lint`, or `None` for the block actions that need a config.
// `global_json` is read only by `run`, which needs the `local-runtime` feature.
#[cfg_attr(not(feature = "local-runtime"), allow(unused_variables))]
fn run_local_block_action(action: &BlockAction, global_json: bool) -> Option<Result<()>> {
    Some(match action {
        BlockAction::New {
            name,
            template,
            dir,
        } => std::env::current_dir()
            .map_err(anyhow::Error::from)
            .and_then(|cwd| cmd::block_new::new_block(name, *template, &cwd, dir.as_deref()))
            .map(|root| print!("{}", cmd::block_new::next_steps(&root))),
        BlockAction::Build { path } => cmd::block_build::build(path).and_then(|built| {
            println!("built {}", built.component.display());
            println!("component {}", built.component_hash);
            print!("{}", built.lint.render());
            if built.lint.passes() {
                Ok(())
            } else {
                Err(anyhow::anyhow!("the component does not pass jig-det-1"))
            }
        }),
        BlockAction::Lint {
            path,
            max_memory_pages,
        } => cmd::block_lint::lint_path(path, *max_memory_pages).and_then(|l| {
            print!("{}", l.render());
            if l.passes() {
                Ok(())
            } else {
                Err(anyhow::anyhow!("the component does not pass jig-det-1"))
            }
        }),
        #[cfg(feature = "local-runtime")]
        BlockAction::Run {
            wasm,
            input,
            input_file,
            media_type,
            sender,
            channel,
            seq,
            fuel,
            timeout,
            json,
        } => {
            let target = match cmd::block_exec::load_target(std::path::Path::new(wasm)) {
                Ok(t) => t,
                Err(e) => return Some(Err(e)),
            };
            if !cmd::block_exec::is_component(&target.bytes) {
                return Some(Err(anyhow::anyhow!(
                    "{wasm} is a core module; `jig block build` makes a component"
                )));
            }
            cmd::block_run::run_component(
                &target,
                cmd::block_run::ComponentRunArgs {
                    input: input.as_deref(),
                    input_file: input_file.as_deref(),
                    media_type,
                    sender: sender.as_deref(),
                    channel: channel.as_deref(),
                    seq: *seq,
                    fuel: *fuel,
                    timeout_ms: *timeout,
                    json: *json || global_json,
                },
            )
        }
        #[cfg(feature = "local-runtime")]
        BlockAction::Test {
            path,
            bless,
            fuel,
            timeout,
        } => cmd::block_run::run_vectors(path, *bless, *fuel, *timeout),
    })
}

/// Exit status when no key slot can seal a new identity key: no OS keychain,
/// no terminal, and no `JIG_KEY_PASSPHRASE` or `JIG_KEY_UNLOCK`. `install.sh`
/// matches it, not the message, to fall back to plaintext keys. 78 is
/// `EX_CONFIG` in sysexits.h.
const EXIT_NO_KEY_SLOT: u8 = 78;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    // Post-quantum TLS key exchange only, before anything builds a TLS config
    // (`jig_client::tls::install_default_provider`).
    jig_client::tls::install_default_provider();
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            // The same report `fn main() -> anyhow::Result<()>` prints.
            eprintln!("Error: {e:?}");
            let no_slot = e.chain().any(|cause| {
                matches!(
                    cause.downcast_ref::<jig_client::IdentityError>(),
                    Some(jig_client::IdentityError::NoWayToSeal { .. })
                )
            });
            if no_slot {
                std::process::ExitCode::from(EXIT_NO_KEY_SLOT)
            } else if cmd::upgrade::is_needs_upgrade(&e) {
                std::process::ExitCode::from(cmd::upgrade::EXIT_NEEDS_UPGRADE)
            } else {
                std::process::ExitCode::FAILURE
            }
        }
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();

    // Writing, building and linting a block touch only local files: they need no config,
    // identity or server, so they run before any of those is loaded.
    if let Some(Commands::Block { action }) = &cli.command
        && let Some(result) = run_local_block_action(action, cli.json)
    {
        return result;
    }

    // Lift the global flags out of `cli` FIRST. Everything below reads
    // config through the resolved context, so `--server` / `--config` /
    // `--did` apply uniformly. They used to be applied only after the
    // Init/Keys/Server/Channel blocks had already dispatched and
    // returned, which meant those four commands silently ignored them.
    let overrides = cmd::common::GlobalOverrides {
        config: cli.config,
        server: cli.server,
        did: cli.did,
        display_name: cli.display_name,
        channel: cli.channel,
    };

    // `init` is resolved from the raw overrides rather than a loaded
    // context: it CREATES the config file, so demanding one exist first
    // would be circular.
    if let Some(Commands::Init {
        nickname,
        force,
        request_alias,
        nameserver,
    }) = cli.command
    {
        cmd::init::run(cmd::init::InitArgs {
            nickname,
            force,
            request_alias,
            nameserver,
            config_path: overrides.config.clone(),
            server_url: overrides.server.clone(),
        })
        .await?;
        return Ok(());
    }

    let ctx = cmd::common::CliContext::resolve(&overrides)?;

    // Handle keys subcommands early — they don't touch the messaging
    // HTTP client.
    if let Some(Commands::Keys { action }) = cli.command {
        match action {
            KeysAction::Register { alias, nameserver } => {
                cmd::keys::register(&ctx, cmd::keys::KeysRegisterArgs { alias, nameserver })
                    .await?;
            }
            KeysAction::Renew { alias, nameserver } => {
                cmd::keys::renew(&ctx, cmd::keys::KeysRenewArgs { alias, nameserver }).await?;
            }
            KeysAction::Rotate { alias, nameserver } => {
                cmd::keys::rotate(&ctx, cmd::keys::KeysRotateArgs { alias, nameserver }).await?;
            }
            KeysAction::Protect { add, remove } => {
                cmd::keys::protect(&ctx, add.as_deref(), remove)?;
            }
            KeysAction::Export { out } => cmd::keys::export(&ctx, &out)?,
            KeysAction::Import { kit } => cmd::keys::import(&ctx, &kit)?,
            KeysAction::Verify { kit } => cmd::keys::verify(&kit)?,
        }
        return Ok(());
    }

    // Handle server subcommands early — `set` mutates the config file
    // and `info` issues a one-shot HTTP GET; neither needs the messaging
    // pipeline wired up.
    if let Some(Commands::Server { action }) = cli.command {
        match action {
            ServerAction::Set { url } => {
                cmd::server::set(&ctx, &url)?;
                let ctx = cmd::common::CliContext::resolve(&overrides)?;
                // A server that asks new identities for proof of work gets it
                // now, while the user expects `set` to talk to it, rather
                // than in the middle of their first message.
                if let Err(e) = cmd::admission::ensure(&ctx).await {
                    eprintln!("warning: {e:#}");
                }
                // Publish MLS key packages to the new server so others can
                // add this identity to encrypted channels and DMs straight
                // away. Best effort: the server may be down, or predate v0.2.
                let published = match cmd::secure::Secure::open(&ctx) {
                    Ok(secure) => secure.ensure_key_packages().await,
                    Err(e) => Err(e),
                };
                match published {
                    Ok(false) => println!(
                        "published no MLS key packages: you ended both custody and local adds \
                         at this server"
                    ),
                    Ok(true) => println!(
                        "published MLS key packages (others can now add you to encrypted \
                         channels)"
                    ),
                    Err(e) => {
                        eprintln!("warning: MLS key-package setup did not complete: {e:#}")
                    }
                }
            }
            ServerAction::Info { url } => {
                cmd::server::info(&ctx, url.as_deref()).await?;
            }
            ServerAction::Forget { url } => {
                cmd::server::forget(&ctx, url.as_deref())?;
            }
            ServerAction::Policy { release_to, any } => {
                cmd::server::policy(&ctx, release_to, any).await?;
            }
            ServerAction::Held => cmd::server::held(&ctx).await?,
            ServerAction::Approve { request_id } => {
                cmd::server::decide(&ctx, &request_id, true).await?;
            }
            ServerAction::Refuse { request_id } => {
                cmd::server::decide(&ctx, &request_id, false).await?;
            }
            ServerAction::Custody { state } => {
                cmd::server::custody(&ctx, state).await?;
            }
            ServerAction::LocalAdds { state } => {
                cmd::server::local_adds(&ctx, state).await?;
            }
        }
        return Ok(());
    }

    if let Some(Commands::Trust { action }) = cli.command {
        match action {
            TrustAction::Evidence { action } => match action {
                EvidenceAction::List => cmd::trust::evidence_list()?,
                EvidenceAction::Show { id } => cmd::trust::evidence_show(&id)?,
                EvidenceAction::Export { id, out } => {
                    cmd::trust::evidence_export(&id, out.as_deref())?;
                }
                EvidenceAction::Import { file } => cmd::trust::evidence_import(&file)?,
            },
            TrustAction::Accept { server } => cmd::trust::accept_server(&server)?,
            TrustAction::AcceptChannel { channel } => cmd::trust::accept_channel(&channel)?,
            TrustAction::Show { server } => {
                let server = match server {
                    Some(s) => s,
                    None => ctx.server_url()?,
                };
                cmd::trust::show(&ctx.identity()?, &server).await?;
            }
            TrustAction::VerifyName {
                name,
                nameserver,
                authority,
            } => {
                let delegations =
                    cmd::trust::delegations_for(ctx.effective(), &name, nameserver, authority)?;
                use jig_client::naming::Verified;
                match cmd::trust::verify_name(&name, &delegations).await? {
                    Verified::New(b) => println!(
                        "{name} → {} (attested by {}); pinned on first contact.",
                        b.did(),
                        b.attestation.ns_did
                    ),
                    Verified::Pinned(b) | Verified::Rotated { binding: b, .. } => println!(
                        "{name} → {} (attested by {}); matches this device's pin.",
                        b.did(),
                        b.attestation.ns_did
                    ),
                }
            }
            TrustAction::AcceptName {
                name,
                did,
                nameserver,
                authority,
            } => {
                let delegations =
                    cmd::trust::delegations_for(ctx.effective(), &name, nameserver, authority)?;
                match cmd::trust::accept_name(&name, &did, &delegations).await? {
                    Some(old) => println!("{name} is now pinned to {did} (was {old})."),
                    None => println!("{name} is now pinned to {did}."),
                }
            }
        }
        return Ok(());
    }

    // Handle nameserver lookups early — read-only HTTP GETs against a
    // nameserver, nothing to do with the messaging pipeline.
    if let Some(Commands::Ns { action }) = cli.command {
        match action {
            NsAction::Resolve { alias, nameserver } => {
                cmd::ns::resolve(&ctx, alias, nameserver).await?;
            }
            NsAction::List { nameserver } => {
                cmd::ns::list(&ctx, nameserver).await?;
            }
        }
        return Ok(());
    }

    // Handle channel subcommands early — they don't touch the legacy
    // messaging HTTP client; they go straight to `/api/v1/channels*` via reqwest.
    if let Some(Commands::Channel { action }) = cli.command {
        cmd::admission::ensure(&ctx).await?;
        match action {
            ChannelAction::Create {
                slug,
                tier,
                join,
                yes,
                from_dm,
                successor_of,
                exist_ok,
                visibility,
                encrypted,
            } => {
                let choice = cmd::channel::choose_tier(
                    tier.as_deref(),
                    join.as_deref(),
                    visibility.as_deref(),
                    encrypted,
                )?;
                cmd::channel::create(
                    &ctx,
                    slug,
                    choice,
                    exist_ok,
                    yes,
                    cmd::channel::ChannelLinks {
                        from_dm,
                        successor_of,
                    },
                )
                .await?;
            }
            ChannelAction::Add { slug, who, via } => {
                cmd::channel::add(&ctx, slug, who, via).await?
            }
            ChannelAction::Kick { slug, who } => cmd::channel::kick(&ctx, slug, who).await?,
            ChannelAction::Leave { slug } => cmd::channel::leave(&ctx, slug).await?,
            ChannelAction::Promote { slug } => cmd::channel::promote(&ctx, slug).await?,
            ChannelAction::Share {
                slug,
                server_did,
                grant,
            } => cmd::channel::share(&ctx, slug, server_did, grant).await?,
            ChannelAction::Move {
                channel_id,
                to,
                old_sequencer_unreachable,
            } => {
                cmd::channel::move_channel(&ctx, channel_id, to, old_sequencer_unreachable).await?
            }
            ChannelAction::Unshare { slug, server_did } => {
                cmd::channel::unshare(&ctx, slug, server_did).await?
            }
            ChannelAction::Members { slug, via } => cmd::channel::members(&ctx, slug, via).await?,
            ChannelAction::Prune { slug, via, yes } => {
                cmd::channel::prune(&ctx, slug, via, yes).await?
            }
            ChannelAction::Join { slug } => {
                cmd::channel::join(&ctx, slug).await?;
            }
            ChannelAction::Delete { slug, yes } => {
                cmd::channel::delete(&ctx, slug, yes).await?;
            }
            ChannelAction::List => {
                cmd::channel::list(&ctx).await?;
            }
        }
        return Ok(());
    }

    let config = ctx.effective().clone();
    // Fail every command below on a malformed server URL up front, as the
    // legacy HTTP client's constructor used to.
    reqwest::Url::parse(&config.server.base_url)
        .map_err(|e| anyhow::anyhow!("invalid base url: {e}"))?;
    let default_channel = config.user.default_channel.clone();

    let stdin_pipe = !io::stdin().is_terminal();
    let direct_message = cli.message;

    // Every command below but the local ones talks to the server.
    let local = matches!(
        &cli.command,
        Some(Commands::Receipt { .. } | Commands::Block { .. })
    );
    if !local {
        cmd::admission::ensure(&ctx).await?;
    }

    match cli.command {
        Some(Commands::Send { message, channel }) => {
            // F5: route through jig-client WSS submit. The CLI surface
            // preserves the `<message...>` positional vec so `jig send "hello
            // world"` and `jig send hello world` both work, and the
            // `--channel` flag still falls back to `[user] default_channel`
            // from cli.toml.
            let msg = if message.is_empty() {
                direct_message.join(" ")
            } else {
                message.join(" ")
            };
            let body = msg.trim().to_string();
            if body.is_empty() {
                return Ok(());
            }
            let channel = channel.unwrap_or(default_channel.clone());
            cmd::send::run(&ctx, channel, body).await?;
        }
        Some(Commands::Dm { who, message }) => {
            cmd::dm::run(&ctx, who, message.join(" ")).await?;
        }
        Some(Commands::Read { channel, limit }) => {
            // The signed history endpoint. The v0.0.1 `GET /blocks` this used
            // to call is gated off on every default server, so `jig read`
            // 404'd out of the box.
            let channel = channel.resolve(&default_channel);
            cmd::tail::read(&ctx, channel, limit, cli.json).await?;
        }
        Some(Commands::Tail { channel }) => {
            // F5: route through jig-client WSS subscribe. v0.0.1's HTTP-
            // polling tail (`commands::tail_messages`) is removed; this is
            // an intentional regression — v0.0.2 only ships the WSS path.
            let channel = channel.resolve(&default_channel);
            cmd::tail::run(&ctx, channel).await?;
        }
        Some(Commands::Chat { channel }) => {
            // F6: ratatui TUI combining `tail` (live history) with an
            // input box. The end-of-install demo command.
            let channel = channel.resolve(&default_channel);
            cmd::chat::run(&ctx, cmd::chat::ChatArgs { channel }).await?;
        }
        Some(Commands::Receipt { action }) => match action {
            ReceiptAction::View { file } => cmd::receipt::view_receipt(
                &file,
                cli.json,
                &jig_client::pins::Pins::default_path(),
            )?,
            ReceiptAction::Compare { first, second } => cmd::receipt::compare_receipts(
                &first,
                &second,
                &jig_client::pins::Pins::default_path(),
            )?,
        },
        Some(Commands::Block { action }) => match action {
            BlockAction::New { .. } | BlockAction::Build { .. } | BlockAction::Lint { .. } => {
                unreachable!("handled before the config is loaded")
            }
            #[cfg(feature = "local-runtime")]
            BlockAction::Test { .. } => unreachable!("handled before the config is loaded"),
            #[cfg(feature = "local-runtime")]
            BlockAction::Run { .. } => unreachable!("handled before the config is loaded"),
        },
        Some(Commands::Init { .. }) => unreachable!("init handled earlier"),
        Some(Commands::Keys { .. }) => unreachable!("keys handled earlier"),
        Some(Commands::Server { .. }) => unreachable!("server handled earlier"),
        Some(Commands::Trust { .. }) => unreachable!("trust handled earlier"),
        Some(Commands::Channel { .. }) => unreachable!("channel handled earlier"),
        Some(Commands::Ns { .. }) => unreachable!("ns handled earlier"),
        // No subcommand. These used to post through the v0.0.1 `POST /blocks`
        // route, which every default server has gated off, so all three
        // failed out of the box; they now take the same path as `jig send`
        // and `jig chat`.
        None => {
            if !direct_message.is_empty() {
                let msg = direct_message.join(" ");
                cmd::send::run(&ctx, default_channel, msg.trim().to_string()).await?;
            } else if stdin_pipe {
                use std::io::BufRead as _;
                for line in io::stdin().lock().lines() {
                    let line = line?;
                    if !line.trim().is_empty() {
                        cmd::send::run(&ctx, default_channel.clone(), line).await?;
                    }
                }
            } else {
                cmd::chat::run(
                    &ctx,
                    cmd::chat::ChatArgs {
                        channel: default_channel,
                    },
                )
                .await?;
            }
        }
    }

    Ok(())
}
