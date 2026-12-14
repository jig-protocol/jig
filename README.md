# jig

A block-based messaging protocol and reference implementation, in Rust.

A message in jig is a **block**: a signed manifest (plus optional WebAssembly code),
addressed by a blake3 CID over its own contents. Identity is a **self-certifying DID** —
`did:jig:z…` is literally your 32-byte ed25519 public key in base32
([`jig-core/src/did.rs`](repos/jig-core/src/did.rs)), generated locally, so there is no
account, no password, and nothing for a server to hand out. Servers **federate** peer to
peer over WebSocket and verify every block's signature themselves, so a relaying server
cannot forge or silently rewrite what it passes on.

Compared to its neighbours: IRC has no cryptographic identity and no durable history;
Matrix pins identity to an account on a homeserver and federates room state; Slack is a
single hosted service. jig's specific bet is that content-addressed signed blocks plus
locally-held keys plus a Wasm execution model for rendering can carry the same
conversations, and that channel-create and member-add should be the *same* signed-block
primitive as a chat message rather than a separate control plane. Whether that bet pays
off is not settled.

---

## Status: v0.2, pre-1.0. Do not put this on a public IP.

The workspace version is `0.2.0`. `v0.2.0` is the first final release, after seven signed
`v0.2.0-alpha.N` prereleases; the federation contract ships in v0.2.x. This has never been deployed
publicly — `jig.onl` is registered but serves nothing — and it has been exercised only on
loopback and private tailnets.

**Read this before running it anywhere reachable:**

- **v0.x makes no compatibility guarantee.** Any v0.x release may change the wire format,
  manifests, receipts or configuration without a migration path. What v0.x does promise is
  that a mismatch is refused, not misread: the envelope version, manifest schema and
  encryption suite are checked, and anything unsupported is rejected
  ([`repos/jig-spec/src/versioning.md`](repos/jig-spec/src/versioning.md)).

- **End-to-end encryption is per channel.** Every channel created under tiers is one MLS
  group (RFC 9420) except one created `public`
  ([JEP-0014](repos/jig-spec/jep/jep-0014-channel-tiers.md) tiers): `private` (the default),
  `server` and `shared` channels and every DM. The server stores and relays ciphertext, and
  validates every membership change without holding any group secret, so a passive operator
  cannot read it. In a `server` or `shared` channel the server decides who may join: an
  operator who controls membership can add a member and read what follows, and members see
  the add. A `public` channel is signed, not encrypted — the server stores its plaintext.
  Restricted channels are always MLS, with no opt-out ([D25](docs/ROADMAP.md)). A plaintext
  channel created before tiers is frozen and takes no new content, except an open `#jig/`
  server channel, which becomes `public`. Only `shared` and `public` channels cross servers,
  under a share, and a `shared` one as ciphertext; `private` and `server` channels stay on
  their server. Metadata (who, when,
  how much, who joined) is visible to the server either way. See
  [`docs/security/encryption.md`](docs/security/encryption.md).
- **Authentication, authorization, admission and rate limits.** Every read
  carries a signed proof of possession of the caller's key, and `visibility = "restricted"`
  is enforced on history, the listing, live delivery and posting
  ([`jig-server/src/auth/`](repos/jig-server/src/auth/),
  [`jig-pipeline/src/authorize_write.rs`](repos/jig-pipeline/src/authorize_write.rs)).
  `[auth.admission]` lets an operator refuse callers outright (bans, ruleset floors,
  unknown DIDs, or proof-of-work from DIDs it has not seen), and `[auth.rate_limit]`
  meters each DID and each address. Proof-of-work is off by default. A follower server
  relays its clients' writes to the channel's owner, which runs its full gate on each
  ([JEP-0005](repos/jig-spec/jep/jep-0005-channel-federation-contract.md) rule 15), except
  that it does not ask their authors for proof-of-work, which is the follower's to ask
  (bans, floors and rate limits still apply).
  Channel ops (`POST /api/v1/channels*`) run the same gates and need no `[debug]` flag.
- **No graphical client.** Riverdance, the unfinished GUI, is not in this repository.
  It will be licensed under the Business Source License 1.1 (decided; no licence is
  granted until its `LICENSE` file is committed), and it is not a working client. The terminal client is
  `jig chat`.
- Network-level access control — a tailnet, a firewall — is still the recommended outer
  layer, because the gates above are new and nothing sits in front of them. It is no
  longer the *only* access control; see `deploy/README.md` for what the server enforces
  on its own.

### What works, what does not

| Capability | State |
| --- | --- |
| Local `jig-server` + `jig chat` / `jig tail` over WebSocket | Works |
| Signed, content-addressed blocks (ed25519 signature, CID) | Works |
| Channel create / join / list / delete; add, kick, leave, promote, members | Works. Blocks are signature-verified and owner/membership-gated at ingest, on `/api/v1/*` with no `[debug]` flag |
| End-to-end encrypted channels (every tier but `public`) and DMs (`jig dm`) | Works: MLS (RFC 9420, `openmls`), the DID's key is the MLS signing key, the server validates commits and stores ciphertext only ([spec](repos/jig-spec/src/encryption.md), [`scripts/demo-e2ee.sh`](scripts/demo-e2ee.sh)). A `shared` channel is carried to a follower server as ciphertext; a `contract-end` does not yet remove the follower's members. One device per DID |
| Clients verify every delivered block's author signature | Works: a block a server altered is refused, not shown |
| History backfill on joining a channel (the client asks for the last 100 blocks; the server caps a request at 200; `?before=<cid>` pages further back) | Works. On an encrypted channel, only messages sent after you joined decrypt; a member who was away pages back to where it left off |
| `GET /api/v1/channels/:slug/blocks`, `/healthz`, `/metrics` | Works |
| Nameserver: alias register / resolve / rotate / renew | Works (`jig-nameserver`, `jig ns …`). `jig ns resolve` prints only verified answers, so the suffix needs a `[naming.delegations]` entry in `cli.toml` or a DNS-rooted delegation |
| Server-to-server federation over WSS | Implemented: a channel reaches another server only by a share (`jig channel share`), and a `shared` channel is carried as ciphertext; covered by the share tests in [`v0_0_2_contract.rs`](repos/jig-server/src/v0_0_2_contract.rs) (`a_post_crosses_by_a_share_and_runs_only_on_its_owner`, and for ciphertext `a_shared_mls_channel_is_written_through_its_follower_and_read_at_its_owner`). The owner can move a channel's sequencer to a carrying server (`jig channel move`), and chain heads are gossiped toward the sequencer, so a fork shows up where a record reaches a member by a path the sequencer does not control. No end-to-end integration test of the contract yet (F2 Task 11) |
| Email bridge (Resend) | Implemented in-process, but inbound mail is refused until the bridge can join a thread's MLS group (D25); see [`bridges/email/README.md`](repos/bridges/email/README.md) |
| Wasm block execution **on the server** | `text-render` executes for real on plaintext channels: the server runs its canonical module and signs the `render_hash` ([`jig-pipeline/src/ingest.rs`](repos/jig-pipeline/src/ingest.rs), step 4). Encrypted content is never executed and gets a `sealed` receipt; control-plane kinds take a synthetic one |
| Wasm block execution in the CLI (`jig block run`, `jig block test`) | Works for `jig:block` components, through the same component path as the server and client. A core module is refused; `jig block build` makes a component |
| `jig block new` / `build` / `lint` | Work: a project from a template, built into a component and checked against the determinism profile `jig-det-1` |
| Authentication / authorization | Signed proof of possession on every read; `restricted` channels membership-gated for reading, listing, live delivery and posting; membership changes owner-signed; operator admission policy, with optional proof-of-work for new DIDs; per-DID and per-address rate limits |
| Graphical client | None |
| `jig read` | Works: the signed history endpoint, decrypting encrypted channels you belong to |
| `jig --version` | Works (prints the workspace version) |
| Prebuilt release binaries | `release.yml` builds static musl Linux (x86_64, aarch64) and Apple Silicon macOS tarballs with a signed `SHA256SUMS`, gated on the install smoke test, and publishes a pre-release tag as a prerelease and a bare `vX.Y.Z` as the latest release |

A design target that has **not been measured** and should not be read as a result: 10,000
messages/second on a $5 VPS.

The 60-second `curl … | bash` install **is** measured: on 2026-10-05, installing a published
test release took 3.5s on Linux x86_64 and 3.2s on Apple Silicon (GitHub-hosted runners),
from `curl` to "hello, world" accepted in `#hello`. CI fails above 60s; see
[`docs/deployment/install-benchmark.md`](docs/deployment/install-benchmark.md).

---

## Quickstart

Requires Rust **1.97+** (MSRV is set by wasmtime); `rust-toolchain.toml` pins the exact toolchain CI uses, and rustup picks it up automatically. Build the two binaries:

```bash
git clone https://github.com/jig-protocol/jig
cd jig/repos
cargo build --release -p jig-server -p jig-cli
export PATH="$PWD/target/release:$PATH"
```

Generate a config, then start the server. `--init-config` writes a commented template that
binds `127.0.0.1:7117` and serves TLS with a certificate the server makes itself on first
start (key exchange is post-quantum only: a client without ML-KEM key exchange gets
`403 POST_QUANTUM_REQUIRED` on everything but the public routes); the channel commands need nothing beyond it:

```bash
jig-server --init-config ~/.jig/config.toml
jig-server --config ~/.jig/config.toml
```

In another shell, make an identity, point the client at the server, create a channel, and
open the TUI:

```bash
jig init <nickname>                 # writes ~/.jig/cli.toml + ~/.jig/keys/<did>.jigkey
jig server set https://127.0.0.1:7117   # pins the server's DID, which vouches for its certificate
jig channel create '#hello'
jig chat '#hello'                   # Enter sends; Ctrl+Q or Esc quits
```

`jig send "text" --channel '#hello'` and `jig tail '#hello'` are the
non-interactive equivalents, and `jig read '#hello'` prints the backlog and exits. `chat`, `tail`, and `read` each take the channel
either positionally or as `--channel`; `send` is flag-only, since its positional
slot is the message body. `jig server info` prints the server's advertised
`/.well-known/jig` capabilities, including any unsafe options it has enabled.

`jig chat` and `jig tail` exit non-zero when the connection drops but do not reconnect on
their own; [`scripts/jig-room.sh`](scripts/jig-room.sh) is the deliberate `until`-loop
stand-in.

### Channel tiers, encrypted channels and DMs

Every channel has a tier, fixed when it is created:

- `private`, the default: end-to-end encrypted, and people join only when its owner adds them.
- `server`: end-to-end encrypted, and anyone holding the `--join` role on this server
  (`member` by default, or `guest`) joins it themselves.
- `shared`: as `server`, carried to other servers by a share (`jig channel share`).
- `public`: stored in readable form, so anyone who can read the server, its operator
  included, can read it. `jig` labels it wherever it shows it, and asks you to confirm when
  you create one (`--yes` confirms without asking).

`jig channel list` marks each channel's tier. A plaintext channel created before tiers is
frozen: it takes no new posts, but its old messages are still stored in readable form.
Every message is signed, which proves who wrote it; that is a different thing from
encryption. Even in an encrypted channel the server sees who posts where and when.

Each person runs `jig init` and `jig server set` once; `server set` publishes the MLS key
packages others need to add you while you are offline.

```bash
jig channel create '#ops'                         # private
jig channel add '#ops' <did-or-contact-name>      # owner only; commits them into the MLS group
jig send --channel '#ops' "rotate the keys"       # the server stores ciphertext
jig channel kick '#ops' <did-or-contact-name>     # they cannot read what follows
jig channel leave '#ops'                          # anyone but the owner
jig channel members '#ops'
jig dm <did-or-contact-name> "just us"            # a locked, encrypted channel for two

jig channel create '#team' --tier server         # members of this server join it themselves
jig channel join '#team'                          # once, before the first `jig chat`
jig channel create '#news' --tier public          # readable by anyone; asks you to confirm
```

`--join guest` lowers the bar to guests, which admits any key the server admits, `--anon`
session keys included. A `server` or `shared` channel is joined with `jig channel join`, by
MLS external commit; history from before you joined stays sealed.
[`scripts/demo-e2ee.sh`](scripts/demo-e2ee.sh) runs all of this against a throwaway server
with three users and then searches the server's files for what they said.

### About `install.sh`

[`install.sh`](install.sh) at the repo root automates the above with no `[debug]` flag
and no prompts:

```bash
curl -fsSL https://raw.githubusercontent.com/jig-protocol/jig/main/install.sh | bash
# private repo: JIG_GITHUB_TOKEN=$(gh auth token) bash install.sh
```

It downloads `jig-<os>-<arch>.tar.gz` from the latest final GitHub Release, or the newest
prerelease when there is no final one (`JIG_VERSION=<tag>` to pin), verifies `SHA256SUMS.sig` with `ssh-keygen -Y` against the pinned release key and the
tarball against `SHA256SUMS`, and installs into `~/.jig/bin`. It then starts `jig-server` on
`127.0.0.1:7117`, creates `#hello`, posts "hello, world", and opens `jig chat` if a terminal
is attached. `JIG_INSTALL_FROM=source` builds from a checkout instead (minutes, not seconds).
The knobs are listed at the top of the script.

---

## Workspace

Cargo workspace root is [`repos/`](repos/), not the repo root. `deny.toml` is the exception
and lives at the repo root.

| Crate | What it is |
| --- | --- |
| [`jig-core`](repos/jig-core/) | Protocol primitives: DIDs, manifests, bundles, CIDs, receipts, signing, capability DSL |
| [`jig-pipeline`](repos/jig-pipeline/) | Shared ingest → effect → persist → fanout pipeline used by both servers |
| [`jig-server`](repos/jig-server/) | Reference server: WebSocket + HTTP, SQLite storage, federation, bridge hosting |
| [`jig-client`](repos/jig-client/) | Client library: WSS connection, identity loading, bundle construction, block verification, encrypted-channel state |
| [`jig-mls`](repos/jig-mls/) | MLS (RFC 9420) via `openmls`: the server's validating delivery service and the client's group member |
| [`jig-cli`](repos/jig-cli/) | The `jig` binary — init, server, send, read, tail, chat, dm, channel, keys, trust, receipt, ns, block |
| [`jig-config`](repos/jig-config/) | Shared TOML config types and loader |
| [`jig-nameserver`](repos/jig-nameserver/) | DID/alias registry: register, resolve, rotate, renew |
| [`jig-runtime`](repos/jig-runtime/) | Wasmtime-based Wasm runtime: deterministic execution, fuel metering, receipts |
| [`bridges/core`](repos/bridges/core/) | Common `Bridge` trait and context types |
| [`bridges/email`](repos/bridges/email/) | In-process email bridge (Resend provider) |
| [`text-block`](repos/text-block/) | The canonical `text-render` Wasm block (`wasm32-unknown-unknown`, embedded in the server) |
| [`integration-tests`](repos/integration-tests/) | Cross-component scenario tests: federation, TOFU mismatch, nameserver modes, persistence across restart, email bridge, TLS, encrypted channels |

Not a Cargo member: [`repos/jig-spec/`](repos/jig-spec/), an mdBook protocol spec, still
draft scaffolding, licensed CC-BY-4.0.

## Building and testing

```bash
cd repos
cargo build --workspace
cargo nextest run --workspace     # no environment variables required
```

`cargo nextest run --workspace` works from a clean checkout with nothing exported.

One environment caveat: stop any local `jig-server` on `127.0.0.1:7117` first.
`jig-cli::global_flags missing_implicit_config_still_falls_back_to_defaults` asserts that
the default port is unreachable, so it fails against your own running server.

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs four jobs on pull
requests and the merge queue: `changes` (skips the build jobs on drafts and docs-only PRs),
`workspace` (fmt, clippy, nextest on every workspace crate),
`wasm-build` (`text-block` for `wasm32-unknown-unknown`), and `dependency-policy`
(`cargo deny check` — advisories, bans, licenses, sources). A fifth job, `nightly`, runs
on the daily schedule: doc tests, which nextest does not run, and clippy on
`jig-runtime`'s `tracing` feature. It skips itself when nothing under `repos/` (Markdown
aside) and not `rust-toolchain.toml` changed in the last 25 hours, and it is not a
required check. Jobs that build install the toolchain `rust-toolchain.toml` pins.

## Where to go next

| You want to | Read |
| --- | --- |
| Run a server on a box you already have | [`deploy/README.md`](deploy/README.md) |
| Know exactly what shipped and what did not | [`docs/RELEASE_READINESS.md`](docs/RELEASE_READINESS.md), and each release's notes in [`.github/release/notes/`](.github/release/notes/) |
| See where the project is headed, phase by phase | [`docs/ROADMAP.md`](docs/ROADMAP.md) |
| Find any doc in the repo, with a currency label | [`docs/README.md`](docs/README.md) |
| Understand why something is shaped the way it is | [`docs/superpowers/`](docs/superpowers/) |
| Report a vulnerability | [`SECURITY.md`](SECURITY.md) (security@jig.onl) |
| Know what a hostile server operator can and cannot do | the [threat register](repos/jig-spec/src/threat-register.md) and [`docs/security/`](docs/security/operator-threat-model.md) |

Back up `server.jigkey`, and a way to open it, before you do anything else. Losing it changes the server's DID, so
the server comes back as a different identity: its receipts are signed by a new key, and
federation peers that list it by `expected_did` hold a stale value. The CLI pins each server's
DID on first contact (JEP-0002, threat-register OP-08), so a lost key looks like a
man-in-the-middle to every client that has connected before. `deploy/README.md` opens
with this for a reason.

[`CONTRIBUTING.md`](CONTRIBUTING.md) covers the implementation, the DAG rule, and how to send a change. [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) is the community standard. [`repos/jig-spec/CONTRIBUTING.md`](repos/jig-spec/CONTRIBUTING.md) is the spec-only guide.

## License

Dual-licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT license ([`LICENSE-MIT`](LICENSE-MIT))

at your option. This is the customary Rust dual licence, chosen deliberately: a protocol
that cannot be embedded is not a protocol, so every crate you would need to speak jig —
`jig-core`, `jig-client`, `jig-server`, `jig-pipeline`, `jig-runtime`, `jig-nameserver`,
`jig-config`, `jig-cli`, the bridges, and the sample blocks — is permissively licensed for
any use, commercial included.

One deliberate exception:

| Scope | Licence | Why |
| --- | --- | --- |
| [`repos/jig-spec/`](repos/jig-spec/) | CC-BY-4.0 | The written specification, not code. Attribution only, no share-alike, so implementation guides and second implementations can reuse the text freely. |

Riverdance, the unfinished GUI, is not part of this repository. It will be licensed under
the Business Source License 1.1, converting to MIT OR Apache-2.0 after four years; no licence
is granted until its `LICENSE` file is committed.

### Contribution

Unless you state otherwise, any contribution you intentionally submit for inclusion in the
work, as defined in the Apache-2.0 licence, shall be dual-licensed as above, without any
additional terms or conditions.

## Relationship to gigue

jig is sponsored by gigue, which builds a closed-source product of the same name. The
dependency direction is one-way and enforced as a rule: **gigue may depend on jig; jig
never depends on gigue.** No gigue code is in this repository.
