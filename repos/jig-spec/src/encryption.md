# Encryption

> **v0.2 implements `mls`.** A channel created under `mls` is one MLS group: its content is
> end-to-end encrypted and the server stores ciphertext it cannot read. The channel's tier
> fixes its suite ([JEP-0014](https://github.com/jig-protocol/jig/blob/main/repos/jig-spec/jep/jep-0014-channel-tiers.md)):
> `private`, `server` and `shared` are `mls`, and only `public` is `none`. A `shared`
> channel crosses servers as ciphertext under a share (JEP-0005); a `contract-end` does not
> yet remove the follower's members. Design record:
> [M2 design](https://github.com/jig-protocol/jig/blob/main/docs/superpowers/specs/2026-10-11-m2-mls-and-channel-dynamics-design.md);
> rationale: [`docs/security/encryption.md`](https://github.com/jig-protocol/jig/blob/main/docs/security/encryption.md);
> open questions: [JEP-0001](https://github.com/jig-protocol/jig/blob/main/repos/jig-spec/jep/jep-0001-encryption-suites.md).

## Suites

An **encryption suite** names the scheme that protects a payload. Suites are pluggable,
and a channel's suite is chosen at creation:

- A **restricted** channel is always `mls`. Content a server can read is not restricted
  from that server's operator, so a creator who wants plaintext makes an open channel.
- An **open** channel created without a suite is `none` (signed, not encrypted). Its
  creator MAY choose `mls` instead.

An operator MAY run another registered suite. Adding a suite is a registry entry plus a JEP
and conformance vectors. It MUST NOT need a wire-format change.

### Registry

| Identifier | Scheme | Status |
| --- | --- | --- |
| `none` | No encryption. Signatures still apply. | Implemented |
| `mls` | MLS, [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420), cipher suite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` | Implemented in v0.2; across servers for `shared` channels |
| `test-aead` | ChaCha20-Poly1305 under a published key ([JEP-0001](https://github.com/jig-protocol/jig/blob/main/repos/jig-spec/jep/jep-0001-encryption-suites.md#the-test-suite)) | Reserved for conformance testing |

Identifiers are lowercase ASCII and compared byte for byte. Identifiers starting `test-` are
reserved for conformance testing. A production implementation MUST NOT implement them and
refuses them as unregistered (`UNSUPPORTED_SUITE`); a server MUST NOT advertise one.

Every registered suite ships conformance vectors in
[`vectors/suites/`](https://github.com/jig-protocol/jig/tree/main/repos/jig-spec/vectors/suites),
in the format JEP-0001 defines.

### Where the suite is carried

- The wire envelope: `suite` on every frame ([Versioning](versioning.md#envelope)). An
  absent `suite` means `none`. A frame is never encrypted as a unit — it carries blocks,
  and an encrypted block is encrypted inside its manifest — so the only frame suite is
  `none`, and a frame declaring `mls` is refused. The handshake's `suites` list names the
  content suites a server can host.
- The block manifest: `privacy.encryption`. An absent `privacy` means `none`.
- The channel: the suite fixed when the channel is created (see [Channels](#channels)).

### Rejection rules

An implementation MUST refuse a frame or manifest whose suite is:

1. not in the registry (`UNSUPPORTED_SUITE`), or
2. registered but not implemented by it (`UNSUPPORTED_SUITE`).

It MUST NOT ignore an unknown suite, treat it as `none`, or forward the payload as if it
had been understood. A list of suites *offered* during negotiation is different: entries
the receiver does not know are skipped, and negotiation fails if nothing remains.

## Channels

Every conversation is a channel. An encrypted channel is one MLS group.

- A channel's suite is chosen by its creator and recorded in the signed channel-creation
  block. It is fixed at creation.
- A server MUST refuse a `channel-create` whose visibility is not `open` and whose suite is
  not `mls` (`RESTRICTED_REQUIRES_MLS`). An absent visibility is `open`; any other value
  is restricted.
- A restricted channel whose suite is `none`, created before this rule, is **frozen**: its
  history stays readable to its members, and a server MUST refuse new content for it
  (`CHANNEL_FROZEN`). Membership changes, promotion to open and archiving still apply.
  Promoted to open, it takes content again as an open channel.
- A **DM** is a channel with two members and **locked membership**. A group DM is a
  locked channel with more members. There is no separate DM scheme.
- A DM's slug is derived from the pair's DIDs, so either side finds it. Write each DID in
  canonical form: `did:jig:z` followed by the unpadded, lowercase RFC 4648 base32 of the
  32-byte Ed25519 key. Call the bytewise-lesser one A and the other B. The slug is `#dm/`
  followed by all 64 lowercase hex digits of the BLAKE3-256 hash of three parts, in this
  order: (`domain`, `jig-dm-v2`), (`a`, A), (`b`, B). Each part is hashed as its label's
  UTF-8 bytes, then the value's length in bytes as an 8-byte little-endian integer, then
  the value's UTF-8 bytes.
- An email-bridge mail thread's slug is derived the same way, under its own prefix and
  domain: `#email/` followed by all 64 lowercase hex digits of the BLAKE3-256 hash of
  (`domain`, `jig-email-thread-v2`), (`a`, A), (`b`, B). The `#email/` prefix is reserved
  for the bridge.
- The `#dm/` prefix is reserved for DMs. A server MUST refuse to create any `#dm/` channel
  unless the creation block names a `dm_peer`, the creator and that `dm_peer` derive its
  slug, and it is locked and `mls`. A client MUST NOT treat a channel as a DM with a peer
  while the channel's MLS group holds anyone else.
- **Locked membership** means nobody joins on their own: the member set changes only
  through an explicit, signed membership block.
- Growing a conversation (DM → group DM → channel) is a membership change on the same
  channel: adding members, or unlocking membership. It is never a migration to another
  scheme.
- A client MUST NOT post to a channel under a suite other than the channel's. A client
  that holds a channel's MLS group MUST treat the channel as `mls` whatever a server says
  about it.
- A client MUST learn a channel's suite from the signed creation block, not from a
  server's description of the channel: the block must hash to the channel's id, be a
  `channel-create` for that slug, and carry its author's signature. A client SHOULD pin
  that block on first sight and refuse a different creation block under the same slug.

## MLS mapping

One channel is one MLS group. Membership blocks carry the MLS handshake; content blocks
carry application messages.

### Identity

A leaf's credential is an MLS basic credential whose identity is the member's canonical
`did:jig` string, and its signature key MUST be that DID's Ed25519 key. A leaf where the
two disagree MUST be refused by the server and by every member.

### Blocks

| Block | Metadata on an `mls` channel |
| --- | --- |
| `channel-create` | `suite: "mls"`; `mls_group_info` and `mls_ratchet_tree` for epoch 0, holding only the creator |
| `member-add` (owner adds `member_did`) | `mls_commit` adding exactly `member_did`; `mls_welcome`; `mls_group_info` for the new epoch |
| `member-add` (self-join, open channel) | `mls_commit`, an external commit whose new leaf is the sender; `mls_group_info` |
| `member-remove` (removing `member_did`) | `mls_commit` removing exactly `member_did`'s leaf; `mls_group_info` |
| `member-remove` (leaving) | none: a member cannot commit its own removal |
| content (`text-render`, …) | `privacy.encryption = "mls"`; `mls_message`, an MLS application `PrivateMessage`; no `body` |

All MLS values are standard base64 of their TLS encoding. Commit-carrying blocks also name
`mls_epoch`, the epoch the commit was built on. Commits MUST be MLS `PublicMessage`s
(wire-format policy *mixed plaintext*), so a server can validate them; application messages
are always `PrivateMessage`s.

### Server obligations

A server hosting an `mls` channel is a validating delivery service. It MUST:

1. track the group's public state from the creation block;
2. accept a commit-carrying block only if the commit is valid for the current epoch and
   does exactly what the block says (the add, external join or removal it names, and no
   other proposals); otherwise refuse with `STALE_EPOCH` (wrong epoch, `409`) or
   `MLS_REJECTED` (`400`);
3. apply accepted commits in order, so the channel has one linear history;
4. refuse content whose suite is not the channel's (`SUITE_MISMATCH`), plaintext `body` on
   an `mls` channel, and application messages for another group or more than a few epochs
   old;
5. not execute encrypted content. Its receipt for such a block is marked
   `"content": "sealed"` and carries no `render_hash`.

A server SHOULD serve published key packages (`/api/v1/mls/key-packages`) and the newest
group info of a channel (`/api/v1/channels/{slug}/mls/group-info`) to callers who may read
the channel.

To add a member who stocked no packages on the channel's server, the adding client asks
one of the member's custodians: a server the member's signed reachability record lists
(JEP-0004 rule 21). The request is signed by the adder, names the channel and the
custodian, and goes to `POST /api/v1/custody/{did}/requests` on the custodian
(JEP-0005 rule 21a). The channel's server takes no part. A custodian can withhold a
package but cannot forge one: the adder checks the package is the member's before it
commits.

### Leaving

A member leaves with a `member-remove` naming itself and carrying no commit. The server
removes the membership at once. Any remaining member then sends a `member-remove` with the
commit removing the departed leaf. Until it does, a departed member that obtained new
ciphertext by other means could still decrypt it; a server does not deliver it to them.

## What the server sees

Under an encrypted suite the server stores and relays ciphertext. It sees routing
metadata: sender DID, channel, timestamps, sizes and membership changes — including, from
the commits it validates, who was added and removed and when. This chapter makes no
metadata-privacy claim. See the [threat register](threat-register.md) (OP-04).

## Federation

A cross-server channel's suite is part of its federation contract, fixed at setup. A
server that cannot speak the suite cannot join the channel, the same way a TLS handshake
with no common cipher suite fails.

In v0.2 an `mls` channel crosses servers only as a `shared` channel under a share
([JEP-0005](https://github.com/jig-protocol/jig/blob/main/repos/jig-spec/jep/jep-0005-channel-federation-contract.md)).
Its owner sequences it and validates its commits; a follower checks each commit against its
mirror of the group's public state (rule 19) and relays its members' writes to the owner
(rule 15). `private` and `server` channels never leave their server. A follower does not yet
remove its members after a `contract-end`.
