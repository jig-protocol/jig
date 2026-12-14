+++
jep = 0013
title = "Post-Quantum Cryptography at 0.3"
status = "Draft"
type = "Standards Track"
category = "Security"
authors = ["DJ <dev@jig.onl>"]
created = "2026-10-25"
requires = ["0001", "0002", "0004", "0005", "0008", "0009", "0012"]
replaces = []
superseded_by = []
discussions_to = "https://github.com/jig-protocol/jig/issues"
+++

# Abstract

Every signature in jig 0.2 is ed25519, and every encrypted channel uses one MLS
ciphersuite, `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (0x0001). This JEP treats
X25519, Ed25519 and P-256 as broken, and makes post-quantum cryptography mandatory from
0.3.0. 0.3.0 is a flag day: it does not read 0.2 identities, signatures or channels.

It specifies:

1. **A signature-algorithm registry** in which every classical algorithm is `refused`. A
   verifier takes the algorithm from the signer's DID, never from the signed object.
2. **One DID form.** The DID is a hash of an algorithm tag and a hash-based root key
   (SLH-DSA). The root delegates ML-DSA-87 operational keys, so the DID survives a rotation
   of the operational keys, and a pre-rotation commitment, kept offline in a recovery kit,
   lets the root itself rotate. Devices share one operational key, and nothing records a
   DID's keys or devices where a stranger can look them up, so key ablation holds.
3. **ML-DSA-87 for every other signature:** blocks, records, receipts, attestations, the
   handshake, request proofs and the admission proof. Each has a size budget, and request
   proofs move out of HTTP headers.
4. **One MLS ciphersuite:** ML-KEM-1024, AES-256-GCM, SHA-384 and ML-DSA-87.
5. **256-bit symmetric keys everywhere**, TLS to jig endpoints that fails closed without
   ML-KEM, and server authentication by an ML-DSA-87 signature over each connection's TLS
   exporter, so that nothing relies on the certificate.
6. **An implementation gate**: known-answer vectors, fuzzed verification and an audit
   budget, in place of waiting for RFCs.
7. **One 0.3 plan**, shipped with the crate rename.

# Motivation

## Posture

jig treats the curves it uses today as broken. This is a policy decision, not a
cryptanalytic result, and it is deliberately more conservative than the public record:

- **NSA, "Immediate Actions to Push Toward Post-Quantum" (2026-12-02)** tells its
  audience to move to post-quantum cryptography now. Public reading of it names Ed25519,
  excludes P-256 by implication, and leaves the status of X25519 open.
- **Filippo Valsorda,
  ["What to Make of the NSA Advisory"](https://words.filippo.io/nsa-advisory/)**, reads the
  advisory as pointing at 256-bit elliptic curves as a class, P-256 and the Curve25519 family
  included.

jig does not wait to learn which reading is right. A protocol whose identities are keys
cannot repair a broken identity key after the fact, so the cost of being early is a flag day
and larger objects, while the cost of being late is every identity at once. jig therefore
treats X25519, Ed25519 and P-256 as broken for every purpose: no new signature, no key
exchange, and no verification of an old signature as evidence of anything.

## Diversity

Two of the NIST post-quantum finalists were broken outright in 2022, after years of public
analysis:

- **Rainbow** (multivariate signatures): Beullens, "Breaking Rainbow Takes a Weekend on a
  Laptop", [IACR ePrint 2022/214](https://eprint.iacr.org/2022/214).
- **SIKE** (isogeny key exchange): Castryck and Decru, "An efficient key recovery attack on
  SIDH", [IACR ePrint 2022/975](https://eprint.iacr.org/2022/975).

ML-KEM and ML-DSA both rest on module lattices. A structural break in lattices would break
jig's confidentiality and its operational signatures together. This JEP therefore puts the
identity root on a different assumption: SLH-DSA, whose security rests only on its hash
function. A lattice break would still be a disaster, but identities could survive it and
delegate new keys.

## Goals

- Every signature, key exchange and AEAD in jig 0.3 is post-quantum or 256-bit symmetric.
- An identity keeps its DID through rotation of its operational keys and of its root.
- A holder can add a device and survive losing one, including the one holding the root,
  from first run.
- Nothing is keyed by DID outside the parties a DID acts with: no home server, no
  per-identity log, no device list. A holder can drop a DID and start an unlinkable one.
- One ciphersuite, one signature algorithm per role, and nothing to negotiate down to.

## Non-goals

- **Reading 0.2.** 0.3 does not read 0.2 identities, channels or history, and nothing
  migrates from a 0.2 DID (section 2.4).
- **Building primitives.** jig builds no KEM, signature scheme, AEAD or MLS implementation.
  Its code is the registry, the gates, the encodings and the vectors.
- **Hash agility.** BLAKE3-256 stays. Grover's algorithm gives at most a square-root
  speed-up against preimages, which leaves a 256-bit hash with ample margin, and CIDs
  already carry a multihash code.

# Specification

The key words MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. The signature-algorithm registry

The spec keeps a registry of signature algorithms, alongside the suite registry. Each entry
has:

- an identifier;
- a 16-bit `alg` code;
- its COSE algorithm value;
- its public-key and signature sizes;
- its role: `root`, `operational`, or both;
- a status: `active` or `refused`;
- the JEP that added it.

| Identifier | `alg` | COSE | Public key | Signature | Role | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `ed25519` | 1 | -8 (EdDSA) | 32 | 64 | — | refused |
| `slh-dsa-sha2-256s` | 2 | the COSE registry's SLH-DSA-SHA2-256s value | 64 | 29,792 | root | active |
| `ml-dsa-87` | 3 | the COSE registry's ML-DSA-87 value | 2,592 | 4,627 | operational; root under the kill rule (section 2.3) | active |

Sizes are in bytes, from FIPS 204 and FIPS 205. The COSE values are fixed with the test
vectors.

Rules:

1. **A verifier MUST take the algorithm from the signer's key**: for a root signature, the
   root that signed it, as established by the DID and the rotation chain (section 2.3), so
   the DID's `alg` for root 0 and the rotation's algorithm for every later root; for an
   operational signature, the delegation (section 2.2). It MUST check
   that the object's own algorithm field, where it has one, names the same algorithm, and
   refuse the object if not. An algorithm field is never a reason to try another algorithm.
2. **An unregistered or `refused` algorithm is refused** (fail closed). `ed25519` keeps its
   code so that a `z` DID or an `alg` of 1 is refused by name, not by accident.
3. **A role is enforced.** A root key signs only delegations, root rotations and retirements. An
   operational key signs everything else and never a delegation.
4. **Strict verification.** Every verification is the algorithm's strict form, including
   the FIPS 204 bound checks on the hint and on the norm of the signature. A signature has
   exactly one valid encoding: hint indices are strictly increasing, with no duplicates.
   CVE-2026-24850 (section 6) is the concrete case: a release candidate of the `ml-dsa`
   crate accepted duplicate hint indices, so one signature had more than one valid
   encoding.
5. **Context strings.** ML-DSA and SLH-DSA signatures use the FIPS 204 / FIPS 205 pure
   form with an empty context. Domain separation comes from jig's domain strings inside the
   signed payload, as it does today.

Adding an algorithm, or making one `active`, takes a JEP that gives its entry, its test
vectors and the evidence in section 6.

## 2. Identity

### 2.1 The DID

```text
did:jig:k<base32-lowercase-nopad( alg (u16, big-endian)
                                || BLAKE3-256( "jig-did-key-v1" || alg || root_pk || next ) )>
```

- `alg` is the root algorithm, `root_pk` is the first root public key, and `next` is the
  32-byte commitment to the next root key (section 2.3).
- The identifier is 55 characters after `did:jig:k`. A DID that spelled out the key would
  be about 100 characters for SLH-DSA and 4,000 for ML-DSA-87; the hash keeps DIDs one size
  whatever the root algorithm.
- The `z` form (`did:jig:z`, an ed25519 key) is refused (section 2.4).
- The domain string and the `alg` inside the hash keep two algorithms from ever sharing a
  DID.

### 2.2 Root and operational keys

The root key signs one kind of object, a **delegation**: a COSE_Sign1 with domain
`jig-key-delegation-v1` whose payload names:

- the DID;
- the root key's sequence number (section 2.3);
- the operational public key and its algorithm (`ml-dsa-87`);
- an issue time, and optionally an expiry;
- the hashes of operational keys it revokes.

Everything else is signed by an operational key, MLS leaf certificates included (section
4.3). A signed object names its operational key by the BLAKE3-256 hash of the delegation,
not by carrying the key. A verifier fetches the delegation once, checks it against the
DID's current root, and caches it.

**One operational key per identity, not per device.** A holder SHOULD keep exactly one
unrevoked delegation at a time, and every device it pairs holds that one operational key
(section 2.5). A delegation therefore says nothing about how many devices a DID has, and an
object says nothing about which device signed it.

**Where delegations come from.** A DID has no home server (JEP-0004, JEP-0005 rule 4), and
nothing serves a DID's keys by DID. A delegation, with the root rotations that lead to the
root that signed it (section 2.3), travels:

- alongside every object that names it: a server that stores an object stores its
  signer's delegation and rotations with it, and serves them by hash, so a reader never
  needs the signer, or any server the signer chose, to be online;
- with the signer's first authenticated request to a server, and in the handshake for a
  server's own identity (section 3.2);
- from a nameserver holding one of the DID's aliases, beside the attestation, as the
  holder's latest `key-update` (section 2.3), if the holder registered a name there.

A server or nameserver MUST NOT serve a DID's delegations or rotations looked up by DID,
except a nameserver serving them beside an alias the holder registered with it. It MUST NOT enter them into a log
or index keyed by DID. Delegations and rotations reach the parties a DID acts with, and no
one else.

A delegation is about 32.5 KB with an SLH-DSA root: a 29,792-byte signature, a 2,592-byte
key, and fields. It is fetched once per operational key, not once per object.

**Revocation.** A new delegation that lists an old operational key's hash revokes it.
Revocation cannot rest on a time the signer chose, because whoever stole the key can date a
forgery before the revocation. So validity is anchored to evidence the signer does not
control:

- An object signed by a revoked key stays valid only if a server receipt or `ingest` record
  for the object is included in a witnessed checkpoint (JEP-0009 rule 33, counted at the
  ruleset's `witness_threshold`) whose group time is earlier than the group time of the
  first witnessed checkpoint, of a log the verifier holds, that includes the revoking
  delegation. A position in an unwitnessed log, or one compared across two logs, is not
  evidence. A checkpoint from a log with no witnesses (`witness_threshold` of 0) is not
  witnessed for this purpose, since its time is its owner's.
- Every other object signed by a revoked key is refused, whatever time it claims.
- An object that was accepted before the revocation and has no such evidence is refused
  when it is next verified. A holder who revokes a key accepts that cost.

The logs here are the logs of channels and servers, which carry objects. The revoking
delegation enters them because the holder posts it there (section 2.3, "Telling the
parties a DID acts with"), not because any log tracks the DID.

### 2.3 Root rotation and the kill rule

**Pre-rotation.** Each root key commits to its successor, as in pre-rotation schemes
(KERI is the best-known). `next` is `BLAKE3-256("jig-next-root-v1" || alg' || root_pk')`
for the next root key. A **root rotation** is a COSE_Sign1 with domain `jig-root-rotation-v1`,
**signed by the next root key it reveals**, not by the root it supersedes, as in KERI. It
carries:

- the DID and the sequence number N + 1 of the root it makes current;
- the revealed root's public key and algorithm, which MUST hash to the `next` of root N;
- a new `next`, committing to the key after that, which the holder generates before
  signing;
- `keep`, a list of hashes of delegations signed by root N that stay valid (item 1 below);
- `compromised`, a boolean that says whether the holder considers root N stolen, and,
  when it is true, an optional `compromised_since`: a group time before which delegations
  of root N that a witnessed checkpoint includes stay valid (item 2 below).

Because the rotation needs only the kit's key, a holder who has lost the root device can
still rotate, and a thief who holds only the current root cannot.

The point is that a stolen current root key cannot rotate the identity to an attacker's key:
the attacker would also need the next key, which the holder keeps offline, in the recovery
kit (section 2.5), and has never used. The root's sequence number counts rotations, and
every delegation names the sequence number of the root that signed it. A rotation may
change the algorithm, which is how a root moves off ML-DSA-87 under the kill rule, or off a
broken SLH-DSA parameter set.

**Telling the parties a DID acts with.** Pre-rotation protects the future, not a verifier's
stale view of the present. jig keeps no record of a DID's rotations anywhere a stranger can
look them up (section 2.2), so a rotation or revocation reaches verifiers the way any
statement does: the holder posts it to the parties it acts with. When the holder rotates
the root or revokes an operational key, its client posts a **`key-update`** (the rotation,
the new delegation, or both) to:

- every channel the DID is a member of, from the client's own list, as a block through
  `ingest`;
- every server it authenticates to, and every custodian holding its key packages;
- every nameserver that holds one of its aliases, which serves it with the attestation;
- any contact the holder chooses.

A `key-update` names only the DID it updates. It ties no two DIDs together and says nothing
about devices. Each party learns only that a DID it already deals with changed its key.

**Relay along existing edges.** The holder's list of parties can be lost with the device
that kept it. So a party that accepts a `key-update` passes it on to the parties it
already shares that DID with, and to no one else:

- a server forwards it to every peer that sequences a channel the DID is a member of
  (JEP-0005), and into each such channel it sequences, as a block;
- a custodian forwards it to the servers it released the DID's key packages to;
- a nameserver forwards it to the nameservers of its ruleset group that hold a binding or
  standing for that DID (JEP-0009).

Each forward travels an edge that already exists because of the DID's own activity, so
relaying reaches the parties the DID acts with without anyone holding a list of them. A
party tracks delivery per edge: it retries each forward until that peer acknowledges the
`key-update`, and it never forwards a `key-update` to a peer that has already acknowledged
it, so relaying ends.

Verifiers then apply these rules:

1. **Sequence numbers only go up.** A verifier keeps, for each DID it has accepted anything
   from, the newest root state it holds. Once it holds rotation N, it refuses every rotation
   that does not extend the chain it holds. A delegation signed by an earlier root k < N is
   accepted only if rotation k + 1 lists it in `keep`, or if it is included in a witnessed
   checkpoint whose group time is earlier than a cut-off: the group time of the first
   witnessed checkpoint, of a log the verifier holds, that includes rotation k + 1 when that
   rotation is not marked compromised, and its `compromised_since` when it is (a compromised
   rotation without `compromised_since` has no cut-off, and only `keep` applies). Every other delegation from a superseded root is refused. A
   holder therefore lists its current delegations in `keep` at every rotation, so that an
   ordinary rotation leaves its operational key working, and a stranger with a stale view
   cannot slip in a delegation from the old root.
2. **Rotation does not revoke, unless it says so.** A delegation that passes item 1 stays
   valid after later rotations, and so do the objects that name it, until a delegation
   revokes its key (section 2.2). A rotation MAY mark the root it supersedes as compromised.
   Every delegation signed by that root is then revoked, except those listed in `keep` and,
   when `compromised_since` is set, those a witnessed checkpoint included before that group
   time. Objects signed under a delegation so revoked are refused, whatever evidence of time
   they carry; the evidence rule of section 2.2 does not apply to them. A holder who rotates
   because a root was stolen marks it compromised, and does not have to find each
   delegation the thief signed: `compromised_since`, set to when the holder last had the
   device, keeps its own earlier delegations without naming them.
3. **Servers enforce what they have seen.** A server that holds rotation N for a DID MUST
   refuse, at `ingest` and at authentication, any new object or request under a delegation
   from a root below N that item 1 does not accept, and MUST attach the newest rotation it
   holds when it serves that DID's objects. A rotation posted to a channel therefore stops
   the old root there for every member, whatever each member's client has seen.
4. **Standing moves only on current state.** A change of standing (a role, an alias
   binding, a sequencer, a key link, an admission) MUST be checked against the newest root
   state the verifier can obtain from the parties it shares with that DID, whether or not
   the verifier has seen and cached the delegation that authorises it: the channel's chain, the
   nameserver's attestation, the server's stored rotations. A delegation the verifier
   cannot so check is good for display only and MUST NOT authorise a change of state.
5. **Residual risk.** A verifier the holder never told, and that shares no channel, server
   or nameserver with the DID, can accept a delegation from a stolen root the holder has
   since rotated away from. Such a verifier holds no standing the DID earned (item 4), so
   what the thief gains there is what a fresh DID would get (section 2.6). The spec says so
   plainly: propagation is bounded by where the DID acts, not by any global guarantee.

**The kill rule.** If no SLH-DSA implementation has passed the gate in section 6 when 0.3
is cut, the root algorithm is `ml-dsa-87`, and the DID's `alg` says so. The DID form,
delegations and rotations are unchanged. A later rotation can move the root to SLH-DSA once
an implementation passes. The diversity argument above is lost until then, and the release
note says so.

**Parameter set.** `slh-dsa-sha2-256s`:
- Category 5, the same as ML-DSA-87 and ML-KEM-1024, so the root is not the weakest link.
- The "small" variant (29,792-byte signatures, slow signing) rather than the "fast" one
  (49,856-byte signatures). The root signs rarely, so a slow signature costs nothing that
  matters, and the signature is fetched by every verifier.
- SHA2 rather than SHAKE, so the root shares neither its assumption nor its hash function
  with ML-DSA, which is built on SHAKE.

**The case for a separate root, and its cost.** This section argues the case and its
cost. In favour:
- The DID outlives its operational keys. A lost device or a leaked key is revoked and
  replaced without a new identity, without a key link, and without every contact re-pinning.
- A lattice break leaves identities intact. Holders sign new delegations to whatever
  replaces ML-DSA, under a root whose security does not depend on lattices.
- The next root lives offline, in the recovery kit, used only to rotate or to retire the
  DID (section 2.5).

Against:
- **Size.** A 29,792-byte signature on every delegation, and 32.5 KB to fetch per
  operational key.
- **Speed.** SLH-DSA-256s signing takes on the order of a second on a laptop. That is fine
  for a delegation but not for anything per-message, which is why the root signs nothing else.
- **Complexity.** Two key levels, a delegation cache, revocation, rotation and pre-rotation
  all add code where bugs can live, and objects can no longer be verified without the
  delegation alongside them.
- **A limited guarantee.** Diversity protects the identity, not the content. If ML-DSA
  breaks, every ML-DSA signature becomes forgeable, past ones included. The root lets the
  holder recover their DID; it does not make past signatures trustworthy.
- **Implementation maturity.** SLH-DSA implementations are younger than ML-DSA ones, which
  is why the kill rule exists.

The simpler alternative is a single ML-DSA-87 key per DID, rotated by key link (JEP-0012).
It is smaller and simpler, and it leaves identities with no fallback if lattices fall.

### 2.4 No migration from 0.2

0.3 refuses `z` DIDs, and nothing migrates from one by key link. A key link is only as
strong as its weaker key, and under this posture an ed25519 signature can be forged. A link
from a 0.2 DID to a 0.3 DID would let anyone who can forge ed25519 claim any 0.2 identity's
standing. Every identity starts fresh at 0.3:

- a new DID;
- names re-registered under it (JEP-0004);
- contacts re-established out of band, as for any new DID.

Key links (JEP-0012) still exist in 0.3, between 0.3 DIDs. For 0.3 this JEP amends
JEP-0012's envelope and its DID rule as follows, and leaves the rest of JEP-0012 (payload,
`domain` `jig-key-link-v1`, audiences, chain and fork rules) unchanged:

- `old`, `new`, and every DID the payload names are `k` DIDs (section 2.1) in their
  canonical lowercase spelling. A `z` DID is refused.
- Each of the two signatures is made by that side's operational key with purpose `sign`
  (section 2.2): first `old`'s, then `new`'s.
- Each signature's protected header is the COSE `alg` of `ml-dsa-87` (section 1) and the
  signer's delegation hash under `jig-kid` (section 3.1), and nothing else. Its unprotected
  header is an empty map. `jig-kid` takes the place of JEP-0012's "no `kid`" rule.
- Each signature is ML-DSA-87 over the `Sig_structure` with context `"Signature"`, the empty
  body protected header, the signature's protected header, empty external AAD and the
  payload, as JEP-0012 specifies for Ed25519, using the pure form with an empty FIPS 204
  context (section 1, rule 5).
- A verifier checks each signer's delegation against that DID's root (sections 2.2 and 2.3)
  before it checks the signature.

### 2.5 Devices and recovery

Keys live on the holder's devices and in the holder's recovery kit, never on a server
(Decided, DJ, 2026-12-14). Each device seals what it holds at rest (the `.jigkey` envelope,
`src/crypto.md`). The root and the operational key are sealed as separate files.

**First run.** The client:

1. generates root 0, the next root key, and an operational key, and computes the DID
   (section 2.1);
2. keeps root 0 and the operational key on this device, the **root device**;
3. offers to write the **recovery kit**: the next root's private key, the DID and the hash
   of the current delegation, sealed
   under a passphrase of the kit's own (Argon2id at full strength), to be kept off the
   device. Once the kit is written and opened again to check it, the client deletes the
   next root key from the device. The next root key MUST NOT stay on the same device as the
   current root once a kit exists, or pre-rotation protects nothing.
4. If the holder declines, the client keeps the next root key on the device under a
   passphrase-only slot, shows that the identity has no offline recovery, and offers the
   kit again later. Until then, whoever takes the device and its passphrase takes the
   identity.

**Pairing a device.** Pairing copies the operational key; it creates no delegation, so no
verifier can tell that a device was added.

1. The new device generates its long-term ML-KEM-1024 key (below) and shows its
   encapsulation key, as text or a QR code.
2. A device holding the operational key encapsulates to it and sends, sealed under the
   shared secret with AES-256-GCM: the operational key, its delegation with the rotations
   behind it, and the sibling list (below). The user moves it over any channel, a server
   mailbox included.
3. Both screens show a short authentication string derived from the KEM transcript, and
   the user confirms that they match. Confirming on the existing device adds the new
   device's encapsulation key to the sibling list.
4. The existing device sends the updated sibling list to every other sibling, sealed to
   each sibling's own key and signed with the operational key. A sibling accepts a list
   only so signed.
5. The new device seals what it received under its own slots. No server learns that a
   pairing happened.

The shared operational key never signs as an MLS leaf. RFC 9420 section 7.3 requires every
leaf in a group to have its own signature key, which is why a 0.2 identity copied to a
second machine cannot share its encrypted channels. In 0.3 each device makes its own key
packages, each with a fresh leaf key that the operational key certifies (section 4.3), so
two devices of one DID are two distinct leaves.

Each paired device keeps its own long-term ML-KEM-1024 key and the list of its siblings'
keys, held only on the holder's devices, so that a later operational key can be pushed to
every remaining device. The root stays on the root device. A holder MAY move it to
another device by the same pairing, with an explicit choice; there is still one root
device at a time.

**Losing or removing a device that is not the root device.** The root device signs a new
delegation whose `revokes` lists the old operational key, pushes the new key to each
remaining sibling, and posts a `key-update` (section 2.3). Each device then updates its
MLS leaves (section 4.3).

**Losing the root device.** From any device, or a new one, the holder opens the kit and:

1. generates the root key that will follow, and its `next` commitment;
2. signs root rotation N + 1 with the kit's key, carrying that `next`, marked
   `compromised`, with `keep` listing the delegation hash the kit recorded (and any other
   the holder can still vouch for, such as one a surviving sibling holds), and
   `compromised_since` set to when the holder last had the device. The holder's own
   delegations survive through `keep` and `compromised_since`, while a thief's, made after
   the theft, die with the root;
3. signs, as root N + 1, a new delegation that revokes the old operational key;
4. writes a new kit for the key generated in step 1. The old kit now holds the current
   root: the client says so and asks the holder to destroy it;
5. posts a `key-update`, and pushes the new operational key to the remaining siblings.

The kit records the delegation current when it was written. The client writes a new kit,
or updates the recorded hash, whenever it makes a new delegation; `compromised_since`
covers a delegation the kit missed if a witnessed checkpoint included it before the
theft.

The device that recovered is the root device from then on.

**Finding the parties after a loss.** The list of channels, servers and nameservers a DID
acts with lives on its devices, and the kit is written once. A client recovering without a
surviving sibling posts its `key-update` to:

1. the parties named in the kit. When it writes a kit, the client records in it the DID's
   aliases with their nameservers, and the servers the DID authenticates to. The list is
   a snapshot. It is sealed with the rest of the kit, which already gives away the whole
   identity to whoever opens it;
2. any server the holder names, and the nameserver of any alias the holder remembers;
3. the parties those reach by relay (section 2.3), which covers every channel sequenced by
   a server it reaches and every server that shares one of those channels.

A sibling device that survives holds the live list and posts there as well. A party none
of these reach holds a stale view: the residual risk of section 2.3, item 5.

**Cutting a stolen device out of encrypted channels.** Before a revocation, a stolen device
and its siblings hold the same operational key, so no member, sibling or not, can tell
them apart. Removing a leaf of one's own DID therefore needs authority the thief does not
have (section 4.3, "Own leaves"): a delegation that revokes the one the leaf is certified
under. Once the root device (or, if the root device was lost, the kit) has signed one:

1. a device holding the new operational key removes, from every group it is in, each leaf
   of its DID still certified under the revoked delegation, and recertifies its own;
2. every other member may remove leaves certified under a revoked delegation too, so a
   group the holder's devices are not in is cleaned up by whoever hears of it first.

From the epoch after the removal commit, MLS post-compromise security shuts the stolen
device out of new messages. What it already decrypted stays read.

**The race.** A thief who acts first can do what the holder can do with the same keys:

- with a stolen sibling, nothing beyond reading and writing as the DID until the revocation,
  since it holds no delegation newer than its own leaves;
- with the stolen root device, revoke the shared key and evict the holder's leaves under a
  delegation of its own.

The order is settled by the root, not by who commits first. A leaf, and a removal of a
leaf of one's own DID, carry the authority of the delegation that certifies them: a
delegation under a higher root sequence outranks one under a lower root, and within one
root a delegation outranks every delegation it revokes. The kit's rotation, marked
`compromised`, voids every delegation of the stolen root that `keep` does not list, the
thief's included. Members then remove the thief's leaves as certified under a revoked
delegation, and the holder's devices rejoin by external commit with leaves under the new
root. MLS cannot undo commits already made: the thief keeps what it read between its
first commit and its removal, and the holder's devices miss the messages of that window.
A holder whose root device was stolen SHOULD therefore rotate with the kit before anything
else.

**Retiring a DID.** A holder may end a DID instead of rotating it: after a theft they cannot
contain, or to ablate it cleanly. A **retirement** is a COSE_Sign1 with domain
`jig-root-retire-v1`, signed by the *next* root key from the kit and carrying that key,
which MUST hash to the current `next`. Its payload is the DID, `compromised` (a boolean),
and, when `compromised` is true, an optional `compromised_since` (a group time), with the
same meanings as in a root rotation (section 2.3). It is final: nothing a DID signs is
accepted after its retirement, whatever its delegation or root. It travels as a
`key-update`, with the same relay. On receiving one:

- a server refuses every new object and request by the DID, removes its key packages from
  custody, and removes its leaves and memberships as for a member who left (JEP-0017);
- a nameserver deletes the DID's alias bindings and serves the retirement in their place
  until the aliases' `valid_until`, so that resolvers holding a pin learn why the name
  stopped resolving;
- an object the DID signed stays valid only if a server receipt or `ingest` record for it
  is included in a witnessed checkpoint whose group time is earlier than that of the
  first witnessed checkpoint, of a log the verifier holds, that includes the retirement:
  the evidence rule of section 2.2, with the retirement in the place of the revoking
  delegation. With `compromised` set, every object under a delegation of the current root
  is refused, except those that a witnessed checkpoint included before
  `compromised_since`.

Only the kit can retire a DID. The current root cannot: whoever stole the root device
could otherwise destroy the identity its holder is trying to recover.

**Losing everything.** A holder who loses every device and the kit has lost the DID. They
start a new one (section 2.6). With the old keys gone there is no key link to make, so
contacts and standing are re-established as for any new DID.

**Keeping the kit.** A kit that is lost with the device it was written on recovers
nothing, so the client guides where it goes:

1. **Always sealed.** A kit is never written unsealed, in any form. Its passphrase is its
   own (at least 12 characters, Argon2id at full strength), separate from the device's
   slots, and the client never stores it.
2. **Somewhere else.** The kit has a file form and a text form (and a QR code of the text
   form) that fit a password manager entry, a shared drive, a second device or paper. The
   client recommends two places off this device, and says plainly that the passphrase
   must not be kept beside the kit.
3. **Proven, not assumed.** The client deletes the next root key from the device only after
   the holder has opened the kit again from where they put it: the file chosen anew or the
   text pasted back, with the passphrase typed again. A kit that has never been reopened
   is not counted as a kit.
4. **Checked again.** The client reminds the holder to verify the kit with its passphrase
   (`jig keys verify` or its successor) every six months, and after every rotation, which
   makes the old kit hold the current root and needs a new one.
5. **Split, if wanted.** A client MAY split the kit into shares, any k of n of which open
   it (Shamir secret sharing over the sealed kit's key), for holders who would rather keep
   no single copy anywhere.

**A stolen kit.** The kit is the identity's last word: whoever opens it can rotate the
root, and so take the identity over, or retire it. Taking over is the worse of the two, so
splitting retirement from rotation into two kits would protect nothing: a separate retire
key would guard the lesser harm. The kit's protection is its passphrase, the guidance
above against a single synced copy, and the option to split it.

### 2.6 Ablation and identities with no standing

A DID belongs to its holder, and the holder may drop it. **Key ablation** is the holder
discarding a DID, under pressure to tie it to a person or for any other reason, and starting
another that nobody can link to it unless the holder signs a key link (JEP-0012). The
identity layer is built so that ablation stays possible:

- Nothing is keyed by DID outside the parties a DID acts with: no home server, no
  per-identity log, no index of delegations or devices (sections 2.2 and 2.3).
- A delegation carries no history and no device count. A new DID's delegations look like
  any other's.
- No two DIDs are tied by anything but a key link, which only the holder signs, to the
  audience they choose.

So making a DID is free: a client needs no server, nameserver, registration or fee to mint
one. That is deliberate, and it means most servers will see DIDs with no standing for as
long as they run. The defense is not in the identity layer:

- **Standing is computed by nameservers, not by jig.** A ruleset group's nameservers,
  which share a data contract, compute each DID's standing from servers' reports (JEP-0009
  rules 7 to 13). Assigning names and assigning standing are a nameserver's two roles.
  There is no central score, and no party outside a group needs to agree with it.
- **Standing has teeth only where it gates something.** A server ties a DID's
  authoritative standing to its rate limits, its admission proof-of-work (JEP-0008), the
  privileges its ruleset's tiers grant (JEP-0009, JEP-0014), and outright access. A DID
  with no standing is allowed little, and standing costs time or work to earn, so that
  minting DIDs in bulk buys an attacker nothing. This is what lets a small server resist
  attack without vetting anyone.
- **Ablation sheds standing, both ways.** Standing belongs to one DID. A holder who drops
  a DID drops what it earned, and what it was penalised for, unless they link it to the
  new one (JEP-0012), which carries both. Shedding a misbehaving identity is possible, and
  it always costs the good standing with it: that is the price of ablation, and its point.

Until nameservers compute standing (JEP-0009 is a Draft, and no nameserver computes net
changes yet), servers have only proof-of-work, rate limits and operator configuration to
gate DIDs with no standing. Free identities make that work a prerequisite of 0.3, not an
add-on.

**`--anon` identities** (D20) are DIDs whose next root key is generated and discarded at
first run. They never rotate, never pair, and have no kit; their holder ablates instead.

## 3. Signed artefacts

### 3.1 COSE everywhere

Every signed object in 0.3 is a COSE_Sign1 (or COSE_Sign for multiple signers) over
deterministic CBOR:

- the protected header carries the operational algorithm's COSE `alg`;
- it also carries the signer's delegation hash, under a jig header label in the private-use
  range (`jig-kid`), fixed with the test vectors;
- domain strings name what an object means, and keep their names where the meaning is
  unchanged.

The 0.2 objects that were raw signatures get COSE successors:

| 0.2 | 0.3 |
| --- | --- |
| Welcome `jig-handshake-welcome-v2` | `jig-handshake-welcome-v3` |
| Peer proof `jig-handshake-peer-v1` | `jig-handshake-peer-v2` |
| TLS binding `jig-tls-binding-v1` (static, over the certificate) | `jig-tls-binding-v2` (per connection, over the TLS exporter; section 5.3) |
| Request proof `jig-request-auth-v2` | `jig-request-auth-v3` (section 3.3) |
| Block signature (no domain string) | `jig-block-sig-v1`, signing the bundle's CID |
| Admission proof `jig-admission-v2` | `jig-admission-v3` |

Receipts, key links, naming objects and attestations, contract messages, `ingest` records,
operator and program policies, evidence bundles and the handshake refusal are already COSE.
They change only their `alg` and gain `jig-kid`. A 0.3 parser accepts no 0.2 version of any
of them.

### 3.2 Sizes and budgets

One ML-DSA-87 signature is 4,627 bytes. With its COSE framing and a 32-byte `jig-kid`, a
signed object grows by about 4.7 KB per signer over its payload.

| Object | Signers | Signature overhead |
| --- | --- | --- |
| Block | author, then a receipt per server that stores it | 4.7 KB + 4.7 KB per receipt |
| Key link | both sides | 9.4 KB |
| Attestation | nameserver | 4.7 KB |
| Welcome | server, carrying its delegation | 4.7 KB + 32.5 KB once per connection |
| Request proof | client | 4.7 KB per request |

- `MAX_BUNDLE_BYTES` (1.5 MiB) keeps its meaning: the payload a block may carry.
- `ENVELOPE_OVERHEAD_BYTES` (64 KiB) is re-derived from the signature budget. It covers
  the author's signature and the receipts a block can carry at once, and it is checked
  before parsing.
- Delegations never travel inside a block. They are referenced by hash and fetched (section
  2.2), so a block does not carry 32.5 KB of root signature.

### 3.3 Request proofs leave the headers

A 0.2 request proof is a set of `x-jig-*` headers, among them a 64-byte signature. At 0.3
the signature alone is 6,172 characters of base64, before the rest of the proof. Many proxies
and servers limit a header line or the whole header block to 8 KiB, so the proof would fail
in ways that depend on what sits in front of a server.

`jig-request-auth-v3` therefore travels in the body:

- An authenticated request has content type `application/jig-signed+cbor`. The body is a
  CBOR array of two elements: the proof (a COSE_Sign1) and the original body's bytes.
- The proof's payload carries the fields `v2` signs today (method, path and query, the
  signer's DID, the audience server's DID, the HLC time and the nonce), plus `jig-kid` and
  the BLAKE3-256 of the original body.
- A request that had no body (an authenticated read) is sent as a `POST` to the same path,
  with an empty original body.
- This costs about 4.7 KB per request and turns authenticated reads into `POST`s. An
  alternative is an open question (below).
- The server verifies the proof before it parses the original body, and applies its size
  cap to the whole envelope first.

### 3.4 Proof-of-work

The puzzle (JEP-0008) binds the verifier and subject DID strings and their actions. It
signs nothing and depends on no key algorithm, so it is unchanged. The signed binding that
carries a solution is the admission proof, which moves to `jig-admission-v3` above.

## 4. MLS

### 4.1 One ciphersuite

| jig suite | MLS ciphersuite | Code point |
| --- | --- | --- |
| `mls-pq` | `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` | none assigned yet; openmls uses 0x0907 provisionally |
| `mls` | `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (0x0001) | refused |

- **SHA-384, not SHA-512.** An early revision of the draft named this suite with SHA-512.
  The current revision,
  [draft-ietf-mls-pq-ciphersuites-06](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-06)
  (July 2026), names it with SHA-384 and lists its code point as TBD11: IANA has assigned no
  value yet. openmls_traits 0.6 carries both variants behind its
  `draft-ietf-mls-pq-ciphersuites` feature, at provisional values: 0x0906 for the SHA-512
  variant and 0x0907 for the SHA-384 one. jig uses the SHA-384 suite.
- **The registry maps names to code points.** jig's suite registry (JEP-0001, D13) maps the
  jig name `mls-pq` to one code point: 0x0907 until IANA registers one, then the registered
  value. Moving from the provisional value to the registered one is a registry change and a
  vector change, not a protocol change. 0.3 builds MUST pin the value the jig registry names
  and MUST NOT accept the library's other provisional values.
- `require_ciphersuite` (#303) compares against `mls-pq` and refuses every other
  ciphersuite before running any of its crypto, for group infos, key packages and welcomes
  alike. The ungated path #303 documents (an inline Add verified in its own ciphersuite) is
  closed in 0.3, so no classical crypto runs at all.

Sizes: an ML-KEM-1024 encapsulation key and ciphertext are 1,568 bytes each. Key packages,
welcomes and commits grow accordingly, and the key-package and commit size caps are
re-derived from them.

### 4.2 Choosing a suite

Every channel is `mls-pq`, and every restricted channel and DM was already required to be
operator-confidential (D25). A server advertises `mls-pq` in its welcome, and a federation
contract names it (JEP-0005, D12). A server that cannot speak it is refused.

### 4.3 The MLS leaf key

RFC 9420 section 7.3 requires every leaf's signature key to be unique, so neither a device
nor a group can use the operational key as its leaf key. Instead each key package gets a
fresh ML-DSA-87 leaf key, and the operational key signs a **leaf certificate**: a
COSE_Sign1 with domain `jig-mls-leaf-v1` over the DID and the leaf public key. The
credential carries the DID and the certificate. A member checks the certificate, its
delegation and the DID's root before accepting a leaf.

- **No cross-group correlation.** Key packages are single-use, so each group sees a
  different leaf key for each device. A device cannot be followed from one group to
  another by its leaf key.
- **What members learn.** A group's members see how many leaves a DID has in that group,
  and nothing else. No list of devices exists outside groups.
- **Own leaves.** Any member MAY commit leaves certified by its own DID and remove leaves it
  made itself. It MAY remove a leaf of its DID that another device made only under a
  delegation that outranks the one that leaf is certified under (section 2.5, "The race"),
  and a member MUST refuse such a removal otherwise; roles still govern adding and removing other DIDs. A device that recovered
  (section 2.5) rejoins by an external commit that removes its DID's stale leaf in the
  same commit.
- **After a revocation.** Each device updates its leaves under the new operational key.
  Any member MAY remove a leaf whose certificate is under a revoked delegation.

A leaf certificate costs one ML-DSA-87 signature, about 4.7 KB, per key package. This
answers JEP-0001 open question 4: multi-device and rotation without rejoining.

## 5. Symmetric cryptography, hashes and transport

### 5.1 Keys, AEADs and hashes

The rule is **256-bit symmetric keys everywhere**. Under Grover's algorithm a 256-bit key
keeps at least 128 bits of security against a quantum search.

- **AES-256-GCM is the AEAD for every protocol use.** The only AES-128 in jig 0.2 is
  inside MLS ciphersuite 0x0001, which 0.3 refuses.
- **Local storage keeps XChaCha20-Poly1305.** Its keys are already 256 bits. Key files and
  sealed blobs are encrypted under random nonces, and XChaCha20's 192-bit nonces suit random
  nonces better than AES-GCM's 96-bit ones.
- **Hashes stay BLAKE3-256.**
- **Identifiers derived from a hash keep at least 128 bits, and preferably the full 256.**
  This covers every name, slug or key derived from a digest and compared for identity. A
  digest shortened only to name a local file is not an identifier in this sense.

### 5.2 Key exchange

TLS to a jig endpoint carries content-bearing and authenticated requests only over a key
exchange that includes ML-KEM.

- A jig client MUST negotiate ML-KEM and fail closed if it cannot: no fallback to a
  classical group, and no retry without it.
- A jig endpoint MAY complete a classical handshake. On such a connection it MUST refuse
  every request except: its health route, its public documents (its well-known documents
  and the hash-addressed rulesets it declares), its unauthenticated metrics, and a
  bridge's inbound webhook whose content already crossed classical transport. It refuses with the error code `POST_QUANTUM_REQUIRED`.
- A request whose key exchange the endpoint cannot see (plaintext, or TLS terminated in
  front of it) counts as classical. The exceptions are a loopback-only plaintext listener
  with no forwarding in front, and an operator's explicit statement that a
  post-quantum-enforcing terminator is in front, in which case that terminator carries this
  rule.

Key exchange is implemented on `main` (#530): `jig-pipeline/src/tls_policy.rs`, the gates in
`jig-server/src/pq_gate.rs` and `jig-nameserver/src/pq_gate.rs`, and `jig-client/src/tls.rs`.
It covers key exchange only and defers to section 5.3 for authentication.

### 5.3 Server authentication

A post-quantum key exchange keeps a passive recorder out. It does not stop an active
impersonator, who can complete a post-quantum key exchange with the client as well as the
real server can. That is stopped only by authenticating the server, and in 0.2 that rests on
two classical signatures:

- the server's TLS certificate, which is classical whether it is self-signed or from the
  WebPKI; a jig server's is self-signed, with a P-256 key;
- the server's ed25519 DID signs a binding to that certificate (`jig-tls-binding-v1`),
  published at `/.well-known/jig`.

Under this posture both can be forged. Moving only the binding to ML-DSA would not be
enough: a static binding vouches for the certificate's key, and a broken P-256 gives up the
real certificate's private key, which then passes the binding.

0.3 therefore authenticates the server above TLS, per connection, and relies on the
certificate for nothing:

1. **Exporter.** After the TLS handshake, both sides derive 32 bytes from the TLS exporter
   (RFC 5705 / RFC 8446 §7.5) with the label `EXPORTER-jig-channel-binding` and an empty
   context. The value is unique to this connection and to its key exchange.
2. **Server proof.** The server proves the connection with `jig-tls-binding-v2`, a
   COSE_Sign1 by its ML-DSA-87 operational key whose payload is the exporter value, the
   server's DID and the delegation's hash (`jig-kid`). The server's delegation travels with
   it the first time.
3. **Client check, first.** The client sends nothing (no request proof, no body) until
   `jig-tls-binding-v2` has verified on that connection. Its first request on a connection
   fetches that proof and carries no credentials, request proof or content. The client verifies the
   delegation against the DID it expects, and the signature over its own exporter value. It
   sends nothing else on that connection until the check passes, and on failure it closes
   the connection.
4. **No early data.** TLS 0-RTT is disabled for jig endpoints, since early data is sent
   before the check.
5. **Per connection.** A resumed or new connection has a new exporter value, and is checked
   again.

The certificate is then only a carrier: a client accepts whatever certificate the server
presents, self-signed included, and an impersonator who holds the real certificate's key
still cannot produce the proof without the server's ML-DSA-87 key.

**Later.** ML-DSA X.509 certificates, specified by the IETF LAMPS working group, would move
authentication into TLS itself. jig can adopt them once rustls supports them, through the
gate in section 6. Until then the application-layer check is the authentication, and it
stays as a second check afterwards.

## 6. Implementation gate

jig does not wait for each algorithm's RFC: FIPS 203, 204 and 205 already fix the
algorithms. What jig needs is evidence that the code computing them is right. An
implementation of ML-KEM, ML-DSA or SLH-DSA is adopted only when:

1. **It passes the NIST known-answer vectors.** The ACVP vectors for FIPS 203, 204 and 205,
   for every parameter set jig uses, run in jig's CI against the exact crate version jig
   locks. Wycheproof vectors are run too, where they exist.
2. **Verification is fuzzed.** Signature verification, decapsulation and every decoder of
   keys, signatures and ciphertexts are fuzzed with malformed input, and differentially
   against a second implementation. A disagreement fails the gate.
3. **An audit is budgeted.** A third-party audit of the chosen crates, covering constant-time
   behaviour of signing and decapsulation, is budgeted before 0.3.0 is cut. A finding that is
   not fixed blocks the release.
4. **Advisories are tracked.** `cargo deny` refuses any crate with an open advisory, as it
   does today.

The reason is recent. Two advisories against release candidates of the `ml-dsa` crate show
how young these implementations are:

- **RUSTSEC-2025-0144** (CVE-2026-22705, GHSA-hcp2-x6j4-29j7): a timing side channel in
  signing.
- **CVE-2026-24850** (GHSA-5x2r-hc65-25f9): verification accepted duplicate hint indices, so
  one signature had more than one valid encoding. It affected v0.1.0-rc.2.

Both are fixed in the 0.1.1 jig locks today. Neither is the kind of bug a known-answer
vector finds: one is in timing, the other in what verification wrongly accepts. Fuzzing and
an audit are there for those.

The kill rule in section 2.3 applies the gate to the root: no passing SLH-DSA
implementation means an ML-DSA-87 root.

## 7. The 0.3 plan

0.3.0 is one release, shipped together with the crate rename. It contains all of:

1. The signature-algorithm registry (section 1), with `ed25519` refused.
2. `k` DIDs, delegations, root rotation and pre-rotation, `key-update` posting, the
   recovery kit at first run and ML-KEM pairing (section 2). Key generation stays in
   `jig_core::crypto`, the one sanctioned keygen path.
3. COSE successors for every raw signature, and `jig-kid` on every COSE object (section
   3.1).
4. Re-derived size limits (section 3.2), and request proofs in the body (section 3.3).
5. `mls-pq` as the only suite, leaf certificates under the operational key, and the ciphersuite gate
   with no ungated path (section 4).
6. 256-bit keys everywhere and full-width hash identifiers, ML-KEM TLS that fails
   closed, and per-connection server authentication over the TLS exporter (section 5).
7. The gate (section 6) passing in CI for every primitive, and the audit booked.
8. Test vectors for all of the above (below).
9. The removal of every ed25519 and X25519 code path, including from `jig-mls`. 0.3 does
   not read a 0.2 identity, block, receipt or channel.

# Security Considerations (Zero-Trust)

Threat-register rows: OP-03 (downgrade), OP-05 (content disclosure), OP-08 (key
substitution), OP-02 (false handshake answers), ID-04 (keys at rest),
PV-03 (linking identities).

- **0.2 history.** Under this posture, 0.2 ciphertext recorded by anyone is exposed, and
  0.2 signatures prove nothing. 0.3 cannot repair either. Holders should treat anything they
  sent on 0.2 as readable by an adversary who recorded it.
- **Downgrade.** No classical algorithm or suite is registered, so there is nothing to
  downgrade to. The algorithm comes from the DID or the delegation, and the suite from the
  channel's creation block, as before.
- **Classical connections.** The requests an endpoint serves over a classical handshake
  (section 5.2) serve no secret and accept no credential, apart from a bridge's inbound
  webhook, whose content was already classical before it arrived.
- **Server impersonation.** A post-quantum key exchange does not authenticate the server.
  The per-connection proof over the TLS exporter does (section 5.3), and the client sends
  nothing before checking it.
- **Algorithm confusion.** No verifier tries an algorithm because an object names it
  (section 1, rule 1), and roles are enforced (rule 3).
- **Root compromise.** A stolen root key can sign delegations until the holder rotates.
  A rotation that marks the old root compromised revokes every delegation it signed except
  those the holder lists in `keep`, so the thief's operational keys stop being valid with
  the rotation, wherever their delegations were logged (section 2.3, item 2). The refusal is
  retroactive: objects signed under those keys are refused even if they were witnessed
  before the rotation, because a compromised mark says the keys were never the holder's.
  Listing every legitimate delegation in `keep` is the holder's responsibility; one left out
  takes its objects with it.
  Pre-rotation stops it from rotating the identity away from the holder. After the rotation,
  verifiers refuse its new delegations once they hold the rotation, which the holder posts
  to every channel, server, custodian and nameserver the DID acts with, and which servers
  then enforce for every member (section 2.3, items 3 and 4). A verifier the holder never
  told can still accept the thief's delegations, but holds none of the DID's standing; that
  is the residual risk named there. The root lives on the root device (section 2.5), so a
  stolen root device is a stolen root, and the kit is the remedy.
- **Backdated forgeries.** A stolen operational key can sign objects dated before its
  revocation, and a server the thief runs can log them anywhere in its own log. They are
  refused unless a witnessed checkpoint with an earlier group time than the revocation's
  includes them (section 2.2). Neither the signer's clock nor a position in one server's log
  counts. A holder who loses
  both the current and the committed next root key has lost the identity.
- **Delegation availability.** A reader that cannot fetch a delegation cannot verify the
  objects that name it, and refuses them. That is why servers store each delegation
  alongside the objects that name it.
- **Lattice monoculture.** ML-KEM and ML-DSA share an assumption. The SLH-DSA root limits
  what a lattice break costs to content and operational signatures, not identities (section
  2.3). Under the kill rule it does not.
- **Size limits as denial of service.** Every size cap is checked before parsing, as
  `jig-core/src/bundle.rs` does today, and caps are re-derived from the registered sizes.
- **Keys at rest.** The `.jigkey` envelope seals seeds of any length. The root key is
  sealed separately from the operational key. The next root key MUST be stored apart from
  the current one, in the recovery kit, or pre-rotation protects nothing (section 2.5).
- **A shared operational key.** Every paired device holds the same operational key, so a
  stolen device of any kind means a new delegation and a push to every sibling. That is the
  cost of not publishing a device list: a per-device key would let one device be cut off
  alone, and would tell every verifier how many devices the DID has and which one signed
  each object.
- **Attribution and ablation.** No party learns a DID's keys, devices or rotations except
  the parties it acts with, and nothing ties two DIDs but a key link the holder signs
  (sections 2.2, 2.3, 2.6). A `key-update` tells each party only what it already knew: that
  this DID exists and acts there. A server that keeps every `key-update` it sees learns
  that DID's rotation history in its own channels, and no more.
- **Free identities.** Minting a DID costs nothing, so the identity layer is no defense
  against bulk DIDs. Admission proof-of-work, rate limits and standing computed by a
  group's nameservers are (section 2.6). A server that gives a DID with no standing more
  than a fresh one would get has chosen to. Until nameservers compute standing, a server
  has only proof-of-work, rate limits and its own configuration.
- **Pairing.** The pairing secret comes from ML-KEM-1024, and the user's comparison of the
  short authentication string stops a relay that substitutes its own encapsulation key.
  A user who skips the comparison can pair an attacker's device.
- **Metadata.** The DID carries the root algorithm in the clear. That is accepted. A
  delegation's issue time says when the current operational key was made, and the root's
  sequence number says how many times the root has rotated. Neither names a device.

# Open Questions

1. **Per-session request authentication (for the author).** Section 3.3 signs every request, at
   about 4.7 KB each, and makes authenticated reads `POST`s. The alternative is one
   body-signed `jig-request-auth-v3` proof that establishes a session bound to the
   connection's TLS exporter (section 5.3). Later requests on that connection would carry a
   short symmetric MAC token in a header, keyed from the session. That makes the cost per
   session instead of per request and keeps `GET`. It costs session state on the server, a
   MAC key to derive and expire, and a rule for what a token may authorise without a fresh
   signature.

2. **A refused object inside a hash-linked history** (a channel's blocks, a key-link
   chain). A revocation (section 2.2) or a compromised mark (section 2.3) can refuse an
   object that later objects build on. How a reader shows the gap, and whether later objects
   that build on it stay valid, is left to the 0.3 implementation.

3. **Recovery hints that outlive the kit.** The kit's list of parties is a snapshot. A
   device could keep an up-to-date list, sealed under a key the kit can derive, on servers
   it uses, stored under a locator derived from that key and uploaded without
   authenticating as the DID, so that no server can tie the blob to the DID. It would
   narrow the residual risk of section 2.3 item 5 after a total loss. It costs one more
   secret on every device, a storage endpoint that accepts anonymous writes (priced by
   proof-of-work), and timing that a server could still correlate.

4. **A contest window after a root rotation.** did:plc lets a higher-priority key undo an
   operation for 72 hours. jig could hold changes of standing authorised under a new root
   for a window, so that a holder whose kit was stolen can answer before the thief's
   rotation moves their standing. It costs latency on every legitimate recovery, and a kit
   thief who also holds the root device can wait the window out.

# Backwards Compatibility

None. 0.3.0 is a flag day:

- a 0.3 implementation refuses `z` DIDs, the `mls` suite, and every 0.2 signed object;
- a 0.2 implementation refuses `k` DIDs, so the two cannot interoperate;
- the handshake advertises the protocol version, so each side refuses the other at
  connection time instead of partway through a channel.

The `ed25519:v1:` sketch in `src/crypto.md` is superseded, and that chapter is rewritten
when this JEP is accepted.

# Reference Implementation

Section 5.2, post-quantum key exchange, is implemented (#530). Nothing else is yet. The
0.3 plan touches:
- `jig-core`: `did.rs`, `cose.rs`, `crypto.rs`, `request_auth.rs`, `tls_binding.rs`,
  `admission_pow.rs`, `bundle.rs`, `suite.rs`;
- `jig-pipeline`: `handshake.rs`, `ingest.rs`;
- `jig-mls`: `lib.rs`, `delivery.rs`, `member.rs`, `credential.rs`.


# Test Vectors

Added with the implementation, under `jep/vectors/0013/`:
- `k` DIDs for an SLH-DSA root and, for the kill rule, an ML-DSA-87 root;
- a retirement signed by the next root, one signed by the current root, and one whose key
  does not match `next`, the last two of which MUST be refused;
- a recovery: rotation N + 1 marked compromised with `keep`, a new delegation revoking the
  old operational key, and objects under a thief's delegation from root N, which MUST be
  refused;
- leaf certificates, including one under a revoked delegation, which MUST be refused;
- the pairing transcript and its short authentication string for fixed ML-KEM keys;
- delegations, revocations and root rotations, including a rotation whose key does not
  match its commitment, a delegation naming a root sequence below one already seen, an
  object signed by a revoked key with no earlier witnessed evidence, and a receipt for such
  an object that an unwitnessed log orders before the revocation, all of which MUST be
  refused;
- COSE objects signed by an operational key, including a mismatched `alg`, a root key used
  as an operational key, and a revoked key, all of which MUST be refused;
- `z` DIDs and ed25519-signed objects, which MUST be refused;
- a delegation from a root that a later rotation marks compromised, witnessed before that
  rotation: refused when the rotation's `keep` does not list it, accepted when it does;
- an object signed under a delegation that a compromised mark revokes, witnessed before the
  rotation, which MUST be refused;
- a delegation from a superseded root that a witnessed checkpoint includes before the
  rotation, which MUST be accepted, and the same delegation without that evidence, which
  MUST be refused;
- a 0.3 key link between two `k` DIDs, and one with a `z` DID or an Ed25519 signature, which
  MUST be refused;
- `jig-request-auth-v3` envelopes;
- `jig-tls-binding-v2` proofs over a fixed exporter value, including one over another
  connection's exporter value, which MUST be refused;
- the NIST known-answer vectors the gate runs (section 6).

Suite vectors for `mls-pq` go in `repos/jig-spec/vectors/suites/`.

# LLM Influence

The first draft (2026-10-25) was written with an LLM coding assistant from a survey of the
code on `main`. This revision was drafted with an LLM coding assistant from DJ's decisions
of 2026-12-03, the code on `main` (e7958e6), openmls_traits 0.6, and the public sources
cited. It was reviewed by the author. The identity revision (sections 2.2, 2.3, 2.5, 2.6
and 4.3) was drafted with an LLM coding assistant from DJ's decisions of 2026-12-14 (no
home server, no device ledger, root on the first device with the next root in a kit, free
identities defended by proof-of-work and earned standing) and the 2026-10-18 identity
lifecycle design.

# Rejected Alternatives

- **No flag day**, the position of this JEP's first draft. Old and new would coexist, and
  identities would move by key link. Under this posture every 0.2 signature can be forged,
  so a period in which both are accepted is a period in which forgeries are accepted, and a
  key link from an ed25519 key proves nothing. A flag day is the only way to stop trusting
  ed25519 at a known moment.
- **The ed25519 DID form valid forever**, also from the first draft. A form that verifies
  with a broken algorithm is an identity anyone can sign as.
- **A composite ed25519 + ML-DSA key.** A composite is as strong as its stronger half, so
  the ed25519 half adds only size, code and a second algorithm to get wrong. It was a hedge
  against an ML-DSA flaw; the SLH-DSA root is that hedge now, on an independent assumption.
- **Migrating 0.2 identities by key link.** See section 2.4: the link's ed25519 signature
  is forgeable.
- **A hybrid KEM in MLS, such as X-Wing.** A hybrid protects against a flaw in ML-KEM by
  adding X25519, which this posture treats as broken. It adds size and a second KEM without
  an assurance jig counts.
- **ML-DSA-65.** Smaller (3,309-byte signatures, 1,952-byte keys), but category 3. jig uses
  category 5 throughout, so no primitive is the weak link and none needs revisiting first.
- **A per-identity log served by a home server**, this JEP's previous draft. A DID has no
  home server (JEP-0004, JEP-0005 rule 4). A log keyed by DID is a public record of every
  key and device behind it, anyone can query it to attribute activity, and the holder can
  neither move it nor leave it. It also would have tied a DID's whole history to one
  server's availability.
- **Delegations entered into transparency logs by DID.** The same record, spread across
  servers instead of held by one.
- **A delegation per device** (the previous draft's `mls` purpose). Every verifier would
  learn how many devices a DID has and when each was added or revoked, and each object
  would say which device signed it. Members of a group still see the DID's leaf count in
  that group (section 4.3), and no one else does.
- **The root kept offline only.** Devices would hold only the operational key, and every
  new device would need the kit. Rejected for first-run friction (DJ, 2026-12-14).
- **The X25519 pairing of the 2026-10-18 design.** X25519 is refused under this posture.
- **A single ML-DSA-87 key per DID, with no separate root.** Smaller and simpler, and the
  kill rule falls back to it. Without a hash-based root a lattice break takes identities
  with it (section 2.3).
- **The full public key in the DID.** It would make DIDs thousands of characters long, in
  every block, header, pin and name.
- **A static ML-DSA binding over a classical certificate.** It vouches for the
  certificate's key, so whoever recovers that key passes it (section 5.3).
- **Relying on WebPKI certificates for server identity.** Their signatures are classical, and
  a jig server's identity is its DID, not a domain name.
- **Request proofs in HTTP headers.** At 0.3 sizes they exceed common header limits
  (section 3.3).
- **Waiting for RFCs before adopting.** The FIPS standards fix the algorithms. The risk is
  in implementations, and section 6 tests implementations directly.
- **Building a primitive in jig.** jig's crypto stays glue.

# Copyright

This document is licensed under CC-BY-4.0.
