# Post-quantum invites (JEP-0009 rules 23–26)

Status: proposal, 2026-12-14. Amends JEP-0009 rules 23–26 and 31 and JEP-0010 rules 2, 3
and 25. Sits beside PR #545 (standing gates rates, privileges and access), which does not
touch these rules.

## 1. Problem

JEP-0009 rule 23 issues invite tokens as RSA blind signatures (RFC 9474). Rule 25 encrypts the
inviter tag to a seat threshold key with a verifiable-encryption scheme still to be chosen, and
every candidate the framing had in mind is discrete-log based. Neither survives a quantum
adversary:

- **Unforgeability.** Whoever factors the period's invite modulus mints unlimited tokens. The
  insider-swarm bound (`k` established × budget) is gone.
- **Unlinkability.** RSA blind signatures are statistically blind, so issuance and redemption
  stay unlinkable even then. A discrete-log tag is not: ElGamal-style tags open to anyone with a
  quantum computer, which turns harvested invite records into the group's whole invite graph.
  That is the "link a human to a key" harm the project rejects, delivered late.
- **The fallback names don't fix it.** Rule 23 lets a ruleset name ARC or ACT once they are RFCs.
  The Privacy Pass ARC drafts are P-256 based and say nothing about post-quantum security
  ([draft-ietf-privacypass-arc-protocol-01](https://datatracker.ietf.org/doc/html/draft-ietf-privacypass-arc-protocol-01)).
  ACT is prime-order-group based too.

DJ (2026-12-14): invites must be post-quantum.

## 2. Properties to keep

| # | Property | Today (rules 23–26) |
|---|----------|---------------------|
| P1 | **Budget.** `n` tokens issued to a subject in a period yield at most `n` redemptions. | RSA one-more unforgeability |
| P2 | **Unlinkability.** No party, including the issuer and the redeeming server colluding, links a redemption to its issuance beyond the period's anonymity set. | blindness |
| P3 | **Single use.** A token redeems once across the whole group. | spent set |
| P4 | **Accountability.** The inviter is identifiable only at the seat threshold, after a human-confirmed verdict. | threshold tag (unregistered) |
| P5 | **No graph.** Nobody holds who-invited-whom. | tag + blindness |
| P6 | **Cross-server linkage is fine.** The invitee's DID may be linked across servers (DJ 2026-12-14); the inviter's DID must not be linked to the invitee except by P4. | — |

New property this design adds:

| P7 | **Auditable issuance.** Every issued token is a leaf in a witnessed log, so an issuer that mints beyond a budget or for a non-established subject leaves evidence. Blind signatures cannot give this: the issuer signs blobs it cannot see and nobody can count them. |
|----|----|

## 3. Survey (December 2026)

| Option | Assumption | Size / cost | Maturity | Verdict |
|--------|-----------|-------------|----------|---------|
| RSA blind signatures, RFC 9474 | factoring | 256–512 B | RFC, deployed | **Not PQ.** |
| Privacy Pass VOPRF (type 1), ARC, ACT | discrete log (P-384 / P-256 / ristretto) | small | RFCs and IETF drafts | **Not PQ.** |
| Lattice blind signatures: BLNS23 ([ePrint 2023/077](https://eprint.iacr.org/2023/077.pdf)); Blazy–Mallordy–Wen 2026 ([ePrint 2026/1690](https://eprint.iacr.org/2026/1690)) | Module-SIS (+ ad-hoc for BLNS23) | ≥ 22 KB (BLNS23), ≈ 4.7 KB (2026, ~1.1 rounds avg) | Research papers. No standard, no audited library. The 2026 scheme is months old. | Credible for v2. Does not give P7, and P4 still needs lattice verifiable encryption. |
| Lattice anonymous credentials: Jeudy–Sanders 2026 ([ePrint 2026/1920](https://eprint.iacr.org/2026/1920.pdf)), BLNS23 framework, LaZer | Module-SIS / LWE | 35–47 KB presentations | Research; LaZer is a research library | Best long-run fit (rate limits and tags in one proof). Not yet. |
| Lattice verifiable encryption + threshold decryption (for P4) | Module-LWE | tens of KB | Research. No standard threshold ML-KEM. | Wait. |
| **Hash-only: Merkle set membership + nullifier, proved with a hash-based ZK proof** | collision-resistant hash (SHA-256), random oracle | proof size and prove time to be measured; expect hundreds of KB and seconds | Ligero-based Longfellow ZK: CFRG research-group draft ([draft-google-cfrg-libzk-03](https://datatracker.ietf.org/doc/html/draft-google-cfrg-libzk-03), succeeded by draft-irtf-cfrg-longfellow), open source, used by Google for mdoc age proofs. | **Proposed for v1.** |

Honest notes on the proposed option:

- Longfellow makes no post-quantum claim of its own. Its soundness and zero knowledge rest on
  SHA-256 and a random oracle, with no setup and no algebraic assumption. Hash-based IOPs compiled
  with Merkle commitments (the BCS transform) have quantum-random-oracle security proofs; a
  Longfellow-specific QROM argument is an open item for R7.
- SHA-256 gives about 128-bit quantum collision resistance in practice (2^85 under the
  Brassard–Høyer–Tapp bound, which needs memory nobody has). That is below the Category 5 that
  JEP-0013 picks for ML-KEM-1024, ML-DSA-87 and SLH-DSA-256s. It is the price of an efficient
  proof today; the scheme id carries the hash so a v2 can move to SHA-384 or SHAKE256.
- The pattern (Merkle membership + nullifier) is what Semaphore, Zcash and Tornado use in
  production, but with pairing-based SNARKs. The PQ part here is only the proof system.
- It matches JEP-0013's assumption-diversity rule: identity roots rest on SLH-DSA (hash only),
  everything else on lattices. Invite privacy resting on hashes only means a lattice break does
  not open the invite graph.

## 4. Design: `jig-invite-tree-v1`

Parties: inviter (established subject), issuing nameserver, the group's nameservers, the
redeeming server, the invitee, and the group's `m` seats with threshold `t` (JEP-0010).

### 4.1 Token secret (inviter's client)

- `k`, `ρ`: 32 random bytes each.
- `d`: the inviter DID's 34-byte identifier (JEP-0013 section 2.1).
- Shares `s_1..s_m` of `d`: Shamir `t`-of-`m`, byte-wise over GF(2^8), seat `i` at x = `i`.
- Salts `σ_i`: 32 random bytes each.
- Share commitments `c_i = H("jig-invite-share-v1", i, s_i, σ_i)`.
- Leaf `L = H("jig-invite-leaf-v1", w, k, ρ, d, c_1..c_m)` for period `w`.

`H(label, …)` is SHA-256 over `SHA-256(label) ‖` fixed-length big-endian fields. No CBOR inside
the circuit.

### 4.2 Issuance

1. The inviter sends a signed `invite-request {v, period, leaf: L, proof: π_iss}`. `π_iss` proves
   knowledge of `k, ρ, c⃗` such that `L` is a leaf for this period and `d` = the requester's DID.
   It stops an inviter from framing someone else as the tag's subject.
2. The nameserver checks that the requester is established at the period's first epoch, that
   fewer than `invites_per_period` leaves exist for it this period across the group, and `π_iss`.
3. It logs `invite-issue {v, period, leaf: L, subject_commit}` (JEP-0009 rule 32) and returns an
   inclusion receipt (rule 45).

The issuer sees who asked and an opaque `L`. That is all it ever sees.

### 4.3 Period root

When the period closes, the group's nameservers sign and cosign an
`invite-root {v, ruleset, period, members: [{nameserver, checkpoint}], count, root}`: an RFC
6962 Merkle root over every `invite-issue` leaf of the period across the group, in log order by
nameserver DID.

- A token redeems only against a cosigned root of a closed period, so no token can redeem in the
  period it was issued in. That removes the timing link.
- If `count < invite_min_set`, the period is not closed for redemption; its leaves carry into the
  next period's root. Budgets still count in the period they were issued in. Early on (the initial
  team and invitees), this is what keeps the anonymity set from being "the three people who asked
  this week".

### 4.4 Redemption package

The inviter's client builds, for one invitee DID `e`:

```
{v, period, root, nullifier: n, invitee: e, shares: [c_1..c_m], seal: [ct_1..ct_m], proof: π_red}
```

- `n = H("jig-invite-nullifier-v1", k)`.
- `ct_i`: ML-KEM-1024 encapsulation to seat `i`'s **tag key**, then AES-256-GCM of `(s_i, σ_i)`
  with associated data `(n, i, c_i, e)`. The same KEM and AEAD as JEP-0013's MLS suite.
- `π_red` proves knowledge of `k, ρ, d, s⃗, σ⃗` and a Merkle path such that `L` (rebuilt from them
  and the public `c⃗`) is under `root`, `n` is `k`'s nullifier, every `c_i` commits to `s_i`, and
  the `s⃗` lie on one polynomial of degree `< t` whose constant term is `d`. `e` and `n` are
  public inputs, so a package redeems for `e` only and a stolen package is useless.

`c⃗` is public at redemption but was hidden inside `L` at issuance, so it links nothing.

### 4.5 Seat check and redemption

1. The redeeming server checks `root` (cosigned, closed), `π_red`, and that `n` is unspent at
   the latest cosigned checkpoint of every group nameserver.
2. It forwards `(n, e, i, c_i, ct_i)` to each seat. Each seat's tag key sits behind a boundary
   (HSM, enclave or separate process) with two operations:
   - `check`: decapsulate, decrypt, return a signed `tag-check {n, seat, ok}`, where `ok` means
     the share opens and matches `c_i`. The share never leaves the boundary. No person's act is
     needed.
   - `release`: only on a person's signed `share-release` (JEP-0010 rule 25).
3. At `t` `ok` checks, the server submits `n` to a group nameserver, which logs
   `invite-nullifier {v, period, n}`. Then the invitee enters the invited pool (rule 24).
   - If `n` appears twice in the group's logs, the redemption logged later is void.
   - Fewer than `t` `ok`: the redemption is refused and nothing is logged. A seal that does not
     open helps nobody: the inviter has to build a correct package to get the invitee in.

### 4.6 Opening

A human-confirmed verdict names invitees. For each, `t` seats release `(s_i, σ_i)` by a person's
act; anyone checks them against the logged `c_i`, interpolates `d`, and learns the inviter. No
seat ever held anything that names the inviter alone.

## 5. How the properties hold

- **P1:** a redemption needs a leaf in a cosigned root (Merkle binding) and a fresh nullifier of
  that leaf's `k` (hash binding). Leaves exist only through `invite-issue`, which is budgeted, and
  now logged and witnessed (**P7**): a group member holding the subject salts counts leaves per
  subject.
- **P2:** the issuer sees `(requester, L)`. Redemption shows `(n, e, c⃗, ct⃗, π_red)`. `L` never
  appears; `n` and `c⃗` are hash outputs of secrets inside `L`; `π_red` is zero knowledge. The
  anonymity set is every leaf in the root, at least `invite_min_set`.
- **P3:** nullifier logged group-wide; a double redemption within one checkpoint is caught at the
  next and voided.
- **P4:** fewer than `t` shares say nothing about `d` (Shamir). Seats check validity at
  redemption, so a tag cannot be garbage.
- **P5:** nobody stores `(inviter, invitee)`. The redemption record stores `(e, n, c⃗, ct⃗)`.
- **Post-quantum:** issuance and redemption rest on SHA-256 and the proof system; the seal on
  ML-KEM-1024; signatures on ML-DSA-87 (JEP-0013). No factoring or discrete log anywhere.

## 6. What it costs, and the trust it moves

- **Seat boundary.** Today's rule 26 promises that a seat agent cannot use its share without a
  person. Online validity checks need the tag key online, so that promise moves from mathematics
  to the boundary that answers only `check`. A lattice verifiable-encryption scheme (v2) would
  move it back. Compromise of `t` seat boundaries opens every tag; that is also true of `t`
  compromised threshold shares today.
- **Seat liveness.** Redemption waits for `t` seats. Invites are rare, so minutes are fine; hours
  are not. JEP-0010 needs an availability expectation for seats.
- **Proof cost on phones.** Unmeasured. If proving `π_red` on a phone is too slow, the inviter's
  desktop builds the package. Measure before 0.3.
- **One-operator bootstrap.** With a single seat operator, `t`-of-`m` is theatre. JEP-0009 already
  says: with no usable tag, the budget is the only accountability. Keep that rule for groups with
  fewer than two seat operators, and keep budgets small at launch.
- **Anonymity set at launch.** Tiny. `invite_min_set` delays redemption until it isn't; the
  initial team should expect invites to take a period or two to land.

## 7. Migration and registry

- `invites.scheme` in the ruleset names the scheme. `jig-invite-tree-v1` is the only registered
  scheme. RSA blind signatures, Privacy Pass VOPRF, ARC and ACT as drafted cannot be registered.
- Candidates for v2: a lattice anonymous-credential scheme once one has a stable specification and
  an audited implementation; it would merge `π_red` and the seal into one lattice proof and drop
  the online seat check.
- Nothing is implemented (R7). The JEP says `invites_per_period`; `jig-core/src/ruleset.rs` says
  `invites_per_window` and `invite_window_epochs`. One of them should be renamed when R7 starts.
- PR #545 already requires invites to be post-quantum, adds `invite_budget_cap` and
  `invite_liability_epochs`, and sets `invites_per_period` to 0 until a scheme is registered.
  This document is that scheme.

## 8. Open items

1. Measure `π_iss` and `π_red` with Longfellow: size, prove time on a phone and a laptop, verify
   time on a server.
2. A QROM security argument for the chosen proof system, or a pick of one that has one.
3. Seat availability expectation in JEP-0010.
4. `invite_min_set` reference value (proposal: 32).
5. Whether the redeeming server or a group nameserver runs the seat fan-out.
