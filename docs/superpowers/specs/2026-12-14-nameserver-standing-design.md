# Nameserver-computed standing with teeth: design

> **Design, for DJ's review.** No code lands from this document. It records what DJ decided on
> 2026-12-14, maps it onto JEP-0009 and the code on `main` (`6a8f60c`), proposes the JEP-0009
> amendments that land with it, and splits the build into slices for the merge queue.

**Spec:** [JEP-0009](../../../repos/jig-spec/jep/jep-0009-rulesets-reputation-logs.md) (Draft),
[JEP-0008](../../../repos/jig-spec/jep/jep-0008-proof-of-work.md) rules 21–28,
[JEP-0010](../../../repos/jig-spec/jep/jep-0010-reports-tribunals-lists.md),
[JEP-0012](../../../repos/jig-spec/jep/jep-0012-key-links.md). Earlier design:
[framing](2026-10-18-reputation-pow-tribunals-framing.md) and the
[R2 plan](../plans/2026-10-25-r2-rulesets-and-earned-standing.md).

## 1. What DJ decided (2026-12-14)

1. **Free identities are deliberate.** Keys with no standing are free to mint and can do little.
   Rate limits and proof of work, already partly in code, are the defence against them.
2. **Standing must cost time, effort or other investment to earn**, so that spamming
   zero-standing keys gets an attacker nowhere.
3. **Ablation sheds standing.** A holder who drops a key drops everything it earned, and every
   penalty against it. That is both the cost and the point: an identity that misbehaved can be
   shed, and so is all the good standing that went with it.
4. **Nameservers compute standing.** Assigning names and assigning standing are a nameserver's two
   roles. Standing is whatever the nameservers that share a data contract compute. There is no
   central score, and the project does not keep one.
5. **Standing must have teeth.** It has to gate rate limits, privileges, proof of work (or proof
   of something) and outright access, or it means nothing.
6. **The protocol must help tiny servers resist attack by its structure**, not by asking their
   operators to vet anyone.
7. **No "Black Mirror".** Most servers must handle zero-standing and anonymous users forever.
   Nothing should publicly tie a person to a key.
8. **Tying one DID across servers is fine** (DJ, 2026-12-14 22:33Z). It is a feature of ruleset
   groups. Tying a DID to a **human** is the harm.
9. **Reporting is continual,** not quite real time: low priority in normal running, high
   priority under attack. Subjects earn standing by **publicly attestable activity**, servers and
   peers verify it automatically, and servers and nameservers carry standing too, graded on how
   truthfully they report.
10. **Groups share standing** (DJ, 22:38Z). Servers and nameservers sharing a data contract
    defend each other, and rule 47's per-server scope is relaxed inside such a group. Zones and
    security labels are **not** protocol constructs (DJ, 2026-12-15): the nameserver that holds an
    identity within a group already captures it. A group may name itself for people to read, as
    an assist, and nothing reads the name. The EVE Online high-/low-/null-sec analogy is fine for
    explaining groups, but how far it can go into our UI and code is unclear.
11. **PQ invites.** Invite tokens must be post-quantum. RSA blind signatures are out.
12. **No person-binding.** Rule 28 is cut.
13. **Launch seeding** with the initial team and invitees, kept in check by seed decay, slowly
    regrowing inviter budgets with liability for bad invitees, seeds from independent parties,
    and graph-based farm detection whose results are published (DJ accepted all four, 22:39Z).
    A farm server misleads only the groups that trust it, and does it in the open.
14. **Earnings follow witnesses** (DJ, 2026-12-15). Earnings scaled by standing, gated by it, or
    both. Trust is slow to acquire until diverse, verified witnesses back it.

JEP-0009 already carries 2 and 4 in full: event-code reports (rules 7–11), threshold net changes
(12–13), time-gated accrual (17), and verifiable standing with fraud proofs (35–52). Decisions 3, 5
and 6 are where the JEP falls short. Section 3 covers them.

## 2. What exists today (`main` at `6a8f60c`)

| Piece | Where | State |
| --- | --- | --- |
| Ruleset document | `jig-core/src/ruleset.rs` | Built (R2.1). Parse, sign, hash. `consequences` maps score bands to pool, effort and join role. It has no rate or privilege columns |
| Declaration | `jig-server/src/v0_0_2_ruleset.rs` | The server declares its ruleset, and boot refuses pool shares it does not enforce (R2.2, partly built) |
| `ack` | — | Not built (R2.3). So no penalty may be applied under JEP-0009 rule 5 yet |
| Standing source | `jig-server/src/auth/admission.rs` | The `ReputationSource` trait is the seam. Its only implementation is `SeededRecords`, which reads scores the operator wrote in config |
| Pools | `jig-server/src/auth/pools.rs`, `auth/state.rs` `pool_of` | Built. Member = an operator record with no negative score. Aged member = an admission proof at least `local_member_age_secs` old. Invited is always empty |
| Admission effort | `auth/admission_effort.rs` | Built. A controller raises effort under a stranger flood. `m_standing` is 1 for everyone |
| Per-DID and per-address rates | `[auth.rate_limit]` (`per_did_*`, `per_ip_*`) | Built, and **the same for every DID**: standing does not change a DID's rate |
| Privilege gates | — | None. Any admitted DID may create channels, add members, and so on, subject only to the rate |
| Nameserver standing | — | None. The nameserver applies JEP-0008 pools and PoW to its binding endpoints (`v0_0_2_policy.rs`). It takes no reports and computes nothing. The prototype's reputation routes were deleted (lane L6) |
| Transparency logs | `jig-server/src/v0_0_2_manifest_log.rs` | Only the manifest log. No C2SP tlog, no witnessing (R4) |

**Bottom line:** every protection that exists today is priced in compute or set by hand. Nothing
earned moves anything. The flood benchmark (#337) showed that at today's prices, proof of work
cannot tell a person from an agent: an honest user's share falls to 6% at 100 agents to 1 person.

## 3. Gaps against the decisions

### 3.1 Teeth: JEP-0009 lets standing gate two things, and DJ wants four

JEP-0009 rule 20 makes authoritative standing a protocol input for pool membership and effort
scaling **only**, and rule 50 leaves every other consequence to local policy. So under the JEP as
written, a server may not rest a privilege on group standing as a matter of protocol, and a DID's
rate is the same whatever its standing.

**Proposal (amendment, rule 20 and new rules 20a–20c):**

- Standing is a protocol input for four things: **pools and rates**, **effort**, **privileges**
  and **access**.
- Each of them reads a **standing class**, never the score. The classes are `unknown`, `penalised`,
  `invited`, `aged` and `established`. `f` outputs the class beside the score (rule 50).
- The ruleset's `consequences` table gains a `rate` column (a multiplier on the server's per-DID
  rate, in parts per million) and a `privileges` column (the actions the class may take). The table
  stops being only a recommendation: a server that declares a ruleset MUST enforce at least what
  the table declares for each class, and MAY be stricter. A laxer server has signed evidence
  against itself (OP-02).
- The protocol names a small set of privileged actions, so that rulesets can name them:
  `create-channel`, `add-member`, `invite` (JEP-0009 rule 23), `federate` (a `dial`), `register`
  (a further name at a nameserver), `run` (submit a block for execution), and `large-object`
  (above the server's stranger object size). A ruleset may add `x-` actions.

**Why classes and not scores.** A gate that reads a number tells every server a fine-grained
number about every DID that crosses it, and invites servers to rank people by it. Five classes
leak little, are what a client can show a person ("you are new here"), and are all a gate needs.
This is decision 7 applied to the gate.

### 3.2 Ablation: what a penalty can actually cost

Ablation sheds both ways (decision 3). That has a consequence the JEP does not state: a holder
can always drop a `penalised` key and mint an `unknown` one, paying the **re-entry price** again
(admission proof of work, the stranger pool, and the accrual clock from zero). So:

- **A penalty costs at most the standing it sheds plus the re-entry price.** A ruleset that makes
  `penalised` worse than `unknown` by more than that is theatre: the holder ablates.
- **For a key that earned nothing, the re-entry price is the whole penalty.** That is the
  zero-standing spammer, so the re-entry price, not the penalty table, is what stops spam. It is
  real only if `unknown` gets little (section 3.1's rate and privilege columns).
- **For an established key, the penalty is the standing it would shed.** That is what makes
  `established` worth protecting, so it has to be worth much more than `unknown`.

**Amendment, rule 20d:** states this, and makes one ordering a validity rule for ruleset
documents: in every column, `unknown` gets no more than `aged` or `invited`, and neither gets more
than `established`. A ruleset that breaks it fails to load.

**Key links carry state (amendment, rule 38a).** JEP-0012 is titled "moving a DID's standing to a
new key", and JEP-0013's revision (#543, section 2.6) says a link carries earned standing and
penalties alike. But `f` reads no `key-link` leaf, so under JEP-0009 today a link moves nothing.
The amendment adds the leaf:

- `f` moves the old subject's whole state (`r`, `s`, `pinned`, `first_epoch`) to the new one, and
  the old subject's state is closed: `f` applies any later leaf about the old subject to the new.
- A link counts only after the old subject's `ack` and the new subject's `ack` are both in the
  epoch log, so it cannot push state onto a key that did not agree to the ruleset (GV-03).
- A **fork** (two links from one old DID, JEP-0012) pins the old state's negative evidence onto
  both new subjects and moves no positive evidence. A stolen key cannot be split to duplicate
  standing.
- Logging a link is disclosure to the group, and the holder chooses it. A link never reaches a
  group's log unless the holder posts it there.

### 3.3 Tiny servers: consuming standing should cost them nothing

Under JEP-0009 a server gets authoritative standing by sitting in a ruleset group: sending reports,
keeping a witnessed log, and reading threshold net changes. That is the right shape for a server
that wants to **contribute** standing, and too heavy for a hobby server that only wants to
**use** it to keep spam out.

**Proposal: carried standing.** The subject carries its own proof.

- A group's nameservers sign a **standing credential** for a subject that asks for one:
  `{v, ruleset: H, epoch: N, subject, class, expires_epoch}`, threshold-signed as a net change is
  (rule 13). It lasts a few epochs (ruleset parameter `credential_epochs`; reference 2).
- The client presents it in the handshake, next to its DID, to servers whose declared ruleset is
  `H`.
- A server checks the threshold signature against the group's nameserver keys, which it already
  holds with the ruleset document. It makes no network call, keeps no state per subject and runs
  no nameserver. Verification costs a few signature checks.
- **Expiry without a clock in `f`.** Each credential carries the closing checkpoint of its epoch
  `N`, with its cosignatures (rule 36). The server keeps one number per group: the highest epoch
  it has seen in any credential or checkpoint from that group, which only goes up. It refuses a
  credential whose `expires_epoch` is below that number. So an old credential stops working as
  soon as the server sees, from anybody, a credential or checkpoint past its `expires_epoch`. A quiet server could still accept a stale
  credential, so it also refuses one whose checkpoint's epoch time is more than
  `credential_epochs × epoch_secs` behind its own clock. That uses wall-clock time, so it stays
  local admission policy, and `f` still never reads a clock.
- The credential names the DID and its class, never the score. Showing the same DID to several
  servers links it across them, which is fine (decision 8). Nothing in it says who holds the DID.
- Inside a group, rule 47a makes one DID one subject on every server: the group's nameservers
  draw one `key_salt` per subject and share it with members under the data contract.
- A server outside any group that accepts carried credentials under `H` gets `H`'s teeth without
  ever joining. Its own observations stay local (R2.4) until it chooses to report.

Combined with 3.1, a tiny server's defaults become structural. It declares the reference ruleset,
accepts carried credentials, and its strangers draw from a capped pool at a reduced rate behind
the effort controller. A flood of fresh keys fills the stranger pool and nothing else, and
established users never wait on it (JEP-0008 rule 23).

### 3.4 How standing starts: continual reports of verifiable activity

Rule 40 weights a report by one bit: `10⁶` if the reporter was established at `N − 1`, else
`unknown_reporter_weight` (reference 0). In a new group no server is established yet, so every
report weighs 0 and nobody, server or user, ever becomes established. DJ's model (decision 9)
removes the loop, because most of what earns standing can be **checked**, not taken on trust.

**Proposal:**

- **Two kinds of event.** A **verifiable** event cites evidence that any party can check without
  trusting the reporter. Examples: the subject's own signed blocks with the server's `ingest`
  records (JEP-0005 rule 12), a fork proof, or an invalid proof of work. An **attested** event is
  the reporter's word, such as a rate-limit breach it observed.
- **Verifiable events weigh by checking, not by the reporter.** A nameserver (or a sampled peer,
  JEP-0016) checks the evidence. A checked event counts at full weight whoever reported it, so a
  new server's honest users accrue from the first epoch. Attested events keep rule 40's weighting
  by the reporter's standing.
- **Reporters are graded on truthfulness.** A report whose evidence fails its check, or that a
  fraud proof contradicts, is a `false-report` event against the reporter (rule 11). The reporter's
  weight for attested events becomes graded (its score, clamped at 0) rather than one bit.
- **Continual, prioritised reporting.** Reports flow as a stream, not as one report per epoch.
  Positive, routine events go in a low-priority batch. Negative events with evidence go at once
  on a high-priority path, and nameservers process them first. Standing still changes only at
  epoch close on cosigned time (rule 36), so priority speeds detection, not accrual. While a
  server is under attack its own local gates (pools, rates, effort) act immediately anyway.
- **Compromised members.** A group member that reports falsely is caught by the checks above, and
  a nameserver that signs a wrong net change by rule 44's fraud proofs. Neither can reach the
  threshold alone (rule 13). The rest of DJ's pencilled-in defences belong in JEP-0010.

**The catch: verifiable is not the same as valuable.** A farm can run its own server, mint
thousands of DIDs, and have them post real, signed, checkable blocks to each other. Every event is
verifiable, and none of it is worth anything. Rule 17's accrual cap bounds each DID, not the farm.
So a verifiable event needs a second bound (decision 14, rule 48): **a verifiable event weighs
by its witnesses.** Activity counts in proportion to the standing of the subjects on
the other side of it (the readers, repliers and channel members who acted on it, on servers other
than the subject's own). Activity that only unknown DIDs ever touched counts for nothing. That
keeps rule 48 ("no standing from evidence a subject can manufacture cheaply") true.

**Seeds (rule 22a)** give a new group its first established subjects and counterparties: the
founding team and the people they invite, listed in the founding data contract and logged as
`seed` leaves. They are kept in check four ways (decision 13):
- seeded evidence sits apart from earned evidence and decays at `lambda_seed`, gone within
  months;
- seeds come from at least `min_seed_parties` independent founding parties, at most
  `max_seeds_per_party` each, and at most `max_seeds` over the group's life;
- invite budgets regrow slowly up to `invite_budget_cap`, and a bad invitee costs its inviter
  once the tag is opened (rule 23);
- group nameservers run farm detection over reporters and contribution counts (rule 47b), and
  publish per reporter how many subjects it helped establish. Flags go to a tribunal and never
  into `f`. The invite graph is never analysed, because nobody holds it.

Seeding is the founders' word. It binds only those who trust the group.

### 3.5 What stays as JEP-0009 has it

- Event codes, not numbers (rule 9); per-reporter caps (12); threshold net changes (13);
  `jig-beta-v1` fixed-point maths (40).
- Accrual gated on cosigned epoch time (17, 36): standing cannot be bought with compute or
  traffic.
- `unknown` is not zero, and no floor applies to it unless the operator chose one (rule 21;
  `admission.rs` module docs). DJ's bank example stays legal: a members-only server may refuse
  `unknown` outright. Ablation is preserved by the network, not by every server.
- `--anon` keys are strangers for life and never scored (rule 22).
- Per-server, unpublished standing keys (rule 47). Carried credentials do not change that: the
  holder chooses whom to show.
- No global trust propagation (rule 15).

## 4. Build slices

Each slice is one PR off `main`. No slice is stacked on another. Where one depends on another, the
later one waits for the earlier one to merge.

| Slice | What | Where | Needs |
| --- | --- | --- | --- |
| **S0** | This design and the JEP-0009 amendments | `docs/`, `jig-spec` | — |
| **S1** | `f` as a pure crate module: `jig-beta-v1` state, decay, caps, accrual, classes, fixed-point vectors | `jig-core/src/standing.rs` (new), `jig-spec/jep/vectors/0009/` | S0 merged |
| **S2** | R2.3 `ack`: client shows the ruleset and signs; server keeps it; refuses a penalty without one | `jig-core/src/ruleset.rs`, `jig-client`, `jig-cli`, `jig-server/src/auth/` | — |
| **S3** | Teeth: class-based per-DID rate multiplier and privilege gates, read from `consequences`; ruleset validity checks (no-profit ablation) | `jig-core/src/ruleset.rs`, `jig-server/src/auth/state.rs`, `jig-config` | S0 merged. Works on seeded records first, so it does not wait for S1 |
| **S4** | R2.4 local standing, with `seed` leaves: the server logs its own events (`good-standing-interval`, `quota-breach` from rate-limit refusals, `invalid-proof`), runs `f`, and serves it through `ReputationSource` in place of `local_member_age_secs` | `jig-server/src/auth/standing.rs` (new), `jig-pipeline/src/persist.rs` | S1, S2 |
| **S5** | R3 at one nameserver: continual report intake with priority (rules 7–10, 3.4), checks on verifiable events, `f` over reports, signed net changes. Not authoritative until a threshold exists, so no server applies it yet | `jig-nameserver` | S1 |
| **S6** | Carried standing credentials: issue at the nameserver, present in the handshake, verify at the server, with the expiry check in 3.3 | `jig-nameserver`, `jig-pipeline/src/handshake.rs`, `jig-server/src/auth/` | S3, S5, S8 (threshold signatures and witnessed checkpoints) |
| **S7** | Key links in `f` (rule 38a) | `jig-core/src/standing.rs` | S1 |
| **S8** | R4: C2SP tlog, witnessing, epoch close on cosigned time; thresholds across a group | `jig-nameserver`, `jig-server` | S5 |

S1, S2 and S3 can run in parallel at once. S4 and S5 follow. S6, after S8, is the first slice a tiny
server feels.

**What 0.3 needs.** JEP-0013 makes free identities a 0.3 property, so 0.3 needs at least S1–S4:
teeth driven by locally earned standing. Group standing (S5, S6, S8) can follow in 0.3.x without
changing the ruleset document again.

## 5. Questions for DJ

1. **Privileged actions (3.1):** is the list of seven the right starting set? `federate` and `run`
   are the two that most change what a tiny server is exposed to.
2. **Witness maths (rule 48):** scaling, gating or both, and at what `min_witnesses`, is settled
   in S1 with vectors. The rule says SHOULD until then.
3. **Renaming `null-sec`** (to `anon-sec` or `no-sec`) is optional (DJ, 2026-12-15). The ruleset
   ids are templates, not labels on a group in operation. A rename touches `jig-core`, the
   vectors and other JEPs, so it would be its own PR.

**Pending elsewhere:** the post-quantum invite token scheme (rule 23, #547). Until it is
registered, invites are off and a group's first members enter by seed.

## 6. Drift found while writing this

- `jig-spec/src/analytics.md` lists `reputation_tier` values `null_sec | low_sec | high_sec |
  verified`. Those are ruleset security levels, not standing classes, and there is no `low-sec`
  reference ruleset.
- The nameserver's `init` template still writes the legacy float high-sec ruleset, with authority
  `did:jig:central`.
- JEP-0013's revision (#543) says a key link carries standing. That is true only once rule 38a
  lands.
