# Colophon 0.5: changes from 0.4, upgrade paths, review answers and deferred items

**Status:** companion to [colophon-0.5.md](colophon-0.5.md), frozen 0.5, revision 18,
2026-11-16 (provisional: the formats and reader rules are frozen for now; the gaps spec §21 lists are
closed in 0.5.x without changing any format). Section
numbers without a prefix are 0.5's. "0.4" means [colophon-0.4-keys.md](colophon-0.4-keys.md).
"Galley draft" is Galley's `docs/spec/colophon-0.5-draft.md` (draft 2). "The contract" is
Galley's `contracts/identity/one-identity.md` on branch `one-identity-contract` (head 172fe8f).
"Codex N" and "H/M/L N" are the two reviews of revision 1 (152d991), mapped in §G.1–§G.3.
"Opus R/M" and "Codex2 H/M" are the two reviews of revision 2 (9e90470), mapped in §G.4–§G.5.
"Codex3" and "Opus3" are the third reviews (of 365f52b), mapped in §G.7. "Opus4" and "Codex4" are the
fourth reviews (of 4032d44), mapped in §G.8. "Opus5" and "Codex5" are the fifth reviews (of
a1decc6) and "Builder N" the engine builder's implementation notes (`engine-0.5-foundation`,
04c0eef), mapped in §G.9. "Opus6", "Codex6" and "Attack N" are the sixth reviews (of 281e7c4) and
the engine attack's gaps (colophon#4), mapped in §G.10. "Codex7" is the second review of
revision 7 (0a25988), mapped in §G.11; "Codex8" the review of revision 8 (a04d2b4), §G.12; "Codex9" the review of revision 9 (04e2db1), §G.13; "M1–M4" and "L1–L6" are the engine check of the 0.5 history verifier (PRs #5 and #6, 2026-11-14), answered in §A.8 and §G.16. The worked theft and loss scenarios moved from the spec
to §H. Revision 4 replaces the
revision-2 and revision-3 recovery machinery (provisional keys, cancel, attempt 2,
counter-recovery, full recovery, the primary yield, the no-home digest tie-break) with one
mechanism: **pending transitions with veto** (spec §8.7). Rows of §A and §G below that name the
removed machinery are kept as history and marked superseded by §G.7; §F lists only the decisions
now in force.

## What existing keyrings actually are

This was checked in code, not only in documents.

- **The owner's library, used by Taupe and Marginalia, is not a 0.4 library.** The shipped apps run
  Marginalia's Swift `ColophonAuthority` (`origin/main` `c8280332`). That format is a 0.1 genesis
  with a root and a recovery identity, optionally followed by a root-signed `keyring` entry that
  adopts controllers.
  - The library ID is the first 32 hex of SHA-256 of the first body.
  - Keyring changes follow `verifyKeyringChange`, including the "Two Keys" rule: lowering
    `recoverThreshold` needs a recovery quorum.
  - Its slots use the labels `colophon/vault-prf/1`, `colophon/sealed-key/1` and others.
  - §16.3 now specifies this format normatively. The candidate's Swift vectors were replayed by
    that exact source, unmodified.
- The clean copy of the owner's library to 0.4 was never done. Its devices could not be
  inspected, so whether that library has adopted a keyring, and which keys it holds, is unverified.
- That leaves two paths:
  - **in place from 0.4** (§16.1), for libraries made with the 0.4.0 SDK;
  - **succession from the Swift format** (§16.2), which is the owner's real path. It needs no new
    account and no new passkey.

## A. Changes from 0.4

The per-revision tables below (§A.1 to §A.13) record each revision as it was made; revision 18
(§A.14) moved notice delivery to 0.6 and made one home the reference, so earlier rows about notices,
routes or two and three homes are historical.

"Breaking" means a 0.4 reader can't read what a 0.5 writer produces. At an upgraded library's
`upgrade` entry, a 0.4 reader stops with `newerFormat`. This was run on the released engine.
A 0.4 app that already holds state keeps its in-memory view and may keep writing `/3` records
that cite earlier authority; 0.5 admits those, so nothing is lost (H-review note, §16.1).

| # | Change | Why | Breaking | Upgrade path for a 0.4 library |
| --- | --- | --- | --- | --- |
| 1 | 64-hex account IDs (§5.1) | IDs are used across accounts; 128 bits invites collisions | Yes | Same genesis, so the old ID is the prefix; stated in the signed `upgrade` entry |
| 2 | `upgrade` entry, then `/5` (§16.1) | One signed step that keeps everything | By design | Append once, after every app reads 0.5 |
| 3 | `addThreshold` and the add rule, with provisional additions below threshold (§8.4) | Adding a passkey is one approval; below the control threshold an addition is approve-only, has no slot and expires unless confirmed | Yes | Chosen in the upgrade keyring |
| 4 | Possession proofs, `additions` (§4.1, §8.4) | No one can list someone else's public key as a controller (contract R-A1) | Yes | The upgrade entry and keys carried over by succession are exempt |
| 5 | Recovery-set rule, recovery delay, receipts and the cancel rule (§8.4, §13.5) | One control key can no longer remove recovery. One stolen recovery key leaves the owner a delay to cancel (H2, Codex 9) | Yes | `recoveryDelay` is set in the upgrade keyring (default 72 h; at least 1 h once there's a home) |
| 6 | Control rule counts the larger of the old and new `threshold` (§8.4) | Anti-weakening (contract 8.2) | Yes | — |
| 7 | Monotonic `issued` (§8.1) | Delays and expiries can't be backdated | Yes | Existing 0.4 entries are not re-checked |
| 8 | `countBy`, `holder` (§6.1–§6.2) | Company thresholds count people (H6) | Yes | `keys` keeps 0.4 behaviour |
| 9 | Roles `sign` and `audiences` (§6.1) | A key made outside an authority origin (for example a staging passkey) can only sign calls at named audiences (contract R-A2) | Yes | Optional |
| 10 | Account `policy`, including `memberRule`, `primaryHome` and `recoveryDelay` (§6.3, §18) | Policy is configuration with a default, a range and a holder of the right to change it | Yes | In the upgrade keyring |
| 11 | Authority origins by default; `authorityOrigins`; call origins; rules on `rp` (§3.2, §4.3) | PRF and signatures are available to every origin under an `rp` (H4, Codex 3) | Yes | Absent pins become the strict default: authority signatures only from `https://<rp>` or listed platform origins |
| 12 | Grants carry `terms` (§9.2, §10) | Per-namespace access, `propose`, `kinds`, conditions, `services`, `depth`, `serves` | Yes | Converted mechanically (§16.1) |
| 13 | Request `/5` with `custody`, `operator`; commit-then-reveal pairing (§7.3, §9.1) | A 20-bit code over one key let a relay substitute a key in 30 seconds (H5, Codex 4). Swift `custody`/`keyOperator` get a 0.5 form | Yes | New members use `/5` |
| 14 | `renew` (only extends) and `memberRule` (§9.4, §6.3) | Agents renew; companies can require the control rule for members (M1) | Additive | — |
| 15 | `revoke` with `kept` plus up to 16 `heads`, defined walk (§9.5) | Bounded revocation that loses no fork branch (M5, Codex 7) | Yes | `/3` records keep exact digests |
| 16 | Operation header `/5` with `account`, `level`, `previous` (§11.2) | Full ID, proposals, author chains | Yes | `/3` fenced by authority seq (§11.5) |
| 17 | Proposals; acceptance is never final (§11.6) | D25; M6 | Additive | — |
| 18 | Links and calls with a shared, atomic replay store (§12) | Sessions; one signed shape for acting at a system (M3) | Additive | — |
| 19 | `endSessions` (§9.6) | D38 | Additive | — |
| 20 | Homes, a primary home, heads, receipts, equivocation evidence (§13, §14) | Ordering without forks across homes (H3); freshness (M4); R-A7 | Additive | Appoint homes by grant |
| 21 | Forks: `refused:fork` on both branches, `resolve` (§8.6) | Verifiers holding different branches can't diverge silently (H3, Codex 11) | Additive | — |
| 22 | Succession from a single final entry; terminal `successor`; `migration` entry; the Swift format specified (§15, §16.3) | H1, M2, Codex 6, 8 | Yes (`importedFrom` removed) | Swift path (§16.2) |
| 23 | Genesis may declare no namespaces (§8.2) | Identity-only and company accounts | Additive | — |
| 24 | Bounds, strict dates, canonical bytes and base64; signature bytes never identifiers (§2) | L6, L7, R-A6, R-A11 | Yes for `/5` | — |
| 25 | Seed transfer to a new device (§7.4) | Adding a passkey where no controller has the seed | Additive | — |
| 26 | Restricted vault HPKE open (§17.2) | Backups without exporting the seed (R10); not an oracle for members (L8) | Additive | — |
| 27 | Removing a never-slotted controller needs no rotation; re-adding a removed controller is allowed with new slots (§8.3) | M1, M8 | Additive | — |
| 28 | Attempt-2 recovery, counter-recovery, full recovery; removal of delayed keys only by cancel (§8.4) | Repeated cancel and dead homes (rev-2 reviews) | Additive | — |
| 29 | Policy classification: which changes need the recovery-set rule (§6.3) | Missing triggers (rev-2 reviews) | Yes | Applies to entries after the upgrade |
| 30 | Fork classification: evidence, vouched forks, no-home priority; body-byte equality (§2.2, §8.6) | Removed keys and narrow roles could freeze an account | Yes | — |
| 31 | Succession: publication places, original identities after rotation, recovery-added signers delayed with refusal, persistence, preflight, drain (§15) | Rev-2 reviews R6–R8, M-b–M-f, Codex2 H3 | Yes | Swift path (§16.2) |
| 32 | Portability floor of 65,536 entries and 256 MiB; documented service limits (§2.4) | Unbounded first-contact work | Yes | — |

Unchanged and restated in full: strict parsing, key descriptors, one key one principal (now
explicitly across time), private-key work in the host, COSE, envelopes, `raw` and `webauthn`
checks (now with a stated flags and counter policy), vault and slots with their labels, PRF
rules, rotation, the verification order, import grants, epochs, operation IDs, fold order,
clocks and admission.

### A.1 Revision 4

| # | Change | Why | Breaking |
| --- | --- | --- | --- |
| 33 | **Pending transitions with veto** (§8.4, §8.7): every authority-reducing or authority-seizing change is a signed transition, stored outside the sequence and received by homes. It activates after `recoveryDelay` from the latest `headQuorum` receipts unless vetoed. Vetoes need as many keys as signed; escalation v(K); full set immediate; `activate` and `vetoed` entries ordered first | Codex3 H1–H3; Opus3 H1–H3; one mechanism instead of six | Yes |
| 34 | Removed: provisional controllers and `until`; cancel, attempt 2, counter-recovery; the separate full-recovery rule; recovery receipts on entries; primary yield; no-home digest tie-break; the separate succession refusal | Superseded by 33 | Yes |
| 35 | Immediate `keyring` entries only add approve or sign keys, add slots, relabel and tighten; headroom of 8 controllers reserved for transitions | Opus3 H2 | Yes |
| 36 | Swift succession waits for a veto window before F; signed by the keys the app actually holds; no original identities | Opus3 (rule 5 unmeetable: `protect()`, `recover()`, `rotateRecovery()`), Codex3 M6 | Yes |
| 37 | Replay store state machine; signature budget in the portability floor | Codex3 M7, M9 | Yes |
| 38 | §16.3 DER: the probe error corrected; §4.3 step 5 applies unchanged | Probe re-run (README) | — |

### A.2 Revision 5

| # | Change | Why |
| --- | --- | --- |
| 39 | Transitions are evaluated against the state before their `activate` (rule, consent, escalation, homes, "no home"); the delay is the larger of anchor and activation | Opus4 H1 |
| 40 | `signers` in transition and veto bodies; determined `activate`/`vetoed` bytes; due time = `headQuorum`-th smallest receipt; ordering of different transitions; `activate` never displaces entries ordered before its due time | Opus4 H6–H8 |
| 41 | Composite `change` (several components, atomic, union of rules); vault rotation inside a removal with slot rebasing | Codex4 High 2, Opus4 H3 |
| 42 | Vetoes need `headQuorum` receipts; activations are final only when every current home's head covers them; provisional additions don't count for calls; a later valid veto rolls back | Codex4 High 3 |
| 43 | Immediate class narrowed: a key tightens only its own authentication; `layout`, `migration`, unknown changes are transitions; rate limits; one epoch per namespace per `rekey`; headroom for slots | Opus4 H2, H4, M7, M9; Codex4 High 1 |
| 44 | `suspend` | Opus4 M1, the architect's decision 5 |
| 45 | Recover keys read the history; §13.4 covers transitions | Opus4 H5 |
| 46 | Full set (a)/(b), removed keys counted; counting units | Opus4 H9, Codex4 Medium 1 |
| 47 | Escalation re-checked before activation; reset only by a compliant activation; no-op transitions void; per counting unit | Codex4 High 4 |
| 48 | Reference setup: two homes (person), three at quorum 2 (company); a control key off the phone | Opus4 M2, M3, H9 |
| 49 | Notices: polling interval, recovery keys first, members of a removed key listed | Opus4 M5, M11 |
| 50 | Succession: receipt window from the appointing entry; vetoers bounded; vetoes recorded as `vetoed` in the successor; competing attempts and premature freezes; root alone signs a root library's hand-over | Opus4 H10, M6; Codex4 Medium 4 |
| 51 | Replay reservation after step 7; `abandoned` terminal state; external-object limits and an all-signature budget in the floor | Opus4 M10; Codex4 Mediums 5, 6 |

### A.3 Revision 6

| # | Change | Why |
| --- | --- | --- |
| 52 | Recording entries are once only per transition, carry every object they rely on (`vetoed` also `transitionReceipts`), have exact schemas, and are `malformed` when not determined, out of time (7 days, checkable) or carrying invalid receipts; v(u) counts distinct transitions | Opus5 H1, M4, M8 |
| 53 | Due time = `issued` + 300 s + delay once `headQuorum` receipts exist; veto deadline 300 s earlier; receipts forwarded between homes and chosen by lowest home ID; two recordings that differ only in receipts ordered by digest; displaced signed entries go back to their signers | Opus5 H3; Codex5 Medium 7 |
| 54 | Finality judged against the homes current before the activation, in order; a full set against the homes after it; a final activation is never displaced (a later `vetoed` is evidence); whatever a provisional activation adds counts for nothing; rollback removes the suffix only; the recovery rule may change homes, so a gone home can be revoked by one full set | Opus5 H2; Codex5 High 1, High 2, Medium 6 |
| 55 | `suspend` carries its transition and receipts; it ends computably; a void transition can't be receipted or cited; one per unit; suspended keys read the history; §12.3 applies suspensions after S | Opus5 H4 |
| 56 | `policy.rate`, checked by every verifier; planted keys charged to their adder; four controllers per addition; revocations outside the account limit | Opus5 H5; Codex5 Medium 8 |
| 57 | `keep` | Opus5 M1 |
| 58 | Homes store an `activate` they didn't receipt only if they saw it within its window (or were down) | Opus5 M2 |
| 59 | Vault change carries `previousVault` in the transition; its `activate` is determined; a `rekey` follows; slots dropped by rebasing rebuilt by the host that holds the new seed | Opus5 M3; Codex5 High 3 |
| 60 | Composite rule: one rule for every component | Opus5 M6; Codex5 Medium 5 |
| 61 | Succession: deterministic window and due time; vetoers within the delay before the genesis; `successionVetoed`; no tie; any layout above 2 freezes | Opus5 M5; Codex5 High 4 |
| 62 | Roles carry over exactly on upgrade; reference setup for new accounts separate; a phone-only person gets a security key with `control` + `recover`; a paragraph hosts can show | The architect's reference-setup decision; Opus5 Q3 |
| 63 | One verification order (§1); the builder's 28 ambiguities settled (§G.9) | Builder |
| 64 | Rationale, warning wording, host interface, not-in-version and the review log moved to the non-normative guide; persisted verifier state (§17.2) | Opus5 Q9; Codex5 Medium 7 |

### A.4 Revision 7

| # | Change | Why |
| --- | --- | --- |
| 65 | `final` recording entry: finality from the history only, with witness heads verified in the state before the activation; revoked witnesses need no head, but a valid `vetoed` whose receipts are all theirs still stands | Opus6 H1, M1; Codex6 Medium 4; the architect's decision 1 |
| 66 | §8.6 rule 1: an ordinary entry displaces a recording entry only if a primary head covers it, it predates the due time and no `final` follows; same-transition losers are dropped; homes refuse immediate entries and full sets more than 300 s behind their clock | Opus6 H2, M10; Codex6 Medium 3 |
| 67 | A home that refuses a late `activate` still stores and serves the transition; row 13 restated | Opus6 H3 |
| 68 | One result table (§8.5) | Opus6 H4 |
| 69 | Removing a slotted key needs no vault change: the vault retires, one seed holder rotates it by a `vault` entry, others add self-slots; what the removed key can read stated | Opus6 H5; the architect's decision 4 |
| 70 | Swift vetoers anchored at the home-witnessed window start, every instant; genesis `issued` bounded | Opus6 H6; Codex6 High 3 |
| 71 | Full sets carry receipts and are due at them | Opus6 M10 |
| 72 | Rate windows: verifier over `issued`, homes check `issued` against their clock; "preceding E"; `rekey`, `vault` signer-only | Codex6 Medium 1; Opus6 M7, lows |
| 73 | Pending-object exchange (§14): list, fetch, post, cursors, retention, limits | Codex6 High 1; Opus6 M9 |
| 74 | Bounds that compose, with the arithmetic; veto body 4,096 | Codex6 High 2; Opus6 M6 |
| 75 | Notices: two routes; missed activations shown afterwards; hosts submit to every home | Opus6 M3, M5 |
| 76 | Recovery rule: may revoke homes; may appoint only at `recoverThreshold ≥ threshold` | Opus6 M2 |
| 77 | Persisted state completed; homes persist observation decisions | Opus6 M4; Codex6 Medium 2 |
| 78 | Possession exemption at a successor genesis; removal of a key lists the keys it planted | Opus6 M8, M11 |
| 79 | Replay retention 7,260 s inclusive; evidence forms; suspension ends by the clock for calls | Codex6 Medium 5; Attack 1, 10; Opus6 lows |
| 80 | Encoding: ties to even, lone surrogates, nesting 64, origin prefix labels; §12.3 step 6 bindings first; `any:[true, unknown]` is true | Attack 2–6, 9; the engine's re-check |
| 81 | State table for §8.6–§8.7; overview, freshness rationale, host paragraph, required-vector list moved out | Opus6 Q9; the architect's decision 10 |

### A.5 Revision 8

| # | Change | Why |
| --- | --- | --- |
| 82 | Conflicts decided from the object set only; the high-water mark detects rollback and never selects a branch; with no head evidence both entries are evidence and the verdict is `refused:fork` | Codex7 High 1 |
| 83 | Removal-only transitions: outside the finality order, displaceable by their own valid `vetoed` until final; a transition may not revoke a home and add anything; revoking a home without it as a witness needs the stronger authority; witnesses include homes revoked by activations not yet final | Codex7 High 2, 3; the architect's 2a′, 2b, 2c |
| 84 | Retiring vault: only a `control` or `recover` key current at the removal's anchor rotates it; keys the removed key planted after the anchor are dropped at activation | Codex7 High 4 |
| 85 | Recovery restores control: the recovery rule may remove any controllers and install replacement control keys; all recover keys together (two or more units) act at once, fewer by a pending transition open to veto and escalation | Codex7 High 5 |
| 86 | A total order over recording entries (`final` inherits its activation's due time); a partitioned state table; one result per check, named home refusals; deterministic pending admission (2 per unit) | Codex7 Mediums 6–9 |
| 87 | Row 13 and the quorum-1 statement; `final` never has empty heads | Codex7 Lows 10, 11 |

### A.6 Revision 9

| # | Change | Why |
| --- | --- | --- |
| 88 | A home's revocation applies only when final; a home that won't witness its own removal needs the stronger authority | Codex8 H1 |
| 89 | Immediate full sets need two units everywhere; one recovery unit recovers only by a pending transition, open to veto (a stall one against one) | Codex8 M1 |
| 90 | The recording-entry order has a value at every step for every kind | Codex8 M2 |
| 91 | Conflict and Clock are meta-events; the partition claim covers kind rows | Codex8 M3 |
| 92 | Admission under a full cap is local by design | Codex8 M4 |

### A.7 Revision 10

| # | Change | Why |
| --- | --- | --- |
| 93 | §8.7's recovery liveness claim narrowed to "the owner's units outnumber the adversary's"; one recovery controller is the equal-units stall; hosts MUST warn about exactly one | Codex9 H1; the architect's decision (recovery doesn't outrank control) |

### A.8 Revision 12

| # | Change | Why |
| --- | --- | --- |
| 94 | "A `final` covers" is defined once, in §8.7 "Final": the activation is final in any of §8.7's ways (excusal, a `final` entry, a later `final` with the witnesses' heads, a later full set); §8.6 rule 1 refers to it. Finality by excusal obeys Order. A `vetoed` that displaces an activation removes the later entries on its branch with it | M1, then H1 of the check of revision 12: the first wording counted only a `final` entry and excusal, so a `vetoed` rolled back a cascade-final or full-set-final activation |
| 95 | A `/5` succession is verified only when F is final. After a provisional F the predecessor admits only F's `final`, a `final` Order needs first for an earlier activation that is not removal-only, a `vetoed` displacing F, and the `activate` and `final` of a removal-only home revocation (§15.1, §15.2) | M2, M-b, M-c: a provisional F verified a succession that could never become final; and a dead witness home must not freeze the predecessor |
| 96 | A carried key is exempt from its possession proof only when the succession is authorized: for Swift the `handover` meets the rule that may write F at `head`; for `/5` the succession is verified (F final). A `/5` genesis needing the exemption while F is absent or provisional is held, then `ok` when F is final or `badSignature` when a `vetoed` displaced F; a genesis with every proof is valid on its own (§8.4) | M4, then H2: the first wording let a provisional F confer the exemption, so a successor account verified and later became `badSignature` |
| 97 | The proposer cap charges the unit of the primary signer only, and a home checks `refused:early` before the caps (§13.1) | L5: the engine charged cosigners and checked the caps first, stricter than the text |
| 98 | The chain bound counts the accounts followed along `predecessor` references from the claimed account, 16 at most; objects off the chain are ignored (§2.4, §15.1) | The fix round chose 16 with no text behind it; H3: the first wording counted every genesis in the supplied set, so any 17 junk geneses made a valid succession `malformed` |
| 99 | A Swift `threshold` is an optional integer on every entry kind: absent is 0, a quorum `handover` needs it above 0, any number form other than a plain integer is `malformed` (§16.3) | L2, M-d: read from Marginalia's `ColophonAuthority` at `c8280332`; Foundation accepts `2.0`, shipped writers never write it; not replayed by the Swift source |
| 100 | §16.3 states how a Swift quorum `handover` differs: Swift ignores extra, duplicate, mislabelled or non-steward signatures; a 0.5 verifier refuses them; the shipped apps never write one | M-e |
| 101 | §8.7 says a revocation of a home that is not removal-only revokes it once final without excusing it, and that a later full set's anchor may be the activation itself | M-a, L3 of the check of revision 12 |
| 102 | Checkpoint format 3 | L1 of the check of revision 12 |
| 103 | Engine correction, no text change (§8.3 already says it): a keyring `update` that changes a controller's `agreement` drops every slot naming it and retires the vault, as a removal or demotion does. `t-rekey-slotted-drops-slot`, `i-rekey-slotted-as-immediate` | Found by the independent check of another package: the verifier kept the slot and left `retiring` false, so the holder of the old agreement key could still open the vault |

### A.9 Revision 13

| # | Change | Why |
| --- | --- | --- |
| 104 | §8.6 "Resolving a fork": a `resolve` carries `kept: {seq, digest}` and is valid when that entry is on the branch its `activate` is recorded on; it discards every other candidate, held now or shown later, for a verifier following that branch; with no other candidate held it is valid and changes nothing. One `resolve` settles a fork of any number of candidates and a later fork on a resolved branch is resolved the same way; two resolves keeping different entries leave the fork | E1 M3; fix round: H5, H6, M1 of the check of revision 13 |
| 105 | §13.3 high-water mark per home; a head behind it, while the marked entry is on the held history, is `refused:rollback`; checkpoint format 4 | E1: head verification had no mark; `rules/rollback` ran for the first time |
| 106 | §8.7 "Choosing receipts": a rule for a recorder, with the veto deadline filter. The verifier judges the receipts an entry carries for validity only (`headQuorum` distinct current homes, valid, in window, at or before the deadline) and never refuses an entry for a different valid receipt | E1 H4; the first round enforced the choice, withdrawn in the fix round (H3 of the check of revision 13: it made verdicts depend on held objects) |
| 107 | §8.7 "Choosing heads" for a `final`: a rule for a recorder; the verifier judges the carried heads (one valid covering head per non-excused witness, not after the entry's `issued`) and never refuses a `final` for another valid head | E1 L5; H4 of the check of revision 13 |
| 108 | §13.1: a home stores a late veto that comes with an in-window receipt from another current home and signs none of its own | E3 M2 |
| 109 | §13.3: a home MUST give heads strictly increasing `issued` and MUST NOT sign a second digest at a seq unless the first was displaced under §8.6 rule 1; `HomeState::guard_head` returns a token `prepare_head` requires, and the home keeps only what the guard needs | E3; L1, L2 of the check of revision 13 |
| 110 | §7.2 slot shape is enforced by the verifier (`malformed` at replay) | Check of the integrated write side |
| 111 | §13.3 equivocation: the three forms are judged against held history (heads follow both entries back to the divergence; entries convict the signer units on both; the veto form carries the activation); "verifiable from the keys it names alone" removed | E1, coordinator B |
| 112 | §17.5, §13.1 notices have no signed body or wire format; §12.1 `created` carries no rule; §7.5 one kit derivation; §17.1 the restricted open and the seed guarantee (and §3.4); §7.2 the PRF assertion's origin and UV; §7.3 QR payload bytes; §8.7 admission at a home's current head | The write-side builders' questions |
| 113 | §8.6 rules 2 and 3 and §13.3: for two conflicting signed entries the convicted are the signer units present on both entries, not all of one entry's signers or all signers of both; a signer of only one may have raced honestly. The code (`judge_entries`) already did this; the text now matches | Coordinator decision |
| 114 | §8.6 rule 1: a recording entry whose activation is final on its branch stands against a recording entry of another object whose activation is not | H2 of the check of revision 13 |
| 115 | §8.6 "Resolving a fork": a `resolve`, and rule 3 generally, never discards a branch with a later activation made final by a `final` entry's heads (witnessed by homes); both the ordinary control rule in the recording state and the control rule of the keyring before the fork are required | H1 (a), M3 |
| 116 | §13.1, §8.7 "No home", §18, guide §5: an account with no home has no witness of time or order, so a former controller can show a new verifier a different history from before its removal; hosts MUST create accounts with at least one home and warn when there is none; a verifier's rollback report is a refusal hosts MUST show. Documented vector `t-resolve-homeless-late-fork` | H1 (b): a stated limit, not a mechanism |
| 117 | §17.2: head marks are local memory a replay cannot recompute; carried over a checkpoint rebuild; shape-checked | M2 |
| 118 | §20 lists `colophon/pair-qr/5`; §7.3 payload bytes implemented in `pairing.rs` | M4 |

### A.10 Revision 14

Rows 119 to 125 and 127 to 129, 131 to 134 are text only. Rows 126 and 130 (the fix round after the check of revision 14, PR #14) also change the verifier, with tests and vectors: the shares-only `renew` (`records/renew-shares-only*`, checkpoint format 5) and the `migration` rules (`succession/swift-migration-*`). Each row says what the text now states, and the check or builder question it answers (E4, E5 and E7 are the independent checks of the records, account and upgrade-and-succession packages, PRs #11, #12 and #13; "Q" is the builder's numbered question in the PR body).

| # | Change | Why |
| --- | --- | --- |
| 119 | §2.2, §8.6, §11.8: several envelopes over one body are one object for entries, transitions, vetoes, receipts, heads, requests and operation headers; valid where any envelope verifies; the first in byte order among those that verify is kept; one that does not verify is ignored; nothing depends on arrival. The sentence "the first one received is kept" is gone | E5 H1 and PR #12 Q1 (§2.2 against §8.6); E4 M1 |
| 120 | §9.5: `epochs` is the current epoch plus one in every namespace the member could read, one per namespace; a verifier refuses an omission; empty while the vault is retiring, with a `rekey` owed afterwards | E4 H1; PR #12 Q11; E5 L6 (the verifier now enforces the omission) |
| 121 | §8.3: a verifier refuses a `rekey`, or a `revoke` with non-empty `epochs`, while the vault is retiring | E4 H1, PR #11 Q10 (the verifier half) |
| 122 | §9.5 walk: a `heads` item naming another author's or namespace's header starts no walk; an unheld digest makes the walk incomplete; the walk goes through any held header; an incomplete walk holds every record not kept and not reached (before the revocation seq) as `unavailable` | PR #11 Q2, Q3 |
| 123 | §11.4: two headers by one author with one ID and clock are ordered by body digest, lowest first | E4 H2 |
| 124 | §11.5 step 1: an unknown author is `notGranted` without a signature check; "at the verified authority" is the grant as of the cited seq. §11.2: a `previous` naming no held header is admitted | PR #11 Q1, Q4, Q11 |
| 125 | §11.6: a resolver whose grant lists `kinds` must list `colophon.accept` and `colophon.decline`; no implicit right to resolve | PR #11 Q6 |
| 126 | §7.1, §9.4: a member provisional or expired when an epoch is made gets its shares by `renew`; `renew.expires` is optional: without it the expiry stays as it is (none included) and `shares` is non-empty, for epochs of the member's scope that exist and that it lacks, the member current and not expired. Engine: `Renew::parse`, the `renew` arm, `MemberRecord.sealed`, checkpoint format 5, `prepare_renew_shares`, `owed_shares`; vectors `records/renew-shares-only*` | PR #11 Q8; E5; H1 of the check of revision 14 |
| 127 | §17.1, §3.4: epoch key handles are as trusted as the keys; the core never returns epoch key bytes | E4 H3 |
| 128 | §17.2: stored verifier state is an authenticated cache; any failure means replay; a replay starts without head marks | E5 H2; PR #12 Q8 |
| 129 | §15.1 step 5: F is not written while a valid veto is held, recorded or not. §15.1 "Starting a later attempt": a host starts a successor on a predecessor with a freezing entry only when every earlier attempt is in hand and none verifies; what the verifier does today is stated | E7 M1, M4; PR #13 |
| 130 | §15.4: a verifier refuses a `migration` unless its succession is verified (apart from a Swift predecessor's genesis receipts and fresh heads), its `final` is F by `seq` and `digest`, its `drain` starts at or after F's `issued`, and it is issued at or after `drain.until`; member `label` 1 to 200 bytes is stated. Engine: `history/succession.rs` `migration`; vectors `succession/swift-migration-*` | E7 M3, L2; PR #13 Q5; M3 of the check of revision 14 |
| 131 | §16.2: the shipped apps write a role and a label on every grant; the builder refuses a member whose grant has no role. §16.3: the shipped Swift code cannot write F; guide §4 and the plan's step 8 list what an app version must add | E7 M2; PR #13 Q1, Q3 |
| 132 | §17.5: due transitions are recorded in due-time order, then by transition digest; "first-seen seq" defined; §10.2: controllers read and never write records; §17.1: a namespace is shown only with the latest epoch's key; §17.3: a controller added by a transition builds its slot by a self-slot entry once the activation is final | E5 M1; PR #12 Q4, Q6, Q7, Q10 |
| 133 | §15.1 "Competing attempts" no longer says a verifier picks the first verified freezing entry: it states what a verifier of a successor checks, that it does not see other attempts, and the limit (two successors can each verify, for different verifiers); the host rule names attempts that "cannot verify": vetoed, premature or never due | H2, M4 of the check of revision 14 |
| 134 | §9.5 walk: records reached by any walk, complete or not, are kept; §14: a home keeps the envelope it stored and MAY keep another; §2.2 a verifier uses one of the envelopes that verify; §9.5 `epochs` MAY cover other declared namespaces; §11.6 the resolution's own kind; §17.1, §17.2, §17.3, §17.5 wording; a self-slot before `final` is `badSignature` (§8.7) | M1, M2, L1–L10 of the check of revision 14 |

Checked and unchanged: §19 lists `revokedBackdated`, `authorityBehind`, `unavailable` and `duplicateID`, and `....000Z` dates are canonical under §2.2 (PR #11 Q9, Q12). The no-home rollback warning (decisions item from the check of revision 13) is already row 116.

### A.11 Revision 15

Text only: no verifier, vector or code changed in this revision. Each row maps a change to its section, with the code that follows it where it is built (`crates/colophon-core/src/v05/`, the home module `crates/colophon-home-wasm`, `relay/`). Rows marked **code follows in E12** (the verifier) or **code follows in H2** (the home) state the rule ahead of the code; the fix round after the check of revision 15 (Rf) settled them. Sources: the independent checks E6, E8 to E11, B1, B2, H1, S1, K1 and the order check, the builders' questions in PRs #16, #18, #19, #21 to #25, and the running decisions list.

| # | Change | Why |
| --- | --- | --- |
| 135 | §14 "Store layout": `transitions/<digest>.json`, `vetoes/<digest>.json`, `receipts/<object digest>/<home id>.receipt.json`, `heads/<home id>.json`, `predecessor/authority/<n>.json`; §13.5 names the receipt path (`engine/paths.rs`) | PR #16 Q1; E6 §7 |
| 136 | §11.8: the caveated live writer is judged per namespace (`kinds` of the entry for N, any `conditions`, `writes` or `expires`); `refused:caveatedLive` for a stamped header under `state/` or `ops/`; a stamp that disagrees with its header is `invalidPayload`; §19 lists the code (`records::live_caveated`) | PR #16 Q2, M5, M7; E6 M7; PR #18 |
| 137 | §11.8: the blob chunk AAD's library is the first 32 characters of the account ID (`engine/blobs.rs`) | PR #16 Q6; E6 §5, M9 |
| 138 | §9.5, §11.2: a live-stamped header is outside the author chain; the host never selects one as a maximal head and lists unreached live copies in `kept` (`chain_heads`, `prepare_revoke`); a `heads` item naming a live-stamped header starts no walk and is not an error, as one naming another author's header, so a live copy is kept only through `kept` (`records::kept_set`; test `a_live_copy_named_as_a_revoke_head_is_kept_only_by_kept`) | PR #16 Q5, M4, L6; E6 M4; Rf H2 |
| 139 | §9.3 "A grant inside a transition": the component is exactly `{request, terms}` and meets every §9.2 and §3.3 rule at activation, else the `activate` is `malformed`; `shares` or any other field there is `malformed`; a point or key ID of any principal is refused; a home refuses it at admission; shares come by a shares-only `renew` (`members::check_granted_terms`, `admission_transition`; vectors `rules/t-grant-import-*`; **code follows in E12** for extra fields and key-ID reuse, which `member_from` does not check today) | E9 H-B; PR #18; PR #16 Q7; Rf H1 |
| 140 | §12.3, §13.4, §14 "Calls at a home": audience `{base}`; purpose by method, `colophon.history.read` on the history paths only; `args` exactly `{"method","path","body"}`; who may read and write records; a bearer token authorizes nothing (`calls::verify_home_request`, `home_purposes`, `home_path_serves_history`, `home_record_writes`) | PR #21; PR #23 Q5; E11 High; H1 M5, M6 |
| 141 | §12.3 "The signer's own check": an ahead head counts as covering through the signer's highest held seq, and S is computed from the quorum heads as usual (Rf H3 corrected the first wording); a member that does not find itself may sign a read; one that holds its own revocation builds nothing; a verifier is never lenient (`check_home_call_as_signer`, `evaluate`) | PR #23 Q1 and gap 3; E11 |
| 142 | §13.4 "Without a call": `GET {base}`, the head, the two POSTs and a forwarded head; the history paths under `public` only (`access` in the home module); under `members` the history reaches a new device from the approving device over the pairing channel, and a home serves nothing more to a key it does not know | PR #23 Q2 (owner decision); H1 H2, L2 |
| 143 | §14: a home that holds nothing of the account answers 404 to all but `GET {base}`, the two POSTs and a forwarded head; a client treats that 404 as an empty history (`access`, `on_pull_authority`) | PR #23 Q4; H1 Q9, Q11 |
| 144 | §14: 401 with `WWW-Authenticate: Colophon`, 403 and 429 `{"result"}`, 409 head or `null`, 421 `{"endpoints"}`, 422 `{"result"}` for `/authority` and an array of result strings for `/pending`; `receipts` of `POST /authority` are receipts only; `GET /authority` `receipts` only a successor genesis's; `limit` clamped; forwarding by `POST {peer}/pending` and `PUT {peer}/records/heads/<id>.json`, and when it counts as delivered (`relay/home.js`, `peer_answer`) | PR #21 sentences 1–5, 10, 11; H1 H3, M2, L1; PR #16 Q8 |
| 145 | §13.1 "One home, one account": a home is provisioned for one account; for the first sequential entry, a well-formed genesis of another account is `refused:outOfScope` and nothing is held; conflicts and malformed entries keep their results (`admit_first`; Rf H6 corrected the first wording) | PR #21 sentence 7; H1 H1; Rf H6 |
| 146 | §13.3: when a head is due; before answering `GET {base}/head` the home MUST produce and store the due head, or fail the request, never serving the older head (**code follows in H2**: today the relay serves the stored head when the guard refuses or the module errs) | PR #23; Rf H5 |
| 147 | §15.1 step 4: a `successionVetoed`'s receipts are judged for validity only (`succession::receipts`) | E7 L6 |
| 148 | §16.3 "Envelopes": §2.2's rule for Swift as for `/5` and `/4`: a broken wrapper, an envelope over 2 MiB, or one whose outer JSON or body cannot be read is ignored when another envelope over the body or candidate at that seq stands, and fatal only when nothing does (**code follows in E12**: `history/swift.rs` `verify` makes the unreadable cases fatal today) | PR #25; order check; owner decision |
| 149 | §9.5 "Held means read": the held set is a function of the read scope (`Account::set_read_scope`) | PR #19 P1 |
| 150 | §17.1: the host is trusted with seed-derived authority at rotation and confirmed transfer, and a host holding epoch-key handles as fully as those keys, including its choice of the member agreement key at admission (Rf M1 wording); §13.1, §18: an account with no home has no rollback protection for a new verifier; each home is provisioned for one account | decisions list (E4, check of revision 13); PR #21 |
| 151 | §13.1 Clock: the 300 s rule and the receipt windows apply only to entries after the one that appoints the home; entries up to it are judged by §8 alone (`admit_first`) | H1 M1; PR #21 sentence 6; owner decision |
| 152 | §13.1: a new member at `headQuorum` ≥ 2 can call nowhere until enough homes' fresh heads cover its grant, stated as a limit | PR #23 Q7; owner decision |
| 153 | §14 "A host's exchange": a home call's `asOf` is the highest entry the home's fresh head covers that the signer holds; other homes' heads are fetched from their own bases as the verified state names them; a scoped change feed lists no chunk, and chunks are fetched by a verified manifest's names (`exchange.rs` `exchange_begin_call`, the peer-head requests, `required_blob_fetches`) | PR #23 Q3, Q6, Q9; owner decisions |
| 154 | §14: the predecessor's entries are published by `PUT {base}/predecessor/authority/<8 digits>.json`, the route the engine sends (`plan_predecessor`). **Code follows in H2**: the relay answers 404 to every `predecessor/` path and returns `receipts: []` from `GET /authority`, so it does not yet serve the predecessor history or successor-genesis receipts that §13.4, §14 and §15.1 require | PR #18; Rf H4 |
| 155 | §9.5: `kept` is bounded by the entry (about 15,400 digests); no continuation in 0.5 (`MAX_KEPT_DIGESTS`) | PR #18; owner decision |
| 156 | §11.8 "Live slots": equivocation at one generation supplies nothing and the highest lower valid candidate stays; the 1,024 bound counts durable headers only; what a replica keeps per path; "Limit": what is held of a slot depends on arrival (`live.rs` `judge`, `prune_group`, `Account::merge_live`) | PR #16 Q3, Q4; PR #19 M4; owner decisions |
| 157 | §16.2 "Not specified in 0.5": the new or carried vault seed, `omitted` reason names, the Swift kit derivation | E8 Q1, Q4, Q5; owner decision |
| 158 | §17.5 removal follow-up: only what the removed key added since the anchor, not before it, as built | PR #23 Q8; owner decision (the wider list is a post-0.5 question) |

Checked and already in the text, unchanged: notices have no signed body or wire format (§13.1, §17.5); link `created` carries no rule (§12.1); a late veto with another home's in-window receipt (§13.1); two heads for one seq (§13.3); several envelopes over one body (§2.2, §8.6); receipts and heads judged for validity only, a head's time against the entry's own `issued` (§8.7); `resolve` carries `kept: {seq, digest}` (§8.6, §8.7); the shares-only `renew` (§9.4); two successors as a stated limit (§15.1).

### A.12 Revision 16: the freeze package

Text only: no verifier, vector or code changed in this revision. Every row is marked **code follows
in the freeze package**: the rule is stated ahead of the code, and the design, with the functions,
vectors and order of work, is [docs/design-freeze-package.md](../docs/design-freeze-package.md)
(item names F1 to F8, R and L are its sections). Sources: the consolidated freeze list of
2026-11-15, the Opus and Daybreak freeze reviews of revision 15, the domains survey
(`docs/roadmap-domains-as-plugins.md`), the E12 check's three Low findings, the home package's owed
sentence and the test apps' report on joining by camera. Four existing vectors change verdict when
the code lands, each named in its row.

| # | Change | Why |
| --- | --- | --- |
| 159 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §1 "One rule for what a reader does not understand": unknown content in any authenticated object is `newerFormat` after steps 1–3; the closed objects are named (envelopes and signature items, unsigned recording entries, the QR payload and the invite, equivocation evidence, the legacy formats); exchange JSON: clients ignore unknown response members, a home answers 422 `newerFormat` to an unknown request member. §2.3 lists the places. **Code follows in the freeze package** (F1: eight places that ignore unknown content today and the closed parses of the audit) | F1; both reviews |
| 160 | §1 "A stop": kept in revision 17 in the form the door needs (see row 191). **Code follows** | F3 |
| 161 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §1: `colophon/operation/<N>` for N above 5 is the one marker exception; §11.2 "Stable fields" freezes the header fields every version keeps; an unknown header field, `level` or live-stamp field is `newerFormat` for that record. This narrows revision 15's `malformed` for an unknown marker and for an unknown `level`. **Code follows** | F1; Opus 6 |
| 162 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §11.3: an unknown plaintext top-level field is `newerFormat`, not `invalidPayload`. **Code follows** | F1; Daybreak 3 |
| 163 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §11.5 "Unknown content, and opaque authors": steps 1–8 frozen (an unknown level or access needs only a `records` entry; such a header reserves and counts); a header after a `newerFormat` one with the same ID is `newerFormat`; unknown `colophon.` kinds are `newerFormat`; hosts show the count. §11.6: a `newerFormat` record before a resolution makes the proposal `newerFormat`. **Code follows** | F1, F6 |
| 164 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §13.2, §13.3, §8.7, §13.5: unknown content in a head, its `authority`, a head inside a `final`, a receipt and a transition's `anchor` is `newerFormat` after the signature. **Code follows** | F1; Daybreak 3 |
| 165 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §7.2: an unknown slot kind, part kind or field in a slot, part, `sealed` or the keyring's `vault` is `newerFormat`; typed checks only on known slots. **Code follows** | F1; Daybreak 3, 11 |
| 166 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §9.3: an unknown field in a grant component or `homes.appoint` item is `newerFormat` (`shares` stays `malformed`); revision 15 made it `malformed`. **Code follows**; `rules/t-grant-component-extra-field` changes from `malformed` to `newerFormat` | F1 |
| 167 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §15.1, §15.4: unknown content in `predecessor`, its `head`, a Swift succession veto and `migration` (an unknown member `kind` or `outcome` too) is `newerFormat`. **Code follows** | F1; Daybreak 3 |
| 168 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §12.2, §12.3: an unknown call `signer` variant stays `malformed` unless `key` is a current principal's signing point, then `newerFormat` after steps 1–5, reserving nothing; `account` and `organisation` reserved and refused. **Code follows** | F1, R; Daybreak 3, 10; check 16 |
| 169 | §8.5 step 3 "Current principal": one check (controller, member, home: not revoked, expired, provisional or suspended, role allowed) wherever a principal's signature is accepted, before unknown content; an expired or provisional member's `endSessions` is `badSignature`. Unknown kinds keep the control rule (the first draft's wider signer rule is withdrawn). Code: freeze package W1-A. | check 1, 2, 3; Opus 1 (not adopted) |
| 170 | §8.7 "Unknown components": the control rule, as revision 15; the recording entry is `newerFormat`. §20: a later kind or component signed another way comes after the upgrade door, one opt-in per format version. Code: freeze package W1-A (vectors). | check 1, 3 |
| 171 | §8.2 "Layout", §8.7, §20 "The upgrade door": `layout` is a stored integer; not raising voids the transition; above 2 is `newerFormat` and nothing after applies; the one door; a host checks every home's `layouts`. Verifier code: freeze package W1-A, the stop when the raise is final (the builders' refusal of a raise and the home's `layouts` follow in later streams); `upgrade/then-v5-layout` (layout 2 in an account at 2) changes from `ok` to `malformed` and gains `upgrade/then-v5-layout-3` | F3; Daybreak 2 |
| 172 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §2.4 "Limits that can be raised": a count or range above its 0.5 maximum and at most its ceiling is `newerFormat`; byte bounds, grammars, lower bounds and rule limits stay `malformed`; the table of maxima and ceilings. **Code follows**; `records/revoke-17-heads` and `succession/authority5-chain-17` change from `malformed` to `newerFormat` | F4; both reviews |
| 173 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §8.2: up to 256 namespaces over an account's life (was 64; the builder already allowed 256) | F4; Opus 2 |
| 174 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §6.3, §18: `policy.witnessWindow`, optional, absent 300, 60–3,600 s, changed by a transition with consent (§8.4); "Which W applies"; every witness-window 300 s of §8.6, §8.7, §13.1, §13.5, §15.1 and §17.5 reads W; the 60 s tolerance stays. **Code follows** | F4; Daybreak 9 |
| 175 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §8.2 "Declaring a namespace after genesis": a `rekey` epoch 1 for an undeclared valid name declares it, after seq 2, under the `rekey` rule, not while retiring; never removed; `colophon.` names reserved; read scopes. **Code follows** | F5; survey 1 |
| 176 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §11.8: 0.3 §5.1's podcast specifics and §6's table are the reference implementation's built-in modules; a live candidate with no known rule or `v` is `newerFormat`; the head rule with `newerFormat` candidates; `colophon.` kinds and namespaces reserved; reverse-DNS names for app namespaces; §10.2 record kinds follow the kind grammar. **Code follows** | F5; survey 2, 3 |
| 177 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §9.8 "Opaque members", narrow form: only a new top-level term field is member-local; every other unknown in a grant is account-wide; an opaque member's records and calls are `newerFormat`, at a home too; host guidance with no security weight; "What later versions keep". §9.1, §10.2 (no epoch sealed to a member whose access a 0.5 host does not understand), §10.4 and §11.5 (an unknown operator in a grant no longer stops the account). **Code follows** | F6; Opus 4; check 6, 7 |
| 178 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §9.1, §14 "A home's location": appointed endpoints are identifiers and the audience; calls go only to an appointed endpoint or a base named by a home-signed, monotonic `colophon/location/5` statement, stored, forwarded and served by every home and a folder at `records/locations/<id>.json`; with no other home and no folder, recovery needs another device. **Code follows** | F7; Opus 9, Daybreak 7; check 8, 9 |
| 179 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §14 "What a home stores without understanding it": headers by stable fields; `ext/` side objects; authority still verified. **Code follows** | F1, R; Opus 7 |
| 180 | §14 "Refusals a paid home may give": the four reserved codes; an unknown `refused:` refuses only that request and is shown raw; `closed` is not deletion. Revision 17 withdrew the retry signal and the closing-home SHOULD (deferred to 0.6). Code: the three sessions (freeze package W3-G: `HomeRefusal`, `remoteCallRefused` with the name as given; a `403` refusal by name to a request with no call is not retried with one). That the sessions honour a `Retry-After` sent with any refusal is session policy, not this row: 0.5 specifies `Retry-After` only for the replay and rate-limit answer (429) and a home that cannot sign a due head (503, row 206) | R; Opus 8, Daybreak 8 |
| 181 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §12.3 "No home": a configured verifier MAY take S from its persisted history for its own audience when the account has no home (default off). **Code follows** | R; Opus 10 |
| 182 | §20 "Reserved names" and `GET {base}` `layouts`, text only. Revision 17 withdrew "Suites", `location`, `colophon/location/5` and `ext/` (deferred to 0.6) | R; Daybreak 11 |
| 183 | §20 "Limits of 0.5": no compaction and what leaves room for it, `kept`, 512 MiB blobs, live slots, constants, homes, namespaces, successions, no home | the freeze list's accepted limits |
| 184 | §3.3 rule 2: two distinct points with one key ID in one entry or transition are refused. Code: freeze package W1-A (`apply_delta` key IDs). | E12 check L1 |
| 185 | §17.1: the core refuses at preparation a transition whose delta it can already see is void, judging components against each other; it writes no `layout` component and nothing after a stop; it prepares or finishes a `grant` only by consuming a confirmed pairing (row 196). **Code follows** (`begin_transition`) | E12 check L2 |
| 186 | **Withdrawn in the revision 17 fix round.** Was: a readable seq-0 Swift envelope makes the predecessor `malformed`. Now §16.3: an envelope at seq 0, readable or not, names no place in the chain and is ignored; anyone can write one without a key, so making it fatal would let a hostile home or folder fail a valid predecessor (§2.2). Matches today's code; no code change | E12 check L3; the code check of L3 |
| 187 | §14: a successor's home holds the provisioned genesis, takes predecessor entries only as the chain it claims from its head down, and serves none before its first upload is verified | the home package's owed sentence |
| 188 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §7.3 "Invites", §13.4 "An invite link", "What a leaked invite exposes": a link from the approving device's member key (current, not a home) for `colophon.history.read` of the authority chain and its verification pages at one or two named homes, never `/pending`; at most an hour (default 10 minutes); exempt from narrowing and depth; the closed `colophon/invite/5` object; the bound invite; the no-home invite. Replaces revision 15's "the history reaches a new device ... over the pairing channel". **Code follows** | F8; the test apps; check 10, 11, 17 |
| 189 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §12.3 step 5, §19: a member ID no grant names is `refused:notGranted` ("not yet a member"), not `refused:revoked`. **Code follows** | F8; the test apps |
| 190 | §19, §20: reserved home refusals; `refused:notGranted` kept as a reserved name only (0.5 answers `refused:revoked` for a member no grant names). Revision 17 withdrew `colophon/invite/5`, `colophon/location/5`, `colophon/operation/<N>` and the unknown-content results (deferred to 0.6) | F8, R |
| 191 | §1 "A stop": a stopped reader trusts nothing new: every call `unavailable` whatever S, no head, no new record, no currency answer, nothing built; §12.3 step 4. Revision 17's fix round: a layout raise stops a reader only once its activation is final; a provisional raise is judged as any transition and a `vetoed` displaces it. The stopped flag (`Verdict::stopped`) is in code (freeze package W1-A), and so are calls (W2-C: `unavailable`, no head, no link or call built); so are the account, the engine, the exports and the three sessions (W3-G: `Status.stopped`, nothing built and no exchange pass when stopped, the stopped phase); **code follows** for records and the home. | check 4; the revision 17 check, High 1 |
| 192 | §13.6 "A stopped home": before a raise is final a 0.5 home treats it as any transition (receipts, `activate`, heads, a veto and its `vetoed`); after it, the table: what it keeps, serves, forwards and receipts (a veto, or a removal-only transition, anchored at or before N, within 300 s) and what it must not do. **Code follows** | check 5; the revision 17 check, High 1 |
| 193 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §2.4 "Invariants come first": every version-independent invariant with known inputs is checked before `newerFormat`; `headQuorum` 9 with eight homes is `malformed`. **Code follows** | check 13 |
| 194 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §11.8: the 0.5 live-rule registry is normative with one entry (podcast `position`), applied by every conforming 0.5 reader; any other live `(namespace, kind)` is `newerFormat` for all alike. **Code follows** | check 14 |
| 195 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §8.2, §8.4: a `rekey` that declares a namespace needs the control rule with UV, no recovery-set consent. **Code follows** | check 15 |
| 196 | §9.1, §17.1: the core prepares or finishes a `grant` only by consuming a confirmed pairing token bound to the account and the request's exact `member.signing`; no approval from an ID or prefix code; home appointment outside the rule (a stated limit). In code (freeze package W1-P): `Account::begin_approve` and `begin_grant_transition` spend a `ConfirmedPairing` from the six-digit code or the scanned request envelope; the three session layers and the test apps approve only through it | check 12; the test apps |
| 197 | **Withdrawn in revision 17, deferred to 0.6** (revision 15 behaviour stands; the design's "Deferred to 0.6"). Was: §7.3: the invite is a closed object (revision 17: stated in §7.3 itself, since §1's list of closed objects belonged to F1, deferred) | check 17 |


### A.13 Revision 17: the freeze package cut to what shipping needs

Text only. The owner: "modularity can wait till 0.6, I just don't want to get blocked on shipping
0.5. also don't want to do another full on migration once we start to work on 0.6", and "I'm not that
worried about the unknowns." Revision 17 keeps what guarantees a later in-place upgrade and what
shipping needs, and withdraws the rest of revision 16 (rows above marked withdrawn), restoring
revision 15's text and behaviour there. Rows **code follows in the freeze package**.

| # | Change | Why |
| --- | --- | --- |
| 198 | Withdrawn and deferred to 0.6: F1 (one rule for unknown content), F4 (limits as `newerFormat`, the parse ceiling, `policy.witnessWindow`), F5 (namespaces after genesis, the live-rule registry), F6 (opaque members), F7 (location statements, `ext/`). Each is restored to revision 15's text; the designed rule is kept, one paragraph each, under the design's "Deferred to 0.6" | owner's scope decision |
| 199 | Kept: P (approval consumes a confirmed pairing, §9.1, §17.1), F2 (current principal, §8.5), F3 (the layout door, §8.2, §20, one opt-in per later format version), S (a stopped reader and a stopped home, §1, §13.6), text-only reservations (§14, §20, `refused:notGranted` among them), L1–L3 (§3.3, §17.1, §16.3), the owed predecessor sentence (§14) and the limits (§20) | owner's scope decision |
| 200 | §20 "Later versions and layout-2 accounts" (normative): a later version changes an account's rules only after its layout is raised; until then a later implementation writes only what a 0.5 reader accepts; after the raise it still reads what the account wrote under 0.5 and admits `/5` records citing authority before the raise | the plan rests on the door |
| 201 | §20 "Limits of 0.5": before an account opts in, a 0.5 device that meets something newer may refuse it rather than ask to be updated; nothing in an account's own data requires a move to a new account; the deferred items stated as today's limits (namespaces fixed at genesis, podcast-only live state, fixed caps, the 300 s window, a home's address in its request) | honest limits |
| 202 | Existing vectors that change verdict when the code lands: only `upgrade/then-v5-layout` (0.5: `ok` → `malformed`, row 171). `rules/t-grant-component-extra-field`, `records/revoke-17-heads` and `succession/authority5-chain-17` no longer change (their rows are withdrawn) | consequence |
| 203 | Withdrawn and deferred to 0.6: F8, the invite link and the join-from-invite flow (rows 188, 189, 197). §13.4 restores revision 15's sentence, corrected: under `members` the approving device hands the new device the authority history out of band (the SDKs carry it in the join invite); about 10 KB for a new account, more than one QR code; stated as a limit in §20. It can come later without the door: only the home and the two devices involved need the newer rule, and no account data changes | owner: "even QR code can wait till 0.6" |
| 204 | §14 predecessor staging and `PUT`: before the appointment a Swift successor's home keeps the provisioned genesis and takes predecessor entries with no call only as the chain the genesis claims, from its head down, bounded, serving none; after the appointment only a controller's `colophon.home.write` (`approve` or `control`, not suspended, or `sign` listing `{base}`), never a member's, and only up to F's seq. **Code in PR 28** | home package (H2); settles changes §G.21 "Open for the H2 check" (who may `PUT`) |
| 205 | §13.1 "Ordering": at a non-primary home an entry a primary head covers is exempt from the 300 s clock rule. **Code in PR 28** | H2; settles §G.21 "Open for the H2 check" (PR #21 sentence 14) |
| 206 | §13.3: a home that cannot sign a due head (its guard refuses, `issued` cannot increase, or its history stops at a fork) answers 503 with `Retry-After`, never the older head, and forwards no head while one is due. **Code in PR 28** (settles row 146) | H2 |
| 207 | §13.1: serving intervals are never under-recorded (recorded ahead, durably, before serving; closed after a restart at the end of what was recorded; what is uncertain counts as serving). **Code in PR 28** | H2 |
| 208 | §13.1 "Receipts without their object": bounded per signing home, dropped after `received` + 300 s + `recoveryDelay` + 7 days; receipts sent with their object are taken first. §14: settled and expired objects stop counting toward the 10,368 bound. **Code in PR 28** | H2 |
| 209 | Settled by merged code: rows 139 and 148 (code follows in E12) are built (PR #27, merged); row 154 is built in PR 28 | the merged state |
| 210 | §21 "Open at freeze": two successors can each verify; the removal follow-up's wider list; the items deferred to 0.6 | nothing left implicit |
| 211 | §13.1 "Transitions", §13.3: a home forwards to every other current home the entries of its history after the latest head of that home it holds, by `POST {peer}/authority` with no call (as a host publishes, §13.4), so every home holds each recording entry another appended and its `final` never waits for a head covering only an entry it does not hold; before producing any head a home appends the recording entries that are due; a forwarded head's entries go ahead of it. **Code in PR 28** | the revision 17 check, High 2; the home builder's fix |
| 212 | §1, §8.2, §8.5, §8.7, §13.6, §20: a layout raise stops a reader or home only once final; before then it is any transition, and a `vetoed` displaces it. §20: a later-format implementation writes nothing of the later format to an account until the raise is final | the revision 17 check, High 1 |
| 213 | §2.3: the blanket "unknown is `newerFormat`" replaced by what the 0.5 verifier does, case by case (accepted and ignored, `malformed`, `invalidPayload`, admitted and not folded, `newerFormat`); §20 states the unfortunate cases as limits. No behaviour change | the revision 17 check, High 3 |
| 214 | §21 by reference: `conformance/0.5/README.md` (then `conformance/0.5/candidate/README.md`) "Required for freeze" gains the revision 17 cases (the door, stops, the stopped home, the current principal, the confirmed pairing, quorum-2 convergence, Swift seq 0); its status names revision 17 | the revision 17 check, Medium 4 |
| 215 | §8.2: at most 64 genesis namespaces for a writer as for a verifier (the writer's 256 is a code defect being fixed) | the revision 17 check, Medium 5 |
| 216 | §9.1: the scan path of a confirmed pairing scans exactly the canonical request envelope, whose `member.signing` is the key | the revision 17 check, Low 6 |
| 217 | §20: the preservation sentence reads "including, without limitation" and names every category a later verifier keeps | the revision 17 check, Low 8 |
| 218 | §8.5, §8.7: a home's term bounds what it may serve and whether its head is accepted for a call or decides a conflict, never its witnessing: a home witnesses, and its receipts are required and accepted, from its final appointment until its revocation is final, whatever its grant's expiry says, so a date can never remove the veto window. Code: freeze package W1-A | the W1-A fix check, finding 1 (expiry removed the veto delay) |
| 219 | §8.6: a head counts, for covering an entry and toward `headQuorum`, only when its home is current on the branch the head covers at the seq it covers (not finally revoked there) and unexpired at the head's own `issued`; the primary home is not re-chosen by expiry. Code: freeze package W1-A | the W1-A checks (an expired or revoked home's head decided conflicts) |
| 220 | §13.1 "Transitions": candidate exchange. A home whose latest head of another home names an entry its branch lacks at that seq forwards its branch from the last shared entry (at most 64 entries per pass, head first); a home stores a valid non-standing candidate that a held head of another home covers (a head that counts in a conflict, as the verifier reads it), still answering 409 or `refused:fork`; at most 4 entries per seq and one such candidate per covering home; a standing candidate is stored beyond that; a late-refused `activate` never. **Code in PR 28** | the check of PR 28's forwarding fix, High 2 |
| 221 | §13.1 "Transitions": a home forwards to each peer on its own; per pass, newly listed transitions and vetoes first, then entries and head, then the peer's backlog. **Code in PR 28** | the check of PR 28's forwarding fix, High 3 |
| 222 | §13.3: a home that cannot yet determine which recording entries are due produces no head and answers 503; in a candidate exchange the head goes ahead of the entries. **Code in PR 28** | the home builder's fix |
| 223 | §13.1, §18, §20: **0.5 supports one home per account.** An account may appoint more and is judged by the same rules, but exchange between homes (forwarding of entries, heads and candidates) is experimental: §13.1's new "Exchange between homes" bullet (the forwarding of the history suffix from row 211, the candidate exchange of row 220, the per-peer order of row 221) and §13.3's entries-before-head sentence are informative; a later home may change them with no change to an account's history. Everything about one home stays normative (pending objects kept until settled, due heads and settle-before-head, the late veto, predecessor staging and routes, successor-genesis receipts, serving intervals, the receipt buffer, the cap). §18 notes that the two- and three-home references depend on that exchange. Open issues: `docs/multi-home-open-issues.md` | the spec owner's scope decision after the third check of PR 28 (four High, four Medium, all between several homes) |
| 224 | §8.7 validity 2, "Choosing receipts", "Times", "Revoking a home": a **full set** leaves the homes it revokes out of its receipts as out of its witnesses: `headQuorum` receipts (at most the remaining homes) from distinct remaining homes, none if no home remains, due then at its `issued`; receipts from every current home are accepted as before. Nothing else changes: a transition that can be vetoed still needs the receipts of the homes that witness its window. Without this a sole home that is gone or refuses could never be dropped, nothing could become final behind it and the account could not take the layout raise. Code: `history/state.rs` (one function for receipts and witnesses), the write side's receipt choice (from every current home when it holds enough receipts, as before, else from the remaining homes), `record_due`; vectors `rules/f2-drop-home-*`, `rules/f2-drop-one-of-two-homes*` | the spec owner's decision before the freeze (2026-11-16) |
| 225 | §13.1: the late-activation rule does not apply, at a home, to a full set that revokes that home (it witnesses nothing of its own removal). Code: `history/home.rs` | consequence of row 224 |
| 226 | §20 "Limits of 0.5": an account whose `control` and `recover` controllers form one unit can't form a full set, so it can't drop a lost home; its way out is a new, unrelated account and an import of its records (a succession needs the old home too). One control and one recovery unit can (`rules/f2-drop-home-one-control-one-recovery`). §H row 14 updated | consequence of row 224 |
| 227 | §8.7 "Full set": either definition makes a transition a full set, whichever rule it is otherwise judged under, (a) only where the recovery rule may make its components and (b) only where the control rule may. The verifier had judged a full set only by the rule it selected first (control), so every recovery controller in two units, one of them also holding `control`, was no full set and needed the receipt of the home it revoked. Which rule a non-full transition is judged under is unchanged. Vectors `rules/f2-drop-home-full-set-a-dual-role`, `-dual-role-not-full`, `rules/f2-dual-role-full-a-component-not-recovery` | the independent check of PR 47, High 1 |
| 228 | §8.7: "a transition whose only receipting homes are revoked before activation is dead" excepts a full set that revokes those homes itself; a home's receipts are accepted until its revocation is final, and required for that span except by a full set that revokes it | the independent check of PR 47, High 2 |

### A.14 Revision 18: the freeze, made true of 0.5.0

Text only: no format, vector or reader rule changes. The owner (16 November 2026): "let's
temporarily freeze them, and start working on closing those gaps with stuff that we would need
anyways / but for independent implementation, we should wait till v1.0 for that. / wanring also can
wait". Sources: an independent whole-branch security review of 16 November 2026 (no format or
signed-body hazard; three findings about this text, answered here) and the checker's verdict on
moving an account to another home.

| # | Change | Why |
| --- | --- | --- |
| 229 | Status: frozen 0.5, revision 18. The formats and the rules by which a reader judges an account are frozen for now; the freeze is provisional, and the gaps listed in §21 are closed in 0.5.x without changing any format | the owner's decision |
| 230 | §21: "0.5 freezes only when all of these are done" replaced by what the freeze means; each condition recorded as met or open with its evidence: vectors open (the required items with no vector or test listed), two implementations open and deferred to v1.0 by the owner, the Swift corpus open, the dry run open, the security review met, Galley open, nothing proven on physical devices. The owner's decisions recorded: the §6.4 warnings in the reference sessions deferred (normative for hosts; no date), no journey proving a move to another home | the review's first finding: the text stated conditions as if met |
| 231 | §13.1, §17.5: delivering notices is not part of 0.5 conformance; a home MAY deliver them, and 0.5 defines no format or route. Normative instead, because built and tested: a home keeps and serves every pending transition and veto until it is settled; a host that syncs MUST read the pending objects on every sync and show each pending change to the account's keys with its due time. "Polling" (MUST, at launch and every `recoveryDelay` / 6) becomes a SHOULD to sync in the background often enough, and to tell the person when it cannot. The two-route requirement and delivery as observable behaviour move to 0.6, starting from `relay/README.md` "Notices". Notices leave §21's conditions | the review's second finding: the reference home delivers no notices |
| 232 | §17.5 and guide §5: the default delay's argument now leans on syncing, not notices. The 72-hour default stays. The 72-hour delay provides a veto opportunity only if a device syncs and shows the change before the deadline. The guide's paragraph for the person says to let the app sync every few days, and that the history is kept by one home | row 231 |
| 233 | §18: the "Homes" default is one home (it was two, run by different operators, before any recovery key); two or three homes are optional and experimental in 0.5 and a host SHOULD NOT offer them as the default. The paragraph that called two homes the person reference and three the company reference, with "hosts SHOULD offer it to people too", now says what one home cannot resist and that the larger setups are experimental. Revision 17's freeze edit had already set the reference table to one home | §13.1 "One home is supported in 0.5" |
| 234 | §21.1: one list of what 0.5.0 does not do, which the README, the changelog and §18 point to. It starts with the lock-in limit, by units: an account whose control and recovery controllers all sit in one unit cannot drop a home that is lost or refuses (a full set takes two units), and its way out is a new, unrelated account and an import of the records its devices hold; an account with two units drops the home with a full set and appoints another (rows 224–228). It then states moving between homes (works with a cooperative home, each step waiting out the delay, and away from an uncooperative one with a full set; no session journey; the engine does not follow a 421), one home per account, what one home can do undetected, no notices, invites by link or paste, the §6.4 warnings missing from the reference sessions, one verifier implementation, no dry run, nothing proven on physical devices, performance, refusal before opt-in, nothing published | the review's "Limits to state"; the moving-out verdict |
| 235 | §6.4 unchanged and still normative for hosts. The changelog, `docs/session.md`, `docs/android.md` and `docs/js-session.md` record that the reference sessions do not yet give the warnings before the genesis is written (they expose `soleDevice` afterwards), and what an app does until they do | the review's third finding |
| 236 | `conformance/0.5/README.md`: the file count (2,238 outside `legacy-draft-1/`), the freeze run (437 in scope, 437 pass), and the lines that were no longer current made current or removed | the review's first finding |
| 237 | After the checker's read of revision 18: §17.5 and row 232 say the 72-hour delay provides a veto opportunity only if a device syncs and shows the change before the deadline; §21.1 adds the missing required vectors, no Swift corpus, Galley not recorded, no guaranteed background sync, competing successors, the limited removal follow-up and the features deferred to 0.6, and item 3 reads "Only one-home operation is supported"; §B, §G and §H rows about notices, routes or two and three homes are marked historical; `relay/README.md` "Notices" and the session docs no longer state routes as a 0.5 rule | the checker's read |
| 238 | §8.7 "Removal-only transitions": tightening policy means only lowering `headMaxAge`, `callWindow` or `linkMaxAge`, setting `memberRule` to `control` or `history` to `members`; a component changing `recoveryDelay`, `rate`, `headQuorum` or `primaryHome`, in either direction, is never removal-only. §8.4 `keyring`: the immediate policy tightening is the same list (it read "§6.3 lowering only"). §18: `policy.rate` is a transition with consent in either direction (it read "lowering immediate"). §21 condition 1 lists the missing vectors for this. Text matched to the verifier (`policy_tightens`, `classify` and the immediate keyring check in `history/state.rs`); no verdict changes | the spec owner's correction |
| 239 | §13.1 late-activation rule: "refuses that `activate` for ever and notifies the controllers" now says what the reference home does: it refuses it for ever, 0.5 delivers no notice (§17.5), a device that submits the `activate` gets `refused:late` (422, §14), and the transition stays among the pending objects the home serves (`check_activation` in `history/home.rs`). §21.1's numbered list no longer has a blank line between items 2 and 3 | the freeze check; no home notifies anyone in 0.5 |

No vector's expected verdict depends on notices or on §21.

### A.15 0.5.x text clarifications

Text only: no format, vector or reader rule changes, and no version change. Each row says what the
text now states.

| # | Change | Why |
| --- | --- | --- |
| 240 | §18 "Homes", §13.1, §6.4, guide §5: a host creates every account with at least one home, unless the account syncs only through a shared folder, in which case it MAY have none. A host that creates an account with no home MUST warn the person (§6.4 gains "the account has no home"), and SHOULD offer a second unit when a home is later appointed. A host SHOULD NOT add a separate recovery unit (a controller with `recover` but not `control`, such as a recovery kit) to an account with no home without also appointing a home; when an account has a separate recovery unit and no home, however it came to, the host MUST give the §6.4 warning (no theft safety: nothing delays a recovery key). That is a SHOULD NOT, not a MUST NOT, because §6.4 already treats "a `recover` controller and no home" as a warned state and valid history can reach it (a full set dropping the last home, §8.7). §21.1 item 7's creation checks name both no-home cases. It read "a host MUST create every account with at least one". A host rule only: the verifier already judged an account with no home (§8.7 "No home", row 116) | the spec owner's ruling (2026-11-20): folder-only libraries keep working until the person wants another platform, and a hosted home can be added then; answers the open host-rule question in `docs/known-issues.md` |
| 241 | §13.4, §12.2 `asOf`, §12.3 "The signer's own check", §14 "A host's exchange", §20 "Joining", §21.1 item 6, guide §4: under `members` a new device MAY ask first and fetch after. Given out of band only the account ID, a home's base and one entry (`seq` and digest), it makes its request (§9.1) and, once a grant names it, reads the history paths at that home with `colophon.history.read` calls signed by its member key, naming that entry as `asOf`. It MUST verify what it fetches from seq 1 against the account ID and MUST accept it only if it contains that entry at that seq, holds a current grant of this member made from its exact request, and ends at a fresh head signed by a current home whose endpoints name that base; until then nothing that home serves is the account's. Before a grant names its key the home answers `refused:revoked`, which the device waits on and treats as final only when a history it has verified revokes it. §12.3 gains a third case: a member that holds no history may sign `colophon.history.read`, and nothing else, with its own key and no links. §12.2's `asOf` ("an entry the signer had seen") and §14's "the highest entry that the home's fresh head covers and the signer holds" each gain the matching exception: such a member names the entry it was given; what a home or verifier does with `asOf` is unchanged. The out-of-band hand-over stays. A host permission only: no verifier, home or vector change | the spec owner's ruling (2026-11-20): §13.4 allowed only an out-of-band hand-over under `members`, and the signer's own check excused only a member missing from the history it holds or a signer behind a home whose head it holds, so a joiner with no history could not sign its first read; the three values fit one QR code where the history does not |
| 242 | §13.3 "Verifying and keeping heads" (0.5.7): of several heads by one home over one `(seq, digest)` that verify and are not ahead of its clock, a reader MAY keep only the earliest, the latest and the lowest body digest; no claim and no other head is dropped, and head marks are kept apart | the reference account held every head envelope it was given and, past a view's 64, could make no call |
| 243 | §13.4 "A device with a passkey", §12.3 "The signer's own check", §4.3 "Call origins" (0.5.7): a device with a passkey that is a controller MAY read the history before it is a member, with `colophon.history.read` calls signed by that controller, naming the entry it was given or the genesis `(1, account ID)`. It may learn the passkey's signing point from an assertion (public key recovery), a candidate only until a history it verified from seq 1 against the account ID contains that entry, ends at a fresh head of a current home at that base and names the point as a current controller. A home's call-ceremony origins for that read include the controller's authority origins without configuration; a key that is no current controller is answered `refused:revoked`, as a member no grant names is | §13.4 already let a controller read the history, but no home was configured with call-ceremony origins, so every passkey-signed read was refused `refused:origin`; a joining or recovering device had no way to read the history with the person's passkey |
| 244 | §12.3 "The signer's own check": a member whose time ran out in the history it holds, by its terms or by the law, MAY still ask a home it is behind for the history (`GET /authority`), and nothing else, with its own key. No verifier or home judges anything otherwise than before | a member that was given a later end after its old one, or while it was away, refused its own call and could never learn of it |
| 245 | §12.3 step 5: a call by a member whose end the library's law set, in its own grant or in the one it came in through, is `refused:expired`, as one past its terms' end; `refused:revoked` is a removal. The same for a reader of a combined library, also at a join. The call is refused either way | a removed member can't fetch the entry that removed it, so its home's word is all it has to tell a removal from an end |


## B. Galley's requirements

### B.1 Contract §13 (R1–R13, revision 1 of the contract)

| Req | Settled | Where |
| --- | --- | --- |
| R1 verifier output | Yes, extended by R-A5 | §17.2 |
| R2 standalone WebAuthn check | Yes; `badSignature` plus the failed check | §17.2 |
| R3 outside resources | `services` audiences; **no `environments` term**: an environment is an audience, and each deployment MUST have its own (Codex 10) | §10.1 |
| R4 signed checkpoint | **Refused**: a checkpoint can't be checked without the history it replaces, or it makes a home a trust root. Incremental verification is specified exactly instead (§13.3). Galley MUST drop any total-entry cap for first contact (Codex 11); 0.5 sets none and requires support for ≥ 1,048,576 entries | §2.4, §13.3 |
| R5 several homes | `headQuorum`, primary home, ancestry comparison | §6.3, §13.1, §13.3 |
| R6 reading history | `colophon.history.read`; `policy.history`; applies to relay paths too (M7) | §13.4 |
| R7 bodies stay JSON | Yes | §2.1 |
| R8 origin pin | `authorityOrigins`; strict default when absent | §3.1, §4.3 |
| R9 exact `https://` origins | Yes | §3.1 |
| R10 vault key agreement | HPKE open only, restricted to the host (L8); never raw ECDH | §17.2 |
| R11 `user.id` | Yes | §17.4 |
| R12 head body | Yes | §13.2 |
| R13 home in the first upload | Yes | §13.1 |

### B.2 Contract §13.2 (R-A1–R-A11)

| Req | Settled | Where |
| --- | --- | --- |
| R-A1 added key co-signs | Yes: `additions` possession proofs, from an authority origin. Exempt: the `upgrade` entry, and keys carried over by a verified succession | §4.1, §8.4 |
| R-A2 audience limits, sign-only role | Yes: role `sign` with `audiences`; never signs authority, never counts, no slot; added under the add rule at any threshold; its possession proof may come from its own `rp` | §6.1, §8.4, §12.3 |
| R-A3 anti-weakening and delay as authority rules | Yes: recovery-set rule; the control rule counts the larger threshold; delay plus cancel. **Range decided:** `recoveryDelay` is 0–2,592,000 s and **at least 3,600 s while the account has any home**; 0 only without a home; default 259,200 s (72 h, the contract's figure). Without a home nothing can attest the time a recovery arrived, so a non-zero delay would be a promise nobody keeps. With a home, an hour is the least delay that gives an owner a chance to cancel. The delay is an opportunity for a syncing device to discover and veto a change; 0.5 does not guarantee notice delivery. The contract's "never zero" is the right rule for every account that has a home | §6.3, §8.4, §13.5, §18 |
| R-A4 agents never controllers, across time | Yes, explicit in §3.3 rule 2; vectors `member-key-as-controller` and `former-controller-as-member` | §3.3, §9.7 |
| R-A5 per-entry signers in the output | Yes: primary, cosigners, possession, handover, the rule met, receipt | §17.2 |
| R-A6 date grammar for `expires` | Yes: §2.2 applies everywhere; invalid dates are `malformed` | §2.2, §10.1 |
| R-A7 equivocation evidence | Yes: `colophon/equivocation/5` | §13.3 |
| R-A8 minimum versions, downgrade | Yes: the accepted markers are listed, a 0.5 account is never read under 0.4 rules, and later retirement is by authority entry | §20 |
| R-A9 pairwise references | **Refused, plainly stated:** one key across accounts is linkable by anyone who sees both histories. An account ID is a genesis digest and the history is shown to verifiers, so per-audience IDs would need a new identity layer. Use different keys for accounts that must not be linkable | §3.3 |
| R-A10 counter and flags | Yes: counter MAY be recorded, never refused on; other flags and extension bytes ignored | §4.3 |
| R-A11 signatures never identifiers | Yes | §2.2 |

### B.3 The contract's origin layout

The contract puts authority ceremonies and PRF on `keys.id.example.com`, calls on
`sign.id.example.com`, and nothing scripted on the bare `id.example.com`. Against §3.2 and §4.3:

- **Signatures: sound.** `authorityOrigins` listing only `https://keys.id.example.com`, the bare
  `https://id.example.com` (for native-app assertions) and native platform origins means the call
  origin can never produce an authority signature.
- **Vault access: not separated, and it can't be.** PRF is available to every origin a browser
  lets use the `rp`, which includes `sign.id.example.com`. The call origin can therefore open every
  `prf` slot. This is now normative (§3.2): ceremony and call origins under one `rp` separate
  authority signatures, not vault access. The only way to keep call-origin code from the vault is
  a different `rp`, which means different passkeys. The contract's §5.6 already says this; it
  should treat the call origin as vault-critical, with the same deployment controls as the
  authority origin.
- Also normative now: no origin under the `rp` may run code of a non-production release
  (§3.2). The contract's staging ceremonies through the production call origin are allowed,
  because the code there is production's; staging's own passkeys need a different `rp` and are
  `sign` controllers.

### B.4 What Galley's contract must change (from the second Opus review, §6)

| # | Contract | Conflict | 0.5 rule the contract must follow |
| --- | --- | --- | --- |
| 1 | §0.1, R-A3: delay "1 h – 30 d, never 0" | 0.5 allows 0 only without a home | Keep "never 0" as Galley's reference default, but say that 0.5 accounts without a home have no delay (§8.4) and that the reference setup appoints a home first (§18) |
| 2 | §8.3: only `control` additions delayed; approve-only immediate; "any existing controller" cancels | 0.5 delays every signature by a recovery-added key, and only a pre-existing, not recovery-added `control` key cancels; attempt 2 needs a counter-recovery | §8.4 delay, cancel and attempt 2 |
| 3 | §2 step 6: home allows 300 s ahead; no primary ordering, receipts or notices | 0.5: 60 s ahead; ±300 s for recovery and cancel entries; primary ordering (421); per-home receipts; pending objects served until settled (notice delivery is not part of 0.5, §17.5) | §13.1, §13.5, §14 |
| 4 | §3.2–§3.3: a diverging home "stops counting" | 0.5 classifies the conflict (§8.6): equivocation evidence; recovery at a non-primary home; a vouched fork (`refused:fork` until `resolve`); or no-home priority | §8.6, and handle `resolve` |
| 5 | §4.6: accepts bare `https://<rp>` and `origins` for calls | 0.5 accepts only configured call-ceremony origins | §12.3 step 5 |
| 6 | §4.4 consent omits `additions` | Possession proofs make every non-carried controller consenting; carried-over Swift keys are exempt and must be treated as consented by the verified succession | §8.4 possession |
| 7 | §4.5 "until 0.5 has R-A2" | R-A2 is in 0.5; a staging-made key needs its own `rp` and is `sign` | §3.2, §6.1, §17.3 |
| 8 | §6.1 agent grants fixed to the single rule | Companies with `memberRule` `control` need the control rule | §8.4 |
| 9 | §7.3 bind quorum counts keys; §0.1 company default omits `countBy`, `memberRule` | 0.5 counts holders under `countBy: holders` | §6.2, §18 |
| 10 | §7.5 bind moves on a verified succession alone | 0.5 requires the `migration` entry too | §15.4 |
| 11 | §11.2: no freezing entry; no possession for non-carried keys; root library signed by root only; no Two Keys recover signers; no `migration`; the passkey role swap without recovery consent | All required by 0.5 | §15.1 rules 4–6, §15.3, §16.2 |
| 12 | §13.2 still lists R-A1–R-A11 as missing | All are in 0.5 except R-A9 (refused); R4 refused | Update the citations |
| 13 | `reference/verifier.ts`: `decodeEntries(list, max = 256)` and a 1 MiB history limit | 0.5's portability floor is 65,536 entries and 256 MiB | §2.4 |

Revision 4 adds these for the contract:

| # | Contract | 0.5 revision 4 |
| --- | --- | --- |
| 14 | §8.2, §8.3 anti-weakening and delay | Replace with the pending-transition rules (§8.4 table, §8.7): delay from the latest `headQuorum` receipts, veto by any non-signing control or recover key with as many keys as signed, escalation, full set immediate. The contract's "never 0" is the 0.5 rule for every account with a home; its "approve-only additions take effect at once" matches the immediate class |
| 15 | §11.2 step order | Genesis, home, receipts of the genesis, veto window, then F, drain, `migration`. Handover by the current root and recovery kit (root library) or the control quorum (keyring library); no original identities |
| 16 | Its own homes | Must receipt transitions and vetoes, append `activate` and `vetoed` first, and serve `transitions/` |
| 17 | Agent approvals | Grants with `services` remain immediate under the single rule; homes and `import` grants are pending |

Revision 5 adds:

| # | Contract | 0.5 revision 5 |
| --- | --- | --- |
| 18 | Approval card and sign-in for a person whose devices are gone | A `recover`-only key may call `colophon.history.read`; Galley's home must accept it |
| 19 | Galley's home | Store only `ok` objects; enforce the rate limits; store `activate` only for transitions it receipted or saw a delay earlier; push notices to registered devices (revision 18: notice delivery is deferred to 0.6, spec §17.5); serve `transitions/` |
| 20 | Using a newly added controller | Wait for finality (every current home's head covers its activation) before accepting its calls |
| 21 | §11.2 | Handover by the current root alone (root library); the successor's homes receipt the genesis within 300 s of their own appointment; vetoes become `vetoed` entries in the successor |
| 22 | Reference deployment | Two homes for people (different operators); the identity service may be one of them |

Revision 6 adds:

| # | Contract | 0.5 revision 6 |
| --- | --- | --- |
| 23 | Galley's home | Forward every transition, veto and receipt to the other homes; sign at most one receipt per object; append recording entries with exactly the chosen receipts (`vetoed` carries `transitionReceipts`); store an `activate` it didn't receipt only if it saw the transition within 300 s of its `issued`; refuse entries over `policy.rate`; never store an `activate` after holding a valid veto |
| 24 | Countdowns in the approval card | Due = transition `issued` + 300 s + delay; veto deadline = `issued` + delay |
| 25 | Using a newly added controller or home | Count it for nothing (no signatures, no receipts, no heads, no calls) until its activation is final against the homes current before it |
| 26 | Policy parsing | `policy.rate` is a required field |
| 27 | §11.2 and the Taupe/Marginalia upgrade | Roles carry over exactly; the reference roles are an offered pending transition, never applied by the tool. Succession window from the first entry with `headQuorum` homes; vetoes become `successionVetoed` entries; any key current within the delay before the genesis may veto |
| 28 | Phone-only people | Offer one security key with `control` + `recover` |

Revision 7 adds:

| # | Contract | 0.5 revision 7 |
| --- | --- | --- |
| 29 | Galley's home | Append `final` once it holds every witness head (forward heads to the other homes); store and serve a late transition even when refusing its `activate`; refuse immediate entries and full sets more than 300 s behind its clock; serve `GET/POST {base}/pending` (§14) with cursors; persist its first-seen and serving facts per object |
| 30 | Treating a key, home or member as added | Only after a `final` entry (or a later full set), never from heads the client happened to see |
| 31 | Removal of a stolen key | One recovery key starts it; no vault change; rotate the vault with a `vault` entry from the first device holding the seed; self-slots for the others |
| 32 | Notices | (Revision 18: delivery and the two routes are deferred to 0.6, spec §17.5.) Two delivery routes at setup; show missed activations at next use; submit transitions and vetoes to every home |
| 33 | Replay store | Retain 7,260 s, inclusive |

Revision 8 adds:

| # | Contract | 0.5 revision 8 |
| --- | --- | --- |
| 34 | Recovery screens | Both security keys (two units) install a new control key at once; one proposes it, completing after the delay unless vetoed |
| 35 | Galley's home | Admission caps 2 per unit, refuse when full with the named results; refuse a transition that revokes a home and adds anything |
| 36 | Verifier | Never choose a branch by what it saw first; `refused:fork` with no head evidence |
| 37 | Galley's home and verifier | A revoked home stays current until its revocation is final |

Two further points the contract needs:

- **Accounts as controllers** (contract 0.1, 1.4, 7.1) aren't in 0.5 (§C). A company's controllers
  are its people's keys, with `holder` and `countBy: holders`.
- **A home is whatever the owner chooses.** The contract's reference home is LUFF's identity
  service; 0.5 assumes none. The reference setup must appoint one before any recovery key is
  added (§18).

## C. Deliberately left for later

| Item | Why not in 0.5 |
| --- | --- |
| Accounts as controllers, cross-account signatures | A signature by "account C" is only as current as the verifier's view of C. Closing that (Galley Q47) needs an admission witness whose trust claim is undecided. One key may control many accounts instead. |
| Guarded state (authorities, claims, spending limits) | The retry semantics are unsettled (W0 closure), and Galley's kernel is today's authority. |
| Modules as WASM, releases, attestations, layers | No deterministic metering profile exists (Q49; colophon#2). |
| Session-authored records, epoch hand-off to sessions | Sessions act through calls; services write records under their own member keys. |
| `requires` and custody or presence evidence | No attestation format; a term nobody can check is worse than none. `custody` is display only. |
| Signed history checkpoints | See R4. |
| Witnesses beyond `headQuorum`; pairwise IDs | See §13.3 and R-A9. |
| Pre-rotation | Recovery covers a stolen key; passkeys can't be generated ahead of their ceremony. |
| Proposing without reading (Q46) | Needs an inbox key per namespace. |
| A strict online write budget | Needs guarded state. |
| Requiring a combined slot for web-reachable passkeys (Codex 3) | Offered as a setting (§7.2), not required. The owner's default is that one key opens the data. |

## D. Deferred and open items found in the repositories

| Item | Where | 0.5 |
| --- | --- | --- |
| "Recovery rotation, stewards and delegated sub-grants are deferred" | 0.3 §4 | Rotation: 0.4. Stewards: thresholds and holders. Sub-grants: links. |
| One immutable grant per identity | 0.3 §4 | `renew` extends; scope changes need a new key. |
| No read here and write there | 0.3 §6 | Per-entry access. |
| A strict budget needs a sequencer | 0.3 §5 | Left (§C). |
| Custody and presence as signed fields | 0.4 §11 | Left; `custody` is display. |
| D-F2-1 cold replay | `docs/performance.md` | Incremental verification (§13.3); not re-measured. |
| PRF from registration output | 0.4 §10 | Unchanged rule. |
| Keep sets grow | Engine stage 2 notes (internal) | Author chains with up to 16 heads. |
| No global freshness or anti-rollback | Engine stage 2 notes (internal); 0.3 §7.1 | Heads, high-water marks, primary home, quorum; local-cache rollback by an attacker who controls local storage is out of scope. |
| Relocation, recovery and leave protocols | Blobs notes (internal) | Homes, succession, migration entry. |
| Android packaging, blob GC and other host gaps | [`docs/known-issues.md`](../docs/known-issues.md) | Host work; unchanged. |
| Domain open questions | `docs/domains/*.md` | Not formats; unchanged. |
| W1 findings (22 rows) | W1 slice 1 findings (internal) | §E. |
| Galley draft §15 items 1–9; Q46–Q50 | Galley | Q46 settled (propose includes read); Q48 settled (author chains); the rest left with their features. |
| W0 retry contradictions | Galley | For calls, §12.4; the guarded half is left with guarded state. |
| Draft-1 vectors under `conformance/0.5/speaks-for` and `terms` | colophon `main` | Contradict 0.5 (L1). Moving them means changing the test that reads them, so it is implementation step 0, before freeze. |
| Swift "Two Keys" lowering rule | `ColophonAuthority` | Adopted, generalized as the recovery-set rule. |

## E. The W1 findings, settled

| Finding | 0.5 |
| --- | --- |
| Link embedding | Base64 of the canonical envelope (§2.2); links travel in the call. |
| Canonical base64 | Refused otherwise (§2.2). |
| Unknown terms vs order | Pipeline (§1). |
| Fetching | The host's; the core returns `unavailable`. |
| Two expiries | Members `terms.expires`; links their own `expires`. |
| Error codes | §19. |
| Parent lifetime, depth | `refused:expired`, `refused:notNarrower`. |
| Session on first link; `unguarded` | First link only; no `unguarded` success. |
| `asOf` vs latest | Evaluated at S, the highest seq the heads cover, with held removals applied (§12.3). |
| Audience, replay, window codes | Separate reasons. |
| `body` digest | `args` in plaintext. |
| Nonce cache | Shared replay store, 7,200 s, keyed with the acting key (§12.4). |
| Name bounds | §10.1. |
| Duplicates, empty arrays | Distinct everywhere; omit instead of empty. |
| `requires`/`uv` | Removed. |
| Absent bounds | Unbounded in member terms. |
| Condition inclusion | Exact canonical equality. |
| `guard:` and `colophon.sign` purposes | Gone with guarded state and modules. |
| Paths, empty logic, numbers, predicate counting | As W1 read them (§10.4). |

## F. Design forks decided

The decisions in force at revision 6. Superseded forks (cancel, attempt 2, provisional keys,
"what a delay blocks", full recovery, the no-home digest tie-break) are in §G.1–§G.7 as history.

| Fork | Chosen | Rejected, and why |
| --- | --- | --- |
| 0.4 → 0.5 | In place | Clean copy: loses members and IDs for nothing. |
| Swift → 0.5 | Clean copy with a frozen predecessor, a verified hand-over and a migration entry; roles carried over exactly | Teaching every verifier to read Swift content forever; guessing the owner's intended roles. |
| Succession anchor | The predecessor's single final entry, at `head.seq + 1` | The final entry at `head`: a cycle with the genesis digest. |
| Recovery | One mechanism: any change that isn't immediate is a pending transition, due at `issued` + 300 s + delay, vetoable until 300 s before that by as many non-signing units, with escalation | Special recovery entries, cancels and attempts (revisions 2–3); `max(2, threshold)` recovery signers, which overrides the owner's one-key default. |
| Immediate class | Member grants, approve and sign additions (four per entry), relabels and self-tightening, bounded by a rate limit every verifier checks and charged to the planting key | Everything pending: a new browser couldn't sign in with one approval; a rate limit enforced only by the primary, which a thief could use to block revocations. |
| Suspension | An explicit entry by a signer of a valid pending removal, ending computably | Automatic suspension: one recovery key could cut off every owner key for the delay. |
| Time witness | Receipts from `headQuorum` homes within 300 s of `issued`; the due time doesn't depend on which receipts a home holds | Due time from the receipts held (homes disagree); `issued` alone (backdatable). |
| Finality | A `final` entry with a head from every home current before the activation, in order; a full set needs the remaining ones; final activations are never displaced | Heads a verifier happened to see (revision 6): a later verifier can't establish it after a home rotation. Homes after the activation: a thief who revokes the honest home finalizes with the hostile one alone. |
| Rollback | Removes the provisional activation and its suffix; nothing it added has signed | Re-verifying the suffix at new positions: signed entries can't move. |
| Gone or hostile home | An ordinary transition revokes it; its `final` needs no head from it, but a veto receipted only by it still stands | A full set (revision 6): at the company reference that is every founder's recovery keys. |
| Removing a slotted key | No vault change; the vault retires and one seed holder rotates it; others add self-slots when next present | A new vault in the removal (revision 6): needs every remaining `prf` authenticator, so one recovery key can't start it. |
| Vault rotation contents | `previousVault`, a determined `activate`, then a `rekey` | Resealing every epoch inside a signed `activate`: overflows 1 MiB in long-lived accounts and needs one device. |
| Fork resolution | `resolve` under the pre-fork keyring | First-seen wins: diverges across verifiers. |
| PRF exposure | Stated, with deployment rules and combined slots as a setting | A mandatory combined slot or an origin allowlist the account can't enforce. |
| Freshness | Primary home plus `headQuorum`, stated limits | A pinned witness or signed checkpoint: a new trust root. |
| Pairing | Commit-then-reveal SAS, or QR | A PAKE: no allowlisted implementation, same bound per attempt. |
| Epoch and slot labels | Unchanged `/3` and `/4` labels | New labels: no gain, double code. |
| No home | Allowed, with a MUST warning: no delay, no veto, no theft safety | Mandatory homes: would override the owner's choice. |
| Holders | Labels attested by the controllers; counting units everywhere | A bound person identity: a second account system. |
| History bound | Portability floor; services answer `unavailable` beyond their limits | A signed checkpoint (R4). |
| Swift DER | §4.3 step 5 exactly (CryptoKit on macOS 27 accepts the same set); duplicate `clientData` refused | A lenient form nobody needs. |
| Root library hand-over | The root alone; the veto window protects the owner | Root and kit together: friction without stopping either thief. |

## G. Changes after review

Each row records how a review was answered in the revision named. Later revisions may change the
answer: revision 18 moved notice delivery and the two-route rule to 0.6 and made one home the
reference (§A.14), so rows that cite notices, routes or two and three homes are historical.

### G.1 Codex (Daybreak Blue)

| Finding | Settled in | How |
| --- | --- | --- |
| 1 Lower-threshold add | §6.1, §8.4 | Provisional additions (approve only, `until`, no slot); a control-rule entry confirms. §6.1 states plainly what one approve key can do. |
| 2 One recovery key gives full control | §8.4, §13.5, §18 | Rejected as specified (§F). Delay, receipt, cancel and recovery-set rule instead. |
| 3 PRF via a compromised origin | §3.2, §7.2 | Stated normatively, with the `rp` deployment rule and combined slots as a setting. The mandatory form was rejected (§F). |
| 4 Pairing brute force | §7.3 | Commit-then-reveal with both nonces; one attempt per commitment; QR alternative. |
| 5 Home freezes authority | §13.1, §13.3 | Primary replacement under the control rule, quorum, stale heads never used, and the limit at quorum 1 stated. A checkpoint was rejected (§F). |
| 6 Swift root hijack | §15.1 rule 5 | A root library needs the recovery identity in `handover`. |
| 7 Author forks | §9.5, §11.2 | Up to 16 heads; a missing intermediate is held; one writer per key; several maximal heads stop writing. |
| 8 Migration completeness | §15.3, §15.4, §16.3, §17.2 | `migration` entry, required for principal moves; the Swift verifier is a pure function in every binding. |
| 9 Recovery weakening | §8.4 | Recovery-set rule. |
| 10 Deployment-bound audience | §10.1 | Each deployment MUST have its own canonical audience; the text no longer overstates it. |
| 11 Proof cap vs no checkpoint | §2.4, §13.3, §B.1 R4 | No total cap; complete verification for first contact; incremental verification from persisted state. |
| Low: vault HPKE underspecified | §17.2 | Envelope, `info`, AAD and bounds specified. |
| Low: operation header bound | §2.4 | 16 MiB. |
| Low: protocol markers | §1, §12.3 | An unknown marker is `malformed`. |
| Low: vectors insufficient | §21, candidate README | 215 new files; the rest is implementation step V1, and freeze waits for it. |

### G.2 Independent attack review

| Finding | Settled in | How |
| --- | --- | --- |
| H1 Succession | §15.1–§15.4, §16.2, §16.3 | Final entry, uniqueness and fork refusal, recovery quorum when lowering. Deviation: the anchor is at `head.seq + 1` (§F). |
| H2 Anti-weakening | §8.1, §8.4, §13.1, §13.5, §18 | Monotonic `issued`, recovery-set rule, `recoveryDelay`, receipts, cancel. Deviations in §F. |
| H3 Forks across homes | §8.6, §13.1, §13.3 | Primary home; `refused:fork` on both branches; `resolve`. |
| H4 Origins | §3.1, §3.2, §4.3, §7.2, §12.3, §18 | All four rules adopted; the staging origin removed from the example. |
| H5 Pairing | §7.3, §7.4, §9.1 | As required, with the nonces also in the transfer label. |
| H6 Companies | §6.1, §6.2, §6.4, §18 | `holder`, `countBy`, reference company setup and warnings. |
| M1 Approve power | §6.1, §6.3, §8.3, §8.4, §9.4, §17.5 | Stated; `memberRule`; homes need the control rule; `renew` only extends; notices MUST; never-slotted removal without rotation. |
| M2 Swift path losses | §15.3, §16.2, §16.3 | Freeze; slots for every slotted controller or stop; role, custody, operator and caveat mapping or stop; normative verifier. |
| M3 Replay | §12.3, §12.4, §13.4, §14 | Shared and atomic, 7,200 s, keyed with the acting key; recover-only can't call; `colophon.home.*` signers defined. Read-purpose replays return nothing. Every identical replay is `refused:replay`, not `refused:conflict`, to match the contract. |
| M4 Evaluation point | §12.3 step 4–5, §17.5 | Evaluated at S, with held removals applied; publish to every home. |
| M5 Revocation walk | §9.5, §11.5 | As required. |
| M6 Proposals | §11.6 | Clock rule; never final. |
| M7 0.3 incorporation | §11.8, §13.4, §14 | Exact section list; relay paths follow §13.4. |
| M8 Re-adding | §3.3, §8.3 | Allowed with new slots; vector. |
| L1 Draft-1 vectors | §D, implementation step 0 | Before freeze. |
| L2 Replay key, rate limit | §12.4 | Done. |
| L3 Flags, bytes after 37 | §4.3 | Done. |
| L4 Cross-account key reuse | §3.3 | SHOULD. |
| L5 Quorum above homes | §6.3 | `malformed`; no homes means calls are `unavailable`; hosts warn. |
| L6 History size | §2.4 | No cap; at least 1,048,576 entries supported. |
| L7 Dates, fractions, call protocol | §2.2, §12.3 | Done. |
| L8 HPKE oracle | §17.2 | Host only, registered prefix. |
| "What held" | — | Unchanged. |
| Vectors required before final | §21, candidate README | Engine-free ones produced; the rest named in §21 and made implementation step V1. |

### G.3 The eleven places two teams would have to guess

| Guess | Closed by |
| --- | --- |
| Fork handling and moving the high-water mark | §8.6, §13.3 |
| Succession freshness and uniqueness | §15.1 rules 1–3 |
| The revocation walk and what `kept` may contain | §9.5 |
| Controller re-add | §3.3 rule 3, §8.3 |
| Which seq calls are evaluated at | §12.3 steps 4–5 |
| Who may sign `colophon.home.*` | §14 |
| How relay and home share `{base}`, and history privacy | §13.4, §14 (`GET {base}` carries `home`) |
| Which 0.3 sections are normative | §11.8 table |
| Controller-call purposes | §12.3 step 7: the verifier configures them; recover-only never |
| Replay-store sharing | §12.4 |
| The Swift predecessor verifier outside Swift | §16.3, §17.2 |

### G.4 Second Opus review (of 9e90470)

| Finding | Settled in | How |
| --- | --- | --- |
| R1 no home, no delay | §6.4, §8.4, §18 | Stated; MUST warning; reference setup appoints a home before any recovery key |
| R2 calls by delayed or provisional keys | §12.3 step 5 | `refused:revoked`; vectors `call-by-delayed`, `call-by-provisional-after-until` |
| R3 primary home blocks recovery | §8.4 full recovery, §8.6 rule 2, §13.1, §6.3 | Any home stores and receipts recovery and cancel entries; home and primary changes are recovery-set triggers; the way out when homes are gone; the unrecoverable case stated |
| R4 receipts and cancels | §8.4, §13.1, §13.5 | Latest of `headQuorum` receipts; cancels under the ±300 s clock rule; attempt 2 and counter-recovery; delay protects authority, not data; security keys `recover` only |
| R5 removed keys fork forever | §8.6 rules 1 and 4 | Equivocation evidence; vector `removed-key-equivocation` |
| R6 `rotateRecovery` defeats rule 5 | §15.1 rule 5 | Genesis root and recovery identities also sign after any rotation; vectors `swift-rotate-recovery-*` |
| R7 Swift recovery addition signs F | §15.1 rule 6, §16.2, §16.3 | Successor activation before verified; refusal; home before F; vector `swift-recovery-added-freeze` |
| R8 entries after F | §15.1, §15.2 | `malformed` evidence; persistence; fresh-verifier rule |
| M-a missing triggers | §6.3, §8.4 | Policy classification table; every recover-key field |
| M-b recover-set swap | §15.1 rule 4 | Swap needs recovery consent; vectors `swift-webauthn-role-swap-*` |
| M-c data between snapshot and F | §15.3, §15.4 | Preflight, F, drain window, `migration.drain`, left-behind records shown |
| M-d no way back | §15.2, §16.2 | Stated irreversible |
| M-e where the predecessor is published | §15.1, §14 | Predecessor homes; successor homes for Swift at `{base}/predecessor/` |
| M-f strict DER | §16.3, §15.3, §21 | CryptoKit-observed acceptance; preflight; Swift WebAuthn vectors; dry run in §21 |
| M-g equality and malleability | §2.2, §8.6, §11.8, §14 | Body-byte equality; 0.3 §7.1 and §8.2 substitutions; vector `malleated-envelope` |
| M-h `memberRule: control` gaps | §8.4 | `endSessions` and `rekey` follow it |
| M-i provisional repeats, `until` | §6.1 | One at a time; never extended; confirmation by control rule; slots only after confirmation |
| M-j §11.8 gaps | §11.8, §9.5 | Paragraphs named by their opening words; layout 2 from genesis; `duplicateID`; kept invalid payloads; uncaveated; reducer inputs; batch acknowledgement; envelope bytes |
| M-k unbounded history | §2.4 | Portability floor; documented service limits; `unavailable` beyond them; owner warning |
| M-l receipt timing and paths | §13.5 | `received` ≥ `issued`; one file per home |
| Low: raw high-S | §4.2 | Restated |
| Low: links 1–8 vs depth | §12.2 | 1–4 |
| Low: redundant delayed exception | §12.3 step 5 | Replaced by a held recovery entry changing nothing |
| Low: QR `nA` | §7.3 | H still sends `nA` |
| Low: sign-only host rule | §17.3 | Host MUST |
| Low: native beta builds | §3.2 | MUST NOT share the production `rp` |
| Low: `handover` origins for carried-over keys | §15.1 | The genesis descriptor's |
| Low: new `agreement` for carried-over keys | §8.4 possession | Stated harmless |
| Low: `migration.view` | §15.4 | Defined |
| Low: L1 draft-1 vectors | Plan step V1 | Before freeze |
| §5 vectors without an engine | candidate README | Max-threshold rule, every trigger, receipts, calls by delayed and provisional keys, removed-key conflict, malleated envelope, Swift WebAuthn predecessors, `rotateRecovery`: all now exist. Still missing: future `issued` held, cancel by a recovery-added key, possession from a non-authority origin, two `resolve`s, quorum-2 stale call, `/5` predecessor (step V1) |
| §5 freeze condition | §21 | Dry run, security review and Galley alignment added; differential Swift corpus added |
| §6 Galley contract | §B.4 | Thirteen items listed for the contract |

### G.5 Second Codex review (of 9e90470)

| Finding | Settled in | How |
| --- | --- | --- |
| H1 delay timing and liveness | §8.4, §13.1, §13.5 | No-home delay stated as none (not backdatable, simply absent); receipts by `headQuorum` homes, latest counts; every home receipts recovery; full recovery when homes are gone. The two-homes-mandatory form was rejected (§F) |
| H2 narrow key freezes account | §8.6 | Evidence vs vouched fork vs no-home priority; no narrow key can freeze |
| H3 succession uniqueness | §15.1 | Named publication places; persistence; stated limit at quorum 1. Multi-home finality proof rejected (§F) |
| M1 indefinite cancel | §8.4 attempt 2 | Solo cancel works once; attempt 2 needs a counter-recovery |
| M2 missing policy triggers | §6.3 | Classification of every field: `primaryHome`, homes, `headQuorum`, raising `headMaxAge` and more |
| M3 provisional authority | §6.1 | Sponsors, one at a time, calls and services-only grants only |
| M4 holders | §6.1 | Who may set them, the key's co-signature, the honest statement |
| M5 at-most-once effects | §12.4 | CAS reservation with `pending` and `completed`; purpose in the key |
| M6 attacker-selected work | §2.4 | Documented limits, `unavailable` beyond them, floor every service supports |
| M7 legacy behaviour | §16.1, §16.3, §21 | 0.4-keys §2–§7 incorporated for the `/4` prefix; CryptoKit-observed acceptance; differential corpus in §21 |
| Low: PRF invariant | §3.2 | Stated as a security invariant |
| Low: no generic call purpose | §12.3 step 7 | Stated |
| Low: pairing encoding, one reveal, rate limit | §7.3 | Stated |
| Low: held recovery doesn't mutate state | §8.4, §12.3 | Stated |
| Low: migration is an assertion | §15.4 | Stated |
| Low: conformance self-consistency only | §21, README | Agreed; freeze waits for step V1 and two implementations |

### G.6 Places two teams would still guess (second Opus review, §4), closed

| Guess | Closed by |
| --- | --- |
| Equality of entries, records, heads | §2.2 |
| Initial layout of a `/5` account | §11.8 (layout 2 from genesis, no entry) |
| Where a Swift predecessor's history is fetched | §15.1, §14 |
| Entries after F; `resolve` after `successor` | §15.1, §15.2 (`malformed` evidence; no resolve) |
| Extending `until` | §6.1 (never) |
| Receipt paths for several homes | §13.5 |
| QR path's `nA` | §7.3 |
| Whose `authorityOrigins` govern carried-over keys | §15.1 (the genesis descriptor's) |
| "Canonical view" in `migration` | §15.4 |
| 0.3 "Fold order paragraphs" range, "uncaveated" | §11.8 |
| Kept record with `invalidPayload` | §9.5, §11.8 |
| What a service may do with a huge history | §2.4 |

### G.7 Third reviews (of 365f52b)

The architect adopted Codex3's pending-transition design. Revision 4 implements it and removes
the machinery it makes redundant.

| Finding | Settled in | How |
| --- | --- | --- |
| Codex3 H1 recovery starved by primary collisions | §8.6 rule 1, §8.7, §13.1 | Transitions are outside the sequence; every home receipts them; `activate` is ordered before ordinary entries; absolute bound of 7 days after due |
| Codex3 H2 control plus recovery key capture | §8.7 table | Every reducing change is pending and vetoable; vetoes need as many keys as signed; the owner with more keys wins (vector `row-thief-control-and-recovery`) |
| Codex3 H3 digest tie-break | §8.6 rule 3 | No digest ordering; without homes a conflict is a fork until a full-set `resolve` |
| Codex3 M4 full recovery vs approve-only rule | §8.7 full set | The separate rule is gone; a full-set transition is still bound by its change's rule (recovery adds only `approve` when `recoverThreshold` < `threshold`, a setting the owner chose) |
| Codex3 M5 provisional grants | §6.1 | Provisional controllers are removed. Approve-only keys are added immediately by `addThreshold` signers and grant like any `approve` key |
| Codex3 M6 succession activation | §15.1 | Successor homes receipt the genesis digest (§13.5 validity rule extended); veto object and window defined; F only after |
| Codex3 M7 replay states | §12.4 | `pending` → `completed(result, effect)` or `completed(result, none)`; every refusal completes; crash recovery by the idempotency record |
| Codex3 M8 loosening authentication | §8.4 table | Every loosening of any controller is pending (vetoable); recovery keys also need consent |
| Codex3 M9 CPU floor | §2.4 | 262,144 signature verifications; no time limit that refuses such a history |
| Codex3 lows | §8.7 table, §15.1, README | Lost recovery key needs consent (row 1); the Swift post-final vector fixed; iOS and visionOS stated unverified |
| Opus3 H1 raising `threshold` | §8.4 | Raising `threshold` is pending with recovery-set consent; vector `t-raise-threshold-no-consent` |
| Opus3 H2 filling the keyring | §6.2 | Immediate entries stop at 56; vectors `i-headroom-56`, `i-headroom-57` |
| Opus3 H3 stranded slots | §8.3 | Vault changes are pending; the new slot set must name every slotted controller; changing the vault while a recover key has a slot needs recovery consent |
| Opus3 rule 5 unmeetable | §15.1 | Replaced: current root and recovery kit (as the app holds them after `protect()`, `recover()`, `rotateRecovery()`), plus the veto window; vector `swift-rotate-recovery` now verified |
| Opus3 two inverted vectors | candidate | `call-by-provisional` and `call-by-delayed` are gone with their rules; replaced by `call-by-pending-addition` (refused) and `call-by-pending-removal` (ok) |
| Opus3 DER probe on `s` | §16.3, README | Extended to `r`, `s` and high `s`; the unpadded form is refused, not accepted; revision 3's claim corrected |

**Kept from the old machinery, and why:**

- **Receipts, latest of `headQuorum`.** That is how the delay gets a time nobody backdates.
- **The recovery-set consent list.** A veto needs someone awake. Consent stops a thief with one
  control key from even proposing to touch recovery while the owner is away.
- **The recovery rule's approve-only limit when `recoverThreshold` < `threshold`.** It is the
  owner's own setting, and a threshold raise can no longer be forced on them.
- **The fork rule for homes that vouch for both branches.** Transitions can't create such forks,
  but ordinary immediate entries can when homes misbehave.
- **`resolve`**, now as a transition.

**Rejected:**

- **Codex3's "require two recovery controllers without a home"**: rejected again. The owner's
  one-key default stands, and the spec says plainly that an account without a home has no theft
  safety.
- **Making `approve`-only additions pending:** rejected. The architect classed them immediate. A
  company that wants otherwise sets `addThreshold` to `threshold` and `memberRule` to `control`.

### G.8 Fourth reviews (of 4032d44)

| Finding | Settled in |
| --- | --- |
| Opus4 H1 anchor decides rule, delay, homes | §8.7 "Evaluation point" |
| Opus4 H2 tightening another key | §8.4 `keyring` row and pending table |
| Opus4 H3 slot added under a removal | §8.3 "A vault change" |
| Opus4 H4 history bloat | §13.1 rate; §8.2 one epoch per namespace |
| Opus4 H5 recover keys can't read | §12.3 step 5; §13.4 |
| Opus4 H6 racing `activate` | §8.7 "Activation" (determined bytes); §8.6 rule 1 |
| Opus4 H7 receipts and signer set in envelopes | §8.7 `signers`, due time |
| Opus4 H8 `activate` erasing covered entries | §8.6 rule 1 |
| Opus4 H9 full set | §8.7 "Full set"; §H rows |
| Opus4 H10 Swift receipts malformed | §13.5; vectors regenerated |
| Opus4 M1 suspension | §8.7 "Suspension"; §12.3 |
| Opus4 M2 backdating home at quorum 1 | §13.1 (store `activate` only if receipted or seen a delay earlier); §18; §G.7's claim "nobody backdates" corrected: at quorum 1 a hostile home can backdate |
| Opus4 M3 one home down | §18 (two homes); §6.4 |
| Opus4 M4 transitions and vetoes as authority signatures | §4.3; §8.7 |
| Opus4 M5 notices | §17.5; §21 item 7 |
| Opus4 M6 succession vetoers | §15.1 |
| Opus4 M7 `layout`, `migration`, unknown kinds | §8.4; §13.1 stores only `ok` |
| Opus4 M8 equal sides | §8.7 "Escalation"; §H |
| Opus4 M9 headroom wording, slots | §6.2 |
| Opus4 M10 replay reservation | §12.4 |
| Opus4 M11 members of a removed key | §17.5 |
| Opus4 lows | 7-day bound by home clock (§13.1); relabel display (§6.1); full-set rationale (§8.7); root-only hand-over (§15.1); premature freeze (§15.1, §16.2); `until` gone from the plan; floor and background verification (§2.4); approve key with its slot in one entry (§8.4); 300 s at quorum 2 (spec §17.5 "Quorum 2", added in revision 6) |
| Opus4 §E 17 guesses | evaluation state; re-checks; due-time receipts; signer set; ordering; rule-1 condition; full set; delta semantics; slot rebasing; "who can't propose" (removed: a removed signer voids at activation); mutual removal tie (equal due time to the second voids both, via §8.6 rule 1 ordering then void); 7-day bound; veto signer currency (state before the `vetoed` entry); v(u) after re-add (kept); headroom; Swift veto recording; losing-branch anchor (void). All in §8.6–§8.7, §6.2, §15.1 |
| Opus4 cuts | Who-wins table moved here (§H); probe narrative cut; §17.2, §15.3, §15.4, §16.2 shortened. The spec is 1,724 lines (from 1,771). `countBy: holders` kept: the owner's company case needs it, and counting units make it uniform |
| Codex4 High 1 immediate takeover | §8.4. Approve and sign additions and member grants stay immediate (the architect's earlier decision); one key's worst use of each is tabulated with its bound |
| Codex4 High 2 composite transitions | §8.7 `change` |
| Codex4 High 3 veto vs accepted activation | §8.7 "Finality" and veto quorum: a veto needs `headQuorum` receipts; finality needs every home. The two certificates intersect |
| Codex4 High 4 escalation reset | §8.7 "Escalation" |
| Codex4 High 5 four-key table | §H uses the real reference; 1+1 against 1+1 is a stall, stated; hostile sole home plus one recovery key is a loss, stated |
| Codex4 Mediums | counting units (§6.1); conditional bounds (§H); succession attempts (§15.1); external-object limits and the all-signature floor (§2.4, §8.7); replay `abandoned` (§12.4) |
| Codex4 low: auto-suspension | Rejected as automatic. Suspension is an explicit entry by a signer of a pending removal, and costs one veto if abused |

### G.9 Fifth reviews (of a1decc6) and the engine builder's notes

| Finding | Settled in |
| --- | --- |
| Opus5 H1 replayable `activate`/`vetoed`; uncheckable timeliness | §8.7 "Recording entries" (once only, `transitionReceipts`, 7-day bound against the due time), v(u) over distinct transitions |
| Opus5 H2 final not final | §8.7 "Finality": never displaced, evidence against the intersecting home, provisional additions count for nothing, rollback removes the suffix. **Changed:** finality uses the homes current *before* the activation (Codex5's snapshot), not after: with the "after" set, a thief holding M and K1 at quorum 1 revokes the honest home, which holds the owner's valid veto, and the hostile home alone makes the activation final. A full set, which can't be vetoed, uses the homes after it. **Liveness corrected:** with one of two homes gone for good, removals still take effect at D + 300 s; additions need one full-set transition revoking the gone home (both security keys at the reference), final as soon as the remaining home covers it. For that, the recovery rule may now change homes (§8.4) |
| Opus5 H3 due time depends on receipts held | §8.7 "Receipts and due time" (`issued` + 300 s + delay; forwarding; receipt choice by lowest home ID); §8.6 rule 1 (same-transition recordings; signed entries go back to their signers). **Added:** the veto deadline is 300 s before the due time, so homes can exchange veto receipts before anyone appends |
| Opus5 H4 suspension | §8.7 "Suspension"; §12.3 step 5; §13.4; homes don't receipt a void transition |
| Opus5 H5 rate limit | §6.3 `rate`, §13.1 "Rate", §8.4 four per addition. `suspend` counts toward the signer limit only (not exempt), so it can't be used to flood |
| Opus5 M1 `keep` | §8.7 delta semantics; vector `t-keep-removes-unknown-key` |
| Opus5 M2 storage after D | §13.1 "Transitions"; row 13 restated |
| Opus5 M3 vault-change `activate` | §8.3: `previousVault` moved into the transition and the `activate` made determined, which also closes Codex5 High 3; epochs come from a `rekey` the seed holder appends |
| Opus5 M4 schemas, sizes | §8.2, §2.4. The reviewer's 917,504-byte transition body doesn't fit once base64-embedded (×4/3), so the envelopes are bounded instead: transition 655,360, veto 98,304, receipt 2,048 |
| Opus5 M5 succession | §15.1 steps 2–5; "Competing attempts"; §16.3 |
| Opus5 M6 composite | §8.7 "Composite rule" |
| Opus5 M7 table | §H rows 4, 5, 9, 10, 12, 13 corrected; rows 17–21 added; vectors fixed (rows 2, 9, 10 change the vault; row 13 uses the determined bytes; `t-suspend` family cites a valid transition; `t-anchor-before-first-home` discriminates; `t-activate-identical-bytes` has both byte sets) |
| Opus5 M8 never-due `activate` | §8.5 step 3 |
| Opus5 lows | §15.4 JSON; §F rewritten; plan steps 2, 8, 9; §17.5 "Quorum 2"; removal follow-up lists planted controllers; slot rebuilding (§8.3); full set carries no receipts (§8.7); rate as a policy field |
| Opus5 Q3 reference | §18 split into new accounts and upgrades; the host paragraph; phone-only offer; §16.2 roles carried over |
| Opus5 Q6 disclosure before the window | §15.3 one sentence |
| Opus5 Q8 engine-free statements | 33 new or rewritten vectors (README) |
| Opus5 Q9 cuts | Guide: §8.4 worst-use column, §6.4 wording, §3.2 explanation, §17.1–§17.2, §18 "what this protects", §20 list, §22 log (about 110 lines). The spec still grew, to 1,855 lines, because of the text above |
| Codex5 High 1 finality | As Opus5 H2, using Codex5's snapshot; the full set is the "unvetoable override" |
| Codex5 High 2 rollback | §8.7: additions sign nothing until final, so rollback is the suffix only |
| Codex5 High 3 vault payload | §8.3 (payload in the transition) |
| Codex5 High 4 Swift veto recording | §15.1 step 4: `successionVetoed` with its own schema, descriptor lookup, origin and UV rule, receipt choice, ordering and coverage |
| Codex5 Medium 5 composite | §8.7 |
| Codex5 Medium 6 provisional additions | §8.7 "Until final"; §12.3 step 5 for members and homes |
| Codex5 Medium 7 receipt choice, persisted state | §8.7 "Choosing receipts"; §17.2 |
| Codex5 Medium 8 rate | §13.1 |
| Codex5 Medium 9 replay retention 7,200 vs 7,201 s | **Not changed this round:** outside the coordinator's list and inside the replay store the engine builder is implementing. Recommended for the next revision: retain 7,201 s |
| Codex5 Medium 10 pending-object paths | **Deferred:** §14 still defines no paths for transitions, vetoes and receipts outside the history; §17.5 polling needs them. Next revision |
| Codex5 extra losing row | §H row 21 |
| Builder 1 replay timing | §12.3 step 3 (read-only look-up), §12.4 (reservation after step 8): the builder's reading |
| Builder 2 error order | §1: one order, fields checked when a step reads them |
| Builder 3 unknown key form | §1: `newerFormat` (the builder's reading), with the reason |
| Builder 4 unknown condition operator | §10.4: three-valued (unknown, `not` unknown is unknown); the builder's "true" would make `not` of it false |
| Builder 5 path segments | §10.4: count includes `args` (the builder's reading) |
| Builder 6 printable | §2.2: 0x21–0x7E |
| Builder 7 year 0000 | §2.2: refused |
| Builder 8 oversized `clientData` | §2.4: `malformed` everywhere |
| Builder 9 link times | §12.1, §12.3 steps 1 and 6 (the builder's reading) |
| Builder 10 link to a principal | §12.3 steps 1 and 6: `malformed` |
| Builder 11 assertion mismatch | §12.2 (the builder's reading) |
| Builder 12 unknown account | §12.3 step 4: `unavailable` |
| Builder 13 which policy | §12.3 steps 4–5 (the builder's reading) |
| Builder 14 controller at S and latest | §12.3 step 5: both (the builder's reading) |
| Builder 15 member expiry | §12.3 step 5: verifier's clock, inclusive |
| Builder 16 future head | §13.3: `unavailable` |
| Builder 17 renew without expiry | §9.4: `malformed` |
| Builder 18 `revoke.heads` | §9.5: `{namespace, digest}` objects |
| Builder 19 `shares`, `epochs` | §8.2: §11.1 epoch objects |
| Builder 20 coverage direction | §9.2: granted ⊆ requested |
| Builder 21 `serves` values | §10.1 |
| Builder 22 `null` in `eq`/`in` | §10.4: allowed |
| Builder 23 home and history reads | §12.3 step 7: a home always accepts its `colophon.*` purposes |
| Builder 24 Swift leniency | §16.3: none; zero `r`/`s` refused |
| Builder 25 genesis possession | §8.4: the primary signature is the proof |
| Builder 26 per-link order | §12.3 step 6 (the builder's reading) |
| Builder 27 homes and members not final | §8.7 "Until final"; §12.3 step 5; §13.1 |
| Builder 28 floor | §2.4: binds services; a core MAY count |
| Builder vectors | `calls/one-link` now carries the condition (`ok`); `copied-link` then reaches the acting-key check (`badSignature`); `account/` appoints its home by a transition and its determined `activate`; `outside-window` names step 4 |
| Builder plan | Plan: Step 0 heading; Step 1 is a new module beside 0.4 |

### G.10 Sixth reviews (of 281e7c4) and the engine attack

| Finding | Settled in |
| --- | --- |
| Opus6 H1 finality not in the history | §8.2 `final`; §8.7 "Finality is a recorded fact"; the state table; vectors `t-final-*`, `t-final-survives-home-rotation`. Calls by a provisional addition stay `refused:revoked` until a `final` is held; the reviewer's "may treat as final for calls" is not adopted, so no verdict depends on what a verifier saw |
| Opus6 H2 rule 1 lets backdated entries displace | §8.6 rule 1 (primary head, before due, no `final`); §13.1 clock (300 s behind); `t-backdated-entry-vs-provisional`, `t-final-not-displaced` |
| Opus6 H3 row 13 | §13.1 "Transitions" (store and serve the late transition); §H row 13; `row-13-backdating-home` now has the honest veto standing |
| Opus6 H4 result codes | §8.5's single table; §19 points to it. The eleven vectors already matched the table's choice (rule failures `badSignature`, embedded-object structure `malformed`) |
| Opus6 H5 one recovery key and slots | §8.3 retiring vault, `vault` entry, self-slots (the architect's design rather than the reviewer's "slots the proposer can build", which would make a slot-less proposer lose everyone's old data); `t-one-recovery-key-removes-slotted`, `t-vault-*`, `t-self-slot` |
| Opus6 H6, Codex6 High 3 Swift window | §15.1 step 3: W0, every instant, genesis bounds. **Residual stated:** Swift entry times are the signer's own, so a root thief in a library quiet for longer than the delay can date his rotations before the window; §H row 26 |
| Opus6 M1 dead home | §8.7 "Revoked witnesses": an ordinary transition revokes it; §6.4 warning. Not the reviewer's narrower full-set exception, which would still need every control key |
| Opus6 M2 | §8.4 homes rows |
| Opus6 M3 | §17.5 "Submitting" |
| Opus6 M4, Codex6 Medium 2 | §17.2; §13.1 (home persists first-seen, serving intervals, decision) |
| Opus6 M5 | §17.5 "Routes", "Missed notices"; 72 h kept |
| Opus6 M6, Codex6 High 2 | §2.4 with arithmetic; veto body 4,096; `t-veto-22-signers`. No size vector: no valid transition approaches the cap |
| Opus6 M7 | §8.4 `rekey` (a recover signer); §13.1 signer-only; `t-rekey-by-recover-key` |
| Opus6 M8 | §8.4 possession |
| Opus6 M9, Codex6 High 1 | §14 "Pending objects" and three requests; §17.5 polling |
| Opus6 M10 | §8.7 "Times" (full set due at its receipt); §13.1 clock; `t-full-set-due-from-receipt` |
| Opus6 M11 | §8.4 "Removal follow-up" (listed by default); §17.5 |
| Opus6 lows | replay 7,260 s; suspension ends by the clock (`call-suspension-expired`); "preceding E"; receipt only while `issued` ≤ clock ≤ `issued` + 300 s; evidence forms (§13.3); unknown operators in grants and records (§10.4, §11.5); §19's sentence after §1 step 1; `keep` of an absent ID ignored |
| Codex6 Medium 1 rate time | §13.1: verifier checks `issued`, homes check `issued` against their clock; `i-rate-dormant-burst`. A hostile primary can still admit backdated entries (§H row 27) |
| Codex6 Medium 3 same-transition losers | §8.6 rule 1: dropped, never rebuilt |
| Codex6 Medium 4 full-set witnesses | §8.7: witnesses are the before-homes that remain; an empty set is final at once |
| Codex6 Medium 5, Attack 1, 10 | §12.4: kept while `now − reservedAt ≤ 7,260 s` |
| Attack 2 number ties | §2.1 (even last digit, not half-up); `encoding/number-ties.json` |
| Attack 3 lone surrogates; Attack 4 nesting | §2.3 (refused; 64 levels) |
| Attack 5 origin prefix | §4.3: prefix labels follow the `rp` grammar |
| Attack 6 step 6 order | §12.3 step 6: bindings first; `widening-link` and `depth-exceeded` now carry the condition |
| Attack 7, 12 statuses | `verifier.statuses` on the call vectors; the file count: 958 generated plus six sources is 964 (the engine's 847 was revision 6's 841 plus the same six) |
| Attack 8 form at S and latest; removed and re-added | §12.3 step 5 (both forms; `refused:revoked`) |
| Attack 9 unknown form | §1: last result before `ok` |
| Attack 11 engine notes 1–15 | 1 §12.4; 2 §4.3; 3 §2.1; 4–5 §2.3; 6 §1 step 4 before step 5 needs the pre-scan the engine has (no change); 7 §8.4 "UV"; 8 §12.3 step 7; 9–10 §12.3 step 5; 11 §1; 12 §16.3; 13 §8.4; 14 §11.5 (`newerFormat`); 15 already §13.3 |
| Engine re-check (a) | §10.4 and §12.3 step 8: `any:[true, unknown]` is true and `ok`; only an unknown *result* is `newerFormat`. The engine, which refuses on any unknown operator, must follow; `calls/link-unknown-operator-*` |
| Engine re-check (b) | §2.1; tie vectors |
| Opus6 Q9 length | Moved: §0, §13.3's freshness rationale, §15.1's root rationale, §16.3's probe sentence, §18's host paragraph and closing paragraph, §19's repeated rows, §21's required-vector list (to the conformance README, normative from there). The state table added about 40 lines, the new rules more; the spec is 1,828 lines (from 1,855) |

### G.11 Second review of revision 7 (0a25988)

| Finding | Settled in |
| --- | --- |
| Codex7 High 1 arrival order | §8.6 (object set only; rule 3 for no evidence), §13.3, §17.2; `t-conflict-no-evidence` with two high-water variants |
| Codex7 High 2 deadlock | §8.7: removal-only activations are outside the order; witnesses excused only by a final removal; `t-removal-unblocks-addition` |
| Codex7 High 3 revoke and add | §8.7 "Removal-only transitions", "Revoking a home"; `t-revoke-home-and-add`, `t-revoke-home-control-rule-needs-its-head`. **The architect's 2a was departed from, by agreement:** removal-only activations are not final at activation (that let one hostile home beat a valid veto at quorum 2); they stay displaceable until a `final` covers them (2a′). `t-quorum2-veto-beats-removal`, `row-13-quorum1-hidden-transition`. Also: witnesses include homes revoked by activations not yet final, so an addition after a provisional revocation still needs the revoked home |
| Codex7 High 4 planted key seizes the vault | §8.3, §8.4 `vault`; `t-planted-key-dropped`, `t-vault-by-approve-only` |
| Codex7 High 5 recovery can't restore control | §8.4 pending table "Recovery"; `t-recovery-installs-control-pending`, `t-recovery-adds-recover-refused`, `t-recovery-leaves-no-control`; §H re-derived row by row |
| Codex7 Medium 6 | §8.6 due times of recording entries and the total order |
| Codex7 Medium 7 | §8.7 table partitioned; `genesis`, `vault`, full-set rows; Clock covers every held entry |
| Codex7 Medium 8 | §8.5 table (embedded signatures `badSignature`, `signers` mismatch `malformed`); §13.1 and §14 named refusals |
| Codex7 Medium 9 | §13.1 admission; §14 bounds (10,368 objects); the quorum-1 hiding statement in §13.1 and §18. The person reference stays two homes at quorum 1, stated as availability-only; three homes at quorum 2 is offered |
| Codex7 Low 10 | §8.5: a `final` with no heads is `malformed`; an empty witness set is final without one |
| Codex7 Low 11 | §H row 13 |
| 2b's form | The revoked home's "own receipt" is implemented as "it stays a witness of its own revocation" under the control rule, so its head is needed; receipts carried need no new rule |

### G.12 Review of revision 8 (a04d2b4)

| Finding | Settled in |
| --- | --- |
| Codex8 H1 provisional home revocation blocks recovery | §8.7 "Revoking a home" (applies when final; the no-deadlock statement); `t-provisional-home-revocation-keeps-home`; §H rows 12, 13, 21, 23, 24 re-derived |
| Codex8 M1 one recovery controller | §8.4 "Recovery"; guide §5 |
| Codex8 M2 order | §8.6 rule 1 (object digest, kind rank) |
| Codex8 M3 partition | §8.7 table preamble |
| Codex8 M4 admission | §13.1 |
| Codex8 L1 row 2 | §H row 2 |

### G.13 Review of revision 9 (04e2db1)

| Finding | Settled in |
| --- | --- |
| Codex9 H1 one recovery controller against a stolen sole control key | Not a mechanism change: one unit against one is the row-8 stall. §8.7 "Liveness of recovery"; §6.4 warning; guide §2, §5; §H row 28; `row-28-one-recovery-key-stall`. **Reference layouts checked:** the person reference (two recovery keys held by the owner) never stalls this way, because both together are an unvetoable full set; with only one of them at hand the owner adds any other key (row 25) or stalls (row 5). The company reference (`recoverThreshold` 2 of three founders) stalls only when one founder's keys are stolen and only one other founder is present (one holder against one) until the third returns; two founders always outnumber one |

### G.14 Confirmation review of revision 10

| Finding | Settled in |
| --- | --- |
| Units, not controllers | §6.4, §8.4, §8.7, guide §5, §H row 28: conditions stated in recovery units; `row-28-one-holder-two-keys-stall`. The person reference counts keys, so it has two units; the company counts holders, one unit per founder |
| "Outnumbers" is sufficient, not necessary | §8.7 "Liveness of recovery" |
| Stale unconditional wording | changes rows 85, 89, B.4 34; §8.4 |

### G.15 Engine corrections after revision 11

| Finding | Correction |
| --- | --- |
| Builder question 4: every witness later excused | §8.7 finality: after each entry, an empty remaining witness set makes the activation final without an empty `final`; repeat to a fixed point. `t-all-witnesses-excused` |
| Builder question 5: non-transitive comparisons | §8.6: with three or more valid candidates, stand only one that wins every pairwise comparison; otherwise an unresolved fork, including cycles. `t-three-candidate-cycle`, `t-three-candidate-winner` |

### G.16 Engine check of revision 11 (2026-11-14), answered in revision 12

The check ran against PRs #5 and #6 (3 High, 4 Medium, 6 Low). The three High and M3 were fixed in
the engine's fix round without a text change (a `final` covers only on its own branch; checkpoint
format 2; chained successions). These are the findings that needed a decision. L1 (quadratic `/4`
prefix replay) is left to the performance step.

| Finding | Settled in |
| --- | --- |
| M1 Order is not applied to finality by the fixed point; §8.6 still says "a `final` covers" | §8.6 "A `final` covers", rule 1; §8.7 finality and Order. `t-excusal-final-not-displaced-by-vetoed`, `t-vetoed-displaces-activation-and-later-revocation` |
| M2 A `/5` succession is verified from a provisional successor activation | §15.1 F and Verified, §15.2. `succession/authority5-successor-provisional`, `-final`, `-vetoed` |
| M4 Possession exemption without any succession authority | §8.4 Possession. `succession/swift-no-handover-needs-possession`, `swift-handover-below-rule-needs-possession` |
| L5 The home cap counts cosigners and runs before `refused:early` | §13.1 steps 1 to 3. Home tests `proposer_cap_charges_the_primary_signer_only`, `early_is_refused_before_the_caps` |
| The chain bound of 16 accounts (fix round, M3) | §2.4 "Predecessor chain", §15.1 "Chain bound". Test `a_predecessor_chain_of_sixteen_accounts_is_accepted_and_seventeen_is_malformed` |
| L2 Swift steward threshold defaults | §16.3 "Steward threshold", read from the Swift source; five tests in `v05_revision_12.rs`, not replayed by the Swift source |

### G.17 Independent check of revision 12 (PR #7, 2026-11-14)

3 High, 5 Medium, 4 Low, answered in the fix round of revision 12.

| Finding | Settled in |
| --- | --- |
| H1 §8.6 "a `final` covers" left out the cascade and the full set | §8.7 "Final" defines it once; §8.6 rule 1 refers to it; one predicate in the engine. `t-cascade-final-not-displaced-by-vetoed`, `t-full-set-final-not-displaced-by-vetoed` |
| H2 A provisional F conferred the possession exemption | §8.4 Possession, §15.1. `authority5-successor-provisional` (held), `-final` (ok), `-vetoed-no-proofs` (`badSignature`), `-vetoed` (valid with proofs) |
| H3 The chain bound counted unrelated geneses | §2.4, §15.1 "Chain bound". `authority5-chain-16`, `authority5-chain-17` |
| M-a The Order guard changes an outcome and had no vector | `t-order-guard-keeps-later-addition-provisional`; §8.7 Order |
| M-b After a provisional F the engine admitted any `final` | §15.1 F. `authority5-successor-final-of-earlier-removal` |
| M-c A dead witness home froze the predecessor | §15.1 F, §8.7. `authority5-successor-dead-witness` |
| M-d §16.3 called a fraction or exponent a Swift decoding error | §16.3 "Steward threshold"; every entry kind checked |
| M-e A quorum `handover` Swift accepts and the engine refuses | §16.3 "Quorum handover" (text only; engine unchanged) |
| Low: checkpoint format, "anchor follows", bookkeeping | Format 3; §8.7 "is it or follows it"; the spec header, the guide's log and the notes now cover revisions 10 to 12. No vector of revision 12 was replayed by the Swift source |

### G.18 Checks of the write side (2026-11-14), answered in revision 13

The independent checks of the authority builders (E1), the vault, slots and pairing (E2) and
the homes and calls (E3), and of the integrated write side, found these gaps in the verifier and
the text. Their probe tests are not repeated here.

| Finding | Settled in |
| --- | --- |
| E1 M3: a fork can never be resolved | §8.6 "Resolving a fork"; `t-resolve-fork`, `t-resolve-two`, `t-resolve-below-rule`; tests in `v05_write_authority.rs` |
| E1: no head high-water mark, `refused:rollback` never returned | §13.3, §17.2; `rules/rollback` now runs; `v05_head_marks.rs` |
| E1 H4: one late receipt blocks a valid `vetoed`; two bodies for one `vetoed` | §8.7 "Choosing receipts"; `t-vetoed-choice-right`, `-late-receipt-skipped`, `-wrong-choice` |
| E1 L5: no choosing rule for a `final`'s heads | §8.7 "Choosing heads"; `t-final-head-choice-right`, `-choice-wrong`, `-ahead-ignored` |
| E1: equivocation evidence "verifiable from the keys it names alone" | §13.3 Equivocation |
| E3 M2: a late valid veto is never stored at a home | §13.1; test `a_late_veto_is_stored_with_an_in_window_receipt_from_another_home_and_signs_none` |
| E3: signing two heads for one seq | §13.3 last bullet; `HomeState::guard_head` |
| E3, E2: notices, link `created`, kit derivation, restricted open, PRF assertion, QR bytes | §17.5/§13.1, §12.1, §7.5, §17.1, §7.2, §7.3 |
| Integrated write side: the verifier never checks the §7.2 slot shape | `Keyring::parse` runs the slot validation; `t-slot-wrong-length-genesis`, `i-slot-add-valid`, `i-slot-add-wrong-length` |
| Integrated write side: what the core guarantees about the seed | §17.1 "The seed", §3.4 |

### G.19 Independent check of revision 13 (PR #10, 2026-11-14), answered in the same revision

6 High, 5 Medium, 4 Low, answered in one fix round; rows 104, 106, 107 and 109 above were rewritten and 114 to 118 added.

| Finding | Settled in |
| --- | --- |
| H1 A removed controller rewrites final history with a late fork and a `resolve` | (a) §8.6 "Witnessed branches are never discarded": test `a_resolve_never_discards_a_branch_whose_later_activation_homes_witnessed`, vector `t-resolve-late-fork-witnessed`; (b) the limit for accounts without homes, §13.1, §18, guide §5, vector `t-resolve-homeless-late-fork` |
| H2 Rule 1 lets an earlier-due `activate` displace a final activation | §8.6 rule 1; test `a_final_activation_stands_against_an_earlier_due_activate_of_another_transition` (without homes everything is final at once: the limit above) |
| H3 One home can make verifiers refuse a correct `vetoed` | §8.7: carried receipts judged for validity only; `t-vetoed-other-valid-receipt-accepted`; test `a_second_receipt_of_one_veto_never_makes_a_recorded_vetoed_refused` |
| H4 A routine second head makes a recorded `final` malformed | §8.7: carried heads judged for validity only; `t-final-head-other-valid-head-accepted`; test `a_second_head_of_a_witness_never_makes_a_recorded_final_refused` |
| H5 "Void until the other branch is held" stops honest verifiers | `kept` shape; `t-resolve-no-losing-branch`; test `a_verifier_without_the_losing_branch_follows_the_resolved_one` |
| H6 A fork of three candidates can never be resolved | `kept`; `t-resolve-three-candidates`; test `one_resolve_settles_a_fork_of_three_candidates` |
| M1 `prepare_resolve` cannot build after an earlier `resolve` | `prepare_resolve` takes `kept`; `t-resolve-second-fork`; test `a_second_fork_later_on_a_resolved_branch_is_resolved_the_same_way` |
| M2 Head marks are not recomputed by replay | §17.2; `Persisted::rebuild`; test `marks_are_shape_checked_and_carried_over_a_rebuild` |
| M3 Which rule signs a `resolve` | §8.6: both; test `a_resolve_is_judged_by_the_keyring_before_the_fork` |
| M4 `colophon/pair-qr/5` missing from §20 | §20; `QrPayload::to_bytes`/`from_bytes`; test `the_qr_payload_round_trips_as_canonical_json_and_refuses_everything_else` |
| M5 Look-ahead cost | A note under the performance step of the implementation plan; not measured |
| L1 `guard_head` optional | `HeadGuard` token required by `prepare_head` |
| L2 `signed_heads` unbounded | Pruned; test `signed_heads_are_pruned_to_what_the_guard_needs` |
| L3 Stale kit comment | `vault.rs` |
| L4 Late veto at a home | No change |

No vector of revision 13 was replayed by the Swift source.

### G.20 Checks of the records, account and upgrade packages (2026-11-14), answered in revision 14

The independent checks of the records layer (E4, PR #11), the account (E5, PR #12) and the upgrade
and succession builders (E7, PR #13), and the builders' own questions, asked for text; the code
and its fixes were merged first. Rows 119 to 132 of §A.10 hold the changes.

| Source | Settled in |
| --- | --- |
| E4 H1 a new epoch sealed to a retiring vault; PR #11 Q10 | §8.3, §9.5; verifier refuses (code) |
| E4 H2 same-ID bodies decided by arrival | §11.4 |
| E4 H3 handles turn into key bytes | §17.1, §3.4 |
| E4 M1, E5 H1, PR #12 Q1 one body, several envelopes | §2.2, §8.6, §11.8 |
| E5 H2, PR #12 Q8 forged stored state | §17.2 |
| E5 M1 recording out of due order | §17.5 |
| E5 L6, PR #12 Q11 revoke epochs | §9.5 |
| PR #11 Q1, Q2, Q3, Q4, Q6, Q8, Q11 | §11.5, §9.5, §11.6, §7.1, §11.2 |
| PR #12 Q4, Q6, Q7, Q10 | §17.5, §17.1, §10.2, §17.3 |
| PR #12 Q12 head marks depend on arrival order | §17.2 (head marks are local memory; a replay without an authenticated blob starts without them) |
| E7 M1 F built while a veto is held | §15.1 step 5 |
| E7 M2, PR #13 Q1, Q3 the shipped Swift cannot write F | §16.3, §16.2, guide §4, plan step 8 |
| E7 M3, L2, PR #13 Q5 the migration's drain window | §15.4; verifier rules in `history/succession.rs` |
| Check of revision 14: H1 `renew` of a member with no expiry | §9.4, §7.1; shares-only form |
| Check of revision 14: H2, M4 competing attempts | §15.1 |
| E7 M4 a competing successor on a freezing head | §15.1 "Starting a later attempt"; the case of two verifying successors is left open (notes, open item 2) |
| Not written | PR #11 Q5, Q7; PR #12 Q2, Q3, Q5, Q9; PR #13 Q2, Q4, Q6, Q7, Q8; E7 L1, L3 to L7: engine readings the text does not need or that wait for the owner |

No vector of revisions 12 to 14 was replayed by the Swift source.

### G.21 Checks of the engine, the home, the bindings and the SDKs (2026-11-14 to 2026-11-15), answered in revision 15

The independent checks of the account engine (E6, PR #16), the Swift move (E8), the engine rounds
(E9, E10, PRs #18, #19), the bindings (B1, B2), the home on the relay (H1, PR #21), the Swift SDK
(S1, PR #22), the two-device journeys (E11, PR #23), the Kotlin SDK (K1, PR #24) and the order
check (PR #25), and the builders' questions, asked for text; the code was merged first. Rows 135
to 158 of §A.11 hold the changes; rows 138, 139, 146, 148 and 154 wait for code (E12, H2).

| Source | Settled in |
| --- | --- |
| PR #16 Q1, E6 §7 store paths | §14 "Store layout", §13.5 |
| PR #16 Q2, M5, M7; E6 M7; PR #18 the caveated live writer | §11.8, §19 |
| PR #16 Q6, E6 §5 the blob AAD | §11.8 |
| PR #16 Q5, M4, L6; E6 M4 live copies and the author chain | §9.5, §11.2 |
| E9 H-B, PR #18, PR #16 Q7 a grant inside a transition | §9.3 |
| PR #19 P1 the held set and the read scope | §9.5 |
| PR #21 sentences 1–5, 7, 8, 10–13; H1 H1–H3, M2, M5, M6, L1, L2 | §13.1, §13.4, §14 |
| PR #23 Q1, Q2 (the rule), Q4, Q5; E11 High | §12.3, §13.3, §13.4, §14 |
| E7 L6 succession receipts | §15.1 step 4 |
| PR #25, the order check: a broken Swift wrapper | §16.3 |
| Decisions list: the host's trust, no home, homes per account | §17.1, §13.1, §18 |
| PR #21 sentence 6, PR #23 Q2, Q3, Q6 to Q9, PR #16 Q3, Q4, PR #18, PR #19 M4, E8 Q1, Q4, Q5 (owner decisions in the fix round) | §13.1, §13.4, §14, §9.5, §11.8, §16.2, §17.5 |
| The check of revision 15 (Rf): H1–H6, M1, L1 | §9.3, §9.5, §12.3, §13.1, §13.3, §14, §17.1, this section |
| Open for the H2 check | PR #21 sentence 14: whether a non-primary home applies the 300 s rule to an entry a primary head covers; who may `PUT` a predecessor entry, and under which purpose |
| After 0.5 | PR #23 Q8: a removal follow-up that also lists what the removed key admitted before the anchor |
| Not written | PR #16 Q10: device-local checkpoint, not wire |

No vector changed in revision 15, and none was replayed by the Swift source.

### G.22 The freeze reviews (2026-11-15), answered in revision 16

| Source | Settled in |
| --- | --- |
| Opus 1, Daybreak "already safe" (unknown kinds) | §8.5 step 3, §8.7 (rows 169, 170): Opus's direction, widened to members |
| Opus 2, 3; Daybreak 6 (caps) | §2.4, §8.2 (rows 172, 173) |
| Opus 4 (one member's term) | §9.8 (row 177) |
| Opus 5; survey 1–3 (namespaces, live, names) | §8.2, §11.8, §10.2 (rows 175, 176) |
| Opus 6; Daybreak 3 (unknown content) | §1, §2.3, §7.2, §9.3, §11.2, §11.3, §11.5, §12.2, §13, §15 (rows 159–168) |
| Opus 7; Daybreak 2 (the upgrade door, homes) | §8.2, §20, §14 (rows 171, 179) |
| Opus 8; Daybreak 8 (paid homes) | §14, §20 (row 180) |
| Opus 9; Daybreak 7 (home endpoints) | §9.1, §14 (row 178): endpoints as identifiers, not `homes.update` |
| Opus 10 (calls with no home) | §12.3 (row 181) |
| Opus 11, 12; Daybreak 1, 4, 5 (compaction, `kept`, blobs) | §20 "Limits of 0.5" (row 183) |
| Daybreak 9 (witness window) | §6.3 (row 174) |
| Daybreak 10, 11 (principals, suites) | §12.2, §20 (rows 168, 182) |
| E12 check L1–L3 | §3.3, §17.1, §16.3 (rows 184–186) |
| Home package (owed sentence) | §14 (row 187) |
| Test apps (joining by camera, "not yet a member") | §7.3, §13.4, §12.3 (rows 188, 189) |
| Independent check of the freeze design (18 findings) | rows 168–170, 177, 178, 188, 191–197; the design's §15 |

No vector changed in revision 16 or 17. When the code lands, only `upgrade/then-v5-layout` changes
verdict (row 171); revision 17 withdrew the rows (166, 172) that would have changed the other three.

### G.23 The owner's scope decision (2026-11-15), answered in revision 17

| Source | Settled in |
| --- | --- |
| "modularity can wait till 0.6 ... don't want to do another full on migration" | rows 198–201; the design's "Deferred to 0.6" and "Can a later format take over a 0.5 account in place?" |
| "let's freeze the spec ... even QR code can wait till 0.6" | row 203 (F8 withdrawn); rows 204–210 (the home rules of PR 28, settled rows, open at freeze) |
| §G.21 "Open for the H2 check" | rows 204, 205 |

## H. Theft and loss, worked through

**Historical revision-8 two-home worked example, not the 0.5.0 reference** (the 0.5.0 reference is
one home, spec §18); its bounds assume polling that 0.5.0 does not guarantee (§17.5).

**Reference person (revision 8):** a Mac device key M (with the vault slot), a phone device key Ph and a synced
passkey P (all `approve` + `control`), two security keys K1 and K2 (`recover` only, kept apart),
thresholds 1, `recoverThreshold` 1, two homes at `headQuorum` 1, D = 72 h.
- A "unit" is a key. A pending transition is due D + 300 s after its `issued`; vetoes count until D.
- "Full recovery" is K1 and K2 together: a full set under the recovery rule, due at its receipt,
  which may remove any controllers and install replacement control keys (§8.4).
- Every bound assumes hosts that poll (§17.5). Each row was re-derived from the revision-8 text;
  none is marked underivable.

| # | Scenario | What the text gives | Outcome |
| --- | --- | --- | --- |
| 1 | Owner lost one key | Full recovery removes it at once; or any two units remove it after D + 300 s (one thief key can't veto two). | Owner wins at once with both security keys, otherwise after D + 300 s |
| 2 | Thief has the Mac key M | Full recovery (`keep: [Ph, P]`) at once; or Ph + P after D + 300 s, M's veto too few; M suspended meanwhile. Keys M planted after the anchor go too. The vault retires; Ph, P, K1 or K2 rotates it only if its host holds the seed; if none does, a fresh-vault transition follows and old epochs are reachable only through slots that still open. | Owner wins at once with both security keys, otherwise after D + 300 s; M keeps what it already read |
| 3 | Thief suspends an owner key first | M proposes removing Ph and suspends it; Ph vetoes (one against one, disjoint); the suspension ends; v(M) = 1. | Owner wins; then as row 2 |
| 4 | Thief has the phone (Ph, P) | Full recovery with `keep: [M]`. | Owner wins at once |
| 5 | Phone-only owner (no M), phone stolen | The thief has every control key and can make control-only changes at once. Full recovery with `keep: []` installs a new control key and removes Ph, P and anything the thief added. With K1 alone: pending, and Ph + P veto it (two against one), then escalation. | Owner wins at once with both security keys; with one, stall until the second |
| 6 | Thief has one recovery key K1 | The owner vetoes K1's proposals (any one key); then K1 can't propose alone. M + K2 remove K1 (consent from K2), pending; K1's veto too few. Full recovery is impossible without K1. | Owner wins after D + 300 s; the thief reads the vault at once if K1 has a slot and he has its PIN |
| 7 | Thief has M and K1; owner Ph, P, K2 | Ph, P, K2 remove M and K1 (three units, consent K2); two can't veto. | Owner wins after D + 300 s |
| 8 | One control and one recovery key on each side (four-key account) | Each side's proposals are vetoed by the other; escalation then needs three units. | Stall until one side gets another key |
| 9 | Owner has K1 and K2, no device | K1 or K2 reads the history; full recovery installs a new device key with `control` and removes M, Ph, P. | Back at once; old data only if a recovery key holds a slot |
| 10 | Burglar takes K1 and K2 | The same, by the burglar. | Burglar wins at once. Closed by keeping the keys apart, or `recoverThreshold` 2 with three keys |
| 11 | Honest mistake | K1 proposes a recovery (pending); the found phone vetoes. | Nothing changes |
| 12 | One home down | Transitions fall due on the other home's receipt; removals of keys apply at once. Additions need the down home's head. If it is gone: one recovery key revokes it (stronger authority, removal-only, pending), final with the other home's head, and only then does it stop being current; or full recovery does it at once. | Removals proceed; additions after D + 300 s plus their own delay with one recovery key, at once with both |
| 13 | One hostile home (quorum 1) and one stolen key | It receipts the thief's transition and hides it. The owner can veto only if the honest home received the transition before the deadline. With a stolen control key the thief can't revoke the honest home (consent), his removals of keys apply, his additions never get a `final`, and the honest home stays current and receipts the owner's full recovery. With a stolen recovery key the thief revokes the honest home by the recovery rule (final with the hostile home's head), and then his additions are final. | Control key: owner wins at once with both security keys. Recovery key: **thief wins** unless the owner vetoes at the honest home in time. **Not safe at quorum 1** |
| 14 | Hostile sole home and one control or recovery key | It hides vetoes and refuses the owner's receipts. A full set needs no receipt from the homes it revokes (§8.7 validity 2): with a stolen control key, full recovery removes that key and revokes the home in one removal-only transition, final at once; the account then has no home and appoints a new one. With a stolen recovery key no full set is possible without it. | Control key: owner wins at once with both security keys (revised with changes row 224; it was **Thief wins**). Recovery key: **thief wins** |
| 15 | Sole device stolen, no other control key | As row 5. | As row 5 |
| 16 | No home | Nothing waits; one recovery key's recovery is immediate too; competing branches are an unresolved fork. | Whoever holds keys meeting the rule wins at once |
| 17 | Thief has Ph, P and K1; owner M and K2 | Three units against two; full recovery needs K1. | **Thief wins after D + 300 s** |
| 18 | Burglary of M, Ph, P and K1 | Four against one; control-only changes at once. | **Thief wins** (at once for control-only changes, after D + 300 s for the rest) |
| 19 | Thief has M, Ph and P (every control key) | Control-only changes at once; full recovery with `keep: []` removes them and his additions and installs a new control key. | Owner wins at once with both security keys |
| 20 | Owner doesn't look within the delay | A stolen control or recovery key's transition isn't vetoed. An approve or sign key can't propose. | **Thief with a control or recovery key wins after D + 300 s** |
| 21 | Honest home down for the whole delay; the other hostile; thief has one key | Control key: removals of keys apply, additions can't be final without the honest home, and the honest home stays current; full recovery waits for its receipt when it returns. Recovery key: as row 13. | Control key: owner wins with both security keys once the honest home returns. Recovery key: **thief wins** |
| 22 | A removed key signs a backdated entry later | No primary head covers it; a `final` covers the removal. | Closed |
| 23 | One hostile home at quorum 1, no stolen key | It withholds its heads, so additions wait, and it won't witness its own removal. One recovery key revokes it under the stronger authority (pending; the honest home receipts and witnesses), or full recovery at once; it stays current until that is final. | Additions resume after D + 300 s, or at once with both security keys |
| 24 | Company: three homes at quorum 2, one dead | `recoverThreshold` 2 of the founders' recovery keys revoke it under the stronger authority (pending, receipted and witnessed by the two live homes); full recovery needs every founder. | Additions resume after D + 300 s |
| 25 | Owner holds one security key, the other is away; M stolen | K1 alone starts the removal of M, but M's veto (one against one) is valid. K1 with any other owner key (two units) can't be vetoed by M. | Owner wins after D + 300 s with K1 and one more key |
| 26 | Swift root library, root stolen, library quiet for longer than D | The thief dates his kit rotations before the window. | **Thief wins** unless `handover` names more keys or the person spots the dates |
| 27 | Hostile primary and a stolen key on a dormant account | It admits backdated entries that fit each day's rate. | History flooding up to the floor; honest homes refuse them |
| 28 | Exactly one recovery unit (one key K, or under `countBy: holders` two keys of one holder), owner holds it; thief holds the sole control unit | The recovery is pending; the thief vetoes once (one unit against one); escalation then needs two units. | **Stall** until one side gets another unit. Hence §6.4: zero or at least two recovery units. The reference person counts keys, so its two security keys are two units |
