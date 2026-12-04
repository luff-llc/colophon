# Colophon 0.5: guide

**Non-normative.** Rationale, host wording and history for [colophon-0.5.md](colophon-0.5.md),
frozen 0.5, revision 18, on 2026-11-16 (provisional: the formats and reader rules are frozen for now,
and the gaps spec §21 lists are closed in 0.5.x without changing any format).
Where this guide and the specification differ, the specification wins. Nothing here is a rule a
verifier applies.

## 0. What an account is (spec §0)

- **An account is a keyring.** A person, a company or a project is an account. Its identifier
  is the digest of its first authority record, so it means the same thing everywhere, before
  any server has heard of it, and it outlives every key, device, server and app.
- **Controllers hold authority.** A controller is a passkey, a security key, a device owner key
  or a recovery kit, with roles. How many are needed for each kind of change is a setting of
  the keyring, with a default and a range (§18).
- **Members do the work.** Apps, devices, agents and servers are members with **grants**: a
  signed, scoped, expiring permission from the account to a key. A key that has ever been a
  member of an account can never be its controller, and the reverse (§3.3).
- **One key may serve many accounts**, and anyone who sees two histories can tell that the same
  key controls both (§3.3). One person may hold many keys. The format knows no "work" or
  "personal" identity.
- **Data belongs to the owner.** Records are encrypted to the account's vault and to members
  that may read. Nothing in the format binds an account to a server, a deployment or a web
  origin, except the relying-party ID that WebAuthn attaches to each passkey (§3.2, §4.3).
- **Short sessions speak for members.** A member can pass part of its grant to a short-lived
  key through a signed **link**, and that key signs **calls** to services (§12). Sessions never
  appear in the account's history and never author records.
- **Homes keep and vouch for copies.** A home is a member appointed to keep the account's
  history and sign **heads**. One home is primary and orders new entries (§13).

**Words.** 0.4's *library* is an *account*; "library" remains the word apps may show. New
words: *terms*, *link*, *call*, *home*, *primary home*, *head*, *receipt*, *policy*,
*holder*, *upgrade*, *predecessor*, *successor*.

## 1. One key's worst use of each immediate entry

The question for each row of §8.4's immediate table: can one key use it to disarm, outlast or lock
out the others?

| Kind | One key's worst use, and its bound |
| --- | --- |
| `grant`, `renew`, `revoke` | Admit or revoke members: bounded by the rate limit, charged to the key (§13.1), and by suspension; members a removed key admitted are listed for one-action revocation (§17.5). Revocations don't count toward the account limit, so a thief can't use the limit to stop the owner revoking. |
| `rekey`, `endSessions` | Churn epochs or sessions: the signer's rate limit; one epoch per namespace per entry. |
| `vault` | Only while the vault is retiring, by a `control` or `recover` key current at the removal's anchor; keys the removed key planted are dropped. A thief who still holds such a key already reads the vault; his worst is a new vault without the owner's slots, which costs the owner a vault-change transition. |
| `keyring` | Plant approve or sign keys: at most four per entry, each charged to the planting key's budget, and the 56/224 headroom; they never count, propose or veto. |
| `suspend` | Suspend one owner key: costs a veto, after which escalation stops repeats; one per unit at a time; it ends when the transition can no longer activate. |

## 2. Warning wording (§6.4)

- No home: "Without a home nothing waits and nothing can be vetoed: anyone with one of your keys
  can take the account at once."
- One home: "If your only home is down, nothing that has to wait can take effect. If it turns
  against you while someone has one of your keys, you can lose the account."
- Every control key on one device: "A thief with this phone holds every control key. Keep one on
  another device."
- Recovery keys kept together: "Someone who takes them can take your account. Keep two, apart."
- Exactly one recovery key: "With one security key, someone who has any one of your devices can
  block your recovery for good. Add a second, or remove it."
- A company with two holders: at `threshold` 2, "neither of you can be removed without the other";
  at `threshold` 1, "either can act alone".

## 3. What `rp` means, explained (§3.2)

`rp` is the WebAuthn relying-party ID the credential belongs to. WebAuthn binds a passkey to it
forever, every assertion carries SHA-256 of it, and **every origin a browser lets use that
`rp` (the `rp` itself, every subdomain, and any related origin the `rp` publishes) can ask that
passkey for a signature over any challenge and for the PRF output for any salt.** Slot salts
are in the account's history, so any such origin can open that passkey's `prf` slots (§7.2).
Therefore:

- A host that registers a keyring passkey MUST use an `rp` whose every subdomain and related
  origin is operated as a ceremony origin of one release channel, and MUST NOT let a release of
  a different channel (for example staging) run code on any of them. A non-production release
  MUST use a different `rp` for any passkey it creates.
- Separating ceremony origins under one `rp` (for example an authority origin and a call origin)
  separates which origin can obtain **authority signatures** (via `authorityOrigins`). It does
  **not** separate **vault access**: every origin under the `rp` can read every `prf` slot of
  its passkeys. Code that must never be able to open the vault must not run on any origin under
  that `rp`; it needs its own `rp`, and therefore its own passkeys.
- Native builds are origins too. A beta or test build (TestFlight, an internal track) of an app
  is another release channel: it MUST NOT be listed in the production `rp`'s association files,
  or it MUST use another `rp`.
- **Security invariant:** whoever controls code on any origin a browser allows for an `rp` can
  read every `prf` slot of that `rp`'s passkeys. No field in an account changes this.
- The bare `rp` origin SHOULD serve only `/.well-known/` association files, because native-app
  assertions are commonly reported with that origin and it is then in `authorityOrigins`.

A verifier's own domain, origin or deployment never enters verification (§4.3).

**What freshness gives (§13.3).** With `headQuorum` 1, heads give availability and a bound on how
stale an honest primary's view can be; a compromised home key can keep signing fresh heads over an
old history for a verifier that has seen nothing newer, which then learns of removals only from
other sources (devices, other homes). The account bounds this by raising `headQuorum` with
independently run homes, and by appointing a new primary.

## 4. Host interface (§17.1)

### Authority changes

1. **Unlock first** for any action that reads or seals epochs.
2. **New PRF slots need PRF before the body** (§7.2).
3. **Prepare:** the exact body, which signers satisfy which rules (§8.4), and each challenge.
4. **Finish:** the core verifies §4 and §8 before returning the record; nothing is written on
   failure.
5. **Prompts:** each body needs its own assertion; a hardware `raw` key with an authenticated
   context SHOULD sign every body of one action under one presence check.

### Calls, links, heads and verification

The core prepares links, calls, heads, receipts, transitions, vetoes and `suspend` entries as exact
bodies for the host to sign. It verifies calls (§12.3) and heads (§13.3) from inputs the host
supplies.

The **history verifier** needs no host identity. Per account it returns:
- the account ID, the legacy ID and the head;
- per entry, its signers and the rule met;
- per transition, its receipts, due time, vetoes, outcome and finality, plus v(u) for each unit;
- per controller ever present, its descriptor, roles, holder, first and last seq, and any
  suspension;
- per member, its keys, kind, label, custody, operator, terms, grant, renewals, session number and
  revoked seq;
- the homes and the primary, thresholds, `countBy` and policy;
- forks; the predecessor, successor and migration.

It resumes from persisted state. The core also exposes a standalone WebAuthn check returning `ok`
with the UV bit, or `badSignature` with the failed check, and a pure Swift predecessor verifier.
The host alone may open a non-`colophon/` HPKE seal to the vault for its own registered formats
(R10). The core never exports the seed or a raw ECDH output.

The history verifier also returns, per transition, its due time and veto deadline; per activation,
whether it is final and which homes it still needs; and per unit, v(u).

### What an account host does beyond the verifier (§17)

- **Recording due transitions** in due-time order, then by transition digest, so a key being
  removed cannot get its own transition recorded ahead of the removal (§17.5).
- **Reading.** A controller that holds the seed may read record content and never writes records
  as a controller; a namespace is shown only when the key of its latest epoch is held (§10.2, §17.1).
- **First-seen seq** of a pending change is the verified seq at which this host first held the
  object: local memory, to be persisted so a change is not shown twice after a restart (§17.5).
- **Joining a new device** under `members`: either the approving device hands it the history out
  of band, or it is given only the account ID, a home's base and one entry (`seq` and digest),
  makes its request, and after approval fetches the history from that home with
  `colophon.history.read` calls naming that entry. It verifies the history from seq 1, accepts it
  only if it contains that entry, a current grant made from its exact request and a fresh head from
  a current home at that base, and waits on `refused:revoked` until a verified history settles it
  (§13.4, §12.3).
- **A controller added by a transition** builds its slot by a self-slot entry once its activation
  is final (§17.3).
- **Handles and stored state.** Epoch key handles are as trusted as the keys. Stored verifier
  state is a cache sealed under a key the host derives from a device-held secret; when it does not
  open, replay (§17.1, §17.2).

### Writing F from an Apple app (§16.3, §15.1)

The 0.5 builders return F as exact Swift-format record bytes, and no shipped app can write them.
Paths are Marginalia `packages/Colophon/Sources/` at `origin/main` `c8280332`. A new Apple app
version must:

1. **Add a `successor` member to the entry type.** `ColophonAuthority/AuthorityEntry.swift:32-80`
   lists the stored members and has none; `numbered(_:after:)` (`:93-123`) copies a fixed list
   and would drop it.
2. **Support a layout of 3 or more.** `AuthorityState.swift:56` (`supportedStorageLayout = 2`) and
   `:120-121` (a `layout` above it throws); the writer guard at `AuthorityHolder.swift:50-54`. The
   only layout writers, `AuthorityHolder.swift:35-40` and `KeyringHolder.swift:29-34`, write 2.
3. **Append the exact record bytes the builder returns.** `AuthorityEntry.swift:82-88` sets
   `issued` to `.now` and `numbered` (`:94`) calls that initializer again, so a draft re-stamps
   `issued` and the signatures made over the builder's body no longer match. The app needs a
   raw-record append on `AuthorityLog`, or an explicit `issued` on the draft.
4. **Make F final for that app.** Once a `layout` entry carries `successor`, the version that
   writes F must stop writing to that library; with item 2 alone it would keep writing after F,
   which §15.1 calls `malformed` evidence.
5. **Old versions stop with `unsupportedStorageLayout`**, shown as update required (the throw at
   `AuthorityState.swift:120-121`, the message at `ColophonCore/ColophonError.swift:43`, mapped to
   `.updateRequired` at `apps/apple/App/Sync/SharedLibraryDiagnostics.swift:58`); versions that
   predate `layout` stop with `newerAuthority`. The message tells the person to update the app,
   which will not help for this library: send them to the successor.

A Swift grant carries a role and a label in everything the shipped apps write; the `migration`
builder refuses a member whose grant has no role.

## 5. What to tell people, and what this protects (§17.5, §18)

- When an account is set up with one device: "If this device is stolen, nothing can veto what the
  thief does with it. Add a second key."
- With every pending change shown: "Waiting protects who controls your account. It doesn't protect anything a
  stolen key could already read."

**What a host can tell the person (§18)** (for the reference person; adapt the numbers):

> Your account is held by your devices, your passkey and two security keys. If you lose one, or
> one is stolen, you can remove it, and no one can take your account without giving you three
> days in which any of your other keys can say no. That protection has limits. Someone who gets
> more of your keys than you still hold (for example your phone and one security key, or
> everything kept in one place) can take the account after three days even if you object; someone
> who gets both security keys can take it at once. So keep one security key away from home, and
> let the app sync at least every few days: nothing else tells you about a waiting change. A stolen key can still read whatever it could already
> read, and can keep signing in until you suspend or remove it. Your account's history is kept by
> one service, its home: while it is down, changes wait; if it turns dishonest while someone also
> has one of your keys, you can lose the account. If it is lost or refuses, two of your keys in
> separate units (a control key and a separate recovery key) can drop it and appoint another; with
> only one unit the way out is a new account (spec §21.1).

**An account with no home.** Tell the person: "Nothing keeps a record of when things happened on
this account. Someone who once held one of your keys can later show a new device a different
history, from before you removed that key, and nothing can tell the two apart. Add a home." Hosts
create accounts with at least one home, unless the account syncs only through a shared folder, in
which case it MAY have none (§18). A host MAY create it without this warning. The host MUST warn
when a second device first opens the library with no home, before that device trusts its copy (§6.4),
SHOULD offer a second unit when a home is later appointed, and MUST refuse and show a rollback a verifier with
saved state reports (§13.1). A host SHOULD NOT add a separate recovery unit (a controller with
`recover` but not `control`, such as a recovery kit) to an account with no home without also
appointing a home; when an account has a separate recovery unit and no home, however it came to,
the host MUST give the §6.4 warning (no theft safety: nothing delays a recovery key). A folder-only library keeps working this way until the person wants it on
another platform; a hosted home can be appointed then.

**One recovery unit.** Have none or at least two recovery units. A unit is a key when the account
counts keys (the person reference does, so your two security keys are two units), and a holder
when it counts holders (the company reference): then two security keys that are both yours are
one unit. With one recovery unit, recovery is only a pending transition, and a thief holding any
one control unit can veto it once and then block it for good: one against one is a stall. Two
units, kept apart, recover at once and can't be vetoed.

What the reference setup protects, plainly:
- **Eventual control of the keyring.**
- **Not** confidentiality of data a stolen key could already read: a recovery key with a slot,
  plus its PIN, reads the vault at once.
- **Not** uninterrupted service while a stolen online key acts during the delay. Suspension
  limits that.

At `headQuorum` 1, one hostile home together with one stolen control or recovery key can still
win, because it can receipt a backdated transition and hide vetoes. Three homes at `headQuorum` 2
would close that and keep working with one home down, and two homes at quorum 1 would keep working
with one down without closing it; both are experimental in 0.5 (spec §13.1, §18).

## 6. Not in this version (§20)

Each is a future authenticated extension:

- Accounts as controllers of other accounts; cross-account signatures.
- Guarded state: an authority ordering transitions, claims, spending limits.
- Modules as published WASM, releases, attestations, adoption, layered agreements.
- Records authored by session keys; epoch-key hand-off to sessions.
- `requires` and signed custody or presence evidence.
- Signed history checkpoints.
- Witnesses beyond `headQuorum`; pairwise account identifiers.
- Pre-rotation; proposals into namespaces the proposer can't read.

## 7. Succession rationale (§15.1)

**Why the root alone signs a root library's hand-over:** in the shipping app the root alone can
`rotateRecovery()`, and the kit alone can `recover()` a new root, so requiring both adds friction
without stopping either thief. What protects the owner is the veto window.

## 8. Review log

| Date | Reviewer | Findings | Resolution |
| --- | --- | --- | --- |
| 2026-11-11 | — | Revision 1 written | — |
| 2026-11-11 | Codex (Daybreak Blue) | 6 High, 5 Medium | Revision 2; changes §G.1 |
| 2026-11-11 | Independent attack review | 6 High, 8 Medium, 8 Low | Revision 2; changes §G.2 |
| 2026-11-11 | Galley contract R-A1–R-A11 | 11 requests | Changes §B |
| 2026-11-11 | Opus, second review of revision 2 | 8 High, 12 Medium, Low notes | Revision 3; changes §G.4 |
| 2026-11-11 | Codex, second review of revision 2 | 3 High, 7 Medium | Revision 3; changes §G.5 |
| 2026-11-12 | Codex, third review of revision 3 | 3 High, 6 Medium, lows | Revision 4; changes §G.7 |
| 2026-11-12 | Opus, third review of revision 3 (partial) | H1–H3, checks | Revision 4; changes §G.7 |
| 2026-11-12 | Opus and Codex, fourth reviews of revision 4 | H1–H10, M1–M11; 5 High, 5 Medium | Revision 5; changes §G.8 |
| 2026-11-12 | Opus and Codex, fifth reviews of revision 5; engine builder (28 questions) | H1–H5, M1–M8, lows; 4 High, 6 Medium; 28 ambiguities, 4 vectors | Revision 6; changes §G.9 |
| 2026-11-12 | Opus and Codex, sixth reviews of revision 6; engine attack (12 gaps) | H1–H6, M1–M11, lows; 3 High, 5 Medium; 12 gaps | Revision 7; changes §G.10 |
| 2026-11-12 | Codex, second review of revision 7 | 5 High, 4 Medium, 2 Low | Revision 8; changes §G.11 |
| 2026-11-12 | Codex, review of revision 8 | 1 High, 4 Medium, 1 Low | Revision 9; changes §G.12 |
| 2026-11-12 | Codex, review of revision 9 | 1 High | Revision 10; changes §G.13 |
| 2026-11-12 | Confirmation review of revision 10 | units, not controllers; sufficient not necessary; stale wording | Revision 11; changes §G.14 |
| 2026-11-14 | Claude, engine check of the 0.5 history verifier (PRs #5 and #6) | 3 High, 4 Medium, 6 Low | Revision 12 answers M1, M2, M4, L2, L5 and the chain bound; changes §A.8, §G.16 |
| 2026-11-14 | Claude, independent check of revision 12 (PR #7) | 3 High, 5 Medium, 4 Low | Revision 12 (fix round); changes §A.8, §G.17 |
| 2026-11-14 | Claude, checks of the write side: authority builders (E1), vault, slots and pairing (E2), homes and calls (E3), and the integrated write side | resolve, rollback, receipt and head choices, late veto, two heads, slot shape, equivocation evidence, seven text gaps | Revision 13; changes §A.9, §G.18 |
| 2026-11-14 | Claude, independent check of revision 13 (PR #10) | 6 High, 5 Medium, 4 Low | Revision 13 (fix round); changes §A.9, §G.19 |
| 2026-11-14 | Claude, independent checks of the records (E4, PR #11), account (E5, PR #12) and upgrade and succession (E7, PR #13) packages, and the builders' questions | text gaps and rules the merged engine already follows | Revision 14; changes §A.10, §G.20 |
| 2026-11-14 | Claude, independent check of revision 14 (PR #14) | 2 High, 4 Medium, 10 Low | Revision 14 (fix round: shares-only `renew`, `migration` rules in the verifier, competing attempts as a stated limit); changes §A.10, §G.20 |
| 2026-11-15 | Claude, independent checks of the engine (E6, E8 to E10), the bindings (B1, B2), the home (H1), the SDKs (S1, K1), the two-device journeys (E11) and envelope order, and the builders' questions | text mapped to the merged code, with rules the verifier (E12) and the home (H2) still follow; then the check of revision 15, 6 High, 1 Medium, 1 Low, and the owner's decisions | Revision 15 and its fix round; changes §A.11, §G.21 |
