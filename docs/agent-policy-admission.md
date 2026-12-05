# Agent policy as an admission rule

**Status:** first draft, 2026-11-29, reviewed and **not sound as written**. Not implemented, and
not spec text. The aim stands; the mechanism below does not deliver it. Known defects, kept here
so the next draft starts from them:

- **Stale authority (§6, attack 6).** 0.5 puts no freshness bound on which authority a record
  cites, so an agent can keep citing pre-boundary authority and be judged by the old rule. A real
  migration fence is needed.
- **Tables (§4, attack 8).** The reducer schema identifier is a local cache generation, not
  authenticated account state. Tables must be bound to a protocol or layout version, and any
  added kind or changed default is another boundary.
- **Upgrade door (§6).** The boundary must be a finalised layout raise through the existing
  transition rules, not a new field or entry.
- **`policy` map (§2.1).** Terms are immutable after a grant, so loosening an existing grant in
  one step is not possible as described; who may authorise it is undefined.
- **Accepts and imports (§3).** `colophon.accept` needs a protocol-level exception from the
  tables; device and app keys, and imports, bypass the fence by design and that trust boundary
  must be stated.
- **Refusals (§5, attack 9).** Refolding can turn an agent's own later record into
  `budgetSpent`; the chain-protection claim is overstated.

Until a sound design exists, the protection that ships is narrow grants by default
([agent access](agent-access.md) §6).
It builds on [agent access](agent-access.md) §3.3, where agent policy is a rule of the tool
surface only.

## 1. Why

Agent policy says, per kind, whether an `agent` or `server` member may write it (`Allowed`), may
only propose it (`ProposeOnly`), or is never offered it (`Withheld`). Today the tool list and the
tool-call dispatcher apply it. Verifiers do not: an agent holding a `write` grant for a namespace
can sign a withheld kind through the ordinary write path, and every 0.5 reader admits it. The
only boundary a person can rely on is therefore the grant they approved, and a grant without
`kinds` is wider than the approval screen suggests.

The aim is that the safe behaviour is the default and is enforced: a person who gives an agent
"Write" on their books has not thereby let it delete a book or rewrite their notes, whichever
program the agent runs.

## 2. The rule

For a record whose author is a member of kind `agent` or `server`, in a namespace whose domain
module is known to the reader:

1. If the kind's policy is `Withheld`, the record is refused `outOfScope`, whether it is a write
   or a proposal.
2. If the kind's policy is `ProposeOnly` and the record is a write, it is refused `outOfScope`. A
   proposal of that kind is admitted as a proposal, and takes effect only through
   `colophon.accept` (§11.6).
3. If the kind's policy is `Allowed`, the grant alone decides, as now.

Members of kind `device` and `app` are not subject to the rule.

A refused record still reserves its slot in the author's chain, as other `outOfScope` refusals
do, so a refusal never forks the author.

### 2.1 Per-person adjustment

The domain's table is the default, not the limit of what a person may decide. A grant's terms may
carry `policy`, a map from kind to `allowed` or `proposeOnly`, set only by the approver:

- It may **tighten** any kind (`allowed` → `proposeOnly`; either → absent from `kinds`).
- It may **loosen** `ProposeOnly` to `allowed` for a named kind.
- It may never loosen `Withheld`. Kinds a domain withholds are the ones whose misuse cannot be
  undone or that stand for a person's own act.

The approval screen shows the three plain levels (Read, Suggest, Write); `policy` is the detail
behind "Write" for a person who wants to change it. Absent `policy`, the domain default applies.

## 3. Where each verifier applies it

| Point | Behaviour |
| --- | --- |
| Before signing (`begin_write`, the tool-call dispatcher) | Refuse to prepare the record. This is the existing role fence, extended from today's protected kinds to the full table. |
| Admission of a record from elsewhere | Apply §2 with the author's member kind and grant as of the record's cited authority, like the `kinds` check. |
| Accepting a proposal | The accept is checked as a write by its own author. An agent may accept a proposal, including its own, only if it holds `write` and `colophon.accept` for the namespace and the proposed kind is `Allowed` for it after §2.1. A `ProposeOnly` kind can therefore only be accepted by a device, an app, or an agent the person loosened it for. |
| Home | Unchanged. A home stores sealed records and does not read kinds. |
| Imports | Unchanged. Import is held only by devices and apps; imported history is signed by the importer. |

## 4. Tables

The default tables are the ones each domain module already declares for the tool surface
([reading.books](agent-access.md#81-readingbooks), [reading.saved](agent-access.md#82-readingsaved),
and "all current kinds `Allowed` except today's protected kinds" for `listening.podcasts` and
`notes`). A kind a module does not name is `Withheld`.

Because the table becomes part of what every reader must agree on, it is versioned with the
domain's reducer schema. Changing a kind's default is a schema change with the same rules as
changing a reducer.

## 5. Grants, kinds and budgets

- `kinds` is checked first, as now. Policy never widens a grant: a kind outside `kinds` is
  `outOfScope` regardless of policy.
- `policy` entries for kinds outside `kinds` are ignored.
- A refused record counts against `writes` exactly as other `outOfScope` records do today. A
  proposal counts once for the proposer and its accept once for the accepter (§11.6), unchanged.
- `conditions` are evaluated after policy.
- Links and calls (§12) made by an agent are outside this rule; they are bounded by `services`.

## 6. Version boundary and migration

A 0.5 reader admits what this rule refuses, so applying it by core version alone would let two
readers disagree about the same account. The rule is therefore tied to the account's history, not
to the reader:

- It takes effect from an authority entry that declares it (a field on the entry that also
  introduces the 0.6 layout, or its own entry; to be decided with the rest of the 0.6 authority
  changes). Records citing authority before that entry are judged by the old rule, forever.
- A reader that does not understand the declaring entry stops at it as `newerFormat`, as with any
  newer authority. No reader silently applies the old rule past the boundary.
- Records already admitted are not re-judged. An agent-signed deletion admitted before the
  boundary stays admitted; the person can see and reverse what the domain lets them reverse.
- Existing agent grants carry no `policy`. From the boundary they are read with the domain
  defaults. Hosts list, when a person first opens the account after the boundary, every agent
  whose effective rights narrowed, with a one-step way to loosen a `ProposeOnly` kind for it.
- New accounts declare the rule at genesis.

## 7. Attack cases the review should cover

1. **Direct signing.** An agent bypasses the dispatcher and signs a withheld kind. Refused at
   admission by every reader past the boundary.
2. **Proposal laundering.** An agent proposes a `ProposeOnly` kind and accepts it itself. The
   accept is refused unless the person loosened that kind for that agent.
3. **Two agents.** Agent A proposes, agent B accepts. Same rule: B needs the loosened kind.
4. **Kind confusion.** A record whose kind differs by case or suffix from a withheld kind. Kinds
   match exactly; an unknown kind in a known domain is `Withheld`, and in an unknown domain is
   already `newerFormat`.
5. **Member-kind change.** A member cannot change its kind; it is fixed by the signed request.
   A device-kind key held by an agent is a custody problem this rule cannot see, and the approval
   screen should say so when `custody` is `software` on a `device` request.
6. **Stale authority.** A record cites authority from before the boundary to be judged by the old
   rule. The existing rules on which authority a record may cite bound how far back this reaches;
   the review should confirm they suffice after the boundary entry.
7. **Batch and merge order.** A proposal and its accept arriving in either order, or an accept
   whose author's `policy` changed between the two, are judged at the accept's cited authority.
8. **Table drift.** Two readers with different tables for the same schema version. The table is
   covered by the reducer schema identifier, so a mismatch is a schema mismatch, not a silent
   disagreement.
9. **Denial of service.** An agent fills its chain with refused records. Bounded by `writes`, as
   for other refusals.

## 8. Open questions

1. Which release carries the boundary entry.
2. Whether `policy` belongs in terms or in a separate per-member record a person can change
   without re-granting.
3. Whether `server` members should follow the agent table or have their own.
