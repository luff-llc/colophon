# Colophon 0.7: the act list

Status: draft for review, 6 December 2026. This is the shared list agreed on galley issue 178.
The Marginalia app suite project drafts it. The constitution thread checks it against the model
(galley `claude/project-thread-l2yjms` @ `793ef7c`). The core thread (colophon
`claude/project-thread-y6ezxf-law-train`) wires it.

Article 9 of the constitution: every act has one name. That name is the command an agent types
and the control a person presses. This file gives each act four things:

- the **code name**: the law's act string, the CLI verb and the MCP tool;
- the **level**: use, sensitive or amend;
- whether it **can be undone**;
- the **words** a person sees.

Screens use only the words: library, key, passkey, security key, device, home, access. The code
names are for engineers.

## How acts are named

- **Record acts** are grouped by namespace: `<namespace>.read`, `<namespace>.propose`,
  `<namespace>.write` and `<namespace>.accept`. A grant lists these four at most. Each record
  operation a kind or domain defines (`addBook`, `setState`, `captureReading`, a kind document's
  kind) is a tool that maps to exactly one of them. So a grant does not change when a kind gains
  an operation.
  - `read` maps from the domain's queries and a kind's `list`, `get`, `search` and `kinds`.
  - `propose` maps from any operation sent as a §11.6 proposal.
  - `write` maps from any operation admitted directly.
  - `accept` maps from accepting or declining a proposal, which writes under the accepter's own
    access.
- **Law acts** change who may do what. In the model every one of them is an amendment, because
  grants and validators live in the law. The names below are shapes of an amendment that the
  SDKs, CLI and screens build and preview; on the wire there is one `law` entry. Each one shows
  a preview (`previewAll`) before it is signed.
- **Account acts** are use or sensitive acts on the library itself that change no law.

The tool name on MCP and in `colophon call` stays `<namespace>__<operation>`, as today.

## Record acts

| Code name | Level | Undo | Words |
| --- | --- | --- | --- |
| `<ns>.read` | use | yes (nothing changes) | "See your books" (per namespace: books, saved items, podcasts, notes) |
| `<ns>.propose` | use | yes (the proposal waits for you) | "Suggest changes to your books" |
| `<ns>.write` | use | yes (records are edits) | "Change your books" |
| `<ns>.accept` | use | yes | "Accept" / "Decline" on a suggestion |

Agent reading tools for saved items (Readwise comparison, Tawny thread): `reading.saved__text {item}` returns an item's retained article in passages, decrypted by the answering member from its blob, as the app that saved it extracted it. `reading.saved__items` with `query.search` covers titles, authors, addresses, sites, tags and article text on the answering device ([cli.md](cli.md#search-saved-articles-and-read-their-text)). Both are `reading.saved.read`. Semantic search on a server is a paid hosted service, not part of 0.7.

Namespace `machines` (disk care, Pressroom): one `fields` status record per build machine, keyed by the machine's account id. Readers trust it only when its id equals the account that last wrote it, so no input condition is needed. The words are "See your machines" (`machines.read`), "Ask a machine for room or a job" (`machines.propose`) and "Accept" / "Decline" on a delete suggestion (`machines.accept`).

## Law acts (each an amendment of the library's law)

| Code name | What the law change is | Undo | Words |
| --- | --- | --- | --- |
| `approver.add` | Gives a key the grant `approver:<key>`: it may let others in, only to the scope and services listed, only until the grant's own end, and for at most `longest` seconds at a time. It changes no law and opens nothing. Running it again replaces the grant, which ends whoever it let in | yes, by `approver.remove`, which also ends whoever it let in | "Let this agent give others access to staging" |
| `owner.add` | Another person's key joins the owners, who decide together from then on: sensitive acts and amendments need each owner. Each still reads, and a grant of their own, `owners.upkeep:<key>`, leaves each alone to seal keys to those the law lets read, change the lock after a key left, and end a member's sessions. Either calls off a waiting change, a recovery included. Refused for a key that has a place in the law already, and while an older grant lets one owner let others in alone | yes, by `owner.remove`, which needs every owner too | "Own this library with Robin" |
| `owner.remove` | Takes an owner's key out. If it was their last, the others decide without them | yes, by adding it again | "Robin leaves" |
| `device.add` | Adds the device's key to the library's validators, and to the law of each app account on that device. Where owners decide together, `beside` names the owner's key it stands in for (also for `passkey.add` and `securityKey.add`); without it the act is refused, since the new key would decide alone | yes, by `device.remove`; what it read stays read | "Let this device in" |
| `member.add` | Admits a key that asked to join: one entry carries the grant that says the key belongs, its signed request, the terms it is given and the existing epochs sealed to it. It takes a pairing confirmed for exactly that request, which `begin_approve` spends; `colophon approve` does this | yes, by `device.remove`; what it read stays read | "Let this app or agent in" |
| `member.access` | Gives a member already in more to read, suggest or write: the entry carries its new record terms and the existing epochs of what it newly reads, and a hold (`member.limit`) lets up for what it gives. `colophon access` does this | yes, by `member.limit` | "Let this app read your notes too" |
| `member.limit` | Holds a member already in to less than its terms: its grant lists the most it may read, suggest or write in each namespace (`scope`), and with `expires` its membership ends then. Its terms are unchanged. A namespace it stops reading gets a new epoch; writing it loses is closed with the records the owner approved after a final sync. Refused for a key of an app's own account (`app.access` changes that). `colophon access --read/--none/--until` does this | yes, by `member.limit` or `member.access` again | "Let this agent only read your books" |
| `member.link` | Says whose a member already in is: the entry carries the `proof` that person's own library key signed. It gives no access | yes, by `device.remove` | "This is Robin's phone" |
| `device.remove` | Removes the key everywhere it speaks. Starts a new epoch for every namespace it could read | yes, by adding it again | "Remove this device" |
| `passkey.add` | Adds a passkey as a key in the amend validator. Where it alone can change the rules it also opens the library on a new device | yes | "Add a passkey" |
| `securityKey.add` | Adds a security key as a key in the amend validator | yes | "Add a security key" |
| `key.remove` | Removes a passkey or security key. Refuses to retire the vault without a surviving slot that can rotate it, and to leave nobody who can change the rules: an owner who decides with others goes with `owner.remove` | yes | "Remove this key" |
| `app.add` | Creates an app account owned by the library (its amend validator is the library), whose law names this device's key, and grants it record acts | yes, by `app.remove` | "Let Sepia use your books" |
| `app.access` | Changes the record acts an app's grant lists | yes | "Change what Sepia can use" |
| `app.remove` | Drops the app account's grant. New epoch for what it could read | yes | "Remove Sepia's access" |
| `agent.add` | An agent account, or a bare key, gets a grant with an expiry. Propose by default, write only when chosen | yes, by `agent.remove`; what it read stays read | "Let Claude suggest changes to your books until Friday" |
| `agent.remove` | Drops the grant. New epoch | yes | "Remove Claude's access" |
| `exit.allow` | A grant for the relay's device half to answer a chat app: which namespaces, read or propose, until when. This replaces pairing scopes | **no**: data leaves the library | "Let ChatGPT see your books until …" |
| `exit.end` | Drops that grant | yes | "Stop ChatGPT's access" |
| `machine.add` | Creates an account owned by the library whose law names only the machine's key, granted `machines.read` and `machines.write`. Not `device.add`, which would let it read every namespace | yes, by `machine.remove` | "Let your Mac mini report to your library" |
| `machine.remove` | Drops that account's grant | yes, by adding it again | "Remove your Mac mini" |
| `home.add` | Grants the home's key `home.carry`: it may hold and pass on the library's sealed data. A grant, so it needs nothing new in the model. A new home comes in by the request it answered with at the address the owner gave (`begin_law_with_homes`, `colophon home add`) | yes | "Add a home" |
| `home.main` | Moves `home.order` to this home: the one that orders changes and stamps receipts. One home holds it | yes | "Use this home first" |
| `home.remove` | Drops a home | yes, by adding it again | "Remove this home" |
| `recovery.set` | Sets the recovery validator and its delay | yes | "Set up recovery" |
| `delay.set` | Sets the amend delay and the veto validator | yes | "Make changes wait …" |
| `namespace.add` | Declares a namespace and its kind documents | yes (it can be emptied, not undeclared) | not shown; done by the app that brings the data |
| `kind.update` | Replaces a namespace's kind documents under the rules in the 0.6 design | yes | not shown |
| `module.install` | Grants what a module's document asks for, each grant under the rules it names, to the key that does its work: a key let in gets an account of its own for it, as with `app.add`. The entry carries the rule documents. Kinds of record it brings are added first, by `namespace.add` or `kind.update` | yes, by `module.remove`; its records stay | "Install Scribe" |
| `module.upgrade` | Puts a new version of the document in the place of the old one: the same key does its work, and settings stay where the new version still has them | yes, by `module.upgrade` again | "Update Scribe" |
| `module.remove` | Drops the module's grants and its account. New epoch for what it could read. Its records and kinds stay | yes, by installing it again | "Remove Scribe" |
| `law.adopt` | Any other law file, drafted and previewed with `colophon law draft` / `preview` | depends on the law | "Change the rules" (advanced screen only) |

Guards from the model, applied to every law act:

- `propose` then `enact` when the law has a delay.
- `cancel` by the veto validator, which makes every statement in flight on the library stale.
- `recover` through the recovery slot after its wait.

| Code name | Level | Undo | Words |
| --- | --- | --- | --- |
| `change.cancel` | amend door (veto validator) | yes | "Cancel this change" |
| `change.enact` | the waiting statement, after the delay counted from the home's receipt | no | shown as "Takes effect on …" |
| `recover` | recovery slot | **no** | "Recover your library" |

How a law act is written today (colophon `claude/project-thread-se7vmo`): every signer signs
the statement first, then the entry. `Account::begin_law_evidence(change, keys, signers)` gives
the statement bytes, `Account::begin_law(evidence, signatures)` builds the entry, and
`Account::finish` signs and stores it, as with any other action. `begin_law_enact(proposal)`
enacts a held change. The bindings are `law_statement` and `begin_law` / `begin_law_enact` (one
`ActionKind.Law`); the views are `law_show_json`, `law_graph_json`, `law_check_json` and
`law_preview_json`, drawn by the core so the CLI and the apps show the same words. In the CLI:
`colophon law adopt|propose <file>`, `law cancel`, `law enact <proposal>`. Each named act above
is a preset that builds the new law and calls this path. Device keys sign the statement
directly. A passkey supplies a user-verified WebAuthn assertion over the statement challenge.
The core checks that evidence before it builds the entry for the second signature.

### Removing a member

A named act preview sets `endsMembership` when the proposed law drops a current
member. The same account rule chooses whose last records the owner signs. Check
this field even when `endsWriting` is empty. That list covers people and apps
who *stay* in the library with less access.

A hosted removal must first collect the departing member’s published work.
An owner who is one update behind could otherwise sign an incomplete history.
Swift, Kotlin and JavaScript finish a quiet exchange with each home against
the same local records before signing. Swift’s library screen also waits for
publication. If the home stops responding, check the local member list and
sync again before retrying removal. Other clients can publish a signed
removal on their next exchange. Work still offline on another device is excluded.

For a law with a delay, propose the change explicitly and check the proposal
before enactment. The immediate Remove action refuses to promise that access
has ended during this waiting period. With the low-level Swift `revoke` call,
the default leaves a signed change for the next exchange. Pass `publish: true`
to wait for the homes. If publication is uncertain, refresh and sync the signed
change before deciding whether any further action is needed.

### Removing a key with a vault slot

Check the held status first. A proposal leaves the current slots and access in force.
When its delay is over the device that signed it puts it in force with the new vault and
epochs in one save. If a passkey or security key must confirm its new slot, nothing happens
in the background: the person removes the key again (`removeKey` of the library
screen's model, on Swift and Kotlin) and confirms. That finishes a change that does nothing else
(`removes_key_only`); one that does more, and any change on JavaScript, is finished by its ID
(`enactChange` with `keeping`). CLI: `colophon law enact <id>`.
For an immediate removal, the signed history drops every slot that used the departing
key, including combined slots. Older signatures still need the original key descriptor.
The remaining owner rotates the vault and starts fresh epochs for all declared namespaces.
An epoch change by itself would still seal the new keys to the old vault.

Swift and Kotlin collect the law change, all surviving slots and new epochs on a temporary
owner engine before one local save. Cancelling a required passkey prompt discards that work.
The CLI can rotate sealed slots. It refuses a rotation that needs a surviving passkey and
prepares all entries before its first filesystem write. Each CLI file is atomic individually.
The terminal freeze at the end of a combine permits no new content. It preserves the source
slots so the owner can reopen and retry a failed publication without rotating an unused vault.
If publication fails, sync and inspect the recorded law and the member before retrying.
A successful local save alone does not confirm the home accepted the change.

## Account acts (no change of law)

| Code name | Level | Undo | Words |
| --- | --- | --- | --- |
| `rename` | use | yes | "Rename" (a library, a device, a key: display names are state, not law) |
| `link.make` | use (within the holder's own grant) | yes, it expires | "Let this session use … until …" (a shorter, narrower key for a browser tab or a chat) |
| `rekey` | sensitive | no | not shown; runs after a removal |
| `export` | sensitive | **no**: everything leaves | "Take your library with you" |

## Later, not in 0.7 unless Mike asks

| Code name | What the law change is | Undo | Words |
| --- | --- | --- | --- |
| `machine.offer` | On the machine's own account: grants `machines.jobs.propose` to an account in another library, with an expiry. Jobs live in their own namespace, so the grant needs no input condition | yes, by `machine.withdraw` | "Let Dana run builds on your Mac mini until …" |
| `machine.withdraw` | Drops that grant | yes | "Stop Dana's builds" |

## How this is built

Each act is a pure function from the law in force to the next law, in the `colophon-law` crate
(`src/modules/`, one file per module of a law: validators, grants, guards, recovery, actors,
places). `modules::named::build` reaches every act by its one name with one JSON object of
arguments, and refuses an argument the act does not define. The CLI, the bindings and agent
tools all call it, so the same act builds the same law everywhere:

    colophon law acts
    colophon law try app.add '{"keys": ["<key id>"], "nonce": "sepia", "scope": {"books": "write"}}'
    colophon law do  app.add '{"keys": ["<key id>"], "nonce": "sepia", "scope": {"books": "write"}}'

Decisions the build settled:

1. **Places are grants.** A home holds `home.carry`; one home also holds `home.order`. The
   model needed no change.
2. **An app or a machine is an account the library owns.** Its amend rule is the library and
   its use rule names the device keys it runs on. Its law lives in the library's own history
   and ends when the library's law stops naming it. A key such an account runs on reads and
   writes only what the library granted the account. Separation between two apps that share
   one device key is not cryptographic.
3. **The default app is not law.** Which app opens a kind of data is a `default` record in the
   `library` namespace. Changing it changes nobody's access.
4. **Passkeys and security keys change the law.** They sign the statement and the entry as
   assertions, with user verification.
5. **Irreversible acts are a table** (`exit.allow`, `export`, `rekey`, `recover`,
   `change.enact`), not a field of the model.
6. **Removing a reader starts a new key.** `colophon law try` names the namespaces; the new
   epoch is sealed only to those the law still lets read.

## What it asks of each SDK

- One call per act in this list, with that act's name: Swift, Kotlin, JS and the Rust CLI.
- `preview(<act>)` before every law act. Screens show its "newly allowed" and "newly refused" in
  the words column.
- The Access page lists who holds what from `graph()` and offers only the acts the law in force
  lets this device do.
- Concordance: one catalog entry per group (record acts, law acts, account acts) in
  `spec/colophon`, so Android and the web build from it.

## Removed by this list

`widen` (now `member.access`, `app.access` or `agent.add`), relay pairing scopes `library.read` and `library.propose` (now `exit.allow`), kinds v2
`writers` (now a condition on `<ns>.write` in a grant), and `grant`, `renew`, `revoke` and
`endSessions` as separate entry kinds.
