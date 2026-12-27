# Colophon 0.6: design around the primitives

Status: working design, 2 December 2026. This replaces `colophon-0.6-scope.md` (21 November) as
the statement of what 0.6 is. It is written from the primitives, not from the code that exists.
Where the code differs, the code changes.

## The one sentence

An **account** is a thing with its own authority and its own state. Its **controllers** have the
final say; its **members** act within **grants**; its **records** are encrypted and typed by
**kind**; its **homes** store and relay but decide nothing; and anything outside it checks a
**signed call** rather than asking a server who someone is.

## Primitives

| Primitive | What it is | Rule that must hold |
| --- | --- | --- |
| Account | The unit of ownership: a person's library, or a project | Its identifier and history verify with no server. It is not owned by an app, a company or a host |
| Controller | A key that can change the account's rules | At least two by default, and at least one that is not bound to any web domain, so no relying party or vendor can lock the account |
| Member | A device, app, agent or server that acts in the account | Holds its own key. Has exactly the grant a controller approved. Can be removed by a controller without anyone's cooperation |
| Grant | What a member may read, write and call, until when, under which conditions | Narrow by default. A member can pass on only less than it holds |
| Record kind | A named type of record with a schema and a merge rule | Defined outside the core, by any app. The core stores, orders and encrypts; it does not know what a book is |
| Namespace | A group of record kinds encrypted under one key line | Can be added after the account exists, by its controllers |
| Home | A host that stores encrypted objects, orders the authority history and relays live traffic | Replaceable. An account can add a home, move to it and drop the old one, with the old one offline |
| Live cell | Small, short-lived shared state (now playing, presence, a claim on a task) | Never the source of truth. Lost cells cost nothing but a refresh |
| Signed call | A request a member signs, bound to the account's current history | Any server can verify it with the account's history alone. This is how apps, Galley and agents authenticate |
| Export | Everything the account holds, in a documented form | Complete, readable without Colophon's code, and enough to rebuild the account elsewhere |

A project is an account: its stakeholders are controllers, contributors and agents are members,
its board, decisions and evidence are record kinds, and Galley is a coordinator that holds a
member grant, not the place the project lives.

## What 0.6 removes

No user holds data that needs these. One upgrade tool is written after the design is final and is
tested against the owner's own library.

- Every format before 0.5: the library code at the crate root, `legacy_draft1`, the 0.1 to 0.4
  conformance sets, `ColophonMigration`, the 0.4 `Library` entry in `js/`.
- The `/4` upgrade and Swift-library succession inside 0.5 (`history/upgrade.rs`,
  `history/succession.rs`, `history/swift.rs`, `write/succession.rs`, `account/moving.rs`, the
  Swift slot and copy modules).
- The four record domains compiled into the core. They become record kinds shipped as data and as
  small libraries beside the core. (Not removed yet: see item 3 below.)

## What 0.6 adds, in order of need

1. **Create or join, one call.** `open(account?)` in every SDK: with nothing, it creates an account
   with a passkey controller and a second, domain-free controller (a recovery key the person
   keeps); with an account identifier and a home, it asks to join and waits for approval. No app
   needs another app to be installed first.
2. **Headless members.** A CLI or server holds a file-protected key, asks to join, is approved
   once, and then reads and writes within its grant. This is how agents get access. (Keys and
   call checking are on this branch; the join request from an identifier is not.)
3. **Record kinds outside the core.** A kind is a document: name, version, typed fields with
   bounds, required fields, a size bound and one merge rule. The core validates and merges by
   rule name. No code runs from a kind document. The original version 1 is closed:

   ```json
   {"name": "item", "version": 1, "merge": "fields",
    "fields": {"title": {"type": "string", "max": 200}, "updated": {"type": "timestamp"}},
    "required": ["title"], "maxBytes": 2048}
   ```

   - Field types: `string`, `integer`, `boolean`, `bytes` (base64), `timestamp` (the protocol's
     date), `id` (another record's `id`), `list` with `of` one of those, and `json` (an object
     the core stores and never reads). `max` bounds bytes for `string`, `bytes` and `json`, and
     length for `list`.
   - Merge rules: `replace` (one record per `id`; the latest operation holds all of it),
     an operation that carries no field still replaces what was there),
     `fields` (one record per `id`; each field holds the value of the latest operation that
     carried it; the record is listed once it holds every required field; `null` for a field that
     is not required takes its value away) and `append` (every
     operation is its own item, never merged). "Latest" is the fold order the core already
     has: clock, then author, then operation ID. `set` and `counter` are not in the format.
   - After 0.6.0, version 2 adds an optional closed `rules` object. `transitions` maps a field
     to previous values and allowed next values. The empty source supplies the initial choices
     when the prior field is absent or holds an empty string. Allowed next values are nonempty.
     `requiredWhen` maps `field=value` to fields that must exist in the resulting record.
     `writers` maps a field to member IDs, `any`, `controllers`, or `maker`: the author of the
     record's first accepted write. An accepted proposal meets the rule through its author or
     through whoever accepted it. `maker` keeps honest writers apart and is no protection from a
     hostile one: first means first in fold order, and a writer picks its own clock. Where a write
     by the wrong member would do harm, use `controllers`. A member proves controller
     standing with a same-account member link. The authority cited by the operation determines
     that standing. A replace cannot clear a transition field or bypass its writer rule.
     When the import that made a record is withdrawn, whoever wrote it next is its maker. A maker is
     a member, so a device and not a person: what the phone wrote, the laptop cannot change.
     `controllers` are only the owner's own devices whose link to the owner's account is signed.
     `basis` names a declared `id` field, in a `fields` kind only. Each write to a record that
     exists carries there the operation that last wrote it (`updated.operation` in answers), and
     the first write of a record leaves it out. A write based on anything else is rejected, so of
     two agents that take the same request one gets it and the other is told (`outdated`).
     `basisFree` lists fields a write may change without naming a basis, if it changes no other, such
     as the one that cancels a request: it always counts, and the next write by whoever had not seen
     it is rejected. Rejected writes and withdrawn imports are no basis, and a write that sorts before
     the one it names is rejected. Fold order is clock, author, ID, and no home changes it, so a write
     made at the same time or offline can still arrive and sort first. Before doing what cannot be
     undone, sync, and write to the record once more: that write is accepted only if the first one
     stands. `once` lists fields that keep the first value they get: a write that changes or clears
     one is rejected, whoever makes it. Like every rule it needs a kind document of `version` 2 or
     more, so a kind that wants one starts there.
     `basis`, `basisFree`, `once`, `maker`, a kind's `language` and a `null` that takes a field away
     came with 1.0. An app from before it refuses the whole entry that declares such a kind, and
     syncs nothing in the library after it, so they are written only in 1.0 libraries, as are a law
     that asks a rule and a member link without a home's address. This keeps apps from doing it by
     accident. It is no protection from a member with a build of its own.
   - Every reader with the namespace key checks the rules at the operation's position in fold order. An SDK
     refuses an invalid write before signing. An invalid signed payload increments `invalid`
     and leaves the record alone. Homes verify the signed kind authority without opening records.
   - `kind.update` needs the control rule and carries the namespace and complete replacement
     document. A higher version can add optional fields, widen bounds, or add allowed
     transitions and writers. The merge rule, required fields and existing conditions stay
     fixed. What was accepted before must be accepted after, so a new rule can only name a field
     added in the same version: `once`, `transitions`, `writers` (but for `any`) and `requiredWhen`
     (by the field it tests) are refused for a field that was there. `basis` is given in the
     kind's first version or never. `basisFree` can gain names and lose none. From 0.7 a `kind.update` can also add a kind the namespace does not declare yet (at
     most 64 per namespace); records citing authority before it find no such kind. Each operation uses the document at its cited authority. Updates in the v2 format
     can use versions 3 and higher. A v1-only reader answers `newerFormat` on the new entry kinds.
   - Queries are `read`, `kinds`, `get {kind, id}`, `list {kind, limit, cursor}` and
     `invalidOperations {}`. The last query lists each operation the kind fold rejected,
     with its ID, record, author, kind and reason, in fold order. The reason's `code` is
     `outdated` (another write to a record with a `basis` came first), `rule`, `payload` or
     `unknownKind`. These results can change
     when a reader learns of an earlier concurrent operation.
   - A suggestion of several records, kind `colophon.suggest`, is one operation at level `propose`
     in one namespace of a 1.0 library, so one accept or decline names all of it:
     `{"from"?: {"pairing", "name"}, "list"?: {"id", "title"?}, "children": [{"kind", "payload",
     "was"?, "ifThere"?}]}`, with 1 to 64 children and at most 1 MiB. `from` is the chat app's own
     claim; what the library knows is the member. A reader takes `list.id` and the records' IDs as they stand and never
     computes them again: whoever writes a list may choose others. A member may suggest only kinds it could suggest
     alone, and none that begins with `colophon.`. Accepted, the children take effect at the place of
     the accept, in their order, each under an ID of its own: 30 hex digits of
     SHA-256(`colophon/suggest-child/1`, a line break, the suggestion's ID), then its place in two.
     Where the namespace has kind documents: if one breaks a rule of its kind there, or is of a kind
     the namespace does not declare, none takes effect, on any reader; `invalidOperations` names the
     first such `child`.
     `"ifThere": "skip"` leaves a record alone that is there by then, which every reader works out
     from the same order; a record is there once any write to it counted, even while it lacks a
     required field. Neither `ifThere` nor `was` goes with a child of an `append` kind, where every
     item is a record of its own: readers count that as a payload that does not fit. `was` names fields and their values (`null` for a field that is not there), or is
     `null` for no record. Only the device that accepts compares it, with what it holds at that
     moment, and refuses to sign (`outdated`): judged by readers, a change that arrives late would
     undo what people have acted on. Where a clash has to be settled by everyone, the kind needs
     `basis`. Then each record can be in a suggestion once, since a second child can't name the first.
     A module's namespace (books, notes, saved links, podcasts) has no kind documents, and there a
     suggestion is not all or nothing for readers: each child folds by itself, as if it had been
     suggested alone, and one that conflicts or can't be leaves the others standing. The device that
     accepts tries them all first and refuses to sign if one would conflict or have no effect. So a
     part can be left out only by a change this device had not seen, or by a member whose build does
     not check. Neither `was` nor `ifThere` goes there: a module compares versions itself (`expect`
     in books).
   - The four built-in domains are still compiled into the core and are chosen by namespace
     name when a namespace has no kind documents. Converting them is not done.
   - Examples in use: `docs/domains/board.kinds.json`, `docs/domains/typeset.kinds.json`.
4. **Namespaces after creation.** A controller-signed `namespace.add` starts each new namespace at
   epoch 1, sealed to the vault. The version-2 authority form, `namespace.add.v2`, carries v2 kind
   documents. Its format can also grant existing current members access to the new namespace
   (each declaration lists its members and their access, with one matching epoch seal per
   recipient and the vault seal), and readers accept that, but writers no longer produce it:
   a new namespace opens to an existing member with `widen` after it is declared (working
   choice, 6 December 2026, so there is one way to do it). The normal control rule applies. Existing grants on other namespaces
   retain their bounds. An older reader stops at the new entry with `newerFormat`.

   ```json
   {"kind": "namespace.add",
    "namespaces": [{"namespace": "board", "kinds": [ ...kind documents by name... ]}],
    "epochs": [{"namespace": "board", "epoch": 1, "seals": {"<vault id>": {...}}}]}
   ```

   It needs the control rule, is refused while the vault is retiring, and is closed: any other
   field, a seal to anyone but the vault or a name already declared is `malformed`. Because the
   kinds ride in the entry they are ordered in the authority history and the same for every
   member and home. `kinds` may be empty for a namespace a reader knows by name.
   A build from before this entry stops at it (`newerFormat`) and records the stop in its
   checkpoint. The checkpoint format is 9 for that reason: a device rebuilds an older checkpoint
   from its retained objects, and a home folds its own again from the objects it holds when it
   loads, so the recorded stop is gone after the update. An operator deploys the new home
   module and does nothing else. The home kept nothing of the entry it refused, so that
   entry has to be uploaded to it again.
   An existing member reaches the new namespace through a `widen` entry (5 December 2026,
   spec 0.5 section 9.4a): same signers as a grant, it adds or raises `records` entries and seals
   every epoch of each newly readable namespace to the member. It never narrows (to narrow,
   revoke) and needs no new key, so an app that adds a kind of data costs no re-approval on
   every device. A record is judged by the access in force at the authority sequence it cites,
   so a later widen never admits an earlier write.
   A project also stores a controller-approved `member.link` attestation. The person's controller
   signs the person and project account IDs, the project member ID, and a pin to the person's
   history. The project fold stores foreign links unverified. Only verified same-account links
   can establish `controllers` writer standing. Before showing a foreign link, the JS session's
   `linkedPerson(memberId)` must verify the proof against the person's history and a fresh
   signed head from the person's home. The CLI shows the verified link in `members`.
5. **Live cells in apps.** The 0.6 sessions, cells and stream already exist; 0.6 ships them in
   use: now playing in Taupe, reading now in Tawny, presence and claims for agents.
6. **Export.** One command and one SDK call writes the authority history, the decrypted records
   by kind, the kind documents and the member list.
7. **`colophon` CLI.** Local home, development account, request, approve, read, write, export.
   This is the "as easy as a hosted backend" test: empty project to a synced write on two devices
   in about fifteen minutes with no LUFF server.

## Where a member's key lives

One rule for every kind of session: it is a member with its own key and its own grant, approved
once by a controller. Only the place the key lives differs.

| Session | Where the key lives | How it is approved |
| --- | --- | --- |
| CLI or server on a machine | A file in a private directory (the platform key store later) | It prints a request; a controller approves it once |
| A hosted coding agent (Devin and similar) | Made on its own machine, kept in its secret store or a persistent directory | Same |
| A phone or desktop app | The device key store | In the app, or by another device |
| A session started from an app | The app hands it a narrower grant that expires | In the app |
| A chat session with no disk | It cannot hold a key. An adapter (an MCP server) is the member, with a narrow grant per conversation that expires | A controller approves the adapter once, then each conversation's scope |

The adapter in the last row can read what its grant covers, so whoever runs it is trusted with
that much. Run it on hardware the owner controls.

### The device is the member; apps are not (3 December 2026)

Until now every app asked to join as its own member (`kind: app`) with a key in its own
Keychain, and Tawny, Sepia and Fawn found the account through a file Taupe wrote into an App
Group. That made every app depend on Taupe and put one row per app in the member list. It is
replaced by this:

**One member per device, of kind `device`.** Its key and a short note of which account it
belongs to live where every app from the same publisher on that device can reach them, and
nowhere else. An app has no identity in the account. Approving a device once admits it;
removing it removes every app on it.

| Platform | Where the device key lives | Reach |
| --- | --- | --- |
| iOS, iPadOS, visionOS, macOS (signed) | One Keychain access group, `<team>.works.luff.device`, named in each app's `keychain-access-groups` entitlement. Items are this-device-only and never synchronised. The signing and agreement keys are Secure Enclave keys; the Keychain item holds their handles. Simulator and debug builds hold software keys in the same group | Any app signed by the team. No App Group, no other app installed |
| Android | Not possible in the same form: a Keystore key belongs to one app, and `sharedUserId` is deprecated and cannot be added to an app that has shipped. Each app keeps its own non-exportable Keystore key and is its own member, labelled "<app> on <device>". The first app makes the library at once with its own Keystore owner key, as on Apple; the person's passkey, added after, gives the library its home and lets each later app in once (one system prompt in that app). Apps find the device's library through the other LUFF apps installed, over a provider that answers only apps signed with the same certificate; it passes the library ID, home and passkey ID, and for a library without a home its authority objects, which the receiver verifies. No key passes between apps (`ColophonDevice`, `AndroidDevice`; decided 5 December 2026, below) | Per app |
| CLI, server, agent | Unchanged: a file in a private directory | One process |

The access group holds three things: the device key, the per-account key that seals saved state,
and the **account note** (account identifier, home address, home label). Nothing else is shared.
Each app keeps its own copy of the records and its own session files in its own container.

**How an app opens, with nothing else installed.** One call, `ColophonDevice.open`:

1. Read the account note. If there is one and this app has local state, restore.
2. If there is a note but no local state (an app installed later), fetch the history from the
   home with a read signed by the device key. The device is already a member, so the app opens
   with no approval and no sign-in.
3. If there is no note, the app offers two things. **Create**: a new account with the passkey
   controller and the recovery controller, this device as its first member, then write the note.
   **Join**: the person gives an account identifier and a home (typed, pasted or scanned); the
   device key signs a request; the app waits until a controller approves it (the passkey in this
   app, another device, or the CLI), then writes the note.

**Scope.** The device has one grant. A device asks for every namespace the publisher's apps use
(`deviceNamespaces`), so an app installed later is already covered. Each app opens only the
namespaces it names; that is tidiness, not a boundary, because apps that share a key can each do
whatever the key can. The boundary is the device grant, and a controller can narrow it at
approval. If an app needs a namespace the grant lacks, the device asks again with wider terms.

**One writer per namespace on a device.** A member has one author chain per namespace, and a
forked chain is refused. Two apps on one device, each with its own copy of the records, must
therefore not both write the same namespace. Today no two apps do (podcasts, saved, books and
notes each have one app). If that changes, those apps share one record store; it is not solved
by giving apps keys again.

**The member list** shows one row per device: its name ("Mike's iPhone"), kind Device, what it
may use. Which apps are installed on it is not account state and is not shown.

**Deleted, not kept beside the new path:** the App Group account pointer, history copy and join
folder (`group.org.luff.library/Colophon/…`); the `SuiteJoin` package and its web twin's
app-to-app parts; Taupe's suite approval sheet and pointer publishing; "Your library lives in
Taupe" and the `taupe://` hand-off in Tawny and Sepia; per-app member keys
(`KeychainKeys(service: <bundle id>)`); `EnrollmentPolicy.deviceOnlyAppGroup`; `kind: app` as
the default for an app session.

Decided by default on 3 December (the first option of each); the owner may revisit:

1. Device grant: every namespace the publisher's apps use, narrowed by the approver if wanted;
   or only what the first app needs, widened by a second approval when another app arrives.
2. Android: per-app members, each let in by the passkey. Decided by the owner on 5 December 2026: "Each app would
   have app key, but the master key that grants the permission should be the passkey". Not taken: one software key
   sealed in each app and copied between apps (no hardware binding); a Keystore key lent by the first app with Android
   16's `KeyStoreManager.grantKeyAccess` (Android 16 only, and every app loses the library when the first is removed);
   one app signing for the others through a bound service. The member list groups nothing: removing the phone means
   removing each app's row. A security key added as a second controller hardens the synced passkey.
3. Whether the member list should say which apps use a device. It would need each app to write
   a small record; nothing needs it today.

## Rules for formats

- A format version is closed. An unknown field under a known version is `malformed`. A new field
  needs a new version, and a reader that meets a version it does not know answers `newerFormat`.
  Only controllers can raise the version, so a member can never stop other readers.
- One unreadable entry never stops a library (6 December 2026, galley issue 178). A home that
  cannot read an authenticated authority entry sets it aside: it refuses it with `newerFormat`,
  remembers when it first saw the signed body, and keeps serving the library. The home
  stores no entry bytes and neither serves nor applies the entry. Its HTTP refusal includes
  `Colophon-Diagnostic` and, when the required release is known, `Colophon-Required-Version`.
  The device keeps the entry, reports a warning and offers it again on later passes. After
  an upgrade the home verifies the entry again and uses the remembered sighting for the
  300-second deadline on immediate entries. A final layout raise still stops a home. A stopped device
  keeps its verified reads. Its writes say "Update to Colophon <version> to keep writing to this
  library" when the entry identifies a required release, or ask for a newer Colophon otherwise.
- Every signed object names its algorithms. Nothing is implied by the version alone.
- Identifiers are derived from keys and content, never assigned by a host.

## Display names

An account can declare the catalog namespace `library.names` and publish its `names` record.
The default kinds-v2 writer rule lets a member with write access and a verified local controller
link change labels. Readers need ordinary read access to this namespace. Account IDs, key IDs,
grants and trust records keep their existing meanings when a label changes.

## Compatibility with wider standards

We are not the only ones building this. The plan is to keep our own formats small and leave
seams, then add a mapping when something on the other side needs it. Nothing below is built in
0.6 unless marked. Each mapping must be checked against the current text of the standard before
work starts; the notes here are from memory.

| Area | Standard | Seam we keep now | Mapping later |
| --- | --- | --- | --- |
| Human keys | WebAuthn passkeys | Already used. The domain-free second controller removes the single relying-party dependency | Passkeys from more than one relying party as controllers |
| Member and account identifiers | DID (`did:key`, `did:web`) | Member keys are plain P-256 public keys; the account identifier is a digest of its first entry | Show a member as `did:key`; publish an account at a `did:web` document that points at its homes |
| Grants | UCAN, ZCAP-LD | A grant is: issuer, audience, resources, actions, expiry, conditions, and may be narrowed when passed on. Keep exactly those fields | Export and accept a grant as a capability token |
| Signed calls | HTTP Message Signatures (RFC 9421), DPoP (RFC 9449) | A call covers method, path, body digest, time and a nonce. Keep the covered set a subset of what RFC 9421 can express | Carry the same signature in `Signature` and `Signature-Input` headers |
| Sign-in to third parties | OAuth 2.1, OpenID Connect | A signed call is proof of key possession | A small issuer that turns a signed call into a token, run by anyone, for services that only speak OAuth |
| Encryption to members | HPKE (RFC 9180) | Already used | None needed |
| Group keys | MLS (RFC 9420) | Namespace key lines are behind one interface (`rekey`, wrap to member) | Replace the key line with MLS if groups grow past what rewrapping handles |
| Signed objects | JCS (RFC 8785), COSE, JOSE | Canonical JSON with a stated algorithm | A COSE or JWS envelope around the same bytes |
| Record kinds | JSON Schema; AT Protocol lexicons | Kind documents are JSON Schema plus a merge rule name | Publish kinds as lexicons; read AT Protocol records of a matching kind |
| Homes | AT Protocol PDS, Solid pods | A home is an object store plus an ordered log, reached over HTTP | A home that also serves an account's public kinds as a PDS |
| Agents | MCP, A2A | An agent is a member with a grant. MCP is an adapter in front of a member, never the authority | An MCP server generated from the kind documents a grant covers |
| Agent payments and mandates | AP2 | A grant can carry conditions (limits, expiry) | Express a spending mandate as a grant condition |
| Evidence and provenance | in-toto, SLSA, C2PA, Sigstore | Records are signed by the member that wrote them | Attach attestations as a record kind; log account heads to a transparency log |

Two choices follow from this table and are made now, because they are cheap today and costly
later:

1. Grants keep the capability shape (issuer, audience, resources, actions, expiry, conditions,
   narrowing only). Nothing in a grant refers to a LUFF service by name.
2. Kind documents are JSON Schema with a merge rule, stored as records in the account, so the
   export describes itself.

## What stays out of 0.6

Metering and entitlements, cross-account receipts, a module host that runs third-party code,
QUIC transport, a second implementation. Each waits for an app or customer that needs it.

## How we know 0.6 is done

The outcomes in the LUFF program, on real devices and sessions: a new app syncs on two devices
with no LUFF server; an agent session reads the book library after one approval in Sepia; an
episode playing on one device continues on another at the same position; Tawny works with no
other app installed.
