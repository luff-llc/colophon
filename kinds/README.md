# Kinds catalog

The record kinds that apps from any publisher share. A kind of data belongs to the library, not
to an app: these documents are the contract an app implements to read or write that kind, and a
library declares them with a `namespace.add` signed by its own key. Names describe the data,
never an app.

| Namespace | File | What it holds |
| --- | --- | --- |
| `journal` | [journal.kinds.json](journal.kinds.json) | A person's journal. `journal`: a named journal with an optional `symbol` and `tone`. `entry`: one entry: when it was written (`at`, and `day`, the local day), the `journal` it is in, its current `text`, a short `excerpt`, `feeling` (-3 to 3, 0 for none) and `feelings`, `tags`, `place`, `favorite`, `removed`. `text`: one version of an entry's words in Markdown; a new version is a new record that names the ones it was written from in `after`, so two devices never overwrite each other. `media`: a photo, video, recording, drawing or file of an entry (`role`), with its `blob` reference. `mention`: a `ref` from an entry to something else in the library, with the `label` the person saw. `template`: words to start an entry from. `passed`: a suggestion the person passed over; its `id` is the suggestion's. Declared only when the person starts a journal, never with the others |
| `library` | [library.kinds.json](library.kinds.json) | `app`: an app that has used the library (name, publisher, `link`: a URL template with `{namespace}`, `{kind}`, `{id}` and `{anchor}`, the anchor as base64url JSON). `default`: the app that opens a namespace's records and is its only writer on a device; the record `id` is the namespace name and `app` is an `app` record id |
| `library.devices` | [library.devices.kinds.json](library.devices.kinds.json) | What each device decided, signed by that device and read only from records it authored: `pair` (ID `pair:<member>:<earlier library>:<kept library>`) holds the person's `choice` (`notNow`, `separate`, `bringIn`), `bringing`, `broughtIn` and `working` (`earlier` or `kept`: the side Keep Them Separate took) for a pair of libraries; `nudge` (ID `nudge:<member>`) holds the passkey nudge's `count` and `lastMs`. Replaces the app files that held them |
| `library.names` | [library.names.kinds.json](library.names.kinds.json) | One `names` record with ID `names` maps account, controller and member IDs to display labels. The v2 writer rule requires a controller-linked member. |
| `connections` | [connections.kinds.json](connections.kinds.json) | `connection`: two `ref`s, an optional `relation` (`related`, `supports`, `challenges`, `expands`), the person's own `reason`, and `via` (how it was made). A connection holds references and the person's words only, never a copied title or quote |
| `library.purchases` | [library.purchases.kinds.json](library.purchases.kinds.json) | `purchase`: a proof of purchase kept for every app the library lets in: `app` (the bundle that bought it), `product`, `jws` (the App Store transaction JWS) and `renewal` (the renewal JWS while in grace); the record `id` is the original transaction ID. An app purchase covers its kind of data, a rented home the whole library; paid services verify the proof themselves |
| `library.tiers` | [library.tiers.kinds.json](library.tiers.kinds.json) | `tier`: from where one part of the library can be opened: `local`, `tailnet`, `tunnel` or `public`. The record `id` is the namespace the tier is about; a namespace with no record is `local`. Only a controller-linked member writes it. A tier grants nothing |
| `reading.projects` | [reading.projects.kinds.json](reading.projects.kinds.json) | `project`: a reading project the person names (a years-long collection or a theme): `name`, `about`, `form` (`ordered`: read in its order, `selective`: read what you choose), `archived`. `entry`: one item in a project, a `ref` to a book (or, later, an episode or an article) with an optional `position` (its place in an ordered collection), the person's `note`, and `removed` (records are never deleted). An entry holds a reference only, never a copied title |

A new library declares every namespace above except `library.names`, `library.tiers` and `journal`:
those three are declared by name when they are wanted (`colophon namespace add journal`). A
declaration changes the library's rules, and an older app or tool that does not know the new part can
be shut out of a library it already opens, so a part joins the defaults only after every shipped
client is known to accept it.

Rules:

- App-specific data goes in the app's own namespace and points at shared records with `ref`;
  never add fields to a shared kind (the format is closed).
- A `ref` is not access. A reader resolves it through its own grant: shown, missing, not allowed,
  or content not available.
- Changing a namespace's `default` changes no access by itself. A default app needs `write`.

The four built-in namespaces are still compiled into the core and publish their contract as the
JSON Schema their modules export (`DomainModule::operations` and `queries`, listed by the CLI and
the MCP server): `reading.saved`, `listening.podcasts`, `reading.books` and `notes`. The first three
answer the shared `marks` query (`crates/colophon-core/src/domains/marks.rs`).
