# Colophon CLI

## Install

`colophon` is one Rust binary, shipped two ways from one commit.

- **npm or Bun.** A release has `colophon-cli-<version>.tgz` (`@colophon/cli`, a small launcher) and one
  `colophon-cli-<platform>-<arch>-<version>.tgz` per platform built (`@colophon/cli-darwin-arm64`,
  `-linux-x64`, ...) holding the binary. Install the launcher with your machine's package, by absolute path:

  ```sh
  npm install -g /abs/colophon-cli-darwin-arm64-<version>.tgz /abs/colophon-cli-<version>.tgz
  # or: bun add -g /abs/colophon-cli-darwin-arm64-<version>.tgz /abs/colophon-cli-<version>.tgz
  colophon --help
  ```

  The launcher runs the binary with your arguments, streams, exit code and signals unchanged.
  `COLOPHON_CLI_BINARY` points it at another binary. Build both packages from a checkout with
  `bash scripts/package-release.sh --only cli,cli-native` (each machine builds its own platform).
- **Cargo.** `cargo install --locked --path crates/colophon-cli` from a checkout.

## Kinds and member links

`colophon kinds update <namespace> <file>` replaces one kind document of a declared namespace
(the file holds one JSON object with its `name`), signed by the library's key. From 0.7 a
document whose name the namespace does not declare yet adds that kind (at most 64 per
namespace); records written before it still find no such kind.

A member of a project library can be linked to the person it acts for. In the person's own
library, `colophon members link <member> --project <project library ID>` prints a proof. In the
project library, `colophon members link <member> --proof <proof>` checks it against the person's
history at the home the proof names, then keeps it; `colophon members` shows the person beside
the member, checked again each time. The person's home must serve their history to anyone, so
make the person's library with `colophon create --history public`.

## Fifteen minutes on a local home

`colophon` is one Rust binary (`crates/colophon-cli`). Use Rust with its wasm target and
Bun for the local home. From the checkout root, build the CLI and the home module.

```sh
cargo build --locked --release -p colophon-cli
cargo build --locked --release --target wasm32-unknown-unknown -p colophon-home-wasm
```

On the studio Mac, run the builds in the shared Colophon pressroom lane. Start
a loopback relay with a provisionable slot. The public URL is also the signed call
audience and uses HTTPS on the default port. If binding port 443 needs privileges,
terminate TLS there with a local proxy to an unprivileged relay. Keep open
provisioning on loopback.

```sh
mkdir -m 700 .cli-relay
(umask 077
 bun relay/server.js home-key > .cli-relay/home.jwk
 openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
   -addext subjectAltName=DNS:localhost -keyout .cli-relay/tls.key -out .cli-relay/tls.crt)
cat > .cli-relay/relay.json <<'JSON'
{"host":"127.0.0.1","port":443,"dataDir":".cli-relay/data","tls":{"certFile":".cli-relay/tls.crt","keyFile":".cli-relay/tls.key"},"provision":{"enabled":true,"prefix":"https://localhost/v1/libraries/","gate":"open"}}
JSON
COLOPHON_HOME_KEY_FILE=.cli-relay/home.jwk \
COLOPHON_HOME_WASM="${CARGO_TARGET_DIR:-$PWD/target}/wasm32-unknown-unknown/release/colophon_home_wasm.wasm" \
  bun relay/server.js --config .cli-relay/relay.json
```

Install the package as shown above. In another shell at the checkout root:

```sh
export SSL_CERT_FILE="$PWD/.cli-relay/tls.crt"   # trust the local home's certificate
colophon() { "${CARGO_TARGET_DIR:-$PWD/target}/release/colophon" "$@"; }
home=https://localhost/v1/libraries/project1
colophon --dir .owner create --home "$home" --namespaces notes   # plus the shared catalog; --no-catalog leaves it out
account='<account from create>'
request=$(colophon --dir .agent request --account "$account" --home "$home" \
  --role agent --label 'Project agent' --read notes)
colophon --dir .owner approve "$request" --read notes --expires 7d --yes
colophon --dir .owner write notes note.put '{"id":"first","text":"Hello"}'
colophon --dir .owner read notes
colophon --dir .agent read notes
```

## An agent on another machine

Give it the account ID and internet-reachable HTTPS slot URL from `create`. It
runs `request` and pastes the single output line back to the owner over a channel
where the owner can identify the sender. The line contains a signed request and
public keys. The owner runs `approve` with the intended limits. The agent then
runs `read` in its original directory. It fetches verified admission from the home.

`approve`, `access` and `keys add` print what they would do and ask before they sign. With no
terminal to ask on (a script, an agent) they change nothing unless given `--yes`; `--dry-run`
prints the preview and stops. For `keys add`, the preview checks the device’s proof against the
request and reads the local snapshot. Confirmation syncs the library before applying any change.

An owner command that changes the library (`approve`, `revoke`, `access`, `keys add`, `namespace
add`, `write`, `import`, `law adopt` and the like) holds the owner's run lock from start to end, so
a second one started meanwhile is refused with "another owner command is changing this library"
instead of running between its steps. `colophon version` (or `--version`) prints the version and
the commit the CLI was built from.
For a token-gated relay, set `COLOPHON_PROVISION_TOKEN` for the owner’s `create`.

`say` and `inbox` use `notes`. `--to` filters inbox display. Anyone with read
access to `notes` can read the records. Save an inbox cursor to resume after
that operation in the current fold. `--watch` follows the home's stream and
exchanges when a record changes; see "Watching and the call allowance". To use
`sign`, both `request` and `approve` take `--service <audience> --purposes <p,...>`.
With namespace flags, approval caps access per namespace. With neither flag it
allows the requested records at up to read or write. `members` shows the SDK’s
aggregate record access.

## Before reducing an app’s access

Use `law try <act> <json>` or `law preview <file>` to inspect the last verified local
copy without sending pending edits. In JSON, `endsWriting` lists the member,
namespace and permission (`write` or `propose`) each continuing member would lose.

Sync any other devices whose offline work should be kept. Then run `law do`,
`law adopt` or `law propose`. When permissions in that list would end, the CLI
asks before syncing this device and then the owner. In a script, pass `--yes`
only after reviewing the change. Without approval the command exits with
`usage` (1) before contacting a home. A failed final sync stops signing. If the
permissions change during sync, review the change again.

The owner signs the set of records received by that point. The last approved
playback position is saved with the change so losing its replaceable copy
doesn’t lose the position. A delayed proposal fixes the set when signed. The
receipt gives the proposal ID for `law enact <proposal>` after the delay.
Enactment first syncs the owner replica to find the recorded proposal. If
the signed proposal ends writing, the CLI asks to sync this device again
(`--yes` for scripts). Pause playback first. A new playback position or other
new work in the affected permissions requires cancelling, syncing and proposing
again. Edits still offline elsewhere stay excluded even if access returns.

A single change can name up to 15,405 record digests. The whole authority body
must also fit in 1 MiB. Narrow fewer permissions at once if the change is too
large. If one permission alone exceeds the limit, leave the change pending
for review. The command never truncates the record list.

If the change was saved locally but publication is unconfirmed, run
`colophon --as <account>/owner sync`. Resolve any warnings and inspect
`law show` as that owner before repeating the change.

## Watching and the call allowance

A home keeps a row for every signed call for about two hours and gives each member
a share of that table: 65,536 rows divided by the account's controllers and members
on the reference home, and never fewer than 64. A member that has used its share is
answered `429 {"result":"refused:window"}` with `Retry-After` until its oldest row
expires. A command then fails with `refused:window`, a message that says the call
allowance is used up, and the time to retry (`retryAt` with `--json`). This is not
the call's own time window, which is a 403 with the same result name.

`inbox --watch` therefore does not poll. It opens the home's stream with one signed
call and exchanges only when the stream reports a change, so an idle watch spends
nothing. As a floor it exchanges once every 15 minutes for one namespace (7.5
minutes more for each further namespace of the directory), about 16 signed calls in
two hours. If the stream cannot be used, it polls after 5 seconds and waits twice
as long each time nothing new came, up to the same floor. When the allowance is used
up, the watch prints one line to stderr with the time it waits until, and goes on.

## Namespaces with your own record kinds

An account can gain a namespace after it exists. Its record kinds are JSON documents, not
code: each names its fields and types, the fields a record must hold, a size bound and one
merge rule (`replace`, `fields` or `append`; the format is in `docs/colophon-0.6-design.md`,
item 3). The owner signs them into the account's history, so every member and home holds the
same documents. Two kind files in use are `docs/domains/board.kinds.json` and
`docs/domains/typeset.kinds.json`.

```sh
colophon --dir .owner namespace add board --kinds docs/domains/board.kinds.json
colophon --dir .owner namespaces
request=$(colophon --dir .agent2 request --account "$account" --home "$home" \
  --role agent --label 'Board agent' --write board)
colophon --dir .owner approve "$request"
colophon --dir .owner write board item '{"id":"ship-06","title":"Ship 0.6","state":"open"}'
colophon --dir .agent2 write board item '{"id":"ship-06","state":"doing","owner":"Board agent"}'
colophon --dir .agent2 write board message '{"to":"Owner","text":"Picked it up"}'
colophon --dir .owner read board
colophon --dir .owner read board get '{"kind":"item","id":"ship-06"}'
colophon --dir .owner read board list '{"kind":"message","limit":20}'
```

- `namespace add` needs the owner directory. Running it again with the same file changes
  nothing; a name already declared with other kinds is `refused:conflict` (change or add a
  kind with `kinds update`). Without `--kinds`, a namespace the library already declares is
  only given to this machine's device, for example one another tool added.
- No existing member gains the namespace: a grant is never widened. A member that should
  reach it runs `request` in a new directory and is approved again. For the owner directory
  the command does this itself: it makes a fresh member key (in `member-<n>/`), approves it
  for the directory's namespaces and the new one, and revokes the directory's previous member.
- `write` refuses a kind the namespace does not declare and a payload outside its kind
  document (`malformed`) before anything is signed.
- `read <namespace>` prints the admitted operations and, under `state`, the merged records by
  kind and the count of signed operations that fit no document (`invalid`). `get` returns one
  record or `null`. `list` returns a page (`limit` 1 to 200, default 50) and `nextCursor`.
- Under `fields`, two members can write different fields of one `id` and both read one
  record. Under `append`, every write is its own item with the operation ID as its `id`.

### Display names

Install [the names kind](../kinds/library.names.kinds.json) with
`colophon namespace add library.names --kinds kinds/library.names.kinds.json`. Open this
namespace to the devices that should see the names. The writing device needs a write grant
and a same-account controller proof recorded using `members link`. Use the current device
member ID after the namespace command applies.

`colophon rename <id> <name>` makes a write-level change. Give it the full account,
controller or member ID. Use the same command with the previous name to undo a rename.
Devices with read access can look up the name with
`colophon read library.names displayName '{"id":"<id>"}'`.

## State directory

`--dir` defaults to `$COLOPHON_HOME`, else `~/.colophon`. Reuse it across runs. It holds one
folder per library and member (`<library>/<member>/`): the 0600 key, the member file, the
replica of signed records and the sealed engine state. An owner directory holds `owner` (the
library's controller key, made by `create`) and `device` (the member that writes; `namespace
add` replaces it with a fresh key). Folders are 0700 and a member is locked while a command
runs. Keep the directory out of Git. `status` attempts a sync
and reports its result. `--json` emits JSON on stdout and errors on stderr. In
watch mode each update is a separate JSON line.

## Keys the JavaScript colophon kept

The JavaScript `colophon` is gone in 0.6.0. A directory it kept (`cli.json`, `member-keys.bin`
and `records/`) keeps working through this one:

```sh
colophon migrate ~/path/to/old-dir --as galley-agent
```

The key and its own signed request are copied into a member directory here, then the library's
history is read from the home and checked: the member is taken as joined only when that history
admits exactly this key. One the library has not let in yet waits for approval, as `request`
does. If the move fails for any other reason it leaves nothing here, so it can be run again.
The old directory is left unchanged; delete it once the new member works.

An owner directory (`"role": "owner"` in `cli.json`) moves as the library's key:

```sh
colophon --dir ~/.config/colophon/projects/studio/owner-rust migrate ~/.config/colophon/projects/studio/owner
```

Its `owner/member-keys.bin` becomes this directory's `owner`, over a copy of the history the old
store verified (`records/`, without blobs), and is taken only when a slot of the library opens
with it; a key that opens none is refused and leaves nothing. The library's key then lets in a
fresh `device`, as `create` does, so `namespace add`, `approve` and the other owner commands
work at once. The old device is named in the output (`oldDevice`): revoke it once this works.

## Bring records into another library

Use the full source library ID for `LEFT` and a local device key with import
access for `KEPT_KEY`, for example `<kept library ID>/importer`. Each step
previews the last verified local records. Check the counts, exclusions and
blockers. To apply that step, repeat the command with `--yes --review <review>`
using its returned `review` value. The CLI syncs before applying. If the
selection changed, it refuses with `conflict`. Preview again before approving.

```sh
colophon --json combine --from "$LEFT" --into "$KEPT_KEY" --bring-in
colophon --json combine --from "$LEFT" --into "$KEPT_KEY" --bring-in --yes --review "$REVIEW"
```

Bring-in leaves the source open. It uses existing access and keeps the target
library's rules. An ordinary writing device can preview but needs import access
to publish new imports. After an interruption, preview again with the same
keys. Check `alreadyImported` and approve the remaining work.

The owner can separately choose to close the source permanently. Use the full
source ID. Its local device must be able to check the source records against
the kept library, and the available source keys must satisfy its amend rule.
Other source devices can follow the signed address to request access.

```sh
colophon --json combine --from "$LEFT" --into "$KEPT_KEY" --close
```

Before closing, you can undo an import. The preview counts publications from
the selected source. Check the source and kept IDs before confirming. Undo
requires the source device to verify that the original library is still open.
Once a successor is recorded, undo is unavailable. The kept library replays
its other records.

```sh
colophon --json combine --into "$KEPT_KEY" --take-back "$LEFT"
```

If you need a new kept library, preview
`colophon --json combine --from "$LEFT" --into-new --label "Kept"`. Only on
a staging or loopback home, you can also set `--expires 1d`. Confirm setup
with its own review. This creates an empty library on the source home and
returns the `importer` key selector. Use it for `KEPT_KEY` above. Setup
alone leaves both libraries open and moves no records.

To walk a bring-in's wait on a test library, give it a short safety period
when you make it: `colophon create --home "$HOME_ORIGIN" --expires 1d
--recovery-delay 1h`. With the library's one key, the import permission then
waits an hour instead of three days. `--recovery-delay` needs `--expires`, and
the shortest is 1h, the least a library with a home may have.

The local MCP tools are `combine_bring_in`, `combine_take_back` and
`combine_close`. Pass `from` and use the member serving the tool as the
kept key. Repeat with both `yes: true` and the returned `review` to apply.
Scoped agent and relay connections do not offer these tools.

### Ask the owner for temporary access

If the kept device cannot import, the owner can authorize a separate temporary
device. It will be able to read, write and import across the requested namespaces
for the grant's duration, including records unrelated to this source. Ask only
for the namespaces needed. Each must already allow unrestricted writing by the
kept device. The original device's permissions stay unchanged.

When the app's Bring In screen shows a command, run it on the computer that
holds the library's key. It is one step: the command names the phone's
temporary key and its device, asks once, gives the library the shared catalog
collections if it lacks them (and lets that device write them), and asks for
import approval. Adding collections and granting access are separate saved
changes. If approval stops, check the library's collections and the named
device's current access before retrying. A pending proposal needs a decision.
Retrying does not grant access to previously declared collections. A review
token alone never confirms an import.

```sh
colophon approve "$CODE"
```

Without `--dir` (and without `--as`), `approve` looks for the folder on this
computer that holds the owner key of the library the code or request names: the
default folder, and folders under `~/.config/colophon/projects/` and one level
below them. With one such folder it uses it and says which; with several it
lists them and asks for `--dir`; with none it says no key of that library is on
this computer.

A key request from Make This Device a Key carries the device's signature with
the key it asks to add. `colophon keys add` refuses a request signed by any
other key, and, in a library whose law is in force, a request with no
signature (from an app made before it): update the app and make a new
request.

If the phone is also a key of the library (Settings > Library > Make This
Device a Key, then `colophon keys add`), the command shows a line for the phone
to check and sign, and asks for the phone's answer. With every key signing,
the import takes effect at once. With the library's one key alone it waits the
library's recovery delay. If the command reports `importPending`, run the same
command again when the wait ends to complete approval and share the records.

If the app shows **Copy Request** instead, send that request privately
to the kept library's owner. The temporary key stays on the requesting device.
Use the copied code as `REQUEST` and skip the key creation step below.

For a CLI import instead, use the kept library's member URL for `KEPT_HOME`
and choose a fresh local key name. Use the resulting code as `REQUEST`.

```sh
colophon --as incoming request --account "$KEPT" --home "$KEPT_HOME" \
  --label "Temporary import" --role device --write notes
```

The owner needs the kept library's owner key and either a writing device for
that library in the CLI or the writing device's key ID (`--import-for ID`). After admitting a phone, the writer can
still be one change behind. The preview reads local copies only. When ready
to publish any pending work, sync both keys before previewing. Use
`--import-for` because ordinary device approval grants different access.
Check the library, temporary key ID, collections, waiting period and duration
with the requester before confirming with the returned `REVIEW`.

```sh
colophon --as "$KEPT/owner" sync
colophon --as "$KEPT/device" sync
colophon --json --as "$KEPT/owner" approve "$REQUEST" --import-for "$KEPT/device"
colophon --json --as "$KEPT/owner" approve "$REQUEST" --import-for "$KEPT/device" \
  --yes --review "$REVIEW"
```

The grant expires seven days plus the library's recovery delay after approval.
If the result is `importPending`, wait until `dueMs` if given, then preview
and confirm the same request again to finish sharing the keys. On a conflict,
sync both keys and review the same request afresh. Keep the original key
and discard the old review.

After reopening the app, return to the same library pair and choose **Check Again**. Review
any changes to the collections before requesting access again. For a CLI
import, run `colophon --as incoming sync` and use `incoming` as `KEPT_KEY`
for a new bring-in preview. Approval alone gives no controller link for
display names, imports no data and leaves both libraries open.

## Import saved articles from Reader

Use Node 24 or later to export the old Reader SQLite database. The export writes
a new private JSON file with an `articles` array and a `notes` array on each
article. It includes every article with complete ingestion or a valid HTTP(S)
URL. Import into the owner directory for the account that holds your books and
has `reading.saved` enabled.

```sh
node scripts/export-reader.mjs data.db reader.json
colophon --dir .owner import saved reader.json --dry-run
colophon --dir .owner import saved reader.json
```

The report counts imported and unchanged articles and notes, and groups skips
by reason. Dry-run previews those counts without writing library records.
Re-importing the same file leaves existing records alone. An interrupted run
can resume missing source and note writes. An oversized article or note is
skipped as a unit, and the command exits with status 1 if anything was skipped. Article
bodies and Reader's fields are kept as encrypted blobs in `reading.saved`; the next sync
uploads their chunks to the home.

| Reader fields | Saved records |
| --- | --- |
| Article `id`, `title`, `url`, `status` | `capture.id` as `reader:<id>`, `title`, valid `url`, and reading state. Unread, reading and finished map to `notStarted`, `inProgress` and `completed`. Archived sets `retention` to `released`. |
| `author` | `editMetadata.creator`. |
| `content_html`, `content_md` | `retainSource.manifest.original` contains the HTML or, when HTML is absent, the Markdown as plain text. When both exist the Markdown is in the source metadata blob. |
| Article metadata, including `site_name`, original URL, `url_hash`, dates, counts, ingestion status and page progress | Reader fields are retained in the source metadata blob. `added_at` also maps to `manifest.capturedAt` when valid. Articles without a body use `retainSourceMetadata` with the raw article blob and typed source name, saved date, published date and last read date where available. |
| Note `id`, `article_id`, `note_md`, `page_number` | `reviseAnnotation.id` and `thread` as `reader-note:<id>`, enclosing saved item ID, annotation `text`, and an unresolved anchor with the legacy page as its location. Notes without a page use an item anchor. |

Colophon dates and attributes the new records at import time. Reader note
timestamps and the `user` or `hexx` label stay in the JSON export. Reader's
page progress stays in source metadata because its page numbers do not identify
positions in the retained HTML or Markdown.

## A chat session reads a library

Use an owner directory on an account with `reading.books`. Preview the import with `--dry-run`.

`import books` reads the JSON shape above or a Booklist CSV export (`index,Title,Author,Format,
Status,Ownership,Added date,Started date,Finished date,Archived`). Each CSV book's ID is
`booklist:<index>`, so the index must stay the same between exports for a re-import to match.
Status becomes the plan ("Read in 2019" is finished in `2019`, no day invented; "At Hand" and
"Wish List" are `wantToRead`, "On the Shelf" `unplanned`, "Parking Lot" `paused`); Ownership and
Format become the holding. Every other column stays in the book's `source` extension. A book
already in the library is never overwritten: its plan is set only if unchanged since the import
added it, its holding only if it has none. The report lists reading-list rows (not books),
unreadable dates, unknown values, rows without an index and titles on several rows.

It also reads exports from other services, chosen by their shape:

- A **Goodreads** library export (CSV from Goodreads' "Import and export" page). IDs are
  `goodreads:<Book Id>`; the exclusive shelf becomes the plan (`read` finished, `to-read`
  `wantToRead`, `currently-reading` reading, other shelves by name), Date Read the finish, Owned
  Copies the holding, ISBN13 or ISBN the book's `isbn`, My Review a note on the book.
- An **Amazon wish list** saved from a signed-in browser after scrolling to the end of the list
  (Save Page As, an HTML file or Safari's `.webarchive`). The cart page works the same way and
  reads both Saved for Later and the cart. IDs are `amazon:<ASIN>`, the plan is `wantToRead`, and the format and
  date added stay in `source`. Items without a "by …" line are not books and are reported.
  Amazon has no wish-list API outside the EU, and fetching a list by script breaks its terms, so
  the saved page is the route.

- A **StoryGraph** export (CSV). StoryGraph has no book ID, so IDs are `storygraph:<ISBN/UID>`
  (title and author when it is empty); Read Status becomes the plan, the last "Dates Read" range
  the start and finish, Owned? and Format the holding, Review a note.
- A **Douban** (豆瓣读书) page saved or shared from the person's own browser: a collection page
  (读过 / 在读 / 想读, about 15 books a page) or one book's page. IDs are `douban:<subject id>`;
  读过 is finished on the mark's date, 在读 reading since it, 想读 want to read; a comment is a
  note. Douban has no API or export, and nothing is fetched: one page in, its books out.
- A **folder**: an unzipped Amazon "Request your data" download, read for its Kindle files.
  Books with an ASIN and title are owned ebooks; a "completed" file gives finishes with their
  dates. IDs are `amazon:<ASIN>`, like the cart and wish list.

A book the library already has under another ID (same ISBN, or the same title without subtitle
and a shared author name) is not added again: the report lists it under `matched`, and its plan
is filled only if it is still unplanned. A book with the same title but different authors is
added and listed under `sameTitleAdded` for a look.

`lookup books --title T [--author A] [--isbn I]` finds a book's editions and covers in outside
catalogues and ranks them: `sure` (shares the ISBN), `likely` (same title once a subtitle and
book-title marks are removed, and an author in common once nationality marks and roles such as
著 or 译 are removed) or `unsure`. Sources are Open Library (no key) and Google Books (only with
`COLOPHON_GOOGLE_BOOKS_KEY` in the environment; show its attribution and link with its results).
WeRead is asked only when `COLOPHON_WEREAD_SEARCH` names the person's own search (an https URL
with `{q}`, served by their own skill or proxy that holds their key); it has no ISBNs, so its
matches are at most likely. Only the title, author and ISBN are sent. `lookup covers [--dry-run]`
fills, for books with no cover, the blank cover (an Open Library `coverID`, or another source's
image address as `cover`), catalogue key, ISBN, year and pages from a sure or likely match, never
replacing a value, and lists every write; books without one are listed under `needsALook`.
`--check` also lists filled covers whose edition no longer matches (`doubtful`); it rewrites
none. The logic is `colophon-books` (`lookup`); the apps call it through
`books_lookup_requests` and `books_lookup_rank`.

```sh
colophon --dir .owner import books books.json
request=$(colophon --dir .library-agent request --account "$account" --home "$home" \
  --role agent --label 'Library chat' --read reading.books)
colophon --dir .owner approve "$request" --read reading.books --expires 7d
colophon --dir .library-agent mcp
```

For a server that should also see saved items, request and approve
`--read reading.books,reading.saved`. MCP serves the granted namespaces by
default. Use `--namespaces` to narrow that selection or to explicitly include
`notes` in stdio or HTTP mode. An existing books-only server grant needs a new
approval that includes `reading.saved`.

`colophon mcp` serves the granted namespaces' own tools, the ones `colophon tools` lists (for
example `reading.books__books`, `reading.saved__item`, and suggestions such as
`reading.books__addBook` for a member that may propose). These are the only tools: one
vocabulary for the CLI, the apps' gateways and the relay. To find a book, call
`reading.books__books` with `search` (title, creator or ISBN) and `status` or `year`; read it
with `reading.books__book` and its notes with `reading.books__bookNotes`, or search notes with
`reading.books__searchNotes`; shelf counts are `reading.books__bookCounts`. Saved items are
`reading.saved__items` (its `query` filters and pages) and `reading.saved__item`, with counts in
`reading.saved__readingCounts`. Messages are in `notes__notes`.

Run the request and MCP commands on the Mac that holds the agent directory.
For a plain HTTP MCP deployment, put an HTTPS endpoint in front of the Mac's
loopback server. The endpoint must handle sign-in and forward MCP POSTs to
`http://127.0.0.1:8765/mcp` with the bearer token. Create `mcp.token` with
mode 0600 and fill it with a random token before starting the server.

```sh
colophon --dir .library-agent mcp --http 8765 --token-file mcp.token
```

If forwarding an Origin header, list its exact origin with `--allow-origin`.
All transports exchange with the home at startup. With no tool call they then
exchange only every 15 minutes or more (see "Watching and the call allowance"), so
an idle server does not use up the member's call allowance. Tool calls use local
data immediately for 30 seconds after a successful
exchange. After that they try one exchange, shared with any exchange already in
progress, with a five-second deadline. If the home is unavailable or the
exchange times out, the result includes `"stale": true` and `lastSynced` (an
ISO timestamp or `null` if no exchange has succeeded). A used-up call allowance
is served the same way, as stale data. An expired, revoked, or
refused member receives an error while the server stays up.

### Ligature relay

Keep the read-only library member running on the Mac mini. Relay mode opens one outbound
WebSocket and no local listener. Use the same member
directory for the server and its pairing commands. Run one MCP server per state
directory.

```sh
colophon --dir .library-agent mcp --relay https://relay.toolsperson.com
```

`relay.toolsperson.com` is production; use `https://relay-staging.toolsperson.com` against a
staging home. Apps reach the same relay through `ChatGateway` on their own path (`/<app>/mcp`,
for example `/taupe/mcp`), where the relay passes only the tools it lists for that app and,
when it asks for proof of purchase, needs `ChatGateway.entitlement(jws:)` set (a StoreKit
transaction's JWS, sent after every connect). The CLI's path needs neither.

The server prints the stable tunnel ID and logs an initial selection code to
stderr. Request a fresh code from the running server with `mcp-code`. Ligature
keeps one live code per library. A fresh code replaces the previous one and
works once within ten minutes.

1. Add a custom MCP connector in ChatGPT or Claude with
   `https://relay.toolsperson.com/mcp` and start its OAuth sign-in.
2. On the relay's “Connect … to your library” screen, enter the six-character
   selection code from `mcp-code` and click **Continue**. The same field also
   accepts the full library address, `https://relay.toolsperson.com/t/TUNNEL_ID/mcp`,
   using the tunnel ID from stdout.
3. On the “Approve … on your device” screen, compare the verification code with the
   request printed by `mcp-approve --wait`. Enter the code shown in the browser
   when the terminal prompts for it. Approve only the request you initiated.
   The browser polls for approval and returns you to the chat app.

```sh
colophon --dir .library-agent mcp-code
colophon --dir .library-agent mcp-approve --wait 120
colophon --dir .library-agent mcp-status
colophon --dir .library-agent mcp-pairings
colophon --dir .library-agent mcp-approve 481-902
colophon --dir .library-agent mcp-deny 481-902
colophon --dir .library-agent mcp-revoke "$pairing_id"
```

`--wait` takes the oldest pending request, or waits up to the given number of
seconds for one to arrive. Pass `--code` with the verification code from the
browser to skip the terminal prompt. Use `mcp-deny` in place of approval to
reject a pending request. Pending requests expire after ten minutes. Revoke an
approved pairing by the ID shown by `mcp-pairings`. Approved pairings can call
the server member's read tools within its grant. With `mcp-approve --propose`,
a pairing can also suggest operations that the member is allowed to offer.
A suggestion waits for a person to accept it. A read-only member still offers
only reads. Retrying a request ID on the same pairing repeats its receipt.
The same ID on a different pairing is a separate request.

The Ligature Worker seals its OAuth pairing and MCP requests to the device's
public key. The device returns sealed replies and also accepts authenticated
direct relay requests.

`mcp-status` checks that the server's process is alive and shows whether its tunnel is open
and since when, and how many chat apps are paired (`mcp-pairings` lists them with their ends).
Use `--json` for structured output. A pairing ends after 30 days by default (`--days`), and
never later than the server member's own end.

Server events go to stderr: relay connections, disconnections and reconnect attempts, and
selection codes. The log includes selection codes, so keep it private.

#### launchd on macOS

Save this as `~/Library/LaunchAgents/com.example.colophon-mcp.plist`. Use
absolute paths for the `colophon` binary, the agent directory and the log file. Create the log first with mode 0600.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.example.colophon-mcp</string>
  <key>ProgramArguments</key><array>
    <string>/absolute/path/to/colophon</string>
    <string>--dir</string><string>/absolute/path/to/.library-agent</string>
    <string>mcp</string><string>--relay</string><string>https://relay.toolsperson.com</string>
  </array>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/absolute/path/to/colophon-mcp.log</string>
</dict></plist>
```

Load it with `launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.example.colophon-mcp.plist`.

#### systemd on Linux

Save this as `~/.config/systemd/user/colophon-mcp.service` and replace the paths.

```ini
[Unit]
Description=Colophon MCP relay

[Service]
ExecStart=/absolute/path/to/colophon --dir %h/.library-agent mcp --relay https://relay.toolsperson.com
Restart=on-failure

[Install]
WantedBy=default.target
```

Start with `systemctl --user enable --now colophon-mcp.service`. Read the log with
`journalctl --user -u colophon-mcp.service`.

## A second home

`colophon homes` lists the library's homes. `colophon home add https://host/v1/libraries/<slot>`
asks that home's provisioning door for a place (`COLOPHON_PROVISION_TOKEN` is its setup code when
the door is token-gated) and appoints it with the library's key. Every member then syncs with every
home the history names. The library's key is one key, so a change to its homes is not a full set
(spec §8.7): it waits the library's recovery delay (3 days by default), and `home add` says when
it takes effect. Adding the home from an app with the device and a passkey together (Library >
Homes > Add a Home) takes effect at once. `docs/self-hosting/second-home.md` runs a home on your
own computer.
