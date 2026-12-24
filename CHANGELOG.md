# Changelog

## 0.8.0 (unreleased)

- **No device is left behind without a word.** An app says how much of a library's history it can read, and its home keeps the last word of each key and app (`GET /readers`, for the library's keys and devices). A change that a current device or agent couldn't read is refused until a person was shown who that is and went ahead; what an app writes by itself is left out instead. A device that stopped following shows as such to the library's owner, and the app on it can say since when. The packed storage format is written only once every device in use reads it. Homes must run this version first. ([older builds](docs/older-builds.md))
- **Two new reasons** in the shared list: `cannotFollow` (everything on the device still works; update the app) and `appAccessEnded` (this app may no longer use its own part of a library that is still open).
- **Read-only commands only read.** A `colophon` command that shows something writes nothing to the library and renews no keys (issue 212).
- **Access tiers.** Each part of a library says from where its pages can be opened: `local`, `tailnet`, `tunnel` or `public`. The owner sets it with `colophon tier`, as a signed record in the new catalog namespace `library.tiers`; a part with no record is `local`. In `@colophon/core/server`, `tierGuard` refuses an HTML page that does not show its tier, one asked for from further away than its tier, and a request that a proxy carried in from beyond the listener's network. A tier gives no one access.
- **`namespace add`** declares a catalog namespace with its own kinds, without `--kinds`. `members` no longer tries to check a proof that marks the owner's own device.
- **`colophon upgrade` moves a whole library into a new one.** `--rehearse` does it in a temporary folder with no home and compares the two; `--with` also brings a second library in. The real move goes on after an interruption, compares the new library as its home returns it, and leaves the old one open.
- **Moved records keep their writer and date.** An import now carries who first wrote a record, as what kind of member, and when (`written` in its evidence). Before, `combine` gave moved records the importer's name and the day of the move, and an agent's answers were refused as the importer's. `copy` still says nothing of the writers, so a test library stays detached from its source.
- **Moved records keep every reference to an earlier change.** Podcast preferences, answers, accepted answers and context, and notes' runs and proposals named changes by IDs that only the old library had, so they were refused after a move.
- **A change the source library refused stays refused** when it is copied or combined. It could take effect under the importer's wider access.
- **Large libraries.** The first rows show from the saved state before the records load, records are packed into fewer files after a big sync, and a library no longer holds its operations several times over while it opens. A record note found damaged at the load is refused and counted (`EngineStats.refusedParts`). The CLI's sync carries on past one pass's step limit, so a first publish of tens of thousands of records finishes.
- **A library iCloud moved off the device is fetched whole.** The launch waits and shows how many files are left (`DeviceLibraryFlow.downloading`), says when iCloud stopped, and never takes a missing file for a missing library. `StorageError.downloading` replaces a message to match on.
- **Moving into another library** (Swift and Kotlin). Bring Them In, Keep Them Separate and Not Now are records in the library, survive a relaunch at any step, and open the chosen library without waiting for a silent home. Bringing in, undoing it and closing the source library are separate choices.
- **Saved reading has a listening queue.** `setQueue` replaces the ordered list of saved items at its exact revision, and the `queue` query returns it with titles and links. A build without the kind keeps the records and reports `setQueue` under `unsupported`; once updated, it folds the namespace again and has the queue.
- **Agents can search saved articles and read their text.** `reading.saved__text` returns an article's saved passages with their IDs, a page at a time, and says why when there is no text here. `reading.saved__items` answers `query.search` over title, author, address, site, tags and saved text, in any script and without accents or case. The CLI, `colophon mcp` and the apps' chat gateway share both; nothing is fetched from a publisher.
- **A saved-reading write that did not take effect says so.** `call` and MCP add `"applied": false` with the reason when the library kept a stale or duplicate change aside.
- **`colophon proposals` works for the agent that made them**, not only where the library's key is kept.
- **A waiting suggestion says what it does** (Swift): “Archive “The night library””, “Tag … with research, tools”, “Put 3 articles in Up Next”, with the title as the library has it now, for saved articles, podcasts, notes and connections. Tags and the queue replace what is there, so what goes away is said too, and fields it can’t show are said to be there.
- **Letting devices in.** A home keeps join requests and a meeting place for short codes, so a device waiting to join is listed on the library's devices and hears Don't Allow. `colophon requests` lists and declines them.
- **The same on Android.** An app asking to join posts its request to the home and shows Don't Allow with Ask Again and Start Over; an app in a library lists the waiting devices, declines them, and takes or shows a short code (`HomeInbox`, `DeviceLibraryFlow.joinRequests`, `anotherDevice`, `letInByShortCode`). Start Over forgets the request, so another library can be asked.
- **Leave Library on Android makes room for a new one.** The records move aside on the device, never deleted, and the first choice shows again; before, they stayed in place and a new library could not be started. The waiting screen can check by itself (`DeviceLibraryFlow.checkQuietly`), Check Now says when a computer hasn't added this device's key yet, and an app can remind the person to add a passkey (`passkeyNudgeDue`).
- **`HomeProvisioning` in Kotlin**, as in Swift: a reference home's addresses, the request for a library's place there, and the settings that use it.
- **A browser hears Don't Allow.** A home's inbox takes an app's request too (a browser asks as one), for the same seven days; agents and servers are still refused. `mountWebLibrary` posts its request there, shows Not let in with the day, and shows when the request ended, each with Ask Again. Where the home can't tell a browser, the waiting screen says so. It checks less often as time passes and not while the page is hidden. `colophon requests` and Let a Device In list apps and browsers and say that they are one. An app's request that is scanned or pasted keeps no end. A home needs the new home module.
- **Narrowing access keeps the history already accepted**: the owner signs a final sync first. Reads and writes are shown per collection, and an approval is bound to the request that was reviewed.
- **Removed helpers stop reading at once.** `colophon mcp` catches up with the home before every read by an agent, invited app, server or paired chat; the five-second reuse is kept for the library's own devices.
- **A key that lets others in can be held to limits** (`approver.add`, `approver.remove`). What it hands out must be inside its own grant: the same services and records, an end no later than its own, and no longer at a time than `longest`. Homes and every copy of the library judge it. Removing the approver, or changing its grant, ends whoever it let in. `keys add` asks for limits, or `--unlimited`, for a key that asked only to let others in.
- **An agent's or a server's access ends after 30 days unless `approve` says otherwise** (`--expires never` for no end). Existing access keeps the end it has.
- **Sessions, a call check and a second owner in the CLI:** `session start|end`, `sign --session`, `check`, and `keys request` for another computer to become an owner or an approver. `members` says which services each may sign for.
- **Every change of who may do what is one signed change of law**, in the core, the CLI and the JavaScript, Kotlin and Swift sessions: approving a device, adding or removing a key, letting a home in or out, bringing another library in, and saying whose a member is. It takes effect at once unless the library's law has a delay; a waiting change is listed (`notices.waiting`), can be called off by any owner (`cancelChanges`), and is put in force by the device that signed it. In a 1.0 library the older entries that did these things are refused. Gone from the sessions: `proposeTransition`, `resign`, `suspendKey`, and a second key's signature on an import.
- **A new key proves the device holds it** before the library takes it, and the proof is kept in the entry.
- **Owners who decide together** (`owner.add`, `owner.remove`; `keys request --owner`, `cosign`). Letting anyone in, changing or ending access and changing the rules take each owner's signature, made on their own computer from their own copy of the library. Each still reads, writes and syncs alone. A second key of one owner stands in for that owner and never adds a voice.
- **A member given another part of the library opens it on its next sync** in the CLI, without joining again.
- **CLI:** `changes`, `conflicts`, `purchases`, `address`, `homes main`, `homes remove`, key removal, and `access` that narrows as well as widens. `COLOPHON_LOOPBACK_ROOT_PEM` trusts a test home's own certificate authority, for this machine's homes only.
- **Web and Android** have the same library, waiting and approval screens in the same words.
- **An Android app can become a key of its library** (`DeviceLibraryFlow.makeThisDeviceAKey`): with the passkey it holds, in two prompts, or by `colophon keys add <line>` on a computer (`keyApproval`, `checkKeys`). Its own Keystore key signs from then on, so letting a device in no longer asks for the passkey. `replaceKey` puts a new passkey or security key in an old one's place, and goes on with the same new key if it is stopped.
- **An Android app that lists a shared collection can make a library.** `library`, `library.purchases`, `library.devices`, `reading.projects` and `connections` are declared with their kinds behind the open screen, as on Apple (`ColophonSession.ensureCatalog`, `LibraryCatalog`); before, they were declared bare when the library was made. Only the app's own key does it, never a passkey prompt.
- **Ask to Be Let Back In works on Android.** It failed for every removed app. The app now asks with a new key (`DeviceApp.newMemberKeys`; a removed key is never let in again), waits, and opens the same library once let in. Everything it held stays on the device; changes it never sent are kept there but stay unsent, because the removed key signed them. A removed device's old request no longer shows as waiting.
- **The command line is checked end to end** by Concordance chains over the CLI and MCP (`scripts/test-cli.sh`), as part of the release check.
- **An agent can follow along.** `colophon follow` keeps a live connection to the home, and `colophon now` says what the person is doing at this moment: the episode that plays and where it is, what was just said in it, the article, book or note that is open, their latest notes and what else changed. It reads only the parts its key was let into, and removing the key ends it. `examples/openclaw-follow` tells an OpenClaw agent before each reply; `docs/cli.md` has the hook for Claude Code.
- **`NowPlayingPublisher`** (Swift): an app says what its player plays with one call, over the stream its `Library` already keeps (`Library.onHomeStream`). **`OpenItemPublisher`** does the same for an article, a book or a note that is open (sessions §S13).
- **Letting an app or agent in never looks done when it isn't.** `LibraryFlow.allow(_:)` says whether the access was saved. While the library was busy or closed it saved nothing and reported nothing, and the sheet said the app could open the library.
- **Let Agents Follow Along** (`LibraryFlow.followAlong`, `setFollowAlong(_:)`): one switch per device for every app, off by default. Neither publisher says anything until the person turns it on.
- **Several finishes wait together (Swift).** An `OutboxRule` keeps the heads a waiting change names in step with the changes this device made before it. `PlaybackCompletionRule` does so for `completePlayback`, so episodes that finish while the library is closed are all saved; pass it to `Library(app:settings:ceremonies:outboxRules:)`. A newer place or state from another device still refuses a finish.
- **A finished bring-in no longer looks like a second launch.** The earlier library stays open and readable while the last records are copied, and the kept library takes its place in one step. `DeviceLibraryFlow.continuedLibrary` names the library the open one continues, so an app can keep its place. Changes made meanwhile wait in the outbox and go into the kept library.
- **An app can add to a collection it doesn't open (Swift).** `DeviceLibraryFlow.add(_:allowing:)` opens the collection for one change and closes it again, so an episode or article can suggest a book without the app reading every book at launch. It widens this device's access only after the person agrees.

## 0.7.0 (10 December 2026)

- **Much faster.** These are Register medians on one Mac mini against 0.7.0-dev at 67f9af08; the records are in `register/records/` and the method is in the perf doc.
  - Folding an account history takes 5.4 s at 100,000 entries, down from 76 minutes (846×). At 10,000 entries it takes 0.52 s instead of 18.3 s, and 53 ms instead of 149 ms at 1,000.
  - A home accepts about 14,300 entries a second instead of 421 (34×).
  - Judging a law act takes 124 µs instead of 3.1 ms (25×).
  - The fold no longer rebuilds the entry list per step, and no longer copies the state for the six common entry kinds. The home keeps checkpoints in memory and judges a clean append in one pass. Law statements are checked with prepared keys.
  - Verdicts, refusal order and checkpoint bytes are unchanged; all 289 conformance vectors give the same outputs.
  - A refused law entry with new signing keys leaves the home's prepared-key cache untouched; only an accepted entry carries its new tables forward, so a peer cannot fill a home's key cache with throwaway keys.
- **The law model.** A library's law decides who may do what (`colophon law show | graph | check | preview`, law acts written through the account, the CLI and the bindings). The act list is in `docs/`.
- **Combine and copy.** `colophon combine` closes a library into another under its amend rule after importing its records. `colophon copy` copies readable records to a staging or local home. Test libraries expire (`--expires`).
- **Books.**
  - Imports: Goodreads, StoryGraph, Douban, Amazon carts and wish lists, and Kindle files.
  - Lookups of editions and covers in outside catalogues (`colophon lookup`).
  - A book's holding place.
  - The books, saved, listening and notes modules moved out of `colophon-core` into their own crates.
- **CLI:**
  - `colophon version`
  - one owner command at a time per library
  - `approve`, `access` and `keys add` never apply unasked and take `--dry-run`
  - `access` and `namespace add` widen a member in place
  - a refused write exits non-zero
- **A controller's per-signer rate limit is the spec's (§13.1).** A change made during 0.7.0-dev held controllers to the account limit instead. It contradicted the conformance vectors `rules/i-rate-limit` and `rules/i-rate-planted-keys` and was reverted. A library that needs more raises `policy.rate.signer`.
- **`colophon migrate` takes over a JavaScript owner directory**: its library key becomes `owner` over the history the old store kept, and a fresh `device` is let in, so the owner commands work from the Rust CLI. A key that opens no slot is refused. A member move that fails for any reason but waiting for approval no longer leaves a partial member directory.
- **`kind.update` can add a kind** to a namespace that is already declared (at most 64); records citing earlier authority find no such kind, and homes take the entry. `colophon kinds update` adds one when the document names a new kind.
- **`namespace add <name>` without `--kinds`** gives a namespace the library already declares to this machine's device. `migrate` of an owner directory lets its fresh device into every namespace the account declares, not only those the old `cli.json` listed.

## 0.6.0 (6 December 2026)

- **`colophon migrate <dir>`** keeps a key the JavaScript CLI made working in the Rust CLI: the key (`member-keys.bin`) and its request are copied into a member directory (key file format `colophon-cli/key/2`, two scalars) and checked against the library's history. `SoftwareIdentity::from_scalars` in the core.
- **One unreadable entry never stops a library** (galley issue 178, gap 1). A home that cannot read an authority entry (an authenticated `newerFormat` at its head) now sets it aside: refused with `newerFormat` and not kept, and the home is not stopped, so everyone else keeps working; it takes the entry once updated. Only a final layout raise stops a home. A client stopped for the account keeps its reads, and a write now says "Update to a newer Colophon to keep writing to this library" instead of "The library is not ready" (JS, Swift, Kotlin); an engine `newerFormat` met while writing refreshes into the stopped phase rather than hiding the library behind `updateRequired`.
- **Pictures and files open in namespaces declared with kinds.** The kind reducer now hands `colophon.blobPublish` and `colophon.blobReference` to the blob index, so `blob`, `blobs` and blob reads answer there as in the built-in namespaces (galley issue 178, gap 14).
- **One way to open a new namespace to someone already in the library: `widen`.** `Account::begin_add_namespaces` (and the FFI and JS calls on it) now refuses a declaration that names members; declare the namespace, then widen. Readers still accept `namespace.add.v2` entries that carry members, so a library holding one keeps working. Working choice of 6 December 2026, easy to revert.
- **The Rust CLI has the Typeset line's commands:** `kinds update <namespace> <file>`, `members link <member> --project <library>` and `--proof <proof>`, `members` showing each linked person checked against their history, and `create --history public|members`.
- **`colophon` from npm.** `scripts/package-release.sh --only cli,cli-native` packs the Rust CLI as `@colophon/cli` (a launcher) and `@colophon/cli-<platform>-<arch>` (the binary for the machine that built it); `npm install -g` or `bun add -g` both tarballs. Nothing is published to a registry. The script also runs on Linux now (GNU `date`).
- **`apps/test-home` is gone.** The test apps' UI tests provision their slot at the reference relay's own door (gate `"token"`), started by `scripts/local-home.sh`; the default provisioner is `http://127.0.0.1:8790/v1/provision`.
- **The 0.1 Swift reference is gone** (`reference/swift`: the 0.1 model, its `colophon` CLI, its MCP server, the clean-copy tool and the legacy adapter). It no longer built against the SDK, nothing used it, and the Rust core is the one implementation.
- **Proofs of purchase in the library.** A new catalog namespace `library.purchases` (kind `purchase`) keeps each App Store purchase so any app the library lets in can pass it to the relay or a home; `ColophonSession.purchaseProofs()` and `DomainCommand.libraryPurchase(_:)`.
- **`colophon homes` and `colophon home add`.** The CLI lists a library's homes and appoints another one (its provisioning door, `COLOPHON_PROVISION_TOKEN` as the setup code). With the library's one key a new home waits the recovery delay, and `home add` says when it takes effect; an app with the device and a passkey adds it at once.
- Swift: the library page says "Access" for its apps-and-agents section and "Give an App or Agent Access" for letting one in.
- **A paid home holds only the kinds of data paid for.** A provisioned slot may carry `kinds` (`podcasts`, `books`, `saved`, `notes`, or `"*"` for a rented home): the token door takes them in its body, and the operator changes them with `PUT /v1/operator/slots/<slot>/kinds?generation=<g>`. The home refuses a data write of another kind with `refused:noEntitlement`; `library.*`, authority, heads, blobs and deletes are never refused. A slot without kinds takes every kind, as before.
- **Paid hosted access.** `HomeProvisioning(origin:bearerToken:entitlement:)` sends the library's proof of purchase as `X-Colophon-Entitlement` to a paid home's provisioner (the reference home itself does not check purchases), and `HomeProvisioning.purchaseToken(libraryID:)` is the `appAccountToken` an app sets on a purchase so paid services know which library it covers (design: an app purchase covers its kind of data, a rented home the whole library).
- **A capture's `originalText` may be null.** `CaptureDescriptor.originalText` is now `String?`, as the `addNote` spec allows: a voice-only or imported thought with no text no longer makes the whole notes query fail to decode. Callers that read it as `String` add `?? ""`.
- **Authority entries that leave a member as it was no longer make its writes stale** (Swift). The `colophon.authority` fence is now the member's own standing, not the length of the authority history: a namespace declared, another app widened or another device let in no longer refuses a write the person already saw. The catalog declared on open had refused a person's first write as `staleRevision`.
- **Writes go stale only on what they touch.** `ObservedRevision` now carries each namespace's revision, and a write bound to it is refused as `staleRevision` only when a namespace it writes (or the library's authority) moved since, not when marks, notes or a synced-in change elsewhere moved the library. An `ObservedRevision` without them still fences on the whole library. `queryObserving(namespace:name:arguments:)` returns a query's result with the revision it read instead of failing when the namespace moves meanwhile.
- **Chat apps through a relay, from any app.** The device half of the relay gateway (pairings approved on the device by code, sealed requests, keys that end no later than the device's own access) moved from the CLI into the core (`colophon_core::gateway`), and apps get it as `LibraryGateway` in the framework and `ChatGateway` in ColophonSession: the app opens the WebSocket, answers each tool call from its own session, and calls `endPairings(after:)` when its own access changes, and `entitlement(jws:)` hands the relay a proof of purchase (opaque to Colophon, re-sent after every connect). `colophon mcp --relay` runs the same code.
- Records and receipts that arrive ahead of their verification data wait in a bounded device-local queue and are checked again when that data arrives.
- Sync resumes from the saved cursors after reopening a library with items still waiting for verification data.
- Sync limits change-feed cursors to 256 bytes and keeps the last valid cursor when a response exceeds the limit.
- Sync validates receipt object and home identifiers before using them in storage paths.

- Every format before 0.5, and every path that moved an older library into 0.5, is removed from the Rust crates, the SDKs and the JavaScript package. There is no migration or compatibility layer; one upgrade tool will follow. The JavaScript package root is the session API.
- The `colophon` command-line client is one Rust binary (`crates/colophon-cli`), replacing the JavaScript one, which is deleted with its curated chat tools (`search_library`, `get_item`, `library_overview`, `search_books`, `get_book`, `list_notes`, `recent_messages`): MCP serves each namespace's own tools, the same ones apps and the relay use. `@colophon/core` no longer installs a `colophon` command; npm installs `@colophon/cli`. New in it: `approve --expires` gives an app or agent an end, `revoke`, `proposals` with `accept` and `decline`, and pairings through the Ligature relay that end after 30 days and never after the member's own end (`mcp --relay`, `mcp-approve --propose` lets a chat app suggest changes). A member whose access was removed or has ended now gets `notGranted` (exit 3) for a write the home refused, instead of a write reported as published.
- Swift: the library page lets in apps and agents as well as devices, with an end ("For a day", "For 30 days", "Until the time it asked for", "Until you remove it"), and shows suggestions waiting for the owner with Accept and Don't Accept (`ColophonSession.suggestions(in:)`, `resolve(_:accept:observed:)`).
- New `colophon` command-line client: create an account, ask to join one, approve, read and write records, exchange messages between members (`say`, `inbox`), sign calls for a service, and import books and saved articles. See `docs/cli.md`.
- New `colophon mcp`: a member serves its granted library to a chat app over MCP, on standard input and output, local HTTP, or through a relay with device pairing.
- **Fixed: `colophon inbox --watch` ended with `refused:window` after running for a while**, and every later command with the same member failed until some of its calls expired at the home. A home keeps a row for each signed call for about two hours and gives each member a share of that table; the watch polled every two seconds with two signed calls a time and used the share up. The watch now follows the home's stream and exchanges only when a record changes, so an idle watch spends no signed calls beyond one exchange every 15 minutes. A used-up allowance (`429` with `Retry-After`) no longer ends the watch: it prints the time it waits until and goes on. Other commands say that the member's call allowance is used up and when to retry (`retryAt` with `--json`). `colophon mcp` no longer exchanges every 30 seconds when idle, and serves what it holds while the allowance is used up. See `docs/cli.md`.
- Swift: the device is the member. `ColophonDevice` opens, creates, joins and leaves an account with one key per device shared by the apps of a team, so each app works without another app installed.
- Android: `ColophonDevice` (Kotlin) and `AndroidDevice` open, create and leave the device's library from any LUFF app. Each app is its own member with its own Android Keystore key, labelled "<app> on <device>", and the library's passkey lets each app in once (`ColophonDevice.letIn`). Apps find the device's library through the other LUFF apps installed (`DeviceLibraryProvider`, checked by signing certificate); for a library without a home they hand over its authority objects, which the receiving app verifies. No key passes between apps. `DeviceLibraryFlow` is the one library flow for Android apps: the first app makes the library at once with its own Keystore owner key, `addPasskey` makes the passkey (user handle the library ID) and gives the library its home, later apps `letIn` with it. `PasskeyProvider.register` is back on the 0.6 registration parser, and the Kotlin bindings export `parseRegistration`.
- Android: `ChatGateway` (Kotlin, `com.luff.colophon.session`) is the device side of the relay for Android apps, the twin of the Swift `ChatGateway`: the core's `LibraryGateway` over the core's WebSocket client, its store in a file, tool calls answered by the app from its own session. The WebSocket client takes upgrade headers (`WebSocketClient.add_header`, before connecting; names it writes itself and control characters are refused), which the relay's device sign-in needs.
- **Fixed (Swift): a device that kept a library's records but lost its keys said "No passkey for a library is on this iPhone" when the person picked the wrong passkey.** The library flow asked for any passkey of the relying party, so another app's passkey or another library's was offered too. It now offers only the passkeys this device's copy of the history names as current controllers, and says "That passkey opens a different library" or "That passkey can't open a library" when the choice is wrong (`LibraryNotice.Kind.passkeyForAnotherLibrary`, `.passkeyNotForLibrary`). New passkeys are named after the app that made them ("LUFF library, made in Sepia, December 2026"). `WebAuthnCeremonies` gains a discoverable get with allowed credentials; its default ignores the list.
- **Fixed (Swift): the found library's own passkey was refused with "That passkey can't open a library".** iOS returns no user handle when a passkey request names its credentials, so the handle check failed for exactly the passkeys the flow had offered. A passkey picked from the found library's list now opens that library; the home's history read still checks it is a current controller. The flow logs why it showed a library's records without opening them, and what a passkey sign-in got back, to the unified log (subsystem `works.luff.colophon`, category `library-flow`; no IDs).
- **Fixed (Swift): a first launch could stop at "Can’t reach your library yet" when the quiet passkey check failed.** The check before an app makes its library passed over only "no passkey", "not supported here" and "cancelled"; any other answer from the system (a simulator without iCloud Keychain gives one) or a passkey that isn't a library's was shown as an unreachable library. The check now never stops an app opening: it makes its library, and says why when a picked passkey can't open one. The reason goes to the unified log.
- Swift approval reads its terms from the signed request, and a pairing is spent after a substituted request is refused.
- JavaScript: file-backed member keys for Node and Bun, and `@colophon/core/server` to verify signed calls in a service.
- Swift and Kotlin bindings regenerated for the reduced surface.
- Malformed HTTP request targets and noncanonical home paths receive 400 before authorization and dispatch.
- Relay uploads are checked against per-route limits and share a 10 MiB process-wide budget and per-address concurrency limits. Protected record and predecessor writes check call syntax before buffering. Authority and pending uploads are capped at 4 MiB and 10 MiB by default.
- Home forwarding checks all DNS answers, pins the connection to a checked public address, refuses redirects, and splits authority uploads that receive 413.
- Swift, Kotlin and JavaScript sessions reject a home appointment when its signed request asks for anything beyond `{"serves":["home"]}`.
- The Swift approval sheet shows service purposes, record kinds and requested limits, and refuses undisplayed fields. Default session approval on Swift, Kotlin and JavaScript withholds services.
- Grants and both renewal forms restrict shares to the named member and existing epochs in scope. The record reader takes initial seals from the epoch introduction.
- A failed optional Swift predecessor final leaves the successor open with succession unverified.
- The pending transition list displays only verified proposals.
- Home appointments reject grants of record access, service access or import.
- An unauthenticated next entry remains reportable and leaves the verified prefix available for account actions.
- Unrelated legacy objects no longer select upgrade bootstrap for a verified native 0.5 history.
- Unknown content in single-rule and member-rule entries fails as `malformed` without setting a reader stop.
- The WebSocket reader compacts once per read and closes with 1008 after 256 control or empty data frames in one read. The FFI accepts chunks up to 64 KiB.
- Stream diagnostics redact repeated ticket parameters and omit WebSocket request bytes.
- Stream clients ignore hello and saved resume cursors over 256 bytes.
- Session clock samples require a matching outstanding ping to the replying member. Each reply consumes its match.
- The JavaScript host clock counts sleep when its performance clock pauses. The JavaScript WebSocket host requires TLS except for opted-in loopback tests, bounds incoming text to 20,480 UTF-8 bytes, and handles callback failures.

## 0.5.7 — 2026-11-25

No format change. The spec stays Colophon 0.5, revision 18; §13.3 now states which heads a reader keeps, and §4.3, §12.3 and §13.4 state the passkey read below (changes §A.15, rows 242 and 243). The heads fix is in the core alone. **A home must be redeployed** for the passkey read: a 0.5.6 home refuses every passkey-signed call with `refused:origin`.

- **Fixed: a device that synced for days stopped syncing** with `malformed: too many head envelopes`. Every pass fetches the home's head, and a head over an unchanged history is a new envelope (a later `issued`). The account held every head envelope it was ever given, in memory and in its saved verifier state, so after about 64 passes it could build no call view and every exchange failed. iOS and Android devices were both affected. Once it holds more than 32 heads, the account now keeps at most three per claim (spec §13.3). A claim is one home over one `(seq, digest)`. Of the heads of a claim that are canonical, verify under that home's key and are no more than 60 s ahead of the clock, it keeps the earliest `issued`, the latest, and the lowest body digest (the witness a `final` takes). Every other head is kept, and no claim is dropped, so coverage, `final` witnesses, fork and equivocation evidence, and freshness are judged as before. Head marks, which detect rollback, are stored apart and are unchanged. When heads are dropped, the verdict and the saved checkpoint are computed again from the retained objects. A view built from more than 64 held heads takes, in order: fork evidence; each current home's highest verified head; the other verified heads, newest first. **A device that already holds too many heads heals when its account opens**, from its saved state or its store: no rejoin, and no Home change needed. Its next saved state holds only the kept heads.
- **A history read signed by a passkey, before admission.** A device that is not a member yet, and holds only the account ID, a home's base and the person's passkey, reads and verifies the history with `colophon.history.read` calls signed by that passkey, as spec §13.4 lets a controller holding `approve`, `control` or `recover`. It names the invite's entry as `asOf`, or the genesis `(1, account ID)` when it has none. The history is accepted only when it verifies from seq 1 against the account ID, holds that entry, ends at the home's fresh signed head, and names the passkey as a current controller.
  - **Which passkey.** A discoverable get returns no public key. The SDK asks the passkey once over a challenge it chose and recovers the candidate signing points from that assertion. An invite's owner key ID picks one; without it, the first read's assertion does. No invite format changes.
  - **Kotlin** (`com.luff.colophon.session`): `ColophonJoin.readHistoryWithPasskey(passkey, ownerKeyId)` returns a `PasskeyHistory` (the files to store, the signer as an `OwnerPasskey`, and every current WebAuthn controller as a `PasskeyControllerView`). A passkey is a `PasskeyAuthenticator` (`rp`, `get(challenge, credential)`); on Android, `CredentialManagerPasskeys(rp, credentials)`.
  - **Swift** (`ColophonSession`): `ColophonJoin.readHistoryWithPasskey(_:ownerKeyID:)` returns a `PasskeyHistory`. `PasskeyAuthenticator` and `PasskeyGet` are in ColophonKit; on Apple platforms, `DiscoverablePasskeys(rp:)` in ColophonKeys, over a new `WebAuthnCeremonies.assertDiscoverable` (the default implementation is unsupported).
  - **Core and FFI**: `account_passkey_points`, `AccountHistoryRead.prepare_passkey` and `account_verify_with_passkey` (core `v05::join::passkey_points`, `verify_with_passkey`, `v05::write::calls::prepare_passkey_history_read`, `v05::signature::assertion_points`).
- **Approving one's own join, and recovery, with a passkey.** `ColophonJoin.approveOwnJoinWithPasskey(passkey, ownerKeyId, open)` reads the history with the passkey, stores it beside this device's request, opens the session the host builds with that passkey as its owner controller, and approves this device's request. The passkey opens its own slot and signs the grant, and the session syncs, so the home holds the grant. `ColophonJoin.recovery(configuration, account, home)` and `ColophonJoin.recoverWithPasskey(...)` do the same for a device that knows only the account and its home. It refuses a session whose store does not hold exactly the verified history, whose owner or member key is not this passkey or this device, or whose stored request is not the one this join made. It returns once the home holds the grant, and otherwise answers `unavailable` with the grant stored for the next sync. The passkey must hold `approve` or `control` and a slot of its own; a `recover`-only passkey can read the history but is refused (`refused:outOfScope`) before anything is stored or signed. Swift has the same API.
- **`ColophonSession.approveOwnRequest(expected)`** (Kotlin and Swift): approves this device's own request with the session's owner controller, as the scan path does, and only when the stored request is exactly `expected` (when given).
- **Home** (`colophon-home-wasm`, `relay/`): for `colophon.history.read` at its own endpoints, a home now accepts a WebAuthn controller's call from an origin the controller's descriptor allows for authority signatures, at S and at the latest state. Before, a home had no call-ceremony origins configured and refused every such call with `refused:origin`. A key that is no current controller is still answered `refused:revoked`, as a member no grant names is, and a call whose controller ID is not its key's ID is now answered `refused:revoked` before the ID is looked up (it was `badSignature` for a current controller), so a caller without a controller's key learns nothing about it. The reference home also looks up no replay rows for a call that does not prove possession of its key or names a controller that is not its key. Calls for any other purpose are unchanged.
- **Known limit.** A device with no earlier state trusts the one home it reads, as a device joining at an invite's head already does: a home that cuts the history short and signs fresh heads over it can show a controller a later entry removed. A grant signed on that tip is a fork other readers refuse. The SDKs do not yet fetch the other homes' heads of an account at `headQuorum` above 1 (spec §13.4 says a device SHOULD).
- **Prompts.** A passkey read asks the person once to identify the passkey and once per page of 64 entries, plus one more without a key ID about half of the time. Approval then asks for the passkey's slot and the grant's signature.

## 0.5.6 — 2026-11-25

No format or reader-rule change. The spec stays Colophon 0.5, revision 18.

- **Operator delete** (reference home, `relay/`): with gate `token`, `DELETE /v1/operator/slots/<slot>?generation=` removes a provisioned slot's data and its row through the release path, an appointed slot included, and answers 204. It requires the slot's current generation (409 `refused:staleGeneration`) and a suspension first (409 `refused:notSuspended`); a configured slot is refused (409 `refused:configured`), and a name not held answers 404 `refused:notProvisioned`. The name can then be provisioned again with a new generation.
- **A home's standing**: `GET /v1/operator/slots/<slot>` also reports `standing`, this home as the account's verified history names it (`unappointed`, `home`, `revocationPending`, `revoked`, `notHome`, or `unknown`), so an operator can act on an account's own removal of the home.
- **Swift session**: the due loop's update and the update after a sync pass that changed nothing are built only after the member has opened any epoch shares sealed to it, as a refresh does; with no engine open (locked, or discarded since the pass began) they reconcile, so a locked library is reported `.locked`, never `.noLibrary`.

## 0.5.5 — 2026-11-24

No format or reader-rule change. The spec stays Colophon 0.5, revision 18.

- **Operator API and read-only slots** (reference home, `relay/`): with gate `token`, the provisioning token also authorizes `GET /v1/operator/slots/<slot>` (`{"slot","provisioned","suspended","generation"}`) and `POST /v1/operator/slots/<slot>/suspend` and `/resume` (204), which require `?generation=` (400 without it, 409 `refused:staleGeneration` when the name has since been released and provisioned again). Without gate `token` the paths answer 404.
  - A suspended slot serves every read (the head, history, pending objects, records, blob chunks, the change feed and its long poll) and refuses every data write with 403 `{"result":"refused:subscriptionLapsed"}`: record, live value, blob chunk and predecessor puts, and forwarded heads. History uploads and pending objects (transitions, vetoes, receipts) are still taken and receipted, so the account can appoint another home and revoke this one. It deletes nothing.
  - The suspension is stored as `<slot>/suspended.json`, written atomically, and survives a restart. If writing it fails part way, data writes stay refused until the state is reconciled from disk, and a retry is acknowledged only once the intended state is durable. A suspended slot is never released as unclaimed.
  - The token is checked first. Authenticated operator requests share `provision.operatorPerMinute` (default 600) for the whole home; refused ones count per address against `provision.operatorRefusedPerMinute` (default 10), and never spend or crowd out the operator's share.
- **`GET /v1/operator/slots`** lists every home slot (`{slot, provisioned, suspended, generation}`), paginated by `after` and `limit`, behind the same token and share as the other operator routes.
- **Slot quota at a home slot**: `limits.slotBytes` counts data only (records, live values, blob chunks) and refuses a data write over it with 507 `{"result":"refused:overQuota"}`; the account's history and reads are never refused.
- **History quota at a home slot**: `limits.historyBytes` (default 64 MiB, `COLOPHON_SLOT_HISTORY_BYTES`) bounds a slot's history; an upload, pending objects, a forwarded head or a predecessor entry past it answers 507 `{"result":"refused:historyQuota"}` before anything commits. Reads are never refused.
- **Forwarding is bounded and fair**: a peer's answer is streamed and cancelled past `limits.peerAnswerBytes` (1 MiB); passes run at most `limits.forwardPeersPerSlot` (8) per slot and `limits.forwardPasses` (64) per home; peers take turns within a slot, and each scheduler pass starts from the next slot.
- **Door shares**: provisioning the same slot again for the same account spends no new-slot share and is never refused by one. A grant call sweeps unclaimed slots only once it passes the module's judgement over the operator slot's current state.
- **Private listener** (`COLOPHON_PRIVATE_LISTEN=unix:/path` or `host:port`, or `privateListen` in the config): serves `/v1/provision` and `/v1/operator/*` only; the public listener then answers 404 for both. A Unix socket is made mode 0600; a host must be loopback or private unless `COLOPHON_PRIVATE_LISTEN_ALLOW_PUBLIC=1`.
- **The door's 200 carries `Colophon-Slot-Generation`**, the slot's generation from the same decision; the body (the member request) is unchanged.
- **Hosted mode** (container): `COLOPHON_HOSTED=1`, or a private listener, requires `COLOPHON_PROVISION_TOKEN_SHA256` with gate `token`, and never makes or prints a token.
- **The door and releases**: a token request is authenticated, and a grant call judged without state, before any sweep of unclaimed slots. A release drains the work in flight on its slot outside the door's lock, checks the slot is still the one it started from, never releases a slot whose suspension marker is on disk or whose state is uncertain, and renames the directory aside under the lock and removes it after. A full home waits for releases under way before answering 507.
- **`refused:subscriptionLapsed`** is listed with the reserved home refusals (spec §14). The Swift, Kotlin and JS sessions already show any `refused:` result as received; their documentation now names it.

## 0.5.4 — 2026-11-24

No format or reader-rule change. The spec stays Colophon 0.5, revision 18; 0.5.x homes and apps
continue to interoperate, and a home's data directory opens unchanged. There is no 0.5.3 release.

**Home (`relay/`, `colophon-home-wasm`)**

- **Container image**: `relay/Dockerfile` and `relay/container-entry.js` package the home as an image configured by environment, with its key, token and data on one volume, for amd64 and arm64. CI builds it and publishes it on a final tag. See [`docs/self-hosting/docker.md`](docs/self-hosting/docker.md).
- **Idle cost**: the module tells the scheduler when something can next come due, and the relay makes no module calls for a quiet slot until then. Eight idle libraries went from a full core to about 1% on a small machine.
- **Writes ordered against revocation**: a record or predecessor write is judged under the slot's lock, so a write that arrives while its author's revocation is being applied is refused. Change-feed pages, history pages and history files are judged and selected over one state, and a long poll ends when the home's state changes.
- **Replay log**: compaction is durable and keeps unfinished writes pending; a failed write stays pending for recovery and each row keeps its real outcome; a log that cannot be read whole refuses to open; durable files are written whole; a checkpoint is acknowledged only after a strict directory sync.
- **Shutdown**: the relay waits for a home's own work, aborts waits on other homes, and answers 503 with `Retry-After` while closing; a released slot still answers 404.
- **Container safety**: the entry point refuses to start a new home beside an existing data directory and leaves another relay's lock alone. Moving an existing home into the container is an offline handover.
- CI now runs on pushes and pull requests to release lines.

**Core**

- `record_due` no longer copies the held state when nothing is due, and restores the live set when a recording fails part-way.

**Swift**

- **Folder writes**: a session's writes name its own file presenter when coordinating, so a signed write no longer waits on it (about 0.5 s to a few milliseconds per write on a folder store). Per-open and per-batch work in `FolderMedium` is cut.
- **Batched writes**: `perform(_ commands:observed:)` signs and stores up to 256 commands under one reconcile and one snapshot. A failure part-way returns the durable prefix in `BatchInterruption`.
- A write builds one snapshot instead of two, and the pre-write reconcile hands the engine only what changed in the folder.
- Sync coalesces watcher refreshes and re-checks the folder before each later home.
- Fixed: a store error after a write became durable no longer reports failure, and a receipt for a command that keeps a live head now names the new operation.

Known limits of the reference home, unchanged in this release: exclusive use of a data directory relies on lock files and a heartbeat rather than a kernel-held lock; keep the machine's clock synchronised, since a clock set far ahead and then back can let an old call through; never restore part of a data directory.

## 0.5.2

No format or reader-rule change. The spec stays Colophon 0.5, revision 18;
0.5.0 and 0.5.1 homes and apps continue to interoperate.

- **Join at an invite's history head** (#60): Swift and Kotlin `ColophonJoin` can request membership with only an account ID, a home base and a history head, then fetch and verify the history after approval. The accepted history must include the invite head, the exact membership request's grant and a fresh head from a current home serving that base. The core's **"no current home serves this base" case now returns `badSignature`, not `malformed`**. History reads are bounded; controller descriptors come only from accepted history.
- **Keep imported dates** (#64): `perform(_:observed:claimed:)` in Swift and `perform(command, observed, claimedMs)` in Kotlin carry an earlier signed operation date through the core and bindings. Future dates are refused, and authorization and clocks still use the real time.
- **Appoint homes after account creation** (#66): Swift and Kotlin `appointHomes` can appoint homes and optionally add a controller, including its own unlock slot, in one transition. A home-less account records it immediately; an account with a current home reports the pending transitions. Calls resume safely after interruption and check the requested endpoints, controller roles and slot holder. Adds `account_controller_json` to the FFI.
- **Wipe secrets and fix core/FFI correctness** (#67): AES-GCM key schedules and owned secrets use real zeroization. Schema validation handles signed integers, type arrays and exact integer bounds; advertised import query tools are callable; native-engine locking handles concurrency and callback reentry without deadlocking.
- **Harden the reference relay** (#68): clean up disconnected long polls, filter wakeups and cap waiters; avoid body reads for HEAD/304 while verifying GET integrity; enforce If-Match before identical-byte shortcuts; fix immutable-write races, symlink/staging handling, cross-process data-directory locking and graceful shutdown.
- **Speed up verification and resumed opens** (#69): bounded prepared-key reuse and native parallel verification preserve signature checks. Imported plaintext memos survive partial resumed opens, and pending-veto verification no longer grows quadratically.
- **Optimize native release builds** (#70): Apple, Android and home-module builds use `opt-level = 3`; browser WASM keeps size optimization through the separate `release-wasm` profile.
- **Fix multi-home state and forwarding** (#71): persist covering-home candidate-slot ownership, bound standing candidates, forward matching history/head snapshots, suppress heads after failed history uploads and enforce the 15-second pass deadline. Several homes remain experimental; deep-fork paging gaps are listed in [docs/multi-home-open-issues.md](docs/multi-home-open-issues.md).
- **Batch reads for plain relay slots** (#73): `POST /records/batch` reads 1–256 unique record paths with existing bearer authorization, integrity checks, a 64 KiB request bound and a 4 MiB encoded response budget. Home slots do not support this endpoint.
- **Require discoverable passkeys** (#62): Android and JS registration send `residentKey: "required"` and `requireResidentKey: true`. A security key that cannot store a discoverable passkey is refused at creation. This is the likely fix for the observed Google Password Manager registration/sign-in failure, but has not been proven on the device.
- **Wait briefly for a newly created Android passkey** (#59): on Android 14+, the adapter probes readiness every 400 ms for up to 15 seconds; older versions wait 2.5 seconds. The hybrid sign-in entry can satisfy the probe immediately, so this did not fix the observed Google Password Manager failure.
- **Clarify folder-only accounts and ask-first joins** (#58, #63): an account may be created without a home for shared-folder sync, with host-provided warnings. A new member may request admission first and fetch history after approval from the invite's head.

## 0.5.1 — 2026-11-20

0.5.0 plus the fixes and additions below, with no format or reader-rule change: 0.5.0 homes and
apps interoperate with 0.5.1. The spec stays Colophon 0.5, revision 18.

- **Provisioning by grant** (reference home, `relay/`): the new gate `grant` provisions a slot when the request carries a 0.5 call (`Authorization: Colophon <call>`, purpose `home.provision`) signed by a member of an operator account held in one of the home's own slots. No shared secret is needed.
  - Revoking or expiring the member stops it at once.
  - Each member is bounded by its grant's terms, by `grantMaxSlots` and by a durable `grantPerHour`.
  - The gate may be a list, for example `["grant","token"]`.
  - Provisioned rows record `by`, and `bun relay/server.js provisioned <config>` lists them.
  - No format and no reader rule changes. Core gains `Call::verify_possession`, the existing possession step moved out unchanged.
  - Settings and the issuing and revoking steps are in [relay/README.md](relay/README.md).
- **Fixed:** the home module's `record_due` grew quadratically slower with an account's history (reference home, `relay/`): when nothing was due, building its log note tried every transition and veto ever held, and verified the whole history again for each. It now shares one verification across all its `prepare_*` attempts and skips transitions already recorded and their vetoes; what remains is the linear parsing and replay of the state every call does (see [docs/performance.md](docs/performance.md)). The note no longer has parts about recorded transitions; what the home records, answers and refuses is unchanged, and no format or reader rule changes. Core gains `VerifiedObjects` (the held objects verified once, bound to them and the clock, with `prepare_activate`, `prepare_vetoed` and `prepare_final` methods), `State::is_recorded`, and a `work-counters` feature for tests. The bug is in 0.5.0.
- **Sessions use a grant** (JS, Swift, Kotlin): `SessionConfiguration.services` asks for service terms (§10.1), approving with a `ServiceGrant` can only narrow them, `signCall(audience, purpose, args)` signs a call with the member's own key, and `provisionRequest(door, audience, slot, base, account)` provisions a slot by grant and plugs into `HomeConfiguration.request`. A grant's slot condition must also allow calls naming no slot, since conditions bind the member's own history reads (see the session guides). No format, binding or core change.
- **Fixed:** a session could stay in the `refreshing` phase after a cancelled refresh (Swift, Kotlin) or a cancelled key prompt during one (JS), and an older refresh finishing late could overwrite a newer one's result. A refresh now restores `ready` on every exit and publishes only while it is the newest; a command failure that set a phase keeps it. The bug is in 0.5.0.

### Known issues

- On a device, opening an account that holds many vetoes is quadratic in their number
  (`derived::effective_objects` calls `check_pending_veto` for each). Not fixed.
- At head quorum two, a device one forward ahead of a home can get one refused sync pass before
  the next one succeeds.

The rest are in [docs/known-issues.md](docs/known-issues.md).

## 0.5.0 — 2026-11-19

Frozen on 2026-11-16 (spec revision 18) and released on 2026-11-19. Nothing was published in
between, so the fixes found in that time are part of 0.5.0 rather than a 0.5.1; none changes a
format. They are listed under "Fixed before release".

**One portable identity: an account.** An account is a keyring of controllers whose identifier is
the digest of its first authority record. Members (apps, devices, agents, servers) act under
grants, sessions act for members through links and calls, and a home keeps and vouches for the
history. Changes that weaken an account wait as pending transitions that can be vetoed. 0.4
libraries upgrade in place; libraries of the shipped Swift apps move by a verified succession.
Spec: [colophon-0.5.md](spec/colophon-0.5.md), frozen at revision 18 (provisionally;
see §21); [changes from 0.4](spec/colophon-0.5-changes.md);
[guide](spec/colophon-0.5-guide.md).

### Protocol

- Authority history `/5` (§8): immediate entries for changes that add or tighten, and pending
  transitions with a recovery delay, a veto window, escalation and suspension for everything else.
  Finality is recorded in the history (`activate`, `vetoed`, `final`), so every verifier reaches
  the same verdict from the same objects, in any order.
- Conflicts: evidence, forks with and without homes, and `resolve`, which keeps one branch.
- Dropping a lost home (§8.7): a full set needs no receipt from the homes it revokes, so a home
  that is gone or refuses cannot block it. An account with two units (for example one control key
  and one separate recovery key) can drop the home, appoint another and continue.
- Vault and slots (§7): removing a slotted controller retires the vault, and a `vault` entry and a
  `rekey` follow. Pairing by code or by scanning the request; the seed moves to a new device under
  its own label.
- Member approval consumes a confirmed pairing (§9.1). The SDKs no longer approve by a 32-bit
  ID-prefix code.
- One current-principal check (§8.5): an expired or provisional member's `endSessions` is
  refused.
- Members, terms and records (§9 to §11): renew, revoke with `kept` and up to 16 heads,
  `endSessions`, `/5` operation headers, author chains and proposals.
- Links and calls (§12) with a replay store; heads, rollback marks per home and equivocation
  evidence (§13).
- The upgrade door (§8.2, §20): a later format version reaches an existing account in place, by one
  transition that raises its layout. A 0.5 reader stops at a final raise, trusts nothing new and
  keeps reading what it holds (§1); a stopped home follows the table in §13.6.
- Upgrade from 0.4 in place (§16.1) and succession from the Swift keyring format (§15, §16.3),
  with a `migration` entry.
- Text-only reservations: paid-home refusals, `colophon.` names, `account` and `organisation`,
  the export and close purposes, `layouts`, `refused:notGranted`.

### Homes

- The account engine syncs with a home: head, then authority, records, live state and blobs.
- The home module (`colophon-home-wasm`) admits only what verifies, receipts transitions and
  vetoes, records due transitions and signs heads. One home is supported per account.
- A home keeps and serves every pending transition and veto until it is settled, and a host shows
  each pending change with its due time on every sync. Delivering notices is not part of 0.5.
- Several homes per account are experimental: exchange between homes is informative in 0.5. The
  two-home tests pass; the open issues are in
  [docs/multi-home-open-issues.md](docs/multi-home-open-issues.md).

### SDKs

- **Rust core:** `colophon_core::v05`: the verifier, the write side (prepare, then finish), and
  the account engine with checkpoints and resumption. The 0.4 engine stays beside it.
- **FFI and WASM:** the UniFFI and WASM `AccountEngine` exports, including moving a Swift library;
  secrets are wiped and lists are bounded.
- **Swift:** the Swift SDK session.
- **Kotlin and Android:** the same session model.
- **JavaScript:** the session layer over the web exports.
- One iPhone and one Android device on one account, and test apps for both. The SDKs show a
  stopped account and a home's refusals.

### Fixed before release

- **Sessions (Swift, Kotlin, JS):** a session whose `libraryNamespaces` is wider than its member's
  grant is ready, after `create()` and after an approval that granted fewer namespaces than it
  asked for; it came out `denied`. A session is `denied` only for access its member lost, and
  publishes revisions only for the namespaces it can read.
- **Sessions (Swift, Kotlin, JS):** the owner's engine reads every namespace the device holds, not
  only the app's `libraryNamespaces`, so a revoke from an app with a narrower library keeps what
  the revoked member wrote in the other namespaces held there.
- **Swift:** `approve(_:pairing:grant:)` narrows the request's own terms. It rebuilt them, so a
  grant that changed only the expiry or budget lost per-namespace access and kinds, and the core
  refused it after spending the pairing.
- **JS:** a revoked member reopening cold is `denied`; it came out `failed` because its engine was
  never loaded.
- **Repository:** internal working notes left the tree, the scripts no longer name a build
  machine's paths, and [docs/known-issues.md](docs/known-issues.md) lists the implementation gaps
  beside spec §21.1.

### The reference relay

- The relay serves as a home (`relay/home.js`), one account per slot.
- CORS for a configured list of origins (off by default), and uncompressed answers.
- Provisioning: `POST /v1/provision` creates a slot at run time, bounded, with an open or token
  gate (off by default). A slot not claimed within 24 hours is released.

### Packaging

- `scripts/package-release.sh` builds the Apple XCFramework, the Android AAR, the JS package and
  the home bundle from one commit into `dist/release/<version>/` with `SHA256SUMS`
  ([docs/release-packaging.md](docs/release-packaging.md)).

### Performance

From [docs/performance.md](docs/performance.md): the native engine, software keys, an M3 Max on a
loaded machine; median / worst of five runs.

| Operation records | Cold open | Resumed open | One stored write | Peak RSS (cold) |
| --- | ---: | ---: | ---: | ---: |
| 2,000 | 0.857 / 1.011 s | 0.221 / 0.227 s | 17.11 / 41.85 ms | 87.2 MB |
| 10,000 | 4.962 / 7.102 s | 1.047 / 1.210 s | 30.86 / 88.76 ms | 408.2 MB |
| 100,000 | 47.377 / 54.048 s | 19.622 / 25.794 s | 179.83 / 184.28 ms | 4,422.2 MB |

The 2,000-record case meets the Mac limits it was measured against.

### Conformance

- `conformance/0.5/`: the 0.5 vectors, replayed by the Rust verifier. The README indexes what
  covers each required item and names the items that nothing covers yet.
- Spec §21 records each freeze condition as met or open, and the owner's decisions: the freeze is
  provisional, two complete replayers are deferred to v1.0, and the open gaps are closed in 0.5.x
  without changing any format.

### Limits

What 0.5.0 does not do is one list, in
[spec §21.1](spec/colophon-0.5.md#211-what-050-does-not-do). It starts with the lock-in limit: an
account whose control and recovery controllers all sit in one unit cannot drop a home that is lost
or refuses (a full set takes two units); its way out is a new, unrelated account and an import of
the records the person's devices hold.

**Known gap: the §6.4 warnings.** The reference sessions (Swift, Kotlin and Android, JavaScript) do
not yet give the §6.4 warnings before the genesis is written; they expose `soleDevice` afterwards.
The warnings stay normative for hosts. Until the sessions give them, an app checks the creation
parameters (one home, every control key on one device, exactly one recovery unit) and warns before
it calls create.

### Withdrawn to 0.6

Designed in the freeze package and deferred by revision 17
([design](docs/design-freeze-package.md), "Deferred to 0.6"; changes §A.12):

- Behind the upgrade door: F1 (unknown content, one rule), F4 (raisable limits and
  `witnessWindow`), F5 (namespaces after genesis, a live-rule registry), F6 (opaque members), F7
  (location statements).
- Needing no door: F8 (invites).

## 0.4.0 — 2026-11-08

**Keys and the keyring.** A clean break from 0.3's authority: no 0.1 or 0.3 authority record is
interpreted. Older libraries move to 0.4 by clean copy. Spec: [colophon-0.4.md](spec/colophon-0.4.md),
[colophon-0.4-keys.md](spec/colophon-0.4-keys.md).

### Protocol

- A keyring of controllers replaces the root and the recovery identity. Controllers are
  passkeys, security keys, device owner keys and recovery kits, with `approve`, `control`
  and `recover` roles, a control threshold and a recovery threshold.
- Authority records carry `raw` or `webauthn` signatures and cosignatures. WebAuthn checks are
  exact: challenge, origin (with an allowlist for Android app origins), RP hash, flags, strict
  DER, and high-S accepted.
- Epochs are sealed to a vault, which opens through `sealed`, `prf` or `combined` slots. New
  PRF routes are built only from a credential-restricted assertion, and are bound to the
  published descriptors.
- Recovery only adds. It can't manufacture control below the control threshold.
- Removing a controller, demoting one, or changing its agreement key or slots rotates the vault.
- Controllers aren't members, and no key serves two principals. Agents can never hold authority.
- The root import role becomes an expiring `grant.import`.
- `reshare`, `handover` and `recover` are removed.

### SDK

- **Rust core:** `keys`, `vault` and `slots` modules; authority 4; keyring actions; WebAuthn
  registration parsing.
- **FFI and WASM:** the full key surface, including `begin_create_with` with a recovery kit in
  genesis and `importedFrom`.
- **Swift:** sessions with a separate owner controller and member, kit restore, and the new
  `ColophonKeys` product (passkeys, security keys and Secure Enclave owner keys).
- **Kotlin and Android:** the same session model, Credential Manager passkeys and Keystore
  owner keys.
- **JavaScript:** `Library.createWith`, WebAuthn and WebCrypto providers, and the playground
  on 0.4.
- **Clean copy:** `colophon-clean-copy` in `reference/swift`. It reads an old library as a
  member, without its root; imports into a fresh 0.4 library; and verifies by accounting plus
  an independent reference import.

### Conformance and review

- `conformance/0.4/`: 98 key cases and a complete library fixture.
- Two specification review rounds and an independent implementation security review. Two
  medium findings were fixed, and the final pass reported "Ready to ship: yes".
- Known deviation D-F2-1: a cold 200-entry keyring replay takes about 55 ms, against a 20 ms
  budget.

### Fixes along the way

- The Apple build script no longer leaks deployment-target variables into host proc-macro
  links (which broke on macOS 27), and builds each slice in its own target directory.
- Swift sessions serialize blob scans with refreshes, which fixes intermittent `notReady`.
- Android sessions compute kept digests from the full snapshot on revocation, and keep the
  original engine until rejoin succeeds.
