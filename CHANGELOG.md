# Changelog

## 0.8.0 (unreleased)

- **An app says which of its controls an agent may use** (`colophon/area/1`, crate `colophon-agent`). The agent calls a named action and the app lights up the control. What saves, sends, approves, pays, shares or removes is the person's to press, and an area that says otherwise is refused. `press` answers each call, and an area gives the MCP tools for what an agent may do, none for what is only the person's. A card says what can't be undone, read from the app's kinds. What an agent shows is a card (`colophon/card/1`), as data that the app draws. A card can hold several changes: one yes takes those that are ticked, and only if they are still what the card showed. A showcase (`colophon/showcase/1`) plays samples through the same rules and stores nothing, and `replay` shows what an agent really did in the same frames. Apps in Swift, Kotlin and JavaScript call the rules through `agentRule`; `colophon agent area`, `play`, `replay` and `rule` do the same in a terminal, `rule` for programs without an SDK. An area's page goes to the actions that look. The cases are in `crates/colophon-agent/conformance/area.json` (docs/agent-access.md §5.2). `examples/agent-area` is a small app with a card and a showcase.
- **A call can wait for a person's touch.** `colophon keys request <address> --label <name> --touch <touch-id|security-key>` makes a key that only signs, `keys add <line> --signs production.deploy --expires 365d` says for what, `sign --touch` shows what is being signed and waits, and `check --touch` refuses a call nobody touched a key for (docs/cli.md). The key holds a grant for those purposes and nothing else. In Rust, `Account::check_call` takes `call_origins`, the places a service accepts passkey and security key calls from (empty: none, as before), and `Call::user_verified` says whether a key was touched and whether it checked who it was.
- **`colophon read` fails when the read is refused.** It exits with 2 or 3 as every command does, and says why. It used to print the refusal and exit 0, so a script took it for an answer.
- **The check two devices compare is made from the whole signed request** (every SDK and the `colophon` command, for a request to join and a request to add a key). Two devices with versions from before and after this show different checks, so nobody is let in until both are updated.
- **`colophon sync --watch` says at once when something changed.** It stays running, hears it from the library's home, and prints a JSON line with the parts that changed elsewhere; while it can't hear, it asks every 30 seconds and the line says so. Other commands run beside it: a command waits for a running `sync` for up to 10 seconds and is refused only then, so a script that takes a refusal as a sign that something runs hears it later (docs/cli.md).
- **An app can tell that its device was removed** when the library's home says so: `removedAtHome` (Swift session, Kotlin `SessionState`, JavaScript function), the reason `removed` for changes that wait, and `LibrarySyncStatus.removed` in the Swift library flow, which a `switch` over it must handle. It showed a refusal without a reason. A removed device can't fetch the entry that removed it, so this is the home's word: what is on the device stays readable.
- **A chat app suggests a whole list in one call** (`groups` in a program's `colophon/call`, the tool `<section>__suggest` for others; docs/agent-access.md §5.1), in 1.0 libraries. The person answers each group with one yes. All of it is checked before anything is signed, and asking again with the same request ID suggests only what is missing. `accept` and `decline` take `--list <id>`.
- **Every suggestion of a chat app says which one asked**, on every device, in 1.0 libraries (`from`, shown as `chatApp`).
- **An iPhone or Mac app that answers chat apps itself does both** (Swift `LibraryTools`). `Suggestion` has `chatApp` and `list`, fit to be shown, and the library's settings still show and answer a chat app's single change. For other hosts: `begin_tools`, `begin_tool_list`, `begin_list_group`, `finish_list_group` and `ToolList`; `begin_tool_proposal` takes the chat app's `name`, and `proposals_json` gives `chatApp` and `list`.
- **Several records can be suggested as one** (`colophon.suggest`, in 1.0 libraries). One suggestion holds up to 64 records in order, in one section, and says which list it is on and for which chat app it was made. A person accepts or declines all of it: where a section has declared kinds, one record that breaks a rule leaves all of them without effect, on every device; in books, notes, saved links and podcasts the device that accepts checks them all first. A suggestion can say what a record was (`was`), and a yes is refused as `outdated` if it has changed since; and it can leave a record alone that is there already (`ifThere`). `review_suggestion` (Swift `ColophonSession.review`) gives what a yes would do now and each record before it, for an undo. `colophon write <part> colophon.suggest <json> --propose` makes one, and `colophon proposals` lists what is in it.
- **Several suggestions can be answered at once** (Swift `LibraryFlow.answer(_:accept:)`). It gives an answer for each row: settled, answered the other way on another device, not confirmed yet, or not answered because it changed.
- **A browser hears Don't Allow.** A home's inbox takes an app's request too (a browser asks as one), for the same seven days; agents and servers are still refused. `mountWebLibrary` posts its request there, shows Not let in with the day, and shows when the request ended, each with Ask Again. Where the home can't tell a browser, the waiting screen says so. It checks less often as time passes and not while the page is hidden. An app's request that is scanned or pasted keeps no end. A home needs the new home module.
- **A web app with its own screens can let a device in** (`LibraryFlow.letIn` in JavaScript). It reads a code, says why one is refused, shows what is asked for in plain words, and lets in only what was asked for and shown. A code that anyone carried needs its check compared on both devices first. `LibraryFlow.requests` lists the devices and apps that wait at the library's home, and Don't Allow there reaches the one that asked. A short code works in place of a scan, both ways: `letIn.enterCode`, and From Another Device in `mountWebLibrary` when it is given a `meetingHome`. `session.libraryKeys` lists the library's keys.
- **A web app with its own screens shows the library's keys and what waits to change it** (`LibraryFlow.keys` in JavaScript): each key with its date, removing one, and each waiting change with all it does and when, to finish or to stop. A change is finished only as the person read it. `enactChange` throws `WouldTakeBack` where finishing would take back what someone wrote.
- **A web app adds a passkey to the library** (`LibraryFlow.passkeys` in JavaScript, `ColophonSession.appointKey`). It opens the library by itself, and is asked once for the proof and the lock. One that the library's rules make wait is kept in the browser and finished after that, a reload in between included.
- **A browser that was let in changes the library with one of its passkeys** (`LibraryFlow.passkeys.use` in JavaScript), without a reload and after one. The key a browser stores itself is never offered for that: any script of the page could use it with nobody there.
- **A web app with its own screens lists the library's devices and removes one** (`LibraryFlow.devices` in JavaScript). A device that is also a key of the library loses its key with it, and the question says so first.
- **A web app with its own screens shows what each app and agent may do** (`LibraryFlow.access` in JavaScript), gives a device, app or agent more of the library or a later end, gives access again after it ended, and removes one. It is signed only while the grant is exactly the one the person was shown.
- **A browser finds the library a purchase pays for** (`findHostedLibrary` and `locateLibrary` in JavaScript, Find My Library in `mountWebLibrary` with `hosted`). The app's service answers with a place only; a device of the library still lets the browser in.
- **The first screen of `mountWebLibrary` lists the ways to a library in order**: the purchase, another device, and the address last, on its own screen (`join.address`). An app that gives neither `hosted` nor `meetingHome` still starts at the address.
- **A browser that can't open its library says why** (`libraryProblem`, `problemFor` in JavaScript, and `mountWebLibrary`): no answer, a busy home, a home that no longer has it, a full browser, keys it can't use, or an app to update. Only no answer and a busy home are tried again by themselves; a page opened offline shows that too, where `mountWebLibrary` failed before. The phase `retry` has `full`, and no longer says that the home can't be reached. `SessionState` has `settledSyncState`.
- **A browser that waits to be let in says when it last checked** (`mountWebLibrary` in JavaScript). Its code stays on the screen through every check; offline, the line says that it keeps asking, with the time of the last answer.
- **A web app says what keeps its library from syncing, and since when** (`LibraryFlow.syncStatus` in JavaScript, and `mountWebLibrary`): offline, a home that can't serve now, a full home, one that isn't paid for, or an app to update. A write that a home refused or failed no longer counts as a sync, so `lastSyncedMs` stays when it was.
- **A web app with its own screens shows what apps and agents suggested, and answers it** (`LibraryFlow.suggestions` in JavaScript), one or several at once. A change to a book is shown whole beside the book as it is, an app that offers itself as the default is one choice, and only what was shown is accepted. Each answer says whether it stands, after a sync. `Suggestion` has `chatApp`.
- **A key that waits can be finished later, on Android too**, after the app was closed as well: an app whose own key made the library signs with it again at each open, not with a passkey. One key is added at a time, a closed prompt leaves no row behind, a removal that ended without effect is said (`LibraryKey.removalEnded`, `keepKey`), and `LibraryKey.canFinish` says when to offer Finish.
- **What apps and agents suggest, on Android too**: `DeviceLibraryFlow.suggestions()` lists it in plain lines, `accept`, `decline` and `answer` sign only what was shown, and say when another device had decided otherwise.
- **An Android app can become a key of its library** (`DeviceLibraryFlow.makeThisDeviceAKey`): with the passkey it holds, or by `colophon keys add` on a computer (`keyApproval`, `checkKeys`). Its own key signs from the moment it is one, without a relaunch; an app that came in with the passkey signs with that again at the next open, until `checkKeys`. `replaceKey` puts a new passkey or security key in an old one's place, and goes on with the same new key if it was stopped.
- **Removing a device removes its key, on Android too**, and the confirmation says so. While the device is out and its key is still one, the page says so (`LibraryPageFacts.removedDeviceKeys`), after a relaunch too.
- **Access is widened and given again on Android as the person read it** (`renewalReview`, `giveAccessAgain`, `changeAccess(reviewed:)`). An agent gets more only from a review of what it has, and only the operations that review shows; access that ended starts again only when it is still what was read. `LibraryAccess.services` lists what each may sign for. `ColophonSession.renewAccess` no longer starts access that ended without a review.
- **Using a library you already have, on Android too.** The passkey alone finds its library (`signInWithPasskey()`), `HomeLocator` asks the app's service where it lives, and `findHostedLibrary` finds the one a purchase pays for; `waysIn` gives the order. The library here stays open until the other one let the app in, and a join that fails or is given up says that nothing changed. A device that can't change the library's keys is told so before a passkey is made.
- **A request to join says when it ends, on Android too.** Offline the code stays up (`LibraryFlowState.Waiting.cannotReachHome`); after seven days the screen offers Ask Again (`askAgain`, `askAgainForExistingLibrary`), and Stop Asking forgets the request, so another library can be asked. The request is kept in the app's `DeviceNote` (`asked`), and a store of your own (`RecordMedium`) now needs `forget(path)`.
- **Android apps see who is asking to join, and hear Don't Allow.** An app's request waits at the library's home (`HomeInbox`), so the library's devices list it (`DeviceLibraryFlow.joinRequests`, `refreshRequests`, `dontAllow`), and the asking app shows when it was turned down. A request from that list is let in only after its check was compared, within ten minutes, and one that was turned down only after its device asked anew. `joinRequestList` says whether the last read worked.
- **A short code instead of a scan, on Android too.** A phone shows a code (`askAnotherDevice()`, `anotherDevice`), a device of the library types it (`letInByShortCode`), and the request comes back to be let in once its check was compared. The phone that showed the code opens the library only once its person said that both show the same (`Waiting.comparesCheck`, `joiningCheckMatches`, `joiningCheckDiffers`).
- **A code that can't let a device in says why, on Android too**: a request to become a key, one for another library, this phone's own, one that ended, or no request at all. None of them uses up a place in the five requests an hour.
- **Shared data on Android.** The Kotlin session declares the shared kinds when an app holding the library's own key opens it (`ensureCatalog`), names the app that opens each kind (`defaultApp`), joins records with `Connection` and lists `marks`. `com.luff.colophon.books` says where a copy is kept, which books changed, reads an export before anything is added (`BooksImport`) and finds editions and covers without replacing the person's words (`BookLookup`). `perform` takes a batch. Declaring a kind no longer makes a write already begun out of date.
- **Shared data in JavaScript.** The session declares the shared kinds in a library that lacks them (`ensureCatalog`), never asking a passkey owner, and a new library no longer declares one of them without its kinds. New: refs, marks and connections, the default app and the link that opens a record in it, where a book is kept, which books changed, edition and cover lookup, and book imports that are previewed first. `perform` takes a list of commands.
- **A browser asks its person to compare the check when a short code named the library** (`mountWebLibrary`). The waiting screen offers They Match and They Don't Match. Until the person says they match, the browser only asks the home whether it was let in, and keeps and opens nothing of that library. The question stays after a reload and shows in every tab, and an answer in one counts in all. They Don't Match forgets the request and shows the first screen. An app with its own screens uses `session.wasLetIn` until then.
- **Leaving in a browser deletes its key in every tab** (`mountWebLibrary`). The question says that the browser then can't open the library again without a new approval, and that its access ends only when another device removes it. The other tabs close what they have open and show the first screen; where one doesn't, the page says to close it, and the rest is deleted then.
- **Rules that take control away are asked about.** `law adopt`, `law do` and `law propose` ask when the signing key gives up control or nobody could change the rules afterwards.
- **Adding a key with the roles `approve` and `recover` is refused** (`malformed`), and so is one with `recover` alone. An app that calls `addController` with that pair must change it: ask for `approve` alone for a key that lets others in, or add `control` for one that changes everything. Before, the key was added and never got to recover anything. A recovery key is chosen when the library is made.
- **Names someone else chose are listed on one plain line**, also in a library from before 1.0 that still holds one with a line break or a control: devices, keys, homes and ways in, in every SDK and the command line. The library keeps each as it was signed. JSON the command line prints writes such characters as `\uXXXX`.
- **A pasted request line is asked about by its check** on a terminal: `approve` and `keys add` ask whether the device shows the same one, which `request` says. `--yes` works as before.
- **Signed requests name the path the server routes** (JavaScript). `signRequest` and the verifier refuse a path with `.` or `..` segments in any spelling.
- **Creating a library goes on after an interruption** (Kotlin). `create`, `retry` and the next launch finish the same library when its home did not answer. In JavaScript this holds from the moment the library is written, and in Swift a home that doesn't answer leaves no library behind.
- **Translations between kinds** ([the standard](conformance/translation/README.md)). A document says how records of one kind read as records of another and how a change is written back. The records stay as they were signed, no one gains access, and a write that would not read back exactly is refused. Translations can be used in a row, and one can be only for reading. A translation can say how a record is removed, and a field that does not fit is left out and named instead of hiding the record. The rows of saved links, books, podcasts and notes are described as kinds ([parts.json](conformance/translation/parts.json)), so a translation can start from them. Two readers share no code and answer the same cases: the crate `colophon-translate`, and `conformance/translation/reader.mjs` for JavaScript. The apps' SDKs do not offer it yet.
- **A module that brings a translation can ask to read `library.translations`** in a library that has none yet. The library starts to keep them with it.
- **A write can say what it was based on.** A kind that merges by `fields` may have the rule `basis`: each write names the operation that last wrote the record, and one based on anything else is refused. Of two agents that take the same request, one gets it. The other is told: the refusal is called `outdated`, and `colophon call` and the MCP tools look again after such a write before they say that it counts. `basisFree` lists fields that need no basis, such as the one that cancels. `once` lists fields that keep the first value they get. The query `invalidOperations` lists the writes that were stored but not accepted.
- **Kinds with the new rules need a 1.0 library.** A kind with `basis`, `basisFree`, `once`, a `maker` or a `language` is refused in a library founded before 1.0, and so are a law that asks a rule, a member link without a home's address, and taking a field away there: older apps would stop syncing the whole library, or go on showing the old value. `colophon upgrade` moves the library first. In a 1.0 library, update the homes first, then every app and agent, then add the kind.
- **A write that breaks a kind's rule is refused as `rule`**, and the detail says which rule and field. It was `malformed`, which now means only that the record does not have the kind's shape. `outdated` stays the word for a write whose `basis` has changed. In the apps' SDKs either one leaves the session as it is; it used to show the whole library as failed.
- **A 1.0 library has its law from its first entry on**, read off the keys it is founded with: each key that approves is enough for what is sensitive, `threshold` of those with `control` change the law, and `recoverThreshold` of the recovery keys restore the library after its wait. Only keys with `control` sign the first entry; every other key proves that it is held. Counting people instead of keys (`countBy: holders`), `memberRule: control`, an `addThreshold` other than 1 and a key with the role `sign` are refused there, so `CreateParams` no longer has `addThreshold` and `countByHolders`. A law says the same with groups and delays.
- **A record is spelled one way** (1.0 libraries). A number in a record is written as JavaScript writes it, so `15.0` becomes `15`, and a whole number too large for every reader to hold is refused before it is signed: write it as text. Records of older libraries are respelled when they move.
- **An accepted suggestion takes effect where it was accepted**, for every kind in a 1.0 library. A kind in version 1 read it where it was made, under what was written in between.
- **A record made by a later version is held by itself.** It shows that it needs an update, and the other records read on.
- **The name of a chat app and of a list in a suggestion** is one line that shows something: a line break, a control or a mark that turns the writing direction is refused.
- **A home's address is an address its signed calls can name**: `https://`, a lowercase host without a port or a user, and a path with no query and no fragment. A host in other letters is written in its ASCII form (`xn--`). It holds for a home that asks to come in, for the library that keeps another one's records and for an inbox; a home on a port can no longer be named, and a library that has a home at such an address, or at any other this rule refuses, does not open.
- **Names, addresses and labels have one form.** A namespace and a record kind are parts between dots, each starting with a letter or a digit, so `..`, `a..b` and `_a` are none. In a namespace a `_` stands between two letters or digits, so `a__b` and `a_` are none either. The path of a service or a home is segments of `A-Z a-z 0-9 - . _ ~`, none empty, `.` or `..`, with no `%`; a `urn:` audience takes letters, digits and `. _ : ~ -`. These hold in every library: one that uses another form no longer opens. In a 1.0 library a label that people are shown is one plain line with something to see in it, and a law names a key and an account by their IDs, an act by up to 1,024 visible ASCII characters and counts each rule in a list once. Nobody at all can't be given the right to change a law, recover it or stop a change.
- **The part of Cedar that a rule may use is written down** (`ruleEngines` in `conformance/1.0/format.json`): no `like`, `is`, `ip`, `decimal`, tags, slots or annotations. A rule that uses more, or is past a limit on size, now has no answer where it said no before, so a later version can allow more. Use `[..].contains(context.act)` in place of `context.act like`.
- **Who made a record** can be the one who may write a field: `maker` in a kind's `writers`.
- **What someone may do for a time only, or by a rule, counts from when the home recorded it** (1.0 libraries). An approver whose grant has an end, or whom the law asks a rule about, lets someone in or ends an access once the library's home has recorded the change, within five minutes of making it. Until then the change is not in force, and without a home it can't be made. What a grant without an end allows works offline as before. The next change carries the home's signed receipt, so nothing that is lost or exchanged later can alter what counted. A receipt up to a minute ahead of the reader's clock counts, so a device a little behind its home no longer calls such a change undone.
- **A grant that several hold is given up only by all of them together** (1.0 libraries). One of several devices can't end it for the others; an owner can, by ending the grant or changing the rules.
- **An owner's device is one only while its owner's key is** (1.0 libraries). When the key that a device was linked by is replaced or removed, the change names what that device wrote until then, and that keeps counting as the owner's. Anything else it wrote under the old key still counts, but as any other member's: a field only the owner may write is refused. The device stays a member; link it again by the new key.
- **A change of the rules closes a permission whose time ran out** (1.0 libraries). It names what was written in time and known by then. A record that arrives later is refused, whatever date it carries.
- **What was accepted under a module's rule stays when the rule changes** (1.0 libraries). A change of the rules that leaves a member its permission names what it wrote until then and the new rules would refuse, and that goes on counting, on every device. The owner's app or the `colophon` command does it by itself. A record nobody named is judged by the rules in force now, whenever it arrives, so sync an agent before you change its rules.
- **Who gives up access keeps only what the rules allowed** (1.0 libraries). What someone wrote stays when they leave, give up a permission or are put out, or when a permission that ran out is given again, as far as the law then in force allowed it, rules and all. Only a change of the rules can keep more.
- **What an import may not bring is refused** and counted as refused, instead of being left out without a word: a batch by a member that may not import, and in a section with declared kinds a record of an unknown kind or the wrong shape (1.0 libraries).
- **Which apps open a library is the owner's to say.** Only the owner's own devices write the `app` and `default` records of `library`. Any app can suggest them, and a suggestion counts once such a device accepts it: a writer rule is met by whoever accepted a proposal, as well as by its author. Where only some may write a field, only they answer a proposal for it, and its proposer may take it back until they do. A library moved with `colophon upgrade` takes the later version of a shared kind.
- **A law that lets everyone do what it does not name still guards the library itself** (1.0 libraries). With `defaultLevel` `use`, letting someone in, ending an access, new keys and the like stay at `sensitive` unless the law names them.
- **A device ends its own sessions at most twice a day** (1.0 libraries), so it can't fill the library's history.
- **A library in a later format says that this version needs an update**, from its first entry on.
- **Naming the library that keeps the records needs changes that take effect at once.** A 1.0 library sets its delay to nothing before it closes, and can't bring one back after. A test library that did either is no longer valid.
- **A change that waited has one time.** What puts it in force carries the home's signed receipt for it and is dated when the wait ended, however much later someone finishes it, so a library's entries say by themselves when a change took effect. An act counts as recorded only by the home's receipt, not by its signed head. This holds in 1.0 libraries; a test library where a change that waited took effect is no longer valid.
- **A field can be taken away.** In a kind that merges by `fields`, `null` for a field that is not required leaves the record without it. A kind's write tool has `clear-fields` for this, and still refuses `null`.
- **A module can bring translations and an agent** (`translations`, `agent`), and one module fits any app: a namespace that begins with `@` is the section it is installed into (`--into`). `colophon module read` checks a whole module as strictly as a library will. Installing one puts its translations into `library.translations`; an upgrade or removal takes out those it brought that nobody changed (`colophon module`, `session.modules`).
- **Access tiers.** Each part of a library says from where its pages can be opened: `local`, `tailnet`, `tunnel` or `public`. The owner sets it with `colophon tier`, as a signed record in the new catalog namespace `library.tiers`; a part with no record is `local`. In `@colophon/core/server`, `tierGuard` refuses an HTML page that does not show its tier, one asked for from further away than its tier, and a request that a proxy carried in from beyond the listener's network. A tier gives no one access.
- **New keys after a move, in the CLI.** `keys add` takes a security key's request, with its signature over the library's ID, and `keys request --security-key` says what to do in an app. `keys remove` names the keys that stay, and warns when none is a security key or a passkey. `cosign --call-off` drops a change made here that waits for another owner.
- **A home can push a notice of a waiting change to Apple devices.** With an Apple push key in its settings, a home tells the apps that registered for it that a change to the library is waiting, until its delay ends. Without one it runs as before. `beginHomeCall` signs a device's own request to a home, such as registering for push.
- **An app registers for those pushes** (Swift `Library`). `registerForPush(token:)` takes the token of this launch and registers it at each home that can push to the app; `turnOffPush()` and leaving the library delete it. The token is never stored. A custom `HomeTransport` adds `delete(url:headers:)` to turn pushes off.
- **A request to join is read only if its words are plain lines of text.** Pairing answers `invalidRequest` for any other, in every language. `account_shown_name` gives a name someone else chose as one short line.
- **Access given a later end comes back by itself.** An app or agent whose access ended asks its home whether that changed, so one renewed after its end, or while it was off, works again after its next sync. Before, it had to have synced between the renewal and its old end. This is in the member's own app or command: a home needs no update. `colophon approve` says what to do when the key is already in the library.
- **Two apps can save the same file at once** (Swift, Kotlin and JavaScript). When another app on the same store or folder wrote while `putBlob` stored its chunks, it threw `staleRevision`. It now tries once more by itself.
- **Each library counts its own pairings** (JavaScript and Kotlin, as in Swift). Leaving a library with attempts used up no longer holds up the next one on the same device. A lost count closes one hour from the first look at it. An app that updates starts a new count.
- **`namespace add`** declares a catalog namespace with its own kinds, without `--kinds`. `members` no longer tries to check a proof that marks the owner's own device.
- **`colophon upgrade` moves a whole library into a new one.** `--rehearse` does it in a temporary folder with no home and compares the two; `--with` also brings a second library in. The real move goes on after an interruption, compares the new library as its home returns it, and leaves the old one open.
- **A standing agent for any app** (`colophon agent`, crate `colophon-agent`). A person writes a request in an app; an agent does what they asked, offers the rest, and may later speak first. The rules are cases any implementation can be held to (`crates/colophon-agent/conformance/agent.json`), and the app brings only a brief: what the agent is told, may see and may touch. The agent is reached by a program, a signed webhook, a wake, or MCP (standard input, `--http`, `--relay`). It holds no key and never writes. Apps in Swift, Kotlin and JavaScript call the same rules (`agentRule`). A change that the app's own rules would not let anyone undo is only offered, with `lasting` true, so `take`, `putBack`, `undo` and `judge` (in Rust also `take`, `put_back` and `undo`, as a new argument before `remove`) now need the app's `kinds`, one for every kind the agent may touch, and refuse to run without them. That goes for a new record too: a kind without the yes/no field that puts a record away (`removed`, or the brief's own) gets every new record as an offer. `colophon agent` says `kinds` when an app's kinds don't fit its brief or are from a later version; it claims nothing meanwhile, and no request loses a try.
- **A chat app may save, where the person says so.** A pairing reads; it may suggest; and now it may save in sections named one by one (`mcp-approve --save`, `ChatGateway.approve(code:allowed:ends:)`), until its end. There, what the person asked for is done with their words and an undo; an idea of the model stays a suggestion. The tools of the four LUFF apps still only read and suggest. `ChatGateway`'s answer gets the caller (`Caller`: pairing, name, `Allowed`) in place of the pairing and a flag.
- **An app's own tools for chat apps** (`mcp --relay <origin> --through <command>`). The app's program is an MCP server that holds no key: it is told who asks and gets the library through the same pipe, never more than that chat app may have (docs/agent-access.md §5.1). A tool can bring a page that the chat app shows (MCP Apps, `ui://<section>/<name>`): only a chat app that may use the tool can read it, what the page asks for beyond its own text is left out, and `mcp-approve` says which tools bring one. A home that stops answering no longer holds up the tunnel or anyone else's answer, in any `mcp --relay`.
- **Chat apps are offered tool names they can take**: `reading_saved__items` for `reading.saved__items`, at most 64 characters. A standing agent's tools get their app's section in front, `garden__agent_look`. The names with dots still work; the agent's without a section don't. Agents on the computer itself see no change. A relay that charges by section must know the names without dots first.
- **`colophon proposals` names the chat app that suggested something** (`chatApp`), on the computer that serves it.
- **A home that can't be reached is said in a sentence**: it didn't answer in time, or can't be reached and why.
- **A chat app's code comes from its sign-in.** The device is told the client, the exact return address, the challenge and the access asked for, and makes the code from them and a random value of its own (`conformance/chat-sign-in.json`). The person sees where the sign-in returns to. A relay must send these details and make the code itself; without them pairing is refused.
- **Of two agents that take one request, one gets it** (`request` 4, `agent` 2). Each write to a request names the one before it, a request that was called off or taken by another agent changes nothing, and the agent checks that right before its first change, also when it was stopped and starts again. What a person asked keeps its first value. Only the agent writes its own `agent` record; an owner's device may put it away. Undoing a change takes a field away again when nothing was there before, where it used to leave an empty value (`undo` gives `null`). These two kinds need a 1.0 library, and one that has them in an older version can't take these: use a new section.
- **One thing that writes several records is one change to the person** in a standing agent's answer: the others say which they go `with`, and they are done, offered, answered and undone together (`take`, `putBack`). After a crash, what was already changed for a request is not changed again. An `agent` record says which requests it takes and can be put away (`agent leave`); a request that is given back waits from then.
- **An app's suggestions no longer stop at 4,096 request IDs**: those older than 30 days are forgotten, as the command line does.
- **`call --propose`** suggests a change with a key that could make it.
- **A purchase can cover any app's section**: a home takes the section's first word as its kind (`kitchen`), with no list of apps.
- **`combine --bring-in` is never stuck on what can't come in yet.** A change that would have no effect in the kept library (`noEffectHere`), one that names a change the key can't read, and a file that neither this computer nor its home has (`filesLeftBehind`) are left out by name, and a later bring-in tries them again. `--close` refuses until they are in.
- **Moved records keep their writer and date.** An import now carries who first wrote a record, as what kind of member, and when (`written` in its evidence). Before, `combine` gave moved records the importer's name and the day of the move, and an agent's answers were refused as the importer's. `copy` still says nothing of the writers, so a test library stays detached from its source.
- **Moved records keep every reference to an earlier change.** Podcast preferences, answers, accepted answers and context, and notes' runs and proposals named changes by IDs that only the old library had, so they were refused after a move. A link to an item that is named by its change (an `append` kind's) is pointed at the item's new ID, also from another part of the library.
- **A test copy says what it leaves out.** A change that only a named member or an agent may make is listed under `notices`; before, it was missing without a word. A copy of a library that was itself moved names no earlier writer either.
- **A change the source library refused stays refused** when it is copied or combined. It could take effect under the importer's wider access.
- **Unused files can leave a device** (core, bindings and the Swift session; no app uses it yet). The core names the chunks a host may delete: only when the device has loaded everything, nothing it knows uses the file, and every current home has just said it holds the chunk. `reseal_blob_chunk` restores a published file's chunks from its content. In Swift, `collectBlobGarbage()` does this with homes that run this version's relay (its `gracePeriod`, `evictReplicated` and `discardSoleCopy` arguments and `BlobCollection.keptChunks` are gone), and `putBlob` stores the chunks a published file lacks on this device. A required file nothing uses is no longer downloaded.
- **Large libraries.** The first rows show from the saved state before the records load, records are packed into fewer files after a big sync, and a library no longer holds its operations several times over while it opens. A record note found damaged at the load is refused and counted (`EngineStats.refusedParts`). The CLI's sync carries on past one pass's step limit, so a first publish of tens of thousands of records finishes.
- **Packs of records** (Swift `FolderMedium`). Small packs are merged again and again, also when an earlier merge was cut short, so a big library stays quick to open. Records are removed from where they were only once their new pack reads back as it was written, and only when their files are still the ones that were packed. A pack that can't be read, is damaged or is still in iCloud is reported by name or waited for, and never taken for an empty one. Leaving a library that can't be read keeps its records aside.
- **An interrupted write is always completed, and a queued change is written once** (Swift). Once a batch of writes is recorded in the library folder, the next open completes it, also when one file of the record is lost or damaged, and never takes it back. `StorageError.recorded(missing:_:)` says what a write that failed late did not store. A change from the inbox or the outbox that was stored just before the app stopped is found again instead of written twice. A write that an app recorded before it was updated to this version is completed too.
- **A library iCloud moved off the device is fetched whole.** The launch waits and shows how many files are left (`DeviceLibraryFlow.downloading`), says when iCloud stopped, and never takes a missing file for a missing library. `StorageError.downloading` replaces a message to match on.
- **An app too old to read the library no longer says it is synced** (Swift, JavaScript and Kotlin). When a device can take nothing more of a home's history, nothing is sent. `syncNow()` now returns false and `lastSynced` stays when it was. The state says to update the app only when the library's own keys signed what this version can't read: the engine's `noProgress` fault then has the code `newerFormat`. A home that stalls gets no such advice. In Swift `LibrarySyncStatus` has a new case, `updateNeeded`, which an app that switches over it must handle.
- **An app opens its library also while another device's item arrives** (Swift). Opening the kept library reads up to eight times when a sync brings something during the opening's own check. It stopped with "can't open" before.
- **Bringing a library in goes on by itself only when the choice is clear** (Swift). The kept library, the earlier one and a choice still waiting on the device must all say Bring Them In or hold nothing. Otherwise nothing starts until the person chooses again.
- **Moving into another library** (Swift and Kotlin). Bring Them In, Keep Them Separate and Not Now are records in the library, survive a relaunch at any step, and open the chosen library without waiting for a silent home. Bringing in, undoing it and closing the source library are separate choices.
- **Changes kept on the web are not lost without a word.** A change is looked for in the library before it is made again or called refused; one that can no longer be read is listed as refused until it is dismissed; and Start Over asks first while changes wait. `ensureCatalog` gives a device only the shared collections its app lists, or the ones the app names in the call.
- **A notification for each change waiting to take effect** (Swift `Library`). When a sync has read all the history one of the homes shows and the app is not in front, the person hears once of each new change to the library's keys, homes or access that this app didn't make and when it can take effect. The app asks for the permission for notifications and calls `backgroundRefresh()` from its background task; the library asks for nothing. The system decides when an app may run in the background, so a change can take effect before anyone is told. The notice cards say when a waiting change of the library's rules was made with a key this device also holds, and that stopping one stops every other one that waits.
- **Letting devices in.** A home keeps join requests and a meeting place for short codes, so a device waiting to join is listed on the library's devices and hears Don't Allow. `colophon requests` lists and declines them. Setting up the shared collections (Swift) gives another device `library.devices` only where that device asked to write it and was let in to write, without conditions or a right to pass access on. A device whose access has ended is left as it is.
- **Letting a device in without a scan shows a check on both devices** (Swift). A device that asks by a short code, from the home's list or by a pasted code shows twelve characters, such as `K7QF 9M2T XC4D`, and so does the device that lets it in. After They Match it can be let in; They Don't Match turns the request away. The check comes first on the screen, the name is shown on one short line, and a request whose name or terms hold line breaks or direction marks is refused (`LetInProblem.notPlain`). In `LibraryFlow`, `read(code:from:)` says where a code came from (`.camera` only for the camera reading the other screen); `DeviceAsking.check`, `confirmCheck(of:)` and `checkDoesNotMatch(of:)` are the comparison, and `WaitingForDevice.check` is what the joining device shows. A session has `relayedRequest(_:)` and `confirmPairing(_:)`.
- **A device that joins by a short code asks the person too** (Swift). The library's address then comes through a home, so nothing of that library is stored or opened on the device before the person says there, too, that both devices show the same check. Apps with their own waiting screen must add the two answers: while `WaitingForDevice.comparesCheck` is true, show the check with They Match (`joiningCheckMatches(_:)`) and They Don't Match (`joiningCheckDiffers(_:)`); without them such a join never opens. `wasLetIn` says that only this answer is missing. A typed or scanned address, a purchase and a passkey ask nothing more. The device that lets another in now shows the check after a camera scan too (`DeviceAsking.check`), so there is something to compare; only `comparesCheck` says whether it asks. All apps on the device show the same request, any of them can answer, and the others follow. After a relaunch a device that joins by an address or a code goes on waiting; it showed found records before. Update every app on the device: an older one doesn't know the question.
- **Allow gives the services the screen showed** (Swift). A screen names them in `DeviceAsking.allowedServices`, with the purposes it showed; one that names none gives none, as before. The words say what a request gets and what it doesn't, and a notice says when it got less than it asked for. Sessions of the asker's own are never given here. The services a device, app or agent may sign for are listed with its access.
- **A check to compare when a device joins (JavaScript and Kotlin).** A request that wasn't scanned from the other device's screen comes with twelve characters that both devices show, and is let in only once the person says they are the same: `relayedRequest` in both sessions, `DeviceLibraryFlow.confirmCheck` and `checksDiffer` on Android, where `read` now takes how the request got there (`RequestSource`). `confirmPairing` in both sessions keeps the ledger at once, so an approval that never comes holds up nobody. Letting a device in on Android never gives the services its request asks to sign for, and a request for nothing else is refused when it is read (`LetInProblem.OnlyServices`), as is one with a term this version does not know (`UnknownTerms`) or with hidden characters or line breaks in its words (`HiddenCharacters`); a grant narrowed to no services drops `depth` too, in both. On Android `LibraryOutbox` keeps waiting changes on disk under the Keystore. The web's join screen shows the browser's check.
- **Narrowing access keeps the history already accepted**: the owner signs a final sync first. Reads and writes are shown per collection, and an approval is bound to the request that was reviewed.
- **Removed helpers stop reading at once.** `colophon mcp` catches up with the home before every read by an agent, invited app, server or paired chat; the five-second reuse is kept for the library's own devices.
- **A key that lets others in can be held to limits** (`approver.add`, `approver.remove`). What it hands out must be inside its own grant: the same services and records, an end no later than its own, and no longer at a time than `longest`. Homes and every copy of the library judge it. Removing the approver, or changing its grant, ends whoever it let in. `keys add` asks for limits, or `--unlimited`, for a key that asked only to let others in.
- **An agent's or a server's access ends after 30 days unless `approve` says otherwise** (`--expires never` for no end). Existing access keeps the end it has.
- **`approve` gives only what its line names.** `--service` alone no longer brings along the records a request asked for beside it; what was asked for and not given is said and listed (`notGiven`).
- **An app's approval gives only what it names, too.** `approve` with a `ServiceGrant` gives only the services it names, and once it names one, no records unless they are named as well: `records` in JavaScript and Kotlin, `RecordGrantOptions` with `namespaces` or an `access` in Swift. Before, a service brought the request's records along, and a grant without `services` gave every service asked for. An app that approves with a services list and counts on the records coming along must name them; one that leaves `services` out to give all must pass the request's own. `sessions` set to false gives the services without letting the member start sessions of its own.
- **Android says what a request won't get.** Let a Device In lists the services and anything else it asks for that can't be given there (`DeviceAsking.services`, `asksForMore`), and a notice says when it got less than it asked for (`LetInWithLess`).
- **Sessions, a call check and a second owner in the CLI:** `session start|end`, `sign --session`, `check`, and `keys request` for another computer to become an owner or an approver. `members` says which services each may sign for.
- **Every change of who may do what is one signed change of law**, in the core, the CLI and the JavaScript, Kotlin and Swift sessions: approving a device, adding or removing a key, letting a home in or out, bringing another library in, and saying whose a member is. It takes effect at once unless the library's law has a delay; a waiting change is listed (`notices.waiting`), can be called off by any owner (`cancelChanges`), and is put in force by the device that signed it. One that would take back what someone wrote or was given since is refused, unless told to go ahead as it was signed (`--drop-late-writes`, `asSigned`). In a 1.0 library the older entries that did these things are refused. Gone from the sessions: `proposeTransition`, `resign`, `suspendKey`, and a second key's signature on an import.
- **A time limit that ran out no longer hides what was written in time.** Renewing it, or giving less afterwards, keeps those records and the last playback position. So does removing a member, whose last playback position reaches every home before the removal. `members` lists such access as ended, with its date, so it can be renewed.
- **Changes can wait only while a home records them.** A wait counts from the home's recording, so `delay.set` needs a home first, and the home that orders changes stays and has no end date while there is one.
- **A change that waited is complete when it takes effect.** The device that signed it saves it together with the reading keys it gives and, after a removed key, the library's new lock. If a passkey must confirm the new lock, or the change gives what this device's key can't open, it keeps waiting for `enactChange(_:keeping:)` on a device that can. A device key that may change the library has its own lock from the same save. Nothing asks for a passkey in the background: a passkey that waited gets its slot when the person finishes it. Each syncs with every home first; if it would take back what someone wrote while it waited it keeps waiting, to be made again with that or put in force without it (`asSigned`). A waiting change says when it really takes effect (`due_ms`, `recorded`) and which keys it adds as owners (`addsOwners`) or with limits (`adds_limited`).
- **The apps finish any waiting change** (Swift and Kotlin, `waitingChanges`, `finishChange`, `stopChanges` of the library flow). Each is listed with all it does, by name, when it can take effect and whether a home recorded it. What the library can't tell from here is said too. One that would take back what someone wrote stays waiting.
- **An act the core refuses leaves the session as it was** (Swift, Kotlin and JavaScript): nothing was signed, so it throws `invalidCommand` with the core's own words, and what is on screen stays usable. In Swift, a due change that can't take effect no longer keeps the others from taking effect.
- **A change waits only if it can take effect:** an end date that would pass first is refused, and so is one no home can record any more. An immediate change is refused too on a device that can't hand out everything it gives. A change that waited is not put in force over anything written in the meantime that it would take back.
- **Changing one member's access is one signed change**, in the apps and in `colophon access`, also when it gives more and holds to less at once. Giving back what only the rules held down adds nothing to the member's terms.
- **CLI:** a change and what follows from it are saved all or nothing. `keys` lists keys still being added, `keys add` again finishes one whose wait is over (`law enact` gives a new key its lock too) and refuses other limits than those that wait, and `law enact --drop-late-writes` puts a change in force that ends writing after leaving out what was written since it was signed.
- **A change that waited takes nothing back unsaid.** Access given after it was signed, to read as well as to write, is kept: the change stays waiting and names whom it concerns until it is made again or put in force as it was signed.
- **Removing a key never leaves rules nobody can change.** `key.remove` and `device.remove` are refused then, and name `owner.remove`.
- **CLI:** after a question the library is read again, so what is signed is what was shown, dated when it was answered. A change that two owners sign is completed within five minutes or made again.
- **Every change that lets someone in takes what was checked of their request**: a confirmed pairing for exactly that request, spent once, whichever call signs the change. A home, which shows no code, comes in by `begin_law_with_homes` with the address its request was fetched from. `begin_law` and `colophon law do` let nobody in.
- **A fork in a 1.0 library is settled by a change of law** (`LawChange::Settle`, and `begin_law` with `{"operation": "settle", "kept": {"seq", "digest"}}`, one of `fork_candidates`). It takes effect at once, also where changes wait, and ends every waiting change. Its signers must be able to change the law before the fork, where they write it and on the other sides. `begin_resolve` and the entries `activate`, `vetoed` and `final` are for older libraries only. A member that ends its own sessions, or gives up its access, no longer stops a library by doing so at the same moment as a change of law.
- **No key can fill a library's day.** In a 1.0 library everyday acts, letting someone in and renewals use at most half of the library's daily limit, and proposals three quarters, so removing a device or cancelling a change always has room.
- **Nothing someone writes can stop their access from being ended or narrowed.** What a change can't keep is counted (`LawEvidence::left_out`), and the command line shows the count.
- **A change of the library is made only once a home has it**, in `colophon` and in the sessions (JavaScript, Kotlin, Swift). Where the home refuses it, or took another device's first, the command says so and nothing is kept, so the next change goes through. With more than one home that holds only when each of them answered. If a home turns out to have a change it refused, the next sync says that it was made. Before, the computer kept it, and the home refused every change after it too. A change made while no home can be reached is kept and sent later, as before. For other hosts: `Engine::offer`. In a session a refused change ends in `ChangeRefused` (Swift `SessionError.changeRefused`), and `notices.madeAfterAll` says in words which one was made after all, answered with `answerCameSecond`; `colophon sync` says it too. What a device does by itself (a key that is owed, a change whose wait is over) and the homes refused is not made again for a day or until the library changes; `notices.heldOff` holds the home's code while it waits, and `retryHeldOff` tries at once.
- **`colophon sync` no longer says that a library is up to date** where a home left something for the next sync.
- **Two devices that change a library at the same moment both go on.** The home keeps the change that came first. The other device takes it on its next sync and keeps its own files; before, it stopped syncing. Its own change did not happen, and the person is told in words which one, and who it ended that is in the library still (`notices.cameSecond` in the sessions, `colophon changes` in the CLI). What the device writes for what those read stays on it until they are removed again or the person lets them stay (`answerCameSecond`, `colophon changes let-stay`). Records written under a reading key that didn't come to stand are kept and counted, and written again, with their dates, only when the person asks (`writeAgain` in the sessions); files stay on the device. An action prepared under the change that came second is refused with `fork`. On a computer, a change made by the library's key holds for its devices there at once.
- **An owner's app makes the reading keys the library still owes** after a clean sync: where someone's access ran out, or a full day put a new key off. The owners' devices, the command line as well, take turns of a few minutes, so two never do it at once and one that is gone holds up nothing.
- **A new key proves the device holds it** before the library takes it, and the proof is kept in the entry.
- **A member who loses one section keeps the others open.** A session is denied only when nothing its grant names is left to read. What it holds of the lost section is cleared.
- **A device's name can't restyle what is shown beside it.** A new device or key whose name holds line breaks, terminal controls or direction marks is refused, and the CLI shows any as spaces.
- **A chat app whose access ends while its call is being answered gets no answer.** The device looks at the pairing again when the answer is ready, and says that the access ended or was removed. `LibraryGateway.answer` takes the time (`nowMs`); `ChatGateway` in Swift and Kotlin and `colophon mcp --relay` pass it.
- **CLI:** the local tool surface no longer closes a library for good (`combine_close`): a person does it with `colophon combine --close`.
- **A playback position never goes back in a shared store.** An app that heard an older one from a home no longer writes it over the newer one another app saved in the same folder or browser store.
- **Owners who decide together** (`owner.add`, `owner.remove`; `keys request --owner`, `cosign`). Letting anyone in, giving more access and changing the rules take each owner's signature, made on their own computer from their own copy of the library. Each still reads, writes, syncs and ends a member's access alone. A second key of one owner stands in for that owner and never adds a voice. What `cosign` and the law previews show names every rule and wait that differs, not only who may do what now.
- **A member checks every key it is given.** In a 1.0 library the entry that starts a new key names it (`check`), so no one can hand a member another key as the library's. A share may be given again (`colophon access <who> --share-again`), and a member uses the one that is right.
- **A member given another part of the library opens it on its next sync** in the CLI, without joining again.
- **CLI:** `changes`, `conflicts`, `purchases`, `address`, `homes main`, `homes remove`, key removal, and `access` that narrows as well as widens. `COLOPHON_LOOPBACK_ROOT_PEM` trusts a test home's own certificate authority, for this machine's homes only.
- **Web and Android** have the same library, waiting and approval screens in the same words.
- **The command line is checked end to end** by Concordance chains over the CLI and MCP (`scripts/test-cli.sh`), as part of the release check.
- **The browser module is 23% smaller to download** (4.5 to 3.5 MB with gzip). It no longer carries its function names, and its size has a budget that CI checks (`js/scripts/check-size.mjs`, docs/performance.md).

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
