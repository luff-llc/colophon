# What a web app with its own library screens must add

Words are in `flow.words`, `LetInWords` and `webLibraryWords`. `flow = new LibraryFlow(session, { appName })`; draw from
`flow.state` and `session.state` (`flow.subscribe` calls for both). No browser permission unless a line says so.

## A request to join ends, and hears Don't Allow (ways-in.request-ends)
- Only for a renderer of `mountWebLibrary`: new screens `join.declined` and `join.ended` (tone `ended`), action `join.askAgain`; both also have Check (`join.check`), as a decline is only the home's word. A generic renderer needs nothing.
- The web app's origin must be in the home's CORS list, and the home needs the new home module (an older one: the screen says it can't be told).

## Let a Device In (letin.code-reasons)
- Read: `flow.letIn.read(code, 'relayed')`; `'camera'` ONLY for your own live camera on the other screen (camera permission).
  Nothing came back: `flow.words.letInProblem(flow.state.letInProblem)`, or `flow.words.notice(flow.state.notice)`.
- Review: `flow.words.letIn(asking)`. While `asking.comparesCheck`: only `LetInWords.matches` -> `confirm`, `LetInWords.differs` -> `differs`. Then Allow -> `allow`, Don't Allow -> `refuse`.
- `allow` that ended in a notice such as a closed passkey prompt can be called again with the same `asking`. `checkDiffered` and `declineNotTold` say when the home couldn't be told: always show the notice.
- A section without a name of its own shows as its whole name in quotes (`“x.purchases”`): keep the quotes.
- Services: none are given unless you set `allowedServices`; an end: set an earlier `endsMs`. Done: `flow.words.letInDone(asking)`.
- `flow.letIn.allowed === false`: hide it, show `LetInWords.onlyKeys`.

## Who is asking to join (ways-in.home-inbox)
- `const stop = flow.requests.watch()` while the screen shows. Rows: `flow.state.joinRequests.rows` with `flow.words.joinRequest(row)`.
- Allow: `read(row.code, 'relayed')`, never `'camera'`, and only on a tap (five unconfirmed reads an hour). Don't Allow: `flow.requests.dontAllow(row)` with the very row shown, then the notice (`requestChanged`: it asked anew, show the new row; `requestNoLongerWaits`).
- Only the library's first home is listed. A request waiting at another home comes by code.
- `joinRequests.read === 'failed'`: keep the rows, don't say "nobody". Library page: `flow.words.joinRequestsNotice(rows)` with `LetInWords.show`.
- The session must be made with `memberKind: Device`; an app's gets `notAllowed`.

## A short code (ways-in.short-code)
- Letting in: a field (`LetInWords.enterCode`, `codePrompt`, `codeLine`, `codeButton`) -> `flow.letIn.enterCode(text, signal)`; while `state.awaitingCodeFrom`, `flow.words.awaitingCode(name)` and Cancel (abort). Then the review above.
- Asking: give `mountWebLibrary` a `meetingHome` (the home the apps use for codes, with your origin in its CORS list), and draw `screen.shortCode` large with `spoken` as its label. Screens `join.code`, `join.code.ended`.
- The browser that showed the code asks its own person too: `join.waiting` then has `join.check.matches` (They Match) and `join.check.differs` (They Don't Match) before the other actions, and the new screen `join.compare` shows the check (its first line) once the library let it in. Draw both buttons with equal room, and never press one for the person. An address that was typed, pasted or found by a purchase isn't asked about.
- Own screens with `ShortCode`: until the person said that both show the same, call only `session.wasLetIn(account)` (nothing is stored or opened); then `session.join(account)`. Keep the answer with the check it was for (`requestCheck(request)`), and ask again when the request is a new one.

## Keys and waiting changes (keys.waiting, keys.held-dates, keys.list-remove)
- Make the flow with `relyingParty` (your `rpId`), so your passkeys are told from other security keys. One `flow.subscribe` is enough: it also calls when the library changed.
- Keys: `flow.keys.rows` with `flow.words.keyName(row)` and `keyLine(row)`. Remove (not when `isLastOwner`, not when `kind` is `waiting`): ask `flow.words.removeKey(row)` -> `flow.keys.remove(row.id)`, then show the notice. May show a passkey prompt.
- `KeysWords.waitingChanges`: `flow.keys.waiting`, all lines of `flow.words.waitingChange(change)`. When `change.finish === 'now'`: ask `flow.words.finishChange(change)` -> `flow.keys.finish(change)` with the very object that was shown. Stop: ask `flow.words.stopChange` -> `flow.keys.stop(shown)`, with the whole `flow.keys.waiting` that was on the screen (stops all of them). Notice `waitingChanged`: something else waits now and nothing was stopped; show the list again.
- `flow.canChangeKeys === false`: no Remove, Finish or Stop.

## Suggestions (what apps and agents suggested)
- The session must open `library` (for apps that offer themselves) and each part whose suggestions you answer, with write access: in `namespaces`, or `library` only in `libraryNamespaces` (`['library', ...namespaces]`) after `session.ensureCatalog` with the `library` entry of `LibraryCatalog.defaultNamespaces`. A `library` that isn't opened reads as empty, not as incomplete.
- `const { rows, complete, mayBeOutOfDate } = await flow.suggestions.read()`; read again when `flow.subscribe` calls. Title `SuggestionsWords.title`, footer `SuggestionsWords.footer`.
- Row: `flow.words.suggestion(row)` -> `title` (keep its line breaks), `from`, `note`. Accept (`SuggestionsWords.accept`) only when `row.canAccept` -> `flow.suggestions.accept(row)`; `SuggestionsWords.decline` -> `decline(row)`. Pass the very row that was shown, then show the notice. Quoted values are in curly quotes now; a row whose text can't be shown as written, or of an unknown kind in `library`, can only be declined.
- `complete === false`: `SuggestionsWords.incomplete`, never "nothing waits". `mayBeOutOfDate`: `SuggestionsWords.localCopy`.
- Several at once: `flow.suggestions.answer(rows, accept)` -> for each id `flow.words.suggestionAnswer(answer)` (undefined: nothing to say).

## Adding a passkey, and Finish Adding (keys.waiting)
- Only for a browser whose session has an `ownerController` that is a key of the library (`flow.canChangeKeys`). Needs `relyingParty`; the page's origin must belong to it.
- Keys: `KeysWords.addPasskey` -> `flow.passkeys.add()`, from a tap (two passkey prompts: make, then use). Then show the notice; `'waiting'` is not an error.
- While `flow.passkeys.pending`: its row (`isUnfinished`) shows `keyLine`; when `pending.canFinish`, `KeysWords.finishAdding` -> `flow.passkeys.finishAdding()`, from a tap (one prompt). Footer `KeysWords.waitingFooter`. Stop is `flow.keys.stop(shown)`, as above.
- Keep the same `privateStore` across reloads (IndexedDB), or the step is lost.
- Finish Adding only finishes the change this browser made. Another change that adds the passkey: `pending.canFinish` stays false and the notice is `keyChangeUnread`: show Waiting Changes, `flow.keys.finish`, then Finish Adding.
- Without a flow: `session.appointKey(key, label, made?)` answers `{ done, change }`, no longer a boolean. Keep `change` and pass it as `made` when it is due.

## Use a Passkey (keys.become-key)
- For a browser that was let in and holds no key of the library (`!flow.canChangeKeys`): while `flow.passkeys.usable.length`, show `KeysWords.usePasskey` with `KeysWords.usePasskeyLine` -> `flow.passkeys.use()` from a tap (one prompt), then the notice. In a list, rows with `canUseHere` -> `use(row.id)`.
- After that `flow.canChangeKeys` is true without a reload: draw Let In, Remove, Finish and so on again (`flow.subscribe`). Each change then asks for the passkey.
- After a reload `canChangeKeys` is true from a kept hint, with no prompt: use it to choose what to show, never as proof that the person is there. An answer that doesn't verify ends in the notice `passkeyCancelled`.
- Needs `relyingParty`. Never pass the browser's own IndexedDB key as `ownerController` for a library it only joined.

## Devices (devices.remove-with-key)
- Rows: `flow.devices.rows`, `row.name`, `flow.words.deviceLine(row)`. No Remove on `isThisDevice` or while `!flow.canChangeKeys`.
- Remove: ask `flow.words.removeDevice(row)` (it says when a key goes too) -> `flow.devices.remove(row)` with the very row shown, then the notice. With a passkey as this browser's key there can be two prompts.
- Notices `deviceKeyStays` and `deviceMayHoldKey`: show them until dismissed, with a way to Keys. `row.mayHoldKey` (an older key only shares its name, or is the first key of a library made before that one named its device): `deviceLine` and `removeDevice` say it; that key goes with the device only when the person says so: `removeDevice(row).alsoKey` is the words of a choice, off by default, for `remove(row, { alsoKey: true })`; absent: no choice, as for a key that only shares the device's name.
- Over the Library page: `flow.words.removedDeviceKey(key)` for each of `flow.keys.ofRemovedDevices`, with a way to Keys, until the list is empty.

## Apps and agents, Edit Access, Give Access Again (access.edit, sharing.widen-access)
- List: `flow.access.rows`, `flow.words.accessLines(row)`; empty: `AccessWords.none`. Remove (not on `isThisDevice`): ask `flow.words.removeAccess(row)` -> `flow.access.remove(row)`.
- Edit Access (not when `hasEnded`) and Give Access Again (when `hasEnded`), only while `flow.canChangeKeys`: `const review = await flow.access.review(row)` (device rows too); undefined: don't offer it. ALWAYS show all lines of `flow.words.grant(review, ends)` before the button, services included.
- Give again: `flow.access.giveAgain(review, ends)`; `reviewAgain` -> read and show a new review; `waiting`/`unconfirmed` -> show the notice, don't say "done".
- Edit: `flow.access.change(review, { reads, suggests, changes, ends })`. Parts from `flow.access.parts`. For an agent: parts or end, one at a time. After any change take a new review.
- An app or device whose access ran out learns of its new end at its next sync.

## Find My Library (ways-in.locate)
- `mountWebLibrary({ hosted: { origin, purchase } })`: `purchase()` gives `{ store: 'site', siteGrant }` or `{ store: 'appstore', signedTransaction }`, or undefined when there is none. Without `hosted` nothing changes. The service needs your origin in its CORS list.
- New screen `join.finding` (tone `working`, Cancel) and action `join.findLibrary`. Own screens: `findHostedLibrary(origin, proof)`, words `webLibraryWords(...).lookup(why)`.

## The ways in, in order (ways-in.ordered)
- With `hosted` or `meetingHome`, `join.landing` has only actions (`join.findLibrary`, `join.anotherDevice`, `join.byAddress`), drawn in the order given; the address form moves to `join.address` (with Cancel). A renderer that expects `view.address` on `join.landing` must take it as optional.

## Who changes keys (ways-in.key-changes)
- `flow.canChangeKeys === false`: no Add Passkey, no passkey nudge, no Remove, Let In or Edit Access. One line instead: `flow.words.notice({ kind: 'ownerAddsPasskeys' })`; beside it Use a Passkey while `flow.passkeys.usable.length`.

## The library can't be opened (library.cannot-open)
- `mountWebLibrary`: new screens `library.unreachable`, `library.homeGone`; new actions `library.problem.leave`, `library.reload`. `join.failed` and the gate screens now have the words of `cannotOpen`. `mountWebLibrary` no longer rejects when the page opens offline: it stays pending until it is online.
- Own screens: while `!session.hasUsableContent`, `const p = libraryProblem(session.state)`; if set, `flow.words.cannotOpen(p)` (or `new LibraryFlowWords(app, 'browser')`) in place of the gate screen. `triesAgain(p)`: Try Again only. `canLeave(p)`: also Leave This Library; ask first while the outbox has waiting changes. `updateRequired`: Reload. For an error of `start`/`join`: `problemFor(error)`.
- Say "home no longer has it" only for a library whose home answered before; else say to check the address. `mountWebLibrary` does this on `join.failed` too (actions `join.retry`, `join.startOver`).

## Waiting to be let in (library.waiting-check)
- `mountWebLibrary`: nothing to add; `view.notice` now always has a line on `join.waiting` ("Checked just now."), so leave room for it under the code. Don't redraw the code on a check.
- Own screens: keep the code up while checking; `JoinWait`-like loops say `webLibraryWords(app, items).checked(ms, now)` after an answer and `.keepsAsking` when offline.

## Sync status (library.sync-status)
- `mountWebLibrary` shows the line in `status` by itself. Own screens: `const s = flow.syncStatus` on every `flow.subscribe` call; the Library row `flow.words.rowStatus(s, flow.homeName)`; under the page's header `flow.words.syncLine(s)`; over the content the same line, only when `s.kind` is none of `synced`, `notYet` and `deviceOnly`. `mountWebLibrary` also gives the line first in `WebLibraryPage.lines`.
- `notYet` (no exchange finished yet since the library was opened: the row and the line under the header say "Not synced yet"; nothing over the content) and `unfinished` (something was left or went wrong; it goes on by itself) are new too. A stopped library is `updateNeeded`. `synced` always has `lastMs`.
- `homeUnavailable` is new beside Swift's cases: the home answers but can't serve. Don't tell the person to check the connection there.
- Don't use `state.syncState` for this (it flips to `syncing`); `lastSyncedMs` now stays when a home refused a write. A removed device has no status yet.

## A change that didn't happen (keys.change-lost)
> Holds from the commit that adds this section.

- `mountWebLibrary`: nothing to add. It says it in `status`, with the actions `library.changesLost.answer` and `library.changesLost.again`: leave room for several sentences there.
- With a `LibraryFlow` the notice `changesLost` comes by itself and again at the next launch until the person answers, so an app that shows `flow.state.notice` tells it already. A `switch` over the kinds needs the new case. The two buttons are only on the app's own screen:
- While `notices.cameSecond` is set show `flow.words.changesLost(second, id => …)` (the name of a device or key) near the top of Library. It says which change, and why: another device was first, or the home got it over five minutes late (`LostChange.tooLate`).
- Buttons: `answer` -> `answerCameSecond(second.changes.map(c => c.id))`; `again` -> `writeAgain()`. Each is there only while it does something. Never answer or write again unasked.

## Leaving in a browser
- `mountWebLibrary`: nothing to add. `library.leave` asks with a new text (`view.confirm`): give it room for four sentences. Every tab of the site goes back to the first screen; its `notice` may say to close the other tabs, and empties when they are closed.
- Own code that keeps an `IndexedDBPrivateStore`, `WebCryptoKeyStore` or `WebCryptoDeviceSecrets` open: when another tab deletes the database it closes by itself and every later call fails. Make a new one, or reload. Your own IndexedDB connections need `db.onversionchange = () => db.close()`.
- `WebLibraryHandle.leave()` signs nothing: the library lists the browser until a device removes it. Don't say that access was given up; say that it ends only when it is removed on another device.
- `mountWebLibrary` looks again when Back or Forward brings the page back. Own screens: on `pageshow` with `event.persisted`, check that the library is still the kept one, else reload.

## Notifications of a change that waits (browser push)
> Holds from the commit that adds this file. The other sections hold from 8546264a.

- Service worker, bundled with the app: `import { showPushNotices } from '@colophon/core/service-worker'; showPushNotices({ icon })`, first thing.
- At every open: `session.keepPush({ registration })`. In the click, nothing awaited before: `session.turnOnPush({ registration })`. Off: `session.turnOffPush()`.
- Draw `session.state.push` with `new LibraryFlowWords(app, 'browser').push(state)`: a line and, where one helps, the button. Heading `PushWords.title`.
- States: unknown, unsupported (`homeScreen` on iPhone and iPad), blocked, noHome, noService (no home sends to this browser's push service), off, waiting, on.
- iPhone and iPad need a web app manifest and the page added to the Home Screen; that copy has its own data and asks to be let in anew.
- The home needs `push.web` in its settings.
- Every push alerts again (one notification stays): a library with several homes can alert once per home for one change.
