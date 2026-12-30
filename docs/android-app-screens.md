# What an Android app with its own library screens must add

Words are all in `LibraryFlowWords`; no new Android permission unless a line says so.

## A request to join ends, and says when (ways-in.request-ends)
- Waiting screen: draw `words.screen(Waiting)`; it holds the end, and the "Not online" line when `waiting.cannotReachHome`.
- When `waiting.hasEnded(now)`: hide the code; two buttons, `Waiting.askAgain` -> `flow.askAgain()`, `Waiting.stopAsking` -> `flow.stopAsking()`.
  Check it on a timer too: the end can pass while the screen shows.
- Second library (`existingLibraryRequest`): the same with `hasEnded(now)`, `askAgainForExistingLibrary()`, `stopAskingForExistingLibrary()`.
- The request is part of the app's `DeviceNote` now. An app with its own `RecordMedium` must implement `forget(path)`; one with its own `DeviceNoteStore` may override `replace(expected, new)`; the default is one step only within a process.
- The app no longer lands on "Can't reach your library yet" while it waits: it stays on `Waiting`.

## Requests that wait at the home, and Don't Allow (ways-in.home-inbox)
Asking side
- `words.screen(Waiting)` now also says "is listed there" (`atHome`) and "Not let in <day>" (`declinedAtMs`).
- When `declinedAtMs != null`: hide the code; `Waiting.askAgain` -> `flow.askAgain()`, `Waiting.startOver` -> `flow.stopAsking()`.
- Call `flow.checkAgain()` every few seconds while `Waiting` shows; stop while it is declined or ended.
- Second library: `existingLibraryRequest.atHome` / `.declinedAtMs`, the same buttons with the `…ExistingLibrary` calls. `words.screen(request.waiting())` draws the whole screen.
Letting in
- Let a Device In: run `flow.watchRequests(15_000)` in the screen's scope; list `flow.joinRequests` with `words.joinRequest(row)`,
  `LetIn.allow` and `LetIn.refuse`. Not a device that can change keys (`facts.canChangeKeys == false`): show the rows with `LetIn.cannotAnswer`, no buttons.
- Under the list, by `flow.joinRequestList`: NOT_READ a spinner, FAILED `LetIn.listFailed` with Try Again, NO_LIST nothing (this home keeps no list). Never "nobody is asking" unless READ.
- Allow: `flow.read(row)` for a `joinRequests` row and for a `facts.devicesAsking` row (always relayed; `.code` is no longer public); show `words.asking(asking)`, `Page.checksMatch` -> `confirmCheck` then `allow`,
  `Page.checksDiffer` -> `checksDiffer`. Don't call `read` until the person taps: five unconfirmed reads an hour.
- Library page: when `joinRequests` isn't empty, `words.joinRequestsNotice(rows)` with `LetIn.show`. Rebuild `facts` when `joinRequests` changes.
- New notices: `CheckTooLate`, `RequestTurnedDown(name)`: go back to the list; `AskedAnew(name)` after `dontAllow`: the device asked again, read the new row. `LetInProblem.TurnedDown` is in `words.letInProblem`. No new permission.

## A short code instead of a scan (ways-in.short-code)
Asking side (first screen, and Use a Library You Have): a row `AnotherDevice.title` -> `flow.askAnotherDevice()` (no address).
- While `flow.anotherDevice` isn't null: show the code large (`words.spokenCode(code)` for TalkBack) with `words.anotherDevice(it)`;
  run `flow.watchAnotherDevice(2_000)` in the screen's scope; `AnotherDevice.stop` -> `stopAskingAnotherDevice()`.
- `hasEnded`: `AnotherDevice.newCode` -> `askAnotherDevice()` again. Once answered the state turns `Waiting` (or `existingLibraryRequest` fills in), with `answeredBy`.
- The joining phone asks its person too: when `waiting.comparesCheck` (or `existingLibraryRequest.comparesCheck`), draw `words.screen(waiting)` with `LibraryFlowWords.Check.match` -> `flow.joiningCheckMatches(waiting)` and `Check.differ` -> `flow.joiningCheckDiffers(waiting)`. Pass the very object that was shown. Both calls take a `Waiting` or an `ExistingLibraryRequest`. Until They Match the library doesn't open, also once `wasLetIn`; hide the code then. New notice `JoiningCheckDiffered(keptLibrary)`.
- `stopAskingAnotherDevice()` (Cancel) also undoes what an answer started in that moment.
Letting in: `LetIn.enterCode`, field with `LetIn.codePrompt`/`codeLine`, `LetIn.codeButton` -> `flow.letInByShortCode(text)` in the screen's scope
(leaving cancels it); `words.awaitingCode(from)` while `flow.awaitingCodeFrom` is set. The result is shown and answered like any other: compare the check first.
Null: `words.letInProblem(flow.letInProblem.value)`. The watch interval must be 2 s or more (the home allows 30 requests a minute).

## Why a code can't let a device in (letin.code-reasons)
- After `read(...)` or `letInByShortCode(...)` gives null: show `words.letInProblem(flow.letInProblem.value!!)` under the field or camera view.
  Keep scanning; don't close the screen. Nothing else to add.

## Keys and access that wait (keys.waiting, keys.held-dates, keys.list-remove)
- Rows: `facts(st).keys`, each with `words.key(key)`. `isWaiting`: not a key yet, `waitingUntilMs` says when.
- `key.canFinish`: show Finish (`Page.finishKey`) -> `flow.finishWaitingKey()` (one passkey or security key prompt). Works after a relaunch. Don't compare dates yourself.
- Stop one: Waiting changes page, `words.confirmStopChange()`, then `flow.stopChanges(shown)` with the waiting changes the page shows. It calls off every waiting change, and nothing when one waits that the page didn't show (`WaitingChanged`).
- Remove: `words.confirmRemoveKey(key)`, then `flow.removeKey(id)`. Hide it for `isLastOwner` and for `isWaiting && !isUnfinished`.
- Show `words.notice(notice)` after each: new `KeyPending` (another key is still being added); `KeyWaiting`, `KeyRemovalWaiting`, `AccessWaiting` and `ChangeNeedsProposal` carry the date.
- An own `when` over `LibraryFlowNotice` needs a branch for `KeyPending`.

- A removal asked for here that ended without effect: `key.removalEnded` (another change took effect first, or someone stopped it on another device). `words.key` says it; offer Remove Key again (not for `isLastOwner`) and `Page.keepKey` -> `flow.keepKey(id)`, which clears it. New notice `KeyRemovalEnded(name)`.

## What apps and agents suggest (sharing.suggestions)
- Where: Library page, section `Suggestions.title`, shown when there are rows or the read was not complete.
- Read `flow.suggestions()` when the page opens, after each answer, and when `session.state` changes. `!complete`: show `Suggestions.incomplete` and Try Again; never "nothing waiting".
- Row: `row.line ?: Suggestions.kind(row.kind)` (may hold several lines: show all, don't cut), then `Suggestions.from(row.from, row.namespace)`.
- `row.canAccept` false (a row without a line, an unknown kind in `library`, a change that can't be shown whole): only `Suggestions.decline`, with `Suggestions.cannotAccept`.
- Buttons: `flow.accept(row)`, `flow.decline(row)`; several: `flow.answer(rows, accept)` -> one `SuggestionAnswer` per id. Show `words.notice(...)`; `CouldNotFinish` after an answer usually means it changed: read the list again.
- The app needs `library` in its namespaces to answer default-app suggestions, `reading.books` for books. Several changes in one suggestion are answered by the app that shows them.
- New `LibraryFlowNotice` branches: `SuggestionUnconfirmed`, `SuggestionChanged`, `AppChoiceSplit`.

## Make This Device a Key, and Replace Key (keys.become-key)
- Keys page: when `facts.becomeKey` isn't null, a section with `words.becomeKey(it)` and `Page.makeThisDeviceAKey` -> `flow.makeThisDeviceAKey()`.
- `keyApproval` not null: a sheet with `words.keyApproval(it)`, its `command` in a monospaced field, `Page.copyCommand`, `Page.checkKeys` -> `flow.checkKeys()`, Cancel -> `flow.dismissKeyApproval()`. It turns null by itself when the key is in: close the sheet and show the notice `BecameKey`.
- Which key signs: as on an iPhone. An app that came in with the passkey signs with its own key after `BecameKey` until the library is opened again, then prompts for the passkey again until `checkKeys()`. An app that made the library, or was let in by another device, signs with its own key at every open.
- With the passkey (`BecomeKey.WithPasskey`) the person is prompted up to three times.
- Passkey and security key rows (`!isWaiting`): `Page.replaceKey` -> `flow.replaceKey(key.id)`, after a confirmation.
- After another device replaced the passkey, the next owner step can show one more prompt, with all the library's passkeys. An app's own `PasskeyAuthenticator` implements `getAmong` (allowCredentials); the default offers any passkey of the site.
- New `LibraryFlowNotice` branches: `BecameKey`, `KeyFromDeviceNotYet`, `WaitsForKeyChange`, `ReplacementUnfinished`.

## Removing a device removes its key (devices.remove-with-key)
- Before Remove Device show `words.confirmRemoveDevice(device)`: it says when a key goes with it. Then `flow.removeDevice(device)` with the very row shown. The same before `flow.removeAccess(access)`, with `words.confirmEndAccess(access)`: either may say that this phone becomes a key of the library, for good (`makesThisDeviceAKey`).
- New `LibraryFlowNotice` branch `BecameKeyAnd`: this phone became a key, and there is more to say, for example that the other one still has access. `words.notice` says all of it.
- On the Library page, over the lists: for each of `facts.removedDeviceKeys` show `words.removedDeviceKey(key)` with a button that opens Keys, until the list is empty. It comes from the library's state, so it is there after a relaunch too.
- A device whose key is known only by its name, or as the first key of a library made before that one named its device, has `mayHoldKey` (`mayHoldKeyName` is its name in Keys): `words.device` and `words.confirmRemoveDevice` say so. After its removal the notice `RemovedDeviceMayHoldKey` (a new branch) and the page line send the person to Keys; the key stays. `words.alsoRemoveKey(device)` not null: show it beside the question as a switch, off, and call `flow.removeDevice(device, alsoKey = true)` only when the person turned it on; it is null for a key that only shares the device's name. When that key can't be removed, `RemovedDeviceKeyStays` has `wasChosen` and `words.notice` says which key stays. An app or agent that made the library has `mayHoldKeyName` too, and `words.confirmEndAccess` says it.
- Where the removed device's key is the last one that changes keys, `words.removedDeviceKey`, `words.notice` and `confirmRemoveDevice` say to add another key first: keep Add Passkey and Add Security Key reachable from there. Nothing else to add.
- New `LibraryFlowNotice` branches `RemovedDeviceKeyStays` and `RemovedDeviceKeyWaits` (the key's removal waits): the message right after the act; the page line above is what stays.

## Edit Access and Give Access Again (access.edit, sharing.widen-access)
- Devices: `flow.changeAccess(id, reads, suggests, changes, endsMs)`; it only adds. Leave `endsMs` as it is (`access.endsMs`) unless the person moves it later.
- Agents (`access.isAgent`): first `val review = flow.renewalReview(access)`; show every line of `words.renewal(review)`; offer a part and level only where `review.operations(part, level)` is not null, and list those operations. Then `changeAccess(..., reviewed = review)`. One thing at a time: more access, or a later end. That holds for reading too: today no review offers an agent READ of another part, so don't offer it (`AccessChanged` otherwise).
- Ended (`access.hasEnded`): Give Access Again (`Page.giveAccessAgain`) opens the review; offer ends up to `review.latestEndMs`; `flow.giveAccessAgain(review, untilMs)` answers CONFIRMED, WAITING, REVIEW_AGAIN (read the review again and show it) or UNCONFIRMED (the notice says why).
- New `LibraryFlowNotice` branch `AccessChanged`. `renewalReview` null: the button is not offered.

## Use a Library You Already Have (ways-in.locate, .ordered, .key-changes, .join-keeps-library)
- Settings: `val locator = HomeLocator(origin, purchase = …)`; pass `locate = locator::locate`, and `findHosted = locator::find` only in an app that sells access. `purchase` gives the proof as the service's `/v1/locate` takes it; the app builds it from Google Play. No new permission. The origin is built into the app, never taken from input or a link: a library it names is joined without comparing the check.
- Show the rows of `flow.waysIn` in that order with `words.wayIn(way)`; buttons `Controls.usePasskey`, `findLibrary`, `askAnother`. Calls: `signInWithPasskey()`, `findHostedLibrary()`, `askAnotherDevice()`, then the address field (`askAnotherDevice(address)` from the first choice, `askForExistingLibrary(address)` when a library is open).
- With a library open, offer all of it only while `flow.canUseAnotherLibrary`. First `flow.contentsBeforeAnother()`: when not null, show `words.confirmUseAnother(contents)` with `Controls.useAnother` and Cancel.
- After success `flow.journey` is set: the bring-in screens. New notices: `PasskeyNotForLibrary`, `AlreadyThisLibrary`, `JoinFailed`, `JoinStopped`, `HostedLibraryNotFound`, `OwnerChangesKeys`.
- Hide Add Passkey and Add Security Key while `facts.canChangeKeys` is false.

## Opening, waiting and sync status (library.first-open, .cannot-open, .waiting-check, .sync-status)
- Full screens: `words.screen(state, reason = flow.reason.value)` and the buttons of `words.cannotOpenWays(state, reason)`: UPDATE opens the app's store page, LEAVE is `flow.leave()`, TRY_AGAIN is `flow.start()`. FRESH_COPY (`Controls.freshCopy`): this app's copy of the library is damaged and its home has the library; ask `words.confirmFreshCopy`, then `flow.getFreshCopy()`. When the reason is `copyDamaged` and LEAVE is offered, ask `words.confirmLeaveDamaged` first. Both keep the damaged copy on the device. What was only in it is in `library.outbox.status.value.leftBehind`: say so, then `outbox.forgetLeftBehind(ids)`. Afterwards the notice `FreshCopyUnchecked` can come over the open library: show it like the others, with a way to dismiss it.
- Waiting screen (also for `existingLibraryRequest`): run `flow.watchWaiting()` in its scope while it is in front. `Waiting.checkedAtMs` is in `words.screen`; for the library beside use `words.waitingChecked(request.checkedAtMs)` and `words.waitingOffline` while `cannotReachHome`, or `words.screen(request.waiting())` for all of it. It replaces calling `checkAgain()` on a timer.
- Library row `words.rowStatus(facts.sync, facts.homes.firstOrNull())`; page header `words.syncLine(facts.sync)`; over the content only when `facts.sync` is not `DeviceOnly`, `Synced` or `NotYet` (no exchange has ended since the app opened: no banner at each launch).
- Only `Synced` means synced (its `atMs` is never null). New branches of `LibrarySyncStatus`: `NotYet` and `Unfinished` (something was left undone at a home); a stopped library is `UpdateNeeded` (there is no `Off`).
- First open: notice `PasskeyLibraryNotReached` over the two choices. No new permission.

## Notices for waiting changes (keys.waiting-told)
- `AndroidLibrary.start(app, device, flow, notices = WaitingChangeNotifications(context, R.drawable.<small icon>))` and at every launch `AndroidLibrary.refreshRegularly(context, 12)` (hours; null stops it). Without the second, a change is only found when the app syncs for another reason.
- Permission: declare `android.permission.POST_NOTIFICATIONS` in the app's manifest and ask for it when it makes sense (after the library got a home or a second device), never at the first open. Without it nothing is shown.
- Tapping opens the launcher activity: show Waiting Changes (`facts.waitingChanges`) near the top of Library when there are any.
- Words come from the SDK (title and body); the channel is called "Library changes" (`channelName`).

## A change that didn't happen (keys.change-lost)
> Holds from the commit that adds this section.

- The notice `ChangesLost` comes by itself in `flow.notice`, and again at the next launch until the person answers, so an app that shows `words.notice(it)` tells it already. A `when` over the notices needs the new case. The two buttons are only on the app's own screen:
- While `notices.cameSecond` is not null show it near the top of Library: `words.changesLost(second) { id -> … }` (the name of a device or key). It says which change, and why: another device was first, or the home got it over five minutes late (`LostChange.tooLate`).
- Buttons: while `changes` isn't empty `words.answerLost(second)` -> `answerCameSecond(second.changes.map { it.id })`; while `again` is over 0 Write It Again -> `writeAgain()`. Never answer or write again unasked.

## Keys in secure hardware
> Holds from the commit that adds this file. The other sections hold from 8546264a.

- A released app makes no new member or owner key where the Keystore has no secure hardware; a debuggable app (emulator, tests) still does. New notice `NoSecureHardware` (making a library, asking to join, signing in with the passkey): the first choice stays. It also comes with the state `Unavailable` when a device that was removed leaves its library and can't make the new key it would go on with: it has left, and Try Again asks once more. Asking to be let in again on such a device shows the notice and changes nothing. An app with its own `ReplaceableKeyProvider` implements `checkReplace()` for that; `AndroidDevice.memberKeys` has it. A release build on an emulator can't make a library.
- Keys made earlier always load. To warn: off the main thread, `AndroidDevice.memberKeys(context).inSecureHardware` and `ownerKeys(context).inSecureHardware`; when either is false show `words.keysInSoftware` on the Library page. It is a line, never a block. Ask only once a library is open: the call makes the pair when there is none.
- An app with its own `AndroidOwnerKeyStore` passes its context (`AndroidOwnerKeyStore(context)`), or a debug build on an emulator makes no owner key. An own `OwnerKeyStore` sets `StoredOwnerKey.securityLevel`. It is also asked for a third key, `….owner.making`, while a pair is made, and its `delete` throws unless the key is gone.

## Pushes of waiting changes (keys.push)
> Holds from the commit that adds this file. The other sections hold from 8546264a.

- Only for an app that brings a push service (UnifiedPush, or Google's): Android has no push of its own and the SDK adds no dependency. Without one there is nothing to add; `refreshRegularly` stays.
- At each start: `val key = library.pushKey()` (null: no home of the library pushes, offer nothing; it throws when offline). Ask the service for an endpoint with that key, then `library.registerForPush(endpoint, key)`. Again when the service gives another endpoint, or when `pushKey()` differs from the key used last (then ask for a new endpoint first). The app stores endpoint and key.
- When the service delivers a push: `library.backgroundRefresh()`; `WaitingChangeNotifications` then tells the person. The push has no content.
- `library.pushState` says how it stands: show on only at `ON`; `OTHER_KEY`: ask for a new endpoint with `pushKey()`; `NO_SERVICE`: "Your library’s home can’t use this push service", whoever runs the home can add it.
- Switch in Library, only when `pushKey()` is not null: Turn On Notifications / Turn Off Notifications (`library.turnOffPush()`; false: a home couldn't be asked, it is asked again after the next sync). End the endpoint at its service too.
- An own `HomeTransport` implements `delete(url, headers)`.
- Keep Them Separate also deletes the address at the homes of the library the app doesn't work on (at most 5 s; an offline home keeps it, nobody retries). The app does nothing for it.
- Permission: `POST_NOTIFICATIONS`, as for notices.
- The home needs `push.web`; for a UnifiedPush server other than the browsers' own services the operator adds its host to `push.web.services`.

## A sync that stopped half way
- Adding a key, a home or finishing a change now says `NotSyncing` (Check Keys: `HomeNotAnswering`) also when the exchange began but didn't finish at every home. Same notices and words as before; nothing new to show. `syncNow()` still answers true then: use `syncStatus` to say whether the library is synced.
