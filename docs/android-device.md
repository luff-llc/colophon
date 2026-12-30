# LUFF apps on one Android device (Colophon 0.6)

On Apple every LUFF app on a device shares one device key (`DeviceKeychain`). Android has no store that apps from one
publisher share, and a Keystore key cannot leave the app that made it, so on Android:

- **Each app is its own member** with its own non-exportable Android Keystore key, shown in the library as
  "Taupe on Pixel 9". It asks only for the kinds of data that app uses.
- **The first app makes the library at once, with its own key** (Android Keystore, never exported), as on Apple. When
  the person adds a passkey ("LUFF library, made in Taupe, December 2026", user handle the library ID) the library gets
  its home in the same change.
- **The passkey lets each later app in, once.** An app installed later finds the library through the LUFF apps already
  installed and asks the passkey once; after that it opens alone. Until a passkey exists, a later app waits
  (`NO_PASSKEY_YET`) or is let in from another device.
- **Where the library's changes wait, letting an app in waits too.** The passkey signs it once and `WaitsToBeLetIn` says until
  when; the first sign-in after that lets the app in. It opens the library once another device with a key of its own was
  online (`OpensWithAnotherDevice`): a passkey hands out none of the library's keys. An app with screens of its own shows both. After a relaunch
  the flow says it again.
- **Nothing secret passes between apps.** `DeviceLibraryProvider`, which this library's manifest adds to every app,
  answers only apps signed with every certificate the app is signed with. It gives the library ID, the home and the
  passkey's key ID, and, for a library without a home, the library's authority objects, which the receiver verifies
  before storing.

## Use: the shared flow

Every LUFF app on Android uses one flow and one passkey path, and keeps no join code of its own.

```kotlin
val app = AndroidDevice.app(context, appName = "Taupe", namespaces = listOf("listening.podcasts"))
val settings = LibraryFlowSettings(appName = "Taupe", relyingParty = "id.luff.works",
    homeFor = { account -> "$homeBase/v1/libraries/$account/" }, homeLabel = "LUFF",
    homeRequest = { account, home -> provision(account, home) })   // POST /v1/provision
val flow = AndroidDevice.flow(context, app, settings, CredentialManagerAdapter(activity))

flow.start()             // Open at once (first app), Open (already in), or NeedsPasskey (another app made the library)
flow.letIn()             // NeedsPasskey: one passkey prompt, then Open
flow.addPasskey()        // Open with hasPasskey == false: the nudge; makes the passkey and gives the library its home
flow.leave()             // this app only; the other apps stay in
```

`flow.state` says where the app is and `flow.notice` what went wrong in the last step; `LibraryFlowWords.screen` and `notice` have
the words. A library that can't open is `Unreachable` (offline, or its home is busy: it tries again by itself) or
`Unavailable`: show `words.screen(state, reason = flow.reason.value)` with the buttons of `words.cannotOpenWays`. The home that
no longer has it offers `leave()`; an update or a full phone never does. A copy of the library that no longer verifies offers
`getFreshCopy()`, or `leave()` when no home is known; either way the damaged copy is set aside on the device, never deleted. Underneath, `ColophonDevice.open`,
`letIn`, `create`, `addPasskey` and `leave` are public for an app that needs them directly.

`ColophonDevice.leave(app)` takes only this app out on this device; the other apps stay in. Removing an app's member
is done from another device or with the passkey.

## Asking a device that has the library

`flow.askAnotherDevice(address)` shows `Waiting`: its code for the other device, its check and `endsMs`. A request can be
allowed for seven days. The request also goes to the library's home (`HomeInbox`), so the library's devices list it
without a scan (`Waiting.atHome`), and Don't Allow is heard here (`declinedAtMs`, the home's word). The request stays one a
device can allow until `askAgain` has stored a new one. A home that keeps no inbox changes
nothing: the code is the way in.

```kotlin
flow.checkAgain()   // Open once let in. Not online: Waiting.cannotReachHome, the code stays up and checking goes on
flow.askAgain()     // once waiting.declinedAtMs is set or waiting.hasEnded(now): a new request takes its place
flow.stopAsking()   // the request is forgotten, and the first choice shows again
```

While the waiting screen shows, keep `flow.watchWaiting()` running: it checks every 4 seconds, for a library asked for beside
the one here too. The code stays; `checkedAtMs` says when the home last answered.

Without the address at hand, a short code finds the library:

```kotlin
flow.askAnotherDevice()                 // flow.anotherDevice: a code such as K7Q4-MP2X, for 10 minutes
flow.watchAnotherDevice(everyMs = 2_000) // while the code shows; once a device typed it: Waiting(…, answeredBy)
flow.stopAskingAnotherDevice()          // Cancel
```

The join that starts then runs to its end when the screen that watched goes away; Cancel while the code still shows stops
it. A home named the library, not the person, so nothing of it is stored or opened before the person said that both
devices show the same:

```kotlin
if (waiting.comparesCheck) { /* They Match */ flow.joiningCheckMatches(waiting) /* They Don't Match */ flow.joiningCheckDiffers(waiting) }
```

`waiting.wasLetIn` says that only this answer is missing. The question stays after a restart, comes again for the request
`askAgain` makes, and isn't asked where the address was typed or scanned, or came with a passkey or a purchase. They Don't
Match stops asking and forgets the request. `existingLibraryRequest` has the same two fields and calls. Its
`waiting()` is what `LibraryFlowWords.screen` takes.

A library asked for beside the one here (`askForExistingLibrary`) has the same: `existingLibraryRequest` with `atHome`,
`declinedAtMs` and `hasEnded(now)`, `checkExistingLibrary()`, `askAgainForExistingLibrary()` and `stopAskingForExistingLibrary()`. The words are
`LibraryFlowWords.screen(state)` and `LibraryFlowWords.Waiting`.

## Using a library the person already has

`flow.waysIn` lists the ways, first-party first, each with its heading and line (`words.wayIn`). They work from the first
choice and beside a library this app has already (`canUseAnotherLibrary`):

```kotlin
flow.contentsBeforeAnother()?.let { words.confirmUseAnother(it) } // ask first, when the library here holds anything
flow.signInWithPasskey()              // PASSKEY: the passkey names its library; one prompt picks it
flow.findHostedLibrary()              // FIND_MY_LIBRARY: the library the purchase pays for, then a request to join it
flow.askAnotherDevice()               // ANOTHER_DEVICE: a short code
flow.askAnotherDevice(address)        // ADDRESS, from the first choice; askForExistingLibrary(address) beside a library
```

`HomeLocator(origin, purchase = …)` asks the app's service where a library it hosts lives; give the settings
`locate = locator::locate` and, where the app sells access, `findHosted = locator::find`. The answer is a location only: the
history read there is checked with the person's key.

A library that a purchase or a setup code finds is joined without comparing the check, as on Apple. That is a decision about
trust: the person's own purchase proof picks the library, and the answer comes over https from the origin the app is configured
with, so the app's service is trusted to name the right one. Give `HomeLocator` only an origin your app is built with, never one
from a person's input or a link. A library that a home's meeting place names (a short code) is always compared first.

The library here stays open until the other one let this app in. A join
that fails says why (`JoinFailed`), and `stopAskingForExistingLibrary()` says `JoinStopped`; nothing here changed. A home that
doesn't hold the library is not waited for. Once in, `flow.journey` asks what to do with what is here.

A device that can't change the library's keys (`facts(…).canChangeKeys`) gets no passkey suggestion, and `addPasskey` and
`addSecurityKey` say `OwnerChangesKeys` before anything is made.

## Letting a device in

```kotlin
flow.watchRequests(everyMs = 15_000)                             // while Let a Device In shows: flow.joinRequests
val asking = flow.read(request)                                  // then show words.asking(asking)
if (theyMatch) { if (flow.confirmCheck(asking)) flow.allow(asking) } else flow.checksDiffer(asking)
flow.refuse(asking)                                              // or, from the list: flow.dontAllow(request)
val typed = flow.letInByShortCode("k7q4 mp2x")                   // as from read; flow.awaitingCodeFrom while it waits
```

- A request from the list or by a short code was carried by the home, so it is `RELAYED`: `allow` refuses it until the person said that both
  screens show the same check. An answer counts for ten minutes after the request was read.
- `flow.joinRequestList` says whether the list is what the home has: after a read that failed the rows stay and it is
  `FAILED` (show `LetIn.listFailed`, never "nobody asks"); `NO_LIST` is a home that keeps none.
- A request a device of the library turned down can't be allowed any more, also by scanning it: `read` gives
  `LetInProblem.TurnedDown`, and its device asks anew. While the home can't be asked this phone knows only its own answers.
- `dontAllow` answers the request on the row. When its device asked again since, nothing is answered and the list shows
  the new request (`LibraryFlowNotice.AskedAnew`).
- Null from `read` or `letInByShortCode`: `letInProblem` says why (`LibraryFlowWords.letInProblem`): a request to become a
  key, one for another library, this phone's own, one that ended, a code no device shows, or no request at all.
- `refuse` and `checksDiffer` also decline the request at the home when it waits there, so the asking device hears it. A
  newer request from the same device is left waiting.
- `facts(sessionState).devicesAsking` includes the devices waiting at the home. Build the facts again when
  `joinRequests` changes. Only a device that can change the library's keys answers; the others can show `joinRequests`. Both kinds of
  row are read with `flow.read(row)`, always as relayed.
- Listing and declining are `colophon.home.read` calls by this app's own key (`ColophonSession.inboxListCall`, `inboxDeclineCall`).

## Sync status

`facts(…).sync` (`SessionState.syncStatus`) tells the last exchange: synced, offline, the home busy, refused and why (full, not
paid for, access ended), not accepted, or an update needed, each with the last sync. `words.rowStatus` is the Library row and
`words.syncLine` the line under it. Only an
exchange that ended with nothing left undone at any home is `Synced` and moves `lastSyncedMs`; before the first one ended it is
`NotYet`, one that left something undone is `Unfinished`, and a stopped library (moved to a newer format) is `UpdateNeeded`.

## Keys that wait

Where the library's rules make changes wait, `addPasskey` and `addSecurityKey` say until when (`KeyWaiting`) and the key
is listed in `facts(…).keys` with `isWaiting` and `waitingUntilMs`. Once `canFinish`, `finishWaitingKey()` makes it a key
with one more prompt, after a relaunch too. `stopChanges(shown)` calls off everything that waits, where `shown` is all of it as the person read it. One key is added at a time
(`KeyPending`). An app whose own key made the library signs owner steps with it, so they ask for no passkey;
one that came in with the passkey signs with that.

A change that takes effect ends every other one that waits. A key whose removal was asked for here and ended that way, or was
stopped on another device, is still a key: the step that finds it says `KeyRemovalEnded`, and its row has `removalEnded` until it is
removed again or kept with `keepKey(id)`.

## Telling of changes that wait

A change of keys, homes or access that waits is one the person should hear of on every phone. Give
`AndroidLibrary.start(…, notices = WaitingChangeNotifications(context, icon))` and call `AndroidLibrary.refreshRegularly(context, hours)`:
when a sync in the background finds such a change that this app didn't make, the person gets one notification, once per app.
On screen show `facts(…).waitingChanges`; what still waits when the app leaves the screen is told then. Android decides
when the sync runs; a push makes it sooner (below). The app declares and asks for `POST_NOTIFICATIONS`; without it nothing is shown, and it is told once
it may be. Any other way to show it is a `WaitingChangeNotices` of the app's own.

### Pushes

Android has no push of its own. An app that wants one brings a service that delivers it: UnifiedPush, for which the person
installs a distributor app, or Google's, which needs Google Play services. The SDK holds neither. What it needs from the service is an address by the Web Push standard,
an `https` URL made with the home's key:

```kotlin
val key = library.pushKey()                  // null: no home of this library sends such pushes, so offer nothing
// Ask the service for an endpoint with this key (its "VAPID" or application server key), then:
library.registerForPush(endpoint, key)       // at every start, and whenever the service gives another endpoint
library.turnOffPush()                        // the person turned them off; end the endpoint at its service too
```

- `registerForPush` returns at once. An offline home is asked again after the next sync. An address works with one key only,
  so a home that pushes with another key isn't told of it, and deletes the one it had: compare `pushKey()` at each start with
  the key you used, and ask for a new endpoint when it differs.
- A home drops an address when a push to it fails for good, and when this app's access ends. The SDK registers it again by
  itself: at the first sync an hour after the last time, and at once when access that had ended is given again.
- `library.pushState` says how it stands. Show pushes as on only at `ON`: a home has the address and sends to its push
  service. `WAITING`: no home answered yet. `NO_HOME`: no home sends such pushes. `OTHER_KEY`: ask for a new endpoint with
  `pushKey()`. `NO_SERVICE`: the home doesn't send to this push service; say so, and that whoever runs the home can add it.
- On a push, call `library.backgroundRefresh()`. The push has no content, may be late and may never come, so keep
  `refreshRegularly` too.
- `turnOffPush` returns false when a home couldn't be asked. It is asked again after the next sync while the app runs.
  Leaving the library deletes the address as well, also one an earlier start registered, and waits at most 5 seconds for that.
  Keeping two libraries separate, bringing one into the other and taking it out again do the same at the homes of the library
  the app no longer works on. A home that is offline then keeps the address: end the endpoint at
  its service, and register the new one, when that matters.
- The home needs `push.web` in its settings, and pushes only to the push services it knows: the browsers' own, Google's among
  them. For another UnifiedPush server the operator adds its host to `push.web.services` (relay/README.md).
- A `HomeTransport` of your own implements `delete(url, headers)` too, or the address stays at the home.

## Make This Device a Key

An app let in by another device reads and writes, but can't change the library's keys or let devices in. `facts(…).becomeKey`
says how its own Keystore key can become a key of the library (null once it is one, or while its change waits), and
`makeThisDeviceAKey()` does it:

- `WithPasskey`: this app holds the library's passkey, which agrees to the change. Where changes wait it says
  `ChangeNeedsProposal`: a home takes a passkey's signature only for reading the history, so it could not finish one.
- `AtComputer(name)`: `keyApproval` holds the one command to run there (`colophon keys add <line>`, as an iPhone shows).
  The next sync finds the key; `checkKeys()` looks at once.
- `NotYet(device)`: only another device holds a key, and it can't make this one a key yet.

From then on the app's own key signs, without a prompt and without a relaunch (`BecameKey`). An app that came in with the
passkey signs with the passkey again at the next open, until `checkKeys()`, as on Apple. The key names the app's member as
its holder, so removing the app in Devices removes its key too. While its change waits, letting a device in says until when
(`WaitsForKeyChange`).

An app that signs with the passkey does the same by itself before `removeDevice` and `removeAccess`: ending access takes in what
every home holds, which the passkey can't sign for. `makesThisDeviceAKey` on
the row says it beforehand, and so do `words.confirmRemoveDevice` and `words.confirmEndAccess`: show one of them before the call,
and give the call that same row. When it reads differently by now, nothing is changed: `AccessChanged`.
The passkey is asked only once every home answered. `BecameKey` says it afterwards. When there is more to say it is
`BecameKeyAnd(other, stillIn)`; `stillIn` names the device or app that still has access because the rest failed. An app that is
stopped in between says it at its next start. When a home answers and refuses, `HomeRefusedChanges` gives the reason and nobody
is asked. Where the library's changes wait, `ChangeNeedsProposal` says until when.

`removeDevice(device)` removes the key that device holds too (`LibraryDevice.keyId`), and `words.confirmRemoveDevice` says so. When
the device is out and its key is not, as after a closed prompt or where changes wait, `RemovedDeviceKeyStays` or
`RemovedDeviceKeyWaits` says so, and `facts(…).removedDeviceKeys` goes on listing it from the library's own state, after a
relaunch too: show `words.removedDeviceKey(key)` over the page until it is empty.

`changeAccess(id, reads, suggests, changes, endsMs, reviewed)` only widens what a device, app or agent may do, or moves its
end later. An agent's needs `reviewed`: show `renewalReview(access)` whole (`words.renewal`) and give that back. The agent gets
the operations the review offers, never more. Access that ended starts again only with `giveAccessAgain(review, untilMs)`.
When the access is not what the person read any more, nothing is signed: `AccessChanged`, or `REVIEW_AGAIN`.
`LibraryAccess.services` is null when this phone can't list what somebody may sign for: say so (`words.access` does).

`replaceKey(id)` makes a new passkey or security key, adds it, then removes the old one. Stopped by a closed prompt or a
crash, the same call goes on with the key already made. The other apps on the device take the new passkey from the history.

When another app or device replaced the passkey this app came in with, the app follows the library's history. If that names
several passkeys, only the person's answer tells which one is on this device: the next step that needs a passkey offers them
all in one prompt, and the one that answered is used from then on.

## What apps and agents suggest

`flow.suggestions()` gives `rows` and `complete` (false: this device couldn't check everything, so an empty list says
nothing). `accept(row)` and `decline(row)` read the suggestion again and sign only if it still reads the same; `notice` says
when another device had answered otherwise (`SuggestionChanged`, `AppChoiceSplit`) or the home couldn't confirm it
(`SuggestionUnconfirmed`). `answer(rows, accept)` answers several and returns a `SuggestionAnswer` for each. An app that
shows its own default-app or book suggestions asks for `library` or `reading.books` among its namespaces. `canAccept` is true only for a row whose `line`
says what a yes would do; every row can be declined. Names and text from whoever suggested it show as plain text.

## Chat apps through the relay

`ChatGateway(relay, app, store, scope, library = libraryId) { body, from -> reply }` is the device side
of the relay (Ligature) on Android, as on Apple. Keep the store under `noBackupFilesDir` (it holds the device's relay
identity), answer each tool call from the app's own session, call `endPairings` when this app's access changes, and
pass the Play purchase proof the relay asks for to `entitlement`. Tested on the JVM against a scripted relay (sign-in
headers, ready frames, pings, the selection code, a refused call); not yet against the real relay or on a phone.

## Not covered yet

- A library made on iPhone without a passkey: Android apps are let in from another device or the CLI until a passkey is
  added.
- A library without a home, with no other LUFF app installed: there is nothing to join from.
- "Add security key" on Android (the core supports a security key as a second controller; no registration step yet).
- Shared Compose screens for the flow's states: each app still draws its own (Typecase Compose is the place).
