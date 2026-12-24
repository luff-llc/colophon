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
flow.makeThisDeviceAKey()  // this app's own key becomes a key of the library (below)
flow.replaceKey(id)      // a new passkey or security key in the place of an old one
flow.askAgain()          // Removed: asks the same library with a new key, then Waiting; also a request declined or ended
flow.leave()             // this app only; the other apps stay in
```

`flow.state` is `Starting`, `Open(session, hasPasskey)`, `NeedsPasskey(note)` or `Unavailable`; `flow.notice` says what
went wrong (`PASSKEY_CANCELLED`, `NO_PASSKEY_YET`, `PENDING`, `COULD_NOT_FINISH`). Underneath, `ColophonDevice.open`,
`letIn`, `create`, `addPasskey` and `leave` are public for an app that needs them directly.

The app that holds the library's own key declares the shared collections (`library`, `library.purchases`,
`library.devices`, `reading.projects`, `connections`) behind the open screen; an app that uses one lists it in
`namespaces`. A write to one can be refused until that has landed.

A library never lets a removed key in again. After `askAgain()` the app uses the key `AndroidDevice.newMemberKeys` makes,
at every launch from then on. An app that builds its own `DeviceApp` passes `newMemberKeys`, or can't ask. Its records stay
on the device; changes the removed key signed and never sent stay there unsent.

`ColophonDevice.leave(app)` takes only this app out on this device; the other apps stay in. Removing an app's member
is done from another device or with the passkey.

## Make This Device a Key

An app that was let in reads and writes, but it can't change the library's keys or let devices in without the passkey.
`facts(state).becomeKey` says how its own Keystore key can become a key of the library (null once it is one, or while the
change waits), and `makeThisDeviceAKey()` does it:

- **`WithPasskey`**: this app holds the library's passkey (it was let in with it, or added it). The passkey signs one change
  of law that adds the app's key, in two prompts: the first agrees to the change and opens the library, the second signs its
  entry. (The protocol signs the two separately, so one prompt can't do both.) The app's key then makes its own way in.
- **`AtComputer(name)`**: no passkey here, but a computer has the library's key. `keyApproval` holds the one command to run
  there (`colophon keys add <line>`, the same line an iPhone shows); `checkKeys()` syncs and takes the key once it is in.
- **`NotYet(device)`**: only another device holds a key, and it can't make this one a key yet.

From then on the app's own key signs, with no prompt, in this process and after a relaunch: the choice is read from the
verified history at each open, not from a file. The passkey's descriptor is kept, so the passkey still works. The key names
the app's member as its holder, so removing the app in Devices removes its key too. Where the library's rules make changes
wait, Keys lists the key as waiting with its date, and `finishWaitingKey()` finishes it after that (one prompt).

`replaceKey(id)` registers the new passkey or security key, adds it, then removes the old one. The new key's registration
is kept until it is done, so a call after a closed prompt or a crash goes on with the same one. The other apps on the device
take the new passkey from the history the next time they open.
## Asking to join, and letting devices in

The same as on iPhone (`HomeInbox`, and `DeviceLibraryFlow`'s functions below). An app's request is a device's, so every
home that keeps an inbox takes it.

```kotlin
// This phone asks: by a typed address, or by a short code another device types
flow.askAnotherDevice(address)          // Waiting(code, …, atHome): the library's devices list it when atHome
flow.askAnotherDevice()                 // flow.anotherDevice: the code (K7Q4-MP2X, 10 minutes)
flow.watchAnotherDevice(everyMs = 2000) // while the code shows; once answered: Waiting(…, answeredBy)
flow.stopAskingAnotherDevice()
flow.checkAgain()                       // Open once let in; declinedAtMs set after Don't Allow
flow.askAgain()                         // declined or ended: a new request; stopAsking() starts over

// This phone lets others in
flow.watchRequests(everyMs = 15000)     // flow.joinRequests: the devices waiting at the home
flow.read(request.code)                 // then allow(asking), or refuse(asking), which declines at the home too
flow.dontAllow(request)
flow.letInByShortCode("k7q4 mp2x")      // the other device's request, to check; flow.awaitingCodeFrom while it waits
```

- Stop checking by itself once `declinedAtMs` is set or `hasEnded(now)`: show Ask Again and Start Over.
- A home that keeps no inbox changes nothing on the screen: `atHome` stays false and the code is the way in.
- An answered short code starts the same join as a typed address, and that join runs to its end when the screen that
  watched the code goes away.
- `facts(sessionState).devicesAsking` includes the devices waiting at the home. Build the facts again when
  `joinRequests` changes. Only a device that can change the library's keys answers; the others can read `joinRequests`.
- Declining and listing are `colophon.home.read` calls by this app's own key (`ColophonSession.inboxCall`).

## Chat apps through the relay

`ChatGateway(relay, app, store, scope, library = libraryId) { body, pairing, mayPropose -> reply }` is the device side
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
