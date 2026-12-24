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
flow.leave()             // this app only; the other apps stay in
```

`flow.state` is `Starting`, `Open(session, hasPasskey)`, `NeedsPasskey(note)` or `Unavailable`; `flow.notice` says what
went wrong (`PASSKEY_CANCELLED`, `NO_PASSKEY_YET`, `PENDING`, `COULD_NOT_FINISH`). Underneath, `ColophonDevice.open`,
`letIn`, `create`, `addPasskey` and `leave` are public for an app that needs them directly.

`ColophonDevice.leave(app)` takes only this app out on this device; the other apps stay in. Removing an app's member
is done from another device or with the passkey.

## Look into a part the app doesn't open

```kotlin
when (val found = flow.look("journal") { session -> session.query("journal", "list", "{\"kind\":\"entry\",\"limit\":20}") }) {
    is LookOutcome.Looked -> suggest(found.value)
    is LookOutcome.NeedsAccess -> offer(found.canAllow)   // after the person agrees: flow.look("journal", allowing = true) { … }
    LookOutcome.Unavailable, LookOutcome.Failed -> Unit
}
```

The part opens beside the app's library, in a session and folder of its own with this app's key, asks the home for at most
eight seconds unless it did so in the last five minutes, runs the block, and closes. The session refuses writes, looks take
turns (never call `look` from inside one), and `leave()` deletes what they kept. Access widens only with `allowing = true`,
to read only, by the library's own key on this device or its passkey (one prompt). Each Android app keeps only its own
records, so in a library without a home the answer is `Unavailable`.

`session.ensureCatalog(listOf(LibraryCatalog.journal))` declares a catalog namespace by name when the person starts using it.
It acts only in the app that made the library, whose own key needs no prompt. An app let in by the passkey can't declare it:
another device with a key does, or `colophon namespace add journal`; until then a request that names `journal` can't be
approved.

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
