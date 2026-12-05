# LUFF apps on one Android device (Colophon 0.6)

On Apple every LUFF app on a device shares one device key (`DeviceKeychain`). Android has no store that apps from one
publisher share, and a Keystore key cannot leave the app that made it, so on Android:

- **Each app is its own member** with its own non-exportable Android Keystore key, shown in the library as
  "Taupe on Pixel 9". It asks only for the kinds of data that app uses.
- **The passkey lets each app in, once.** The first app creates the library with the person's passkey. An app installed
  later finds the library through the LUFF apps already installed and asks the passkey once; after that it opens alone.
- **Nothing secret passes between apps.** `DeviceLibraryProvider`, which this library's manifest adds to every app,
  answers only apps signed with every certificate the app is signed with. It gives the library ID, the home and the
  passkey's key ID, and, for a library without a home, the library's authority objects, which the receiver verifies
  before storing.

## Use

```kotlin
val app = AndroidDevice.app(context, appName = "Taupe", namespaces = listOf("listening.podcasts"))
val owner = storedPasskeyDescriptor?.let { PasskeyProvider.restore(it, credentials) } ?: noOwner

when (val opening = ColophonDevice.open(app, owner)) {
    is DeviceOpening.Opened -> use(opening.session)
    is DeviceOpening.NeedsPasskey -> {
        // One system prompt. Store passkey.registrationDescriptor() and pass the same provider to open() next launch.
        val session = ColophonDevice.letIn(app, credentialManagerPasskeys) { passkey ->
            PasskeyProvider.restore(passkey.registrationDescriptor(), credentials)
        }
        use(session)
    }
    DeviceOpening.NoLibrary -> {
        // Create with a new passkey (one prompt), or join from another device.
        use(ColophonDevice.create(app, home, newPasskey))
    }
}
```

`ColophonDevice.leave(app)` takes only this app out on this device; the other apps stay in. Removing an app's member
is done from another device or with the passkey.

## Not covered yet

- A library made on iPhone without a passkey: Android apps are let in from another device or the CLI until a passkey is
  added.
- A library without a home, with no other LUFF app installed: there is nothing to join from.
- "Add security key" on Android (the core supports a security key as a second controller; no screen yet).
- A shared Android library-flow state machine like Apple's `DeviceLibraryFlow`: each app drives the three outcomes above.
