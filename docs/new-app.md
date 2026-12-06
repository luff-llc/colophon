# A new Apple app on Colophon 0.5

You need Xcode 26 with the iOS and visionOS SDKs, Swift 6.2, and a built framework (`bash scripts/build-apple.sh`, see
[native-bindings.md](native-bindings.md)). The SDK supports iOS 17, macOS 14 and visionOS 26.

## 1. Add the package

Depend on `ColophonSDK` and the products your app uses, such as `ColophonSession`, `ColophonKeys`
and a domain kit (`ColophonSavedKit`, `ColophonBooksKit`, `ColophonListeningKit` or `ColophonNotesKit`).

## 2. One session per process

Give every app from the publisher the same Keychain access group in its `keychain-access-groups` entitlement,
for example `$(AppIdentifierPrefix)works.luff.device`. List the app’s private group first if it uses the default
group for any private keys. Pass the expanded shared group to the SDK. Each app supplies its own records folder and
private state directory.

```swift
let app = DeviceApp(deviceLabel: "My iPhone", namespaces: ["reading.saved"],
    deviceNamespaces: ["reading.saved", "reading.books"], libraryNamespaces: ["reading.saved", "reading.books"],
    records: .folder(recordsURL), privateContainer: privateURL,
    keychain: DeviceKeychain(accessGroup: publisherAccessGroup))

switch try await ColophonDevice.open(app) {
case .opened(let session): showLibrary(session)
case .waiting(let request): showRequest(request.request)
case .noAccount: showCreateOrJoin()
}
```

Use `ColophonDevice.create` with a provisioned `HomeConfiguration`, the owner provider and any recovery controllers.
Use `ColophonDevice.join` with the account ID and home URL. After a controller approves the signed request, call
`open` again. Keep the returned session for the process. When creating a library, use a `SecureEnclaveOwnerKey` or
a passkey owner with the authority-ceremony origin, the bare `rp` origin and the app's platform origin in
`authorityOrigins` (spec §18).

### Provisioning a home

A `HomeConfiguration` is the app's description of one home:

```swift
HomeConfiguration(
    endpoint: URL(string: "https://relay.toolsperson.com/v1/libraries/<slot>/")!,   // https only
    label: "Toolsperson",
    request: { account in try await homeService.memberRequest(for: account) },     // the home's signed §9.1 request
    bearerToken: storageToken,                                                      // optional, storage access only
    deliveryRoutes: [DeliveryRoute(kind: .push, address: pushToken, reaches: "this iPhone"),
                     DeliveryRoute(kind: .email, address: email, reaches: "mail")],
    registerRoutes: { account, routes in try await homeService.register(routes, for: account) })
```

The app provisions it before the person creates the account: it asks its home service for a slot (the endpoint) and keeps the
endpoint and token in its own configuration (not in the library). `request` is called once, at creation, with the new account's
ID, because a home's member request names the account; the session appoints the home in the same step. A home the account
already names needs only `endpoint` (and `transport` in tests). `deliveryRoutes` are the two ways the home can reach the person
about a pending change, for a home that offers notices; delivering notices is not part of 0.5 (spec §17.5), and two routes
are a 0.6 rule. `registerRoutes` is the app's call to the home's registration, since 0.5 gives notices no wire format. The relay does not implement notices yet: leave `registerRoutes` nil and the
gate shows that the home cannot send notices (`session.duties.routes`). `allowsLoopbackHTTP: true` is for tests against a home on
this machine only.

## 3. Write and read

```swift
let observed = session.observedRevision                       // when the person BEGINS the action
let receipt = try await session.perform(try .saveLink(url: url, title: title), observed: observed)   // .saved(operationID:)
let page = try await saved.load(ItemsQuery(limit: 50)).get()
```

Views key `task(id:)` on `session.observedRevision` and read `saved.cached(_:)` in `body`. A stale `observed` throws
`SessionError.staleRevision` and signs nothing. Blobs: `putBlob`, `blobAvailability`, `blobData`, `blobFile` (all file work runs
off the main actor; pass `progress:` to show it).

**Shelves.** A saved item's "archived" shelf is SavedKit's `released` retention value: there is no `archived` retention. Archive
with `retention: .released` (`CaptureRetention.released`), list the shelf with `SavedViewFilterRetention.released`; the counts'
`archived` field counts the live items whose retention is `released`.

## 4. The gate and what it shows

Colophon is headless. LUFF’s own apps get their screens from a private suite package. Your app owns
its SwiftUI views. Use `LibraryFlow` for state and actions, `LibraryFlowScreen.decide` to pick a
screen, and `LibraryFlowWords` for copy.

```swift
import SwiftUI
import ColophonSession

struct ShelfGate: View {
    let flow: any LibraryFlow
    let words = LibraryFlowWords(appName: "Shelf", collection: "reading list", items: "books", device: "iPhone")
    let choose: (LibraryFlowAction) -> Void

    var body: some View {
        Group {
            switch LibraryFlowScreen.decide(flow.state, words: words, canAskAnotherDevice: flow.canAskAnotherDevice) {
            case .welcome:
                Text("Welcome to Shelf")
            case .content:
                Text("Your reading list")
            case .waiting(let request):
                Text(words.waiting(request).title)
            case .message(let message):
                VStack {
                    Text(message.title)
                    ForEach(message.lines, id: \.self) { Text($0) }
                    ForEach(message.controls) { control in
                        Button(control.title) { choose(control.action) }
                    }
                }
            }
        }
        .task { await flow.start() }
    }
}
```

Render the request code in the waiting screen. In `choose`, confirm set-aside and leave actions
before calling `action.perform(on: flow)`.

## 5. A second device

On the new device, call `LibraryFlow.askAnotherDevice()` to prepare a request code. On a device that
already has the library, read the code with `LibraryFlow.read(code:)` and ask the user before calling
`allow(_:)`. A device with a passkey can call `signInWithPasskey()`. See [session.md](session.md).

## 6. Tests

`MemoryMedium`, `MemoryDeviceSecrets` and `SoftwareKeys` run the whole session in a unit test with no Keychain and no network. The
repository's tests also use a software passkey and an in-process home (`swift/Tests/ColophonSessionTests/SimHome.swift`, a stand-in
for the relay-as-a-home package) to run two sessions through creation, approval, sync, blobs, a veto and a seed transfer.
