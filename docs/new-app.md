# A new Apple app on your own home

Save one link on one iPhone, read it on another, then restart both apps and find it again.
The [sample](../examples/ColophonSample/) uses a self-hosted Colophon home and two independent
device keys. The owner approves each device from a computer. No LUFF account or service is needed.

## 1. Add the package

Have a reachable [self-hosted home](self-hosting/docker.md) with trusted HTTPS on the default
port and provisioning enabled. Both phones and the owner’s computer must reach the same origin.
A loopback address points back to each device. Use the [CLI](cli.md) and an Apple framework from
the same Colophon revision. See [native bindings](native-bindings.md) for the local framework build.

In a terminal on the owner’s computer, run these lines one at a time. At the prompt enter the
home’s HTTPS origin without a path. For a token-gated home, supply `COLOPHON_PROVISION_TOKEN`
to the owner’s `create` process only. Keep it out of Xcode, the app and the repository.

```sh
printf 'Home origin > '
read -r origin
owner=$(mktemp -d "$HOME/colophon-sample.XXXXXX")
colophon --dir "$owner" create --home "$origin" --namespaces reading.saved
```

Keep the owner directory private and retain the terminal for approval. Copy the text after **Its address**
printed by `create`, including both the library ID and the HTTPS home.

Open [ColophonSample.xcodeproj](../examples/ColophonSample/ColophonSample.xcodeproj) in Xcode.
Choose your signing team and a unique bundle identifier. Add a user-defined target build setting
`COLOPHON_SAMPLE_HOME` containing the same HTTPS origin for both configurations. Run the app on
two signed physical iPhones. The project uses the local Swift package and targets iOS 17 or later.

For an empty app target, add the checkout as a local package, link `ColophonSavedKit` and
`ColophonHosts`, and use the sample’s two Swift files as your app and view. Merge the four `Colophon`, `BGTaskScheduler` and
`UIBackgroundModes` entries in
[Info.plist](../examples/ColophonSample/Info.plist) into the target’s Info settings.
Xcode expands `$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)` to the app’s own Keychain
group. The sample needs neither a shared app group nor a shared publisher Keychain group.
An unsigned build can check compilation, but lacks the signing prefix needed to open the
device Keychain. It shows the configuration screen and cannot complete the two-phone test.

The SDK requires a default home and relying party before opening the local library.
`COLOPHON_SAMPLE_HOME` supplies those settings. Only the SDK parses the pasted library address.
Check its home against the owner’s origin before requesting access.

## Development signing and a first run

Use an isolated sample bundle ID. Confirm both phones are paired, unlocked, have a passcode
and have Developer Mode enabled. Check that this ID does not already contain someone’s library.
Do not remove a personal install to make room.

A search for the exact bundle can return no matches when Xcode used a development wildcard.
Start with the installed profiles. On a private terminal, inspect the matching profile and
check its team, expiration, development entitlement, bundle match and provisioned devices.
Keep the output private. It includes device identifiers. Set `profile` to the path from
the local list, `team` to the matching development team ID and `bundle` to the isolated
sample identifier. A wildcard can match even if a search for the exact bundle returns nothing.

```sh
asc profiles local list --output table
asc profiles inspect --path "$profile" --entitlements --output table
```

If Xcode rejects a managed profile for manual signing, clear the profile override. Keep the
team and isolated bundle ID explicit, and let automatic development signing select the existing
profile. For a local check set `derived` to your build directory and `origin` to the same
bare HTTPS origin as the owner’s library. Run from the checkout root.

```sh
set -eu
xcodebuild -project examples/ColophonSample/ColophonSample.xcodeproj \
  -scheme ColophonSample -configuration Debug -destination 'generic/platform=iOS' \
  -derivedDataPath "$derived" CODE_SIGN_STYLE=Automatic DEVELOPMENT_TEAM="$team" \
  PROVISIONING_PROFILE_SPECIFIER= PRODUCT_BUNDLE_IDENTIFIER="$bundle" \
  COLOPHON_SAMPLE_HOME="$origin" build
app="$derived/Build/Products/Debug-iphoneos/ColophonSample.app"
codesign --verify --deep --strict "$app"
asc profiles inspect --path "$app/embedded.mobileprovision" --output table
test "$(plutil -extract CFBundleIdentifier raw "$app/Info.plist")" = "$bundle"
test "$(plutil -extract ColophonHome raw "$app/Info.plist")" = "$origin"
plutil -extract ColophonAccessGroup raw "$app/Info.plist"
```

Confirm the embedded profile matches the eligible development team and devices. The access
group must have a nonempty signing prefix followed by a dot and the exact bundle ID. A valid
signature alone can still lead to **Configure Colophon Sample** when the home setting is empty.
Fix the setting and rebuild before installing. These commands do not request portal updates.
If no eligible profile exists, resolve the missing device, team or profile under the owner’s
signing authority before proceeding.

A successful installation followed by a passcode prompt means the phone still needs to be
unlocked. Open the app on the device, keep an empty shelf, and continue with the private
approval in section 2. Record build, installation, launch and two-way delivery separately.

## 2. Join the same library on both phones

[ColophonSampleApp.swift](../examples/ColophonSample/ColophonSampleApp.swift) creates one
`ColophonHosts.Library` for all windows. The host follows the open session, listens for home
changes and reconnects when the app becomes active. The screen renders `library.flow`. The device key stays in the Keychain and records live in
Application Support. The sample requests only `reading.saved`. Keep the same signing identity
and bundle ID on restart.

Open the sample on phone A. On a new device, `library.ready(.screen)` creates an empty local library.
Paste the owner’s address in **Library** and tap **Request Access**. The sample offers this action
only after it can read the local shelf and it is empty. The SDK’s `useLibrary(address:)` sets
the local library aside and prepares a signed request.

Use **Share Request** to transfer this phone’s entire request to the owner over a channel where
the owner can identify the sender. At the terminal run the lines individually, pasting the request
when prompted.

```sh
printf 'Device request > '
read -r request
colophon --dir "$owner" approve "$request" --write reading.saved
```

Review the requesting device, its key and the proposed access before confirming. Device names
are self-reported. Tap **Check Again** on the phone and compare the library address with the
owner’s address. The phone can read and write saved links. The computer retains approval authority.

Repeat these steps on B **before saving anything**. Use the same address, available through
**Share Library Address** on A. Share and approve B’s own request. Never copy a key or reuse
A’s request. Check that both shelves are open and empty.

## 3. Save on A and watch B

Keep both phones in the foreground. On A, enter a URL and a distinctive title, then tap **Save link**. Look for that title and URL under
**Saved items**. [SampleView.swift](../examples/ColophonSample/SampleView.swift) captures the
observed revision at the tap, performs the command and requests an exchange with the home
on the sending phone. Time delivery to B as described in section 5.

```swift
let observed = session.observedRevision
let command = try DomainCommand.saveLink(url: url, title: title)
let receipt = try await session.perform(command, observed: observed)
```

A stale revision signs nothing. A queued write still needs a retry. Even a saved receipt describes
local durability. Check the other phone for delivery. The sample uses `SavedStore` and
`ItemsQuery(limit: 100)` to load the newest saved items, including items without a URL.
It reloads when the namespace revision changes.

## 4. The gate and what it shows

Colophon is headless. LUFF’s own apps get their screens from a private suite package. Your app owns
its SwiftUI views. Use `LibraryFlow` for state and actions, `LibraryFlowScreen.decide` to pick a
screen, and `LibraryFlowWords` for copy.

```swift
import SwiftUI
import ColophonSession
import ColophonHosts

struct ShelfGate: View {
    let library: Library
    private var flow: DeviceLibraryFlow { library.flow }
    let words = LibraryFlowWords(appName: "Shelf", collection: "reading list", items: "books", device: "iPhone")
    let choose: (LibraryFlowAction) -> Void

    var body: some View {
        Group {
            switch LibraryFlowScreen.decide(flow.state, words: words, canAskAnotherDevice: flow.canAskAnotherDevice) {
            case .welcome:
                ProgressView("Opening your library…")
            case .content:
                Text("Your reading list")
            case .journey:
                if let journey = flow.journey {
                    VStack {
                        Text("Keep these libraries separate").font(.headline)
                        Text("Choose which library to use here. Nothing will be copied or deleted.")
                        Button("Use the earlier library · \(journey.earlierName)") {
                            Task {
                                guard flow.journey?.pair == journey.pair, case .otherLibrary = flow.state else { return }
                                await flow.keepSeparate(using: .earlier)
                            }
                        }
                        Button("Use the other library · \(journey.keptName)") {
                            Task {
                                guard flow.journey?.pair == journey.pair, case .otherLibrary = flow.state else { return }
                                await flow.keepSeparate(using: .kept)
                            }
                        }
                    }
                    .disabled(flow.isWorking)
                    .padding()
                } else {
                    ProgressView("Checking libraries…")
                }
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
        .task { _ = try? await library.ready(.screen) }
    }
}
```

The sample keeps existing libraries separate. If it asks which library to use, the device
already has records. For the timed first-run check, use an empty test installation instead
of changing a personal library. Render the request code in the waiting screen. In `choose`, confirm set-aside and leave actions
before calling `action.perform(on: flow)`.

A change to the library's keys, homes or access can wait before it takes effect. `GateModel.notices` gives the cards that
show it, with **Stop This Change** where this device may stop it. Pass it `offersStopAll` of your `LibraryActionModel`: after a stop
that found something else waiting, the cards offer **Stop Everything Waiting** too. Ask what a control's `confirmation` says before
`GateModel.perform`, and show the model's `error` and `news` after it. For the time the app is not in front, the sample asks for the
permission for notifications and calls `library.backgroundRefresh()` from a background task. After that sync the library shows a
notification for each new change this app didn't make. iOS decides when the task runs.

## 5. Check delivery without a manual refresh

1. Keep both apps open on **Saved items**. Time the interval from **Save link** on A to the
   exact title and URL appearing on B. Leave the receiver untouched.
2. Save a different link on B. Measure delivery to A in the same way.
3. Put B in the background, save a fresh link on A, then bring B back. Measure from resume to
   delivery. Repeat with the roles reversed. The receiver may need time to reconnect.
4. Quit and reopen both apps. Check that every saved link remains on both shelves without a
   new approval.

If a link is missing, record which direction failed and how long you waited. Try **Sync Now**
only after recording the failure. Record whether that recovered the link separately.

The address is a locator. Access comes from the owner’s approval. In an app that already controls
the library, the owner can instead inspect `await flow.read(code:from:)`, compare the check both devices
show (`flow.confirmCheck(of:)`; a request the camera read needs none), review the device and access, and
explicitly call `await flow.allow(_:)`. Services it asks to sign for are given only when the screen
shows them and names them in `allowedServices`. The two sample phones are members. Neither can approve
the other. This sample uses the owner’s address and `useLibrary(address:)`. See [session.md](session.md) for the other SDK flows.

## 6. Tests

For the timed run, start with an empty app project and a working home outside LUFF. Aim for
a first synchronized write in about 15 minutes. Record total setup time separately from the
delivery times. Include the SDK revision, app build, device models and OS versions, test
titles, resume and relaunch results, and any manual retries. Keep device identifiers,
owner files, setup codes and request lines private.

[DeviceLibraryFlowTests.swift](../swift/Tests/ColophonSessionTests/DeviceLibraryFlowTests.swift)
checks address-based admission and approval with an in-process home. The signed two-phone journey
above is the acceptance check for this sample.
