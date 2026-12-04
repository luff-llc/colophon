# A library on two Apple devices without a home

**Decision for Brief B (4 December 2026).** Stop before implementation. Colophon 0.5
allows a library without a home on a shared folder, but [§6.4 and §13.1][spec] require
the app to warn the person **before writing genesis**. The warning covers the absence
of a witness to time or order and the lack of rollback protection on a new device.
The initial key set also requires the applicable key-loss warnings. Silent first
creation and a warning at the later passkey step cannot satisfy this requirement.
`createWithoutHome` permits the write. The [Swift session guide][session] says that
the app still owes the earlier warning. Proceeding requires a first-run change or
an explicit revision to the spec.

## How the design would work

Device 1 derives the library ID from genesis and writes it into the shared iCloud
Documents container under that ID. Adding an owner passkey writes a controller addition and its PRF
slot to the same history. Under [§§7.2, 8.4 and 8.7][spec], adding `control` or
`recover` uses a transition with the required signatures and possession proof,
followed by the new key's self-slot if needed. With no home, activation has no delay
or veto. Appointing the staging home is a separate operation.

On device 2, `PasskeyProvider.userID(account:)` supplies the library ID via the
credential's user handle. Use it as a lookup hint, verify that the downloaded
history is rooted at that ID, and verify the assertion against a current controller
and its credential. Open that controller's own vault slot with its PRF output.
With the default member rule, the passkey's `approve` role can sign the grant for
device 2's own key via `approveOwnRequest`. Use the shared-folder path in
[0.6 admission §3.7][admission] and verify that the grant is on the accepted history
before opening. The app exposes only its own record namespaces. This path makes
no LUFF library service request.

**History order and forks.** Signed sequence numbers and previous-body digests
order each branch. There is no witness that orders competing branches. File
coordination, write-if-absent, and the local journal protect the local replica.
Across devices, retain and check conflicting authority file versions. iCloud's
selected copy and file dates confer no authority. For two valid entries at the same
sequence and predecessor, [§8.6][spec] requires `refused:fork` for operations that
depend on either branch and holds records at or after the fork. Resolution requires
a valid `resolve` activation on one branch, signed under the pre-fork and kept-branch
control rules and any required recovery consent. Competing resolves leave the fork
open. A persisted high-water mark detects rollback. A new device has no such mark.

**Key management.** `needsHomeFirst` guards the flow's hosted addition and
replacement helper. It can go for full owner keys once the flow uses the shared
authority path and gives the required warnings. A separate recover-only unit is
subject to additional guidance in §13.1. Keep add, prove access, then retire for
replacement. The gate remains in the current implementation.

**Apple app settings.** Proposed container `iCloud.org.luff.library`, with a
distinct directory for this library format. In Tawny, Sepia, and Fawn, associate
the same container with each App ID and generate the iCloud Documents entitlements
(`com.apple.developer.icloud-services` with `CloudDocuments`, plus the container
in `com.apple.developer.ubiquity-container-identifiers` and
`com.apple.developer.icloud-container-identifiers`). Each app passes the same
carrier settings to the flow, keeps its namespace scope, and offers no iCloud tier
switch. Keep hosted records in the app's private folder. Pending downloads must
retry without creating a second library. [Apple signing setup][apple]

[spec]: ../spec/colophon-0.5.md
[session]: session.md
[admission]: colophon-0.6-admission.md#37-promotion
[apple]: https://developer.apple.com/documentation/xcode/configuring-icloud-services
