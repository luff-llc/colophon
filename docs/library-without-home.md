# A library on two Apple devices without a home

**Decision for Brief B (4 December 2026).** The first device may create the
library without a no-home warning. The second device must see that warning
before trusting its first copy. A home would witness the order of the library
history and protect a new device against being handed an older copy. The
[spec][spec] now places the warning at that trust decision. Other key-loss and
recovery warnings still apply separately.

The apps share one library folder, `Documents/Colophon Library`, in the iCloud
Documents container `iCloud.org.luff.library`. A fresh device uses the shared
folder when it can resolve the container and uses private records otherwise.
The device's keychain remembers the selected carrier. An inaccessible container
for an already-selected shared library is a retry. Every app opens its own
record namespaces. Starting fresh or leaving keeps the shared copy in place.

On device 1, `addPasskey()` uses the verified controller transition and creates
the new key's PRF slot on the same history ([§§7.2, 8.4 and 8.7][spec]).
`moveToHome()` can appoint the staging home for a library in private storage.
It is a separate call. Transferring records between iCloud and a home is
future work.

On device 2, the passkey's user handle (`PasskeyProvider.userID(account:)`)
is the lookup hint. The SDK verifies the folder's history and checks the
assertion against the current credential and its signing key. The app then
shows the no-home warning before creating an admission session or trusting the
copy. On confirmation, the SDK rechecks the snapshot and uses the passkey's own
PRF slot to sign this device's request into the history (`approveOwnRequest`).
It stages the admission in memory, then publishes the new entry and the request
to the shared folder with write-if-absent semantics
([0.6 admission §3.7][admission]). The session observes the folder for changes.
These steps make no LUFF library service request.

**History order and forks.** Signed sequence numbers and previous-body digests
order each branch. File coordination and the local journal serialize writes to
the local replica. Across devices, iCloud can produce conflicting file versions.
The carrier refuses unresolved authority file versions and leaves them for
resolution. A new device accepts only a history the core verifies. A device
that already accepted a history can detect rollback with its persisted state.
Under [§8.6][spec], operations that depend on an unresolved fork are refused.
Resolution requires a valid signed `resolve`; iCloud's selected copy and file
dates confer no authority.

**Key management.** The session can add and replace full owner keys without
a home through the same control transition and slot proof. Replacement proves
access through the new key before retiring the old one. The guidance for a
separate recover-only unit still applies.

**Apple app settings.** For Tawny, Sepia, and Fawn, register the shared iCloud
container on each App ID and regenerate profiles. Add `CloudDocuments` to
`com.apple.developer.icloud-services` and add `iCloud.org.luff.library` to
`com.apple.developer.ubiquity-container-identifiers` and
`com.apple.developer.icloud-container-identifiers`. Set
`sharedRecords: LibraryFlowSettings.appleLibraryRecords` in each app's library
flow settings. Keep private records configured for hosted libraries and the
shared passkey relying party and device Keychain group. [Apple signing setup][apple]

[spec]: ../spec/colophon-0.5.md
[admission]: colophon-0.6-admission.md#37-promotion
[apple]: https://developer.apple.com/documentation/xcode/configuring-icloud-services
