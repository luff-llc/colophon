package com.luff.colophon.session

import com.luff.colophon.AccountMember
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.Controller
import com.luff.colophon.ControllerRole
import com.luff.colophon.ControllerSpec
import com.luff.colophon.SignForm
import com.luff.colophon.accountControllerJson
import com.luff.colophon.accountNewKeyStatement
import java.io.File
import java.util.Base64
import kotlin.coroutines.cancellation.CancellationException

// This app's own key as a key of the library, and replacing a passkey or security key: the twins of Swift's
// `DeviceLibraryFlow+Keys.swift`. The public calls are `DeviceLibraryFlow`'s; each runs there as one step.

/** A key that changes the library's keys and opens the library alone (its own slot). */
private fun Controller.isUsableOwner(): Boolean =
    ControllerRole.CONTROL in roles && hasSlot && !provisional && !suspended

internal fun usableOwner(st: SessionState, id: String?): Controller? =
    id?.let { st.libraryKeys.firstOrNull { c -> c.id == it && c.isUsableOwner() } }

/** Whether this app holds the library's passkey and it is still one of its keys. */
internal fun DeviceLibraryFlow.holdsPasskey(st: SessionState): Boolean =
    descriptorFile.isFile && usableOwner(st, app.notes.read()?.passkey) != null

@JvmSynthetic
internal fun DeviceLibraryFlow.heldPasskey(st: SessionState): AsyncKeyProvider? =
    if (holdsPasskey(st)) passkeys.restore(descriptorFile.readBytes()) else null

/**
 * Which key signs owner steps in [session]: this app's own once it is a key of the library with its own slot (no prompt),
 * else the passkey it holds. Read from the verified history each time, so a relaunch chooses the same.
 */
internal suspend fun DeviceLibraryFlow.chooseSigner(session: ColophonSession) {
    val st = session.state.value
    val signer = if (usableOwner(st, deviceOwnerId) != null) deviceOwner else heldPasskey(st) ?: return
    session.worker.useLibraryOwner(signer)
}

/**
 * Another app or device replaced the library's passkey: this app takes the one the verified history names now, so its
 * owner steps and the apps it answers don't ask for a passkey that is gone.
 */
internal fun DeviceLibraryFlow.followPasskey(session: ColophonSession) {
    val st = session.state.value
    val note = app.notes.read() ?: return
    if (!st.phase.usable || note.passkey == null || note.account != st.libraryId || st.libraryKeys.any { it.id == note.passkey }) return
    val current = st.libraryKeys.filter { it.form == SignForm.WEBAUTHN && it.key.rp == settings.relyingParty && it.isUsableOwner() }
        .maxByOrNull { it.addedSeq } ?: return
    val descriptor = OwnerPasskey.of(current.key)?.registrationDescriptor() ?: return
    if (descriptorFile.isFile) storeDescriptor(descriptor)
    app.notes.write(note.copy(passkey = current.id))
}

// MARK: Make This Device a Key

/** How this app's own key can become a key of the library; null when it is one, or when its change waits. */
internal fun DeviceLibraryFlow.becomeKey(st: SessionState): BecomeKey? {
    val own = deviceOwnerId ?: return null
    if (!st.phase.usable || usableOwner(st, own) != null) return null
    if (st.notices.waiting.any { change -> change.addsKeys.any { it.id == own } }) return null
    if (holdsPasskey(st)) return BecomeKey.WithPasskey
    val others = st.libraryKeys.filter {
        it.id != own && it.form != SignForm.WEBAUTHN && ControllerRole.CONTROL in it.roles && !it.provisional && !it.suspended
    }
    val now = settings.now()
    others.firstOrNull { isComputerKey(it, st, now) }?.let { return BecomeKey.AtComputer(computerName(holderDevice(it, st, now)?.label ?: "")) }
    val name = others.firstOrNull()?.let { computerName(holderDevice(it, st, now)?.label ?: "") } ?: UNNAMED_COMPUTER
    return BecomeKey.NotYet(if (name == UNNAMED_COMPUTER) "your other device" else name)
}

internal suspend fun DeviceLibraryFlow.becomeKeyNow() {
    val session = openSession()
    when (val way = becomeKey(session.state.value)) {
        null -> {}
        BecomeKey.WithPasskey -> addOwnKey(session)
        is BecomeKey.AtComputer ->
            _keyApproval.value = LibraryKeyApproval(way.computer, "colophon keys add ${keyRequestLine(session)}")
        is BecomeKey.NotYet -> _notice.value = LibraryFlowNotice.KeyFromDeviceNotYet(way.device)
    }
}

/** The passkey agrees to this app's own key; the key makes its own way in, and signs from then on. */
internal suspend fun DeviceLibraryFlow.addOwnKey(session: ColophonSession) {
    if (anotherKeyWaits(session, LibraryKey.Kind.THIS_DEVICE)) return
    val own = KeyCustody.keyId(deviceOwner)
    val passkey = heldPasskey(session.state.value) ?: throw SessionError.OwnerRequired()
    session.worker.useLibraryOwner(passkey)
    val label = ownKeyLabel(session, own)
    val added = try {
        addKey(session, deviceOwner, label, LibraryKey.Kind.THIS_DEVICE, pending = null) {
            session.appointHomes(listOf(), AdditionalController(deviceOwner, label, ColophonDevice.OWNER_ROLES, holder = session.memberId))
        }
    } catch (e: Exception) {
        // Nothing was signed (the prompt was closed, say): no key is waiting.
        if (!isSigned(session, own)) waitingKeyFile.delete()
        stillOpen(session)
        throw e
    }
    if (added) becameKey(session)
}

/** A key prompt that failed or was closed ends the step, not the open library: read its state again. */
private suspend fun stillOpen(session: ColophonSession) {
    try { session.refresh() } catch (e: CancellationException) { throw e } catch (_: Exception) {}
}

/** Signs with this app's own key from now on, and says so. */
private suspend fun DeviceLibraryFlow.becameKey(session: ColophonSession) {
    _keyApproval.value = null
    chooseSigner(session)
    if (_notice.value == null) _notice.value = LibraryFlowNotice.BecameKey
}

/**
 * The line a computer with the library's key takes (`colophon keys add <line>`): this app's own key, asking to change
 * keys, let devices in and recover, with its proof. The key names this app's member as its holder, so Devices shows which
 * device holds it, and removing the device removes the key.
 */
internal suspend fun DeviceLibraryFlow.keyRequestLine(session: ColophonSession): String {
    val account = session.libraryId ?: throw SessionError.NotReady()
    val label = ownKeyLabel(session, KeyCustody.keyId(deviceOwner))
    val controller = accountControllerJson(ControllerSpec(deviceOwner.keyDescriptor(), label, ColophonDevice.OWNER_ROLES,
        verification = false, holder = session.memberId, audiences = listOf()))
    // The change of law carries this proof: `keys add` refuses a request without it, and any proof by another key.
    val proof = deviceOwner.sign(accountNewKeyStatement(account, controller))
    return P256.base64url(Json.write(mapOf("keyRequest" to 1, "account" to account, "controller" to Json.parse(controller),
        "proof" to Base64.getEncoder().encodeToString(proof))).toByteArray())
}

internal suspend fun DeviceLibraryFlow.checkKeysNow() {
    val session = openSession()
    val own = deviceOwnerId ?: return
    val was = usableOwner(session.state.value, own) != null
    val synced = session.homes.isEmpty() || session.syncNow()
    val st = session.state.value
    val waiting = st.notices.waiting.firstNotNullOfOrNull { change -> change.addsKeys.firstOrNull { it.id == own }?.to(change.dueMs) }
    when {
        usableOwner(st, own) != null -> {
            if (waitingKey()?.id == own) waitingKeyFile.delete()
            if (was && _keyApproval.value == null) chooseSigner(session) else becameKey(session)
        }
        waiting != null -> _notice.value = LibraryFlowNotice.KeyWaiting(waiting.first.label, waiting.second)
        !synced -> _notice.value = LibraryFlowNotice.HomeNotAnswering
        // The person pressed Check Now: say that the computer hasn't added it yet.
        _keyApproval.value != null -> _notice.value = LibraryFlowNotice.KeyNotAddedYet
    }
    refreshDates(session)
}

/** The name this app's key has in the library, or gets: this app's own name there ("Tawny on Pixel 9"). */
private fun DeviceLibraryFlow.ownKeyLabel(session: ColophonSession, own: String): String {
    val st = session.state.value
    return st.libraryKeys.firstOrNull { it.id == own }?.label
        ?: st.notices.waiting.firstNotNullOfOrNull { change -> change.addsKeys.firstOrNull { it.id == own }?.label }
        ?: st.members.firstOrNull { it.id == st.memberId }?.label ?: app.memberLabel
}

// MARK: One key at a time

/** Where a key's registration is kept until the key is in: one per kind, so no second one is ever made beside it. */
internal fun DeviceLibraryFlow.pendingRegistration(kind: LibraryKey.Kind, account: String): File =
    File(app.privateDirectory, if (kind == LibraryKey.Kind.SECURITY_KEY) "library-securitykey-$account.pending" else "library-passkey-$account.pending")

/** Whether a change adding key [id] was signed: it waits, or the key is in the library. */
private fun isSigned(session: ColophonSession, id: String): Boolean = session.state.value.let { st ->
    st.libraryKeys.any { it.id == id } || st.notices.waiting.any { change -> change.addsKeys.any { it.id == id } }
}

/** Whether a key of another kind was signed for and is not finished: it comes first, or its step would be forgotten. Says so. */
internal fun DeviceLibraryFlow.anotherKeyWaits(session: ColophonSession, kind: LibraryKey.Kind): Boolean {
    val held = waitingKey()?.takeIf { it.kind != kind } ?: return false
    if (!isSigned(session, held.id) || usableOwner(session.state.value, held.id) != null) return false
    _notice.value = LibraryFlowNotice.KeyPending
    return true
}

// MARK: Replace a key

internal suspend fun DeviceLibraryFlow.replaceKeyNow(id: String) {
    val session = openSession()
    val note = app.notes.read() ?: throw SessionError.DestinationChanged()
    val account = session.libraryId ?: throw SessionError.NotReady()
    val old = session.libraryKeys.firstOrNull { it.id == id && !it.provisional } ?: throw SessionError.InvalidCommand()
    val rp = old.key.rp
    if (old.form != SignForm.WEBAUTHN || rp == null) { _notice.value = LibraryFlowNotice.NotAvailableYet; return }
    if (note.home == null) { _notice.value = LibraryFlowNotice.NeedsHomeFirst; return }
    session.notices.waiting.firstOrNull { id in it.dropsKeys }?.let {
        _notice.value = LibraryFlowNotice.KeyRemovalWaiting(old.label, it.dueMs); return
    }
    val kind = if (rp == settings.relyingParty) LibraryKey.Kind.PASSKEY else LibraryKey.Kind.SECURITY_KEY
    if (anotherKeyWaits(session, kind)) return
    val pending = pendingRegistration(kind, account)
    val held = waitingKey()?.takeIf { it.kind == kind }
    // A key already signed for as another key's replacement, or as a key of its own, is finished as that first.
    if (held != null && held.replacing != id && isSigned(session, held.id) && usableOwner(session.state.value, held.id) == null) {
        _notice.value = LibraryFlowNotice.KeyPending; return
    }
    if (pending.isFile) {
        val kept = KeyCustody.keyId(passkeys.restoreAny(pending.readBytes()))
        // A registration left behind by a key that is already in is no new key, unless it is this replacement's own.
        if (session.libraryKeys.any { it.id == kept } && !(held?.id == kept && held.replacing == id)) pending.delete()
    }
    // What the library would refuse is refused before a key is made. (The last key can't be tried before the new one is in.)
    if (session.libraryOwnerSlots.any { id !in it }) session.previewAct("key.remove", Json.write(mapOf("key" to id)))
    val name = held?.name ?: if (kind == LibraryKey.Kind.PASSKEY) passkeyName() else old.label
    val descriptor = try {
        registeredOnce(pending) {
            if (kind == LibraryKey.Kind.PASSKEY) passkeys.register(account, name).descriptor
            else passkeys.registerSecurityKey(account, name, rp).descriptor
        }
    } catch (_: UnsupportedOperationException) { _notice.value = LibraryFlowNotice.NotAvailableYet; return }
    val key = if (kind == LibraryKey.Kind.PASSKEY) passkeys.restore(descriptor) else passkeys.restoreAny(descriptor)
    val newId = KeyCustody.keyId(key)
    if (newId == id) throw SessionError.InvalidCommand()
    storeWaitingKey(DeviceLibraryFlow.WaitingKey(newId, name, kind, replacing = id))
    val outcome = try { session.appointHomes(listOf(), AdditionalController(key, name, ColophonDevice.OWNER_ROLES)) }
        catch (e: Exception) { stillOpen(session); throw e }
    if (outcome !is HomesAppointment.Done) {
        _notice.value = LibraryFlowNotice.KeyWaiting(name, session.notices.waiting.addingAt(newId))
        refreshDates(session)
        return
    }
    // The new key opens the library alone from here. It takes the old one's place in this app before the old one goes.
    if (kind == LibraryKey.Kind.PASSKEY && (note.passkey == null || note.passkey == id)) {
        storeDescriptor(descriptor)
        app.notes.write(note.copy(passkey = newId))
    }
    chooseSigner(session)
    try {
        if (!orProposed(session) { session.removeLibraryKey(id, listOf(key) + ownerKeys(session, setOf(id, newId))) }) return
    } catch (e: CancellationException) { throw e } catch (_: Exception) {
        stillOpen(session)
        _notice.value = LibraryFlowNotice.ReplacementUnfinished
        refreshDates(session)
        return
    }
    pending.delete()
    waitingKeyFile.delete()
    val synced = session.syncNow()
    if (session.libraryKeys.any { it.id == id })
        _notice.value = LibraryFlowNotice.KeyRemovalWaiting(old.label, session.notices.waiting.firstOrNull { id in it.dropsKeys }?.dueMs)
    else if (!synced) _notice.value = LibraryFlowNotice.NotSyncing
    refreshDates(session)
}

// MARK: Whose key it is

internal const val UNNAMED_COMPUTER = "the computer that made your library"

/**
 * A computer by its own name: "MacBook", never a tool's "MacBook's device". A label that is only a tool's default names no
 * computer, so it is [UNNAMED_COMPUTER].
 */
internal fun computerName(label: String): String {
    var name = label.trim()
    listOf("’s device", "'s device", "’s computer", "'s computer", "’s", "'s").firstOrNull { name.endsWith(it, ignoreCase = true) }
        ?.let { name = name.dropLast(it.length).trim() }
    val generic = setOf("", "owner", "device", "key", "library key", "colophon", "computer", "this computer")
    return if (name.lowercase() in generic) UNNAMED_COMPUTER else name
}

/**
 * The device of the library that holds [key]: the one the key names as its holder, else the one whose name the key carries
 * (or whose name is the key's with "'s device", as `colophon create` names its own), else the library's one other device.
 */
internal fun holderDevice(key: Controller, st: SessionState, nowMs: Long): AccountMember? {
    val devices = st.members.filter { m ->
        m.kind == AccountMemberKind.DEVICE && m.id != st.memberId && m.revokedAt == null && !m.provisional &&
            m.grant?.import != true && (m.expiresMs?.let { it >= nowMs } ?: true)
    }
    val label = key.label.trim()
    return devices.firstOrNull { it.id == key.holder }
        ?: devices.firstOrNull { it.label.trim() == label }
        ?: devices.firstOrNull { it.label.trim() in toolDeviceLabels(label) }
        ?: devices.singleOrNull()
}

private fun toolDeviceLabels(keyLabel: String) = listOf("$keyLabel's device", "$keyLabel’s device")

/**
 * Whether [key] is a computer's (the `colophon` tool's), where a person runs a command, rather than another device with
 * the app. Only from what the tool writes: it names the device it makes "<key's label>'s device", and its key names no
 * holder and keeps its default label ("Owner").
 */
internal fun isComputerKey(key: Controller, st: SessionState, nowMs: Long): Boolean {
    val label = key.label.trim()
    val device = holderDevice(key, st, nowMs)?.label?.trim() ?: return key.holder == null && label.equals("owner", ignoreCase = true)
    return toolDeviceLabels(label).any { it.equals(device, ignoreCase = true) } ||
        device.endsWith("'s device", ignoreCase = true) || device.endsWith("’s device", ignoreCase = true)
}
