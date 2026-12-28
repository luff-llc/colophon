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
import java.security.SecureRandom
import java.util.Base64
import kotlin.coroutines.cancellation.CancellationException

// This app's own key as a key of the library, and replacing a passkey or security key: the twins of Swift's
// `DeviceLibraryFlow+Keys.swift`. The public calls are `DeviceLibraryFlow`'s; each runs there as one step.

/** Whether key [id] is in force, changes the library's keys and opens the library alone. */
internal fun SessionState.opensAlone(id: String?): Boolean = id != null && setOf(id) in libraryOwnerSlots &&
    libraryKeys.any { it.id == id && ControllerRole.CONTROL in it.roles && !it.provisional && !it.suspended }

/** A device's or a computer's own key of the library: it reads, so it can hand the library's keys on to a new device. A passkey can't. */
internal fun Controller.handsOnKeys(): Boolean = form != SignForm.WEBAUTHN && ControllerRole.CONTROL in roles && !provisional && !suspended

/** Whether no key but [id] can change the library's keys: it can't be removed. */
internal fun SessionState.isLastOwner(id: String): Boolean = libraryOwnerSlots.none { id !in it }

/** Whether a change adding key [id] was signed: it waits, or the key is in the library. */
internal fun ColophonSession.hasSigned(id: String): Boolean =
    libraryKeys.any { it.id == id } || notices.addsKey(id)

/** When this change can take effect; null while no home recorded it and its earliest time has passed. */
internal fun WaitingChange.knownEnd(nowMs: Long): Long? = dueMs.takeIf { recorded || it > nowMs }

// MARK: The passkey this app holds

/** Whether this app holds the library's passkey and it is still one of its keys. Keys not read yet take nothing away. */
private fun DeviceLibraryFlow.holdsPasskey(st: SessionState): Boolean {
    val id = app.notes.read()?.passkey ?: return false
    return descriptorFile.isFile && (st.libraryKeys.isEmpty() || st.opensAlone(id))
}

internal fun DeviceLibraryFlow.canChangeKeys(st: SessionState): Boolean = st.opensAlone(deviceOwnerId) || holdsPasskey(st)

/** Whether the passkey this app noted is no key of the library any more. */
internal fun DeviceLibraryFlow.passkeyIsGone(st: SessionState): Boolean {
    if (!st.phase.usable || st.libraryKeys.isEmpty()) return false
    val note = runCatching { app.notes.read() }.getOrNull() ?: return false
    return note.passkey != null && note.account == st.libraryId && st.libraryKeys.none { it.id == note.passkey } && sitePasskeys(st).isNotEmpty()
}

/** The library's passkeys of this app's site that open it alone, the newest first. */
private fun DeviceLibraryFlow.sitePasskeys(st: SessionState): List<Controller> =
    st.libraryKeys.filter { it.form == SignForm.WEBAUTHN && it.key.rp == settings.relyingParty && st.opensAlone(it.id) }.sortedByDescending { it.addedSeq }

/**
 * Another app or device replaced the library's passkey: this app takes the one the verified history names now, so its
 * owner steps and the apps it answers don't ask for a passkey that is gone. Of several it notes the newest, and the next
 * step that needs one offers them all, since only the person's answer tells which one is on this device.
 */
internal suspend fun DeviceLibraryFlow.followPasskey(session: ColophonSession) {
    val st = session.state.value
    if (passkeyIsGone(st)) {
        val note = app.notes.read() ?: return
        val offered = sitePasskeys(st)
        val current = offered.firstOrNull() ?: return
        val descriptor = OwnerPasskey.of(current.key)?.registrationDescriptor() ?: return
        if (descriptorFile.isFile) {
            storeDescriptor(descriptor)
            if (offered.size > 1) store(unsurePasskeyFile, current.id.toByteArray())
        }
        app.notes.write(note.copy(passkey = current.id))
    } else if (!passkeyIsUnsure()) return
    if (descriptorFile.isFile) signWithPasskey(session)
    chooseSigner(session)
}

private fun DeviceLibraryFlow.passkeyIsUnsure(): Boolean =
    unsurePasskeyFile.isFile && runCatching { unsurePasskeyFile.readText() == app.notes.read()?.passkey }.getOrDefault(false)

/** Signs owner steps with the passkey this app noted, or, while it may be on another device, with the one the person picks. */
internal suspend fun DeviceLibraryFlow.signWithPasskey(session: ColophonSession, key: AsyncKeyProvider = passkeys.restore(descriptorFile.readBytes())) {
    session.worker.useLibraryOwner(key)
    if (passkeyIsUnsure()) session.worker.chooseLibraryOwner { pickedPasskey(session) }
}

/** One prompt with every passkey of the site that is a key of the library. The one the person picks is noted from now on. */
private suspend fun DeviceLibraryFlow.pickedPasskey(session: ColophonSession): AsyncKeyProvider {
    val offered = sitePasskeys(session.state.value).mapNotNull { c -> OwnerPasskey.of(c.key)?.let { c.id to it } }
    if (offered.isEmpty()) throw SessionError.OwnerRequired()
    val (id, passkey) = offered.singleOrNull() ?: run {
        val challenge = P256.base64url(ByteArray(32).also(SecureRandom()::nextBytes))
        val picked = passkeys.authenticator().getAmong(challenge, offered.mapNotNull { it.second.view.credential }).credential
        offered.firstOrNull { it.second.view.credential.contentEquals(picked) } ?: throw SessionError.OwnerRequired()
    }
    val descriptor = passkey.registrationDescriptor()
    storeDescriptor(descriptor)
    app.notes.read()?.takeIf { it.account == session.libraryId }?.let { app.notes.write(it.copy(passkey = id)) }
    signingKeyId = id
    return passkeys.restore(descriptor)
}

/** Why this device can't let another in: its own key still waits, or it has none. Null when it can. */
internal fun DeviceLibraryFlow.whyCannotLetIn(st: SessionState): LibraryFlowNotice? {
    if (canChangeKeys(st)) return null
    val change = st.notices.waiting.firstOrNull { change -> change.addsKeys.any { it.id == deviceOwnerId } } ?: return LibraryFlowNotice.CannotLetIn
    return LibraryFlowNotice.WaitsForKeyChange(change.knownEnd(settings.now()))
}

// MARK: Make This Device a Key

/** How this app's own key can become a key of the library; null when it is one, or when its change waits. */
internal fun DeviceLibraryFlow.becomeKey(st: SessionState): BecomeKey? {
    val own = deviceOwnerId ?: return null
    if (!st.phase.usable || st.libraryKeys.isEmpty() || st.opensAlone(own)) return null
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
    ownKeyAsked = true
    when (val way = becomeKey(session.state.value)) {
        null -> {}
        BecomeKey.WithPasskey -> addOwnKey(session)
        is BecomeKey.AtComputer ->
            approvalAsked.value = LibraryKeyApproval(way.computer, "colophon keys add ${keyRequestLine(session)}")
        is BecomeKey.NotYet -> say(LibraryFlowNotice.KeyFromDeviceNotYet(way.device))
    }
}

/** The passkey agrees to this app's own key, which then opens the library by itself and signs until the library is opened again. */
private suspend fun DeviceLibraryFlow.addOwnKey(session: ColophonSession) {
    // Where changes wait, a passkey can't finish one: a home takes its signature only for reading the history.
    delayEnd(session)?.let { return say(LibraryFlowNotice.ChangeNeedsProposal(it)) }
    val own = KeyCustody.keyId(deviceOwner)
    if (!holdsPasskey(session.state.value)) throw SessionError.OwnerRequired()
    if (heldBack(session.state.value, own)) throw SessionError.OwnerRequired()
    signWithPasskey(session)
    val label = ownKeyLabel(session, own)
    val outcome = try {
        session.appointHomes(listOf(), AdditionalController(deviceOwner, label, ColophonDevice.OWNER_ROLES, holder = session.memberId))
    } catch (e: Exception) { stillOpen(session); throw e }
    if (outcome is HomesAppointment.Done) {
        if (session.homes.isNotEmpty() && !session.syncWhole()) say(LibraryFlowNotice.NotSyncing)
        becameKey(session)
    } else say(LibraryFlowNotice.KeyWaiting(label, session.notices.waiting.firstOrNull { change -> change.addsKeys.any { it.id == own } }?.knownEnd(settings.now())))
    refreshDates(session)
}

/**
 * Whether ending someone's access makes this app's own key a key of the library first: the person is told so before they
 * say yes ([LibraryDevice.makesThisDeviceAKey], [LibraryAccess.makesThisDeviceAKey]). Ending access first takes in what every
 * home holds, and a home takes a passkey's signature only for reading the history. Not where the library's changes wait: there a
 * passkey can't finish one, and nothing is started.
 */
internal fun DeviceLibraryFlow.becomesKeyToEndAccess(st: SessionState): Boolean {
    val own = deviceOwnerId ?: return false
    return !changesWait && st.homes.isNotEmpty() && !st.opensAlone(own) && holdsPasskey(st) && !heldBack(st, own) &&
        st.notices.waiting.none { change -> change.addsKeys.any { it.id == own } }
}

/** Whether [own] is a key of the library that may not change it: a key that was put aside, or given less, stays so. */
private fun heldBack(st: SessionState, own: String): Boolean =
    st.libraryKeys.any { it.id == own && !it.provisional && (it.suspended || ControllerRole.CONTROL !in it.roles) }

/** Whether a step made this app's own key a key of the library, however the step went on and as often as it runs. */
internal class OwnKeyStep { var became = false }

/** Whose access is being ended in library [account] while this app's own key becomes a key of it: kept on the device from before the prompt. */
internal class EndingAccess(val account: String, val member: String, val name: String) {
    fun write(file: File) = AtomicFile.write(file, Json.write(mapOf("account" to account, "member" to member, "name" to name)).toByteArray())
    companion object {
        /** What [file] says of library [account]. One about another library, or that can't be read, says nothing and goes. */
        fun read(file: File, account: String?): EndingAccess? {
            if (!file.isFile) return null
            val o = runCatching { Json.obj(file.readText()) }.getOrNull()
            val kept = o?.let { EndingAccess(it.string("account") ?: return@let null, it.string("member") ?: return@let null, it.string("name") ?: return@let null) }
            return kept?.takeIf { it.account == account } ?: null.also { file.delete() }
        }
    }
}

/**
 * Says what a step did that ended with the app ([DeviceLibraryFlow.cutShort]): this app's own key is a key of the library, and
 * whether the other one is still in. When a whole sync shows no such key, there is nothing to say.
 */
internal fun DeviceLibraryFlow.tellCutShort(session: ColophonSession) {
    val step = cutShort ?: return
    val st = session.state.value
    if (st.opensAlone(deviceOwnerId)) {
        val other = notice.value.takeIf { it != LibraryFlowNotice.BecameKey }
        val still = st.members.any { it.id == step.member && it.revokedAt == null }
        say(if (other == null && !still) LibraryFlowNotice.BecameKey
            else LibraryFlowNotice.BecameKeyAnd(other ?: LibraryFlowNotice.CouldNotFinish, step.name.takeIf { still }))
    } else if (st.lastSyncedMs == null) return
    cutShort = null
    endingAccessFile.delete()
}

/**
 * Whether this app can end someone's access now. Where the passkey signs, this app's own key takes over, and becomes a key of
 * the library for it if it isn't one ([becomesKeyToEndAccess]), with the passkey's yes: only once every home answered, so that
 * nobody is asked for a change that can't go on, and only when the person was [told]. When that can't be done now, the notice
 * says why. [ending]: kept on the device until the step is over.
 */
internal suspend fun DeviceLibraryFlow.canEndAccess(session: ColophonSession, ending: EndingAccess, told: Boolean, step: OwnKeyStep): Boolean {
    val own = deviceOwnerId ?: return true
    if (session.homes.isEmpty() || signingKeyId == own) return true
    if (!session.state.value.opensAlone(own)) {
        if (!holdsPasskey(session.state.value)) return true
        if (!session.syncWhole()) { say(whyNotWhole(session.state.value)); return false }
        session.state.value.notices.waiting.firstOrNull { change -> change.addsKeys.any { it.id == own } }?.let {
            say(LibraryFlowNotice.WaitsForKeyChange(it.knownEnd(settings.now())))
            return false
        }
        if (!session.state.value.opensAlone(own)) {
            val waits = delayEnd(session)
            changesWait = waits != null
            if (waits != null) { say(LibraryFlowNotice.ChangeNeedsProposal(waits)); return false }
            if (!told && !heldBack(session.state.value, own)) throw SessionError.StaleRevision()
            ending.write(endingAccessFile)
            ownKeyAsked = true
            try { addOwnKey(session) } finally { step.became = session.state.value.opensAlone(own) }
            if (!step.became) return false
            // Said with what the rest has to say, which syncs again itself.
            say(null)
        }
    }
    ownKeySigns = true
    chooseSigner(session)
    return true
}

/** Why a sync the person waited for wasn't whole. */
private fun whyNotWhole(st: SessionState): LibraryFlowNotice = when (val status = st.syncStatus) {
    is LibrarySyncStatus.Refused -> LibraryFlowNotice.HomeRefusedChanges(status.refusal)
    is LibrarySyncStatus.HomeBusy -> LibraryFlowNotice.HomeBusy
    is LibrarySyncStatus.NotAccepted, is LibrarySyncStatus.UpdateNeeded, is LibrarySyncStatus.Unfinished -> LibraryFlowNotice.CouldNotFinish
    else -> LibraryFlowNotice.HomeNotAnswering
}

/** A key prompt that failed or was closed ends the step, not the open library: read its state again. */
private suspend fun stillOpen(session: ColophonSession) {
    try { session.refresh() } catch (e: CancellationException) { throw e } catch (_: Exception) {}
}

/** Says that this app's own key is a key of the library, and signs with it from now on where the person asked for that here. */
internal suspend fun DeviceLibraryFlow.becameKey(session: ColophonSession) {
    approvalAsked.value = null
    if (ownKeyAsked) ownKeySigns = true
    chooseSigner(session)
    if (notice.value == null) say(LibraryFlowNotice.BecameKey)
}

/**
 * The line a computer with the library's key takes (`colophon keys add <line>`): this app's own key, asking to change
 * keys, let devices in and recover, with its proof. The key names this app's member as its holder, so Devices shows which
 * device holds it, and removing the device removes the key.
 */
private suspend fun DeviceLibraryFlow.keyRequestLine(session: ColophonSession): String {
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
    // A home that refuses this device's own changes still showed the library's keys. One that stopped half way may not have.
    val read = session.homes.isEmpty() || session.syncNow() && session.state.value.syncStatus.let { it is LibrarySyncStatus.Synced || it is LibrarySyncStatus.Refused }
    val st = session.state.value
    val waiting = st.notices.waiting.firstOrNull { change -> change.addsKeys.any { it.id == own } }
    when {
        st.opensAlone(own) -> {
            ownKeyAsked = true
            ownKeySigns = true
            if (ownKeyIsKey == false) becameKey(session) else { approvalAsked.value = null; chooseSigner(session) }
        }
        waiting != null -> say(LibraryFlowNotice.KeyWaiting(waiting.addsKeys.first { it.id == own }.label, waiting.knownEnd(settings.now())))
        !read -> say(LibraryFlowNotice.HomeNotAnswering)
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

// MARK: Replace a key

internal suspend fun DeviceLibraryFlow.replaceKeyNow(id: String) {
    val session = openSession()
    val note = app.notes.read() ?: throw SessionError.DestinationChanged()
    val account = session.libraryId ?: throw SessionError.NotReady()
    val old = session.libraryKeys.firstOrNull { it.id == id && !it.provisional } ?: throw SessionError.InvalidCommand()
    val rp = old.key.rp
    if (old.form != SignForm.WEBAUTHN || rp == null) return say(LibraryFlowNotice.NotAvailableYet)
    if (note.home == null) return say(LibraryFlowNotice.NeedsHomeFirst)
    val kind = if (rp == settings.relyingParty) LibraryKey.Kind.PASSKEY else LibraryKey.Kind.SECURITY_KEY
    if (addsAnother(session, kind)) return say(LibraryFlowNotice.KeyPending)
    val held = waitingKey()?.takeIf { it.kind == kind }
    // A key already signed for as a key of its own, or as another key's replacement, is finished as that first.
    if (held != null && held.replacing != id && session.hasSigned(held.id) && !session.state.value.opensAlone(held.id))
        return say(LibraryFlowNotice.KeyPending)
    // What the library's rules hold back or refuse is said before a key is made.
    val goesOn = held?.replacing == id && session.hasSigned(held.id)
    if (!goesOn) delayEnd(session)?.let { return say(LibraryFlowNotice.ChangeNeedsProposal(it)) }
    if (session.libraryOwnerSlots.any { id !in it }) session.previewAct("key.remove", Json.write(mapOf("key" to id)))
    val pending = File(app.privateDirectory, if (kind == LibraryKey.Kind.SECURITY_KEY) "library-securitykey-$account.pending" else "library-passkey-$account.pending")
    fun restored(descriptor: ByteArray) = if (kind == LibraryKey.Kind.PASSKEY) passkeys.restore(descriptor) else passkeys.restoreAny(descriptor)
    if (pending.isFile) {
        val kept = KeyCustody.keyId(restored(pending.readBytes()))
        // A registration left behind by a key that is already in is no new key, unless it is this replacement's own.
        if (session.libraryKeys.any { it.id == kept } && !(held?.id == kept && held.replacing == id)) pending.delete()
    }
    val name = held?.takeIf { it.replacing == id }?.name ?: if (kind == LibraryKey.Kind.PASSKEY) passkeyName() else old.label
    val descriptor = try {
        registeredOnce(pending) {
            if (kind == LibraryKey.Kind.PASSKEY) passkeys.register(account, name).descriptor
            else passkeys.registerSecurityKey(account, name, rp).descriptor
        }
    } catch (_: UnsupportedOperationException) { return say(LibraryFlowNotice.NotAvailableYet) }
    val key = restored(descriptor)
    val newId = KeyCustody.keyId(key)
    if (newId == id) throw SessionError.InvalidCommand()
    storeWaitingKey(DeviceLibraryFlow.WaitingKey(newId, name, kind, replacing = id))
    val outcome = try { session.appointHomes(listOf(), AdditionalController(key, name, ColophonDevice.OWNER_ROLES)) }
        catch (e: Exception) {
            stillOpen(session)
            // Nothing was signed: no key is being added. Its registration is kept for the next try.
            if (!session.hasSigned(newId)) waitingKeyFile.delete()
            throw e
        }
    if (outcome !is HomesAppointment.Done) {
        say(LibraryFlowNotice.KeyWaiting(name, session.notices.waiting.firstOrNull { change -> change.addsKeys.any { it.id == newId } }?.knownEnd(settings.now())))
        return refreshDates(session)
    }
    try {
        // The old key goes only once the new one opens the library alone.
        if (!session.state.value.opensAlone(newId)) throw SessionError.NotReady()
        // It takes the old one's place in this app first. The old one can't sign its own removal.
        // Read again: the step before may have noted another passkey as the one this device has.
        val noted = app.notes.read() ?: note
        if (kind == LibraryKey.Kind.PASSKEY && (noted.passkey == null || noted.passkey == id)) {
            storeDescriptor(descriptor)
            app.notes.write(noted.copy(passkey = newId))
        }
        if (signingKeyId == id) session.worker.useLibraryOwner(key)
        chooseSigner(session)
        session.removeLibraryKey(id, listOf(key) + ownerKeys(session, setOf(id, newId)))
    } catch (e: CancellationException) { throw e } catch (e: Exception) {
        stillOpen(session)
        say(LibraryFlowNotice.ReplacementUnfinished)
        refreshDates(session)
        // The person is asked about the old key's removal ([DeviceLibraryFlow.leavingBehind]); going ahead goes on from here.
        if (e is SessionError.LeavesBehind) throw e
        return
    }
    val synced = session.syncWhole()
    if (session.libraryKeys.any { it.id == id }) say(LibraryFlowNotice.ReplacementUnfinished)
    else {
        pending.delete()
        waitingKeyFile.delete()
        if (!synced) say(LibraryFlowNotice.NotSyncing)
    }
    refreshDates(session)
}

// MARK: Whose key it is

private const val UNNAMED_COMPUTER = "the computer that made your library"

/**
 * A computer by its own name: "MacBook", never a tool's "MacBook's device". A label that is only a tool's default names no
 * computer, so it is [UNNAMED_COMPUTER].
 */
private fun computerName(label: String): String {
    var name = label.trim()
    listOf("’s device", "'s device", "’s computer", "'s computer", "’s", "'s").firstOrNull { name.endsWith(it, ignoreCase = true) }
        ?.let { name = name.dropLast(it.length).trim() }
    val generic = setOf("", "owner", "device", "key", "library key", "colophon", "computer", "this computer")
    return if (name.lowercase() in generic) UNNAMED_COMPUTER else name
}

/**
 * The device of the library that holds [key]: the one the key names as its holder, else the one whose name the key carries
 * (or whose name is the key's with "'s device", as `colophon create` names its own), else the library's one other device.
 * The key a library was made with is its first device's, and nobody else's once that one was removed.
 */
private fun holderDevice(key: Controller, st: SessionState, nowMs: Long): AccountMember? {
    val maker = makerOf(key, st)
    val devices = st.members.filter { m ->
        m.kind == AccountMemberKind.DEVICE && m.id != st.memberId && m.revokedAt == null && !m.provisional &&
            m.grant?.import != true && (m.expiresMs?.let { it >= nowMs } ?: true)
    }
    val label = key.label.trim()
    // An app's or agent's key is no device's.
    if (maker != null && (maker.revokedAt != null || maker.kind != AccountMemberKind.DEVICE)) return null
    return devices.firstOrNull { it.id == (key.holder ?: maker?.id) }
        ?: devices.firstOrNull { it.label.trim() == label }
        ?: devices.firstOrNull { it.label.trim() in toolDeviceLabels(label) }
        ?: devices.singleOrNull()
}

/**
 * The computer that works with [key], while it is in: the `colophon` tool calls the device it makes "<key's label>'s device". It
 * can have come after another first device, one whose name the key has or not: it is this one's key all the same.
 */
internal fun toolsDeviceOf(key: Controller, members: List<AccountMember>): AccountMember? {
    if (key.holder != null || key.form == SignForm.WEBAUTHN) return null
    val names = toolDeviceLabels(key.label.trim())
    return members.firstOrNull { m -> m.kind == AccountMemberKind.DEVICE && m.revokedAt == null && !m.provisional && names.any { it.equals(m.label.trim(), ignoreCase = true) } }
}

/**
 * Who may hold [key] because they made the library: a computer called after the key ([toolsDeviceOf]), else the first device,
 * app or agent let in, removed or not. While another key that names no holder has the same name, a computer called after it may
 * work with that one, so it doesn't count. Only for a key the
 * library was made with that changes keys and names no holder, as every one did before a new library's key named its
 * device. Nothing in the library proves it, so such a key goes with them only when the person says so.
 */
internal fun makerOf(key: Controller, st: SessionState): AccountMember? {
    val members = st.members
    if (key.holder != null || key.form == SignForm.WEBAUTHN || key.provisional || key.addedSeq != 1uL || ControllerRole.CONTROL !in key.roles) return null
    val isAlone = st.libraryKeys.none { it.id != key.id && it.holder == null && it.form != SignForm.WEBAUTHN && it.label.trim().equals(key.label.trim(), ignoreCase = true) }
    if (isAlone) toolsDeviceOf(key, members)?.let { return it }
    val people = setOf(AccountMemberKind.DEVICE, AccountMemberKind.APP, AccountMemberKind.AGENT)
    val first = members.filter { it.kind in people && !it.provisional }.minByOrNull { it.since } ?: return null
    // Let in again under the same ID, it holds the key now.
    return members.firstOrNull { it.id == first.id && it.revokedAt == null } ?: first
}

/** Whether [label] is what the `colophon` tool calls the device it makes: a computer's. */
internal fun isToolsDevice(label: String) = listOf("'s device", "’s device").any { label.trim().endsWith(it, ignoreCase = true) }

private fun toolDeviceLabels(keyLabel: String) = listOf("$keyLabel's device", "$keyLabel’s device")

/**
 * Whether [key] is a computer's (the `colophon` tool's), where a person runs a command, rather than another device with
 * the app. Only from what the tool writes: it names the device it makes "<key's label>'s device", and its key names no
 * holder and keeps its default label ("Owner").
 */
private fun isComputerKey(key: Controller, st: SessionState, nowMs: Long): Boolean {
    val label = key.label.trim()
    val device = (holderDevice(key, st, nowMs) ?: makerOf(key, st))?.label?.trim() ?: return key.holder == null && label.equals("owner", ignoreCase = true)
    return isToolsDevice(device)
}
