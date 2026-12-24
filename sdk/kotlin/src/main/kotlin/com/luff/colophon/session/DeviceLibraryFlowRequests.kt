package com.luff.colophon.session

import com.luff.colophon.AccountMemberKind
import com.luff.colophon.accountRequestInfo
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.cancellation.CancellationException

/**
 * A device waiting at the library's home to be let in: who asks, what for, when it asked and when the request ends.
 * Allow is `read(code)` then `allow`; Don't Allow is [DeviceLibraryFlow.dontAllow].
 */
data class LibraryJoinRequest(
    /** The asking device's member ID. */
    val id: String,
    /** What the asking device calls itself, shown as its own claim. */
    val name: String,
    val reads: List<String>,
    val changes: List<String>,
    val suggests: List<String> = listOf(),
    val askedMs: Long,
    val endsMs: Long,
    /** Its request as one line, for `read(code)`. */
    val code: String,
    /** An app or a browser asks, not a device. */
    val isApp: Boolean = false,
)

/** The short code a device with no library address shows, while a device of the library is to type it in Let a Device In. */
data class AnotherDeviceCode(
    /** As shown and read aloud: `K7Q4-MP2X`. */
    val code: String,
    /** Codes last 10 minutes. */
    val endsMs: Long,
    /** The code ended unanswered: show "Show a New Code" and Cancel. */
    val hasEnded: Boolean = false,
    /** The last check could not reach the home; checking goes on and the code stays up. */
    val cannotReachHome: Boolean = false,
)

/**
 * The part of [DeviceLibraryFlow] that talks to a home's inbox and meeting place: this device's own request and its
 * answer, the devices waiting to be let in, and short codes. The flow's own functions call it; the twin of Swift's
 * `DeviceLibraryFlow+LetIn` and `askAtHome`.
 */
internal class DeviceLibraryRequests(private val app: DeviceApp, private val settings: LibraryFlowSettings,
                                     private val flow: DeviceLibraryFlow) {
    val joinRequests = MutableStateFlow<List<LibraryJoinRequest>>(listOf())
    val anotherDevice = MutableStateFlow<AnotherDeviceCode?>(null)
    val awaitingCodeFrom = MutableStateFlow<String?>(null)

    /** What the home said about the request [code]; [kept]: it holds the request. */
    private class AtHome(val code: String, val kept: Boolean, val declinedAtMs: Long?)
    @Volatile private var atHome: AtHome? = null

    private class Open(val id: String, val place: String)
    /** The meeting whose code this device shows. Taken by exactly one of: its answer, its end, Cancel. */
    private val meeting = AtomicReference<Open?>(null)
    /** The meeting a device of the library answered: this device's request goes there too. */
    private class Answered(val meeting: Open, val from: String) { @Volatile var delivered = false }
    @Volatile private var answered: Answered? = null

    private val transport: HomeTransport by lazy { app.homeTransport ?: HttpHomeTransport() }
    /** The default home's meeting place: a device with no library yet knows no other home. */
    private val meetingPlace: String? get() = HomeInbox.meetingPlace(settings.homeFor("0".repeat(64)))

    // This device's own request

    /** [waiting] with what the home said about its request. */
    fun shown(waiting: LibraryFlowState.Waiting): LibraryFlowState.Waiting {
        val known = atHome?.takeIf { it.code == waiting.code }
        return LibraryFlowState.Waiting(waiting.code, waiting.askedAtMs, waiting.address,
            atHome = known?.kept ?: false, declinedAtMs = known?.declinedAtMs, answeredBy = answered?.from)
    }

    /**
     * Puts this device's request in its library's home's inbox, so the library's devices see it without scanning, and
     * reads the answer there on each check. A home that keeps no inbox, or can't be reached, leaves the code as the way
     * in; an answer already read stays when the home can't be reached. A meeting a device answered gets the request too.
     */
    suspend fun askAtHome(waiting: LibraryFlowState.Waiting) {
        val request = DeviceLibraryFlow.requestEnvelope(waiting.code) ?: return
        val base = waiting.address.home
        val before = atHome?.takeIf { it.code == waiting.code }
        try {
            val held = if (before?.kept != true) null
                else try { HomeInbox.status(app.memberKeyId(), base, transport) } catch (_: HomeInbox.Failure.NotFound) { null }
            val status = held ?: HomeInbox.post(request, base, transport)
            atHome = AtHome(waiting.code, kept = true, declinedAtMs = status.declinedMs)
        } catch (e: CancellationException) { throw e } catch (_: HomeInbox.Failure.NotFound) {
            atHome = AtHome(waiting.code, kept = false, declinedAtMs = null)
        } catch (_: Exception) {
            if (before == null) atHome = AtHome(waiting.code, kept = false, declinedAtMs = null)
        }
        val open = answered?.takeIf { !it.delivered && OwnRequest.account(request) == waiting.address.libraryId } ?: return
        try {
            HomeInbox.deliverMeeting(open.meeting.id, request, open.meeting.place, transport)
            open.delivered = true
        } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }

    /** The home's answer belongs to the request it was given for: a new one starts with none. */
    fun forgetAnswer() { atHome = null }

    /** Stops asking: the answered meeting is closed, and nothing about the request is kept. */
    suspend fun stopWaiting() {
        atHome = null
        answered?.let { answered = null; close(it.meeting) }
    }

    /** The library is closed here: nothing of its requests stays on a screen. */
    fun clear() { joinRequests.value = listOf(); atHome = null; answered = null }

    private suspend fun close(open: Open) = HomeInbox.closeMeeting(open.id, open.place, transport)

    // Devices waiting at the home

    suspend fun refresh() {
        val session = flow.session
        if (session == null || session.homes.isEmpty()) { joinRequests.value = listOf(); return }
        try {
            val call = session.inboxCall("GET", "/requests")
            val entries = HomeInbox.list(call.home, call.authorization, transport)
            if (flow.session !== session) return
            val library = session.libraryId ?: return
            // The home may still hold what a since removed device asked with: that key is never let in again.
            val removed = session.state.value.members.filter { it.revokedAt != null }.map { it.id }.toSet()
            joinRequests.value = entries.mapNotNull { joinRequest(it, library, settings.now()) }
                .filter { it.id != session.memberId && it.id !in removed }.sortedBy { it.askedMs }
        } catch (e: CancellationException) { throw e } catch (_: HomeInbox.Failure.NotFound) {
            // The home keeps no inbox: requests come by code only.
            joinRequests.value = listOf()
        } catch (_: Exception) {
            // Offline or refused: the last list stays until a read succeeds.
        }
    }

    suspend fun watch(everyMs: Long) {
        while (true) { refresh(); delay(everyMs) }
    }

    /** Declines [id] at the home. A request the home no longer holds has nothing left to decline. */
    suspend fun declineAtHome(id: String, session: ColophonSession) {
        val call = session.inboxCall("POST", "/requests/$id/decline")
        try { HomeInbox.decline(id, call.home, call.authorization, transport) } catch (_: HomeInbox.Failure.NotFound) {}
        answeredHere(id)
    }

    /** [id] was let in or turned down on this device: it no longer waits. */
    fun answeredHere(id: String) { joinRequests.value = joinRequests.value.filter { it.id != id } }

    // From Another Device, by a short code

    /** Opens a meeting under a new code. The code shown before, if any, is closed. */
    suspend fun ask() {
        val place = meetingPlace ?: throw SessionError.NoHome()
        stopAsking()
        // A code already showing elsewhere is taken (409): another one is drawn.
        repeat(3) {
            val code = HomeInbox.newCode()
            val id = HomeInbox.meetingId(code) ?: return@repeat
            try {
                val opened = HomeInbox.openMeeting(id, app.memberLabel, place, transport)
                meeting.set(Open(id, place))
                anotherDevice.value = AnotherDeviceCode(code, opened.endsMs)
                return
            } catch (e: HomeInbox.Failure.Refused) { if (e.status != 409) throw e }
        }
        throw HomeInbox.Failure.Refused(409, "taken")
    }

    suspend fun watchCode(everyMs: Long) {
        while (true) {
            val open = meeting.get() ?: return
            val code = anotherDevice.value ?: return
            if (code.endsMs <= settings.now()) return ended(open)
            val read = try { HomeInbox.readMeeting(open.id, open.place, transport) }
                catch (e: CancellationException) { throw e }
                catch (_: HomeInbox.Failure.NotFound) { return ended(open) }
                catch (_: Exception) { null }
            read?.answer?.let { answer ->
                val target = LibraryAddress.parse("${answer.account} ${answer.home}") ?: return ended(open)
                if (!meeting.compareAndSet(open, null)) return
                // It runs to its end even when the watching screen goes away, as it does once the join starts:
                // cancelling the watch would otherwise cancel the join's own requests.
                withContext(NonCancellable) { join(open, answer.from, target) }
                return
            }
            if (meeting.get() !== open) return
            anotherDevice.value = code.copy(cannotReachHome = read == null)
            delay(everyMs)
        }
    }

    /** The same join as a typed address; the request then goes to the meeting as well as to the library's home. */
    private suspend fun join(open: Open, from: String, target: LibraryAddress) {
        answered = Answered(open, from)
        flow.askLibrary(target)
        anotherDevice.value = null
        if (flow.state.value !is LibraryFlowState.Waiting) { answered = null; close(open) }
    }

    private fun ended(open: Open) {
        if (meeting.compareAndSet(open, null)) anotherDevice.value = anotherDevice.value?.copy(hasEnded = true)
    }

    suspend fun stopAsking() {
        val open = meeting.getAndSet(null)
        anotherDevice.value = null
        open?.let { close(it) }
    }

    /**
     * Let a Device In by the short code another device shows: tells that device which library this is, then waits for its
     * request and reads it. Cancelling the caller stops the wait and closes the meeting.
     */
    suspend fun letIn(shortCode: String): DeviceAsking? {
        val session = flow.session ?: return null
        val account = session.libraryId ?: return null
        flow.letInProblemIs(null)
        if (!flow.facts(session.state.value).canChangeKeys) { flow.say(LibraryFlowNotice.CannotLetIn); return null }
        val id = HomeInbox.meetingId(shortCode)
        val place = meetingPlace
        val home = app.notes.read()?.home
        if (id == null) { flow.letInProblemIs(LetInProblem.CodeNotFound); return null }
        if (place == null || home == null) { flow.letInProblemIs(LetInProblem.CannotReachHome); return null }
        val open = Open(id, place)
        val request = try {
            var met = HomeInbox.answerMeeting(id, account, home, app.deviceLabel, place, transport)
            awaitingCodeFrom.value = met.label
            while (met.request == null && met.endsMs > settings.now()) {
                delay(2_000)
                met = HomeInbox.readMeeting(id, place, transport)
            }
            close(open)
            met.request
        } catch (e: CancellationException) {
            withContext(NonCancellable) { close(open) }
            throw e
        } catch (e: HomeInbox.Failure) {
            // Nobody shows that code, or another device answered it already (409).
            val gone = e is HomeInbox.Failure.NotFound || (e as? HomeInbox.Failure.Refused)?.status == 409
            flow.letInProblemIs(if (gone) LetInProblem.CodeNotFound else LetInProblem.CannotReachHome)
            return null
        } catch (_: java.io.IOException) {
            flow.letInProblemIs(LetInProblem.CannotReachHome)
            return null
        } finally { awaitingCodeFrom.value = null }
        if (request == null) { flow.letInProblemIs(LetInProblem.CodeNotFound); return null }
        if (flow.session !== session || session.libraryId != account) return null
        return flow.read(P256.base64url(request))
    }

    companion object {
        /**
         * A request as the inbox keeps it, checked again here: signed by the key it names, a device's or an app's, for
         * this library, and not ended. Anything else is left out, whatever the home says.
         */
        fun joinRequest(entry: HomeInbox.Entry, library: String, nowMs: Long): LibraryJoinRequest? {
            val info = try { accountRequestInfo(entry.request) } catch (_: com.luff.colophon.AccountException) { return null }
            if (info.member != entry.id || OwnRequest.account(entry.request) != library) return null
            if (info.kind != AccountMemberKind.DEVICE && info.kind != AccountMemberKind.APP) return null
            val ends = DeviceLibraryFlow.requestEnd(entry.request) ?: entry.endsMs
            if (ends <= nowMs) return null
            val asked = AccessRequest(info.member, info.label, info.kind, info.termsJson, entry.request)
            return LibraryJoinRequest(info.member, info.label, asked.namespaces, asked.writeNamespaces, asked.proposeNamespaces,
                entry.askedMs, ends, P256.base64url(entry.request), isApp = info.kind == AccountMemberKind.APP)
        }
    }
}
