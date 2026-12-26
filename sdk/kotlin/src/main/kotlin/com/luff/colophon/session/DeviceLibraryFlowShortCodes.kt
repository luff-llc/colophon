package com.luff.colophon.session

import com.luff.colophon.accountShownName
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicReference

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
 * The part of [DeviceLibraryFlow] that meets another device by a short code, at the default home's meeting place: a
 * device with no library yet knows no other home. The code only finds the device; the request that comes back was
 * carried by the home, so its check is compared like any other's.
 */
internal class DeviceLibraryShortCodes(private val flow: DeviceLibraryFlow, private val app: () -> DeviceApp, private val settings: LibraryFlowSettings,
                                       private val transport: () -> HomeTransport) {
    val anotherDevice = MutableStateFlow<AnotherDeviceCode?>(null)
    val awaitingCodeFrom = MutableStateFlow<String?>(null)

    private class Open(val id: String, val place: String)
    /** The meeting whose code this device shows. Taken by exactly one of: its answer, its end, Cancel. */
    private val meeting = AtomicReference<Open?>(null)
    /** The meeting a device of the library [library] answered: this app's request goes there too. */
    private class Answered(val meeting: Open, val library: String, val from: String) { @Volatile var delivered = false }
    @Volatile private var answered: Answered? = null

    /** The join an answer started, for as long as the code still shows: until then Cancel stops it. */
    private class Joining(val job: Job, val library: String)
    private val joining = AtomicReference<Joining?>(null)

    private val place: String? get() = HomeInbox.meetingPlace(settings.homeFor("0".repeat(64)))
    private suspend fun close(open: Open) = HomeInbox.closeMeeting(open.id, open.place, transport = transport())

    // From Another Device

    /** Opens a meeting under a new code. The code shown before, if any, is closed. */
    suspend fun show() {
        val place = place ?: throw SessionError.NoHome()
        drop()
        // A code already showing elsewhere is taken (409): another one is drawn.
        repeat(3) {
            val code = HomeInbox.newCode()
            val id = HomeInbox.meetingId(code) ?: return@repeat
            try {
                val opened = HomeInbox.openMeeting(id, app().deviceLabel, place, transport = transport())
                meeting.set(Open(id, place))
                anotherDevice.value = AnotherDeviceCode(code, minOf(opened.endsMs, settings.now() + LASTS_MS))
                return
            } catch (e: HomeInbox.Failure.Refused) { if (e.status != 409) throw e }
        }
        throw HomeInbox.Failure.Refused(409, "taken")
    }

    suspend fun watch(everyMs: Long) {
        while (true) {
            val open = meeting.get() ?: return
            val code = anotherDevice.value ?: return
            if (code.endsMs <= settings.now()) return ended(open)
            val read = try { HomeInbox.readMeeting(open.id, open.place, transport = transport()) }
                catch (e: CancellationException) { throw e }
                catch (_: HomeInbox.Failure.NotFound) { return ended(open) }
                catch (_: Exception) { null }
            read?.answer?.let { answer ->
                val target = LibraryAddress.parse("${answer.account} ${answer.home}") ?: return ended(open)
                if (!meeting.compareAndSet(open, null)) return
                // The screen that watches goes away as soon as the join starts: its cancellation must not cancel the join.
                val job = flow.begin { join(open, target, accountShownName(answer.from)) }
                joining.set(Joining(job, target.libraryId))
                job.start()
                job.join()
                return
            }
            if (meeting.get() !== open) return
            anotherDevice.value = code.copy(cannotReachHome = read == null)
            delay(everyMs)
        }
    }

    /** The same join as a typed address; the request then goes to the meeting as well as to the library's home. */
    private suspend fun join(open: Open, target: LibraryAddress, from: String) {
        val answer = Answered(open, target.libraryId, from)
        answered = answer
        val asked = flow.askAnswered(target)
        // From here the screen shows what was asked, with its own way to stop.
        if (joining.getAndSet(null) == null) return
        anotherDevice.value = null
        if (!asked && answered === answer) { answered = null; close(open) }
    }

    private fun ended(open: Open) {
        if (meeting.compareAndSet(open, null)) anotherDevice.value = anotherDevice.value?.copy(hasEnded = true)
    }

    /** The code no longer finds this device, before another way to the library begins. */
    suspend fun drop() {
        val open = meeting.getAndSet(null)
        val started = joining.getAndSet(null)
        started?.job?.cancel()
        anotherDevice.value = null
        open?.let { close(it) }
        if (started != null) stopWaiting()
    }

    /** Cancel. The answer may have come while the code still showed: then what it asked for is given up too. */
    suspend fun stop() = withContext(NonCancellable) {
        joining.getAndSet(null)?.let {
            it.job.cancelAndJoin()
            flow.stopAsking(it.library)
            stopWaiting()
        }
        drop()
    }

    /** The device that answered this one's code with [library]. */
    fun answeredBy(library: String): String? = answered?.takeIf { it.library == library }?.from

    /** Sends this app's request to the device that answered its code. One that didn't arrive is sent again with the next check. */
    suspend fun deliver(request: ByteArray, library: String) {
        val open = answered?.takeIf { !it.delivered && it.library == library } ?: return
        try {
            HomeInbox.deliverMeeting(open.meeting.id, request, open.meeting.place, transport = transport())
            open.delivered = true
        } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }

    /** This app stopped asking for the library that answered. */
    suspend fun stopWaiting() { answered?.let { answered = null; close(it.meeting) } }

    /** The library is closed here: nothing of it stays on a screen. */
    fun clear() { answered = null }

    // Let a Device In, by the code another device shows

    /** Tells the device that shows [shortCode] which library this is, waits for its request and reads it. */
    suspend fun letIn(shortCode: String): DeviceAsking? {
        val session = flow.session ?: return null
        val account = session.libraryId ?: return null
        flow.letInProblemIs(null)
        if (!flow.facts(session.state.value).canChangeKeys) { flow.say(LibraryFlowNotice.CannotLetIn); return null }
        val id = HomeInbox.meetingId(shortCode) ?: run { flow.letInProblemIs(LetInProblem.CodeNotFound); return null }
        val place = place
        val home = app().notes.read()?.home
        if (place == null || home == null) { flow.letInProblemIs(LetInProblem.CannotReachHome); return null }
        val open = Open(id, place)
        var awaiting = false
        val request = try {
            // However long the home says: a code lasts ten minutes.
            val last = settings.now() + LASTS_MS
            var met = HomeInbox.answerMeeting(id, account, home, app().deviceLabel, place, transport = transport())
            awaiting = true
            awaitingCodeFrom.value = accountShownName(met.label)
            while (met.request == null && minOf(met.endsMs, last) > settings.now()) {
                delay(REQUEST_CHECK_MS)
                met = HomeInbox.readMeeting(id, place, transport = transport())
            }
            close(open)
            met.request
        } catch (e: CancellationException) {
            withContext(NonCancellable) { close(open) }
            throw e
        } catch (e: Exception) {
            // Nobody shows that code, or another device answered it already (409).
            val gone = e is HomeInbox.Failure.NotFound || (e as? HomeInbox.Failure.Refused)?.status == 409
            flow.letInProblemIs(if (gone) LetInProblem.CodeNotFound else LetInProblem.CannotReachHome)
            return null
        } finally { if (awaiting) awaitingCodeFrom.value = null }
        if (request == null) { flow.letInProblemIs(LetInProblem.CodeNotFound); return null }
        if (flow.session !== session || session.libraryId != account) return null
        // The home carried it: the code found the device, and only the check says that the request is that device's.
        return flow.read(P256.base64url(request), RequestSource.RELAYED)
    }

    private companion object {
        const val REQUEST_CHECK_MS = 2_000L
        /** How long a code lasts (`inbox::MEETING_LIFETIME_MS`). */
        const val LASTS_MS = 10 * 60_000L
    }
}
