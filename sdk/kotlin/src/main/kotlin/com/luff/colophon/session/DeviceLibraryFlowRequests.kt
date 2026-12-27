package com.luff.colophon.session

import com.luff.colophon.AccountException
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.accountRequestInfo
import com.luff.colophon.accountRequestIsPlain
import com.luff.colophon.accountShownName
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Collections

/**
 * A device waiting at the library's home to be let in: who asks, what for, when it asked and when the request ends.
 * Allow is [DeviceLibraryFlow.read] with this, comparing the check, then `allow`; Don't Allow is
 * [DeviceLibraryFlow.dontAllow].
 */
data class LibraryJoinRequest(
    /** The asking device's member ID. */
    val id: String,
    /** What the asking device calls itself, shown as its own claim. */
    val name: String,
    val reads: List<String>,
    val changes: List<String>,
    val suggests: List<String> = listOf(),
    /** The services it asks to sign for. Let In never gives them here ([DeviceAsking.services]). */
    val services: List<ServiceTerms> = listOf(),
    /** It also asks for something Let In never gives ([DeviceAsking.asksForMore]). */
    val asksForMore: Boolean = false,
    val askedMs: Long,
    val endsMs: Long,
    /** Its request as one line. */
    internal val code: String,
)

/**
 * The part of [DeviceLibraryFlow] that talks to a home's inbox: this app's own request and its answer, and the devices
 * waiting to be let in. The flow's own functions call it; the twin of Swift's `DeviceLibraryFlow+LetIn` and `askAtHome`.
 */
internal class DeviceLibraryRequests(private val flow: DeviceLibraryFlow, private val app: () -> DeviceApp, private val settings: LibraryFlowSettings) {
    val joinRequests = MutableStateFlow<List<LibraryJoinRequest>>(listOf())
    val list = MutableStateFlow(JoinRequestList.NOT_READ)
    /** The requests answered on this device: a list the home gave just before doesn't bring them back. */
    private val answeredCodes: MutableSet<String> = Collections.synchronizedSet(HashSet())
    /** The requests the home was told, or says, a device of the library turned down. */
    private val turnedDownCodes: MutableSet<String> = Collections.synchronizedSet(HashSet())

    /** What the home said about the request [code]. [kept]: it holds the request, so the library's devices list it. */
    class AtHome(val code: String, val kept: Boolean, val declinedAtMs: Long?)
    @Volatile private var atHome: AtHome? = null
    /** The request the library's home says was allowed, while the person hasn't compared its check. */
    @Volatile var letInCode: String? = null
    /** The request last checked and when the home answered. */
    @Volatile private var lastCheck: Pair<String, Long>? = null
    fun checked(code: String) { lastCheck = code to settings.now() }

    private val transport: HomeTransport get() = app().homeTransport ?: ownTransport
    private val ownTransport by lazy { HttpHomeTransport() }
    val codes = DeviceLibraryShortCodes(flow, app, settings) { transport }

    // This app's own request

    /** What the home said about the request [code], as last read. */
    fun said(code: String): AtHome? = atHome?.takeIf { it.code == code }

    /** [waiting] with what the home said about its request. */
    fun shown(waiting: LibraryFlowState.Waiting) = LibraryFlowState.Waiting(waiting.code, waiting.askedAtMs, waiting.address,
        waiting.cannotReachHome, atHome = said(waiting.code)?.kept ?: false, declinedAtMs = said(waiting.code)?.declinedAtMs,
        answeredBy = codes.answeredBy(waiting.address.libraryId), wasLetIn = waiting.code == letInCode,
        comparesCheck = waiting.comparesCheck && said(waiting.code)?.declinedAtMs == null,
        checkedAtMs = lastCheck?.takeIf { it.first == waiting.code }?.second)

    /**
     * Puts this app's request in its library's home's inbox, so the library's devices see it without scanning, and reads
     * the answer there on each check. A home that keeps no inbox, or can't be reached, leaves the code as the way in; an
     * answer already read stays when the home can't be reached. A device that answered this one's short code gets the
     * request too.
     */
    suspend fun askAtHome(code: String, address: LibraryAddress) {
        val request = DeviceLibraryFlow.requestEnvelope(code) ?: return
        // Let in already: the home lists it no more, and asking again would only list it once more.
        if (code == letInCode) { atHome = null; return codes.deliver(request, address.libraryId) }
        val before = said(code)
        try {
            val held = if (before?.kept != true) null
                else try { HomeInbox.status(app().memberKeyId(), address.home, transport = transport) } catch (_: HomeInbox.Failure.NotFound) { null }
            val status = held ?: HomeInbox.post(request, address.home, reads = app().reads, transport = transport)
            // Only the home's word: never before the request was made, nor later than now.
            val made = DeviceLibraryFlow.requestMade(request) ?: 0
            atHome = AtHome(code, kept = true, declinedAtMs = status.declinedMs?.coerceIn(made, maxOf(made, settings.now())))
        } catch (e: CancellationException) { throw e } catch (_: HomeInbox.Failure.NotFound) {
            atHome = AtHome(code, kept = false, declinedAtMs = null)
        } catch (_: Exception) {
            if (before == null) atHome = AtHome(code, kept = false, declinedAtMs = null)
        }
        codes.deliver(request, address.libraryId)
    }

    /** The library is closed here: nothing of its requests stays on a screen. */
    fun clear() {
        joinRequests.value = listOf(); list.value = JoinRequestList.NOT_READ
        atHome = null; letInCode = null; answeredCodes.clear(); turnedDownCodes.clear(); codes.clear()
    }

    // Devices waiting at the home

    suspend fun refresh() {
        val session = flow.session
        val library = session?.libraryId
        if (session == null || library == null || !session.homesConfigured) {
            joinRequests.value = listOf(); list.value = JoinRequestList.NOT_READ
            return
        }
        try {
            val entries = held(session)
            if (flow.session !== session) return
            joinRequests.value = entries.mapNotNull { joinRequest(it, library, settings.now()) }
                .filter { it.id != session.memberId && it.code !in answeredCodes }.sortedBy { it.askedMs }
            list.value = JoinRequestList.READ
        } catch (e: CancellationException) { throw e } catch (_: HomeInbox.Failure.NotFound) {
            if (flow.session !== session) return
            // The home keeps no inbox: requests come by code only.
            joinRequests.value = listOf(); list.value = JoinRequestList.NO_LIST
        } catch (_: Exception) {
            // Offline, refused or not a list: the last rows stay until a read succeeds.
            if (flow.session === session) list.value = JoinRequestList.FAILED
        }
    }

    suspend fun watch(everyMs: Long) {
        while (true) { refresh(); delay(everyMs) }
    }

    private suspend fun held(session: ColophonSession): List<HomeInbox.Entry> {
        val call = session.inboxListCall()
        return HomeInbox.list(call.home, call.authorization, transport = transport)
    }

    /** Declines [request] at the home. False: its device asked again since, and that newer request is on the list now, unanswered. */
    suspend fun decline(request: LibraryJoinRequest, session: ColophonSession): Boolean {
        if (declineHeld(request.id, request.code, session)) { turnedDownCodes.add(request.code); return true }
        refresh()
        return false
    }

    /** Declines the request [code] of [id] where the home holds exactly that one. One the home no longer holds has nothing left to decline. */
    private suspend fun declineHeld(id: String, code: String, session: ColophonSession): Boolean {
        val held = held(session).firstOrNull { it.id == id }
        if (held != null && P256.base64url(held.request) != code) return false
        if (held != null) {
            val call = session.inboxDeclineCall(id)
            try { HomeInbox.decline(id, call.home, call.authorization, transport = transport) } catch (_: HomeInbox.Failure.NotFound) {}
            turnedDownCodes.add(code)
        }
        answered(id)
        return true
    }

    /**
     * Whether a device of the library turned [request] down, as far as this device was told: its own no at the home, or the
     * home's word about this very request. A home that can't be asked just now says neither, and the check is compared as ever.
     */
    suspend fun wasTurnedDown(id: String, request: ByteArray, session: ColophonSession): Boolean {
        val code = P256.base64url(request)
        if (code in turnedDownCodes) return true
        val home = app().notes.read()?.home?.takeIf { session.homesConfigured } ?: return false
        val status = try { withTimeoutOrNull(HOME_ANSWERS_WITHIN_MS) { HomeInbox.status(id, home, transport = transport) } }
            catch (e: CancellationException) { throw e } catch (_: Exception) { null } ?: return false
        if (status.declinedMs == null || status.askedMs != DeviceLibraryFlow.requestMade(request)) return false
        turnedDownCodes.add(code)
        return true
    }

    /**
     * The request [record] was turned down here: its device hears it when it waits at the home. Only this very request, as
     * the same device may have asked anew since. When the home can't be told, the row stays, for Don't Allow.
     */
    suspend fun turnedDown(id: String, record: ByteArray, session: ColophonSession) {
        if (!session.homesConfigured) return
        try { declineHeld(id, P256.base64url(record), session) }
        catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }

    /** [id] was let in or turned down on this device: it no longer waits. */
    fun answered(id: String) {
        joinRequests.value.filter { it.id == id }.forEach { answeredCodes.add(it.code) }
        joinRequests.value = joinRequests.value.filter { it.id != id }
    }

    companion object {
        private const val HOME_ANSWERS_WITHIN_MS = 5_000L

        /**
         * A request as the inbox keeps it, checked again here: signed by the key it names, a device's, for this library, not
         * ended, and one whose words can be shown as they are. Anything else is left out, whatever the home says.
         */
        fun joinRequest(entry: HomeInbox.Entry, library: String, nowMs: Long): LibraryJoinRequest? {
            val info = try { accountRequestInfo(entry.request) } catch (_: AccountException) { return null }
            if (info.member != entry.id || info.kind != AccountMemberKind.DEVICE || OwnRequest.account(entry.request) != library) return null
            val ends = DeviceLibraryFlow.requestEnd(entry.request)?.takeIf { it > nowMs } ?: return null
            if (!accountRequestIsPlain(entry.request)) return null
            val asked = AccessRequest(info.member, info.label, info.kind, info.termsJson, entry.request)
            return LibraryJoinRequest(info.member, accountShownName(info.label), asked.namespaces, asked.writeNamespaces, asked.proposeNamespaces,
                asked.services, DeviceLibraryFlow.asksForMore(info.termsJson, asked.services), entry.askedMs, ends, P256.base64url(entry.request))
        }
    }
}
