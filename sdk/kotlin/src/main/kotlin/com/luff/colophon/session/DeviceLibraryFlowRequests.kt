package com.luff.colophon.session

import com.luff.colophon.AccountException
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.accountRequestInfo
import com.luff.colophon.accountRequestIsPlain
import com.luff.colophon.accountShownName
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import java.util.Collections

/**
 * A device waiting at the library's home to be let in: who asks, what for, when it asked and when the request ends.
 * Allow is `read(code, RequestSource.RELAYED)`, comparing the check, then `allow`; Don't Allow is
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
    /** Its request as one line, for `read(code, RequestSource.RELAYED)`: the home carried it. */
    val code: String,
)

/**
 * The part of [DeviceLibraryFlow] that talks to a home's inbox: this app's own request and its answer, and the devices
 * waiting to be let in. The flow's own functions call it; the twin of Swift's `DeviceLibraryFlow+LetIn` and `askAtHome`.
 */
internal class DeviceLibraryRequests(private val flow: DeviceLibraryFlow, private val app: () -> DeviceApp, private val now: () -> Long) {
    val joinRequests = MutableStateFlow<List<LibraryJoinRequest>>(listOf())
    /** The requests answered on this device: a list the home gave just before doesn't bring them back. */
    private val answeredCodes: MutableSet<String> = Collections.synchronizedSet(HashSet())

    /** What the home said about the request [code]. [kept]: it holds the request, so the library's devices list it. */
    class AtHome(val code: String, val kept: Boolean, val declinedAtMs: Long?)
    @Volatile private var atHome: AtHome? = null

    private val transport: HomeTransport get() = app().homeTransport ?: ownTransport
    private val ownTransport by lazy { HttpHomeTransport() }

    // This app's own request

    /** What the home said about the request [code], as last read. */
    fun said(code: String): AtHome? = atHome?.takeIf { it.code == code }

    /** [waiting] with what the home said about its request. */
    fun shown(waiting: LibraryFlowState.Waiting) = LibraryFlowState.Waiting(waiting.code, waiting.askedAtMs, waiting.address,
        waiting.cannotReachHome, atHome = said(waiting.code)?.kept ?: false, declinedAtMs = said(waiting.code)?.declinedAtMs)

    /**
     * Puts this app's request in its library's home's inbox, so the library's devices see it without scanning, and reads
     * the answer there on each check. A home that keeps no inbox, or can't be reached, leaves the code as the way in; an
     * answer already read stays when the home can't be reached.
     */
    suspend fun askAtHome(code: String, address: LibraryAddress) {
        val request = DeviceLibraryFlow.requestEnvelope(code) ?: return
        val before = said(code)
        try {
            val held = if (before?.kept != true) null
                else try { HomeInbox.status(app().memberKeyId(), address.home, transport) } catch (_: HomeInbox.Failure.NotFound) { null }
            val status = held ?: HomeInbox.post(request, address.home, transport)
            atHome = AtHome(code, kept = true, declinedAtMs = status.declinedMs)
        } catch (e: CancellationException) { throw e } catch (_: HomeInbox.Failure.NotFound) {
            atHome = AtHome(code, kept = false, declinedAtMs = null)
        } catch (_: Exception) {
            if (before == null) atHome = AtHome(code, kept = false, declinedAtMs = null)
        }
    }

    /** The library is closed here: nothing of its requests stays on a screen. */
    fun clear() { joinRequests.value = listOf(); atHome = null; answeredCodes.clear() }

    // Devices waiting at the home

    suspend fun refresh() {
        val session = flow.session
        val library = session?.libraryId
        if (session == null || library == null || !session.homesConfigured) { joinRequests.value = listOf(); return }
        try {
            val entries = held(session)
            if (flow.session !== session) return
            joinRequests.value = entries.mapNotNull { joinRequest(it, library, now()) }
                .filter { it.id != session.memberId && it.code !in answeredCodes }.sortedBy { it.askedMs }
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

    private suspend fun held(session: ColophonSession): List<HomeInbox.Entry> {
        val call = session.inboxCall("GET", "/requests")
        return HomeInbox.list(call.home, call.authorization, transport)
    }

    /** Declines [id] at the home. One the home no longer holds has nothing left to decline. */
    suspend fun decline(id: String, session: ColophonSession) {
        val call = session.inboxCall("POST", "/requests/$id/decline")
        try { HomeInbox.decline(id, call.home, call.authorization, transport) } catch (_: HomeInbox.Failure.NotFound) {}
        answered(id)
    }

    /**
     * The request [record] was turned down here: its device hears it when it waits at the home. Only this very request, as
     * the same device may have asked anew since. When the home can't be told, the row stays, for Don't Allow.
     */
    suspend fun turnedDown(id: String, record: ByteArray, session: ColophonSession) {
        if (!session.homesConfigured) return
        try { if (held(session).any { it.id == id && it.request.contentEquals(record) }) decline(id, session) }
        catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }

    /** [id] was let in or turned down on this device: it no longer waits. */
    fun answered(id: String) {
        joinRequests.value.filter { it.id == id }.forEach { answeredCodes.add(it.code) }
        joinRequests.value = joinRequests.value.filter { it.id != id }
    }

    companion object {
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
