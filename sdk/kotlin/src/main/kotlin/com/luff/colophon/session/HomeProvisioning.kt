package com.luff.colophon.session

import com.luff.colophon.Header
import com.luff.colophon.HttpMethod
import com.luff.colophon.HttpRequest
import java.net.URI
import kotlin.coroutines.cancellation.CancellationException

/** Why Find My Library found none ([HostedLookup.Failed]). */
enum class HomeLookupFailure {
    /** The service answered: it holds no library for this purchase or setup code. */
    NOT_FOUND,
    /** The service could not be asked. */
    UNREACHABLE,
    /** This app has no purchase that pays for a library: nothing was asked. */
    NO_PURCHASE,
    /** The setup code was used already. */
    CODE_USED,
}

/** What looking for a hosted library found: the library, or why there is none. */
sealed class HostedLookup {
    data class Found(val address: LibraryAddress) : HostedLookup()
    data class Failed(val why: HomeLookupFailure) : HostedLookup()
}

/**
 * Where a library a service hosts lives: `POST <origin>/v1/locate` (Swift's `HomeProvisioning`). A location and nothing
 * more, and not trusted: the history read from the answer is verified with the person's key, so a wrong answer only
 * fails to open.
 */
class HomeLocator(
    /** The service's origin (`https://host`). */
    origin: String,
    private val transport: HomeTransport = HttpHomeTransport(),
    /** The library's proof of purchase, as `/v1/locate` takes it (`{"store": …}`), when the app has one. Opaque here. */
    private val purchase: (suspend () -> Map<String, String>?)? = null,
) {
    private val origin = origin.trimEnd('/')

    /** The home of [account]; null when the service doesn't know the library, has no such door or can't be reached. */
    suspend fun locate(account: String): String? {
        val (status, body) = ask(mapOf("library" to account)) ?: return null
        return if (status == 200) located(body, account)?.home else null
    }

    /** The library a rented home's [setupCode] sets up, or the purchase pays for. Asking does not use the code up. */
    suspend fun find(setupCode: String?): HostedLookup {
        val code = setupCode?.trim()?.takeIf { it.isNotEmpty() }
        val proof = if (code != null) mapOf("store" to "site", "siteGrant" to code)
            else orNull { purchase?.invoke() }?.takeIf { it.isNotEmpty() } ?: return HostedLookup.Failed(HomeLookupFailure.NO_PURCHASE)
        val (status, body) = ask(mapOf("proof" to proof)) ?: return HostedLookup.Failed(HomeLookupFailure.UNREACHABLE)
        val answer = Json.obj(body.toString(Charsets.UTF_8))
        return when (status) {
            200 -> located(body, null)?.let { HostedLookup.Found(it) }
                ?: HostedLookup.Failed(if (answer?.get("found") == false) HomeLookupFailure.NOT_FOUND else HomeLookupFailure.UNREACHABLE)
            404 -> HostedLookup.Failed(HomeLookupFailure.NOT_FOUND)
            410 -> HostedLookup.Failed(HomeLookupFailure.CODE_USED)
            409 -> HostedLookup.Failed(if (answer?.string("result")?.removePrefix("refused:") in setOf("used", "spent")) HomeLookupFailure.CODE_USED
                else HomeLookupFailure.NOT_FOUND)
            else -> HostedLookup.Failed(HomeLookupFailure.UNREACHABLE)
        }
    }

    private suspend fun ask(body: Map<String, Any?>): Pair<Int, ByteArray>? = orNull {
        val url = "$origin/v1/locate"
        if (!HomeLimits.isAllowed(url, allowingLoopbackHttp = false)) return@orNull null
        val answer = transport.send(HttpRequest(0uL, "", HttpMethod.POST, url, listOf(Header("Content-Type", "application/json")),
            Json.write(body).toByteArray()))
        answer.status.toInt() to answer.body
    }

    private suspend fun <T> orNull(body: suspend () -> T?): T? =
        try { body() } catch (e: CancellationException) { throw e } catch (_: Exception) { null }

    companion object {
        /** The library and its first `https` home in a locate answer; with [account], only when it is that library. */
        fun located(body: ByteArray, account: String?): LibraryAddress? {
            val answer = Json.obj(body.toString(Charsets.UTF_8)) ?: return null
            val library = answer.string("library")?.lowercase() ?: return null
            if (answer["found"] != true || library.length != 64 || !library.all { it in '0'..'9' || it in 'a'..'f' }) return null
            if (account != null && library != account) return null
            val home = answer.list("homes").orEmpty().filterIsInstance<String>().firstOrNull {
                val uri = try { URI(it) } catch (_: Exception) { null }
                uri?.scheme == "https" && !uri.host.isNullOrEmpty()
            } ?: return null
            return LibraryAddress(library, home)
        }
    }
}
