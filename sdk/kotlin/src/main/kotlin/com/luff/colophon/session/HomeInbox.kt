package com.luff.colophon.session

import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import com.luff.colophon.HttpRequest

/**
 * A library home's inbox of devices asking to join (`colophon_core::v05::inbox`; the twin of Swift's `HomeInbox`). Only
 * bytes move here: the home decides who may list and decline, and every bound.
 *
 * - A device asking to join posts its own signed request ([post]) and reads its answer ([status]): waiting, or declined
 *   with the date. Both are open; the envelope proves itself.
 * - The library's keys and devices list the waiting requests ([list]) and decline one ([decline]), each with a
 *   `colophon.home.read` call by their own key ([ColophonSession.inboxListCall], [ColophonSession.inboxDeclineCall]).
 *
 * `allowingLoopbackHttp` is the testing option of [HomeConfiguration.allowsLoopbackHttp]: a home on this computer.
 *
 * A failure to reach the home is a [HomeTransportException]; the home's own refusal is a [Failure].
 */
object HomeInbox {
    /** What a home says about one device's request. [declinedMs]: when a device of the library chose Don't Allow. */
    data class Status(val askedMs: Long, val endsMs: Long, val declinedMs: Long? = null)

    /** One request the home lists as waiting, as it gave it: checked again by whoever reads it. */
    class Entry(val id: String, val request: ByteArray, val askedMs: Long, val endsMs: Long)

    sealed class Failure(message: String) : Exception(message) {
        /** The home keeps no inbox (an older home), or nothing is held under that ID. */
        class NotFound : Failure("notFound")
        /** The home refused: [code] is its word (`otherLibrary`, `ended`, `taken`, …). */
        class Refused(val status: Int, val code: String?) : Failure("refused $status ${code ?: ""}")
        /** The home answered something that isn't a list of requests: who is waiting isn't known. */
        class Unreadable : Failure("unreadable")
    }

    private const val MOST_BYTES = 1 shl 20

    private suspend fun send(transport: HomeTransport, method: HttpMethod, url: String, authorization: String? = null,
                             body: ByteArray = ByteArray(0), allowingLoopbackHttp: Boolean): HttpAnswer {
        if (!HomeLimits.isAllowed(url, allowingLoopbackHttp)) throw HomeTransportException.InsecureEndpoint(url)
        val headers = listOfNotNull(
            if (method != HttpMethod.GET) Header("Content-Type", "application/json") else null,
            authorization?.let { Header("Authorization", it) })
        val answer = transport.send(HttpRequest(0uL, "", method, url, headers, body))
        if (answer.body.size > MOST_BYTES) throw HomeTransportException.ResponseTooLarge(MOST_BYTES)
        return answer
    }

    private fun fields(answer: HttpAnswer): Map<String, Any?> = Json.obj(answer.body.toString(Charsets.UTF_8)) ?: mapOf()

    private fun failure(answer: HttpAnswer): Failure {
        val status = answer.status.toInt()
        return if (status == 404 || status == 405) Failure.NotFound() else Failure.Refused(status, fields(answer).string("result"))
    }

    private fun Map<String, Any?>.ms(name: String): Long? = (this[name] as? Number)?.toLong()

    private fun bytes(text: String?): ByteArray? =
        text?.let { try { java.util.Base64.getDecoder().decode(it) } catch (_: IllegalArgumentException) { null } }

    private fun status(answer: HttpAnswer, vararg taken: Int): Status {
        if (answer.status.toInt() !in taken) throw failure(answer)
        val o = fields(answer)
        return Status(o.ms("askedMs") ?: throw failure(answer), o.ms("endsMs") ?: throw failure(answer), o.ms("declinedMs"))
    }

    // The inbox

    /** Posts this device's signed request to its library's home ([base], the library's place there). */
    suspend fun post(request: ByteArray, base: String, allowingLoopbackHttp: Boolean = false, transport: HomeTransport): Status =
        status(send(transport, HttpMethod.POST, base.trimEnd('/') + "/requests", body = request, allowingLoopbackHttp = allowingLoopbackHttp), 200, 201)

    /**
     * The home's answer to this device's request. [Failure.NotFound] when the home holds none (it ended, or the home
     * keeps no inbox).
     */
    suspend fun status(memberId: String, base: String, allowingLoopbackHttp: Boolean = false, transport: HomeTransport): Status =
        status(send(transport, HttpMethod.GET, base.trimEnd('/') + "/requests/" + memberId, allowingLoopbackHttp = allowingLoopbackHttp), 200)

    /** The waiting requests, read with [authorization] (`Colophon <call>` for `GET /requests`). An answer without a list throws. */
    suspend fun list(base: String, authorization: String, allowingLoopbackHttp: Boolean = false, transport: HomeTransport): List<Entry> {
        val answer = send(transport, HttpMethod.GET, base.trimEnd('/') + "/requests", authorization, allowingLoopbackHttp = allowingLoopbackHttp)
        if (answer.status.toInt() != 200) throw failure(answer)
        return (fields(answer).list("requests") ?: throw Failure.Unreadable()).mapNotNull { row ->
            @Suppress("UNCHECKED_CAST") val o = row as? Map<String, Any?> ?: return@mapNotNull null
            Entry(o.string("id") ?: return@mapNotNull null, bytes(o.string("request")) ?: return@mapNotNull null,
                o.ms("askedMs") ?: return@mapNotNull null, o.ms("endsMs") ?: return@mapNotNull null)
        }
    }

    /** "Don't Allow" for the request of [id], with [authorization] for `POST /requests/<id>/decline`. */
    suspend fun decline(id: String, base: String, authorization: String, allowingLoopbackHttp: Boolean = false, transport: HomeTransport): Status =
        status(send(transport, HttpMethod.POST, base.trimEnd('/') + "/requests/$id/decline", authorization, allowingLoopbackHttp = allowingLoopbackHttp), 200)
}
