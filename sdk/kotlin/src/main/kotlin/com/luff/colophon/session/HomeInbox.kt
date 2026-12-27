package com.luff.colophon.session

import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpMethod
import com.luff.colophon.HttpRequest
import kotlinx.coroutines.CancellationException
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * A library home's inbox of devices asking to join, and a home's meeting place for a device that has no library address
 * yet (`colophon_core::v05::inbox`; the twin of Swift's `HomeInbox`). Only bytes move here: the home decides who may
 * list and decline, and every bound.
 *
 * - A device asking to join posts its own signed request ([post]) and reads its answer ([status]): waiting, or declined
 *   with the date. Both are open; the envelope proves itself.
 * - The library's keys and devices list the waiting requests ([list]) and decline one ([decline]), each with a
 *   `colophon.home.read` call by their own key ([ColophonSession.inboxListCall], [ColophonSession.inboxDeclineCall]).
 * - A new device shows a short code and opens a meeting under its hash ([openMeeting]); a device of the library answers
 *   with the library's address ([answerMeeting]); the new device then sends its request there ([deliverMeeting]), and
 *   the answering device reads it ([readMeeting]).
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

    /** The library the answering device named (its ID and its place at its home), and that device's own name. */
    data class Answer(val account: String, val home: String, val from: String)

    /** An open meeting: what the new device calls itself, when the code ends, the answer and the request, once there. */
    class Meeting(val label: String, val endsMs: Long, val answer: Answer? = null, val request: ByteArray? = null)

    sealed class Failure(message: String) : Exception(message) {
        /** The home keeps no inbox or meeting place (an older home), or nothing is held under that ID. */
        class NotFound : Failure("notFound")
        /** The home refused: [code] is its word (`otherLibrary`, `ended`, `taken`, …). */
        class Refused(val status: Int, val code: String?) : Failure("refused $status ${code ?: ""}")
        /** The home answered something that isn't a list of requests: who is waiting isn't known. */
        class Unreadable : Failure("unreadable")
    }

    private const val MOST_BYTES = 1 shl 20

    // Short codes

    /** Crockford's base32: no I, L, O or U, so a code read aloud or typed by hand is not mistaken. */
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    /** A new short code, 8 characters (40 bits), shown as `K7Q4-MP2X`. */
    fun newCode(): String {
        val chars = ByteArray(8).also(SecureRandom()::nextBytes).map { ALPHABET[it.toInt() and 31] }.joinToString("")
        return "${chars.take(4)}-${chars.drop(4)}"
    }

    /**
     * The meeting ID of a code as a person types it, the home's rule (`inbox::meeting_id`): letters and digits,
     * upper-cased, `O` read as `0` and `I`/`L` as `1`, dashes and spaces ignored; 8 to 16 characters. Null otherwise.
     */
    fun meetingId(code: String): String? {
        val clean = StringBuilder()
        for (typed in code) {
            when (val c = if (typed in 'a'..'z') typed - 32 else typed) {
                'O' -> clean.append('0')
                'I', 'L' -> clean.append('1')
                '-', ' ' -> {}
                'U' -> return null
                in '0'..'9', in 'A'..'Z' -> clean.append(c)
                else -> return null
            }
        }
        if (clean.length !in 8..16) return null
        return MessageDigest.getInstance("SHA-256").digest("colophon/meeting/1\n$clean".toByteArray())
            .joinToString("") { "%02x".format(it) }
    }

    /** Where a home keeps its meeting place: at the origin of a library's place (`https://host/v1/libraries/<id>`). */
    fun meetingPlace(home: String): String? {
        val uri = runCatching { URI(home) }.getOrNull() ?: return null
        val host = uri.host?.takeIf { it.isNotEmpty() } ?: return null
        val scheme = uri.scheme ?: return null
        return "$scheme://$host${if (uri.port >= 0) ":${uri.port}" else ""}/v1/meetings"
    }

    private suspend fun send(transport: HomeTransport, method: HttpMethod, url: String, authorization: String? = null, reads: String? = null,
                             body: ByteArray = ByteArray(0), allowingLoopbackHttp: Boolean): HttpAnswer {
        if (!HomeLimits.isAllowed(url, allowingLoopbackHttp)) throw HomeTransportException.InsecureEndpoint(url)
        val headers = listOfNotNull(
            if (method != HttpMethod.GET) Header("Content-Type", "application/json") else null,
            reads?.let { Header("Colophon-Reads", it) },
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

    /**
     * Posts this device's signed request to its library's home ([base], the library's place there). [reads] is what this app
     * reads (`accountReadsHeader(app, version)`): the home keeps it beside the request, so whoever lets this device in is told
     * when the app is too old for the library.
     */
    suspend fun post(request: ByteArray, base: String, allowingLoopbackHttp: Boolean = false, reads: String? = null, transport: HomeTransport): Status =
        status(send(transport, HttpMethod.POST, base.trimEnd('/') + "/requests", reads = reads, body = request, allowingLoopbackHttp = allowingLoopbackHttp), 200, 201)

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

    // The meeting place

    private fun meeting(answer: HttpAnswer, taken: Int): Meeting {
        if (answer.status.toInt() != taken) throw failure(answer)
        val o = fields(answer)
        val said = o.obj("answer")?.let { a ->
            Answer(a.string("account") ?: return@let null, a.string("home") ?: return@let null, a.string("from") ?: return@let null)
        }
        return Meeting(o.string("label") ?: throw failure(answer), o.ms("endsMs") ?: throw failure(answer), said, bytes(o.string("request")))
    }

    private fun json(vararg fields: Pair<String, String>) = Json.write(mapOf(*fields)).toByteArray()

    suspend fun openMeeting(id: String, label: String, place: String, allowingLoopbackHttp: Boolean = false, transport: HomeTransport): Meeting =
        meeting(send(transport, HttpMethod.PUT, "$place/$id", allowingLoopbackHttp = allowingLoopbackHttp, body = json("label" to label)), 201)

    suspend fun readMeeting(id: String, place: String, allowingLoopbackHttp: Boolean = false, transport: HomeTransport): Meeting =
        meeting(send(transport, HttpMethod.GET, "$place/$id", allowingLoopbackHttp = allowingLoopbackHttp), 200)

    suspend fun answerMeeting(id: String, account: String, home: String, from: String, place: String, allowingLoopbackHttp: Boolean = false, transport: HomeTransport): Meeting =
        meeting(send(transport, HttpMethod.POST, "$place/$id/answer", allowingLoopbackHttp = allowingLoopbackHttp,
            body = json("account" to account, "home" to home.trimEnd('/'), "from" to from)), 200)

    suspend fun deliverMeeting(id: String, request: ByteArray, place: String, allowingLoopbackHttp: Boolean = false, reads: String? = null, transport: HomeTransport) {
        val answer = send(transport, HttpMethod.POST, "$place/$id/request", reads = reads, allowingLoopbackHttp = allowingLoopbackHttp, body = request)
        if (answer.status.toInt() != 200) throw failure(answer)
    }

    /** Closes a meeting; one that can't be closed now ends by itself. */
    suspend fun closeMeeting(id: String, place: String, allowingLoopbackHttp: Boolean = false, transport: HomeTransport) {
        try { send(transport, HttpMethod.POST, "$place/$id/close", allowingLoopbackHttp = allowingLoopbackHttp) } catch (e: CancellationException) { throw e } catch (_: Exception) {}
    }
}
