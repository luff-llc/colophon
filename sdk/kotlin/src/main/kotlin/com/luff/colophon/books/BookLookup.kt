package com.luff.colophon.books

import com.luff.colophon.Header
import com.luff.colophon.HttpMethod
import com.luff.colophon.HttpRequest
import com.luff.colophon.booksLookupFill
import com.luff.colophon.booksLookupPick
import com.luff.colophon.booksLookupRank
import com.luff.colophon.booksLookupRequests
import com.luff.colophon.booksLookupWanted
import com.luff.colophon.session.ColophonSession
import com.luff.colophon.session.DomainCommand
import com.luff.colophon.session.HomeTransport
import com.luff.colophon.session.HttpHomeTransport
import com.luff.colophon.session.Json
import com.luff.colophon.session.ObservedRevision
import com.luff.colophon.session.SessionError
import com.luff.colophon.session.WriteReceipt
import com.luff.colophon.session.list
import com.luff.colophon.session.long
import com.luff.colophon.session.obj
import com.luff.colophon.session.objects
import com.luff.colophon.session.string
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlin.coroutines.cancellation.CancellationException

/**
 * Finds a book's edition and cover in outside catalogues (`colophon_books::lookup`, the same copy `colophon lookup`
 * runs). The core makes every request, from the title, author and ISBN only, and ranks what comes back; this fetches
 * through [transport].
 *
 * @param googleKey a Google Books API key, which the app holds and never puts in the library; without one Google Books is
 *   not asked.
 */
class BookLookup(private val googleKey: String? = null, private val transport: HomeTransport = HttpHomeTransport()) {
    /** What to look for: the only details of a book that leave the library. */
    data class Query(val title: String, val creator: String = "", val isbn: String? = null)

    enum class Confidence {
        /** It has the book's ISBN. */
        SURE,
        /** The same main title and an author in common. */
        LIKELY,
        /** A person decides. */
        UNSURE,
    }

    /** A cover, by address: never kept as a copy. */
    data class Cover(val source: String, val url: String)
    /** The credit to show beside an edition, with the link back to its source when it has one. */
    data class Attribution(val source: String, val label: String, val link: String?)

    /** One edition: what the sources that share its ISBN say, merged. */
    data class Edition(
        val title: String,
        val creator: String?,
        val isbn: String?,
        val publisher: String?,
        val year: Int?,
        val pages: Int?,
        val language: String?,
        val covers: List<Cover>,
        val confidence: Confidence,
        /** The one an automatic fill would take. */
        val automatic: Boolean,
        val attribution: List<Attribution>,
        /** The core's whole answer for it. */
        val json: String,
    )

    /** Editions, best first, and the sources that failed, one line each: the others still count. */
    data class Found(val editions: List<Edition>, val failures: List<String>)

    /** The editions of [query] from every source. */
    suspend fun search(query: Query): Found {
        val (editions, failures) = ranked(query)
        return Found(objects(editions).map(::edition), failures)
    }

    /** The core's editions for [query], best first, and the sources that failed. */
    private suspend fun ranked(query: Query): Pair<List<Any?>, List<String>> {
        val book = json(query)
        val fetched = fetch(book)
        val answer = withContext(Dispatchers.Default) { booksLookupRank(book, fetched.answers, googleKey) }.let(::parsed)
        return answer.list("editions").orEmpty() to failures(answer, fetched)
    }

    /**
     * The person picked [edition] for the book [id]: its cover ([cover], when they picked another of its covers), ISBN,
     * year and pages replace the book's. The title and author stay as they wrote them. [observed]: the library as it was
     * when they began. Null when the edition says nothing to set.
     */
    suspend fun pick(session: ColophonSession, id: String, edition: Edition, cover: Cover? = null,
                     observed: ObservedRevision = session.observedRevision): WriteReceipt? {
        val input = booksLookupPick(session.book(id).json, edition.json, cover?.url)
        return if (input == "null") null else session.perform(DomainCommand(BOOKS, "editBook", input), observed)
    }

    /** What an automatic fill did with one book. */
    data class Filled(
        val id: String,
        val title: String,
        /** The fields set and their values, so each can be undone in Edit Book. */
        val set: Map<String, Any?>,
        val confidence: Confidence,
        /** Null when nothing was written ([fill] with `dryRun`). */
        val receipt: WriteReceipt?,
    )

    /** A book left for the person, with the best editions found for it. */
    data class ForALook(val id: String, val title: String, val creator: String, val editions: List<Edition>)

    data class Failure(val id: String, val detail: String)

    data class FillReport(
        val looked: Int,
        val filled: List<Filled>,
        /** No edition was sure or likely. */
        val needsALook: List<ForALook>,
        /** A cover no sure or likely edition stands behind (with `checkFilled`). It is not rewritten. */
        val doubtful: List<ForALook>,
        val failures: List<Failure>,
    )

    /**
     * Fills the blank cover, catalogue key, ISBN, year and pages of books with no cover, from a sure or likely edition only.
     * A value the book has is never replaced. [checkFilled] also looks at books that have a cover; [limit]: at most this
     * many books looked up (0: all); [dryRun]: look and report, write nothing.
     */
    suspend fun fill(session: ColophonSession, dryRun: Boolean = false, checkFilled: Boolean = false, limit: Int = 0): FillReport {
        var looked = 0
        val filled = ArrayList<Filled>()
        val looks = ArrayList<ForALook>()
        val doubtful = ArrayList<ForALook>()
        val failures = ArrayList<Failure>()
        for (row in session.bookRows()) {
            if (limit in 1..looked) break
            if (!booksLookupWanted(Json.write(mapOf("book" to row)), checkFilled)) continue
            val id = row.string("id") ?: continue
            val query = Query(row.string("title") ?: "", row.string("creator") ?: "", row.string("isbn"))
            looked++
            try {
                val (editions, failed) = ranked(query)
                failures += failed.map { Failure(id, it) }
                val (step, receipt) = settle(session, id, query, Json.write(editions), dryRun)
                val entry = step.obj("entry")
                when (step.string("outcome")) {
                    "write" -> filled += Filled(id, query.title, entry?.obj("set").orEmpty(), confidence(entry?.string("confidence")), receipt)
                    "needsALook" -> looks += ForALook(id, query.title, query.creator, objects(entry?.list("options")).map(::edition))
                    "doubtful" -> doubtful += ForALook(id, query.title, query.creator, listOfNotNull(entry?.obj("best")).map(::edition))
                }
            } catch (e: CancellationException) { throw e
            } catch (e: SessionError.DestinationChanged) { throw e
            } catch (e: SessionError.NotReady) { throw e
            } catch (e: Exception) { failures += Failure(id, e.message ?: "This book could not be filled.") }
        }
        return FillReport(looked, filled, looks, doubtful, failures)
    }

    /** Decides on the book as it is once the answers are in, so what the person set meanwhile is kept. */
    private suspend fun settle(session: ColophonSession, id: String, query: Query, editionsJson: String, dryRun: Boolean): Pair<Map<String, Any?>, WriteReceipt?> {
        var tries = 0
        while (true) {
            val observed = session.observedRevision
            try {
                val book = session.book(id)
                if (Query(book.title, book.creator, book.isbn) != query) throw SessionError.InvalidCommand("This book changed while it was looked up.")
                val step = parsed(withContext(Dispatchers.Default) { booksLookupFill(book.json, editionsJson) })
                val input = step.obj("input")
                if (dryRun || input == null) return step to null
                return step to session.perform(DomainCommand(BOOKS, "editBook", Json.write(input)), observed)
            } catch (e: SessionError.StaleRevision) { if (++tries == 5) throw e }
        }
    }

    private class Fetched(val answers: String, val unreached: List<String>)

    private suspend fun fetch(queryJson: String): Fetched = coroutineScope {
        val requests = objects(Json.parse(booksLookupRequests(queryJson, googleKey)))
        val answers = requests.map { r ->
            async {
                val source = r.string("source") ?: ""
                try {
                    val answer = transport.send(HttpRequest(0uL, "", HttpMethod.GET, r.string("url") ?: "", listOf(Header("Accept", "application/json")), ByteArray(0)))
                    source to mapOf("source" to source, "status" to answer.status.toLong(), "body" to answer.body.toString(Charsets.UTF_8))
                } catch (e: CancellationException) { throw e
                // The address carries the app's key: say which source, never where.
                } catch (_: Exception) { source to null }
            }
        }.awaitAll()
        Fetched(Json.write(answers.mapNotNull { it.second }), answers.filter { it.second == null }.map { "${it.first} was not reached" })
    }

    private fun json(q: Query) = Json.write(mapOf("title" to q.title, "creator" to q.creator, "isbn" to q.isbn))
    private fun parsed(answer: String) = Json.obj(answer) ?: throw SessionError.InvalidCommand()
    private fun failures(answer: Map<String, Any?>, fetched: Fetched): List<String> =
        (answer.list("failures").orEmpty().filterIsInstance<String>() + fetched.unreached).distinct()
    private fun confidence(name: String?) = when (name) { "sure" -> Confidence.SURE; "likely" -> Confidence.LIKELY; else -> Confidence.UNSURE }
    private fun edition(e: Map<String, Any?>) = Edition(
        title = e.string("title") ?: "", creator = e.string("creator"), isbn = e.string("isbn"), publisher = e.string("publisher"),
        year = e.long("year")?.toInt(), pages = e.long("pages")?.toInt(), language = e.string("language"),
        covers = objects(e["covers"]).mapNotNull { c -> c.string("url")?.let { Cover(c.string("source") ?: "", it) } },
        confidence = confidence(e.string("confidence")), automatic = e["automatic"] == true,
        attribution = objects(e["attribution"]).map { Attribution(it.string("source") ?: "", it.string("label") ?: "", it.string("link")) },
        json = Json.write(e),
    )
}
