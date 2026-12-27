package com.luff.colophon.books

import com.luff.colophon.session.ColophonSession
import com.luff.colophon.session.DomainCommand
import com.luff.colophon.session.DomainQueryFailure
import com.luff.colophon.session.Json
import com.luff.colophon.session.list
import com.luff.colophon.session.long
import com.luff.colophon.session.obj
import com.luff.colophon.session.objectValue
import com.luff.colophon.session.objects
import com.luff.colophon.session.readingWhole
import com.luff.colophon.session.string

internal const val BOOKS = "reading.books"

/** Where a copy is kept, when it is not a place's own name. */
object BookPlace {
    /** With the person. */
    const val AT_HAND = "atHand"
    /** Stored elsewhere. */
    const val AWAY = "away"
}

/** The person's copy of a book. [place] is where it is kept ([BookPlace], or a place's name of at most 256 bytes), apart from the reading plan. */
data class BookHolding(
    /** `owned`, `borrowed`, `library`, `service` or `none`. */
    val ownership: String,
    /** `print`, `ebook` or `audiobook`. */
    val format: String? = null,
    /** Where it came from. */
    val via: String? = null,
    val place: String? = null,
) {
    internal companion object {
        fun of(value: Map<String, Any?>): BookHolding? = value.string("ownership")?.let {
            BookHolding(it, value.string("format"), value.string("via"), value.string("place"))
        }
    }
}

/** The operation each part of a book was last set by. A part whose head differs from last time has changed. */
data class BookHeads(
    val metadata: String? = null,
    val plan: String? = null,
    val progress: String? = null,
    val loan: String? = null,
    val holding: String? = null,
    val activity: String? = null,
) {
    internal companion object {
        fun of(value: Map<String, Any?>?): BookHeads = value.orEmpty().let {
            BookHeads(it.string("metadata"), it.string("plan"), it.string("progress"), it.string("loan"), it.string("holding"), it.string("activity"))
        }
    }
}

/** A book as a list or a sync needs it. */
data class CompactBookRow(
    val id: String,
    val title: String,
    val creator: String,
    /** The reading plan: `unplanned`, `wantToRead`, `reading`, `paused`, `finished`, `doneEnough` or `abandoned`. */
    val status: String,
    val ownership: String?,
    /** Where the copy is kept ([BookHolding.place]); null when not said. */
    val place: String?,
    val finished: String?,
    val finishedYear: Int?,
    val noteCount: Int,
    val heads: BookHeads,
)

/** One book in full. */
data class BookDetail(
    val id: String,
    val title: String,
    val creator: String,
    val isbn: String?,
    val status: String,
    val holding: BookHolding?,
    val heads: BookHeads,
    /** The library's whole answer, for a screen that shows more. */
    val json: String,
)

/** What differs between two passes of a sync over [ColophonSession.compactBooks]. */
data class ChangedBooks(val changed: List<CompactBookRow>, val removed: Set<String>)

/** Every book's compact row, all pages, as of one moment. */
suspend fun ColophonSession.compactBooks(): List<CompactBookRow> = bookRows(mapOf("fields" to "compact")).map { r ->
    CompactBookRow(
        id = r.string("id") ?: throw DomainQueryFailure("unavailable"), title = r.string("title") ?: "", creator = r.string("creator") ?: "",
        status = r.string("status") ?: "", ownership = r.string("ownership"), place = r.string("place"), finished = r.string("finished"),
        finishedYear = r.long("finishedYear")?.toInt(), noteCount = r.long("noteCount")?.toInt() ?: 0, heads = BookHeads.of(r.obj("heads")),
    )
}

/**
 * The books that are new or changed since a sync last saw [heads] (each book's, by its ID), and those gone, from one
 * paged query: only the changed ones need reading again.
 */
suspend fun ColophonSession.changedBooks(heads: Map<String, BookHeads>): ChangedBooks {
    val rows = compactBooks()
    return ChangedBooks(rows.filter { heads[it.id] != it.heads }, heads.keys - rows.map { it.id }.toSet())
}

/** The book [id]; a [DomainQueryFailure] (`notFound`, `deleted`) when the library has none. */
suspend fun ColophonSession.book(id: String): BookDetail {
    val detail = booksValue("book", mapOf("id" to id))
    val book = detail.obj("book") ?: throw DomainQueryFailure("unavailable")
    return BookDetail(id, book.string("title") ?: "", book.string("creator") ?: "", book.string("isbn"),
        detail.obj("currentReading")?.string("status") ?: "", detail.obj("holding")?.let(BookHolding::of), BookHeads.of(detail.obj("heads")),
        Json.write(detail))
}

/**
 * Sets the person's copy of the book [id] to [holding], the reading plan unchanged. With [expect] (the
 * [BookHeads.holding] the person saw), a copy changed since is not overwritten.
 */
fun DomainCommand.Companion.setHolding(id: String, holding: BookHolding, expect: String? = null): DomainCommand = DomainCommand(BOOKS, "setHolding",
    Json.write(mapOf("id" to id, "ownership" to holding.ownership, "format" to holding.format, "via" to holding.via, "place" to holding.place) +
        (expect?.let { mapOf("expect" to it) } ?: mapOf())))

/** The value of a `reading.books` query, out of the envelope that dates it (`{"revision","value"}`). */
private suspend fun ColophonSession.booksValue(name: String, arguments: Map<String, Any?>): Map<String, Any?> =
    objectValue(BOOKS, name, arguments).obj("value") ?: throw DomainQueryFailure("unavailable")

/** Every `books` row, all pages. */
internal suspend fun ColophonSession.bookRows(arguments: Map<String, Any?> = mapOf()): List<Map<String, Any?>> = readingWhole {
    val rows = ArrayList<Map<String, Any?>>()
    var cursor: String? = null
    do {
        val page = booksValue("books", arguments + mapOf("limit" to 100) + (cursor?.let { mapOf("cursor" to it) } ?: mapOf()))
        rows += objects(page.list("rows") ?: throw DomainQueryFailure("unavailable"))
        cursor = page.string("next")
    } while (cursor != null)
    rows
}
