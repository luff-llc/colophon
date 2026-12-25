package com.luff.colophon.books

import com.luff.colophon.booksImportPreviewFiles
import com.luff.colophon.session.ColophonSession
import com.luff.colophon.session.DomainCommand
import com.luff.colophon.session.Json
import com.luff.colophon.session.SessionError
import com.luff.colophon.session.list
import com.luff.colophon.session.long
import com.luff.colophon.session.obj
import com.luff.colophon.session.objects
import com.luff.colophon.session.string
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream

/**
 * A book export (Goodreads, StoryGraph, Booklist, a saved Amazon list or cart page or Douban page, HTML or
 * `.webarchive`, or Amazon's Kindle data folder) read into what an import screen shows, and the books the person keeps
 * written into `reading.books`. This uses the same books module (`colophon_books::exports`) as `colophon import books`.
 * Existing books keep their data, including books matched across sources, and removed books stay removed.
 */
object BooksImport {
    /** One book in an export, as the import screen lists it. */
    data class Candidate(
        val id: String,
        val row: Int?,
        val title: String,
        val creator: String,
        val isbn: String?,
        /** Amazon's identifier, for a book from an Amazon page or the Kindle data. */
        val asin: String?,
        /** `wantToRead`, `reading`, `finished`, … or `unplanned`. */
        val status: String,
        val started: String?,
        val finished: String?,
        /** Where the export says the copy is kept ([BookPlace]). */
        val place: String?,
        /** Notes and highlights that come with it. */
        val notes: Int,
        /** The library already has this book; importing it adds nothing. */
        val alreadyInLibrary: Boolean,
        /** The library's own ID for it, when it has it. */
        val libraryId: String?,
    )

    /** What an export holds, before anything is written. */
    data class Preview(
        /** `booklist-csv`, `goodreads-csv`, … */
        val format: String,
        val candidates: List<Candidate>,
        /** Rows that could not be read, as the core describes them, one line each. */
        val issues: List<String>,
        /** The core's whole answer, for a screen that shows more. */
        val json: String,
    )

    /** What an apply wrote. */
    data class Result(
        /** Writes sent: books added, plans and holdings set, notes added. */
        val written: Int,
        /** Books added to the library. */
        val added: Int,
        /** Books kept that the library already had, under this ID or another source's. */
        val alreadyInLibrary: Int = 0,
        /** Books the person once removed: they stay removed. */
        val removedLeftAlone: Int = 0,
    )

    /** Reads [data] and marks each book the library already has. Nothing is written. */
    suspend fun preview(data: ByteArray, session: ColophonSession): Preview = preview(export(data), session)

    /**
     * Reads an export that comes as several files (Amazon's Kindle data folder: each file's path inside the folder and its
     * bytes) and marks each book the library already has. Nothing is written.
     */
    suspend fun preview(files: Map<String, ByteArray>, session: ColophonSession): Preview = preview(export(files), session)

    /**
     * Writes the books the person kept ([chosen]: candidate IDs, or null for all), in batches. The core decides every write
     * against the library as it is now, and again when the library changes meanwhile: a book it has is not added again, a
     * plan or holding the person set is left alone, a removed book stays removed. Running it twice adds nothing twice. A
     * batch that stops part way is a [com.luff.colophon.session.BatchInterruption]; what came before it is kept.
     */
    suspend fun apply(data: ByteArray, chosen: Collection<String>?, session: ColophonSession): Result = apply(export(data), chosen, session)

    /** [apply] for an export that comes as several files. */
    suspend fun apply(files: Map<String, ByteArray>, chosen: Collection<String>?, session: ColophonSession): Result =
        apply(export(files), chosen, session)

    /** An export's files, their byte lengths and all their bytes in that order, as the core reads them. */
    private class Export(val names: List<String>, val lengths: List<UInt>, val data: ByteArray)
    private fun export(data: ByteArray) = Export(listOf(""), listOf(data.size.toUInt()), data)
    private fun export(files: Map<String, ByteArray>): Export {
        val names = files.keys.sorted()
        return Export(names, names.map { files.getValue(it).size.toUInt() },
            ByteArrayOutputStream().also { out -> names.forEach { out.write(files.getValue(it)) } }.toByteArray())
    }

    private suspend fun preview(export: Export, session: ColophonSession): Preview {
        val rows = Json.write(session.bookRows())
        return decode(withContext(Dispatchers.Default) { booksImportPreviewFiles(export.names, export.lengths, export.data, rows) })
    }

    private fun decode(answer: String): Preview {
        val value = Json.obj(answer) ?: throw SessionError.InvalidCommand()
        return Preview(
            format = value.string("format") ?: "",
            candidates = objects(value["candidates"]).map { c ->
                Candidate(c.string("id") ?: "", c.long("row")?.toInt(), c.string("title") ?: "", c.string("creator") ?: "", c.string("isbn"),
                    c.string("asin"), c.string("status") ?: "unplanned", c.string("started"), c.string("finished"),
                    c.obj("holding")?.string("place"), c.long("notes")?.toInt() ?: 0, c["alreadyInLibrary"] == true,
                    c.obj("match")?.string("inLibrary"))
            },
            issues = value.list("issues").orEmpty().map { issue ->
                (issue as? Map<*, *>)?.let { it["detail"] as? String ?: it["reason"] as? String } ?: issue as? String ?: Json.write(issue)
            },
            json = answer,
        )
    }

    private suspend fun apply(export: Export, chosen: Collection<String>?, session: ColophonSession): Result {
        session.restore()
        val lease = session.context
        val kept = Json.write(chosen?.toList())
        var first: Result? = null
        var written = 0
        var added = 0
        var stale = 0
        while (true) {
            if (session.context != lease) throw SessionError.DestinationChanged()
            if (!session.hasUsableContent) throw SessionError.NotReady()
            var from = session.observedRevision
            val plan = Json.obj(session.worker.booksImportPlan(export.names, export.lengths, export.data, kept)) ?: throw SessionError.InvalidCommand()
            val books = plan.obj("report")?.obj("books").orEmpty()
            fun count(name: String) = books.long(name)?.toInt() ?: 0
            val was = first ?: Result(0, 0, count("unchanged") + count("matched"), count("removedLeftAlone")).also { first = it }
            try {
                for (batch in objects(plan["writes"]).chunked(ColophonSession.MAXIMUM_BATCH_COUNT)) {
                    val commands = batch.map { DomainCommand(BOOKS, it.string("kind") ?: throw SessionError.InvalidCommand(), Json.write(it["input"])) }
                    session.perform(commands, from)
                    from = session.observedRevision
                    written += commands.size
                    added += commands.count { it.kind == "addBook" }
                }
                return was.copy(written = written, added = added)
            } catch (e: SessionError.StaleRevision) {
                // The library changed since the plan (another device's records arrived): plan again on what it holds now.
                if (++stale > 5) throw e
            }
        }
    }
}
