package com.luff.colophon.books

import com.luff.colophon.HttpAnswer
import com.luff.colophon.session.ColophonSession
import com.luff.colophon.session.Device
import com.luff.colophon.session.DomainCommand
import com.luff.colophon.session.HomeTransport
import com.luff.colophon.session.HomeTransportException
import com.luff.colophon.session.SessionPhase
import com.luff.colophon.session.WriteReceipt
import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Books as an Android app uses them: where a copy is, what changed, an import that keeps the person's own, and a lookup that fills blanks. */
class BooksTest {
    private suspend fun ColophonSession.write(command: DomainCommand) =
        (perform(command, observedRevision) as WriteReceipt.Saved).operationId
    private suspend fun ColophonSession.edit(kind: String, json: String) = write(DomainCommand(BOOKS, kind, json))

    private fun books(body: suspend (Device, ColophonSession) -> Unit) = runBlocking<Unit> {
        val d = Device(namespaces = listOf(BOOKS))
        try {
            d.session.create()
            assertEquals(SessionPhase.Ready, d.session.phase, d.describe())
            body(d, d.session)
        } finally { d.close() }
    }

    @Test fun aPlaceIsApartFromThePlanAndOnlyWhatChangedIsReadAgain() = books { d, s ->
        s.edit("addBook", """{"id":"b1","title":"Middlemarch","creator":"George Eliot"}""")
        s.edit("addBook", """{"id":"b2","title":"Emma","creator":"Jane Austen"}""")
        s.edit("setPlan", """{"id":"b1","status":"reading"}""")
        val seen = s.compactBooks().associate { it.id to it.heads }
        assertTrue(s.changedBooks(seen).changed.isEmpty())

        val copy = BookHolding("owned", "print", place = BookPlace.AWAY)
        val operation = s.write(DomainCommand.setHolding("b1", copy))
        val row = s.changedBooks(seen).changed.single()
        assertEquals(listOf("b1", "away", "owned", "reading"), listOf(row.id, row.place, row.ownership, row.status))
        assertEquals(seen.getValue("b1").copy(holding = operation, activity = operation), row.heads)
        val detail = s.book("b1")
        assertEquals(copy, detail.holding)
        assertEquals(row.heads, detail.heads)

        for (bad in listOf("x".repeat(257), "  "))
            assertFails { s.write(DomainCommand.setHolding("b1", copy.copy(place = bad))) }
        s.refresh()
        assertEquals("away", s.book("b1").holding?.place, d.describe())
        s.write(DomainCommand.setHolding("b1", copy.copy(place = null), expect = row.heads.holding))
        assertNull(s.compactBooks().first { it.id == "b1" }.place)
        s.edit("deleteBook", """{"id":"b2"}""")
        assertEquals(setOf("b2"), s.changedBooks(seen).removed)
    }

    private val export = """
        index,Title,Author,Format,Status,Ownership,Added date,Started date,Finished date,Archived
        1,Middlemarch,George Eliot,Paperback,Read in 2019,Owned,2018-01-02,,,
        2,Emma,Jane Austen,Kindle,Reading,Owned,,2026-11-01,,
        3,Der Prozess,Franz Kafka,,At Hand,,,,,
        4,Some list,,,Reading Lists,,,,,
        5,Persuasion,Jane Austen,,Reading,,,,,
    """.trimIndent().toByteArray()

    @Test fun anImportShowsFirstThenAddsOnlyWhatWasKeptAndNeverOverwrites() = books { d, s ->
        s.edit("addBook", """{"id":"mine","title":"Emma","creator":"Austen, Jane"}""")
        val stored = d.medium.listing().size
        val preview = BooksImport.preview(export, s)
        assertEquals("booklist-csv", preview.format)
        assertEquals(listOf("mine"), preview.candidates.mapNotNull { it.libraryId })
        assertEquals(BookPlace.AT_HAND, preview.candidates.first { it.title == "Der Prozess" }.place)
        assertTrue(preview.issues.isNotEmpty(), "the reading-list row is explained")
        assertEquals(stored, d.medium.listing().size, "a preview writes nothing")

        val ids = preview.candidates.associate { it.title to it.id }
        val kept = listOf("Middlemarch", "Emma", "Der Prozess").map(ids::getValue)
        assertEquals(2, BooksImport.apply(export, kept, s).added)
        val rows = s.compactBooks().associateBy { it.title }
        assertEquals(setOf("Middlemarch", "Emma", "Der Prozess"), rows.keys)
        assertEquals("finished", rows.getValue("Middlemarch").status)
        assertEquals("reading", rows.getValue("Emma").status, "a matched book without a plan gets the export's")
        assertEquals("unplanned" to BookPlace.AT_HAND, rows.getValue("Der Prozess").let { it.status to it.place })

        // The person's own change, and a book they removed, stay as they left them.
        s.edit("setPlan", """{"id":"${ids["Middlemarch"]}","status":"abandoned"}""")
        s.edit("deleteBook", """{"id":"${ids["Der Prozess"]}"}""")
        assertEquals(BooksImport.Result(0, 0, alreadyInLibrary = 2, removedLeftAlone = 1), BooksImport.apply(export, kept, s))
        assertEquals("abandoned", s.book(ids.getValue("Middlemarch")).status)
        assertEquals(1, BooksImport.apply(export, null, s).added)
        assertEquals(setOf("Middlemarch", "Emma", "Persuasion"), s.compactBooks().map { it.title }.toSet())
        // Also a book the export only matched, under the person's own ID.
        s.edit("deleteBook", """{"id":"mine"}""")
        assertEquals(BooksImport.Result(0, 0, alreadyInLibrary = 2, removedLeftAlone = 2), BooksImport.apply(export, null, s))
        assertEquals(setOf("Middlemarch", "Persuasion"), s.compactBooks().map { it.title }.toSet())
    }

    @Test fun aLookupRanksFillsBlanksOnlyAndAPickKeepsThePersonsWords() = books { _, s ->
        val asked = java.util.Collections.synchronizedList(ArrayList<String>())
        val openLibrary = """{"docs":[
            {"key":"/works/OL9W","title":"Something Else","author_name":["Nobody"],"cover_i":9},
            {"key":"/works/OL1W","title":"活着","author_name":["余华"],"cover_i":12,"isbn":["9787506365437"],"first_publish_year":1993}]}"""
        val google = """{"items":[{"id":"g1","volumeInfo":{"title":"活着","authors":["余华"],"pageCount":191,
            "industryIdentifiers":[{"type":"ISBN_13","identifier":"9787506365437"}],"imageLinks":{"thumbnail":"http://books.google.com/x?id=g1"}}}]}"""
        val web = HomeTransport { r ->
            asked += r.url
            HttpAnswer(200u, listOf(), (if ("openlibrary" in r.url) openLibrary else google).toByteArray())
        }
        val lookup = BookLookup(googleKey = "KEY", transport = web)
        val found = lookup.search(BookLookup.Query("活着", "余华 著", "9787506365437"))
        val best = found.editions.first()
        assertEquals(BookLookup.Confidence.SURE, best.confidence)
        assertEquals(listOf("openlibrary", "google"), best.covers.map { it.source })
        assertEquals(BookLookup.Confidence.UNSURE, found.editions.last().confidence)
        assertTrue(best.automatic && asked.all { it.startsWith("https://") })

        s.edit("addBook", """{"id":"blank","title":"活着","creator":"余华 著","publicationYear":2012}""")
        s.edit("addBook", """{"id":"other","title":"Unknown Book","creator":"A. Writer"}""")
        s.edit("addBook", """{"id":"covered","title":"Another Book","creator":"B. Writer","coverID":5}""")
        val before = s.compactBooks()
        val dry = lookup.fill(s, dryRun = true)
        assertNull(dry.filled.single().receipt)
        assertEquals(before, s.compactBooks())
        val report = lookup.fill(s, checkFilled = true)
        assertEquals(listOf("blank"), report.filled.map { it.id })
        assertEquals(12L, report.filled.single().set["coverID"])
        assertTrue("publicationYear" !in report.filled.single().set, "the person's own year stays")
        assertEquals(listOf("other"), report.needsALook.map { it.id })
        assertEquals(listOf("covered"), report.doubtful.map { it.id })
        assertTrue(report.failures.isEmpty(), "${report.failures}")

        // A person picks an edition, with its other cover.
        assertNotNull(lookup.pick(s, "blank", best, best.covers.last()))
        val book = s.book("blank")
        assertEquals("活着" to "余华 著", book.title to book.creator)
        assertTrue("\"publicationYear\":1993" in book.json && "books.google.com" in book.json, book.json)

        // A source that fails is named without its address, and nothing is lost.
        val down = BookLookup("KEY", HomeTransport { if ("google" in it.url) throw HomeTransportException.Offline(it.url) else web.send(it) })
        val partial = down.search(BookLookup.Query("活着", "余华"))
        assertEquals(listOf("google was not reached"), partial.failures)
        assertEquals(BookLookup.Confidence.LIKELY, partial.editions.first().confidence)
    }
}
