package com.luff.colophon.session

import kotlinx.coroutines.runBlocking
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What apps and agents suggest: shown whole, answered as shown, and told apart from what another device decided. */
class SuggestionsTest {
    private val spaces = listOf("notes", "reading.books", "library")
    private val books = "reading.books"

    private suspend fun PhonesAtAHome.sync(vararg phones: PhonesAtAHome.Phone) =
        repeat(3) { for (phone in phones) { pass(1000); phone.session.syncNow(); relay.tick() } }
    /** A phone that made the library, and a tablet let in, which suggests. */
    private suspend fun PhonesAtAHome.phoneAndTablet(): Pair<PhonesAtAHome.Phone, PhonesAtAHome.Phone> {
        val phone = Phone("Phone", spaces); val tablet = Phone("Tablet", spaces)
        val address = library(phone)
        tablet.flow.start(); tablet.flow.askAnotherDevice(address)
        phone.flow.allow(assertNotNull(phone.flow.read(tablet.waiting.code, RequestSource.CAMERA), "${phone.flow.letInProblem.value}"))
        sync(phone)
        tablet.flow.checkAgain()
        sync(tablet, phone, tablet)
        for (one in listOf(phone, tablet)) one.session.stopSync()
        return phone to tablet
    }
    private suspend fun write(phone: PhonesAtAHome.Phone, kind: String, fields: Map<String, Any?>) {
        phone.session.perform(DomainCommand(books, kind, Json.write(fields)), phone.session.observedRevision)
    }
    private suspend fun suggest(phone: PhonesAtAHome.Phone, kind: String, fields: Map<String, Any?>, namespace: String = books) {
        phone.session.propose(DomainCommand(namespace, kind, Json.write(fields)), phone.session.observedRevision)
    }
    private suspend fun rows(phone: PhonesAtAHome.Phone): List<LibrarySuggestion> =
        phone.flow.suggestions().also { assertTrue(it.complete, "$it") }.rows

    @Test(timeout = 300_000)
    fun aBookChangeIsShownWholeAndOnlyWhatWasShownIsSigned() = runBlocking<Unit> {
        val test = PhonesAtAHome("suggested-books")
        try {
            val (phone, tablet) = test.phoneAndTablet()
            write(phone, "addBook", mapOf("id" to "b", "title" to "Old title", "creator" to "A. Reader"))
            write(phone, "addNote", mapOf("id" to "n", "book" to "b", "text" to "First note"))
            test.sync(phone, tablet)
            suggest(tablet, "addBook", mapOf("id" to "new", "title" to "Du\u202ene\u200b", "creator" to "Frank Herbert"))
            suggest(tablet, "editBook", mapOf("id" to "b", "isbn" to null, "title" to "Remove"))
            suggest(tablet, "editNote", mapOf("id" to "n", "text" to "A better line\nISBN — Remove"))
            suggest(tablet, "addBook", mapOf("id" to "odd", "title" to "Odd", "creator" to "X", "example.extra" to "y"))
            suggest(tablet, "colophon.suggest", mapOf("from" to mapOf("pairing" to "ab".repeat(16), "name" to "Chat"), "children" to
                listOf(mapOf("kind" to "addNote", "payload" to mapOf("id" to "asked", "book" to "b", "text" to "Ask June")))))
            suggest(tablet, "colophon.suggest", mapOf("children" to listOf(
                mapOf("kind" to "addBook", "payload" to mapOf("id" to "two", "title" to "Emma", "creator" to "Jane Austen")),
                mapOf("kind" to "addNote", "payload" to mapOf("id" to "why", "book" to "two", "text" to "For June")))))
            test.sync(tablet, phone)

            val shown = rows(phone)
            assertEquals("Add book\nTitle — \"Du\\u{202e}ne\\u{200b}\"\nAuthor — \"Frank Herbert\"", shown.single { "Herbert" in it.line.orEmpty() }.line)
            val edit = shown.single { it.kind == "editBook" }
            assertEquals("Edit book\n\"Old title\" by \"A. Reader\"\nTitle — \"Remove\"\nISBN — Remove", edit.line)
            val note = shown.single { it.kind == "editNote" }
            assertTrue(note.canAccept && "New text — \"A better line\\nISBN — Remove\"" in note.line!!, "$note")
            assertFalse(shown.single { it.kind == "colophon.suggest" }.canAccept, "several changes at once are for the app that shows them")
            val asked = shown.single { it.kind == "addNote" }
            assertTrue(asked.canAccept && "calls itself “Chat”" in asked.from, "$asked")
            // A field this review has no words for is never signed unseen.
            val odd = shown.single { it.kind == "addBook" && "Herbert" !in it.line.orEmpty() }
            assertFalse(odd.canAccept)
            phone.flow.accept(odd)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.CouldNotFinish, phone.flow.notice.value)
            assertTrue(rows(phone).any { it.id == odd.id })

            // The note changes under the question: the yes was for something else.
            write(phone, "editNote", mapOf("id" to "n", "text" to "Changed during review"))
            phone.flow.accept(note)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.CouldNotFinish, phone.flow.notice.value)
            val again = rows(phone).single { it.id == note.id }
            assertTrue("Changed during review" in again.line!!, "$again")
            phone.flow.accept(again)
            assertNull(phone.flow.notice.value)
            phone.flow.decline(odd)
            assertNull(phone.flow.notice.value)
            assertTrue(rows(phone).none { it.id in setOf(note.id, odd.id) })
            assertEquals("A better line\nISBN — Remove", phone.session.objectValue(books, "note", mapOf("id" to "n")).obj("value")?.get("text"))
        } finally { test.close() }
    }

    @Test(timeout = 300_000)
    fun anAnswerSaysWhatTheLibraryDecided() = runBlocking<Unit> {
        val test = PhonesAtAHome("suggested-answers")
        try {
            val (phone, tablet) = test.phoneAndTablet()
            // Its record is later than the tablet's by then: the tablet's earlier answer is the one that stands.
            suspend fun phoneWritesMore(id: String) = write(phone, "addBook", mapOf("id" to id, "title" to id, "creator" to "Y"))
            for (id in listOf("one", "two", "three", "four")) suggest(tablet, "addBook", mapOf("id" to id, "title" to id, "creator" to "X"))
            test.sync(tablet, phone)
            val shown = rows(phone)
            assertEquals(4, shown.size)
            fun row(id: String) = shown.single { "\"$id\"" in it.line!! }
            suspend fun declinedOnTheTablet(row: LibrarySuggestion) {
                tablet.session.resolve(tablet.session.suggestions(books).filter { it.id == row.id }, false, tablet.session.observedRevision)
                test.sync(tablet)
            }
            // The tablet said no first; this phone doesn't know yet.
            declinedOnTheTablet(row("one"))
            phoneWritesMore("more")
            phone.flow.accept(row("one"))
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.SuggestionChanged(accepted = false), phone.flow.notice.value)

            declinedOnTheTablet(row("two"))
            phoneWritesMore("again")
            val answers = phone.flow.answer(listOf(row("two"), row("three"), row("one")), accept = true)
            assertEquals(mapOf(row("two").id to SuggestionAnswer.Differs(accepted = false), row("three").id to SuggestionAnswer.Settled,
                row("one").id to SuggestionAnswer.NotAnswered(null)), answers)
            assertNull(phone.flow.notice.value)

            phone.online = false
            phone.flow.decline(row("four"))
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.SuggestionUnconfirmed, phone.flow.notice.value)
            assertTrue(rows(phone).isEmpty(), "saved here")
            phone.session.lock()
            assertEquals(LibrarySuggestions(listOf(), complete = false), phone.flow.suggestions(), "a library that can't be read is not an empty list")
        } finally { test.close() }
    }

    @Test(timeout = 300_000)
    fun anAppAndItsPlaceAsTheDefaultAreOneChoice() = runBlocking<Unit> {
        val test = PhonesAtAHome("suggested-app")
        try {
            val (phone, tablet) = test.phoneAndTablet()
            val mine = LibraryApp(tablet.session.memberId!!, "Blue\u202ebird", "Example", "bluebird://record/{namespace}/{kind}/{id}")
            suspend fun offer(app: LibraryApp) = tablet.session.propose(DomainCommand.libraryApp(app), tablet.session.observedRevision)
            // What a row can't put in words is never signed from here.
            suggest(tablet, "future", mapOf("id" to "x"), namespace = "notes")
            test.sync(tablet, phone)
            val unknown = rows(phone).single()
            assertFalse(unknown.canAccept || unknown.copy(namespace = "library", line = "A title").canAccept, "$unknown")
            phone.flow.accept(unknown)
            assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.CouldNotFinish, phone.flow.notice.value)
            phone.flow.decline(unknown)
            test.sync(phone, tablet)
            offer(mine)
            tablet.session.propose(DomainCommand.libraryDefault("listening.podcasts", mine.id), tablet.session.observedRevision)
            test.sync(tablet, phone)
            val both = rows(phone).single()
            assertEquals("Add this app and open podcasts with Blue bird by Example", both.line)
            assertEquals("Taupe on Tablet", both.from)

            // The details are answered elsewhere while the question shows, and offered anew: not what the person saw.
            val original = phone.session.suggestions("library")
            phone.session.resolve(original.filter { it.kind == "app" }, false, phone.session.observedRevision)
            test.sync(phone, tablet)
            offer(mine)
            test.sync(tablet, phone)
            phone.flow.accept(both)
            assertNotNull(phone.flow.notice.value)
            assertNull(phone.session.selectedAppId("listening.podcasts"))
            val anew = rows(phone).single()
            phone.flow.accept(anew)
            assertNull(phone.flow.notice.value)
            assertEquals(mine, phone.session.defaultApp("listening.podcasts"))
            assertTrue(rows(phone).isEmpty())
            // The first details were declined, the default accepted.
            assertEquals<SuggestionOutcome>(SuggestionOutcome.Split(detailsAccepted = false), phone.session.worker.suggestionOutcome("library",
                original.single { it.kind == "default" }.id, original.single { it.kind == "app" }.id, accept = true))

            test.sync(phone, tablet)
            offer(mine.copy(link = "elsewhere://record/{namespace}/{kind}/{id}"))
            test.sync(tablet, phone)
            val moved = rows(phone).single()
            assertEquals("Blue bird by Example changed how it opens items", moved.line)
            phone.flow.decline(moved)
            assertNull(phone.flow.notice.value)
            assertEquals(mine, phone.session.defaultApp("listening.podcasts"))
        } finally { test.close() }
    }
}
