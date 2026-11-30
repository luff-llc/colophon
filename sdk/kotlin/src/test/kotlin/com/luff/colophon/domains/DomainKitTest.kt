package com.luff.colophon.domains

import com.luff.colophon.books.AddBook
import com.luff.colophon.books.BooksQuery
import com.luff.colophon.notes.CreateNotebook
import com.luff.colophon.notes.NotebooksQuery
import com.luff.colophon.podcasts.Follow
import com.luff.colophon.podcasts.ShowsQuery
import com.luff.colophon.saved.Capture
import com.luff.colophon.saved.ItemsQuery
import com.luff.colophon.session.Json
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails

class DomainKitTest {
    private fun fixture(path: String) =
        Json.parse(File(System.getProperty("colophon.repo"), "conformance/$path.json").readText())

    @Test fun sharedCommandPayloadsRoundTripThroughTypedCommands() {
        val cases = objectFields(fixture("domain-kits/commands"))
        fun payload(ns: String) = objectFields(cases.getValue(ns)).getValue("payload")
        val commands = listOf(
            AddBook.decode(payload("reading.books")).domainCommand(),
            Follow.decode(payload("listening.podcasts")).domainCommand(),
            Capture.decode(payload("reading.saved")).domainCommand(),
            CreateNotebook.decode(payload("notes")).domainCommand(),
        )
        for (command in commands) {
            val vector = objectFields(cases.getValue(command.namespace))
            assertEquals(vector["kind"], command.kind)
            assertEquals(vector["payload"], Json.parse(command.payloadJson))
        }
        assertEquals(mapOf("id" to "b", "consumption" to null),
            Capture(id = "b", consumption = DomainNullable(null)).wireValue)
    }

    private fun <T> firstPage(path: String, decode: (String) -> DomainResult<DomainPage<T>>): List<T> {
        val doc = fixture("0.3/$path")
        val queries = (if (doc is Map<*, *>) doc["queries"] else doc) as List<*>
        val row = objectFields(queries.first())
        val envelope = objectFields(row["result"] ?: row["expected"])
        val result = decode(Json.write(envelope)) as DomainResult.Success
        assertEquals(envelope["revision"], result.revision)
        assertEquals(decode(result.toJson()), result)
        return result.value.rows
    }

    @Test fun queryResultsMatchSwift() {
        assertEquals("b", firstPage("reading.books/expected", BooksQuery()::decodeResult).single().id)
        assertEquals("show", firstPage("listening.podcasts.expected", ShowsQuery()::decodeResult).single().id)
        assertEquals("item", firstPage("reading.saved", ItemsQuery()::decodeResult).single().id)
        assertEquals(0, firstPage("notes", NotebooksQuery()::decodeResult).size)
        assertEquals(DomainResult.Failure("staleCursor"),
            ItemsQuery().decodeResult("""{"value":{"ok":false,"reason":"staleCursor"}}"""))
        assertFails { BooksQuery().decodeResult("""{"revision":"r","value":{"rows":[{}],"total":1}}""") }
    }
}
