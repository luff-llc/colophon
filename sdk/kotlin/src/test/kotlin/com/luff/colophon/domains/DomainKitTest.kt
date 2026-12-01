package com.luff.colophon.domains

import com.luff.colophon.books.AddBook
import com.luff.colophon.books.BooksQuery
import com.luff.colophon.notes.CreateNotebook
import com.luff.colophon.notes.NotebooksQuery
import com.luff.colophon.podcasts.Follow
import com.luff.colophon.podcasts.ShowsQuery
import com.luff.colophon.saved.Capture
import com.luff.colophon.saved.ItemsQuery
import com.luff.colophon.saved.SourcesQuery
import com.luff.colophon.saved.SourcesQueryKind
import com.luff.colophon.session.Json
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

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
        assertEquals(DomainResult.Failure(DomainQueryFailure.StaleCursor),
            ItemsQuery().decodeResult("""{"value":{"ok":false,"reason":"staleCursor"}}"""))
        assertFailsWith<DomainWireException> {
            BooksQuery().decodeResult("""{"revision":"r","value":{"rows":[{}],"total":1}}""")
        }
    }

    private fun decoder(namespace: String, query: String): (String) -> DomainResult<*> = when ("$namespace/$query") {
        "reading.books/books" -> BooksQuery()::decodeResult
        "reading.saved/sources" -> SourcesQuery(item = "item", kind = SourcesQueryKind.`versions`)::decodeResult
        else -> error("No decoder for $namespace/$query")
    }

    @Test fun sharedValueFixturesDecodeToTheSameNormalisedValue() {
        val doc = objectFields(fixture("domain-kits/values"))
        for (case in wireList(doc.getValue("accepted")).map(::objectFields)) {
            val decode = decoder(wireString(case["namespace"]), wireString(case["query"]))
            val result = decode(Json.write(case["result"]))
            assertEquals(case["normalized"] ?: case["result"], Json.parse(result.toJson()), wireString(case["name"]))
        }
        for (case in wireList(doc.getValue("rejected")).map(::objectFields)) {
            val decode = decoder(wireString(case["namespace"]), wireString(case["query"]))
            assertFailsWith<DomainWireException>(wireString(case["name"])) { decode(wireString(case["text"])) }
        }
    }

    @Test fun everyEnumCaseDecodesAndAnUnknownCaseIsATypedError() {
        val folders = mapOf("reading.books" to "books", "reading.saved" to "saved",
            "listening.podcasts" to "podcasts", "notes" to "notes")
        for ((namespace, types) in objectFields(fixture("domain-kits/enums"))) {
            for ((name, values) in objectFields(types)) {
                val type = Class.forName("com.luff.colophon.${folders.getValue(namespace)}.$name")
                val companion = type.getField("Companion").get(null)
                val decode = companion.javaClass.getMethod("decode", Any::class.java)
                for (value in wireList(values)) {
                    assertEquals(value, (decode.invoke(companion, value) as DomainWire).wireValue)
                }
                val failure = assertFails { decode.invoke(companion, "notACase") }
                assertTrue(failure.cause is DomainWireException, "$name: $failure")
            }
        }
    }

    @Test fun missingFieldsAndNullsFollowTheSharedPolicy() {
        // A missing required field is the kit's error, not NoSuchElementException.
        assertFailsWith<DomainWireException> { AddBook.decode(mapOf("id" to "b", "title" to "T")) }
        assertFailsWith<DomainWireException> { BooksQuery().decodeResult("""{"revision":"r","value":{"rows":[]}}""") }
        assertFailsWith<DomainWireException> { BooksQuery().decodeResult("""{"value":{"rows":[],"total":0}}""") }
        // An optional field given as null is absent; a nullable patch field keeps null as a value.
        val added = AddBook.decode(mapOf("id" to "b", "title" to "T", "creator" to "W", "isbn" to null, "pages" to null))
        assertEquals(DomainNullable(null), added.isbn)
        assertEquals(mapOf("id" to "b", "title" to "T", "creator" to "W", "isbn" to null, "pages" to null), added.wireValue)
        val query = BooksQuery.decode(mapOf("cursor" to null, "search" to null))
        assertNull(query.cursor)
        assertEquals(emptyMap(), query.wireValue)
        // A page without a next cursor omits it.
        assertEquals(mapOf("rows" to emptyList<Any?>(), "total" to 0L), DomainPage<Any?>(emptyList(), null, 0L).wireValue)
        assertFailsWith<DomainWireException> { wireNumber(Double.POSITIVE_INFINITY) }
    }
}
