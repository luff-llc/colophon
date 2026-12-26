package com.luff.colophon.session

import kotlinx.coroutines.CancellationException
import java.math.BigDecimal
import java.text.NumberFormat

/**
 * A suggested change to `reading.books`, written out whole for the person: the book as it is now and every field that would
 * change, each on its own line. What can't be shown whole, or was made from an older version, can only be declined.
 */
internal class BookReview(private val suggestion: Suggestion, private val session: ColophonSession) {
    private val lines = ArrayList<String>()
    private val shown = hashSetOf("id")
    private var heads = listOf<String>()
    private val fields: Map<String, Any?> = Json.obj(suggestion.payloadJson).orEmpty()

    private suspend fun read(name: String, id: String): Map<String, Any?>? =
        try { session.objectValue(BOOKS, name, mapOf("id" to id)).obj("value") } catch (e: CancellationException) { throw e } catch (_: Exception) { null }
    /** Only the library's own "not found" says there is none: a failed read doesn't. */
    private suspend fun isNew(name: String, id: String): Boolean =
        try { session.objectValue(BOOKS, name, mapOf("id" to id)); false }
        catch (e: CancellationException) { throw e } catch (e: DomainQueryFailure) { e.reason == "notFound" } catch (_: Exception) { false }

    private fun show(key: String, label: String) {
        if (key !in fields) return
        val text = when (val value = fields[key]) {
            null -> "Remove"
            is String -> quoted(value)
            is Number -> whole(value) ?: return
            else -> return
        }
        lines += "$label — $text"
        shown += key
    }
    private fun whole(value: Number): String? = BigDecimal(value.toString()).stripTrailingZeros().takeIf { it.scale() <= 0 }?.toPlainString()

    suspend fun review(row: LibrarySuggestion): LibrarySuggestion {
        val action = when (suggestion.kind) {
            "addBook" -> "Add book"
            "editBook" -> "Edit book"
            "addNote" -> "Add note"
            "editNote" -> "Edit note"
            "setPlan" -> "Change reading plan"
            "setHolding" -> "Change book ownership"
            "position" -> "Change reading position"
            "resolveNote" -> "Choose a note version"
            "resolvePlan" -> "Choose a reading plan"
            else -> "Change a book"
        }
        lines += action
        val problem = change()
        if (problem != null) return row.copy(reviewedHeads = heads, line = if (problem.isEmpty()) "$action\n$NOT_WHOLE" else (lines + problem).joinToString("\n"))
        val summary = lines.joinToString("\n")
        // Never offer to accept a shortened preview.
        if (!shown.containsAll(fields.keys) || summary.length > MOST) return row.copy(reviewedHeads = heads, line = "$action\n$NOT_WHOLE")
        return row.copy(reviewedHeads = heads, line = summary, bookReviewed = true)
    }

    /** Null when every line was read; otherwise why it can't be accepted ("" where it can't be shown). */
    private suspend fun change(): String? {
        val kind = suggestion.kind
        val id = (fields["id"] as? String)?.takeIf { it.isNotEmpty() } ?: return ""
        if (kind == "addBook") {
            if (!isNew("book", id) || fields["title"] !is String || fields["creator"] !is String) return ""
        } else {
            var note: Map<String, Any?>? = null
            val bookId = when (kind) {
                "editNote", "resolveNote" -> read("note", id)?.also { note = it }?.string("book") ?: return ""
                "addNote" -> { shown += "book"; fields.string("book")?.takeIf { isNew("note", id) } ?: return "" }
                else -> id
            }
            val detail = read("book", bookId) ?: return ""
            val book = detail.obj("book")?.takeIf { it["id"] == bookId } ?: return ""
            val current = detail.obj("heads") ?: return ""
            val title = book.string("title") ?: return ""
            val author = book.string("creator") ?: return ""
            heads = listOf(current.string("metadata") ?: return "")
            lines += if (author.isEmpty()) quoted(title) else "${quoted(title)} by ${quoted(author)}"
            // The version the change is about; [none]: there may be none yet.
            var head: String? = null
            var none = false
            fun version(key: String) { head = current.string(key); none = key in current && current[key] == null }
            when (kind) {
                "addNote" -> none = true
                "editBook" -> head = current.string("metadata")
                "editNote" -> {
                    val info = note?.obj("note")?.takeIf { it["id"] == id } ?: return ""
                    val text = note?.string("text") ?: return ""
                    if (note?.obj("extensions")?.isEmpty() != true || (note?.get("alternativeCount") as? Number)?.toDouble() != 0.0)
                        return "Review this note in the app where it was written."
                    head = info.string("revision")
                    lines += "Current note — ${quoted(text)}"
                }
                "setPlan" -> {
                    version("plan")
                    val plan = PLANS[fields["status"]] ?: return ""
                    shown += "status"
                    (fields["reread"] as? Boolean)?.let { if (it) lines += "Start a new reading"; shown += "reread" }
                    lines += plan
                    show("started", "Started")
                    show("finished", "Finished")
                }
                "setHolding" -> {
                    head = current.string("holding"); none = current["holding"] == null
                    show("ownership", "Ownership")
                    show("format", "Format")
                    show("via", "From")
                    show("place", "Location")
                }
                "position" -> {
                    version("progress")
                    val fraction = fields["fraction"] as? Number ?: return ""
                    lines += NumberFormat.getPercentInstance().apply { maximumFractionDigits = 3 }.format(fraction.toDouble())
                    shown += "fraction"
                    show("page", "Page")
                }
                else -> return "Review all versions in the books app."
            }
            if (kind != "addNote") {
                if ((head == null && !none) || ("expect" in fields && fields["expect"] != head)) return "The original has changed."
                head?.let { heads = heads + it }
                shown += "expect"
            }
        }
        when (kind) {
            "addBook", "editBook" -> {
                show("title", "Title")
                show("creator", "Author")
                show("isbn", "ISBN")
                show("publicationYear", "Published")
                show("pages", "Pages")
                show("catalogKey", "Catalog entry")
            }
            "addNote", "editNote" -> {
                show("text", "New text")
                if (kind == "addNote") { show("quote", "Quote"); show("location", "Location") }
            }
        }
        return null
    }

    companion object {
        private const val BOOKS = "reading.books"
        private const val MOST = 1200
        private const val NOT_WHOLE = "The full change isn’t available here."
        private val PLANS = mapOf<Any?, String>("unplanned" to "No reading plan", "wantToRead" to "Want to read", "reading" to "Reading",
            "paused" to "Paused", "finished" to "Finished", "doneEnough" to "Read enough", "abandoned" to "Abandoned")

        /** A value as itself, in quotes and on one line: it can't pass for one of the review's own lines, and what
         * doesn't show or turns the writing direction is written out. */
        fun quoted(value: String): String {
            if (value.isEmpty()) return "Empty"
            val out = StringBuilder("\"")
            for (c in value.codePoints().toArray()) when (c) {
                '"'.code -> out.append("\\\"")
                '\\'.code -> out.append("\\\\")
                '\n'.code -> out.append("\\n")
                '\r'.code -> out.append("\\r")
                '\t'.code -> out.append("\\t")
                else -> when (Character.getType(c).toByte()) {
                    Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR -> out.append("\\u{${c.toString(16)}}")
                    else -> out.appendCodePoint(c)
                }
            }
            return out.append('"').toString()
        }
    }
}
