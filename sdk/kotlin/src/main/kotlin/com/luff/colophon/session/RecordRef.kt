package com.luff.colophon.session

import com.luff.colophon.recordRefIsValid
import java.util.UUID

/**
 * Points at a record in any app's data: a namespace, a kind, the record's ID, and optionally where in it ([anchor]: a text
 * range, a page, a second; at most 1024 bytes as JSON). A ref gives no access: reading what it names needs access to
 * [namespace].
 */
data class RecordRef(val namespace: String, val kind: String, val id: String, val anchor: Map<String, Any?>? = null) {
    /** The value a `ref` field holds. */
    val fields: Map<String, Any?>
        get() = mapOf("namespace" to namespace, "kind" to kind, "id" to id) + (anchor?.let { mapOf("anchor" to it) } ?: mapOf())
    /** Whether a `ref` field takes it, as the core judges its shape. */
    val isValid: Boolean get() = recordRefIsValid(Json.write(fields))

    internal fun checked(): Map<String, Any?> {
        if (!isValid) throw SessionError.InvalidCommand("This does not name a record.")
        return fields
    }

    companion object {
        /** The ref a `ref` field holds; null when [value] is not one. */
        fun of(value: Any?): RecordRef? {
            val m = value as? Map<*, *> ?: return null
            val anchor = m["anchor"]
            if (anchor != null && anchor !is Map<*, *>) return null
            @Suppress("UNCHECKED_CAST")
            return RecordRef(m["namespace"] as? String ?: return null, m["kind"] as? String ?: return null,
                m["id"] as? String ?: return null, anchor as Map<String, Any?>?)
        }
    }
}

// Marks

/** A highlight or note in any reading domain, in the one shape they share. [ref] opens it where it lives. */
data class Mark(
    val ref: RecordRef,
    /** The highlight's or note's own ID. */
    val id: String,
    val quote: String?,
    val note: String?,
    /** Where in the source, for a person to read ("p. 42"). */
    val place: String?,
    /** What it was made with. */
    val via: String?,
    val author: String,
    val authorLabel: String?,
    /** Written by an agent rather than a person. */
    val byAgent: Boolean,
    /** When its author says it was made (ISO 8601). */
    val at: String?,
    val clock: Long,
)

/** One page of marks, newest first. [nextOffset]: where the next begins; null at the end. */
data class MarksPage(val items: List<Mark>, val nextOffset: Int?)

/**
 * The live highlights and notes of [namespace] (`reading.saved`, `reading.books` or `listening.podcasts`), newest first,
 * [limit] (at most 200) from [offset].
 */
suspend fun ColophonSession.marks(namespace: String, offset: Int = 0, limit: Int = 50): MarksPage {
    val page = objectValue(namespace, "marks", mapOf("offset" to offset, "limit" to limit))
    val items = objects(page["items"]).map { m ->
        Mark(
            ref = RecordRef.of(m["ref"]) ?: throw DomainQueryFailure("unavailable"), id = m.string("mark") ?: "",
            quote = m.string("quote"), note = m.string("note"), place = m.string("place"), via = m.string("via"),
            author = m.string("author") ?: "", authorLabel = m.string("authorLabel"), byAgent = m["authorKind"] == "agent",
            at = m.string("at"), clock = m.long("clock") ?: 0,
        )
    }
    return MarksPage(items, page.long("nextOffset")?.toInt())
}

// Connections

/** Two records joined in the person's own words. It holds refs and those words only, never what the records say. */
data class Connection(
    val from: RecordRef,
    val to: RecordRef,
    /** [RELATED], [SUPPORTS], [CHALLENGES], [EXPANDS], or another short word. */
    val relation: String? = null,
    /** The person's reason. */
    val reason: String? = null,
    /** How it was made. */
    val via: String? = null,
    val id: String = UUID.randomUUID().toString(),
) {
    companion object {
        const val NAMESPACE = "connections"
        const val RELATED = "related"
        const val SUPPORTS = "supports"
        const val CHALLENGES = "challenges"
        const val EXPANDS = "expands"

        internal fun of(record: Map<String, Any?>): Connection? {
            val value = record.obj("value") ?: return null
            return Connection(RecordRef.of(value["from"]) ?: return null, RecordRef.of(value["to"]) ?: return null,
                value.string("relation"), value.string("reason"), value.string("via"), record.string("id") ?: return null)
        }
    }
}

/** One page of connections. [next]: the cursor of the page after it; null at the end. */
data class ConnectionsPage(val items: List<Connection>, val next: String?)

/** Stores [connection], or changes the one with its ID. */
fun DomainCommand.Companion.connection(connection: Connection): DomainCommand = DomainCommand(Connection.NAMESPACE, "connection",
    Json.write(mapOf("id" to connection.id, "from" to connection.from.checked(), "to" to connection.to.checked(),
        "relation" to connection.relation, "reason" to connection.reason, "via" to connection.via).filterValues { it != null }))

/** The connection [id], or null. */
suspend fun ColophonSession.connection(id: String): Connection? {
    @Suppress("UNCHECKED_CAST")
    val record = value(Connection.NAMESPACE, "get", mapOf("kind" to "connection", "id" to id)) as? Map<String, Any?> ?: return null
    return Connection.of(record)
}

/** The library's connections, [limit] (at most 200) after [cursor]. */
suspend fun ColophonSession.connections(cursor: String? = null, limit: Int = 50): ConnectionsPage {
    val page = objectValue(Connection.NAMESPACE, "list",
        mapOf("kind" to "connection", "limit" to limit, "cursor" to cursor).filterValues { it != null })
    return ConnectionsPage(objects(page["items"]).mapNotNull(Connection::of), page.string("nextCursor"))
}
