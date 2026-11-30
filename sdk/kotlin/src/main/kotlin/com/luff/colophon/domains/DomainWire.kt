package com.luff.colophon.domains

import com.luff.colophon.session.Json

/** JSON representation used by domain command encoders and query result decoders. */
interface DomainWire {
    val wireValue: Any?
    fun toJson(): String = Json.write(wireValue)
}

/** A present patch field. A null wrapper on an optional constructor parameter omits the field. */
data class DomainNullable<out T>(val value: T?) : DomainWire {
    override val wireValue get() = encodeWire(value)
}

internal fun encodeWire(value: Any?): Any? = when (value) {
    is DomainWire -> value.wireValue
    is List<*> -> value.map(::encodeWire)
    is Map<*, *> -> value.mapValues { encodeWire(it.value) }
    else -> value
}

internal fun objectFields(value: Any?): Map<String, Any?> {
    require(value is Map<*, *> && value.keys.all { it is String }) { "Expected a JSON object" }
    @Suppress("UNCHECKED_CAST")
    return value as Map<String, Any?>
}

internal fun wireString(value: Any?) = value as? String ?: throw IllegalArgumentException("Expected a string")
internal fun wireBoolean(value: Any?) = value as? Boolean ?: throw IllegalArgumentException("Expected a boolean")
internal fun wireNumber(value: Any?) = (value as? Number)?.toDouble() ?: throw IllegalArgumentException("Expected a number")
internal fun wireList(value: Any?) = value as? List<*> ?: throw IllegalArgumentException("Expected an array")

internal fun integer(value: Any?): Long = when (value) {
    is Long -> value
    is Int -> value.toLong()
    else -> throw IllegalArgumentException("Expected a JSON integer")
}

internal fun <T> variant(vararg decoders: () -> T): T {
    for (decode in decoders) {
        try {
            return decode()
        } catch (_: IllegalArgumentException) {
        } catch (_: NoSuchElementException) {
        }
    }
    throw IllegalArgumentException("Unknown domain variant")
}

data class DomainPage<T>(val rows: List<T>, val next: String?, val total: Long) : DomainWire {
    override val wireValue get() = mapOf("rows" to encodeWire(rows), "next" to next, "total" to total)
}

data class FoldOrder(val clock: Long, val author: String, val operation: String) : DomainWire {
    override val wireValue get() = listOf(clock, author, operation)
}

internal fun <T> page(value: Any?, decode: (Any?) -> T): DomainPage<T> {
    val fields = objectFields(value)
    return DomainPage(wireList(fields.getValue("rows")).map(decode),
        fields["next"]?.let(::wireString), integer(fields.getValue("total")))
}

internal fun foldOrder(value: Any?): FoldOrder {
    require(value is List<*> && value.size == 3) { "Expected a fold-order triple" }
    return FoldOrder(integer(value[0]), wireString(value[1]), wireString(value[2]))
}

interface DomainQuery<T> : DomainWire {
    val namespace: String
    val name: String
    val argumentsJson: String get() = toJson()
    fun decodeResult(text: String): DomainResult<T>
}

sealed interface DomainResult<out T> : DomainWire {
    data class Success<T>(val revision: String, val value: T) : DomainResult<T> {
        override val wireValue get() = mapOf("revision" to revision, "value" to encodeWire(value))
    }
    data class Failure(val reason: String) : DomainResult<Nothing> {
        override val wireValue get() = mapOf("outcome" to reason)
    }
}

internal fun <T> result(text: String, decode: (Any?) -> T): DomainResult<T> {
    val fields = objectFields(Json.parse(text))
    fun failure(obj: Map<*, *>): String? =
        obj["outcome"] as? String ?: if (obj["ok"] == false) wireString(obj["reason"]) else null
    val reason = failure(fields) ?: (fields["value"] as? Map<*, *>)?.let(::failure)
    if (reason != null) return DomainResult.Failure(reason)
    return DomainResult.Success(wireString(fields.getValue("revision")), decode(fields.getValue("value")))
}
