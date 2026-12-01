package com.luff.colophon.domains

import com.luff.colophon.session.ColophonSession
import com.luff.colophon.session.Json

/**
 * The kits' decoding error: a value of the wrong shape, a missing required field, an unknown enum case or an
 * unknown query failure. It is an [IllegalArgumentException], so existing handlers still catch it.
 */
class DomainWireException(message: String) : IllegalArgumentException(message)

fun wireError(expected: String): Nothing = throw DomainWireException("Expected $expected")

/**
 * JSON representation used by domain command encoders and query result decoders. Optional fields are omitted when
 * absent; an explicit null reads as absent, except on a [DomainNullable] patch field, where it is a value.
 */
interface DomainWire {
    val wireValue: Any?
    fun toJson(): String = Json.write(wireValue)
}

/** A present patch field. A null wrapper on an optional constructor parameter omits the field. */
data class DomainNullable<out T>(val value: T?) : DomainWire {
    override val wireValue get() = encodeWire(value)
}

/** A JSON null. On an optional parameter, pass [DomainNull] to write null and Kotlin null to omit it. */
data object DomainNull : DomainWire {
    override val wireValue: Any? get() = null
    fun decode(value: Any?): DomainNull = if (value == null) this else wireError("null")
}

fun encodeWire(value: Any?): Any? = when (value) {
    is DomainWire -> value.wireValue
    is List<*> -> value.map(::encodeWire)
    is Map<*, *> -> value.mapValues { encodeWire(it.value) }
    else -> value
}

fun objectFields(value: Any?): Map<String, Any?> {
    if (value !is Map<*, *> || !value.keys.all { it is String }) wireError("a JSON object")
    @Suppress("UNCHECKED_CAST")
    return value as Map<String, Any?>
}

/** A required field: present, though possibly null when its type allows it. */
fun field(obj: Map<String, Any?>, key: String): Any? =
    if (obj.containsKey(key)) obj[key] else wireError("field $key")

fun wireString(value: Any?) = value as? String ?: wireError("a string")
fun wireBoolean(value: Any?) = value as? Boolean ?: wireError("a boolean")
fun wireNumber(value: Any?): Double =
    (value as? Number)?.toDouble()?.takeIf { it.isFinite() } ?: wireError("a finite number")
fun wireList(value: Any?) = value as? List<*> ?: wireError("an array")

fun integer(value: Any?): Long = when (value) {
    is Long -> value
    is Int -> value.toLong()
    else -> wireError("a JSON integer")
}

fun <T> variant(vararg decoders: () -> T): T {
    for (decode in decoders) {
        try {
            return decode()
        } catch (_: IllegalArgumentException) {
        }
    }
    wireError("a domain variant")
}

data class DomainPage<T>(val rows: List<T>, val next: String?, val total: Long) : DomainWire {
    override val wireValue get() = buildMap<String, Any?> {
        put("rows", encodeWire(rows))
        if (next != null) put("next", next)
        put("total", total)
    }
}

data class FoldOrder(val clock: Long, val author: String, val operation: String) : DomainWire {
    override val wireValue get() = listOf(clock, author, operation)
}

fun <T> page(value: Any?, decode: (Any?) -> T): DomainPage<T> {
    val fields = objectFields(value)
    return DomainPage(wireList(field(fields, "rows")).map(decode),
        fields["next"]?.let(::wireString), integer(field(fields, "total")))
}

fun foldOrder(value: Any?): FoldOrder {
    if (value !is List<*> || value.size != 3) wireError("a fold-order triple")
    return FoldOrder(integer(value[0]), wireString(value[1]), wireString(value[2]))
}

interface DomainQuery<T> : DomainWire {
    val namespace: String
    val name: String
    val argumentsJson: String get() = toJson()
    fun decodeResult(text: String): DomainResult<T>
}

/** The expected domain outcomes a query reports instead of a value: the same closed set as Swift's. */
enum class DomainQueryFailure(override val wireValue: String) : DomainWire {
    NotFound("notFound"),
    Deleted("deleted"),
    NotGranted("notGranted"),
    Unavailable("unavailable"),
    InvalidArgument("invalidArgument"),
    StaleCursor("staleCursor"),
    ContentTooLarge("contentTooLarge");

    companion object {
        fun decode(value: Any?): DomainQueryFailure =
            entries.firstOrNull { it.wireValue == value } ?: wireError("a domain query failure")
    }
}

sealed interface DomainResult<out T> : DomainWire {
    data class Success<T>(val revision: String, val value: T) : DomainResult<T> {
        override val wireValue get() = mapOf("revision" to revision, "value" to encodeWire(value))
    }
    data class Failure(val reason: DomainQueryFailure) : DomainResult<Nothing> {
        override val wireValue get() = mapOf("outcome" to reason.wireValue)
    }
}

fun <T> result(text: String, decode: (Any?) -> T): DomainResult<T> {
    val fields = objectFields(Json.parse(text))
    fun failure(obj: Map<*, *>): DomainQueryFailure? = when {
        obj["outcome"] != null -> DomainQueryFailure.decode(obj["outcome"])
        obj["ok"] == false -> DomainQueryFailure.decode(obj["reason"])
        else -> null
    }
    val reason = failure(fields) ?: (fields["value"] as? Map<*, *>)?.let(::failure)
    if (reason != null) return DomainResult.Failure(reason)
    return DomainResult.Success(wireString(field(fields, "revision")), decode(field(fields, "value")))
}

/** The engine outcome for a manifest query whose successful value has the declared result schema. */
sealed interface ModuleQueryResult<out T> {
    data class Success<T>(val value: T) : ModuleQueryResult<T>
    data class Failure(val reason: String, val detail: String? = null) : ModuleQueryResult<Nothing>
}

fun <T> moduleResult(text: String, decode: (Any?) -> T): ModuleQueryResult<T> {
    val obj = objectFields(Json.parse(text))
    if (wireBoolean(field(obj, "ok"))) return ModuleQueryResult.Success(decode(field(obj, "value")))
    val reason = wireString(field(obj, "reason"))
    val detail = if (obj.containsKey("detail")) wireString(obj["detail"]) else null
    return ModuleQueryResult.Failure(reason, detail)
}

interface ModuleQuery<T> : DomainWire {
    val namespace: String
    val name: String
    val argumentsJson: String get() = toJson()
    fun decodeResult(text: String): ModuleQueryResult<T>
    suspend fun execute(session: ColophonSession): ModuleQueryResult<T> =
        decodeResult(session.queryOutcome(namespace, name, argumentsJson))
}
