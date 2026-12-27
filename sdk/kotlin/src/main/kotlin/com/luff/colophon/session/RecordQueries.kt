package com.luff.colophon.session

/** Why the library gave no value for a query: `notFound`, `deleted`, `notGranted`, `invalidArgument`, `staleCursor`, … */
class DomainQueryFailure(val reason: String) : Exception("The library did not answer: $reason")

/** A query's value, parsed. A query the library answers without one is a [DomainQueryFailure], never an empty result. */
internal suspend fun ColophonSession.value(namespace: String, name: String, arguments: Map<String, Any?>): Any? {
    val value = Json.parse(query(namespace, name, Json.write(arguments)))
    val failed = value as? Map<*, *>
    if (failed?.get("ok") == false) throw DomainQueryFailure(failed["reason"] as? String ?: "unavailable")
    (failed?.get("failure") as? String)?.let { throw DomainQueryFailure(it) }
    return value
}

@Suppress("UNCHECKED_CAST")
internal suspend fun ColophonSession.objectValue(namespace: String, name: String, arguments: Map<String, Any?>): Map<String, Any?> =
    value(namespace, name, arguments) as? Map<String, Any?> ?: throw DomainQueryFailure("unavailable")

/** The library moved while [body] read it in pages: it is read again from the start, a few times. */
internal suspend fun <T> readingWhole(body: suspend () -> T): T {
    repeat(4) {
        try { return body() }
        catch (_: SessionError.StaleRevision) {}
        catch (e: DomainQueryFailure) { if (e.reason != "staleCursor") throw e }
    }
    return body()
}

@Suppress("UNCHECKED_CAST")
internal fun objects(value: Any?): List<Map<String, Any?>> = (value as? List<*>).orEmpty().mapNotNull { it as? Map<String, Any?> }
