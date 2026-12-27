package com.luff.colophon.session

import com.luff.colophon.recordLink

/**
 * An app the library knows (`library.app`): its record ID, the name and publisher shown to the person, and the link
 * template that opens one of its records (`SCHEME://record/{namespace}/{kind}/{id}?anchor={anchor}`).
 */
data class LibraryApp(val id: String, val name: String, val publisher: String, val link: String) {
    /**
     * The link that opens [ref] in this app, its anchor as base64url JSON. Null when the core doesn't take [ref], or the
     * template as a link to follow: it comes from the library, so one that names a file or an Android intent is refused.
     */
    fun linkTo(ref: RecordRef): String? = recordLink(link, Json.write(ref.fields))
}

internal const val LIBRARY = "library"
/** What a library keeps for its owner's own devices, and a session here writes. */
internal val OWNERS = setOf(LIBRARY, "library.translations")

private suspend fun ColophonSession.libraryRecord(kind: String, id: String): Map<String, Any?>? {
    val record = value(LIBRARY, "get", mapOf("kind" to kind, "id" to id)) ?: return null
    @Suppress("UNCHECKED_CAST")
    return (record as? Map<String, Any?>)?.obj("value") ?: throw SessionError.NotReady()
}

private fun ColophonSession.requireLibraryKinds() {
    if (LIBRARY !in state.value.namespaceRevisions) throw SessionError.NotReady()
}

/**
 * The app that opens [namespace]'s records. Null: the library has no selection. If the shared kinds or the chosen app's
 * description is unavailable this is [SessionError.NotReady], and callers must not put a different app in its place.
 */
suspend fun ColophonSession.defaultApp(namespace: String): LibraryApp? {
    val lease = context
    val revision = state.value.namespaceRevisions[LIBRARY]
    val chosen = selectedAppId(namespace) ?: return null
    val app = libraryApp(chosen)
    if (context != lease || state.value.namespaceRevisions[LIBRARY] != revision) throw SessionError.StaleRevision()
    return app?.takeIf { it.name.isNotEmpty() && it.link.isNotEmpty() } ?: throw SessionError.NotReady()
}

/** The `library.app` record [id], or null. */
suspend fun ColophonSession.libraryApp(id: String): LibraryApp? {
    if (LIBRARY !in state.value.namespaceRevisions) return null
    val value = libraryRecord("app", id) ?: return null
    return LibraryApp(id, value.string("name") ?: return null, value.string("publisher") ?: return null, value.string("link") ?: return null)
}

/** Whether [appId] opens [namespace]'s records: a routing preference, independent of the app's permission to write. */
suspend fun ColophonSession.isDefault(appId: String, namespace: String): Boolean =
    selectedAppId(namespace).let { it == null || it == appId }

/** The chosen app's ID, there even while its description is missing. */
suspend fun ColophonSession.selectedAppId(namespace: String): String? {
    requireLibraryKinds()
    val record = libraryRecord("default", namespace) ?: return null
    return record.string("app")?.takeIf { it.isNotEmpty() } ?: throw SessionError.NotReady()
}

/** The link that opens [ref] in the app the library chose for its namespace; null when none is chosen. */
suspend fun ColophonSession.linkTo(ref: RecordRef): String? = defaultApp(ref.namespace)?.linkTo(ref)

/** This app's own `library.app` record. The owner's own device writes one (an app that holds the owner's key, which
 * says so once with that key); any other suggests it ([ColophonSession.propose]). */
fun DomainCommand.Companion.libraryApp(app: LibraryApp): DomainCommand = DomainCommand(LIBRARY, "app",
    Json.write(mapOf("id" to app.id, "name" to app.name, "publisher" to app.publisher, "link" to app.link)))

/**
 * Makes [appId] the default app for [namespace]. Changes no access by itself: the app also needs write on the namespace,
 * given when it is let in. Written by the owner's own device, or suggested.
 */
fun DomainCommand.Companion.libraryDefault(namespace: String, appId: String): DomainCommand =
    DomainCommand(LIBRARY, "default", Json.write(mapOf("id" to namespace, "app" to appId)))
