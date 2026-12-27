package com.luff.colophon.session

import java.net.URI

/**
 * A library address as people copy it: `<library ID> <home>`, the line a Library page shows and the CLI prints. The
 * same rule as Swift's `DeviceLibraryFlow.parseAddress`, the CLI and JS `parseAddress`: a home given as its origin
 * (`https://host`) names the library's place there by its ID, `https://host/v1/libraries/<library ID>`; a home with any
 * other path is taken exactly as given.
 */
data class LibraryAddress(val libraryId: String, val home: String) {
    /** The line another device takes: the home's origin when the library's place there is named by its ID. */
    override fun toString(): String {
        val place = home.trimEnd('/')
        val suffix = "/v1/libraries/$libraryId"
        return if (place.endsWith(suffix) && runCatching { URI(place).path.trim('/') }.getOrNull() == suffix.trim('/'))
            "$libraryId ${place.dropLast(suffix.length)}" else "$libraryId $home"
    }

    companion object {
        /** Whether two spellings of a home's address name one place: the library keeps the host in lowercase, and no port where https already says it. */
        internal fun samePlace(a: String, b: String): Boolean = place(a) == place(b)

        private fun place(text: String): String {
            val bare = text.trim('/')
            val uri = runCatching { URI(bare) }.getOrNull()
            val (scheme, host) = (uri?.scheme?.lowercase() ?: return bare) to (uri.host?.lowercase() ?: return bare)
            val port = if (uri.port == -1 || scheme == "https" && uri.port == 443) "" else ":${uri.port}"
            return "$scheme://${uri.rawUserInfo?.let { "$it@" }.orEmpty()}$host$port${uri.rawPath.orEmpty()}${uri.rawQuery?.let { "?$it" }.orEmpty()}".trimEnd('/')
        }

        fun parse(text: String): LibraryAddress? {
            val parts = text.trim().split(Regex("\\s+"))
            if (parts.size != 2) return null
            val (id, place) = parts
            if (id.length != 64 || !id.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
            if (place.any { it == '?' || it == '#' || it == '\\' }) return null
            val uri = runCatching { URI(place) }.getOrNull() ?: return null
            if (uri.scheme != "https" || uri.host.isNullOrEmpty() || uri.userInfo != null) return null
            val libraryId = id.lowercase()
            val path = uri.path ?: ""
            if (path.isNotEmpty() && path != "/") return LibraryAddress(libraryId, place)
            return LibraryAddress(libraryId, place.trimEnd('/') + "/v1/libraries/$libraryId")
        }
    }
}
