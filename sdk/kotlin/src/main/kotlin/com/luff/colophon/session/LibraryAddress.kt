package com.luff.colophon.session

import com.luff.colophon.accountTypedAddress
import java.net.URI

/**
 * A library address as people copy it: `<library ID> <home>`, the line a Library page shows and the CLI prints. The
 * same rule as Swift's `DeviceLibraryFlow.parseAddress`, the CLI and JS `parseAddress`: a home given as its origin
 * (`https://host`) names the library's place there by its ID, `https://host/v1/libraries/<library ID>`; a home with any
 * other path is taken as given. No home can have an address that signed calls can't name (`accountTypedAddress`).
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
        fun parse(text: String): LibraryAddress? {
            val parts = text.trim().split(Regex("\\s+"))
            if (parts.size != 2) return null
            val (id, place) = parts
            if (id.length != 64 || !id.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
            if (place.any { it == '?' || it == '#' || it == '\\' }) return null
            val home = accountTypedAddress(place) ?: return null
            val libraryId = id.lowercase()
            if (home.removePrefix("https://").trimEnd('/').contains('/')) return LibraryAddress(libraryId, home)
            return LibraryAddress(libraryId, home.trimEnd('/') + "/v1/libraries/$libraryId")
        }
    }
}
