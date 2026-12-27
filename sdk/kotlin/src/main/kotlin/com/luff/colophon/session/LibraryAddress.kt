package com.luff.colophon.session

import com.luff.colophon.accountTypedAddress
import com.luff.colophon.accountTypedLibrary
import java.net.URI

/**
 * A library address as people copy it: `<library ID> <home>`, the line a Library page shows and the CLI prints. The
 * same rule as Swift's `DeviceLibraryFlow.parseAddress`, the CLI and JS `parseAddress`: a home given as its origin
 * (`https://host`) names the library's place there by its ID, `https://host/v1/libraries/<library ID>`; a home with any
 * other path is taken as given. The core gives the home its one spelling, or none (`accountTypedLibrary`).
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
        /** Whether two spellings of a home's address name one place, by the core's rule (`placeOf`). */
        internal fun samePlace(a: String, b: String): Boolean = placeOf(a) == placeOf(b)

        fun parse(text: String): LibraryAddress? =
            accountTypedLibrary(text, false)?.let { LibraryAddress(it.substringBefore(' '), it.substringAfter(' ')) }
    }
}

/** One spelling for an address as a history holds it, to compare it with a typed one. */
internal fun placeOf(address: String): String = accountTypedAddress(address, true) ?: address.trimEnd('/')
