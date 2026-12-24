package com.luff.colophon.session

import java.io.File
import java.time.Instant
import java.time.ZoneOffset

/**
 * "Your library lives on this phone only": when the nudge to add a passkey is due, by Swift's rules. The library has no
 * home and this device's key only; the nudge shows once the library holds enough items or is a week old, then at most
 * once a month and three times in all. The count is kept on this device.
 */
internal class DeviceLibraryNudge(directory: File, private val settings: LibraryFlowSettings) {
    private val file = File(directory, "library-nudge.json")

    private class Shown(val library: String, val count: Int, val lastMs: Long)
    private fun shown(library: String): Shown? {
        val o = runCatching { AtomicFile.read(file, 4096)?.let { Json.obj(it.toString(Charsets.UTF_8)) } }.getOrNull() ?: return null
        val count = (o["count"] as? Number)?.toInt() ?: return null
        val last = (o["lastMs"] as? Number)?.toLong() ?: return null
        return Shown(library, count, last).takeIf { o.string("library") == library }
    }

    /** [createdMs]: when the library was made, when its history says. */
    fun isDue(session: ColophonSession, facts: LibraryPageFacts, createdMs: Long?): Boolean {
        val library = session.libraryId ?: return false
        if (!session.hasUsableContent || !facts.canChangeKeys || facts.homes.isNotEmpty() ||
            facts.protection != LibraryProtection.THIS_DEVICE_ONLY) return false
        val now = settings.now()
        shown(library)?.let { seen ->
            return seen.count < TIMES && now >= Instant.ofEpochMilli(seen.lastMs).atZone(ZoneOffset.UTC).plusMonths(1).toInstant().toEpochMilli()
        }
        return settings.itemCount?.let { it(session) >= ITEMS } == true || createdMs?.let { now - it >= AGE_MS } == true
    }

    fun wasShown(library: String) {
        val count = (shown(library)?.count ?: 0) + 1
        AtomicFile.write(file, Json.write(mapOf("library" to library, "count" to count, "lastMs" to settings.now())).toByteArray())
    }

    private companion object {
        const val TIMES = 3
        const val ITEMS = 20
        const val AGE_MS = 7L * 86_400_000
    }
}
