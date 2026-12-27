package com.luff.colophon.session

import org.junit.Test
import kotlin.test.assertEquals

/** Two libraries on one device: which belong together, and which one stays. The core decides; this is what a host gets of it. */
class LibraryFoundTest {
    private val podcasts = LibrarySighting("a", name = "Podcasts", apps = listOf("One"), items = 40)
    private val home = LibrarySighting("b", name = "Home", apps = listOf("Two", "Three"), items = 9)

    @Test fun theLibraryToKeepIsChosenAndADecidedPairIsNotAskedAgain() {
        val pair = LibraryPair("a", "b")
        assertEquals(listOf(LibraryToMerge(pair, LibraryToMerge.Because.MORE_APPS)), LibraryToMerge.find(listOf(podcasts, home)))
        assertEquals(emptyList(), LibraryToMerge.find(listOf(podcasts, home), notNow = setOf(pair)))
        assertEquals(emptyList(), LibraryToMerge.find(listOf(podcasts, home.copy(standing = LibrarySighting.Standing.CLOSED))))
        assertEquals(LibraryToMerge.Because.NEWER, LibraryToMerge.find(listOf(podcasts.copy(format = 1), home)).single().because)
    }
}
