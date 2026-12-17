package com.luff.colophon.session

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class HomeRefusalTableTest {
    @Test fun homeCodesMapThroughTheCoresTable() {
        assertEquals("full", LibraryReason.homeRefusal("refused:historyQuota"))
        assertEquals("full", LibraryReason.homeRefusal("overQuota"))
        assertNull(LibraryReason.homeRefusal("unavailable"))
    }
}
