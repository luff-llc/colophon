package com.luff.colophon.session

import org.junit.Test
import org.junit.Assert.assertEquals

class DeviceRecordsTermsTest {
    @Test
    fun anApprovalDropsOnlyAnUndeclaredDeviceRecordsNamespace() {
        val asked = """{"records":[{"access":"write","namespace":"library.devices"},{"access":"write","namespace":"reading.saved"}]}"""
        assertEquals("""{"records":[{"access":"write","namespace":"reading.saved"}]}""",
            DeviceRecordsTerms.droppingUndeclaredDeviceRecords(asked, setOf("reading.saved")))
        assertEquals(asked, DeviceRecordsTerms.droppingUndeclaredDeviceRecords(asked, setOf("reading.saved", "library.devices")))
        assertEquals("{}", DeviceRecordsTerms.droppingUndeclaredDeviceRecords(
            """{"records":[{"access":"write","namespace":"library.devices"}]}""", emptySet()))
        assertEquals(setOf("notes", "library"), DeviceRecordsTerms.declaredNames("""[{"namespace":"notes"},{"namespace":"library"}]"""))
    }
}
