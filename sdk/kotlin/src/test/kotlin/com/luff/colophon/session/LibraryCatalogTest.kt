package com.luff.colophon.session

import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.util.Locale
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue

/**
 * The catalog namespaces an app declares by name: the SDK's copy is the file in `kinds/`, a library is given one only
 * when an app asks, with its kind documents, and by a key that needs no prompt.
 */
class LibraryCatalogTest {
    private fun ownGrant(session: ColophonSession) = session.state.value.members.first { it.id == session.memberId }.grant!!

    @Test fun eachCopyIsTheFileInKinds() {
        for (n in LibraryCatalog.namespaces)
            assertEquals(Json.parse(File(RelayHome.repository, "kinds/${n.namespace}.kinds.json").readText()), Json.parse(n.kindsJson), n.namespace)
        assertEquals(LibraryCatalog.journal, LibraryCatalog.named("journal"))
        assertEquals(null, LibraryCatalog.named("notes"))
    }

    @Test fun thePartsReadAsWords() {
        val words = LibraryFlowWords("Fawn", "notes", locale = Locale.UK)
        assertEquals(listOf("journal", "saved articles", "reading projects", "games.chess"),
            listOf("journal", "reading.saved", "reading.projects", "games.chess").map(words::part))
    }

    @Test(timeout = 60_000) fun theJournalIsDeclaredOnlyWhenAsked() = runBlocking<Unit> {
        val device = Device()
        try {
            device.session.create()
            assertEquals(SessionPhase.Ready, device.session.phase, device.describe())
            assertTrue("journal" !in device.session.declaredNamespaces())
            device.session.ensureCatalog(listOf(LibraryCatalog.journal))
            assertTrue("journal" in device.session.declaredNamespaces())
            assertTrue("journal" in ownGrant(device.session).writable)
            // Safe on every open: nothing more is written.
            val held = device.medium.listing().size
            device.session.ensureCatalog(listOf(LibraryCatalog.journal))
            assertEquals(held, device.medium.listing().size)
        } finally { device.close() }
    }

    @Test(timeout = 60_000) fun anAppThatKeepsAJournalMakesTheLibraryWithItsKinds() = runBlocking<Unit> {
        val device = Device(namespaces = listOf("journal"))
        try {
            device.session.create()
            assertEquals(SessionPhase.Ready, device.session.phase, device.describe())
            suspend fun entry(json: String) = device.session.perform(DomainCommand("journal", "entry", json), device.session.observedRevision)
            entry("""{"id":"e1","at":"2026-12-20T07:30:00Z","day":"2026-12-20","tags":["walks"]}""")
            // Bare, the part would take anything.
            assertFails { entry("""{"id":"e1","mood":3}""") }
            assertTrue("walks" in device.session.query("journal", "get", """{"kind":"entry","id":"e1"}"""))
        } finally { device.close() }
    }

    @Test(timeout = 60_000) fun aDeviceWithoutTheLibrarysKeyChangesNothing() = runBlocking<Unit> {
        val first = Device()
        val second = Device(medium = first.medium)
        try {
            first.session.create()
            second.session.restore()
            approveByScan(second.session, first.session)
            second.session.refresh()
            assertEquals(SessionPhase.Ready, second.session.phase, second.describe())
            second.session.ensureCatalog(listOf(LibraryCatalog.journal))
            assertTrue("journal" !in second.session.declaredNamespaces())
        } finally { second.close(); first.close() }
    }
}
