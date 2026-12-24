package com.luff.colophon.session

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The shared catalog: the copy in `LibraryCatalog` matches `kinds/` and Swift's, and a device holding the library's own
 * key declares what is missing and gets write access to it, once (the twin of Swift's `LibraryCatalogTests`).
 */
class LibraryCatalogTest {
    private val catalog = LibraryCatalog.defaultNamespaces.map { it.namespace }

    private fun grant(session: ColophonSession) = assertNotNull(session.state.value.members.single { it.id == session.memberId && it.revokedAt == null }.grant)
    private suspend fun declared(session: ColophonSession) = DeviceRecordsTerms.declaredNames(session.worker.requireEngine().run { it.namespacesJson() })

    @Test fun theCopyMatchesTheKindsFolderAndSwift() {
        val files = File(RelayHome.repository, "kinds").listFiles()!!.filter { it.name.endsWith(".kinds.json") }.sortedBy { it.name }
        assertEquals(files.map { it.name.removeSuffix(".kinds.json") }, LibraryCatalog.namespaces.map { it.namespace })
        val swift = File(RelayHome.repository, "swift/Sources/ColophonSession/LibraryCatalog.swift").readText()
        for ((file, entry) in files.zip(LibraryCatalog.namespaces)) {
            assertEquals(Json.write(Json.parse(file.readText())), Json.write(Json.parse(entry.kindsJson)), "${entry.namespace} differs from kinds/")
            assertTrue("CatalogNamespace(namespace: \"${entry.namespace}\", kindsJSON: #\"${entry.kindsJson}\"#)" in swift, "${entry.namespace} differs from Swift's")
        }
    }

    @Test(timeout = 120_000) fun theOwnersDeviceDeclaresTheCatalogAndCanWriteItOnce() = runBlocking<Unit> {
        // Catalog names an app lists are not declared bare at genesis.
        val device = Device(namespaces = listOf("notes", "library"))
        try {
            device.session.create()
            assertEquals(SessionPhase.Ready, device.session.phase, device.describe())
            assertEquals(setOf("notes"), declared(device.session))
            assertEquals(listOf("notes"), grant(device.session).namespaces)

            device.session.ensureCatalog()
            assertTrue(grant(device.session).writable.containsAll(catalog), "${grant(device.session).writable}")
            assertEquals(catalog.toSet() + "notes", declared(device.session))
            val app = mapOf("id" to "org.example.notes", "name" to "Notes", "publisher" to "Example", "link" to "notes://{id}")
            device.session.perform(DomainCommand("library", "app", Json.write(app)), device.session.observedRevision)
            val entries = device.medium.listing().size

            // Opening again writes nothing.
            device.session.ensureCatalog()
            assertEquals(entries, device.medium.listing().size)
            assertNull(device.session.lastError)

            // A device the owner limited keeps its ceiling, also when a new collection appears.
            val scope = grant(device.session).writable.associateWith { "write" }
            device.session.performAct("member.limit", Json.write(mapOf("member" to device.session.memberId, "scope" to scope)))
            assertTrue(grant(device.session).limited)
            val before = device.medium.listing().size
            device.session.ensureCatalog(listOf(LibraryCatalog.displayNames))
            assertEquals(before, device.medium.listing().size)
        } finally { device.close() }
    }

    @Test(timeout = 120_000) fun aPasskeyOwnerIsNeverAsked() = runBlocking<Unit> {
        val passkey = TestPasskey()
        val device = Device(ownerKey = passkey)
        try {
            device.session.create()
            val entries = device.medium.listing().size
            val asked = passkey.assertCount
            device.session.ensureCatalog()
            assertEquals(entries, device.medium.listing().size)
            assertEquals(asked, passkey.assertCount)
        } finally { device.close() }
    }

    /** An app that lists `library` makes a library, and one it lets in gets the shared collections it asked for. */
    @Test(timeout = 120_000) fun theFlowDeclaresTheCatalogBehindTheOpenScreen() = runBlocking<Unit> {
        val dir = Files.createTempDirectory("colophon-catalog-").toFile()
        val app = DeviceApp(appName = "Taupe", deviceLabel = "Test phone", namespaces = listOf("notes", "library"), medium = FolderMedium(File(dir, "records")),
            privateDirectory = File(dir, "session"), memberKeys = SoftwareKeys(), deviceSecrets = MemoryDeviceSecrets(), notes = FileDeviceNote(File(dir, "note.json")))
        val passkeys = object : LibraryPasskeys {
            override suspend fun register(account: String, name: String) = throw UnsupportedOperationException()
            override fun authenticator() = throw UnsupportedOperationException()
            override fun restore(descriptor: ByteArray) = throw UnsupportedOperationException()
            override fun isCancellation(error: Throwable) = false
        }
        val flow = DeviceLibraryFlow(app, LibraryFlowSettings(appName = "Taupe", relyingParty = "example.org", homeFor = { "https://home.example/v1/libraries/$it" },
            homeLabel = "Home", homeRequest = { _, _ -> ByteArray(0) }), passkeys, SoftwareKeys())
        try {
            flow.start(); flow.startNewLibrary()
            val session = assertIs<LibraryFlowState.Open>(flow.state.value, "${flow.notice.value}").session
            withTimeout(30_000) { session.state.first { st -> st.members.any { m -> m.id == st.memberId && m.grant?.writable?.containsAll(catalog) == true } } }

            val other = Device(medium = MemoryMedium(app.medium.listing().filter { it.path.startsWith("authority/") }.associate { it.path to app.medium.read(it.path) }),
                namespaces = listOf("notes", "library"))
            try {
                other.session.restore()
                approveByScan(other.session, session)
                val let = session.state.value.members.single { it.id == other.session.memberId }
                assertEquals(setOf("notes", "library"), let.grant?.namespaces?.toSet())
            } finally { other.close() }
        } finally { flow.session?.shutdown(); dir.deleteRecursively() }
    }

    /** A key that approves before the catalog is there declares it first, instead of refusing the request by name. */
    @Test(timeout = 120_000) fun anApprovalDeclaresTheCatalogItGrants() = runBlocking<Unit> {
        val owner = Device()
        val other = try {
            owner.session.create()
            Device(medium = MemoryMedium(owner.medium.snapshot().filterKeys { it.startsWith("authority/") }), namespaces = listOf("notes", "library"))
        } catch (e: Exception) { owner.close(); throw e }
        try {
            other.session.restore()
            approveByScan(other.session, owner.session)
            assertEquals(setOf("notes", "library"), owner.session.state.value.members.single { it.id == other.session.memberId }.grant?.namespaces?.toSet())
            assertTrue(grant(owner.session).writable.containsAll(catalog))
        } finally { other.close(); owner.close() }
    }
}
