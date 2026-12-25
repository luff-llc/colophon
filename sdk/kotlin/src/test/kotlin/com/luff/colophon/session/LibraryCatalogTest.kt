package com.luff.colophon.session

import com.luff.colophon.ControllerRole
import com.luff.colophon.books.BOOKS
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The shared kinds: a device with the library's own key declares them once, then apps point at each other's records through them. */
class LibraryCatalogTest {
    private val repo = File(System.getProperty("colophon.repo") ?: "../..").canonicalFile

    @Test fun theCopyMatchesTheKindsFolder() {
        val files = File(repo, "kinds").listFiles { f -> f.name.endsWith(".kinds.json") }!!
        assertEquals(files.map { it.name.removeSuffix(".kinds.json") }.toSet(), LibraryCatalog.namespaces.map { it.namespace }.toSet())
        for (entry in LibraryCatalog.namespaces)
            assertEquals(Json.parse(File(repo, "kinds/${entry.namespace}.kinds.json").readText()), Json.parse(entry.kindsJson), entry.namespace)
    }

    @Test fun aPasskeyOwnerIsNeverAsked() = runBlocking<Unit> {
        val passkey = TestPasskey()
        val d = Device(namespaces = listOf("reading.saved"), ownerKey = passkey)
        try {
            d.session.create()
            assertEquals(SessionPhase.Ready, d.session.phase, d.describe())
            val stored = d.medium.listing().size
            val asked = passkey.assertCount
            d.session.ensureCatalog()
            assertEquals(stored, d.medium.listing().size)
            assertEquals(asked, passkey.assertCount)
        } finally { d.close() }
    }

    @Test fun theOwnersDeviceDeclaresTheSharedKindsOnceAndAppsMeetThroughThem() = runBlocking<Unit> {
        val spaces = listOf("connections", "library", "listening.podcasts", BOOKS, "reading.saved")
        val d = Device(namespaces = spaces)
        try {
            val s = d.session
            s.create()
            assertEquals(SessionPhase.Ready, s.phase, d.describe())
            assertFailsWith<SessionError.NotReady> { s.defaultApp("listening.podcasts") }
            s.ensureCatalog()
            val grant = assertNotNull(s.state.value.members.first { it.id == s.memberId }.grant)
            assertTrue(grant.writable.containsAll(LibraryCatalog.defaultNamespaces.map { it.namespace }), "${grant.writable}")
            val stored = d.medium.listing().map { it.path }.toSet()
            s.ensureCatalog()
            assertEquals(stored, d.medium.listing().map { it.path }.toSet(), "opening again writes nothing")

            suspend fun write(command: DomainCommand) = s.perform(command, s.observedRevision)
            // Which app opens podcasts.
            assertNull(s.defaultApp("listening.podcasts"))
            assertTrue(s.isDefault("org.luff.taupe", "listening.podcasts"))
            val other = LibraryApp("org.example.podcasts", "Podcasts", "Example", "examplepodcasts://record/{namespace}/{kind}/{id}?anchor={anchor}")
            write(DomainCommand.libraryDefault("listening.podcasts", other.id))
            assertFailsWith<SessionError.NotReady> { s.defaultApp("listening.podcasts") }
            assertTrue(!s.isDefault("org.luff.taupe", "listening.podcasts"))
            write(DomainCommand.libraryApp(other))
            assertEquals(other, s.defaultApp("listening.podcasts"))
            assertTrue(s.isDefault(other.id, "listening.podcasts"))

            // Marks from two apps, in one shape.
            write(DomainCommand("listening.podcasts", "addNote", """{"id":"p1","episode":"e 1","show":"show","text":"Listen again","at":95}"""))
            write(DomainCommand(BOOKS, "addBook", """{"id":"b1","title":"Middlemarch","creator":"George Eliot"}"""))
            for (n in 1..3) write(DomainCommand(BOOKS, "addNote", """{"id":"n$n","book":"b1","text":"Note $n","location":"p. $n"}"""))
            val first = s.marks(BOOKS, limit = 2)
            assertEquals(listOf("Note 3", "Note 2"), first.items.map { it.note })
            val last = s.marks(BOOKS, offset = assertNotNull(first.nextOffset), limit = 2)
            assertEquals(listOf("n1"), last.items.map { it.id })
            assertNull(last.nextOffset)
            assertEquals(RecordRef(BOOKS, "book", "b1", mapOf("note" to "n1")), last.items.single().ref)
            assertEquals("p. 1", last.items.single().place)
            val podcast = s.marks("listening.podcasts").items.single()
            assertTrue(s.marks("reading.saved").items.isEmpty())

            // A connection between them, and the way back to each end.
            val connection = Connection(podcast.ref, last.items.single().ref, Connection.SUPPORTS, "Both on patience")
            write(DomainCommand.connection(connection))
            assertEquals(connection, s.connection(connection.id))
            assertEquals(ConnectionsPage(listOf(connection), null), s.connections())
            val link = assertNotNull(s.linkTo(connection.from))
            assertTrue(link.startsWith("examplepodcasts://record/listening.podcasts/${podcast.ref.kind}/e%201"), link)
            assertNull(s.linkTo(connection.to), "no app is chosen for books")
            for (scheme in listOf("intent", "android-app", "content", "file", "vbscript"))
                assertNull(other.copy(link = "$scheme://record/{id}").linkTo(connection.from), scheme)

            // A malformed ref is refused before anything is signed.
            assertTrue(!RecordRef("no spaces allowed", "book", "b1").isValid)
            assertTrue(!RecordRef(BOOKS, "book", "b1", mapOf("text" to "x".repeat(1024))).isValid)
            assertFailsWith<SessionError.InvalidCommand> { DomainCommand.connection(connection.copy(to = RecordRef(BOOKS, "", "b1"))) }
            assertEquals(SessionPhase.Ready, s.phase, d.describe())
        } finally { d.close() }
    }

    @Test fun declaringTheKindsLeavesAWriteThePersonBeganCurrent() = runBlocking<Unit> {
        val d = Device()
        try {
            d.session.create()
            val observed = d.session.observedRevision
            d.session.ensureCatalog()
            d.session.perform(DomainCommand("notes", "note.put", """{"id":"a","text":"a"}"""), observed)
            assertEquals(1, admitted(d.session))
        } finally { d.close() }
    }

    /** As an app opens one: its session reads this device's own decisions too, which the declaration adds. */
    @Test fun declaringTheDevicesOwnDecisionsLeavesAWriteThePersonBeganCurrent() = runBlocking<Unit> {
        val d = Device(namespaces = listOf("notes", DeviceRecordsTerms.DEVICE_NAMESPACE))
        try {
            d.session.create()
            val observed = d.session.observedRevision
            d.session.ensureCatalog()
            assertTrue(d.session.keepsDeviceRecords)
            d.session.perform(DomainCommand("notes", "note.put", """{"id":"a","text":"a"}"""), observed)
            assertEquals(1, admitted(d.session))
        } finally { d.close() }
    }

    @Test fun anOwnersDeviceIsMarkedAgainByTheKeyThatTakesTheFirstOnesPlace() = runBlocking<Unit> {
        val spaces = listOf("library", "notes")
        val first = Device(namespaces = spaces)
        val second = SoftwareKeys()
        val app = LibraryApp("reader", "Reader", "P", "reader://record/{namespace}/{kind}/{id}")
        suspend fun put(device: Device, name: String) = device.session.perform(DomainCommand.libraryApp(app.copy(name = name)), device.session.observedRevision)
        fun entries() = first.medium.listing().count { it.path.startsWith("authority/") }
        try {
            first.session.create()
            first.session.ensureCatalog()
            put(first, "First")
            first.session.addController(second, "Second", listOf(ControllerRole.APPROVE, ControllerRole.CONTROL))
        } finally { first.close() }
        val again = Device(medium = first.medium, member = first.member, owner = second, namespaces = spaces, secrets = first.secrets, dir = first.dir)
        try {
            again.session.restore()
            val before = entries()
            put(again, "Same mark")
            assertEquals(before, entries())
            again.session.removeLibraryKey(KeyCustody.keyId(first.owner))
            val removed = entries()
            put(again, "Marked again")
            put(again, "Once")
            assertEquals(removed + 1, entries())
            assertEquals("Once", again.session.libraryApp("reader")?.name)
        } finally { again.close() }
    }
}
