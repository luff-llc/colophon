package com.luff.colophon.session

import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The parts only some apps keep: declared with their kinds by the app that makes the library, or for a device that asks. */
class LibraryCatalogTest {
    @Test fun theCopiesMatchTheKindsFolder() {
        val kinds = File(checkNotNull(System.getProperty("colophon.repo")), "kinds")
        for ((name, copy) in LibraryCatalog.appParts)
            assertEquals(Json.write(Json.parse(File(kinds, "$name.kinds.json").readText())), Json.write(Json.parse(copy)), name)
    }

    @Test fun onlyPartsAskedForAndMissingAreDeclared() {
        assertNull(LibraryCatalog.missingDeclarations(listOf("notes"), emptySet()))
        assertNull(LibraryCatalog.missingDeclarations(listOf("body.workouts"), setOf("body.workouts")))
        val made = assertNotNull(LibraryCatalog.missingDeclarations(listOf("body.workouts", "body.plans", "notes"), setOf("body.plans")))
        assertEquals(setOf("body.workouts"), DeviceRecordsTerms.declaredNames(made))
    }

    @Test fun anAppThatListsThemWritesThemInTheLibraryItMakes() = runBlocking<Unit> {
        val d = Device(namespaces = listOf("body.plans", "body.workouts"), libraryNamespaces = listOf("body.plans", "body.workouts", "notes"))
        try {
            d.session.create()
            assertEquals(SessionPhase.Ready, d.session.phase, d.describe())
            keepsAPlan(d.session)
        } finally { d.close() }
    }

    @Test fun lettingInADeviceThatAsksForThemDeclaresThem() = runBlocking<Unit> {
        val notes = Device(namespaces = listOf("notes"))
        val workouts = Device(medium = notes.medium, owner = notes.owner, namespaces = listOf("body.plans"))
        try {
            notes.session.create()
            workouts.session.restore(); approveByScan(workouts.session, notes.session); workouts.session.refresh()
            assertEquals(SessionPhase.Ready, workouts.session.phase, workouts.describe())
            keepsAPlan(workouts.session)
        } finally { workouts.close(); notes.close() }
    }

    private suspend fun keepsAPlan(session: ColophonSession) {
        val id = "3f0d2c52-6a0e-4a57-9d58-0c1f5a7f1b11"
        session.perform(DomainCommand("body.plans", "plan", Json.write(mapOf("id" to id, "name" to "Push", "items" to mapOf("v" to 1, "items" to emptyList<Any>())))),
            session.observedRevision)
        assertTrue(session.query("body.plans", "list", """{"kind":"plan"}""").contains(id))
    }
}
