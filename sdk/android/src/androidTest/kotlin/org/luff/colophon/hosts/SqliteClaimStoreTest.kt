package org.luff.colophon.hosts

import android.database.sqlite.SQLiteDatabase
import android.net.Uri
import android.os.Bundle
import android.os.Process
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.luff.colophon.hosts.Fence
import com.luff.colophon.hosts.SaveResult
import com.luff.colophon.hosts.StoredClaim
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger

/**
 * [SqliteClaimStore] on a device's own SQLite: the compare-and-set raced by clients of one file (several stores in this
 * process and a store in another process of the app), the claim surviving a reopen, the settings read back, the schema
 * refusals (a trigger, view, index, extra table or temporary object, before open and added after it), rows it did not
 * write, the busy timeout, a rollback, and reads that never wait for a held write lock.
 */
@RunWith(AndroidJUnit4::class)
class SqliteClaimStoreTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var file: File
    private val cell = "listening.podcasts/now-playing"

    @Before fun setUp() { file = File(context.noBackupFilesDir, "claims-test-${UUID.randomUUID()}.db") }
    @After fun tearDown() { SQLiteDatabase.deleteDatabase(file) }

    private fun raw(vararg sql: String) = SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.CREATE_IF_NECESSARY or SQLiteDatabase.NO_LOCALIZED_COLLATORS).use { db ->
        for (s in sql) db.execSQL(s)
    }
    private suspend fun refuses(what: String, call: suspend () -> Unit) {
        try { call(); fail("$what: no error") } catch (_: ClaimStoreException) {} catch (e: android.database.SQLException) { /* SQLite's own refusal */ }
    }

    @Test fun clientsOfOneFileRacingFromOneFenceStoreExactlyOnce() = runBlocking {
        val clients = (0 until 8).map { SqliteClaimStore.open(file, cell) }
        try {
            assertEquals(SaveResult.STORED, clients[0].save(StoredClaim(null, Fence(1, 0)), null))
            repeat(2) { pass ->
                repeat(20) { round ->
                    val held = clients[round % clients.size].fence()!!
                    val start = CountDownLatch(1)
                    val stored = AtomicInteger()
                    val threads = clients.mapIndexed { k, store ->
                        Thread {
                            start.await()
                            runBlocking { if (store.save(StoredClaim("c$pass.$round.$k", Fence(held.generation + 1, 0)), held) == SaveResult.STORED) stored.incrementAndGet() }
                        }.apply { start() }
                    }
                    start.countDown(); threads.forEach { it.join() }
                    assertEquals("pass $pass round $round", 1, stored.get())
                    assertEquals(held.generation + 1, clients[(round + 3) % clients.size].load()!!.fence.generation)
                }
            }
        } finally { clients.forEach { it.close() } }
    }

    /** One store in another process of this app ([ClaimRaceProvider], `:claims`) races this process's store, every round. */
    @Test fun aStoreInAnotherProcessRacesThisOneAndExactlyOneStores() = runBlocking {
        val uri = Uri.parse("content://${context.packageName}.claimrace")
        val resolver = context.contentResolver
        fun remote(method: String, extras: Bundle = Bundle()): Bundle =
            resolver.call(uri, method, file.path, extras.apply { putString("name", cell) }) ?: error("the other process did not answer")
        val otherPid = remote("pid").getInt("pid")
        assertNotEquals("the provider runs in another process", Process.myPid(), otherPid)
        SqliteClaimStore.open(file, cell).use { local ->
            assertEquals(SaveResult.STORED, local.save(StoredClaim(null, Fence(1, 0)), null))
            var localWins = 0; var remoteWins = 0
            repeat(40) { round ->
                val held = local.fence()!!
                val start = CountDownLatch(1)
                val results = arrayOfNulls<String>(2)
                val mine = Thread { start.await(); results[0] = runBlocking { local.save(StoredClaim("local $round", Fence(held.generation + 1, 0)), held).name } }.apply { start() }
                val theirs = Thread {
                    start.await()
                    results[1] = remote("save", Bundle().apply {
                        putString("claim", "remote $round"); putLong("generation", held.generation + 1); putLong("seq", 0)
                        putLong("expectedGeneration", held.generation); putLong("expectedSeq", held.seq)
                    }).getString("result")
                }.apply { start() }
                start.countDown(); mine.join(); theirs.join()
                assertEquals("round $round: $results", 1, results.count { it == "STORED" })
                if (results[0] == "STORED") localWins++ else remoteWins++
                val now = local.load()!!
                assertEquals(if (results[0] == "STORED") "local $round" else "remote $round", now.claim)
                assertEquals(remote("load").getString("claim"), now.claim)
            }
            println("claim race across processes ($otherPid and ${Process.myPid()}): 40 rounds, this process stored $localWins, the other $remoteWins")
        }
    }

    @Test fun aStaleSaveWritesNothingAndTheClaimSurvivesAReopen() = runBlocking {
        SqliteClaimStore.open(file, cell).use { store ->
            assertNull(store.load())
            assertNull(store.fence())
            assertEquals(SaveResult.STORED, store.save(StoredClaim("{\"a\":1}", Fence(1, 0)), null))
            assertEquals(SaveResult.STORED, store.save(StoredClaim("{\"a\":2,\"é\":\"✓\"}", Fence(1, 1)), Fence(1, 0)))
            assertEquals(SaveResult.STALE, store.save(StoredClaim("{\"a\":3}", Fence(1, 1)), Fence(1, 1)))
            assertEquals(SaveResult.STALE, store.save(StoredClaim("{\"a\":3}", Fence(2, 0)), Fence(1, 0)))
            assertEquals(SaveResult.STALE, store.save(StoredClaim("{\"a\":3}", Fence(2, 0)), null))
            assertEquals(SaveResult.STORED, store.save(StoredClaim(null, Fence(Fence.MAX, Fence.MAX)), Fence(1, 1)))
            assertEquals(SaveResult.STORED, SqliteClaimStore.open(file, "another cell").use { it.save(StoredClaim("other", Fence(3, 0)), null) })
        }
        SqliteClaimStore.open(file, cell).use { again ->
            assertEquals(StoredClaim(null, Fence(Fence.MAX, Fence.MAX)), again.load())
            assertEquals(Fence(Fence.MAX, Fence.MAX), again.fence())
        }
        SqliteClaimStore.open(file, "another cell").use { assertEquals(StoredClaim("other", Fence(3, 0)), it.load()) }
    }

    @Test fun everySettingIsAppliedAndReadBack() = runBlocking {
        SqliteClaimStore.open(file, cell, busyTimeoutMs = 1_234).use { store ->
            val required = mapOf("journal_mode" to "wal", "synchronous" to "2", "busy_timeout" to "1234", "trusted_schema" to "0")
            // The writing and the reading connection, each read back.
            assertEquals(listOf(required, required), store.connectionSettings())
            // Reads report their own connection's settings in the same statement; they succeed only with WAL, FULL and
            // the configured timeout, so each of these ran on the one configured reader.
            repeat(50) { assertNull(store.fence()) }
        }
        // The journal mode belongs to the file: another connection sees WAL too.
        SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READONLY).use { db ->
            db.rawQuery("PRAGMA journal_mode", null).use { it.moveToFirst(); assertEquals("wal", it.getString(0).lowercase()) }
            db.rawQuery("SELECT sqlite_version()", null).use { it.moveToFirst(); println("claim store: SQLite ${it.getString(0)} on API ${android.os.Build.VERSION.SDK_INT}") }
        }
        // A file that is not a database is refused.
        val junk = File(context.noBackupFilesDir, "claims-junk-${UUID.randomUUID()}.db")
        val text = "not a database, not at all, really ".repeat(200)
        junk.writeText(text)
        try {
            refuses("a file that is not a database") { SqliteClaimStore.open(junk, cell).close() }
            // It is left as it was (Android's default handler would delete it and start an empty database).
            assertEquals(text, junk.readText())
        } finally { SQLiteDatabase.deleteDatabase(junk) }
    }

    @Test fun aForeignTriggerViewIndexOrTableRefusesTheOpen() = runBlocking {
        val foreign = listOf(
            "CREATE TRIGGER wipe AFTER INSERT ON colophon_claims BEGIN DELETE FROM colophon_claims; END",
            "CREATE TRIGGER rewrite AFTER UPDATE ON colophon_claims BEGIN UPDATE colophon_claims SET generation = 0; END",
            "CREATE VIEW peek AS SELECT * FROM colophon_claims",
            "CREATE INDEX by_generation ON colophon_claims (generation)",
            "CREATE TABLE extra (x)",
        )
        for (sql in foreign) {
            SQLiteDatabase.deleteDatabase(file)
            SqliteClaimStore.open(file, cell).close()
            raw(sql)
            refuses("open with: $sql") { SqliteClaimStore.open(file, cell).close() }
        }
        // A database holding another table from the start is refused, and nothing is created in it.
        SQLiteDatabase.deleteDatabase(file)
        raw("CREATE TABLE someone_else (x)")
        refuses("a foreign database") { SqliteClaimStore.open(file, cell).close() }
        // SQLite's own statistics table (after ANALYZE) is accepted.
        SQLiteDatabase.deleteDatabase(file)
        SqliteClaimStore.open(file, cell).use { it.save(StoredClaim("a", Fence(1, 0)), null) }
        raw("ANALYZE")
        SqliteClaimStore.open(file, cell).use { assertEquals(StoredClaim("a", Fence(1, 0)), it.load()) }
    }

    @Test fun anObjectAddedAfterOpenFailsTheNextReadAndWrite() = runBlocking {
        for (sql in listOf("CREATE TRIGGER wipe AFTER UPDATE ON colophon_claims BEGIN DELETE FROM colophon_claims; END", "CREATE VIEW v AS SELECT 1", "CREATE TABLE t (x)",
                           "CREATE INDEX i ON colophon_claims (seq)")) {
            SQLiteDatabase.deleteDatabase(file)
            SqliteClaimStore.open(file, cell).use { store ->
                assertEquals(SaveResult.STORED, store.save(StoredClaim("a", Fence(1, 0)), null))
                raw(sql)
                refuses("save under $sql") { store.save(StoredClaim("b", Fence(1, 1)), Fence(1, 0)) }
                refuses("load under $sql") { store.load() }
                refuses("fence under $sql") { store.fence() }
            }
            // Nothing was written under it.
            raw(when {
                sql.contains("TRIGGER") -> "DROP TRIGGER wipe"
                sql.contains("VIEW") -> "DROP VIEW v"
                sql.contains("INDEX") -> "DROP INDEX i"
                else -> "DROP TABLE t"
            })
            SqliteClaimStore.open(file, cell).use { assertEquals(StoredClaim("a", Fence(1, 0)), it.load()) }
        }
    }

    @Test fun rowsItDidNotWriteFailClosed() = runBlocking {
        SqliteClaimStore.open(file, cell).close()
        // Bypass the table's checks to plant what another writer might leave.
        val planted = mapOf(
            "blob" to "INSERT INTO colophon_claims (name, generation, seq, claim) VALUES ('blob', 1, 0, x'00')",
            "big" to "INSERT INTO colophon_claims (name, generation, seq, claim) VALUES ('big', 9007199254740992, 0, NULL)",
            "negative" to "INSERT INTO colophon_claims (name, generation, seq, claim) VALUES ('negative', 1, -1, NULL)",
            "real" to "INSERT INTO colophon_claims (name, generation, seq, claim) VALUES ('real', 1.5, 0, NULL)",
            "text" to "INSERT INTO colophon_claims (name, generation, seq, claim) VALUES ('text', 'one', 0, NULL)",
            "utf8" to "INSERT INTO colophon_claims (name, generation, seq, claim) VALUES ('utf8', 1, 0, CAST(x'C0AF' AS TEXT))",
        )
        SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.NO_LOCALIZED_COLLATORS).use { db ->
            db.rawQuery("PRAGMA ignore_check_constraints = ON", null).use { it.moveToFirst() }
            for (sql in planted.values) db.execSQL(sql)
        }
        // The store reads its own row when it opens, so such a row refuses the open itself.
        for (name in planted.keys) refuses("$name: open") { SqliteClaimStore.open(file, name).close() }
        // The table's own checks refuse such rows from an ordinary writer.
        SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.NO_LOCALIZED_COLLATORS).use { db ->
            try { db.execSQL("INSERT INTO colophon_claims (name, generation, seq, claim) VALUES ('x', -5, 0, NULL)"); fail("a negative fence was accepted") } catch (_: android.database.SQLException) {}
        }
    }

    @Test fun aSaveThatCannotTakeTheWriteLockFailsAtTheBusyTimeoutWhileReadsGoOn() = runBlocking {
        SqliteClaimStore.open(file, cell, busyTimeoutMs = 600).use { store ->
            assertEquals(SaveResult.STORED, store.save(StoredClaim("a", Fence(1, 0)), null))
            val locked = CountDownLatch(1)
            val release = CountDownLatch(1)
            // Another client takes the write lock and writes, uncommitted, for two seconds.
            val holder = Thread {
                val params = SQLiteDatabase.OpenParams.Builder().addOpenFlags(SQLiteDatabase.NO_LOCALIZED_COLLATORS).setJournalMode("WAL").setSynchronousMode("FULL").build()
                SQLiteDatabase.openDatabase(file, params).use { db ->
                    db.beginTransactionNonExclusive()
                    try {
                        db.execSQL("UPDATE colophon_claims SET seq = 7 WHERE name = ?", arrayOf(cell))
                        locked.countDown()
                        release.await()
                    } finally { db.endTransaction() } // rolled back
                }
            }.apply { start() }
            locked.await()
            val reads = async {
                // Every read while the lock is held answers at once with the last commit.
                (0 until 20).map { val t0 = System.nanoTime(); val f = store.fence(); Thread.sleep(50); Triple(f, (System.nanoTime() - t0) / 1_000_000, it) }
            }
            val t0 = System.nanoTime()
            refuses("a save under another client's write lock") { store.save(StoredClaim("b", Fence(1, 1)), Fence(1, 0)) }
            val waited = (System.nanoTime() - t0) / 1_000_000
            val seen = reads.await()
            release.countDown(); holder.join()
            assertTrue("the save waited about the busy timeout ($waited ms)", waited in 550..3_000)
            assertTrue("every read saw the committed fence: $seen", seen.all { it.first == Fence(1, 0) })
            val slowest = seen.maxOf { it.second - 50 }
            assertTrue("no read waited for the lock (slowest ${slowest} ms)", slowest < 200)
            println("claim store: a save under a held write lock failed after $waited ms (busy timeout 600 ms); 20 fence reads meanwhile, slowest ${slowest} ms")
            // The lock released, the same save goes through.
            assertEquals(SaveResult.STORED, store.save(StoredClaim("b", Fence(1, 1)), Fence(1, 0)))
        }
    }

    /**
     * A client that holds the file in exclusive locking mode keeps every other connection out. In WAL nothing else can
     * block a reader once the store's connections are open (an exclusive lock cannot be taken while they are), so this
     * is the case where the store's own waiting is seen: its open fails at about the busy timeout instead of hanging,
     * and works once the lock is gone.
     */
    @Test fun aFileHeldExclusivelyFailsTheOpenAtTheBusyTimeoutInsteadOfHanging() = runBlocking {
        SqliteClaimStore.open(file, cell).use { assertEquals(SaveResult.STORED, it.save(StoredClaim("a", Fence(1, 0)), null)) }
        val locked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val holder = Thread {
            SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.NO_LOCALIZED_COLLATORS).use { db ->
                db.rawQuery("PRAGMA locking_mode = EXCLUSIVE", null).use { it.moveToFirst() }
                db.beginTransaction()
                try {
                    db.execSQL("UPDATE colophon_claims SET seq = 9 WHERE name = ?", arrayOf(cell))
                    db.setTransactionSuccessful()
                } finally { db.endTransaction() }
                // The exclusive lock is kept after the commit until this connection closes.
                locked.countDown()
                release.await()
            }
        }.apply { start() }
        locked.await()
        val t0 = System.nanoTime()
        refuses("an open while another client holds the file exclusively") { SqliteClaimStore.open(file, cell, busyTimeoutMs = 400).close() }
        val waited = (System.nanoTime() - t0) / 1_000_000
        release.countDown(); holder.join()
        assertTrue("the open failed at about the busy timeout ($waited ms)", waited in 350..3_000)
        println("claim store: an open against an exclusively held file failed after $waited ms (busy timeout 400 ms)")
        SqliteClaimStore.open(file, cell, busyTimeoutMs = 400).use { assertEquals(Fence(1, 9), it.fence()) }
    }

    @Test fun aWriteThatFailsBeforeItsCommitRollsBack() = runBlocking {
        SqliteClaimStore.open(file, cell).use { store ->
            assertEquals(SaveResult.STORED, store.save(StoredClaim("a", Fence(1, 0)), null))
            store.inject(failBeforeCommit = true)
            refuses("an injected failure before the commit") { store.save(StoredClaim("b", Fence(1, 1)), Fence(1, 0)) }
            store.inject()
            assertEquals(StoredClaim("a", Fence(1, 0)), store.load())
            store.inject(readsFail = true)
            refuses("an injected read failure") { store.fence() }
            store.inject()
            assertEquals(SaveResult.STORED, store.save(StoredClaim("b", Fence(1, 1)), Fence(1, 0)))
        }
    }

    @Test fun manySavesFromOneStoreKeepEveryFenceInOrder() = runBlocking {
        SqliteClaimStore.open(file, cell).use { store ->
            var held: Fence? = null
            val t0 = System.nanoTime()
            for (i in 0 until 200) {
                val next = Fence(1, i.toLong())
                assertEquals(SaveResult.STORED, store.save(StoredClaim("claim $i", next), held))
                held = next
            }
            val perSave = (System.nanoTime() - t0) / 200 / 1_000
            assertEquals(StoredClaim("claim 199", Fence(1, 199)), store.load())
            // Reads in parallel with saves all see a fence that was stored.
            val results = (0 until 4).map { async { (0 until 50).map { store.fence()!! } } }.awaitAll().flatten()
            assertTrue(results.all { it.generation == 1L && it.seq in 0..199 })
            println("claim store: 200 durable saves, ${perSave} µs each")
        }
    }
}
