package org.luff.colophon.hosts

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.os.UserManager
import com.luff.colophon.hosts.ClaimStore
import com.luff.colophon.hosts.Fence
import com.luff.colophon.hosts.SaveResult
import com.luff.colophon.hosts.StoredClaim
import com.luff.colophon.hosts.compareAndSet
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException

/** The claim database holds something this store did not write, or does not have the settings it requires. */
class ClaimStoreException(message: String) : IOException(message)

/**
 * A durable [ClaimStore] on the platform's SQLite (`android.database.sqlite`, part of the OS; no dependency is added).
 * Each cell's claim is one row of one table in a database file used for claims only (docs/hosts-06.md §7.4):
 *
 * ```sql
 * CREATE TABLE colophon_claims (name TEXT PRIMARY KEY NOT NULL CHECK (typeof(name) = 'text'),
 *   generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation BETWEEN 0 AND 9007199254740991),
 *   seq INTEGER NOT NULL CHECK (typeof(seq) = 'integer' AND seq BETWEEN 0 AND 9007199254740991),
 *   claim TEXT CHECK (claim IS NULL OR typeof(claim) = 'text'))
 * ```
 *
 * (`STRICT` needs SQLite 3.37, newer than Android 13's; the `typeof` checks give the same column types.)
 *
 * - **The compare-and-set is one `BEGIN IMMEDIATE` transaction** on the store's writing connection: check the schema
 *   and the connection's settings, read the row, compare, write, read the row back and require exactly what was
 *   written, commit. `BEGIN IMMEDIATE` takes the database's write lock before the read, so of all the clients of the
 *   file (other stores, threads, processes of the app) one at a time is between its read and its commit, and each
 *   compares against what the last commit left. A save that cannot take the lock within the busy timeout fails (an
 *   error, never [SaveResult.STALE]); anything unexpected rolls back and throws.
 * - **Durability.** WAL with `synchronous = FULL`: a commit returns only once its WAL frames are synced, and becomes
 *   visible to other connections only then (it updates the WAL index after the sync), so no reader sees a fence that
 *   could still be withdrawn, and [SaveResult.STORED] survives a crash or power loss. Android's own default for WAL is
 *   `NORMAL`, under which a commit is visible before it is synced: that is why the mode is set and read back.
 * - **Reads take no lock.** [load] and [fence] run on the store's own reading connection, each as one `SELECT` that
 *   reads the schema, the connection's settings and the row in the same snapshot. In WAL a reader neither waits for a
 *   writer nor blocks one, so the per-beat fence check is never queued behind this or another client's write (a write
 *   waiting for its sync, or for another process's lock, would otherwise delay it towards three missed beats and fail
 *   the cell). A read sees the last commit, which in WAL is synced before it is visible.
 * - **Two connections, each configured and read back.** The writer is a database object opened with WAL and
 *   `synchronous = FULL`; Android runs its transactions on its primary connection, which is configured inside a
 *   transaction (busy timeout, `trusted_schema = OFF`) and reads all four settings back in every write transaction. The
 *   reader is a second database object opened read-only with no journal-mode parameter: Android then keeps exactly one
 *   connection for it (it pools connections only for a database it runs in WAL itself) and never changes the file's
 *   journal mode from it, so every statement of the reader runs on that one connection. The store sets its busy
 *   timeout, `synchronous = FULL` and `trusted_schema = OFF` and reads all four back when it opens, and every read
 *   reports in its own statement the journal mode, `synchronous` and busy timeout of the connection that ran it and
 *   fails unless they are WAL, FULL and the configured timeout: a read that ever ran elsewhere would fail, never pass.
 *   Reads are serialised on one lane. A read blocked longer than the busy timeout (a client holding the file in
 *   exclusive locking mode, for example) fails, which the host counts as a missed fence check. SQLite ignores an unknown
 *   pragma silently, so a setting counts only once it is reported.
 * - **Fails closed.** A file SQLite finds corrupt, or that is not a database, is never deleted and replaced (Android's
 *   default for a corrupt database): the open fails. The file holds exactly the claim table and its key's index (SQLite's own `sqlite_` tables, which
 *   no statement can create, are allowed). Any other object (a trigger that could delete or rewrite the row, a view,
 *   another table or index), found at open or in any read or write, is a [ClaimStoreException]. Each read checks every
 *   column's type and range and that the claim is UTF-8; a row it cannot validate is an error, never skipped.
 *
 * **Where it lives.** In credential-encrypted storage outside backups: [open] with a context uses `noBackupFilesDir`
 * (a restored backup would bring back an old fence, and a host could then reserve a generation that another device's
 * history already passed). Credential-encrypted storage is readable from the first unlock after boot until the next
 * reboot, also while the screen is locked, so a device playing in the background keeps checking its fence. It is not
 * readable before the first unlock (Direct Boot): [open] refuses then rather than open a database that cannot be
 * read, and the app opens it once `ACTION_USER_UNLOCKED` arrives. Do not place the file in device-protected storage.
 */
class SqliteClaimStore private constructor(
    private val writer: SQLiteDatabase,
    private val reader: SQLiteDatabase,
    /** The cell's name in the file (any stable string, such as `"<namespace>/<cell>"`). */
    val name: String,
    private val busyTimeoutMs: Int,
) : ClaimStore, AutoCloseable {
    /** Each connection on its own serial lane, off the caller's thread: SQLite's calls block. */
    private val writeLane = Dispatchers.IO.limitedParallelism(1)
    private val readLane = Dispatchers.IO.limitedParallelism(1)
    @Volatile private var readsFail = false
    @Volatile private var failBeforeCommit = false

    companion object {
        /** The only table. */
        const val SCHEMA = "CREATE TABLE colophon_claims (name TEXT PRIMARY KEY NOT NULL CHECK (typeof(name) = 'text'), " +
            "generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation BETWEEN 0 AND 9007199254740991), " +
            "seq INTEGER NOT NULL CHECK (typeof(seq) = 'integer' AND seq BETWEEN 0 AND 9007199254740991), " +
            "claim TEXT CHECK (claim IS NULL OR typeof(claim) = 'text'))"
        /** The database file [open] uses in `noBackupFilesDir`. */
        const val FILE_NAME = "colophon-claims.db"
        const val DEFAULT_BUSY_TIMEOUT_MS = 5_000

        /**
         * Android's default error handler deletes a database it finds corrupt and lets the open start over with an empty
         * file: for a claim store that would silently reset the held fence. This one leaves the file alone, so the open
         * or the statement fails and the store fails closed.
         */
        private val KEEP_CORRUPT_FILES = android.database.DatabaseErrorHandler { }

        /** Every object the file may hold besides SQLite's own tables, as `type|name|tbl_name|sql`, sorted. */
        private val EXPECTED = listOf("index|sqlite_autoindex_colophon_claims_1|colophon_claims|", "table|colophon_claims|colophon_claims|$SCHEMA")
        private const val OBJECTS = "SELECT type || '|' || name || '|' || tbl_name || '|' || coalesce(sql, '') FROM sqlite_master " +
            "WHERE NOT (type = 'table' AND name LIKE 'sqlite\\_%' ESCAPE '\\' AND name = tbl_name) ORDER BY type, name"

        /**
         * The store for `name` in `noBackupFilesDir/colophon-claims.db` of `context`'s credential-encrypted storage.
         * Throws [ClaimStoreException] before the user's first unlock since boot (Direct Boot), or when the file is not
         * this store's.
         */
        suspend fun open(context: Context, name: String, busyTimeoutMs: Int = DEFAULT_BUSY_TIMEOUT_MS): SqliteClaimStore {
            if (context.isDeviceProtectedStorage) throw ClaimStoreException("the claim store must be in credential-encrypted storage, not device-protected storage")
            val users = context.getSystemService(UserManager::class.java)
            if (users != null && !users.isUserUnlocked) throw ClaimStoreException("the claim store cannot be opened before the user's first unlock")
            return open(File(context.noBackupFilesDir, FILE_NAME), name, busyTimeoutMs)
        }

        /**
         * The store for `name` in the database `file`, made if it does not exist. Throws when the file is not this store's.
         * Internal: an app always opens the store in `noBackupFilesDir` through `open(context, name)`; tests use a file.
         */
        internal suspend fun open(file: File, name: String, busyTimeoutMs: Int = DEFAULT_BUSY_TIMEOUT_MS): SqliteClaimStore = withContext(Dispatchers.IO) {
            require(busyTimeoutMs > 0) { "the busy timeout is positive" }
            val writer = connection(file)
            try {
                // The primary connection's settings, applied in a transaction (so on that connection) before the first
                // BEGIN IMMEDIATE that waits on them.
                writer.beginTransactionNonExclusive()
                try { configureWriter(writer, busyTimeoutMs); writer.setTransactionSuccessful() } finally { writer.endTransaction() }
                // BEGIN IMMEDIATE: two clients opening a new file at once cannot both create the table.
                writer.beginTransactionNonExclusive()
                try {
                    verifySettings(writer, busyTimeoutMs)
                    if (objects(writer).isEmpty()) writer.execSQL(SCHEMA)
                    verifySchema(writer)
                    writer.setTransactionSuccessful()
                } finally { writer.endTransaction() }
                val reader = readerConnection(file, busyTimeoutMs)
                try { held(reader, name, busyTimeoutMs) } catch (e: Exception) { reader.close(); throw e }
                SqliteClaimStore(writer, reader, name, busyTimeoutMs)
            } catch (e: Exception) {
                writer.close()
                throw e
            }
        }

        /**
         * A database object for `file`: WAL and `synchronous = FULL` through the open parameters, applied by Android to
         * each connection it opens; no `android_metadata` table (`NO_LOCALIZED_COLLATORS`).
         */
        private fun connection(file: File): SQLiteDatabase {
            val params = SQLiteDatabase.OpenParams.Builder()
                .addOpenFlags(SQLiteDatabase.CREATE_IF_NECESSARY or SQLiteDatabase.NO_LOCALIZED_COLLATORS)
                .setErrorHandler(KEEP_CORRUPT_FILES)
                .setJournalMode("WAL")
                .setSynchronousMode("FULL")
                .build()
            return SQLiteDatabase.openDatabase(file, params)
        }

        /**
         * The reading connection: read-only and without a journal-mode parameter, so Android opens exactly one connection
         * for it and leaves the file's journal mode (WAL, set by the writer) alone. Its settings are set and read back here.
         */
        private fun readerConnection(file: File, busyTimeoutMs: Int): SQLiteDatabase {
            val params = SQLiteDatabase.OpenParams.Builder()
                .addOpenFlags(SQLiteDatabase.OPEN_READONLY or SQLiteDatabase.NO_LOCALIZED_COLLATORS)
                .setErrorHandler(KEEP_CORRUPT_FILES)
                // A synchronous mode keeps Android's legacy compatibility WAL (a pooled mode) off for this object.
                .setSynchronousMode("FULL")
                .build()
            val db = SQLiteDatabase.openDatabase(file, params)
            try {
                text(db, "PRAGMA busy_timeout = $busyTimeoutMs")
                text(db, "PRAGMA synchronous = FULL")
                text(db, "PRAGMA trusted_schema = OFF")
                verifySettings(db, busyTimeoutMs)
            } catch (e: Exception) { db.close(); throw e }
            return db
        }

        /** Sets the writing connection's own settings: Android runs a transaction's statements on its primary connection. */
        private fun configureWriter(db: SQLiteDatabase, busyTimeoutMs: Int) {
            text(db, "PRAGMA busy_timeout = $busyTimeoutMs")
            text(db, "PRAGMA trusted_schema = OFF")
        }

        /** What the connection reports for each setting the store requires. */
        internal fun settings(db: SQLiteDatabase): Map<String, String?> =
            listOf("journal_mode", "synchronous", "busy_timeout", "trusted_schema").associateWith { text(db, "PRAGMA $it")?.lowercase() }

        private fun verifySettings(db: SQLiteDatabase, busyTimeoutMs: Int) {
            val required = mapOf("journal_mode" to "wal", "synchronous" to "2", "busy_timeout" to busyTimeoutMs.toString(), "trusted_schema" to "0")
            val got = settings(db)
            for ((k, v) in required) if (got[k] != v) throw ClaimStoreException("the claim database reports $k = ${got[k] ?: "nothing"}, not $v")
        }

        private fun text(db: SQLiteDatabase, sql: String): String? = db.rawQuery(sql, null).use { c -> if (c.moveToFirst() && !c.isNull(0)) c.getString(0) else null }
        private fun objects(db: SQLiteDatabase): List<String> = db.rawQuery(OBJECTS, null).use { c ->
            val out = ArrayList<String>()
            while (c.moveToNext()) out.add(c.getString(0))
            out
        }
        private fun verifySchema(db: SQLiteDatabase) {
            if (objects(db) != EXPECTED) throw ClaimStoreException("the claim database holds something other than the claim table")
            if (text(db, "SELECT count(*) FROM sqlite_temp_master") != "0") throw ClaimStoreException("the claim connection holds temporary schema objects")
        }

        /**
         * The read: the schema and the row in one statement, so in one snapshot. The left join keeps the schema row when
         * no claim is stored; a second row for the name (impossible under the key's index, which the schema check
         * requires) fails.
         */
        private const val READ = "SELECT s.objects, s.temp, s.journal, s.sync, s.busy, typeof(c.generation), typeof(c.seq), typeof(c.claim), c.generation, c.seq, CAST(c.claim AS BLOB), c.name IS NOT NULL " +
            "FROM (SELECT (SELECT group_concat(o, char(10)) FROM (SELECT type || '|' || name || '|' || tbl_name || '|' || coalesce(sql, '') AS o FROM sqlite_master " +
            "WHERE NOT (type = 'table' AND name LIKE 'sqlite\\_%' ESCAPE '\\' AND name = tbl_name) ORDER BY type, name)) AS objects, " +
            "(SELECT count(*) FROM sqlite_temp_master) AS temp, (SELECT * FROM pragma_journal_mode) AS journal, " +
            "(SELECT * FROM pragma_synchronous) AS sync, (SELECT * FROM pragma_busy_timeout) AS busy) AS s " +
            "LEFT JOIN colophon_claims AS c ON c.name = ?"

        /**
         * The held row for `name`, validated column by column, with the schema and the settings of the connection that
         * ran the statement, which must be WAL, FULL and exactly `busyTimeoutMs`.
         */
        private fun held(db: SQLiteDatabase, name: String, busyTimeoutMs: Int): StoredClaim? = db.rawQuery(READ, arrayOf(name)).use { c ->
            if (!c.moveToFirst()) throw ClaimStoreException("the claim database could not be read")
            if ((if (c.isNull(0)) "" else c.getString(0)) != EXPECTED.joinToString("\n") || c.getLong(1) != 0L) {
                throw ClaimStoreException("the claim database holds something other than the claim table")
            }
            val journal = c.getString(2)?.lowercase(); val sync = c.getString(3); val busy = if (c.isNull(4)) -1L else c.getLong(4)
            if (journal != "wal" || sync != "2" || busy != busyTimeoutMs.toLong()) {
                throw ClaimStoreException("the claim connection reports journal_mode $journal, synchronous $sync, busy_timeout $busy")
            }
            if (c.getLong(11) == 0L) { if (c.moveToNext()) throw ClaimStoreException("the claim database could not be read"); return null }
            if (c.getString(5) != "integer" || c.getString(6) != "integer" || c.getString(7) !in setOf("text", "null")) {
                throw ClaimStoreException("the stored claim has a column of the wrong type")
            }
            val generation = c.getLong(8); val seq = c.getLong(9)
            if (!Fence.isValid(generation) || !Fence.isValid(seq)) throw ClaimStoreException("the stored claim's fence is out of range")
            val claim = if (c.getString(7) == "null") null else {
                val bytes = c.getBlob(10) ?: throw ClaimStoreException("the stored claim could not be read")
                if (!isUtf8(bytes)) throw ClaimStoreException("the stored claim is not UTF-8")
                String(bytes, Charsets.UTF_8)
            }
            if (c.moveToNext()) throw ClaimStoreException("more than one claim is stored under one name")
            StoredClaim(claim, Fence(generation, seq))
        }
    }

    override suspend fun load(): StoredClaim? = withContext(readLane) { read() }
    override suspend fun fence(): Fence? = withContext(readLane) { read()?.fence }

    private fun read(): StoredClaim? {
        if (readsFail) throw ClaimStoreException("the claim database could not be read (injected)")
        return held(reader, name, busyTimeoutMs)
    }

    override suspend fun save(record: StoredClaim, expected: Fence?): SaveResult = withContext(writeLane) {
        writer.beginTransactionNonExclusive()
        try {
            verifySettings(writer, busyTimeoutMs)
            verifySchema(writer)
            val next = compareAndSet(held(writer, name, busyTimeoutMs), record, expected) ?: return@withContext SaveResult.STALE
            val changed = writer.compileStatement(
                "INSERT INTO colophon_claims (name, generation, seq, claim) VALUES (?, ?, ?, ?) " +
                    "ON CONFLICT (name) DO UPDATE SET generation = excluded.generation, seq = excluded.seq, claim = excluded.claim",
            ).use { st ->
                st.bindString(1, name)
                st.bindLong(2, next.fence.generation)
                st.bindLong(3, next.fence.seq)
                if (next.claim == null) st.bindNull(4) else st.bindString(4, next.claim)
                st.executeUpdateDelete()
            }
            if (changed != 1) throw ClaimStoreException("the claim write changed $changed rows")
            // Read back inside the transaction: what commits is exactly what was written, or nothing.
            if (held(writer, name, busyTimeoutMs) != next) throw ClaimStoreException("the claim read back is not the claim written")
            if (failBeforeCommit) throw ClaimStoreException("the claim write failed before its commit (injected)")
            writer.setTransactionSuccessful()
            SaveResult.STORED
        } finally {
            // Commits when marked successful, else rolls back. A commit that fails throws: the save failed.
            writer.endTransaction()
        }
    }

    /** What the writing and the reading connection report for the settings the store requires (tests). */
    internal suspend fun connectionSettings(): List<Map<String, String?>> = listOf(
        withContext(writeLane) { writer.beginTransactionNonExclusive(); try { settings(writer) } finally { writer.endTransaction() } },
        withContext(readLane) { settings(reader) },
    )
    /** Faults injected for tests: reads fail, or a save fails after its write and before its commit. */
    internal fun inject(readsFail: Boolean = false, failBeforeCommit: Boolean = false) { this.readsFail = readsFail; this.failBeforeCommit = failBeforeCommit }

    override fun close() { writer.close(); reader.close() }
}

/** Whether `bytes` is well-formed UTF-8 (no overlong form, no surrogate, nothing above U+10FFFF, nothing cut off). */
private fun isUtf8(bytes: ByteArray): Boolean {
    var i = 0
    val n = bytes.size
    fun cont(k: Int, lo: Int = 0x80, hi: Int = 0xBF): Boolean = k < n && (bytes[k].toInt() and 0xFF) in lo..hi
    while (i < n) {
        val b = bytes[i].toInt() and 0xFF
        i += when {
            b < 0x80 -> 1
            b in 0xC2..0xDF -> if (cont(i + 1)) 2 else return false
            b == 0xE0 -> if (cont(i + 1, 0xA0) && cont(i + 2)) 3 else return false
            b in 0xE1..0xEC || b in 0xEE..0xEF -> if (cont(i + 1) && cont(i + 2)) 3 else return false
            b == 0xED -> if (cont(i + 1, 0x80, 0x9F) && cont(i + 2)) 3 else return false
            b == 0xF0 -> if (cont(i + 1, 0x90) && cont(i + 2) && cont(i + 3)) 4 else return false
            b in 0xF1..0xF3 -> if (cont(i + 1) && cont(i + 2) && cont(i + 3)) 4 else return false
            b == 0xF4 -> if (cont(i + 1, 0x80, 0x8F) && cont(i + 2) && cont(i + 3)) 4 else return false
            else -> return false
        }
    }
    return true
}
