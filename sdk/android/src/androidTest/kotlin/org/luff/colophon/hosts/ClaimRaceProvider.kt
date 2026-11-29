package org.luff.colophon.hosts

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import android.os.Process
import com.luff.colophon.hosts.Fence
import com.luff.colophon.hosts.StoredClaim
import kotlinx.coroutines.runBlocking
import java.io.File

/**
 * Test only: a claim store in another process of the test app (`android:process=":claims"` in the test manifest), so
 * [SqliteClaimStoreTest] can race two processes over one file. `call(method, path, extras)`: `pid`, `load`, or `save`
 * with the record and the expected fence; each answers in a bundle.
 */
class ClaimRaceProvider : ContentProvider() {
    private val stores = HashMap<String, SqliteClaimStore>()
    private fun store(path: String, name: String): SqliteClaimStore = synchronized(stores) {
        stores.getOrPut("$path\u0000$name") { runBlocking { SqliteClaimStore.open(File(path), name) } }
    }

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val out = Bundle()
        out.putInt("pid", Process.myPid())
        if (method == "pid") return out
        val path = arg ?: return out
        val name = extras?.getString("name") ?: return out
        val s = store(path, name)
        when (method) {
            "load" -> out.putString("claim", runBlocking { s.load() }?.claim)
            "save" -> {
                val e = extras
                val record = StoredClaim(e.getString("claim"), Fence(e.getLong("generation"), e.getLong("seq")))
                val expected = Fence(e.getLong("expectedGeneration"), e.getLong("expectedSeq"))
                out.putString("result", try { runBlocking { s.save(record, expected) }.name } catch (x: Exception) { "ERROR ${x.message}" })
            }
        }
        return out
    }

    override fun onCreate() = true
    override fun query(uri: Uri, projection: Array<out String>?, selection: String?, selectionArgs: Array<out String>?, sortOrder: String?): Cursor? = null
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
}
