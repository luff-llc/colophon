package org.luff.colophon.hosts

import android.content.Context
import com.luff.colophon.StreamConfig
import com.luff.colophon.hosts.CellHostOptions
import com.luff.colophon.hosts.CellSession
import com.luff.colophon.hosts.ColophonWebSocketFactory
import com.luff.colophon.hosts.HomeStreamHost
import com.luff.colophon.hosts.HostAccess
import com.luff.colophon.hosts.HostClock
import com.luff.colophon.hosts.SocketFactory
import com.luff.colophon.hosts.StreamHostOptions
import com.luff.colophon.hosts.carrier
import com.luff.colophon.hosts.transportOf
import com.luff.colophon.session.ColophonSession
import com.luff.colophon.session.HomeTransport
import com.luff.colophon.session.HttpHomeTransport
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * The 0.6 hosts wired for Android in one place: the home stream over the SDK's own WebSocket client, cells whose claims
 * are kept in [SqliteClaimStore], and [AndroidHostClock], from a restored session. Nothing here hands out the engine, an
 * endpoint or a signer: the hosts take the session's opaque [HostAccess].
 *
 * ```kotlin
 * val stream = AndroidHosts.streamHost(session)                 // the session's home
 * stream.start()
 * val cell = AndroidHosts.joinCell(context, session, stream, "listening.podcasts", "now-playing", state = { anchor })
 * // On entering the foreground or a network change: stream.retryNow()
 * ```
 */
object AndroidHosts {
    /**
     * The socket factory the Android hosts use: `wss` only, the platform's TLS and trust, every deadline on
     * [AndroidHostClock], and names resolved by the platform's `DnsResolver` within the upgrade deadline and cancelled
     * with the connection.
     */
    @JvmStatic fun socketFactory(): SocketFactory = ColophonWebSocketFactory.forPlatform(AndroidHostClock, AndroidDnsResolver.default)
    /** The clock the Android hosts use. */
    @JvmStatic val clock: HostClock get() = AndroidHostClock

    /**
     * The stream host for `home` (a home's member ID; null: the session's only home), with the session's own transport
     * for ticket requests, the SDK's WebSocket client and [AndroidHostClock]. Call [HomeStreamHost.start] to connect.
     */
    suspend fun streamHost(
        session: ColophonSession,
        home: String? = null,
        cursor: String? = null,
        saveCursor: (suspend (String?) -> Unit)? = null,
        configure: ((StreamConfig) -> StreamConfig)? = null,
    ): HomeStreamHost {
        val id = home ?: session.worker.requireEngine().run { it.exchangeHomes() }.map { it.id }.singleOrNull()
            ?: throw IllegalStateException("the session does not have exactly one home: name the home")
        val transport: HomeTransport = transportOf(session, id) ?: HttpHomeTransport()
        return HomeStreamHost(StreamHostOptions(HostAccess.of(session), id, socketFactory(), transport, AndroidHostClock, configure, cursor, saveCursor))
    }

    private val stores = HashMap<String, SqliteClaimStore>()
    private val storesLock = Mutex()

    /**
     * The claim store of `namespace`/`cell` in this app's `noBackupFilesDir`, one per cell for the life of the process
     * (opened once, then shared by every host of that cell). Throws before the user's first unlock (Direct Boot).
     */
    suspend fun claimStore(context: Context, namespace: String, cell: String): SqliteClaimStore = storesLock.withLock {
        val name = "$namespace/$cell"
        stores[name] ?: SqliteClaimStore.open(context.applicationContext, name).also { stores[name] = it }
    }

    /**
     * Joins `cell` of `namespace` through `stream`, with its [claimStore] and [AndroidHostClock]. `policy` is the cell's
     * §S1 policy as JSON (null: the default); `state` gives the application's state for the cell when it joins (a
     * restarted holder retakes with it).
     */
    suspend fun joinCell(
        context: Context,
        session: ColophonSession,
        stream: HomeStreamHost,
        namespace: String,
        cell: String,
        policy: String? = null,
        state: () -> ByteArray? = { null },
    ): CellSession = CellSession.join(CellHostOptions(HostAccess.of(session), stream.carrier(), namespace, cell,
        claimStore(context, namespace, cell), policy, AndroidHostClock, state))
}
