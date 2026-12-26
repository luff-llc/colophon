package com.luff.colophon.hosts

import com.luff.colophon.session.ColophonSession
import com.luff.colophon.session.HttpHomeTransport
import com.luff.colophon.session.SessionPhase
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

/**
 * Keeps a live stream to each home of the open [session], as the Swift SDK's `SessionStreams` does. A home's event runs
 * an exchange pass; while every home is live the session polls none of them. [stop] when the session closes.
 */
class SessionStreams(private val session: ColophonSession, scope: CoroutineScope, private val socket: SocketFactory,
                     private val clock: HostClock = SystemHostClock) {
    private var context: String? = null
    private val hosts = ConcurrentHashMap<String, HomeStreamHost>()
    private val following: Job = scope.launch {
        session.state.map { s ->
            // An exchange shows the ready session as refreshing while it publishes: the streams stay.
            val open = session.hasUsableContent && (s.phase == SessionPhase.Ready || s.phase == SessionPhase.Refreshing)
            if (open) s.context to s.homes.map { it.id }.toSet() else null
        }.distinctUntilChanged().collect { wanted -> follow(wanted?.second ?: setOf(), wanted?.first) }
    }

    private suspend fun follow(homes: Set<String>, context: String?) {
        if (context != this.context) { stopHosts(); this.context = context }
        for (id in hosts.keys - homes) hosts.remove(id)?.stop()
        for (id in homes - hosts.keys) {
            val host = try {
                HomeStreamHost(StreamHostOptions(HostAccess.of(session), id, socket, transportOf(session, id) ?: HttpHomeTransport(), clock))
            } catch (e: CancellationException) { throw e } catch (_: Exception) { continue }
            hosts[id] = host
            host.on { if (it is StreamHostEvent.Status) live() }
            host.start()
        }
        live()
    }

    private fun live() { session.homesLive = hosts.isNotEmpty() && hosts.values.all { it.live } }

    /** The app came to the foreground, or the network came back: a stream that waits tries again now. */
    fun retryNow() { hosts.values.forEach { it.retryNow() } }

    private fun stopHosts() { hosts.keys.toList().forEach { hosts.remove(it)?.stop() } }

    fun stop() {
        following.cancel()
        stopHosts()
        session.homesLive = false
    }
}
