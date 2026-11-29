package com.luff.colophon.hosts

import com.luff.colophon.HttpAnswer
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * A scripted WebSocket server on loopback for protocol tests (JVM and Android): it accepts connections and runs a
 * script against each, reading the client's request and frames and writing whatever bytes the script chooses, valid or
 * not. Test use only.
 */
class ScriptedPeer(private val script: (PeerConnection) -> Unit) : AutoCloseable {
    private val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    val port: Int get() = server.localPort
    val failures: MutableList<Throwable> = Collections.synchronizedList(ArrayList())
    val connections: MutableList<PeerConnection> = Collections.synchronizedList(ArrayList())
    private val thread = Thread {
        while (!server.isClosed) {
            val s = try { server.accept() } catch (_: Exception) { break }
            val c = PeerConnection(s)
            connections.add(c)
            Thread {
                try { script(c) } catch (_: java.net.SocketException) {} catch (_: EOFException) {} catch (t: Throwable) { failures.add(t) } finally { c.done.countDown(); runCatching { s.close() } }
            }.apply { isDaemon = true; start() }
        }
    }.apply { isDaemon = true; start() }

    fun url(path: String = "/stream?ticket=T0KEN") = "ws://127.0.0.1:$port$path"
    override fun close() { server.close(); thread.join(2_000) }
}

/** One accepted connection, seen from the server. */
class PeerConnection(val socket: Socket) {
    val input: InputStream = socket.getInputStream()
    val output: OutputStream = socket.getOutputStream()
    val done = CountDownLatch(1)
    var requestLines: List<String> = listOf(); private set
    val key: String get() = header("Sec-WebSocket-Key") ?: ""
    fun header(name: String): String? = requestLines.drop(1).firstOrNull { it.substringBefore(':').trim().equals(name, ignoreCase = true) }?.substringAfter(':')?.trim()
    /** Every client frame read, in order. */
    val received: MutableList<ClientFrame> = Collections.synchronizedList(ArrayList())

    fun readRequest(): List<String> {
        val head = StringBuilder()
        while (!head.endsWith("\r\n\r\n")) { val b = input.read(); if (b < 0) throw EOFException(); head.append(b.toChar()) }
        requestLines = head.removeSuffix("\r\n\r\n").split("\r\n")
        return requestLines
    }
    fun write(bytes: ByteArray) { output.write(bytes); output.flush() }
    fun write(text: String) = write(text.toByteArray(Charsets.ISO_8859_1))
    fun accept(extra: String = "", accept: String = acceptFor(key), status: String = "HTTP/1.1 101 Switching Protocols") =
        write("$status\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n$extra\r\n")

    /** One client frame: it must be masked; its payload is unmasked here. */
    class ClientFrame(val fin: Boolean, val opcode: Int, val payload: ByteArray, val mask: ByteArray, val masked: Boolean) {
        val closeCode: Int? get() = if (opcode == 8 && payload.size >= 2) ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF) else null
        val text: String get() = String(payload, Charsets.UTF_8)
    }
    fun readFrame(): ClientFrame {
        fun b(): Int { val v = input.read(); if (v < 0) throw EOFException(); return v }
        val b0 = b(); val b1 = b()
        var n = (b1 and 0x7F).toLong()
        if (n == 126L) n = ((b() shl 8) or b()).toLong() else if (n == 127L) { n = 0; repeat(8) { n = (n shl 8) or b().toLong() } }
        val masked = b1 and 0x80 != 0
        val mask = if (masked) ByteArray(4) { b().toByte() } else ByteArray(4)
        val payload = ByteArray(n.toInt()) { i -> (b() xor mask[i and 3].toInt()).toByte() }
        return ClientFrame(b0 and 0x80 != 0, b0 and 0x0F, payload, mask, masked).also { received.add(it) }
    }
    /** Reads client frames until a close frame (returned) or the end (null). */
    fun readUntilClose(): ClientFrame? {
        while (true) { val f = try { readFrame() } catch (_: Exception) { return null }; if (f.opcode == 8) return f }
    }

    companion object {
        fun acceptFor(key: String): String =
            Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray()))

        /**
         * A server frame, as valid or as broken as asked: `rsv` bits, a mask the server must not set, and the length in
         * a chosen form (7, 16 or 64 bits) or a claimed length that differs from the payload.
         */
        fun frame(opcode: Int, payload: ByteArray, fin: Boolean = true, rsv: Int = 0, masked: Boolean = false, form: Int? = null, claimed: Long? = null): ByteArray {
            val n = claimed ?: payload.size.toLong()
            val f = form ?: when { n <= 125 -> 7; n <= 0xFFFF -> 16; else -> 64 }
            val out = java.io.ByteArrayOutputStream()
            out.write((if (fin) 0x80 else 0) or (rsv shl 4) or opcode)
            val m = if (masked) 0x80 else 0
            when (f) {
                7 -> out.write(m or n.toInt())
                16 -> { out.write(m or 126); out.write((n ushr 8).toInt() and 0xFF); out.write(n.toInt() and 0xFF) }
                else -> { out.write(m or 127); for (i in 7 downTo 0) out.write(((n ushr (8 * i)) and 0xFF).toInt()) }
            }
            val mask = byteArrayOf(1, 2, 3, 4)
            if (masked) out.write(mask)
            out.write(if (masked) ByteArray(payload.size) { i -> (payload[i].toInt() xor mask[i and 3].toInt()).toByte() } else payload)
            return out.toByteArray()
        }
        fun text(s: String, fin: Boolean = true) = frame(1, s.toByteArray(Charsets.UTF_8), fin)
        fun close(code: Int?, reason: ByteArray = ByteArray(0)) = frame(8, if (code == null) ByteArray(0) else byteArrayOf((code ushr 8).toByte(), code.toByte()) + reason)
    }
}

/** What a socket reported, in order, as short strings (`open`, `message:<text>`, `refused:<status>`, `closed:<code>`). */
class Reports : SocketHandlers {
    val events: MutableList<String> = Collections.synchronizedList(ArrayList())
    @Volatile var answer: HttpAnswer? = null
    val opened = CountDownLatch(1)
    val ended = CountDownLatch(1)
    val messages: List<String> get() = synchronized(events) { events.filter { it.startsWith("message:") }.map { it.removePrefix("message:") } }
    override fun open() { events.add("open"); opened.countDown() }
    override fun message(text: String) { events.add("message:$text") }
    override fun refused(answer: HttpAnswer) { this.answer = answer; events.add("refused:${answer.status}"); ended.countDown() }
    override fun closed(code: Int?) { events.add("closed:$code"); ended.countDown() }
    fun awaitEnd(ms: Long = 10_000): Boolean = ended.await(ms, TimeUnit.MILLISECONDS)
    fun snapshot(): List<String> = synchronized(events) { events.toList() }
}
