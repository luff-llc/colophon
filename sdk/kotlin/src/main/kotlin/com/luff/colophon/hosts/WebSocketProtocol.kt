package com.luff.colophon.hosts

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * The RFC 6455 rules [ColophonWebSocketFactory] applies, kept apart from its sockets so they can be tested on bytes
 * alone. Client role only: every frame it builds is masked, and every frame it reads must be unmasked.
 */
internal object WebSocketProtocol {
    /** The GUID of RFC 6455 §1.3. */
    private const val GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    const val TEXT = 0x1
    const val BINARY = 0x2
    const val CONTINUATION = 0x0
    const val CLOSE = 0x8
    const val PING = 0x9
    const val PONG = 0xA
    /** The largest payload of a control frame (§5.5). */
    const val MAX_CONTROL = 125

    /** A fresh `Sec-WebSocket-Key`: 16 random bytes, base64 (§4.1). */
    fun key(random: SecureRandom): String = Base64.getEncoder().encodeToString(ByteArray(16).also { random.nextBytes(it) })
    /** The `Sec-WebSocket-Accept` a server must answer `key` with (§4.2.2). */
    fun accept(key: String): String =
        Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest((key + GUID).toByteArray(Charsets.US_ASCII)))

    /** A close code a peer may send (§7.4.1 and the IANA registry: 1000–1003, 1007–1014, 3000–4999). */
    fun isValidCloseCode(code: Int): Boolean = code in 1000..1003 || code in 1007..1014 || code in 3000..4999

    /** One client frame, FIN set, masked with a fresh key from `random` (§5.2, §5.3). */
    fun frame(opcode: Int, payload: ByteArray, random: SecureRandom): ByteArray {
        val n = payload.size
        val header = when {
            n <= 125 -> 2
            n <= 0xFFFF -> 4
            else -> 10
        }
        val out = ByteArray(header + 4 + n)
        out[0] = (0x80 or opcode).toByte()
        when (header) {
            2 -> out[1] = (0x80 or n).toByte()
            4 -> { out[1] = (0x80 or 126).toByte(); out[2] = (n ushr 8).toByte(); out[3] = n.toByte() }
            else -> {
                out[1] = (0x80 or 127).toByte()
                for (i in 0 until 8) out[2 + i] = (n.toLong() ushr (56 - 8 * i)).toByte()
            }
        }
        val mask = ByteArray(4).also { random.nextBytes(it) }
        System.arraycopy(mask, 0, out, header, 4)
        for (i in 0 until n) out[header + 4 + i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
        return out
    }

    /** A close frame's payload: the code alone, no reason. */
    fun closePayload(code: Int): ByteArray = byteArrayOf((code ushr 8).toByte(), code.toByte())

    /** Whether `bytes` is well-formed UTF-8 (no overlong form, no surrogate, nothing above U+10FFFF, nothing cut off). */
    fun isUtf8(bytes: ByteArray, from: Int = 0, to: Int = bytes.size): Boolean {
        var i = from
        fun cont(k: Int, lo: Int = 0x80, hi: Int = 0xBF): Boolean = k < to && (bytes[k].toInt() and 0xFF) in lo..hi
        while (i < to) {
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
}

/** The peer broke the protocol; the connection is failed with `closeCode` (§7.1.7). The message names no data. */
internal class WebSocketViolation(val closeCode: Int, message: String) : IOException(message)

/** What [FrameReader.next] read. */
internal sealed class WebSocketEvent {
    class Text(val text: String) : WebSocketEvent()
    class Ping(val payload: ByteArray) : WebSocketEvent()
    object Pong : WebSocketEvent()
    /** A close frame: its code (null: none was given, 1005) and reason. */
    class Close(val code: Int?, val reason: String) : WebSocketEvent()
}

/**
 * Reads a server's frames from `input` and joins text fragments into whole messages, failing closed on anything RFC
 * 6455 or the stream does not allow: a reserved bit, an unknown opcode, a masked frame, a fragmented or oversized
 * control frame, a length not in its minimal encoding or with its top bit set, a continuation with no message or a new
 * message inside one, a binary message (the home sends only text: 1003), a message over `maxMessage` bytes (1009),
 * text or a close reason that is not UTF-8 (1007), and a close frame with one byte or a code no peer may send. Every
 * allocation is bounded before it is made: a payload is read only once its length passed these checks, so no claimed
 * length can make it allocate more than `maxMessage` bytes (or 125 for a control frame). The end of `input` is an
 * [EOFException].
 */
internal class FrameReader(private val input: InputStream, private val maxMessage: Int) {
    /** The fragments of the text message in progress, or null. */
    private var message: ByteArray? = null
    private var messageSize = 0

    private fun byte(): Int { val b = input.read(); if (b < 0) throw EOFException("the connection ended"); return b }
    private fun readFully(n: Int): ByteArray {
        val out = ByteArray(n)
        var at = 0
        while (at < n) { val k = input.read(out, at, n - at); if (k < 0) throw EOFException("the connection ended"); at += k }
        return out
    }

    fun next(): WebSocketEvent {
        while (true) {
            val b0 = byte(); val b1 = byte()
            val fin = b0 and 0x80 != 0
            if (b0 and 0x70 != 0) throw WebSocketViolation(1002, "a reserved bit is set")
            val opcode = b0 and 0x0F
            if (b1 and 0x80 != 0) throw WebSocketViolation(1002, "the server masked a frame")
            val control = opcode and 0x08 != 0
            when (opcode) {
                WebSocketProtocol.CONTINUATION, WebSocketProtocol.TEXT, WebSocketProtocol.BINARY, WebSocketProtocol.CLOSE, WebSocketProtocol.PING, WebSocketProtocol.PONG -> {}
                else -> throw WebSocketViolation(1002, "an unknown opcode")
            }
            var length = (b1 and 0x7F).toLong()
            if (length == 126L) {
                length = ((byte() shl 8) or byte()).toLong()
                if (length < 126) throw WebSocketViolation(1002, "a length is not in its shortest form")
            } else if (length == 127L) {
                var l = 0L
                repeat(8) { l = (l shl 8) or byte().toLong() }
                if (l < 0) throw WebSocketViolation(1002, "a length has its top bit set")
                if (l <= 0xFFFF) throw WebSocketViolation(1002, "a length is not in its shortest form")
                length = l
            }
            if (control) {
                if (!fin) throw WebSocketViolation(1002, "a control frame is fragmented")
                if (length > WebSocketProtocol.MAX_CONTROL) throw WebSocketViolation(1002, "a control frame is too long")
                val payload = readFully(length.toInt())
                when (opcode) {
                    WebSocketProtocol.PING -> return WebSocketEvent.Ping(payload)
                    WebSocketProtocol.PONG -> return WebSocketEvent.Pong
                    else -> return close(payload)
                }
            }
            when (opcode) {
                WebSocketProtocol.BINARY -> throw WebSocketViolation(1003, "a binary message")
                WebSocketProtocol.TEXT -> if (message != null) throw WebSocketViolation(1002, "a new message inside a fragmented one")
                else -> if (message == null) throw WebSocketViolation(1002, "a continuation with no message")
            }
            if (length > maxMessage - messageSize) throw WebSocketViolation(1009, "a message is too big")
            val n = length.toInt()
            // The buffer grows with what arrived (doubling, never past `maxMessage`), so the bytes allocated stay
            // proportional to the bytes received.
            var buffer = if (opcode == WebSocketProtocol.TEXT) ByteArray(if (fin) n else maxOf(n, 256).coerceAtMost(maxMessage)) else message!!
            if (messageSize + n > buffer.size) buffer = buffer.copyOf(maxOf(messageSize + n, buffer.size * 2).coerceAtMost(maxMessage))
            var at = 0
            while (at < n) {
                val k = input.read(buffer, messageSize + at, n - at)
                if (k < 0) throw EOFException("the connection ended")
                at += k
            }
            messageSize += n
            if (!fin) { message = buffer; continue }
            message = null
            val size = messageSize
            messageSize = 0
            if (!WebSocketProtocol.isUtf8(buffer, 0, size)) throw WebSocketViolation(1007, "a text message is not UTF-8")
            return WebSocketEvent.Text(String(buffer, 0, size, Charsets.UTF_8))
        }
    }

    private fun close(payload: ByteArray): WebSocketEvent.Close {
        if (payload.isEmpty()) return WebSocketEvent.Close(null, "")
        if (payload.size == 1) throw WebSocketViolation(1002, "a close frame of one byte")
        val code = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
        if (!WebSocketProtocol.isValidCloseCode(code)) throw WebSocketViolation(1002, "a close code no peer may send")
        if (!WebSocketProtocol.isUtf8(payload, 2, payload.size)) throw WebSocketViolation(1007, "a close reason is not UTF-8")
        return WebSocketEvent.Close(code, String(payload, 2, payload.size - 2, Charsets.UTF_8))
    }
}
