package com.luff.colophon.hosts

import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.lang.management.ManagementFactory
import kotlin.random.Random
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The frame reader and the response-head reader on random and adversarial bytes: each input ends in a result or in one
 * of the expected failures (a protocol violation with its close code, a handshake failure, the end of the input), never
 * in another exception, a hang or an allocation beyond the bounds (measured per input with the JVM's per-thread
 * allocation counter). Fixed seeds, so a failure is reproducible.
 */
class WebSocketFuzzTest {
    private val max = ColophonWebSocketFactory.MAX_MESSAGE_BYTES
    private val threads = ManagementFactory.getThreadMXBean() as com.sun.management.ThreadMXBean
    private fun allocated(): Long = threads.getThreadAllocatedBytes(Thread.currentThread().id)

    /** Reads every event of `input`; returns how it ended. Anything but the expected failures fails the test. */
    private fun drain(input: ByteArray): String {
        val reader = FrameReader(ByteArrayInputStream(input), max)
        var events = 0
        while (true) {
            try {
                when (reader.next()) { is WebSocketEvent.Close -> return "close"; else -> events++ }
            } catch (v: WebSocketViolation) {
                check(v.closeCode in setOf(1002, 1003, 1007, 1009)) { "an unexpected close code ${v.closeCode}" }
                return "violation ${v.closeCode}"
            } catch (_: EOFException) { return "end" }
            check(events <= input.size) { "more events than bytes" }
        }
    }

    private fun validFrame(r: Random): ByteArray {
        val op = listOf(0x1, 0x9, 0xA, 0x8, 0x0).random(r)
        val n = when (r.nextInt(4)) { 0 -> r.nextInt(0, 126); 1 -> r.nextInt(126, 1000); 2 -> r.nextInt(0, 10); else -> r.nextInt(0, 3000) }
        val payload = if (op == 0x8 && n >= 2) byteArrayOf(0x03, 0xE8.toByte()) + ByteArray(minOf(n, 123) - 2) { 'r'.code.toByte() } else ByteArray(if (op and 8 != 0) minOf(n, 125) else n) { ('a' + r.nextInt(26)).code.toByte() }
        return PeerConnection.frame(op, payload, fin = r.nextInt(5) != 0)
    }

    private fun run(name: String, inputs: Int, seed: Int, make: (Random) -> ByteArray) {
        val r = Random(seed)
        val outcomes = HashMap<String, Int>()
        var peak = 0L
        val started = System.nanoTime()
        repeat(inputs) {
            val input = make(r)
            val before = allocated()
            val outcome = drain(input)
            val used = allocated() - before
            peak = maxOf(peak, used)
            // The input itself, the reader's buffers (one message of at most `max` bytes, a control payload), strings.
            assertTrue(used < 4L * input.size + 6L * max + 64 * 1024, "$name: ${used} bytes allocated for an input of ${input.size}")
            outcomes.merge(outcome.substringBefore(' ') + (outcome.substringAfter(' ', "").let { if (it.isEmpty()) "" else " $it" }), 1, Int::plus)
        }
        val ms = (System.nanoTime() - started) / 1_000_000
        println("websocket fuzz $name: $inputs inputs in $ms ms, peak ${peak / 1024} KiB per input, outcomes ${outcomes.toSortedMap()}")
    }

    @Test(timeout = 120_000) fun randomBytes() = run("random bytes", 40_000, 1) { r -> r.nextBytes(r.nextInt(0, 4096)) }

    @Test(timeout = 120_000) fun adversarialHeaders() = run("adversarial headers", 40_000, 2) { r ->
        val out = ByteArrayOutputStream()
        repeat(r.nextInt(1, 6)) {
            out.write(r.nextInt(256))
            val form = r.nextInt(3)
            val mask = if (r.nextInt(8) == 0) 0x80 else 0
            when (form) {
                0 -> out.write(mask or r.nextInt(126))
                1 -> { out.write(mask or 126); out.write(r.nextInt(256)); out.write(r.nextInt(256)) }
                else -> {
                    out.write(mask or 127)
                    val claimed = when (r.nextInt(4)) { 0 -> Long.MAX_VALUE; 1 -> -1L; 2 -> r.nextLong(); else -> r.nextLong(0, 70_000) }
                    for (i in 7 downTo 0) out.write(((claimed ushr (8 * i)) and 0xFF).toInt())
                }
            }
            if (mask != 0) out.write(r.nextBytes(4))
            out.write(r.nextBytes(r.nextInt(0, 300)))
        }
        out.toByteArray()
    }

    @Test(timeout = 120_000) fun mutatedValidStreams() = run("mutated valid streams", 40_000, 3) { r ->
        val out = ByteArrayOutputStream()
        repeat(r.nextInt(1, 8)) { out.write(validFrame(r)) }
        val bytes = out.toByteArray()
        repeat(r.nextInt(0, 4)) { if (bytes.isNotEmpty()) { val i = r.nextInt(bytes.size); bytes[i] = (bytes[i].toInt() xor (1 shl r.nextInt(8))).toByte() } }
        if (r.nextInt(4) == 0 && bytes.isNotEmpty()) bytes.copyOf(r.nextInt(bytes.size)) else bytes
    }

    @Test(timeout = 60_000) fun hugeClaimedLengthsAllocateNothingLarge() {
        // Warm up (class initialisation and the first run of the reader allocate on their own).
        repeat(100) { drain(PeerConnection.frame(1, ByteArray(0), form = 64, claimed = 1L shl 40)) }
        for (claimed in listOf(20_481L, 65_536L, 1L shl 31, 1L shl 40, Long.MAX_VALUE)) {
            val before = allocated()
            val outcome = drain(PeerConnection.frame(1, ByteArray(0), form = if (claimed <= 0xFFFF) 16 else 64, claimed = claimed))
            val used = allocated() - before
            assertEquals("violation 1009", outcome, "claimed $claimed")
            assertTrue(used < 64 * 1024, "claimed $claimed: $used bytes allocated")
        }
        assertEquals("violation 1002", drain(PeerConnection.frame(1, ByteArray(0), form = 64, claimed = -1)))
    }

    @Test(timeout = 120_000) fun responseHeads() {
        val r = Random(4)
        val valid = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: abc=\r\n\r\n".toByteArray()
        val refusal = "HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\nTransfer-Encoding: chunked\r\n\r\n{\"result\":\"refused:revoked\"}".toByteArray()
        val outcomes = HashMap<String, Int>()
        repeat(60_000) { i ->
            val input = when (i % 3) {
                0 -> r.nextBytes(r.nextInt(0, 2048))
                else -> (if (i % 3 == 1) valid else refusal).copyOf().also { b -> repeat(r.nextInt(1, 5)) { val k = r.nextInt(b.size); b[k] = r.nextInt(256).toByte() } }
            }
            val before = allocated()
            val outcome = try {
                val stream = ByteArrayInputStream(input)
                val head = ResponseHead.read(stream)
                ResponseHead.body(stream, head, ColophonWebSocketFactory.MAX_REFUSAL_BODY)
                "head"
            } catch (_: HandshakeFailure) { "refused" } catch (_: EOFException) { "end" }
            assertTrue(allocated() - before < 1024 * 1024, "a head of ${input.size} bytes allocated ${allocated() - before}")
            outcomes.merge(outcome, 1, Int::plus)
        }
        println("websocket fuzz response heads: 60000 inputs, outcomes ${outcomes.toSortedMap()}")
    }
}
