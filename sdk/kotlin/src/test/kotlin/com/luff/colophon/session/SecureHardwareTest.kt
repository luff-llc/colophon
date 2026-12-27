package com.luff.colophon.session

import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A device whose Keystore would keep the app's new keys in software: the person hears why, and nothing is made. */
class SecureHardwareTest {
    private class NoKeys : AsyncKeyProvider by SoftwareKeys() {
        override suspend fun publicKeys(): KeyPublicPoints = throw KeyCustodyException.NoSecureHardware()
    }

    @Test(timeout = 60_000)
    fun aDeviceThatCannotKeepItsKeysMakesNothing() = runBlocking<Unit> {
        val address = "${"ab".repeat(32)} https://home.test"
        val steps = mapOf<String, suspend (DeviceLibraryFlow) -> Unit>("start" to { it.startNewLibrary() },
            "ask" to { it.askAnotherDevice(address) }, "sign in" to { it.signInWithPasskey(address) })
        for ((name, step) in steps) for (lacks in if (name == "start") listOf("member", "owner") else listOf("member")) {
            val dir = Files.createTempDirectory("colophon-hardware-").toFile()
            try {
                val medium = MemoryMedium()
                val app = DeviceApp(appName = "Taupe", deviceLabel = "Pixel", namespaces = listOf("notes"), medium = medium,
                    privateDirectory = File(dir, "session"), memberKeys = if (lacks == "member") NoKeys() else SoftwareKeys(),
                    deviceSecrets = MemoryDeviceSecrets(), notes = FileDeviceNote(File(dir, "note.json")),
                    homeTransport = HomeTransport { throw HomeTransportException.Offline("offline") })
                val passkey = TestPasskey()
                val passkeys = object : LibraryPasskeys {
                    override suspend fun register(account: String, name: String) = error("unused")
                    override fun authenticator() = passkey.authenticator()
                    override fun restore(descriptor: ByteArray): AsyncKeyProvider = passkey
                    override fun isCancellation(error: Throwable) = false
                }
                val flow = DeviceLibraryFlow(app, LibraryFlowSettings(appName = "Taupe", relyingParty = passkey.rp, homeFor = { "https://home.test/$it/" },
                    homeLabel = "Home", homeRequest = { _, _ -> error("unused") }), passkeys, if (lacks == "owner") NoKeys() else SoftwareKeys())
                flow.start()
                step(flow)
                assertEquals<LibraryFlowNotice?>(LibraryFlowNotice.NoSecureHardware, flow.notice.value, "$name, $lacks")
                assertEquals<LibraryFlowState>(LibraryFlowState.FirstOpen, flow.state.value)
                assertNull(app.notes.read())
                assertTrue(medium.listing().isEmpty() && passkey.assertCount == 0)
            } finally { dir.deleteRecursively() }
        }
    }
}
