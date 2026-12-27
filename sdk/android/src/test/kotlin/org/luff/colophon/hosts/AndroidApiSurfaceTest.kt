package org.luff.colophon.hosts

import com.luff.colophon.hosts.HostAccess
import com.luff.colophon.hosts.HostSurface
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The hosts' surface rules ([HostSurface], shared with the JVM module's `ApiSurfaceTest`) over this library's own
 * compiled classes: the Android artifact carries the hosts and its Android pieces, and none of its public members hands
 * out or takes a core object or a signer, or enables the WebSocket client's plain-text test mode.
 */
class AndroidApiSurfaceTest {
    private val surface = HostSurface(File(HostAccess::class.java.protectionDomain.codeSource.location.toURI()),
        File(System.getProperty("colophon.repo") ?: "../..").canonicalFile)

    @Test fun theLibraryCarriesTheHostsAndItsAndroidPieces() {
        val names = surface.classes.map { it.name }.toSet()
        for (c in listOf("com.luff.colophon.hosts.HomeStreamHost", "com.luff.colophon.hosts.SessionCellHost", "com.luff.colophon.hosts.ColophonWebSocketFactory",
                         "org.luff.colophon.hosts.SqliteClaimStore", "org.luff.colophon.hosts.AndroidHostClock", "org.luff.colophon.hosts.AndroidHosts")) {
            assertTrue("$c is in the Android library", c in names)
        }
        // The JVM-only socket (java.net.http) is not: Android has no java.net.http.
        assertTrue("com.luff.colophon.hosts.JdkWebSocketFactory" !in names)
    }

    /** This artifact's own allowances, each with its reason. */
    private val android = mapOf(
        "org.luff.colophon.KeystoreKeys\$Companion#openOrCreate" to "the application opens its own key pair in Android Keystore",
        "org.luff.colophon.session.AndroidSession#memberKeys" to "the application's member key in Android Keystore, made for its own configuration",
        "org.luff.colophon.device.AndroidDevice#memberKeys" to "the same key, for the app's `DeviceApp`",
        "org.luff.colophon.device.AndroidDevice#ownerKeys" to "the application's own owner key in Android Keystore, for its library flow",
        "org.luff.colophon.device.AndroidLibraryPasskeys#restore" to "the flow's passkey interface: every use asks the person",
        "org.luff.colophon.device.AndroidLibraryPasskeys#restoreAny" to "the flow's passkey interface: every use asks the person",
    )

    @Test fun noMemberReachableFromJavaExposesACoreObjectOrASigner() {
        assertEquals(listOf<String>(), surface.violations(android))
        assertEquals(setOf<String>(), surface.staleAllowances(android))
        // The members that carry such types exist, and Java cannot call them (synthetic).
        assertTrue(surface.hiddenMembers().map { it.second.name }.let { found -> listOf("getHost$", "getWorker$").all { p -> found.any { it.startsWith(p) } } })
    }

    @Test fun noPublicMemberEnablesTheWebSocketClientsPlainTextMode() {
        assertEquals(listOf<String>(), surface.plaintextPaths())
    }
}
