package com.luff.colophon.hosts

import com.luff.colophon.session.ColophonSession
import com.luff.colophon.session.Device
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.lang.reflect.Modifier
import java.net.URI
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import javax.tools.JavaFileObject
import javax.tools.SimpleJavaFileObject
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Pins the module's surface as Java sees it ([HostSurface]): no member a Java caller can reach without reflection hands
 * out or takes the engine, a session endpoint, the stream client, an account view, the account adapter or a signer,
 * except the generated bindings and the members listed, each with its reason, in [HostSurface.allowed]. Kotlin
 * `internal` compiles to public bytecode (mangled with `$`), so every member of every public class of the module is
 * inspected, `$` names included; only synthetic members, which javac does not let code call, are exempt. A Java snippet
 * that reaches for one of those members must not compile, no public member enables the WebSocket client's plain-text
 * test mode, and a Java application opens a host through the public API.
 */
class ApiSurfaceTest {
    private val repo = File(System.getProperty("colophon.repo") ?: "../..").canonicalFile
    /** Every class the module compiles (`src/main` and `src/jvm`), from its class files. */
    private val surface = HostSurface(File(HostAccess::class.java.protectionDomain.codeSource.location.toURI()), repo)

    @Test fun noMemberReachableFromJavaExposesACoreObjectOrASigner() {
        assertTrue(surface.classes.size >= 200, "the classes were found (${surface.classes.size})")
        assertEquals(listOf(), surface.violations())
        // Every entry of the allow-list still names a member that exists: a stale entry is removed, not kept.
        assertEquals(setOf(), surface.staleAllowances())
    }

    @Test fun noPublicMemberEnablesTheWebSocketClientsPlainTextMode() {
        assertEquals(listOf(), surface.plaintextPaths())
        // Each test entry point by its exact (mangled) name, the target's parser, and a constructor with a flag.
        val entry = ColophonWebSocketFactory.Companion::class.java.declaredMethods.filter { it.name.startsWith("allowingLoopback") || it.name.startsWith("resolving") }
        val parse = ColophonWebSocketFactory.Target.Companion::class.java.declaredMethods.filter { it.name.startsWith("parse") }
        assertTrue(entry.size >= 2 && parse.isNotEmpty(), "the entry points were found: $entry $parse")
        val calls = entry.map { m -> "ColophonWebSocketFactory.Companion.${m.name}(${m.parameterTypes.joinToString(", ") { if (it.isPrimitive) "0" else "null" }})" } +
            parse.map { m -> "ColophonWebSocketFactory.Target.Companion.${m.name}(\"ws://127.0.0.1/\", true)" } + "new ColophonWebSocketFactory(1, 1, 1, true)"
        for (call in calls) {
            val (compiled, why) = compile("Plain", "import com.luff.colophon.hosts.*; class Plain { Object x() { return $call; } }")
            assertTrue(!compiled, "$call must not compile from Java: $why")
        }
        val (ok, errors) = compile("Release", "import com.luff.colophon.hosts.*; class Release { SocketFactory x() { return new ColophonWebSocketFactory(); } }")
        assertTrue(ok, "the release constructor compiles from Java: $errors")
    }

    private fun compile(name: String, source: String): Pair<Boolean, String> {
        val compiler = ToolProvider.getSystemJavaCompiler() ?: error("this JVM has no Java compiler")
        val out = Files.createTempDirectory("colophon-api-").toFile()
        try {
            val file = object : SimpleJavaFileObject(URI.create("string:///$name.java"), JavaFileObject.Kind.SOURCE) {
                override fun getCharContent(ignoreEncodingErrors: Boolean): CharSequence = source
            }
            val errors = ByteArrayOutputStream()
            val writer = errors.writer()
            val ok = compiler.getTask(writer, null, null, listOf("-proc:none", "-classpath", System.getProperty("java.class.path"), "-d", out.path), null, listOf(file)).call()
            writer.flush()
            return ok to errors.toString()
        } finally { out.deleteRecursively() }
    }

    @Test fun javaCodeCompilesAgainstThePublicApiAndCannotReachTheEngineOrTheEndpoint() {
        val (ok, errors) = compile("Uses", """
            import com.luff.colophon.hosts.*;
            import com.luff.colophon.session.ColophonSession;
            class Uses {
                static Object open(ColophonSession session, CellCarrier carrier) {
                    CellHostOptions options = new CellHostOptions(HostAccess.of(session), carrier, "listening.podcasts", "now-playing", new MemoryClaimStore());
                    return SessionCellHost.openFuture(options);
                }
            }
        """.trimIndent())
        assertTrue(ok, "the public API compiles from Java: $errors")

        val hidden = surface.hiddenMembers()
        val found = hidden.map { it.second.name }
        for (prefix in listOf("getHost$", "getCurrent$", "getWorker$")) assertTrue(found.any { it.startsWith(prefix) }, "$prefix exists and is synthetic: $found")
        for ((c, m) in hidden) {
            val type = c.name.replace('$', '.')
            val receiver = if (Modifier.isStatic(m.modifiers)) type else "(($type) null)"
            val args = m.parameterTypes.joinToString(", ") { "null" }
            val (compiled, why) = compile("Reaches", "class Reaches { Object x() throws Throwable { return $receiver.${m.name}($args); } }")
            assertTrue(!compiled && why.contains("cannot find symbol"), "${c.name}.${m.name} must not be callable from Java: $why")
        }
    }

    @Test fun theAndroidLibraryCarriesTheHostsAndChecksItsOwnSurface() {
        val gradle = File(repo, "sdk/android/build.gradle.kts").readText()
        assertTrue(!gradle.contains("exclude(\"com/luff/colophon/hosts/**\")"), "the Android library compiles and packages the hosts")
        // The same rules over the Android library's own classes: sdk/android's AndroidApiSurfaceTest.
        assertTrue(File(repo, "sdk/android/src/test/kotlin/org/luff/colophon/hosts/AndroidApiSurfaceTest.kt").readText().contains("HostSurface("))
    }

    @Test(timeout = 120_000) fun aJavaApplicationOpensAHostThroughThePublicApi() = runBlocking {
        val device = Device(namespaces = listOf(NS))
        try {
            device.session.create()
            val host = JavaHostUse.open(device.session)
            assertEquals(SessionCellHost.Phase.OPEN, host.phase)
            host.close()
        } finally { device.close() }
    }
}
