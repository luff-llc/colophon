package com.luff.colophon.hosts

import java.io.File
import java.lang.reflect.Modifier

/**
 * The surface rules for the hosts, as Java sees a library's class files: no member a Java caller can reach without
 * reflection hands out or takes the engine, a session endpoint, the stream client, an account view, the account adapter
 * or a signer, except the generated bindings and the members in [allowed], each with its reason; and no public,
 * non-synthetic constructor or member enables the WebSocket client's plain-text test mode. Used by the JVM module's
 * `ApiSurfaceTest` and by the Android library's unit tests, over each artifact's own classes.
 */
class HostSurface(
    /** The directory of the artifact's compiled classes. */
    private val root: File,
    /** The repository, to tell the hand-written classes of `com.luff.colophon` from the generated ones. */
    private val repo: File,
) {
    /** What may neither be handed out nor taken: core objects, the session's internals, the account adapter. */
    val forbidden = Regex(
        "com\\.luff\\.colophon\\.(AccountEngine|SessionEndpoint|HomeStream|SessionAccountView|AccountAction)(?![\\w$])|" +
            "com\\.luff\\.colophon\\.session\\.(ColophonEngine|KeyCustody|SessionWorker)(?![\\w$])|com\\.luff\\.colophon\\.hosts\\.HostAccount(?![\\w$])")
    /** What may not be handed out: also a signer (an application gives the session its own key providers; none comes back). */
    private val forbiddenOut = Regex(forbidden.pattern + "|com\\.luff\\.colophon\\.session\\.(Async|Replaceable)KeyProvider(?![\\w$])|" +
        // Android's providers, by their own names: what returns one hands out a signer as well.
        "org\\.luff\\.colophon\\.(KeystoreKeys|device\\.AndroidDevice\\\$MemberKeys)(?![\\w$])")

    /** Every class of the artifact, from its class files (a directory of them, or a jar). */
    val classes: List<Class<*>> by lazy {
        val paths = if (root.isDirectory) root.walkTopDown().filter { it.isFile }.map { it.relativeTo(root).path.replace(File.separatorChar, '/') }.toList()
            else java.util.jar.JarFile(root).use { jar -> jar.entries().toList().filter { !it.isDirectory }.map { it.name } }
        paths.filter { it.endsWith(".class") && !it.endsWith("module-info.class") }
            .map { Class.forName(it.removeSuffix(".class").replace('/', '.'), false, javaClass.classLoader) }
    }

    /**
     * The generated binding surface (`colophon_ffi.kt`, package `com.luff.colophon`): it defines `AccountEngine`,
     * `HomeStream` and the rest, so its members name them by definition. One package entry; the hand-written classes of
     * that package (the 0.4 wrappers) are not covered by it and are checked like any other.
     */
    private val generatedPackage = "com.luff.colophon"
    private val handWritten: Set<String> by lazy {
        val decl = Regex("^(?:public |internal |private )?(?:(?:data|sealed|abstract|open|enum|fun|value|annotation)\\s+)*(?:class|interface|object)\\s+(\\w+)", RegexOption.MULTILINE)
        File(repo, "sdk/kotlin/src/main/kotlin/com/luff/colophon").listFiles()!!.filter { it.isFile && it.extension == "kt" && it.name != "colophon_ffi.kt" }
            .flatMap { f -> decl.findAll(f.readText()).map { it.groupValues[1] } + (f.nameWithoutExtension + "Kt") }.toSet()
    }
    fun generated(c: Class<*>): Boolean = c.packageName == generatedPackage && c.name.removePrefix("$generatedPackage.").substringBefore('$') !in handWritten

    /**
     * Each member outside the generated bindings that carries one of these types on purpose, as `class#member`, with its
     * reason. Anything not listed fails.
     */
    val allowed = mapOf(
        // The 0.5 session's engine on its own lane (public 0.5 API): `run` and `execute` take a function of the
        // `AccountEngine`, run on that lane; `open` and `openCreated` return the engine they open.
        "com.luff.colophon.session.ColophonEngine#run" to "0.5 API: runs a call on the engine's lane",
        "com.luff.colophon.session.ColophonEngine#execute" to "0.5 API: an action from begin to written",
        "com.luff.colophon.session.ColophonEngine\$Companion#open" to "0.5 API: opens an engine",
        "com.luff.colophon.session.ColophonEngine\$Companion#openCreated" to "0.5 API: opens a created engine",
        // The 0.5 key custody (public 0.5 API): it holds the application's own key providers and answers the engine's
        // signing steps with them.
        "com.luff.colophon.session.KeyCustody#provider" to "0.5 API: the application's own provider for a key",
        "com.luff.colophon.session.KeyCustody#getProviders" to "0.5 API: the application's own providers",
        "com.luff.colophon.session.KeyCustody#merging" to "0.5 API: custody over more of the application's providers",
        "com.luff.colophon.session.KeyCustody\$Companion#of" to "0.5 API: custody over the application's providers",
        // The application's own key providers, given to the session by it and read back from its own configuration.
        "com.luff.colophon.session.SessionConfiguration#getKeys" to "the application's member key provider",
        "com.luff.colophon.session.SessionConfiguration#getRecoveryKeys" to "the application's recovery key provider",
        "com.luff.colophon.session.SessionConfiguration#getOwnerController" to "the application's owner controller",
        "com.luff.colophon.session.AdditionalController#getProvider" to "the application's controller key provider",
        // The platform's passkeys, implemented by the application (Android: AndroidLibraryPasskeys) and handed to the
        // library flow: the providers go into the flow, never out of it.
        "com.luff.colophon.session.RegisteredPasskey#getKey" to "the application's newly registered passkey",
        "com.luff.colophon.session.LibraryPasskeys#restore" to "the application restores its own stored passkey for the flow",
        "com.luff.colophon.session.LibraryPasskeys#restoreAny" to "the application restores a stored passkey or security key for the flow",
        "com.luff.colophon.session.LibraryPasskeys\$DefaultImpls#restoreAny" to "the default: the same as restore",
    )
    /** Kotlin mangles a member taking an inline value class (`open-tHZpf6s`); its source name is before the `-`. */
    private fun isAllowed(c: Class<*>, member: String, extra: Map<String, String>): Boolean =
        generated(c) || "${c.name}#${member.substringBefore('-')}".let { it in allowed.keys || it in extra.keys }

    private fun visible(modifiers: Int) = Modifier.isPublic(modifiers) || Modifier.isProtected(modifiers)
    private fun names(types: List<java.lang.reflect.Type>) = types.map { it.typeName }

    /** Every non-synthetic member of a public class whose signature names a forbidden type. */
    fun reachable(c: Class<*>): List<String> {
        if (!Modifier.isPublic(c.modifiers) || c.isSynthetic) return listOf()
        val out = ArrayList<String>()
        for (m in c.declaredMethods) {
            if (m.isSynthetic || !visible(m.modifiers)) continue
            if (forbiddenOut.containsMatchIn(m.genericReturnType.typeName) || names(m.genericParameterTypes.toList()).any { forbidden.containsMatchIn(it) } ||
                m.name.startsWith("signRaw")) out.add("${c.name}.${m.name}")
        }
        for (k in c.declaredConstructors) {
            if (!k.isSynthetic && visible(k.modifiers) && names(k.genericParameterTypes.toList()).any { forbidden.containsMatchIn(it) }) out.add("${c.name}.<init>")
        }
        for (f in c.declaredFields) {
            if (!f.isSynthetic && visible(f.modifiers) && forbiddenOut.containsMatchIn(f.genericType.typeName)) out.add("${c.name}.${f.name}")
        }
        return out
    }

    /** Members reachable from Java that carry a forbidden type and are not allowed (`extra`: the artifact's own allowances). */
    fun violations(extra: Map<String, String> = mapOf()): List<String> =
        classes.flatMap { c -> reachable(c).filterNot { isAllowed(c, it.substringAfterLast('.'), extra) } }

    /** Entries of the allow-list that name no member of this artifact any more. */
    fun staleAllowances(extra: Map<String, String> = mapOf()): Set<String> {
        val used = classes.filterNot { generated(it) }.flatMap { c -> reachable(c).map { "${c.name}#${it.substringAfterLast('.').substringBefore('-')}" } }.toSet()
        return (allowed.keys + extra.keys) - used
    }

    /** The internal members that do carry such types: they exist, and they are synthetic. */
    fun hiddenMembers(): List<Pair<Class<*>, java.lang.reflect.Method>> = classes.filter { !generated(it) }.flatMap { c ->
        c.declaredMethods.filter { m ->
            m.isSynthetic && m.name.contains('$') && !m.name.startsWith("access$") && visible(m.modifiers) &&
                m.name.all { ch -> Character.isJavaIdentifierPart(ch) } &&
                names(listOf(m.genericReturnType) + m.genericParameterTypes).any { forbidden.containsMatchIn(it) }
        }.map { c to it }
    }

    /**
     * Ways to reach the WebSocket client's plain-text mode from Java: a public, non-synthetic constructor or method of the
     * factory and its companion that takes anything but a timeout and a clock, its test entry points unless synthetic, the target's
     * constructor or parser unless hidden, and its settings or connection classes if public. Empty when there is none.
     */
    fun plaintextPaths(): List<String> {
        val out = ArrayList<String>()
        val factory = classes.single { it.name == "com.luff.colophon.hosts.ColophonWebSocketFactory" }
        for (k in factory.declaredConstructors) {
            if (!k.isSynthetic && visible(k.modifiers) && k.parameterTypes.any { it != Int::class.javaPrimitiveType && it.name != "com.luff.colophon.hosts.HostClock" }) {
                out.add("ColophonWebSocketFactory.<init>(${k.parameterTypes.joinToString { it.simpleName }})")
            }
        }
        val companion = classes.single { it.name == "com.luff.colophon.hosts.ColophonWebSocketFactory\$Companion" }
        for (m in companion.declaredMethods) {
            if ((m.name.startsWith("allowingLoopback") || m.name.startsWith("resolving")) && !m.isSynthetic) out.add("Companion.${m.name} is not synthetic")
        }
        val target = classes.single { it.name == "com.luff.colophon.hosts.ColophonWebSocketFactory\$Target" }
        for (k in target.declaredConstructors) if (!k.isSynthetic && visible(k.modifiers)) out.add("Target.<init> is reachable")
        val targetCompanion = classes.single { it.name == "com.luff.colophon.hosts.ColophonWebSocketFactory\$Target\$Companion" }
        for (m in targetCompanion.declaredMethods) if (m.name.startsWith("parse") && !m.isSynthetic) out.add("Target.parse is not synthetic")
        for (name in listOf("com.luff.colophon.hosts.SocketSettings", "com.luff.colophon.hosts.WebSocketConnection")) {
            val c = classes.singleOrNull { it.name == name } ?: run { out.add("$name was not found"); null } ?: continue
            // Private to its file in Kotlin: a class that is not public, so code outside its package cannot name it.
            if (Modifier.isPublic(c.modifiers) || Modifier.isProtected(c.modifiers)) out.add("$name is public")
        }
        return out
    }
}
