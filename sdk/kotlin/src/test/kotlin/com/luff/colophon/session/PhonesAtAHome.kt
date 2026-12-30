package com.luff.colophon.session

import com.luff.colophon.Header
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpRequest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import java.io.File
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicLong

/** The entry at which [request] reads a history, or null when it reads none. */
internal fun asOf(request: HttpRequest): Long? = request.headers.firstOrNull { it.name.equals("Authorization", ignoreCase = true) }?.value?.removePrefix("Colophon ")?.let { call ->
    val envelope = Json.obj(java.util.Base64.getUrlDecoder().decode(call).toString(Charsets.UTF_8))
    val body = Json.obj(java.util.Base64.getDecoder().decode(envelope?.string("body") ?: return null).toString(Charsets.UTF_8))
    (body?.obj("asOf")?.get("seq") as? Number)?.toLong()
}

/** What a home answers a read at an entry it doesn't hold. */
internal val HOLDS_LESS = HttpAnswer(403u, listOf(), """{"result":"unavailable"}""".toByteArray())
/** What a home answers `GET /head` whose history ends at [seq]; only what a join reads before it believes nothing of it. */
internal fun headAt(library: String, seq: Long) = HttpAnswer(200u, listOf(),
    Json.write(mapOf("body" to java.util.Base64.getEncoder().encodeToString("""{"account":"$library","authority":{"seq":$seq}}""".toByteArray()))).toByteArray())

/**
 * Phones of one person at one REAL relay, all on one clock ([now]): each is a LUFF app with its own files and the shared
 * flow. [library] makes the first one's library, with a passkey and this home. [service] answers in the place of the
 * service that says where a library lives.
 */
class PhonesAtAHome(name: String, service: HomeTransport? = null, val base: String = "https://phones.test/v1/accounts/$name") {
    private val locator = service?.let { HomeLocator("https://service.test", it) { mapOf("store" to "test") } }
    val now = AtomicLong(System.currentTimeMillis())
    val relay = RelayHome(base, clockSource = now::get)
    val passkey = TestPasskey()
    val securityKey = TestPasskey(rp = "keys.example.com", credential = byteArrayOf(4, 5, 6))
    /** The person closes the next prompt (a security key's, or any passkey's) instead of answering it. */
    @Volatile var closesPrompt = false
    private class PromptClosed : Exception("closed")
    private val phones = ArrayList<Phone>()

    inner class Phone(val name: String, private val namespaces: List<String> = listOf("notes")) {
        val dir: File = Files.createTempDirectory("colophon-phone-").toFile()
        private val memberKeys = SoftwareKeys()
        /** Runs while this app's owner key is asked to sign, as a prompt would. */
        @Volatile var signing: suspend () -> Unit = {}
        private val ownerKeys = SoftwareKeys().let { keys -> object : AsyncKeyProvider by keys {
            override suspend fun sign(body: ByteArray): ByteArray { signing(); return keys.sign(body) }
        } }
        private val secrets = MemoryDeviceSecrets()
        @Volatile var online = true
        /** What this phone hears instead of its home's answer; null: the answer itself. */
        @Volatile var heard: (HttpRequest) -> HttpAnswer? = { null }
        /** What this phone makes of its home's answer. */
        @Volatile var answered: (HttpRequest, HttpAnswer) -> HttpAnswer = { _, answer -> answer }
        /** What this phone sent, as "METHOD path". A test reads it while the app goes on sending. */
        val sent: MutableList<String> = java.util.concurrent.CopyOnWriteArrayList()
        /** The app's records, in storage of its own making. While [storageFull] nothing can be stored there. */
        private val records = File(dir, "records")
        @Volatile var storageFull = false
        /** The next time the session takes in its records fails; one that only counts what waits goes on without them. */
        @Volatile var readFails = false
        /** Runs once, before the session next takes in its records: what is written to them then came from elsewhere. */
        @Volatile var beforeTakingIn: (() -> Unit)? = null
        private fun takingIn() = Throwable().stackTrace.firstOrNull { it.className.endsWith(".SessionWorker") }?.methodName.orEmpty().startsWith("reconcile")
        /** The records can't be moved. */
        @Volatile var cannotMove = false
        fun medium(): RecordMedium = object : RecordMedium by FolderMedium(records) {
            private val folder = FolderMedium(records)
            override fun setAside(label: String) = if (cannotMove) throw StorageException.Unavailable("cannot move") else folder.setAside(label)
            override fun listing(): List<MediumEntry> { 
                if (readFails && takingIn()) { readFails = false; throw StorageException.Unavailable("busy") }
                beforeTakingIn?.takeIf { takingIn() }?.let { beforeTakingIn = null; it() }
                return folder.listing()
            }
            override fun write(writes: List<MediumWrite>) { if (storageFull) throw StorageException.Unavailable("full"); folder.write(writes) }
        }
        /** How many security keys this phone registered. */
        @Volatile var registered = 0
        /** Runs before a request goes out. */
        @Volatile var before: suspend (HttpRequest) -> Unit = {}
        lateinit var app: DeviceApp private set
        lateinit var flow: DeviceLibraryFlow private set
        /** What this app does by itself while it runs. */
        private var running = CoroutineScope(SupervisorJob())
        /** Nothing starts by itself any more in the app as it was launched last. */
        fun stop() { running.cancel() }
        init { phones.add(this); launch() }

        /** The app starts anew over the same files, as after the system stopped it: the one before does nothing more by itself. */
        fun launch(): DeviceLibraryFlow {
            stop()
            running = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            val home = relay.transport()
            val plain = HttpHomeTransport(allowingLoopbackHttp = true)
            val sending = HomeTransport { r ->
                if (!online) throw HomeTransportException.Offline("offline")
                sent.add("${r.method} ${r.url.removePrefix("https://phones.test")}")
                before(r)
                heard(r)?.let { return@HomeTransport it }
                // The meeting place is the home's own, beside its libraries.
                if (!r.url.startsWith("https://phones.test/v1/meetings/")) answered(r, home.send(r)) else {
                    relay.touch()
                    plain.send(HttpRequest(r.ticket, r.home, r.method, r.url.replace("https://phones.test", "http://127.0.0.1:${relay.port}"), r.headers, r.body))
                }
            }
            val transport = object : HomeTransport by sending {
                override suspend fun delete(url: String, headers: List<Header>): HttpAnswer {
                    if (!online) throw HomeTransportException.Offline("offline")
                    sent.add("DELETE ${url.removePrefix("https://phones.test")}")
                    return home.delete(url, headers)
                }
            }
            app = DeviceApp(appName = "Taupe", deviceLabel = name, namespaces = namespaces, medium = medium(),
                privateDirectory = File(dir, "session"), memberKeys = memberKeys, deviceSecrets = secrets,
                notes = FileDeviceNote(File(dir, "note.json")), homeTransport = transport, now = now::get,
                scheduler = LibraryScheduler(running))
            val passkeys = object : LibraryPasskeys {
                override suspend fun register(account: String, name: String): RegisteredPasskey {
                    passkey.userHandle = account.toByteArray()
                    return RegisteredPasskey(passkey, Json.write(mapOf("form" to "webauthn")).toByteArray())
                }
                override suspend fun registerSecurityKey(account: String, name: String, relyingParty: String): RegisteredPasskey {
                    registered++
                    return RegisteredPasskey(securityKey, OwnerPasskey.of(securityKey.keyDescriptor())!!.registrationDescriptor())
                }
                private fun closable(key: TestPasskey) = object : AsyncKeyProvider by key {
                    override suspend fun assert(challenge: String, prfSalt: ByteArray?): KeyAssertion {
                        if (closesPrompt) { closesPrompt = false; throw PromptClosed() }
                        return key.assert(challenge, prfSalt)
                    }
                }
                override fun restoreAny(descriptor: ByteArray): AsyncKeyProvider =
                    closable(if (String(descriptor).contains(securityKey.rp)) securityKey else passkey)
                override fun authenticator(): PasskeyAuthenticator = object : PasskeyAuthenticator by passkey.authenticator() {
                    override suspend fun get(challenge: String, credential: ByteArray?): PasskeyGet {
                        if (closesPrompt) { closesPrompt = false; throw PromptClosed() }
                        return passkey.authenticator().get(challenge, credential)
                    }
                }
                override fun restore(descriptor: ByteArray): AsyncKeyProvider = closable(passkey)
                override fun isCancellation(error: Throwable) = error is PromptClosed
            }
            flow = DeviceLibraryFlow(app, LibraryFlowSettings(appName = "Taupe", relyingParty = passkey.rp, securityKeyRelyingParty = securityKey.rp, homeFor = { "$base/" }, homeLabel = "Home",
                homeRequest = { a, _ -> relay.start(a); relay.memberRequest(a) }, now = now::get,
                locate = locator?.let { it::locate }, findHosted = locator?.let { it::find }), passkeys, ownerKeys)
            return flow
        }

        val session: ColophonSession get() = checkNotNull(flow.session) { "${flow.state.value} ${flow.notice.value}" }
        val waiting: LibraryFlowState.Waiting get() = flow.state.value as? LibraryFlowState.Waiting ?: error("${flow.state.value} ${flow.notice.value}")
    }

    /** The library's address, once [phone] made it. */
    suspend fun library(phone: Phone): String {
        phone.flow.start(); phone.flow.startNewLibrary(); phone.flow.addPasskey()
        check(phone.session.syncNow()) { "${phone.session.lastError}" }
        relay.tick()
        phone.session.syncNow()
        return checkNotNull(phone.flow.facts(phone.session.state.value).libraryAddress)
    }

    /** The library's address, once [phone] made it as one was before its first key named a device: [first], called "Owner", names nobody. */
    suspend fun olderLibrary(phone: Phone, first: AsyncKeyProvider): String {
        val home = HomeConfiguration("$base/", "Home", request = { relay.start(it); relay.memberRequest(it) }, transport = relay.transport())
        val made = ColophonDevice.create(phone.app, home, SoftwareKeys(), additionalControllers = listOf(
            AdditionalController(passkey, "Passkey", ColophonDevice.OWNER_ROLES), AdditionalController(first, "Owner", ColophonDevice.OWNER_ROLES)))
        passkey.userHandle = made.libraryId!!.toByteArray()
        repeat(3) { pass(1000); made.syncNow(); relay.tick() }
        made.shutdown()
        phone.launch().start()
        return checkNotNull(phone.flow.facts(phone.session.state.value).libraryAddress)
    }

    fun phoneNamed(name: String): Phone = phones.single { it.name == name }

    fun pass(ms: Long) { now.addAndGet(ms) }

    suspend fun close() {
        phones.forEach { it.stop(); it.flow.session?.shutdown() }
        relay.stop()
        phones.forEach { it.dir.deleteRecursively() }
    }
}
