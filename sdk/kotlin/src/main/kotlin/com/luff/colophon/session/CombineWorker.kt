package com.luff.colophon.session

import com.luff.colophon.AccessKind
import com.luff.colophon.AccountException
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.AccountPairing
import com.luff.colophon.AccountSigningStep
import com.luff.colophon.BlobState
import com.luff.colophon.CloseAsideSessionHost
import com.luff.colophon.HttpAnswer
import com.luff.colophon.HttpRequest
import com.luff.colophon.ControllerRole
import com.luff.colophon.ExchangeFaultKind
import com.luff.colophon.PairingFailureLimiter
import com.luff.colophon.SignForm
import com.luff.colophon.Signature
import com.luff.colophon.SignerNeed
import com.luff.colophon.Store
import com.luff.colophon.accountFormatDate
import com.luff.colophon.accountRequestInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest

/** Why a bring-in or a close could not go on. */
sealed class CombineFailure(message: String) : Exception(message) {
    /** A home of the kept library did not take everything. */
    class HomeRequired : CombineFailure("The library needs an available home.")
    /** The kept library's permission waits out its delay, or for the home to have it. */
    class PendingAccess : CombineFailure("The kept library is waiting for access to take effect.")
    class AccessRequired : CombineFailure("This key needs access to bring items into the kept library.")
    class ItemsUnavailable : CombineFailure("Some items could not be carried into the kept library.")
    /** A library moved since the person's review. */
    class Changed : CombineFailure("A library changed since the review.")
}

/** What the earlier library's own rule needs before this device can close it. */
class CloseRefusal(val reason: Reason) : Exception("the earlier library can't be closed here: ${reason.wire}") {
    enum class Reason(val wire: String) { NEEDS_PASSKEY("needsPasskey"), NEEDS_OTHER_DEVICE("needsOtherDevice"), NOT_ALLOWED("notAllowed") }
    internal companion object { fun of(wire: String?): Reason? = Reason.entries.firstOrNull { it.wire == wire } }
}

/** Permission lasts this long after the kept library's own wait. */
internal const val IMPORT_ACCESS_MS = 7 * 86_400_000L
private const val DISPLAY_NAMES = "library.names"

// Reading a whole library

/**
 * [body] over the whole library this member can read, opened for it alone: a session opens only its app's collections,
 * and a plan must be the one the copy checks.
 */
@JvmSynthetic internal suspend fun <T> SessionWorker.withReader(body: suspend (ColophonEngine) -> T): T {
    val reader = inGate {
        reconcile()
        val member = requireEngine()
        val custody = requireCustody()
        val opened = tracked(configuration.deviceSecrets.key(member.account).use { key ->
            ColophonEngine.open(label = "colophon-reader", source = MediumSource(storage()), listing = listed(storage().listing()),
                identity = member.identity, account = member.account, namespaces = listOf(), saved = null, deviceKey = key, nowMs = nowMs)
        })
        try {
            val agreements = opened.run { it.beginUnlockEpochs() }
            if (agreements.isEmpty()) opened.run { it.load() } else opened.finishUnlockEpochs(custody.answerEpochs(agreements))
        } catch (e: Throwable) { withContext(NonCancellable) { release(opened) }; throw e }
        opened
    }
    return try { body(reader) } finally { withContext(NonCancellable) { release(reader) } }
}

private suspend fun plan(from: ColophonEngine, into: ColophonEngine, spaces: List<String>): CombinePlan =
    CombinePlan(Json.obj(from.run { it.bringInPlanJson(into.current(), spaces) }) ?: throw CombineFailure.ItemsUnavailable())

/** What bringing [spaces] of [source] into this library would do. */
@JvmSynthetic internal suspend fun SessionWorker.bringInPlan(source: SessionWorker, spaces: List<String>): CombinePlan =
    source.withReader { from -> withReader { into -> plan(from, into, spaces) } }

/** Copies what [reviewed] showed, by operation with its evidence: an interrupted copy goes on where it stopped. */
@JvmSynthetic internal suspend fun SessionWorker.bringIn(source: ColophonSession, spaces: List<String>, reviewed: CombinePlan) {
    val batches = source.worker.withReader { from ->
        withReader { into ->
            val current = plan(from, into, spaces).with(needsCatalog = reviewed.needsCatalog)
            if (!current.showsTheSame(reviewed)) throw CombineFailure.Changed()
            if (!current.canBringIn) throw if (current.blockers.isEmpty()) CombineFailure.ItemsUnavailable() else CombineFailure.AccessRequired()
            try { from.run { it.bringInBatchesJson(into.current(), spaces) } } catch (e: AccountException.Refused) {
                if (e.reason == "notGranted") throw CombineFailure.AccessRequired()
                throw e
            }
        }
    }
    addBatches(batches, source)
    // Before any of it is sent, so that no other device sees an older word come back.
    settle(source)
    settledExchange()
}

/**
 * Where both libraries say something about one thing, the newest change stands (`to_settle_json`). It is worked out from this
 * library alone, so a copy that was stopped finishes it. Says whether that took anything.
 */
@JvmSynthetic internal suspend fun SessionWorker.settle(source: ColophonSession): Boolean {
    val from = source.libraryId ?: throw SessionError.NotReady()
    repeat(SETTLE_ROUNDS) { round ->
        val batches = withReader { reader -> reader.run { it.toSettleJson(from) } }
        if (Json.rawList(batches).isEmpty()) return round > 0
        addBatches(batches, source)
    }
    return true
}
private const val SETTLE_ROUNDS = 8

private suspend fun SessionWorker.addBatches(batches: String, source: ColophonSession) {
    for (row in Json.rawList(batches)) {
        val (space, batch) = Json.rawList(row.text)
        val namespace = Json.parse(space.text) as String
        val sealed = sealBlobs(batch.text, namespace, source)
        inGate {
            reconcile()
            val engine = requireEngine()
            engine.execute(requireCustody(), { persist(it.stores) }) { e -> withEntropy(32) { e.beginImport(namespace, sealed, it) } }
            if (!engine.run { it.hasImport(namespace, sealed) }) throw CombineFailure.ItemsUnavailable()
        }
    }
}

/** A batch with each file it publishes sealed for this library: the bytes come from [source], the records stay as signed. */
private suspend fun SessionWorker.sealBlobs(batch: String, namespace: String, source: ColophonSession): String {
    val fields = Json.rawObject(batch)
    val children = Json.rawList(fields["children"]?.text ?: throw CombineFailure.ItemsUnavailable())
    val sealed = children.map { child ->
        val record = Json.rawObject(child.text)
        if (record["kind"]?.text?.let(Json::parse) != "colophon.blobPublish") return@map child
        val payload = Json.rawObject(record["payload"]?.text ?: throw CombineFailure.ItemsUnavailable())
        val descriptor = Json.obj(payload["manifest"]?.text ?: "")?.obj("descriptor") ?: throw CombineFailure.ItemsUnavailable()
        val digest = descriptor.string("digest") ?: throw CombineFailure.ItemsUnavailable()
        val size = descriptor.long("size") ?: throw CombineFailure.ItemsUnavailable()
        val mediaType = descriptor.string("mediaType") ?: throw CombineFailure.ItemsUnavailable()
        payload["manifest"] = RawJson(heldManifest(namespace, digest, descriptor) ?: run {
            val bytes = source.blobData(namespace, digest, maximumBytes = size)
            val writer = inGate { requireEngine().run { e -> withEntropy(32) { e.beginBlob(namespace, mediaType, it) } } }
            writer.use { w ->
                withContext(Dispatchers.IO) {
                    for (at in bytes.indices step BLOB_CHUNK) {
                        val chunk = w.push(bytes.copyOfRange(at, minOf(at + BLOB_CHUNK, bytes.size)))
                        storage().write(listOf(MediumWrite(chunk.path, chunk.bytes)))
                    }
                    w.finish()
                }
            }
        })
        record["payload"] = RawJson(Json.write(payload))
        RawJson(Json.write(record))
    }
    if (sealed == children) return batch
    fields["children"] = RawJson(Json.write(sealed))
    return Json.write(fields)
}
private const val BLOB_CHUNK = 64 * 1024

/** This library's own manifest of the same file, when it holds it whole. */
private suspend fun SessionWorker.heldManifest(namespace: String, digest: String, descriptor: Map<String, Any?>): String? = inGate {
    val engine = requireEngine()
    if (engine.run { it.blobAvailability(namespace, digest) }.state != BlobState.COMPLETE) return@inGate null
    val value = Json.rawObject(engine.run { it.blobManifestJson(namespace, digest) })["value"]?.text ?: return@inGate null
    if (!value.startsWith("{")) return@inGate null
    val manifest = Json.rawObject(value).let { it["manifest"]?.text ?: value.takeIf { _ -> it.containsKey("descriptor") } } ?: return@inGate null
    manifest.takeIf { Json.obj(it)?.obj("descriptor") == descriptor }
}

/** Exchanges until the homes have everything: a large library takes more than one pass. */
@JvmSynthetic internal suspend fun SessionWorker.settledExchange() {
    repeat(HomeLimits.FINAL_PASSES) {
        val result = exchange() ?: throw SessionError.NotReady()
        if (!result.failed && !result.unauthorized && !result.offline && !result.stopped && result.issues.isEmpty() && result.faults.isEmpty()) return
        val short = result.issues.all { it.problem is HomeProblem.TooManySteps } && result.faults.all { it.fault.kind == ExchangeFaultKind.MORE }
        if (result.unauthorized || result.stopped || !short) throw CombineFailure.HomeRequired()
    }
    throw CombineFailure.HomeRequired()
}

// Permission to bring records in

/** Keys that only bring records in, one per pair and collections: software keys sealed with this device's secret. */
internal class ImportKeys(private val directory: File, private val secrets: DeviceSecretStore) {
    private fun file(scope: String) = File(directory, MessageDigest.getInstance("SHA-256").digest(scope.toByteArray()).joinToString("") { "%02x".format(it) } + ".key")
    fun has(scope: String): Boolean = file(scope).isFile
    /** The key for [scope], made on first use. */
    fun key(scope: String): SoftwareKeys = secrets.key("colophon.bring-in").use { secret ->
        secret.lend { seal ->
            val file = file(scope)
            AtomicFile.read(file, 16 * 1024)?.let { return@lend SoftwareKeys.decode(LibraryOutbox.open(it, seal)) }
            SoftwareKeys().also { AtomicFile.write(file, LibraryOutbox.seal(it.encoded(), seal)) }
        }
    }
    fun forget(scope: String) { file(scope).delete() }
    /** Where the key's own session keeps its state. */
    fun directory(id: String) = File(directory, id)
}

private fun importRequestPath(id: String) = "requests/bring-in/$id.json"
private fun importTerms(spaces: List<String>) = SessionWorker.terms(spaces, setOf(AccessKind.WRITE), null, null)

private fun SessionWorker.savedImportRequest(id: String): ByteArray? {
    val path = importRequestPath(id)
    return if (storage().listing().any { it.path == path }) storage().read(path) else null
}

private fun checkImportRequest(raw: ByteArray, account: String, id: String, spaces: List<String>) {
    val info = accountRequestInfo(raw)
    if (OwnRequest.account(raw) != account || info.kind != AccountMemberKind.DEVICE || info.member != id || info.termsJson != importTerms(spaces))
        throw SessionError.DestinationChanged()
}

/** A key of this library that this device holds and that opens it alone: it can give the permission itself. */
private suspend fun SessionWorker.canGivePermission(engine: ColophonEngine): Boolean {
    val id = try { KeyCustody.keyId(ownerController) } catch (e: CancellationException) { throw e } catch (_: Exception) { return false }
    return engine.run { it.controllers() }.any { it.id == id && !it.suspended && !it.provisional && it.hasSlot && ControllerRole.CONTROL in it.roles }
}

/** Adds the shared collections this library lacks with its key on this device. False when a key elsewhere has to. */
@JvmSynthetic internal suspend fun SessionWorker.addCatalog(): Boolean {
    if (ownerController.form != SignForm.RAW) return false
    ensureCatalog(LibraryCatalog.defaultNamespaces)
    return onLane { canGivePermission(requireEngine()) }
}

/** Where this device's saved request for [key] stands in this library's history; null before it asked. */
@JvmSynthetic internal suspend fun SessionWorker.importRequest(key: AsyncKeyProvider, spaces: List<String>): CombinePlan.ImportRequest? = inGate {
    val id = KeyCustody.keyId(key)
    val engine = requireEngine()
    val raw = savedImportRequest(id) ?: return@inGate null
    checkImportRequest(raw, engine.account, id, spaces)
    val member = engine.run { it.members() }.firstOrNull { it.id == id }
    if (member != null && (member.revokedAt != null || (member.expiresMs ?: 0) <= nowMs || member.grant?.import != true))
        return@inGate CombinePlan.ImportRequest(id, CombinePlan.ImportRequest.State.ENDED, null, null)
    val waiting = engine.run(::waitingChanges).firstOrNull { change -> change.admits.any { it.id == id } }
    val local = canGivePermission(engine)
    // A permission declined or interrupted here is asked of the person again.
    if (local && waiting == null && member == null) return@inGate null
    CombinePlan.ImportRequest(id, when {
        waiting != null -> CombinePlan.ImportRequest.State.PENDING
        member == null -> CombinePlan.ImportRequest.State.NEEDS_OWNER
        else -> CombinePlan.ImportRequest.State.FINISHING
    }, if (local) null else P256.base64url(raw), waiting?.dueMs)
}

/** The permission is in force and whole: the key was given the collections' keys too. */
@JvmSynthetic internal suspend fun SessionWorker.importAccessReady(member: String, spaces: List<String>): Boolean = onLane {
    requireEngine().run { e ->
        e.owedShares().none { it.member == member && !it.provisional } && (DISPLAY_NAMES !in spaces || e.memberLinkProofJson(member) != null)
    }
}

/**
 * Saves this device's request to bring [spaces] in with [key] and, when a key here can give the permission, gives it:
 * records to write in these collections, for this library's wait plus seven days. [importer]: the key's own configuration.
 * [finishOnly]: put in force only a permission the library already has; nobody is here to give a new one.
 */
@JvmSynthetic internal suspend fun SessionWorker.requestImportAccess(importer: SessionConfiguration, key: AsyncKeyProvider, spaces: List<String>,
                                                                     finishOnly: Boolean) {
    val id = KeyCustody.keyId(key)
    val (raw, local) = inGate {
        reconcile()
        val engine = requireEngine()
        if (spaces.isEmpty() || !engine.run { it.combineImportScope() }.containsAll(spaces)) throw CombineFailure.ItemsUnavailable()
        val raw = savedImportRequest(id) ?: OwnRequest.make(importer, key, engine.account, nowMs)
            .also { storage().write(listOf(MediumWrite(importRequestPath(id), it))) }
        checkImportRequest(raw, engine.account, id, spaces)
        raw to canGivePermission(engine)
    }
    if (local) onLane { withOwner { owner, custody, ownerId ->
        val engine = requireEngine()
        inGate {
            if (owner.run { it.headDigest() } != engine.run { it.headDigest() }) throw SessionError.StaleRevision()
            givePermission(raw, id, spaces, owner, custody, ownerId, finishOnly)
            reconcile()
        }
        settledExchange()
        inGate {
            refreshOwner(owner)
            val access = owner.run { it.members() }.firstOrNull { it.id == id }
            if (access == null || access.provisional || access.grant?.import != true) throw CombineFailure.PendingAccess()
            share(id, owner, custody, ownerId)
            if (DISPLAY_NAMES in spaces && owner.run { it.memberLinkProofJson(id) } == null) {
                val home = owner.run { it.homes() }.firstOrNull { it.primary }?.endpoints?.firstOrNull() ?: throw CombineFailure.HomeRequired()
                val proof = owner.execute(custody) { it.beginMemberLinkProof(owner.account, id, home.trimEnd('/'), ByteArray(0)) }.artifact
                    ?: throw CombineFailure.ItemsUnavailable()
                doActs(owner, custody, ownerId, listOf(mapOf("act" to "member.link", "args" to mapOf("proof" to RawJson(proof.toString(Charsets.UTF_8))))))
            }
            reconcile()
        }
        settledExchange()
    } }
}

private suspend fun SessionWorker.givePermission(raw: ByteArray, id: String, spaces: List<String>, owner: ColophonEngine, custody: KeyCustody, ownerId: String,
                                                 finishOnly: Boolean) {
    val existing = owner.run { it.members() }.firstOrNull { it.id == id }
    if (existing != null) {
        if (existing.revokedAt != null || existing.expiresMs?.let { it < nowMs } == true) throw CombineFailure.ItemsUnavailable()
    } else {
        val at = nowMs
        val waiting = owner.run(::waitingChanges).firstOrNull { change -> change.admits.any { it.id == id } }
        if (waiting != null) {
            if (!waiting.recorded || waiting.dueMs > at) return
            enact(waiting.id, owner, custody, ownerId)
        } else if (finishOnly) {
            // Another device cancelled it since it was read: the person is asked again.
            throw CombineFailure.Changed()
        } else {
            val delayMs = ((Json.obj(owner.run { it.lawShowJson() })?.obj("law")?.get("amendDelay") as? Number)?.toDouble() ?: 0.0) * 1000
            val terms = Json.write(mapOf("records" to spaces.sorted().map { mapOf("namespace" to it, "access" to "write") },
                "import" to true, "expires" to accountFormatDate(at + delayMs.toLong() + IMPORT_ACCESS_MS)))
            owner.run { it.advance(at) }
            // This device made the request itself: it reads its own bytes, as the scan path does.
            val pairing = AccountPairing.scanRequest(owner.account, raw, PairingFailureLimiter.fresh(), at)
            approveByLaw(owner, custody, ownerId, raw, terms, pairing)
        }
    }
    share(id, owner, custody, ownerId)
}

/** The collections' keys [member] is owed. */
private suspend fun SessionWorker.share(member: String, owner: ColophonEngine, custody: KeyCustody, ownerId: String) {
    if (owner.run { it.owedShares() }.none { it.member == member && !it.provisional }) return
    while (true) owner.executeIfAny(custody, { store(it.stores, owner) }) { e -> withEntropy(32) { e.beginUpkeep(listOf(ownerId), it) } } ?: break
}

/** The collections this library declares. */
@JvmSynthetic internal suspend fun SessionWorker.declaredNamespaces(): Set<String> = onLane { DeviceRecordsTerms.declaredNames(requireEngine().run { it.namespacesJson() }) }

/** Records per collection in this device's copy (`ops/<author>/<collection>/…`). */
@JvmSynthetic internal suspend fun SessionWorker.operationCounts(): Map<String, Long> = onLane {
    storage().listing().mapNotNull { it.path.split('/').takeIf { p -> p.size >= 4 && p[0] == "ops" }?.get(2) }.groupingBy { it }.eachCount().mapValues { it.value.toLong() }
}

// Closing the earlier library

/** The earlier library's verified head, and whether it is closed there. */
@JvmSynthetic internal suspend fun SessionWorker.closedHead(): Pair<String, Boolean> = onLane {
    requireEngine().run { e -> e.headDigest() to (Json.obj(e.closeAsideKeysJson(listOf()))?.get("alreadyClosed") == true) }
}

/**
 * Signs this library's successor and its freeze with [keys], once everything in it is in [kept]. The homes have the
 * freeze before this device keeps it: a frozen library is not read again.
 */
@JvmSynthetic internal suspend fun SessionWorker.closeInto(kept: SessionWorker, keys: List<AsyncKeyProvider>): String {
    val custody = KeyCustody.of(keys.map { SessionKeys(it) })
    val held = custody.providers.keys.sorted()
    withReader { from ->
        val refusal = CloseRefusal.of(Json.obj(from.run { it.closeAsideKeysJson(held) })?.string("reason"))
        if (refusal != null) throw CloseRefusal(refusal)
        // What `from` has read. Nothing written here since may be left out of the close, until a home has accepted it.
        var records = opsNow()
        var accepted = false
        kept.withReader { into ->
            val host = CloseHost(custody, store = { stores ->
                inGate {
                    if (!accepted && opsNow() != records) throw CombineFailure.Changed()
                    persist(stores, from)
                }
            }, publish = {
                settledExchange()
                inGate {
                    val entries = storage().listing()
                    from.run { it.refresh(listed(entries)) }
                    records = ops(entries)
                }
            }, send = { request ->
                val transport = inGate {
                    if (opsNow() != records) throw CombineFailure.Changed()
                    closingTransport(from, request)
                }
                transport.send(request).also {
                    if (it.status.toInt() != 200) throw CombineFailure.HomeRequired()
                    accepted = true
                }
            })
            // Off both engines' lanes: the core asks for signatures and stores between its own steps.
            withContext(Dispatchers.IO) {
                try { from.current().closeAsideRun(into.current(), held, host) } catch (e: AccountException) { throw host.failure ?: e }
            }
        }
    }
    val (head, closed) = inGate { reconcile(); closedHead() }
    if (!closed) throw SessionError.NotReady()
    return head
}
private fun ops(entries: List<MediumEntry>): Set<MediumEntry> = entries.filterTo(HashSet()) { it.path.startsWith("ops/") }
private fun SessionWorker.opsNow(): Set<MediumEntry> = ops(storage().listing())

private class CloseHost(private val custody: KeyCustody, private val store: suspend (List<Store>) -> Unit,
                        private val publish: suspend () -> Unit,
                        private val send: suspend (HttpRequest) -> HttpAnswer) : CloseAsideSessionHost {
    /** What really stopped the core's run: its own error only says a host call failed. */
    @Volatile var failure: Exception? = null

    private fun <T> perform(body: suspend () -> T): T = try { runBlocking { body() } } catch (e: Exception) {
        failure = e
        throw AccountException.Host("combineHost", "The change could not finish.")
    }
    private suspend fun <T> signing(form: SignForm, body: suspend () -> T): T = try { body() } catch (e: CancellationException) { throw e } catch (e: SessionKeyFailure) {
        // A passkey that isn't here, or a device key held elsewhere: the person is told which key it needs.
        throw if (form == SignForm.WEBAUTHN) CloseRefusal(CloseRefusal.Reason.NEEDS_PASSKEY) else CloseRefusal(CloseRefusal.Reason.NEEDS_OTHER_DEVICE)
    }

    override fun sign(steps: List<AccountSigningStep>): List<Signature> = perform { steps.flatMap { step -> signing(step.form) { custody.sign(listOf(step)) } } }
    override fun signLaw(signers: List<String>, body: ByteArray): List<Signature> = perform {
        signers.map { id ->
            val form = custody.provider(id).form
            signing(form) { custody.sign(body, id, form, P256.base64url(MessageDigest.getInstance("SHA-256").digest(body))) }
        }
    }
    override fun store(stores: List<Store>) = perform { store.invoke(stores) }
    override fun publish() = perform { publish.invoke() }
    override fun sendClose(request: HttpRequest): HttpAnswer = perform { send.invoke(request) }
}
