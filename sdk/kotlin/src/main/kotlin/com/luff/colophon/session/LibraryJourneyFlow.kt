package com.luff.colophon.session

import com.luff.colophon.AccessKind
import com.luff.colophon.AccountException
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.ControllerRole
import com.luff.colophon.SignForm
import com.luff.colophon.deviceJourneyStep
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.time.Instant

/** The earlier library's own home did not answer while it was read for the journey. */
private class EarlierHomeUnreachable : Exception("The earlier library's home did not answer.")
/** A copy finished and something of the earlier library is still not in the kept one. */
private class CopyIncomplete : Exception("Not everything came in.")

/**
 * The two libraries of a journey on this device, and every step between them (catalog entry `library.journey`).
 * [DeviceLibraryFlow] calls it one step at a time and shows what it says.
 *
 * Where things are: the earlier library stays in the app's own records with a note beside it; the kept library has its
 * own records and files under `Libraries/<library ID>`, and the app's note names it, so the other apps on the device
 * find it. That the two differ is what a launch sees. What was decided is only in the two libraries
 * ([PairDecisions]): the kept one's copy first, the earlier one's when the kept one can't take it.
 */
internal class LibraryJourneyFlow(
    private val original: DeviceApp,
    private val settings: LibraryFlowSettings,
    private val passkeys: LibraryPasskeys,
    private val deviceOwner: AsyncKeyProvider,
    private val host: Host,
) {
    interface Host {
        /** The library the app works on, open; null at the question. */
        val session: ColophonSession?
        /** Opens [library] of [app] as the one the app works on, with [held] when it is open already. Throws, and leaves the app where it was, when it can't. */
        suspend fun open(app: DeviceApp, library: String, held: ColophonSession?)
        /** Nothing was chosen for [pair]: ask. */
        fun ask(pair: LibraryPair)
    }

    private val _journey = MutableStateFlow<LibraryJourney?>(null)
    val journey: StateFlow<LibraryJourney?> = _journey.asStateFlow()
    private fun change(edit: LibraryJourney.() -> LibraryJourney) { _journey.value = _journey.value?.edit() }

    /** The two libraries on this device, from the launch that found them; kept after the earlier one is closed. */
    private var current: LibraryPair? = null
    private var decided = PairDecisions()
    /** Open libraries other than the one the app works on. They exchange only when a step asks. */
    private val asides = HashMap<String, ColophonSession>()
    private var reviewed: CombinePlan? = null
    private var removal: ImportRemovalReview? = null
    /** The kept library as the last full read saw it: a wait that nothing moved is not read again. */
    private var lastMark: String? = null
    /** The question is showing and what there is to bring isn't known yet. */
    private var checking = false

    private val folder = File(original.privateDirectory, "Libraries")
    private val earlierNotes = FileDeviceNote(File(folder, "earlier.json"))
    private val importKeys = ImportKeys(File(folder, "bring-in"), original.deviceSecrets)
    /** What a bring-in carries: the app's collections, never the device's own decisions. */
    private val broughtIn = original.namespaces - DeviceRecordsTerms.DEVICE_NAMESPACE

    private fun keptFolder(library: String) = File(folder, library)
    private fun keptApp(library: String, notes: DeviceNoteStore = original.notes) =
        original.over(original.otherLibraryMedium(library), keptFolder(library), notes)
    private fun appFor(pair: LibraryPair, side: LibrarySide): DeviceApp = when (side) {
        LibrarySide.EARLIER -> {
            if (earlierNotes.read()?.account != pair.source) earlierNotes.write(DeviceNote(pair.source, null, "", null))
            original.over(original.medium, original.privateDirectory, earlierNotes)
        }
        LibrarySide.KEPT -> keptApp(pair.kept)
    }
    private fun LibraryPair.id(side: LibrarySide) = if (side == LibrarySide.EARLIER) source else kept

    /** The journey waits for something outside this device, or copies: a check is worth running. */
    val isUnderWay: Boolean get() = checking || when (_journey.value?.step) {
        is LibraryJourney.Step.Approval, is LibraryJourney.Step.Waiting, LibraryJourney.Step.Bringing -> true
        LibraryJourney.Step.Found -> decided.choice == PairDecisions.Choice.BRING_IN
        else -> false
    }

    /** The library the records came from, when the open one ([session]) is the library they were brought into. */
    fun broughtInFrom(session: ColophonSession): String? =
        current?.takeIf { decided.broughtIn && it.kept == session.libraryId }?.source

    /** This device holds two libraries of this app: which one opens is not known from its note alone. */
    val hasPair: Boolean get() = try { earlierNotes.read().let { it != null && it.account != original.notes.read()?.account } } catch (_: Exception) { false }

    // Opening the two libraries

    private suspend fun side(pair: LibraryPair, side: LibrarySide): ColophonSession {
        val library = pair.id(side)
        host.session?.takeIf { it.libraryId == library && it.hasUsableContent }?.let { return it }
        asides[library]?.takeIf { it.hasUsableContent }?.let { return it }
        asides.remove(library)?.shutdown()
        val app = appFor(pair, side)
        var session = opened(app, library)
        if (side == LibrarySide.KEPT && keepPasskey(app, session)) {
            session.shutdown()
            session = opened(app, library)
        }
        return session.also { asides[library] = it }
    }

    /** The earlier library even when it is closed: its history then says into which one, and nothing else of it opens. */
    private suspend fun earlier(pair: LibraryPair): ColophonSession = asides[pair.source]
        ?: opened(appFor(pair, LibrarySide.EARLIER), pair.source, closed = true).also { asides[pair.source] = it }

    private suspend fun opened(app: DeviceApp, library: String, closed: Boolean = false): ColophonSession {
        val session = (ColophonDevice.openOwn(app, libraryOwner(app)) as? OwnOpening.Opened)?.session ?: throw SessionError.NotReady()
        session.stopSync()
        if (session.libraryId != library || !session.hasUsableContent && !(closed && session.combinedInto != null)) { session.shutdown(); throw SessionError.NotReady() }
        return session
    }

    /** The key for owner steps in [app]'s library: the passkey this app keeps for it, else this app's own. */
    @JvmSynthetic fun libraryOwner(app: DeviceApp): AsyncKeyProvider =
        passkeyFile(app).takeIf { it.isFile }?.readBytes()?.let(passkeys::restore) ?: deviceOwner

    /**
     * Let in by another device, this app keeps no passkey for the library. When none of its keys is on this device and one
     * is a passkey of this relying party, the person can confirm with it: kept from the verified history. True when kept now.
     */
    private suspend fun keepPasskey(app: DeviceApp, session: ColophonSession): Boolean {
        if (passkeyFile(app).isFile) return false
        val own = KeyCustody.keyId(deviceOwner)
        val controls = controls(session)
        if (controls.any { it.id == own }) return false
        val key = controls.firstOrNull { it.form == SignForm.WEBAUTHN && it.key.rp == settings.relyingParty && it.hasSlot } ?: return false
        AtomicFile.write(passkeyFile(app), OwnerPasskey.of(key.key)?.registrationDescriptor() ?: return false)
        app.notes.read()?.let { if (it.passkey == null) app.notes.write(it.copy(passkey = key.id)) }
        return true
    }

    private fun controls(session: ColophonSession) =
        session.libraryKeys.filter { ControllerRole.CONTROL in it.roles && !it.suspended && !it.provisional }

    private suspend fun openSide(pair: LibraryPair, side: LibrarySide) {
        val library = pair.id(side)
        if (host.session?.takeIf { it.libraryId == library }?.hasUsableContent != true) host.open(appFor(pair, side), library, asides.remove(library))
        change { copy(working = side) }
    }

    /** Lets go of every library the app doesn't work on: each is about as large as the library. */
    suspend fun releaseAsides() = withContext(NonCancellable) {
        val held = asides.values.toList()
        asides.clear()
        held.forEach { it.shutdown() }
    }

    /** One finished exchange with every home of [session], so what is read next is what the homes have. */
    private suspend fun exchange(session: ColophonSession) {
        if (!session.homesConfigured) return
        session.worker.settledExchange()
        session.refresh()
    }

    // Decisions

    private suspend fun read(pair: LibraryPair): PairDecisions? {
        val kept = quietly { side(pair, LibrarySide.KEPT).pairDecisions(pair) }
        if (kept != null && (kept.choice != PairDecisions.Choice.BRING_IN || kept.broughtIn)) return kept
        val source = quietly { earlier(pair) }
        // Its own history says it closed into the kept one: that is the record, whoever could write one.
        if (source?.combinedInto?.into == pair.kept)
            return PairDecisions(PairDecisions.Choice.BRING_IN, broughtIn = true, working = LibrarySide.KEPT)
        val earlier = quietly { side(pair, LibrarySide.EARLIER).pairDecisions(pair) }
        if (kept == null) return earlier
        // The person stopped it where the kept library couldn't be told: nothing copies until they choose again.
        val stopped = earlier != null && !earlier.bringing && !earlier.broughtIn && earlier.choice != PairDecisions.Choice.BRING_IN
        return if (stopped) PairDecisions(working = LibrarySide.EARLIER) else kept
    }

    /**
     * Signs [decisions] into both libraries, the kept one first. True when the next launch reads them: the kept library
     * has them, or it holds none of this app's (it takes no device records) and the earlier one has them.
     */
    private suspend fun keep(pair: LibraryPair, decisions: PairDecisions): Boolean {
        decided = decisions
        val inKept = quietly { side(pair, LibrarySide.KEPT).keepPairDecisions(decisions, pair) } == true
        val inEarlier = quietly { side(pair, LibrarySide.EARLIER).keepPairDecisions(decisions, pair) } == true
        return inKept || inEarlier && quietly { side(pair, LibrarySide.KEPT).pairDecisions(pair) == null } == true
    }

    private suspend fun <T> quietly(body: suspend () -> T): T? =
        try { body() } catch (e: CancellationException) { throw e } catch (_: Exception) { null }

    // Arriving

    /** A launch found this app's own records in one library and its note naming another: goes on from what was decided, or asks. */
    suspend fun arrive(pair: LibraryPair) {
        reviewed = null; removal = null; lastMark = null; checking = false
        current = pair
        decided = PairDecisions()
        _journey.value = started(pair)
        val known = read(pair)
        if (known != null) return resume(pair, known)
        host.ask(pair)
        // A question only when there is something to bring. A home that doesn't answer never holds the question back.
        checking = true
        withTimeoutOrNull(FOUND_CHECK_MS) { checkFound(pair) }
    }

    private suspend fun started(pair: LibraryPair): LibraryJourney {
        val names = LibraryJourneyWords.names(null, null, pair, settings.appName, quietly { madeMs(original.medium) })
        fun home(note: DeviceNote?) = note?.home?.let { note.homeLabel.ifEmpty { runCatching { java.net.URI(it).host }.getOrNull() ?: it } }
        return LibraryJourney(pair, LibrarySide.EARLIER, LibraryJourney.Step.Found, names.first, names.second,
            keptNeedsName = true, earlierHome = home(earlierNotes.read()), keptHome = home(original.notes.read()))
    }

    /** When the library in [medium] was made: the date of its first entry. */
    private fun madeMs(medium: RecordMedium): Long? {
        val first = medium.listing().map { it.path }.filter { it.startsWith("authority/") }.minOrNull() ?: return null
        val body = Json.obj(medium.read(first).toString(Charsets.UTF_8))?.string("body") ?: return null
        val entry = Json.obj(java.util.Base64.getDecoder().decode(body).toString(Charsets.UTF_8))
        return entry?.string("issued")?.let { Instant.parse(it).toEpochMilli() }
    }

    private suspend fun checkFound(pair: LibraryPair) {
        val plan = try { preview(pair) } catch (e: CancellationException) { throw e } catch (e: Exception) {
            // It is tried again; the person can answer meanwhile.
            change { copy(failure = failureOf(e)) }
            return
        }
        checking = false
        val request = plan.importRequest
        when {
            // The kept library's history already holds this app's bring-in: it goes on, never asked again.
            request != null && request.state != CombinePlan.ImportRequest.State.ENDED || plan.alreadyIn > 0 && !plan.everythingIn ->
                choose(PairDecisions.Choice.BRING_IN, LibrarySide.EARLIER)
            !plan.hasSomethingToBring -> choose(PairDecisions.Choice.SEPARATE, LibrarySide.KEPT)
        }
    }

    private suspend fun resume(pair: LibraryPair, known: PairDecisions) {
        decided = known
        // A return keeps "brought in" until the records are out again: the kept library opens and finishes it.
        val side = if (known.broughtIn) LibrarySide.KEPT else known.side
        val other = if (side == LibrarySide.KEPT) LibrarySide.EARLIER else LibrarySide.KEPT
        try { openSide(pair, side) } catch (e: CancellationException) { throw e } catch (_: Exception) {
            // One of the two still opens: the app is never left with neither.
            try { openSide(pair, other) } catch (e: CancellationException) { throw e } catch (_: Exception) { host.ask(pair) }
            change { copy(failure = if (side == LibrarySide.EARLIER) LibraryJourneyFailure.EARLIER_UNREADABLE else LibraryJourneyFailure.KEPT_UNREACHABLE) }
        }
        change { copy(step = restoredStep(known), returnPending = known.broughtIn && known.side == LibrarySide.EARLIER) }
        val closing = if (known.broughtIn && known.closed == null)
            quietly { earlier(pair).takeIf { it.combinedInto?.into == pair.kept && it.worker.closedHead().second } } else null
        if (closing?.homesConfigured == true) change { copy(closePending = true) }
        if (known.closed != null || closing?.homesConfigured == false) _journey.value = null
        releaseAsides()
    }

    /** The step before both libraries were read again. After Bring Them In it stands at Found until the next read. */
    private fun restoredStep(known: PairDecisions) = when {
        known.broughtIn -> LibraryJourney.Step.BroughtIn
        known.bringing -> LibraryJourney.Step.Bringing
        known.choice == PairDecisions.Choice.NOT_NOW -> LibraryJourney.Step.NotNow
        known.choice == PairDecisions.Choice.SEPARATE -> LibraryJourney.Step.Separate
        else -> LibraryJourney.Step.Found
    }

    // Reading both

    private class KeptFacts(val thisDeviceIsKey: Boolean, val passkeyIsKey: Boolean, val keyDevices: List<String>, val delayMs: Long,
                            val accessEnds: Map<String, Long>)

    private suspend fun keptFacts(kept: ColophonSession): KeptFacts {
        val own = KeyCustody.keyId(deviceOwner)
        val controls = controls(kept)
        val names = controls.filter { it.form != SignForm.WEBAUTHN && it.id != own }.map { key ->
            LibraryJourneyWords.deviceName(kept.state.value.members.firstOrNull { it.id == key.holder }?.label
                ?: kept.state.value.members.firstOrNull { it.label == key.label && it.kind == AccountMemberKind.DEVICE }?.label)
        }.distinct()
        return KeptFacts(controls.any { it.id == own && it.hasSlot }, controls.any { it.form == SignForm.WEBAUTHN && it.key.rp == settings.relyingParty },
            names, (kept.changeDelaySeconds() * 1000).toLong(),
            kept.state.value.members.filter { it.grant?.import == true }.mapNotNull { m -> m.expiresMs?.let { m.id to it } }.toMap())
    }

    private var lastFacts: KeptFacts? = null
    /** The one screen that asks about the two libraries, with every word on it. Null before both were read. */
    fun offer(because: LibraryToMerge.Because, earlier: NamedLibrary, kept: NamedLibrary, apps: List<String>, asked: Boolean, until: String?): MergeOffer? {
        val plan = _journey.value?.plan ?: return null
        val facts = lastFacts ?: return null
        return MergeOffer.of(plan, decided, because, earlier, kept, apps, facts.thisDeviceIsKey, facts.passkeyIsKey, facts.keyDevices, settings.now(), asked, until)
    }

    /** What the bring-in would do now, from both libraries, and the step that puts the person on. */
    suspend fun preview(pair: LibraryPair): CombinePlan {
        reviewed = null
        val source = side(pair, LibrarySide.EARLIER)
        val kept = side(pair, LibrarySide.KEPT)
        try { exchange(source) } catch (_: CombineFailure.HomeRequired) { throw EarlierHomeUnreachable() }
        exchange(kept)
        val facts = keptFacts(kept).also { lastFacts = it }
        val plan = importing(pair, source, kept) { plan, _, _ -> plan }
        val counts = kept.worker.operationCounts()
        lastMark = mark(kept)
        reviewed = plan
        val names = LibraryJourneyWords.names(plan.earlierName, plan.keptName, pair, settings.appName, quietly { madeMs(original.medium) })
        change { copy(plan = plan, keptCounts = counts, keptDelayMs = facts.delayMs, earlierName = names.first, keptName = names.second,
            keptNeedsName = names.second == LibraryJourneyWords.unnamedKept, failure = null, step = step(plan, facts, kept.memberId)) }
        return plan
    }

    private fun step(plan: CombinePlan, facts: KeptFacts, member: String?): LibraryJourney.Step {
        val request = plan.importRequest
        val now = settings.now()
        val answer = Json.obj(deviceJourneyStep(Json.write(mapOf("decisions" to decided.fields(), "plan" to plan.json,
            "importRequest" to request?.let { mapOf("state" to it.state.wire, "dueMs" to it.dueMs) }, "needsCatalog" to plan.needsCatalog,
            "keys" to mapOf("thisDeviceIsKey" to facts.thisDeviceIsKey, "passkeyIsKey" to facts.passkeyIsKey, "keyDevices" to facts.keyDevices),
            "nowMs" to now))))?.obj("step") ?: throw SessionError.NotReady()
        fun strings(o: Map<String, Any?>, field: String) = o.list(field).orEmpty().filterIsInstance<String>()
        return when (answer.string("kind")) {
            "notNow" -> LibraryJourney.Step.NotNow
            "separate" -> LibraryJourney.Step.Separate
            "bringing" -> LibraryJourney.Step.Bringing
            "broughtIn" -> LibraryJourney.Step.BroughtIn
            "waiting" -> LibraryJourney.Step.Waiting(LibraryWait(answer.long("dueMs") ?: now, strings(answer, "finishOn")))
            "approval" -> {
                val route = answer.obj("route").orEmpty()
                val here = route.string("kind") != "anotherDevice"
                LibraryJourney.Step.Approval(LibraryApproval(
                    route = when (route.string("kind")) {
                        "thisDevice" -> LibraryApproval.Route.ThisDevice
                        "passkey" -> LibraryApproval.Route.Passkey
                        else -> LibraryApproval.Route.AnotherDevice(strings(route, "names"))
                    },
                    request = request?.code?.takeIf { !here && member != null }?.let { code ->
                        // What `colophon approve` reads: the request, and this device in the kept library.
                        P256.base64url(Json.write(mapOf("bringIn" to 1, "for" to member, "request" to code)).toByteArray())
                    },
                    expired = answer["expired"] == true, finishing = answer["finishing"] == true, catalogMissing = plan.needsCatalog,
                    collections = plan.permissionFor,
                    accessEndsMs = request?.let { facts.accessEnds[it.member] } ?: (now + facts.delayMs + IMPORT_ACCESS_MS),
                    atOnce = here && facts.delayMs == 0L))
            }
            else -> LibraryJourney.Step.Found
        }
    }

    /** Whether the kept library lacks a shared collection the earlier one holds items of. */
    private suspend fun checked(plan: CombinePlan, kept: ColophonSession): CombinePlan {
        val catalog = LibraryCatalog.defaultNamespaces.map { it.namespace }.toSet()
        val needed = plan.items.filterValues { it.values.any { n -> n > 0 } }.keys.filter { it in broughtIn && it in catalog }
        return plan.with(needsCatalog = needed.isNotEmpty() && !kept.worker.declaredNamespaces().containsAll(needed))
    }

    private fun scope(pair: LibraryPair, spaces: List<String>) =
        "bring-in.${pair.source}.${pair.kept}.${P256.base64url(spaces.sorted().joinToString("\n").toByteArray())}"

    /** The key the kept library allowed for [asked] or more: a retry may have fewer collections left than were allowed. */
    private suspend fun allowedKey(pair: LibraryPair, kept: ColophonSession, asked: List<String>): Pair<SoftwareKeys, String>? {
        if (asked.isEmpty()) return null
        val now = settings.now()
        for (member in kept.state.value.members) {
            val grant = member.grant ?: continue
            if (member.revokedAt != null || member.provisional || !grant.import || (member.expiresMs ?: 0) <= now) continue
            val granted = grant.writable.filter { it != DeviceRecordsTerms.DEVICE_NAMESPACE }
            if (!granted.containsAll(asked) || !importKeys.has(scope(pair, granted))) continue
            val key = importKeys.key(scope(pair, granted))
            if (KeyCustody.keyId(key) == member.id) return key to member.id
        }
        return null
    }

    private fun importConfiguration(pair: LibraryPair, id: String, key: AsyncKeyProvider, spaces: List<String>): SessionConfiguration {
        val app = keptApp(pair.kept)
        val note = original.notes.read()
        return SessionConfiguration(memberLabel = original.memberLabel, memberKind = AccountMemberKind.DEVICE, namespaces = spaces.sorted(),
            access = setOf(AccessKind.WRITE), medium = app.medium, privateDirectory = importKeys.directory(id), keys = key, ownerController = key,
            homes = listOfNotNull(note?.home?.let { HomeConfiguration(it, note.homeLabel, transport = original.homeTransport) }),
            createWithoutHome = note?.home == null, deviceSecrets = original.deviceSecrets, now = original.now,
            appName = original.appName, appVersion = original.appVersion)
    }

    /** [body] with the plan, the member that copies (this app, or the key the kept library allowed) and the collections it covers. */
    private suspend fun <T> importing(pair: LibraryPair, source: ColophonSession, kept: ColophonSession,
                                      body: suspend (CombinePlan, SessionWorker, List<String>) -> T): T {
        val plan = kept.worker.bringInPlan(source.worker, broughtIn)
        val asked = plan.permissionFor
        val allowed = allowedKey(pair, kept, asked)?.takeIf { kept.worker.importAccessReady(it.second, asked) }
        if (allowed == null) {
            val scope = scope(pair, asked)
            val request = if (asked.isNotEmpty() && importKeys.has(scope)) kept.worker.importRequest(importKeys.key(scope), asked) else null
            return body(checked(plan.with(importRequest = request), kept), kept.worker, broughtIn)
        }
        val importer = ColophonSession(importConfiguration(pair, allowed.second, allowed.first, asked))
        try {
            importer.restore()
            importer.stopSync()
            if (!importer.hasUsableContent) throw SessionError.NotReady()
            return body(checked(importer.worker.bringInPlan(source.worker, asked), kept), importer.worker, asked)
        } finally { withContext(NonCancellable) { importer.shutdown() } }
    }

    // Choosing

    private fun pair(): LibraryPair = current ?: throw SessionError.DestinationChanged()

    /** Not Now, or Keep Them Separate: [side] opens, and the question isn't asked again. */
    suspend fun choose(choice: PairDecisions.Choice, side: LibrarySide) = step {
        if (decided.bringing || decided.broughtIn) throw CombineFailure.Changed()
        val pair = pair()
        checking = false
        openSide(pair, side)
        keep(pair, decided.copy(choice = choice, working = side))
        change { copy(step = restoredStep(decided), failure = null) }
        releaseAsides()
    }

    /** Reads both libraries again for the review. */
    suspend fun review() = step { checking = false; preview(pair()) }

    /** Bring Them In, from the review on screen: copies, or first asks the kept library to allow it. */
    suspend fun bringIn(atTheQuestion: Boolean) = step {
        val pair = pair()
        val plan = reviewed ?: throw CombineFailure.Changed()
        if (plan.canBringIn) return@step copy(pair, plan, reviewedNow = true)
        askForAccess(pair, plan)
        // The app goes on with its own library while the kept one decides.
        if (atTheQuestion) openSide(pair, LibrarySide.EARLIER)
        val fresh = preview(pair)
        if (fresh.canBringIn) copy(pair, fresh, reviewedNow = fresh.continues(plan, afterCopy = false)) else rest()
    }

    private suspend fun askForAccess(pair: LibraryPair, plan: CombinePlan, finishOnly: Boolean = false) {
        val asked = plan.permissionFor
        if (asked.isEmpty()) throw CombineFailure.AccessRequired()
        val kept = side(pair, LibrarySide.KEPT)
        val request = plan.importRequest
        val waiting = request?.state == CombinePlan.ImportRequest.State.PENDING && (request.dueMs ?: Long.MAX_VALUE) > settings.now()
        if (request?.code == null && !waiting || request?.state == CombinePlan.ImportRequest.State.ENDED) {
            // An access that ended can't be given to the same key again.
            if (request?.state == CombinePlan.ImportRequest.State.ENDED) importKeys.forget(scope(pair, asked))
            val key = importKeys.key(scope(pair, asked))
            try { kept.worker.requestImportAccess(importConfiguration(pair, KeyCustody.keyId(key), key, asked), key, asked, finishOnly) }
            catch (_: CombineFailure.PendingAccess) { /* The kept library has it; the next read says when it takes effect. */ }
        }
        keep(pair, decided.copy(choice = PairDecisions.Choice.BRING_IN))
        kept.refresh()
    }

    /** Adds to the kept library, with a key of it on this device, the shared collections these records need. */
    suspend fun prepareCatalog() = step {
        val pair = pair()
        val kept = side(pair, LibrarySide.KEPT)
        if (!kept.worker.addCatalog()) throw CloseRefusal(CloseRefusal.Reason.NEEDS_OTHER_DEVICE)
        kept.refresh()
        preview(pair)
    }

    /**
     * Reads where the journey stands and goes on: at a relaunch, on a return to the app, when the home says something
     * changed and when a wait ends. [mayAsk]: the person is here, so a passkey may be asked for a permission they
     * already gave.
     */
    suspend fun refresh(mayAsk: Boolean) = step {
        val pair = current ?: return@step
        if (checking) return@step checkFound(pair)
        if (decided.broughtIn || unchanged(pair)) return@step
        var plan = preview(pair)
        val approval = (_journey.value?.step as? LibraryJourney.Step.Approval)?.approval
        val given = plan.importRequest?.state.let { it == CombinePlan.ImportRequest.State.PENDING || it == CombinePlan.ImportRequest.State.FINISHING }
        val here = approval?.route == LibraryApproval.Route.ThisDevice || approval?.route == LibraryApproval.Route.Passkey && mayAsk
        // Its wait is over: a key here puts the recorded permission in force. A choice alone never signs a new one.
        if (here && given && plan.permissionFor.isNotEmpty()) { askForAccess(pair, plan, finishOnly = true); plan = preview(pair) }
        if (_journey.value?.step == LibraryJourney.Step.Bringing || _journey.value?.step == LibraryJourney.Step.BroughtIn) {
            if (plan.canBringIn || decided.copy(bringing = true).canFinish(plan)) copy(pair, plan, reviewedNow = false) else throw CopyIncomplete()
        } else rest()
    }

    /** While the kept library's wait runs only its history can move the step: one exchange tells, and the rest is skipped. */
    private suspend fun unchanged(pair: LibraryPair): Boolean {
        val wait = (_journey.value?.step as? LibraryJourney.Step.Waiting)?.wait ?: return false
        if (wait.dueMs <= settings.now() || lastMark == null) return false
        val kept = side(pair, LibrarySide.KEPT)
        exchange(kept)
        return (mark(kept) == lastMark).also { if (it) rest() }
    }
    private suspend fun mark(kept: ColophonSession): String = kept.worker.closedHead().first + " " +
        kept.state.value.namespaceRevisions.toSortedMap() + " " + (kept.notices.pending.map { it.toString() } + kept.notices.waiting.map { it.id }).sorted()

    /** Nothing to do before something happens: only the library the app works on stays open. */
    private suspend fun rest() {
        val step = _journey.value?.step
        if (step is LibraryJourney.Step.Waiting || step is LibraryJourney.Step.Approval) releaseAsides()
    }

    // Copying

    private suspend fun copy(pair: LibraryPair, plan: CombinePlan, reviewedNow: Boolean) {
        reviewed = null; removal = null
        val source = side(pair, LibrarySide.EARLIER)
        val kept = side(pair, LibrarySide.KEPT)
        val working = host.session?.takeIf { it.libraryId == pair.source }
        var locked = false
        try {
            importing(pair, source, kept) { current, into, spaces ->
                // The app goes on writing to its earlier library: more to bring in is no reason to stop, a new warning is.
                if (!current.showsTheSame(plan) && !current.continues(plan, afterCopy = false)) throw CombineFailure.Changed()
                // Nobody saw these warnings before the app went on by itself: the person reviews them first.
                if (!reviewedNow && current.canBringIn && (current.itemsInBoth != 0L || current.conflicts != 0L ||
                        current.leftBehind.isNotEmpty() || current.needsCatalog)) throw CombineFailure.Changed()
                val going = decided.copy(choice = PairDecisions.Choice.BRING_IN, bringing = true)
                if (!current.canBringIn && !going.canFinish(current)) throw CombineFailure.Changed()
                // Recorded before the first write: a copy that is stopped goes on at the next launch.
                keep(pair, going)
                change { copy(step = LibraryJourney.Step.Bringing, failure = null) }
                copyAll(into, source, kept, spaces, current, plan, afterCopy = false)
                // The app stops writing to its earlier library, and what it wrote during the copy comes in too.
                val last = if (working == null) source.also { it.refresh() } else {
                    locked = true
                    working.lock()
                    // A write that was being stored when it locked is on disk, or failed, before the last plan is made.
                    withTimeoutOrNull(LAST_WRITE_MS) { working.worker.inGate { true } } ?: throw SessionError.NotReady()
                    side(pair, LibrarySide.EARLIER)
                }
                copyAll(into, last, kept, spaces, checked(into.bringInPlan(last.worker, spaces), kept), plan, afterCopy = true)
                // A copy that stopped right after the records has this left.
                if (into.settle(last)) into.settledExchange()
                if (!going.canFinish(checked(into.bringInPlan(last.worker, spaces), kept))) throw CopyIncomplete()
            }
            kept.refresh()
            // The records are at the kept library's home before this app stops using the earlier one.
            exchange(kept)
            val going = decided
            keep(pair, going.copy(working = LibrarySide.KEPT, bringing = false, broughtIn = true))
            try { openSide(pair, LibrarySide.KEPT) } catch (e: Exception) {
                withContext(NonCancellable) { keep(pair, going) }
                throw e
            }
            change { copy(step = LibraryJourney.Step.BroughtIn, failure = null) }
            releaseAsides()
        } catch (e: Throwable) {
            if (locked && host.session === working) withContext(NonCancellable) { working?.unlock() }
            if (e is CombineFailure.Changed) {
                keep(pair, decided.copy(choice = PairDecisions.Choice.NOT_NOW, bringing = false))
                change { copy(step = LibraryJourney.Step.NotNow) }
            }
            throw e
        }
    }

    /**
     * Copies until nothing is left. A library that moved between its plan and its copy is planned again; a new warning stops
     * it. One the app never stops writing to is left for the last copy ([afterCopy]), which is made while it is locked.
     */
    private suspend fun copyAll(into: SessionWorker, source: ColophonSession, kept: ColophonSession, spaces: List<String>,
                                first: CombinePlan, seen: CombinePlan, afterCopy: Boolean) {
        var plan = first
        var moved = 0
        while (plan.canBringIn) {
            if ((afterCopy || moved > 0) && !plan.continues(seen, afterCopy)) throw CombineFailure.Changed()
            try { into.bringIn(source, spaces, plan); return } catch (e: CombineFailure.Changed) {
                if (moved++ == 2) { if (afterCopy) throw e else return }
                plan = checked(into.bringInPlan(source.worker, spaces), kept)
            }
        }
    }

    // Taking out again, and closing

    /** What Take Them Out Again would remove from the kept library, for the person to confirm. */
    suspend fun reviewTakingOut(): Map<String, Long>? = step {
        val pair = pair()
        removal = null
        val kept = host.session?.takeIf { decided.broughtIn && it.libraryId == pair.kept } ?: throw CombineFailure.Changed()
        kept.previewRemoveImported(side(pair, LibrarySide.EARLIER)).also { removal = it }.counts
    }

    /** Takes out what [reviewTakingOut] showed and goes back to the earlier library. Called again, it finishes what was stopped. */
    suspend fun takeOut() = step {
        val pair = pair()
        val review = removal ?: throw CombineFailure.Changed()
        removal = null; reviewed = null
        val kept = host.session?.takeIf { decided.broughtIn && it.libraryId == pair.kept } ?: throw CombineFailure.Changed()
        val source = side(pair, LibrarySide.EARLIER)
        val before = decided
        if (review.counts.values.sum() > 0) {
            // Decided in the kept library before anything is taken out: a stop anywhere after goes on from there.
            if (!keep(pair, PairDecisions(PairDecisions.Choice.NOT_NOW, broughtIn = true, working = LibrarySide.EARLIER))) {
                decided = before
                throw SessionError.NotReady()
            }
            try { kept.removeImported(source, review) { if (original.notes.read()?.account != pair.kept) throw SessionError.DestinationChanged() } }
            catch (e: SessionError.DestinationChanged) { keep(pair, before); throw e }
            catch (e: Exception) { change { copy(returnPending = true) }; throw e }
        }
        if (kept.previewRemoveImported(source).counts.values.sum() > 0) { change { copy(returnPending = true) }; throw SessionError.NotReady() }
        openSide(pair, LibrarySide.EARLIER)
        keep(pair, PairDecisions(PairDecisions.Choice.NOT_NOW, working = LibrarySide.EARLIER))
        change { copy(step = LibraryJourney.Step.NotNow, returnPending = false, failure = null) }
        releaseAsides()
    }

    /**
     * Closes the earlier library into the kept one, once everything in it is there: its own keys sign the kept library's
     * address and its freeze, which its homes take first. Called again once it is closed here, it only sends what was signed.
     */
    suspend fun closeEarlier() = step {
        val pair = pair()
        if (!decided.broughtIn || _journey.value?.returnPending == true) throw CombineFailure.Changed()
        val source = host.session?.takeIf { it.libraryId == pair.source } ?: earlier(pair)
        val (head, closed) = source.worker.closedHead()
        val at = if (closed) {
            if (source.homesConfigured) source.worker.settledExchange()
            head
        } else {
            val kept = side(pair, LibrarySide.KEPT)
            val seen = reviewed ?: throw CombineFailure.Changed()
            reviewed = null
            // What another device wrote since the review is read first: a closed library takes nothing more.
            try { exchange(source) } catch (_: CombineFailure.HomeRequired) { throw EarlierHomeUnreachable() }
            val plan = kept.worker.bringInPlan(source.worker, broughtIn)
            if (!plan.canCloseEarlier) throw CloseRefusal(CloseRefusal.Reason.NOT_ALLOWED)
            if (plan.review != seen.review) throw CombineFailure.Changed()
            try { source.worker.closeInto(kept.worker, closingKeys(source)) } catch (e: Exception) {
                // Its homes have the freeze before this device does. One that didn't take it leaves the library open.
                asides.remove(pair.source)?.shutdown()
                quietly { earlier(pair).worker.closedHead().second }?.let { change { copy(closePending = it) } }
                throw if (e is CombineFailure.HomeRequired || e is HomeTransportException) EarlierHomeUnreachable() else e
            }
        }
        keep(pair, decided.copy(working = LibrarySide.KEPT, bringing = false, broughtIn = true, closed = at))
        releaseAsides()
        _journey.value = null
    }

    private fun closingKeys(source: ColophonSession): List<AsyncKeyProvider> = listOf(deviceOwner, source.worker.configuration.keys) +
        source.libraryKeys.filter { it.form == SignForm.WEBAUTHN && !it.provisional && !it.suspended &&
            (it.key.rp == settings.relyingParty || it.key.rp == settings.securityKeyRelyingParty) }
            .mapNotNull { OwnerPasskey.of(it.key)?.registrationDescriptor()?.let(passkeys::restoreAny) }

    // Coming to a second library

    private val _asked = MutableStateFlow(readAsked())
    val asked: StateFlow<ExistingLibraryRequest?> = _asked.asStateFlow()

    private val askedFile get() = File(folder, "asked.json")
    private fun readAsked(): ExistingLibraryRequest? {
        val library = runCatching { Json.obj(askedFile.readText()) }.getOrNull()?.string("account") ?: return null
        val note = runCatching { joining(library).notes.read() }.getOrNull() ?: return null
        val asked = note.asked ?: return null
        return ExistingLibraryRequest(LibraryAddress(library, note.home ?: return null), asked.code, asked.askedAtMs, comparesCheck = asked.mustCompare)
    }
    /** The second library's note until this app is in: the app's own note keeps naming the library it works on. */
    private fun joining(library: String) = keptApp(library, FileDeviceNote(File(keptFolder(library), "joining.json")))

    /** This app's own library, which a second one is joined beside. */
    private fun ownLibrary(target: LibraryAddress): String {
        val own = DeviceAuthority.localLibrary(original.medium, original.now()) ?: throw SessionError.DestinationChanged()
        val note = original.notes.read()?.account
        if (own == target.libraryId || note != null && note != own) throw SessionError.DestinationChanged()
        return own
    }

    /** Lets this app into the library at [target] with its passkey, beside the one it has. */
    suspend fun joinWithPasskey(target: LibraryAddress, passkey: PasskeyAuthenticator = passkeys.authenticator()): LibraryPair {
        val own = ownLibrary(target)
        val noted = joining(target.libraryId)
        val before = noted.notes.read()
        // A request this app still waits on stays noted as it was asked until this app is in, also when it is stopped at a prompt.
        val app = if (before?.asked == null) noted else keptApp(target.libraryId, NoteOfOneAttempt())
        app.notes.write(DeviceNote(target.libraryId, target.home, settings.homeLabel, before?.takeIf { it.home == target.home }?.passkey))
        return joined(own, app, signIn(app, passkey))
    }
    /** The note of a sign-in that may not get in: nothing of it outlives the attempt. */
    private class NoteOfOneAttempt : DeviceNoteStore {
        private var note: DeviceNote? = null
        @Synchronized override fun read() = note
        @Synchronized override fun write(note: DeviceNote) { this.note = note }
        @Synchronized override fun clear() { note = null }
    }
    private suspend fun signIn(app: DeviceApp, passkey: PasskeyAuthenticator): ColophonSession =
        (if (ColophonDevice.hasAuthority(app.medium)) quietly { ColophonDevice.openOwn(app, libraryOwner(app)) as? OwnOpening.Opened }?.session else null)
            ?: ColophonDevice.letIn(app, passkey) { found ->
                passkeys.restore(found.registrationDescriptor().also { AtomicFile.write(passkeyFile(app), it) })
            }.also { ColophonDevice.keepsItsOwnSigner(app, it, deviceOwner) }

    /** Asks a device that has the library at [target] to let this app in, beside the one it has. [comparesCheck]: a home's meeting place named it. */
    suspend fun ask(target: LibraryAddress, comparesCheck: Boolean) {
        ownLibrary(target)
        stopAsking()
        val app = joining(target.libraryId)
        // A sign-in with the passkey that didn't get in left only its note.
        if (!ColophonDevice.hasAuthority(app.medium)) app.notes.clear()
        ColophonDevice.askToJoin(app, target, comparesCheck)
        AtomicFile.write(askedFile, Json.write(mapOf("account" to target.libraryId)).toByteArray())
        _asked.value = readAsked()
    }

    /** A new request takes the place of the one shown; the earlier one counts until then. */
    suspend fun askAgain(shown: ExistingLibraryRequest) {
        val asked = ColophonDevice.askAgain(joining(shown.address.libraryId), shown.code)
        _asked.value = readAsked()
        if (!asked) throw SessionError.DestinationChanged()
    }

    /** What the library's home said about the request [code], and the device that answered this one's short code. */
    fun homeSaid(code: String, said: DeviceLibraryRequests.AtHome?, answeredBy: String?, letIn: Boolean) {
        _asked.value = readAgain()?.let {
            if (it.code == code) it.copy(atHome = said?.kept ?: false, declinedAtMs = said?.declinedAtMs, answeredBy = answeredBy, wasLetIn = letIn,
                comparesCheck = it.comparesCheck && said?.declinedAtMs == null) else it
        }
    }

    /** The person said that both devices show the check of [shown]. False: this app doesn't wait on that request any more. */
    fun checkMatches(shown: ExistingLibraryRequest): Boolean =
        ColophonDevice.checkMatches(joining(shown.address.libraryId), shown.code).also { _asked.value = readAgain() }

    /** A check ended: the home answered at [atMs], or couldn't be asked (null). */
    fun checked(atMs: Long?) { _asked.value = _asked.value?.let { it.copy(cannotReachHome = atMs == null, checkedAtMs = atMs ?: it.checkedAtMs) } }
    /** The request as noted, with what its last check said. */
    private fun readAgain(): ExistingLibraryRequest? = readAsked()?.let { new ->
        _asked.value?.takeIf { it.code == new.code }?.let { new.copy(cannotReachHome = it.cannotReachHome, checkedAtMs = it.checkedAtMs) } ?: new
    }

    /** The two libraries once the other device let this app in; null while it hasn't, or the check wasn't compared ([letIn] says which). */
    suspend fun checkAsked(letIn: (code: String, Boolean) -> Unit): LibraryPair? {
        val request = _asked.value ?: throw SessionError.DestinationChanged()
        val app = joining(request.address.libraryId)
        if (app.notes.read()?.asked?.code != request.code) throw SessionError.DestinationChanged()
        return when (val opening = ColophonDevice.openOwn(app, deviceOwner)) {
            is OwnOpening.NotLetIn -> { letIn(request.code, opening.letIn); null }
            is OwnOpening.Opened -> joined(ownLibrary(request.address), app, opening.session)
        }
    }

    suspend fun stopAsking() {
        val request = _asked.value ?: return
        ColophonDevice.stopAsking(joining(request.address.libraryId), request.code)
        askedFile.delete()
        _asked.value = null
    }

    /** This app is in: from here its note names the second library, and the next launch finds the pair. */
    private suspend fun joined(own: String, app: DeviceApp, session: ColophonSession): LibraryPair {
        val library = session.libraryId
        val usable = session.hasUsableContent
        session.shutdown()
        val note = app.notes.read()
        if (!usable || note == null || library != note.account) throw SessionError.NotReady()
        earlierNotes.write(original.notes.read() ?: DeviceNote(own, null, "", null))
        original.notes.write(note)
        joining(note.account).notes.clear()
        askedFile.delete()
        _asked.value = null
        return LibraryPair(own, library)
    }

    /** Keeps [session], open until now as the only library, for the steps that follow. */
    fun hold(session: ColophonSession) {
        val library = session.libraryId ?: return
        session.stopSync()
        asides[library] = session
    }

    /** This app leaves the kept library on this device and goes back to having only its own. */
    suspend fun leaveKept() {
        val pair = pair()
        releaseAsides()
        val note = original.notes.read()?.takeIf { it.account == pair.kept } ?: throw SessionError.DestinationChanged()
        val leaving = joining(pair.kept)
        leaving.notes.write(note)
        original.notes.write(earlierNotes.read()?.takeIf { it.account == pair.source } ?: DeviceNote(pair.source, null, "", null))
        earlierNotes.clear()
        ColophonDevice.leave(leaving)
        passkeyFile(leaving).delete()
        _journey.value = null
        current = null; decided = PairDecisions(); reviewed = null; removal = null; checking = false
    }

    // Failures

    /** Runs one step and says why it couldn't finish. What the person closed themselves is not a failure. */
    private suspend fun <T> step(body: suspend () -> T): T? = try { body() } catch (e: CancellationException) { throw e } catch (e: Exception) {
        change { copy(failure = if (passkeys.isCancellation(e)) null else failureOf(e)) }
        null
    }

    private fun failureOf(error: Exception): LibraryJourneyFailure = when {
        error is EarlierHomeUnreachable -> LibraryJourneyFailure.EARLIER_UNREACHABLE
        error is CombineFailure.HomeRequired || generateSequence<Throwable>(error) { it.cause }.any { it is HomeTransportException } -> LibraryJourneyFailure.KEPT_UNREACHABLE
        error is CombineFailure.Changed || error is SessionError.DestinationChanged || error is SessionError.StaleRevision -> LibraryJourneyFailure.CHANGED
        error is CloseRefusal && error.reason != CloseRefusal.Reason.NOT_ALLOWED || error is SessionError.OwnerRequired ||
            error is AccountException.Refused && error.reason == "notGranted" -> LibraryJourneyFailure.KEY_ELSEWHERE
        else -> LibraryJourneyFailure.COULD_NOT_FINISH
    }

    companion object {
        /** How long an arrival waits to learn whether there is anything to ask, as a launch waits for its sync. */
        private const val FOUND_CHECK_MS = 2_000L
        /** How long the last copy waits for a write the earlier library had begun. */
        private const val LAST_WRITE_MS = 10_000L
        fun passkeyFile(app: DeviceApp) = File(app.privateDirectory, "library-passkey.json")
    }
}
