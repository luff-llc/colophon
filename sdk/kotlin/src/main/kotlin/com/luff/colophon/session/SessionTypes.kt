package com.luff.colophon.session

import com.luff.colophon.CameSecond
import com.luff.colophon.AccessKind
import com.luff.colophon.AccountException
import com.luff.colophon.AccountMember
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.AccountPairing
import com.luff.colophon.Controller
import com.luff.colophon.ControllerRole
import com.luff.colophon.Home
import com.luff.colophon.LostChange
import com.luff.colophon.HeldBack
import com.luff.colophon.Notices
import com.luff.colophon.Owed
import com.luff.colophon.Pending
import com.luff.colophon.SeenActivation
import kotlinx.coroutines.withContext
import java.io.File
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

/** Where the session stands. The engine decides every verdict; the session only chooses what to show. */
sealed class SessionPhase {
    object Opening : SessionPhase() { override fun toString() = "Opening" }
    object NoLibrary : SessionPhase() { override fun toString() = "NoLibrary" }
    object Creating : SessionPhase() { override fun toString() = "Creating" }
    object WaitingForDownload : SessionPhase() { override fun toString() = "WaitingForDownload" }
    /** This device asked to join and is not approved yet. It shows no code of its own: the six-digit code appears only while it pairs with the approving device (`ColophonSession.beginJoinPairing()`). */
    object WaitingForApproval : SessionPhase() { override fun toString() = "WaitingForApproval" }
    /** A revoked member, or a grant that no longer allows reading. */
    object Denied : SessionPhase() { override fun toString() = "Denied" }
    data class Unavailable(val reason: String) : SessionPhase()
    /** Authenticated content of a newer format than this client evaluates. Nothing is changed or lost. */
    object UpdateRequired : SessionPhase() { override fun toString() = "UpdateRequired" }
    /**
     * New in 0.5 (freeze package): this account was moved to a newer format. A layout raise (spec §20) became final in
     * the history this device verified, so this app must be updated to continue with the account. A verified state, never
     * a home's word or a refusal. What the device holds stays readable ([ColophonSession.hasUsableContent]), as of the stop;
     * nothing is written and no exchange runs; it persists across relaunch; lock and sign-out still work. [seq] is the
     * raising activation's, [layout] the one it names (null: an entry of a newer format, not a raise).
     */
    data class Stopped(val seq: Long, val layout: Long?) : SessionPhase()
    object Ready : SessionPhase() { override fun toString() = "Ready" }
    /** A refresh is in flight; previously verified content is still usable. */
    object Refreshing : SessionPhase() { override fun toString() = "Refreshing" }
    object Retry : SessionPhase() { override fun toString() = "Retry" }
    /** [ColophonSession.lock] ran: content is hidden and no secret is held. */
    object Locked : SessionPhase() { override fun toString() = "Locked" }
    data class Failed(val error: SessionFailure) : SessionPhase()

    internal val usable: Boolean get() = this == Ready || this == Refreshing || this == WaitingForDownload || this == Retry || this is Stopped
    /** True in the stopped phase: this app must be updated to continue with this account. */
    val isStopped: Boolean get() = this is Stopped
}

sealed class SessionFailure {
    data class KeysUnavailable(val detail: String) : SessionFailure()
    data class Other(val detail: String) : SessionFailure()
    val message: String
        get() = when (this) {
            is KeysUnavailable -> "Your identity keys are unavailable. Unlock this device or restore key access, then retry. $detail"
            is Other -> detail
        }
}

sealed class SessionError(message: String, cause: Throwable? = null) : Exception(message, cause) {
    class NotReady(message: String = "The library is not ready. Restore access and retry.") : SessionError(message)
    class StaleRevision : SessionError("The library changed while this action was open. Review the current values and try again.")
    class DestinationChanged : SessionError("The selected library or member changed. Start this action again.")
    /** Refused before anything was signed; the session stays as it was. [cause] is the core's own refusal, when it was the core that refused. */
    open class InvalidCommand(message: String = "This command is invalid.", cause: Throwable? = null) : SessionError(message, cause) {
        /** The core refused it, not a rule of the session's own. Coroutines may copy an exception around its original. */
        internal val byCore: Boolean get() = generateSequence(cause) { it.cause }.any { it is AccountException }
    }
    /** The change that waited stays waiting (`enactChange`): made now, it would take back what someone wrote, or put out someone let in since. */
    class WouldTakeBack(cause: Throwable? = null) : InvalidCommand(
        "This change would take back what someone wrote while it waited, or put out someone let in since. Call it off and make it again to keep that.", cause)
    /** Other changes wait than the person read, or none does (`cancelChanges`). Nothing was called off. */
    class WaitingChanged : SessionError("What waits changed since you read it, so nothing was stopped. Read all of it again, then stop it.")
    /**
     * The library's homes refused the change just made ([code], or `fork` where another device's change came first, or, for a
     * change that counts only once the home has it, `noAnswer` where none came and `notSent` where the home couldn't be
     * asked, or `partly` where it took only the first part of it), so this device didn't keep it.
     */
    class ChangeRefused(val code: String) : SessionError(
        if (code == "fork") "Another device changed the library at the same moment, so the library's home didn't take this change. Look at the library and make it again if you still want it."
        else if (code == "noAnswer") "The library's home didn't answer, and this change counts only once the home has it, so this device didn't keep it. The home may have the change all the same: sync and look before you make it again."
        else if (code == "notSent") "The library's home couldn't be asked just now, and this change counts only once the home has it. Nothing was sent. Make it again when the home can be reached."
        else if (code == "partly") "The library's home took only the first part of this change. That part is made, and the rest isn't. Sync and look at the library before you make the rest again."
        else "The library's home didn't take this change (${code.removePrefix("refused:")}), so this device didn't keep it either.")
    /** The account would be created without a home and the host did not opt out (spec §18). */
    class NoHome : SessionError("This account has no home. Without one there is no witness of time or order for your changes; add a home before relying on it.")
    /** A step needs the owner controller and this configuration holds none the account's keyring names. */
    class OwnerRequired : SessionError("This step needs the account owner's key.")
    /** A configured home's endpoint is not `https`. */
    class InsecureHome : SessionError("A home must be reached over HTTPS. This one is not, so it was not used.")
    /**
     * [who] read the library now and couldn't read it after this change. Nothing was signed or changed. Show them to the
     * person, and run the same change again inside [leavingBehind] when they go ahead (an approval needs a new pairing
     * for it: each is used once).
     */
    class LeavesBehind(val who: List<LibraryLeftBehind>) : SessionError("This change would leave behind: ${who.joinToString { it.name }}.")
    /**
     * The home named [home] can't read what this would write there, so nothing was signed or changed. It has to be updated
     * first: no choice of a person's passes this. A change that only takes access away names it in [LeavesBehind] instead.
     */
    class HomeNeedsUpdate(val home: String) : SessionError("This home needs an update first: $home.")
}

/**
 * Who a change would leave behind: a device, app, agent or key whose version couldn't follow the library after it.
 * One that [stillFollows] gets everything else, and only won't show what this change writes. One that [isHome] is a home of
 * the library that can't read a change which only takes access away: it takes neither that change nor a later one until it is
 * updated, and the person may go ahead without it.
 */
data class LibraryLeftBehind(val id: String, val name: String, val app: String? = null, val version: String? = null, val lastSeenMs: Long? = null,
                             val stillFollows: Boolean = false, val isHome: Boolean = false) {
    internal companion object {
        /** `leftBehindJson`'s rows. */
        @Suppress("UNCHECKED_CAST")
        fun list(json: String): List<LibraryLeftBehind> = (Json.parse(json) as List<Map<String, Any?>>).map { m ->
            LibraryLeftBehind(m["id"] as String, m["label"] as String, m.string("app")?.ifEmpty { null }, m.string("version")?.ifEmpty { null },
                (m["lastMs"] as? Number)?.toLong(), m["follows"] == true, m["home"] == true)
        }
    }
}

/** Who the person was shown and chose to leave behind, for every write of the change that runs in this context. */
internal class LeavingBehindChosen(val ids: Set<String>) : AbstractCoroutineContextElement(LeavingBehindChosen) {
    companion object Key : CoroutineContext.Key<LeavingBehindChosen>
}

/**
 * Runs [change] (any call of a [ColophonSession]) after the person was shown [who] it leaves behind and chose to go
 * ahead. Someone who was not in [who] still stops it, as [SessionError.LeavesBehind]. Only for a person's own choice.
 */
suspend fun <T> leavingBehind(who: List<LibraryLeftBehind>, change: suspend () -> T): T =
    withContext(LeavingBehindChosen(who.map { it.id }.toSet())) { change() }

/** One app of a device, app, agent or key, as the library's homes last heard from it. */
data class LibraryReader(
    /** The key's ID: a member's, or with [isKey] one of the library's own keys. */
    val id: String,
    val isKey: Boolean,
    val name: String,
    /** The app that called and its version; empty when it did not say. */
    val app: String,
    val version: String,
    val lastMs: Long,
    /** How many of the library's changes it has not read, and when the first of them was made. */
    val behind: Long,
    val sinceMs: Long?,
    val follows: Follows,
) {
    enum class Follows {
        CURRENT,
        /** Not here since the last change; nothing wrong is known. */
        AWAY,
        /** It keeps calling and gets no further. */
        STUCK,
        /** What came after asks for a newer version. */
        NEEDS_UPDATE,
    }
    internal companion object {
        private val names = mapOf("current" to Follows.CURRENT, "away" to Follows.AWAY, "stuck" to Follows.STUCK, "needsUpdate" to Follows.NEEDS_UPDATE)
        /** `readersJson`'s rows, newest call first. */
        @Suppress("UNCHECKED_CAST")
        fun list(json: String): List<LibraryReader> = (Json.parse(json) as List<Map<String, Any?>>).map { m ->
            LibraryReader(m["id"] as String, m["key"] as Boolean, m["label"] as String, m["app"] as String, m["version"] as String,
                (m["lastMs"] as Number).toLong(), (m["behind"] as Number).toLong(), (m["sinceMs"] as? Number)?.toLong(),
                names.getValue(m["follows"] as String))
        }
    }
}

/** A command is bound to the context and revision observed before the person's action began. */
data class ObservedRevision(val context: String, val revision: Long)

/** A record someone suggested ([ColophonSession.propose]), which waits until a person who may write there decides (spec §11.6).
 * What it holds is the proposer's own words: show any name in it as someone else's, not as the library's. */
data class Suggestion(val id: String, val namespace: String, val kind: String, val proposer: String, val payloadJson: String,
                      /** The chat app that asked the suggester for it. */
                      val chatApp: ChatApp? = null) {
    /** A chat app as one plain line of text may name it. [callsItself] is its own claim, so say it as one. */
    data class ChatApp(val id: String, val callsItself: String)

    /**
     * The change itself where this is a `colophon.suggest` of just one; otherwise the suggestion as it is. It keeps the ID,
     * and only that is needed to answer it. One that is left out where its record is there already (`ifThere`) stays as it is.
     */
    val alone: Suggestion get() {
        val only = if (kind == "colophon.suggest") (Json.obj(payloadJson)?.get("children") as? List<*>)?.singleOrNull() as? Map<*, *> else null
        val change = only?.get("kind") as? String ?: return this
        if (only["ifThere"] != null || "payload" !in only) return this
        return copy(kind = change, payloadJson = Json.write(only["payload"]))
    }
}

/** What the library holds for an answered suggestion. One row can cover two suggestions, each with its own winning decision. */
internal sealed class SuggestionOutcome {
    data object Matches : SuggestionOutcome()
    data object Differs : SuggestionOutcome()
    data class Split(val detailsAccepted: Boolean) : SuggestionOutcome()
    data object Unknown : SuggestionOutcome()
}

/** One write: the namespace, the record kind and the JSON object payload, passed to the engine as written. */
class DomainCommand(val namespace: String, val kind: String, val payloadJson: String) {
    init {
        if (Json.obj(payloadJson) == null) throw SessionError.InvalidCommand()
    }
    /** Commands with typed payloads are extensions of this. */
    companion object
}

/**
 * A batch [ColophonSession.perform] stopped at the command at [index], which failed with [cause] (what performing it alone
 * would have thrown). The commands before it are durable, and [receipts] holds theirs in order; that command and every one
 * after it were not written. Retry from [index], with the session's new `observedRevision`.
 */
class BatchInterruption internal constructor(val receipts: List<WriteReceipt>, val index: Int, override val cause: Exception) :
    Exception(cause.message, cause)

sealed class WriteReceipt {
    /** The signed record is durable in this device's store. Homes receive it on the next exchange. */
    data class Saved(val operationId: String) : WriteReceipt()
    object Queued : WriteReceipt() { override fun toString() = "Queued" }
}

/** A delivery route a host registers with each home (§17.5: at least two, on different devices or services). */
data class DeliveryRoute(val kind: Kind, val address: String, val reaches: String) {
    enum class Kind { PUSH, EMAIL, SMS, WEBHOOK, OTHER }
}

/** A home the account names, as this host reaches it. */
class HomeConfiguration(
    /** The home's base URL, as the account names it (`Home.endpoints`). */
    val endpoint: String,
    val label: String = "Home",
    /**
     * Asks the home service for its signed member request (§9.1) for a new account, to appoint it when this host
     * creates the account. The session calls it with the new account's ID. Null: the home is not appointed here.
     */
    val request: (suspend (account: String) -> ByteArray)? = null,
    transport: HomeTransport? = null,
    /** Testing option: allow a plain `http` endpoint on a loopback address. */
    val allowsLoopbackHttp: Boolean = false,
    val deliveryRoutes: List<DeliveryRoute> = listOf(),
    /** Registers routes with the home; false when it offers no registration. Null: not offered (the relay has none yet). */
    val registerRoutes: (suspend (account: String, routes: List<DeliveryRoute>) -> Boolean)? = null,
) {
    val transport: HomeTransport = transport ?: HttpHomeTransport(allowingLoopbackHttp = allowsLoopbackHttp)
    val isAllowed: Boolean get() = HomeLimits.isAllowed(endpoint, allowsLoopbackHttp)
}

/** Who may read an account's history at its homes (`policy.history`, spec §13.4). */
enum class HistoryAccess(val wire: String) { EVERYONE("public"), MEMBERS("members") }

/** One `services` entry of a member's terms (spec §10.1): an audience and the purposes (or `["*"]`) it may call there. */
data class ServiceTerms(val audience: String, val purposes: List<String>)

/**
 * What an approver grants of a request, narrowing it (spec §10.1, §10.3). `services` names the services given, each an
 * audience the request names with purposes it asks; null: none. `records` names the namespaces given, at the level the
 * request asks; null: the records as asked, or none once a service is named. `sessions = false` gives the services without
 * letting the member start sessions of its own there. `expires` (a §2.2 date) and `conditionsJson`
 * (a JSON array of §10.4 predicates) are added. Importing or serving the library is never given.
 * A grant wider than the request is `SessionError.InvalidCommand`, and nothing is signed.
 */
data class ServiceGrant(val services: List<ServiceTerms>? = null, val expires: String? = null, val conditionsJson: String? = null,
                        val records: List<String>? = null, val sessions: Boolean = true)

/**
 * A home's door refused a provisioning request (`ColophonSession.provisionRequest`): `status` is the HTTP status and
 * `code` the `result` it gave when valid (for a refused grant call, the core's code, such as `refused:revoked`; a 403 is
 * final, never retried on another path). `retryAfterSeconds` is its `Retry-After`.
 */
class ProvisionRefusal(val status: Int, val code: String?, val retryAfterSeconds: Int?) :
    Exception("the home refused to provision: $status${code?.let { " $it" } ?: ""}")

/** A further controller the account is created with (spec §18). It signs its own possession proof at creation. */
/** What [ColophonSession.appointHomes] left the account with. */
sealed class HomesAppointment {
    /** The homes are current, the added controller (if any) is current with its own slot, and the session syncs with them. */
    object Done : HomesAppointment() { override fun toString() = "Done" }
    /**
     * Not done yet: the library's law makes changes wait. [changes] are the waiting changes of this owner that carry
     * what was asked, sorted (`SessionNotices.waiting` says until when). Call `appointHomes` again with the same arguments
     * once they are due to finish.
     */
    data class Pending(val changes: List<String>) : HomesAppointment()
}

/** A key to add to the library. [holder]: the member that holds it (a device's own key), so removing that device removes its key too. */
class AdditionalController(val provider: AsyncKeyProvider, val label: String,
                           val roles: List<ControllerRole> = listOf(ControllerRole.APPROVE, ControllerRole.CONTROL), val holder: String? = null)

/** The session's configuration: one per process and account. */
class SessionConfiguration(
    val memberLabel: String,
    val memberKind: AccountMemberKind = AccountMemberKind.APP,
    val namespaces: List<String>,
    val access: Set<AccessKind> = setOf(AccessKind.READ, AccessKind.WRITE),
    /**
     * Services this member asks for (spec §10.1 `services`): each an audience and the purposes it may call there. Its
     * request's terms then carry them, beside `records` when `namespaces` is not empty (a member that only signs calls,
     * such as a test rig, asks for no namespace). `ColophonSession.signCall` signs only for what is asked here.
     */
    val services: List<ServiceTerms> = listOf(),
    libraryNamespaces: List<String>? = null,
    /** The account's record store: `FolderMedium` (app-private storage) or `MemoryMedium` (tests). */
    val medium: RecordMedium,
    /** A private directory for the session journal and the sealed saved state (never synchronised, never shared). */
    val privateDirectory: File,
    /** This app's content member key. Never reused as a controller. */
    val keys: AsyncKeyProvider,
    /** The person's controller key (a passkey or an owner key): asked only for owner operations. */
    val ownerController: AsyncKeyProvider,
    /** An optional recovery kit controller (`recover` only, with its own slot). */
    val recoveryKeys: AsyncKeyProvider? = null,
    /** Spec §18: a host creates every account with at least one home and warns when there is none. */
    val homes: List<HomeConfiguration> = listOf(),
    /** Explicit opt-out of §18 (tests). The account then reports `noHome`. */
    val createWithoutHome: Boolean = false,
    val additionalControllers: List<AdditionalController> = listOf(),
    /** Where the 32-byte device key that seals saved state is kept. */
    val deviceSecrets: DeviceSecretStore,
    /** `policy.recoveryDelay` (seconds) of a new account. */
    val recoveryDelay: Long? = null,
    /** `policy.history` of a new account. */
    val history: HistoryAccess? = null,
    /** `policy.headQuorum` of a new account. */
    val headQuorum: Int? = null,
    /** The clock in milliseconds, for tests. Everything the engine judges by time uses it. */
    val now: () -> Long = { System.currentTimeMillis() },
    /** Runs this session's background work, within the app's budget. Null: the session's own, with no budget. */
    val scheduler: LibraryScheduler? = null,
    /** The app's name and version ("Taupe", "1.4"), told to the library's homes so the person can see which app to update. */
    val appName: String = "",
    val appVersion: String = "",
) {
    val libraryNamespaces: List<String> = libraryNamespaces ?: namespaces
    /** The keys this app had before the one it has now, from its own store: what they wrote is its own. */
    internal var earlierMembers: List<String>? = listOf()
    /** Whether those are all it had. Until the kit has said so, the engine keeps here what anyone who is out left unsent. */
    internal var knowsEarlierMembers = false
}

/**
 * A member's request for access, as an approver sees it. It carries no code: approving it spends a confirmed pairing for
 * exactly its key (spec §9.1), from the six-digit code (`beginApproval`, `approvalCode`), from scanning the request on
 * the joining device's screen (`scanRequest`), or from comparing the check of a request that came any other way (`relayedRequest`).
 */
data class AccessRequest(
    /** The member's key ID. */
    val id: String,
    /** The member's own text, whoever signed it: it can hold line breaks and characters that hide or turn text, so clean and cut it before showing it, and never put it before a check. */
    val label: String,
    val kind: AccountMemberKind,
    val termsJson: String,
    /** The request exactly as signed (the canonical envelope); the joining device shows it as a QR code (`exportRequest()`). */
    val record: ByteArray,
) {
    val namespaces: List<String> get() = records.map { it.first }
    val access: Set<AccessKind> get() = if (records.any { it.second == "write" }) setOf(AccessKind.READ, AccessKind.WRITE) else setOf(AccessKind.READ)
    /** The services the request asks for (spec §10.1), read from its terms. */
    val services: List<ServiceTerms> get() = SessionWorker.requestedServices(termsJson)
    /** The namespaces it asks to change. */
    val writeNamespaces: List<String> get() = records.filter { it.second == "write" }.map { it.first }
    /** The namespaces it asks only to suggest changes to (`propose`): its changes wait for a person. */
    val proposeNamespaces: List<String> get() = records.filter { it.second == "propose" }.map { it.first }
    /** The end the request itself asks for (`terms.expires`), in ms, if any. */
    val requestedEndMs: Long? get() = Json.obj(termsJson)?.string("expires")?.let {
        try { java.time.Instant.parse(it).toEpochMilli() } catch (_: java.time.format.DateTimeParseException) { null }
    }
    private val records: List<Pair<String, String>>
        get() = Json.obj(termsJson)?.list("records")?.mapNotNull { e ->
            @Suppress("UNCHECKED_CAST") val m = e as? Map<String, Any?> ?: return@mapNotNull null
            m.string("namespace")?.let { it to (m.string("access") ?: "read") }
        } ?: listOf()
    override fun equals(other: Any?) = other is AccessRequest && other.id == id && other.record.contentEquals(record)
    override fun hashCode() = id.hashCode()
}

/** The approving device's half of the six-digit code (§7.3): the session it opened when the commitment arrived, and the nonce to send back. */
class ApprovalStart(val pairing: AccountPairing, val nonce: ByteArray)

/** A request scanned from the joining device's screen, with the confirmed pairing that scan made (§7.3, §9.1). Nothing is stored for it. */
class ScannedRequest(val request: AccessRequest, val pairing: AccountPairing)
/**
 * A request that someone else carried (a home, a message, a link, a pasted line), with its [check]: twelve characters in
 * three groups that the joining device shows too (`accountRequestCheck` of its own request). `approve` refuses [pairing]
 * until `confirmPairing(pairing)`, called only when the person says both screens show the same; otherwise `rejectPairing(pairing)`.
 */
class RelayedRequest(val request: AccessRequest, val pairing: AccountPairing, val check: String)

/** A change of law waiting out the library's delay. Whoever may cancel it can until it takes effect (`cancelChanges`). */
data class WaitingChange(
    /** What `enactChange` takes once [dueMs] has passed. */
    val id: String,
    /** The key that signed it. */
    val by: String,
    val issuedMs: Long,
    /** A home recorded it, which is what its delay counts from: [dueMs] is exact. Before that it is the earliest it can be. */
    val recorded: Boolean,
    /** When it can take effect. */
    val dueMs: Long,
    /** A recovery: it waits the recovery delay. */
    val recovery: Boolean,
    /** The members it lets in. */
    val admits: List<Key>,
    /** The members whose access it ends. */
    val removes: List<String>,
    /** It ends someone's writing, as far as this device can tell now. What they wrote since it was signed is not taken back unasked (`enactChange`). */
    val endsWriting: Boolean,
    /** The members it gives more. */
    val widens: List<String>,
    /** The library's own keys it adds. */
    val addsKeys: List<Key>,
    /** Those of [addsKeys] that may change the library's rules; the others only let someone in. */
    val addsOwners: List<String>,
    /** Those of [addsKeys] that may let others in only within limits of their own. */
    val addsLimited: List<String>,
    /** The library's own keys it removes. */
    val dropsKeys: List<String>,
    /** It takes that one key out and does nothing beside it: removing the key again finishes it (`removeLibraryKey`). */
    val removesKeyOnly: Boolean,
    /** It changes which homes keep the library, or which one orders it. */
    val homes: Boolean,
    /** The addresses of the homes it lets in. */
    val homeEndpoints: List<String>,
    /** What else it does to the library's rules, each in words: waits, who may change, cancel or recover, and what stays with other limits. */
    val rules: List<String> = listOf(),
) {
    data class Key(val id: String, val label: String)
    /** The request (base64) of the one it lets in, when it does nothing beside that. */
    internal var letsInOnly: String? = null
        private set
    /** The request by which it lets [member] in, when it does nothing beside it and that says the same as [request]: the app can have made another since. */
    internal fun ownRequest(member: String, request: ByteArray): ByteArray? =
        letsInOnly?.takeIf { admits.singleOrNull()?.id == member }?.let { java.util.Base64.getDecoder().decode(it) }?.takeIf { OwnRequest.saysTheSame(it, request) }
    internal companion object {
        /** `lawWaitingJson`'s rows. */
        @Suppress("UNCHECKED_CAST")
        fun list(json: String): List<WaitingChange> = (Json.parse(json) as List<Map<String, Any?>>).map { m ->
            fun texts(name: String) = m[name] as List<String>
            fun keys(name: String) = (m[name] as List<List<String>>).map { (id, label) -> Key(id, label) }
            WaitingChange(m["id"] as String, m["by"] as String, (m["issued_ms"] as Number).toLong(), m["recorded"] as Boolean, (m["due_ms"] as Number).toLong(),
                m["recovery"] as Boolean, keys("admits"), texts("removes"), m["ends_writing"] as Boolean, texts("widens"), keys("adds_keys"), texts("adds_owners"), texts("adds_limited"), texts("drops_keys"), m["removes_key_only"] as Boolean,
                m["homes"] as Boolean, texts("home_endpoints"), texts("rules")).apply { letsInOnly = m["lets_in_only"] as String? }
        }
    }
}

/**
 * Whether this change, signed before libraries had a law, may still take effect by itself. One that is past its time and
 * still not in force never will; neither will one whose time no home has said within a week. What it was signed for may
 * then be signed again. A veto alone doesn't say so: it may have reached the homes too late. One that came in time takes
 * the change off the list once the library records it.
 */
internal fun Pending.stillWaits(nowMs: Long): Boolean = (dueMs ?: (minOf(issuedMs, Long.MAX_VALUE - 7 * 86_400_000L) + 7 * 86_400_000L)) > nowMs

/** What a person may be shown about this account that is not content (§17.5, §18). */
data class SessionNotices(val notices: Notices, /** Changes of law waiting out the library's delay. */ val waiting: List<WaitingChange> = listOf(),
                          /** Changes the homes refused ([SessionError.ChangeRefused]) that were made after all. Nobody should make them again. Answered as [cameSecond] is. */
                          val madeAfterAll: List<LostChange> = listOf(),
                          /** The code with which the homes refused what this device does for the library by itself. It tries again a day later, when the library changes, or with `retryHeldOff`. */
                          val heldOff: String? = null,
                          /** Those of [waiting] that this app's own session signed. One signed elsewhere with a key this device also holds is not among them. */
                          internal val madeHere: Set<String> = setOf()) {
    /** Transitions still pending, with signers, first-seen seq, deadline and `vetoable`. */
    val pending: List<Pending> get() = notices.pending

    /**
     * When a waiting change that adds key [id] to the library can take effect; null when none waits, or its time isn't known
     * yet. A change signed by a version from before libraries had a law waits in [pending], not among the changes of law.
     */
    internal fun addsKeyDue(id: String): Long? {
        val change = waiting.firstOrNull { c -> c.addsKeys.any { it.id == id } }
        return if (change != null) change.dueMs else earlierAddition(id)?.dueMs
    }
    /** Whether a waiting change of either form adds key [id]. */
    internal fun addsKey(id: String): Boolean = waiting.any { c -> c.addsKeys.any { it.id == id } } || earlierAddition(id) != null
    /** The change that adds key [id] and was signed before libraries had a law, while the library lists it. */
    internal fun earlierAddition(id: String): Pending? = pending.firstOrNull { id in it.adds }
    /** The change that removes key [id] and was signed before libraries had a law, while it waits. */
    internal fun earlierRemoval(id: String): Pending? = pending.firstOrNull { id in it.removes }

    /** Changes to the library's keys, homes and recovery that no key on this device signed and the person has not seen. */
    val unseenActivations: List<SeenActivation> get() = notices.activations
    /** The account names no home: warn (spec §18). */
    val noHome: Boolean get() = notices.noHome
    val owed: List<Owed> get() = notices.owed
    /** Changes made on this device that lost to another device's, and what it wrote under them. */
    val cameSecond: CameSecond? get() = notices.cameSecond
    /** Changes made on this device that wait for older ones no home has. Say so: until then nobody has them, this device neither. */
    val heldBack: List<HeldBack> get() = notices.heldBack
    companion object {
        val empty = SessionNotices(Notices(listOf(), listOf(), listOf(), listOf(), false, false, null, listOf()))
    }
}

data class RouteState(val home: String, val label: String, val registered: Boolean, val detail: String)

/** The outcome of submitting a veto to every current home (§17.5). */
data class Submission(val obj: String, val kind: Kind, val receipted: Int, val homes: Int, val finished: Boolean) {
    enum class Kind { VETO }
    val complete: Boolean get() = homes > 0 && receipted >= homes
}

/** The removal follow-up of one activation that removed controllers (§17.5), as the person is shown it. */
data class RemovalCard(val seq: ULong, val removed: List<String>, val members: List<Item>, val controllers: List<Item>) {
    data class Item(val id: String, val label: String)
}

/** What a host must do and say beyond the engine's notices (§17.5). */
data class HostDuties(
    /** The account has one control key: a stolen sole device can't be vetoed. */
    val soleDevice: Boolean = false,
    val routes: List<RouteState> = listOf(),
    val submissions: List<Submission> = listOf(),
    val removals: List<RemovalCard> = listOf(),
    val homeLabels: Map<String, String> = mapOf(),
    /** How often the session polls the homes: `recoveryDelay` / 6, or 15 s while something is pending. */
    val pollIntervalMs: Long = 600_000,
)

/** Show the two libraries and publication counts before asking the person to confirm Undo. */
class ImportRemovalReview internal constructor(
    val sourceLibrary: String,
    val keptLibrary: String,
    val counts: Map<String, Long>,
    internal val token: String,
)

/** The kept library named by the source library's signed history. */
data class LibrarySuccessor(val into: String, val address: String, val at: String, val label: String?)

/** Everything the session publishes, as one value. */
data class SessionState(
    val phase: SessionPhase = SessionPhase.Opening,
    val revision: Long = 0,
    val namespaceRevisions: Map<String, ULong> = mapOf(),
    val libraryId: String? = null,
    val memberId: String? = null,
    val members: List<AccountMember> = listOf(),
    val requests: List<AccessRequest> = listOf(),
    val lastError: String? = null,
    val context: String = "",
    val notices: SessionNotices = SessionNotices.empty,
    val homes: List<Home> = listOf(),
    val duties: HostDuties = HostDuties(),
    val syncState: HomeSyncState = HomeSyncState.Disabled,
    val lastSyncedMs: Long? = null,
    /** When the last exchange that every home took whole began: what was in the library before then is at its homes. */
    val sentUpToMs: Long? = null,
    val homeFaults: List<HomeFault> = listOf(),
    val homeIssues: List<HomeIssue> = listOf(),
    val combinedInto: LibrarySuccessor? = null,
    /** What each device, app and agent may sign for, by member; one that isn't there can't be listed. */
    val memberServices: Map<String, List<ServiceTerms>> = mapOf(),
    /** The library's keys, as its verified history names them (passkeys, security keys, device keys). */
    val libraryKeys: List<Controller> = listOf(),
    /** The slots that open the library and hold a key that changes keys, each as its keys' IDs. */
    val libraryOwnerSlots: List<Set<String>> = listOf(),
    /** Who follows the library and how far, as its homes last heard, newest call first. Empty until a home has said. */
    val readers: List<LibraryReader> = listOf(),
    /** Since when this app is too old for the newest changes a home has, by what the home handed over or lists. Say so only after an hour. */
    val cannotFollowSinceMs: Long? = null,
    /** [syncState] as the last exchange left it: never [HomeSyncState.Syncing]. */
    val settledSyncState: HomeSyncState = syncState,
)
