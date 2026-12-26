package com.luff.colophon.session

import com.luff.colophon.AccountEngine
import com.luff.colophon.AccountMemberKind
import com.luff.colophon.accountFormatDate
import kotlin.coroutines.cancellation.CancellationException
import kotlin.math.abs

// Giving a device, app or agent more access, or access again: the twins of Swift's `DeviceLibraryFlow+Keys.swift`. The
// public calls are `DeviceLibraryFlow`'s; each runs there as one step.

/**
 * What one grant holds under the library's rules now. Once the access ended these are the rights that would return, never
 * evidence of current access. [LibraryFlowWords.renewal] says it.
 */
class LibraryRenewal private constructor(private val terms: Terms) {
    /** [WAITING]: signed, and in force once the library's own delay is over. [UNCONFIRMED]: signed, and not seen in the library yet. */
    enum class Result { CONFIRMED, WAITING, REVIEW_AGAIN, UNCONFIRMED }
    enum class Level { READ, PROPOSE, WRITE }
    /** One part of the library. [kinds]: the operations it is limited to, when it is. */
    data class Record(val part: String, val level: Level, val kinds: List<String>?)
    /** [purposes]: null for all. */
    data class Service(val audience: String, val purposes: List<String>?)
    private data class Terms(val account: String, val member: String, val name: String, val since: Long, val expires: Long?, val limit: Long?,
                             val records: List<Record>, val services: List<Service>, val remaining: Long?, val agentOptions: List<Record>)

    val name: String get() = terms.name
    val records: List<Record> get() = terms.records
    val services: List<Service> get() = terms.services
    /** How many more changes it may make, when that is limited. */
    val remaining: Long? get() = terms.remaining
    /** The latest end the library's own rules allow; null: any. */
    val latestEndMs: Long? get() = terms.limit
    internal val member: String get() = terms.member
    internal val account: String get() = terms.account
    internal val since: Long get() = terms.since
    internal val expiresMs: Long? get() = terms.expires

    /** The operations an agent may be given in [part] at [level]; null when that can't be given here. */
    fun operations(part: String, level: Level): List<String>? = terms.agentOptions.firstOrNull { it.part == part && it.level == level }?.kinds

    /** The same access, whatever its end: a renewal moves that, and the library's own limit with it. */
    internal fun sameGrant(other: LibraryRenewal) =
        terms.copy(expires = null, limit = null, agentOptions = listOf()) == other.terms.copy(expires = null, limit = null, agentOptions = listOf())
    override fun equals(other: Any?) = other is LibraryRenewal && other.terms == terms
    override fun hashCode() = terms.hashCode()

    internal companion object {
        /** [member]'s, as [engine] reads the library; null when there is nothing a new date alone would restore whole. */
        @JvmSynthetic fun of(engine: AccountEngine, member: String): LibraryRenewal? = engine.renewalScopeJson(member)?.let(::parse)
        fun parse(json: String): LibraryRenewal? {
            val o = Json.obj(json) ?: return null
            @Suppress("UNCHECKED_CAST") fun rows(name: String) = (o[name] as? List<Map<String, Any?>>).orEmpty()
            fun Map<String, Any?>.strings(name: String) = (this[name] as? List<*>)?.map { it as String }
            fun records(name: String) = rows(name).map { Record(it.getValue("namespace") as String, Level.valueOf((it.getValue("access") as String).uppercase()), it.strings("kinds")) }
            fun number(name: String) = (o[name] as? Number)?.toLong()
            return LibraryRenewal(Terms(o.getValue("account") as String, o.getValue("member") as String, o.getValue("name") as String,
                number("since") ?: return null, number("expires"), number("limit"), records("records"),
                rows("services").map { Service(it.getValue("audience") as String, it.strings("purposes")) }, number("remaining"), records("agentOptions")))
        }
    }
}

/** One step about somebody's access: what isn't as the person read it any more says so. */
internal suspend fun DeviceLibraryFlow.accessStep(body: suspend () -> Unit) =
    try { body() } catch (_: SessionError.StaleRevision) { say(LibraryFlowNotice.AccessChanged) }

internal suspend fun DeviceLibraryFlow.reviewOf(access: LibraryAccess): LibraryRenewal? {
    val session = session?.takeIf { (access.hasEnded || access.isAgent) && it.hasUsableContent } ?: return null
    val review = try { session.worker.renewalReview(access.id) } catch (e: CancellationException) { throw e } catch (_: Exception) { null } ?: return null
    // The row on the screen and the review are of the same grant in the same library.
    if (this.session !== session || session.libraryId != review.account || access !in facts(session.state.value).access) return null
    return review.takeIf { it.account == access.account && it.member == access.id && it.name == access.name && it.since.toULong() == access.since &&
        end(it.expiresMs) == access.endsMs && (it.records.isNotEmpty() || it.services.isNotEmpty()) }
}

internal suspend fun DeviceLibraryFlow.changeAccessNow(id: String, reads: List<String>, suggests: List<String>, changes: List<String>,
                                                       endsMs: Long?, reviewed: LibraryRenewal?) {
    val session = openSession()
    val member = session.state.value.members.firstOrNull { it.id == id && it.revokedAt == null && !it.provisional && !it.home }
    if (member == null || id == session.memberId) throw SessionError.InvalidCommand()
    val writes = member.grant?.writable.orEmpty().toSet()
    val proposes = member.grant?.proposalOnly.orEmpty().toSet()
    val readsNow = member.grant?.readable.orEmpty().toSet()
    // Each part at the highest level asked for it, and only what it doesn't have yet: access only widens here.
    val records = java.util.TreeMap<String, LibraryRenewal.Level>()
    for (p in changes) if (p !in writes) records[p] = LibraryRenewal.Level.WRITE
    for (p in suggests) if (p !in changes && p !in writes && p !in proposes) records[p] = LibraryRenewal.Level.PROPOSE
    for (p in reads) if (p !in changes && p !in suggests && p !in writes && p !in proposes && p !in readsNow) records[p] = LibraryRenewal.Level.READ
    val had = end(member.expiresMs)
    if (had != null && had < settings.now()) throw SessionError.StaleRevision()
    val agent = member.kind == AccountMemberKind.AGENT
    if (agent && (reviewed == null || reviewed.member != id || reviewed.account != session.libraryId ||
            endsMs != had && records.isNotEmpty() || session.worker.renewalReview(id) != reviewed)) throw SessionError.StaleRevision()
    val grant = reviewed.takeIf { agent }
    val terms = records.map { (part, level) -> buildMap<String, Any?> {
        put("namespace", part); put("access", level.name.lowercase())
        // An agent is given the operations the person read, never all of them, and no level the review doesn't offer: reading too.
        if (grant != null)
            put("kinds", grant.operations(part, level)?.takeIf { it.isNotEmpty() } ?: throw SessionError.StaleRevision())
    } }
    val renew = if (endsMs == had) null else endsMs ?: DeviceLibraryFlow.NO_END_MS
    // Nothing here takes access away, so an earlier end is refused, never passed over.
    if (renew != null && (had == null || renew <= had)) throw SessionError.InvalidCommand()
    if (renew != null || terms.isNotEmpty()) {
        val waitsUntil = delayEnd(session)
        if (terms.isEmpty()) session.renewAccess(id, renew!!, grant, extendingActive = true)
        // One change of law: where changes wait, a second one would be judged without the first.
        else session.editAccess(Json.write(buildMap<String, Any?> {
            put("member", id); put("records", terms)
            if (renew != null) put("expires", accountFormatDate(renew))
        }), grant)
        if (waitsUntil != null) say(LibraryFlowNotice.AccessWaiting(member.label, waitsUntil))
    }
    if (session.homes.isNotEmpty()) session.syncNow()
}

/** [reached] hears how far it got, also when a later part fails. */
internal suspend fun DeviceLibraryFlow.giveAgainNow(review: LibraryRenewal, untilMs: Long?, reached: (LibraryRenewal.Result) -> Unit) {
    val session = openSession()
    if (session.libraryId != review.account || session.memberId == review.member) throw SessionError.StaleRevision()
    if (session.homes.isNotEmpty() && !session.syncNow()) return say(LibraryFlowNotice.HomeNotAnswering)
    val end = untilMs ?: DeviceLibraryFlow.NO_END_MS
    if (session.worker.renewalReview(review.member) != review) throw SessionError.StaleRevision()
    session.renewAccess(review.member, end, review)
    reached(LibraryRenewal.Result.UNCONFIRMED)
    if (session.homes.isNotEmpty() && !session.syncNow()) return say(LibraryFlowNotice.NotSyncing)
    session.notices.waiting.lastOrNull { review.member in it.widens }?.let {
        reached(LibraryRenewal.Result.WAITING)
        return say(LibraryFlowNotice.AccessWaiting(review.name, it.dueMs))
    }
    val now = session.worker.renewalReview(review.member)
    // The library's rules count in whole seconds.
    if (now == null || !now.sameGrant(review) || abs((now.expiresMs ?: DeviceLibraryFlow.NO_END_MS) - end) >= 1_000) throw SessionError.StaleRevision()
    reached(LibraryRenewal.Result.CONFIRMED)
}
