package com.luff.colophon.session

import com.luff.colophon.accountShownName
import kotlinx.coroutines.CancellationException

/**
 * A change an app or agent suggested, waiting for the person: who suggested it, which part of the library, what kind of
 * change, and a short line of what it says when the change carries text. Its answer is bound to exactly what this shows:
 * it is read again and compared before anything is signed.
 */
data class LibrarySuggestion(
    val id: String,
    val namespace: String,
    /** The suggester's name; a chat app behind it is named as what it calls itself. */
    val from: String,
    val kind: String,
    val line: String?,
    /** The app's own details, suggested beside its place as the default: one answer signs both. */
    @get:JvmSynthetic internal val registrationId: String? = null,
    @get:JvmSynthetic internal val destination: LibraryApp? = null,
    /** The library and the versions this was read against. */
    @get:JvmSynthetic internal val reviewContext: String? = null,
    @get:JvmSynthetic internal val reviewedHeads: List<String> = listOf(),
    @get:JvmSynthetic internal val bookReviewed: Boolean = false,
) {
    /** Whether [line] says what a yes would do and its target is available. Declining is always possible. */
    val canAccept: Boolean get() = when {
        // Several records at once are shown by the app whose they are, not in one line here.
        kind == "colophon.suggest" -> false
        namespace == "reading.books" -> bookReviewed
        namespace == LIBRARY -> (kind == "app" || kind == "default") && destination != null
        // Without a line the person would say yes to something this doesn't show.
        else -> line != null
    }
}

/** What waits for the person. Not [complete]: this device couldn't check every suggestion, so an empty list says nothing. */
data class LibrarySuggestions(val rows: List<LibrarySuggestion>, val complete: Boolean)

/** What became of a person's answer to one suggestion. */
sealed class SuggestionAnswer {
    /** The library holds it. */
    data object Settled : SuggestionAnswer()
    /** Another device had answered the other way, and that stands. */
    data class Differs(val accepted: Boolean) : SuggestionAnswer()
    /** An app's details and its place as the default were answered in opposite ways. */
    data class Split(val detailsAccepted: Boolean) : SuggestionAnswer()
    /** Saved on this device. The library's decision couldn't be confirmed yet. */
    data object Unconfirmed : SuggestionAnswer()
    /** Nothing was signed. With no [notice], it can't be accepted here, is gone, or is no longer what the person was shown: read the suggestions again. */
    data class NotAnswered(val notice: LibraryFlowNotice?) : SuggestionAnswer()
}

/** The part of [DeviceLibraryFlow] that shows what apps and agents suggested and signs the person's answers. */
internal class DeviceLibrarySuggestions(private val app: () -> DeviceApp, private val session: () -> ColophonSession?) {
    suspend fun read(): LibrarySuggestions {
        val none = LibrarySuggestions(listOf(), complete = false)
        val session = session()?.takeIf { it.hasUsableContent } ?: return none
        val context = session.context
        fun isOpen() = this.session() === session && session.context == context && session.hasUsableContent
        val found = ArrayList<LibrarySuggestion>()
        var complete = true
        // `library` holds which app is the default for each kind: an app from another maker suggests itself there.
        for (namespace in (app().namespaces + LIBRARY).distinct() - DeviceRecordsTerms.DEVICE_NAMESPACE) {
            if (!isOpen()) return none
            try { found += review(session.suggestions(namespace), session) }
            catch (e: CancellationException) { throw e } catch (_: Exception) { complete = false }
        }
        if (complete) complete = session.worker.suggestionReadComplete()
        return if (isOpen()) LibrarySuggestions(found, complete) else none
    }

    /** Signs the person's answer, if the suggestion still waits and is what they were shown. */
    suspend fun sign(shown: LibrarySuggestion, accept: Boolean, session: ColophonSession): Boolean {
        if (accept && !shown.canAccept) return false
        repeat(SIGN_TRIES) {
            val observed = session.observedRevision
            try {
                val waiting = session.suggestions(shown.namespace)
                if (shown !in review(waiting, session) || this.session() !== session) return false
                session.resolve(waiting.filter { it.id == shown.id || it.id == shown.registrationId }, accept, observed)
                return true
            } catch (e: SessionError.StaleRevision) {
                // The library moved while it was read: read it again, and sign only what still reads the same.
                if (it == SIGN_TRIES - 1) throw e
                session.refresh()
            }
        }
        return false
    }

    /**
     * Syncs once and reads what the library holds for each signed answer: another writer's earlier decision can win, even
     * though this device's own choice was saved. Null when another library is open by then.
     */
    suspend fun confirmed(signed: List<LibrarySuggestion>, accept: Boolean, session: ColophonSession, context: String): Map<String, SuggestionAnswer>? {
        fun isOpen() = this.session() === session && session.context == context
        if (!isOpen()) return null
        val hosted = session.homesConfigured
        val synced = if (hosted) session.syncNow() else true
        val answers = HashMap<String, SuggestionAnswer>()
        for (one in signed) {
            if (!isOpen()) return null
            val before = session.state.value.namespaceRevisions
            val outcome = try { session.worker.suggestionOutcome(one.namespace, one.id, one.registrationId, accept) }
                catch (e: CancellationException) { throw e } catch (_: Exception) { SuggestionOutcome.Unknown }
            if (!isOpen()) return null
            val after = session.state.value
            // A refresh can run while this reads. Only this part of the library and who may write it affect the decision.
            val unchanged = listOf(one.namespace, "colophon.authority").all { before[it] == after.namespaceRevisions[it] }
            if (!unchanged || !session.hasUsableContent || (session.phase != SessionPhase.Ready && session.phase != SessionPhase.Refreshing)) {
                answers[one.id] = SuggestionAnswer.Unconfirmed
                continue
            }
            // A sync started since only reads more: what the last one found stands until it ends.
            val confirmed = !hosted || (synced && (after.syncState == HomeSyncState.Idle || after.syncState == HomeSyncState.Syncing) &&
                after.homeIssues.isEmpty() && after.homeFaults.isEmpty())
            answers[one.id] = when {
                outcome == SuggestionOutcome.Differs && (confirmed || one.registrationId == null) -> SuggestionAnswer.Differs(accepted = !accept)
                outcome is SuggestionOutcome.Split && confirmed -> SuggestionAnswer.Split(outcome.detailsAccepted)
                outcome == SuggestionOutcome.Matches && confirmed -> SuggestionAnswer.Settled
                else -> SuggestionAnswer.Unconfirmed
            }
        }
        return answers
    }

    /** One row for each suggestion, or one for both when an app suggests its details and itself as the default. */
    private suspend fun review(asSigned: List<Suggestion>, session: ColophonSession): List<LibrarySuggestion> {
        val waiting = asSigned.map { it.alone }
        if (waiting.isEmpty()) return listOf()
        val names = session.state.value.members.associate { it.id to accountShownName(it.label) }
        val groups = waiting.filter { it.namespace == LIBRARY && it.chatApp == null }.groupBy { it.proposer }
        val paired = HashSet<String>()
        val rows = waiting.map { item ->
            val suggester = names[item.proposer]?.takeIf { it.isNotEmpty() } ?: LibraryFlowWords.Suggestions.UNKNOWN_SUGGESTER
            val row = LibrarySuggestion(item.id, item.namespace, item.chatApp?.let { LibraryFlowWords.Suggestions.chatApp(accountShownName(it.callsItself), suggester) } ?: suggester,
                item.kind, line(item.payloadJson), reviewContext = session.context)
            when {
                item.namespace == "reading.books" -> BookReview(item, session).review(row)
                item.namespace == LIBRARY && item.kind == "app" -> app(item, row, session)
                item.namespace == LIBRARY && item.kind == "default" -> default(item, row, groups[item.proposer].orEmpty(), session)?.also { shown ->
                    shown.registrationId?.let(paired::add)
                } ?: row
                else -> row
            }
        }
        return rows.filter { it.id !in paired }
    }

    /** What [payload] says an app is; null unless it is whole. */
    private fun offered(payload: String): LibraryApp? = Json.obj(payload)?.let {
        LibraryApp(it.string("id") ?: return null, it.string("name") ?: return null, it.string("publisher") ?: return null, it.string("link") ?: return null)
    }?.takeIf { shownText(it.name) != null && it.link.isNotEmpty() }

    /** An app as the library's words name it. */
    private fun named(app: LibraryApp) = "${accountShownName(app.name)} by ${accountShownName(app.publisher)}"

    private suspend fun app(item: Suggestion, row: LibrarySuggestion, session: ColophonSession): LibrarySuggestion {
        val unavailable = row.copy(line = "The suggested app is unavailable.")
        val app = offered(item.payloadJson)?.takeIf { it.id == item.proposer } ?: return unavailable
        // A failed lookup can't be treated as an app the library doesn't have.
        val existing = try { session.libraryApp(app.id) } catch (e: CancellationException) { throw e } catch (_: Exception) { return unavailable }
        return row.copy(destination = existing ?: app, line = when {
            existing == null || existing == app -> "Use ${named(app)} to open items"
            // The same app with a new way in: say it changed, never show the link itself.
            existing.name == app.name && existing.publisher == app.publisher -> "${named(app)} changed how it opens items"
            else -> "Open items with ${named(app)} instead of ${named(existing)}"
        })
    }

    /** Null when the payload doesn't name a part and an app. */
    private suspend fun default(item: Suggestion, row: LibrarySuggestion, group: List<Suggestion>, session: ColophonSession): LibrarySuggestion? {
        val target = Json.obj(item.payloadJson) ?: return null
        val part = accountShownName(LibraryFlowWords.part(target.string("id") ?: return null))
        val id = target.string("app") ?: return null
        val unavailable = row.copy(line = "The suggested app for $part is unavailable.")
        val existing = try { session.libraryApp(id) } catch (e: CancellationException) { throw e } catch (_: Exception) { return unavailable }
        // Changed details of an app the library has are a decision of their own.
        val registration = if (id == item.proposer && item.chatApp == null && group.size == 2) group.firstOrNull { it.kind == "app" } else null
        val app = registration?.let { offered(it.payloadJson) }?.takeIf { it.id == id && (existing == null || existing == it) }
        if (app != null) return row.copy(registrationId = registration.id, destination = app, line = "Add this app and open $part with ${named(app)}")
        if (existing == null || shownText(existing.name) == null || existing.link.isEmpty()) return unavailable
        return row.copy(destination = existing, line = "Open $part with ${named(existing)}")
    }

    companion object {
        private const val SIGN_TRIES = 3

        /** The first text a payload carries under a common name, as one short line of plain text. */
        fun line(payload: String): String? {
            val fields = Json.obj(payload) ?: return null
            for (key in listOf("title", "text", "note", "body", "name", "quote")) {
                return shownText(fields.string(key) ?: continue) ?: continue
            }
            return null
        }

        /** [text] by the library's rule for a name someone else chose; null when it shows nothing. */
        private fun shownText(text: String): String? = accountShownName(text).takeIf { it != NOTHING_SHOWN }
        private val NOTHING_SHOWN = accountShownName("")
    }
}
