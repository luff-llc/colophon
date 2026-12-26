package com.luff.colophon.session

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.coroutines.cancellation.CancellationException

// Using a library the person already has: which ways there are, in order, and what is said when one doesn't end there. A
// library this app has already stays open until the other one let it in, and stays on the device after that
// (`LibraryJourneyFlow`), so a join that fails or is given up changes nothing.

/** The ways to a library the person already has, first-party first; each only where it can work now. */
val DeviceLibraryFlow.waysIn: List<LibraryWayIn>
    get() = LibraryWayIn.entries.filter { it != LibraryWayIn.FIND_MY_LIBRARY || settings.findHosted != null }

/** Whether this app can use another library now: from the first choice, or beside the only one it has. */
val DeviceLibraryFlow.canUseAnotherLibrary: Boolean
    get() = when (state.value) {
        is LibraryFlowState.FirstOpen, is LibraryFlowState.AppsNotAnswering -> true
        is LibraryFlowState.Open, is LibraryFlowState.FoundRecords -> !holdsTwoLibraries
        else -> false
    }

/**
 * What the library here holds, to say before any way to another one ([LibraryFlowWords.confirmUseAnother]); null when that
 * is nothing. The other LUFF apps on this device keep their own records and their library: none of them closes it.
 */
suspend fun DeviceLibraryFlow.contentsBeforeAnother(): LibraryContents? {
    if (state.value !is LibraryFlowState.Open && state.value !is LibraryFlowState.FoundRecords) return null
    val entries = withContext(Dispatchers.IO) { app.medium.listing() }
    // `ops/<author>/<namespace>/<clock>-<id>.json` and `state/<author>/<namespace>/<slot>.json`.
    val parts = entries.map { it.path.split('/') }.filter { it.size == 4 && (it[0] == "ops" || it[0] == "state") }
        .map { it[2] }.filter { it != DeviceRecordsTerms.DEVICE_NAMESPACE }.groupingBy { it }.eachCount()
    return if (parts.isEmpty()) null else LibraryContents(parts)
}

/** The library the person's passkey names, and the passkey they picked; null when it is no library's. One prompt. */
internal suspend fun DeviceLibraryFlow.libraryOfPasskey(): Pair<LibraryAddress, PasskeyAuthenticator>? {
    val authenticator = passkeys.authenticator()
    val found = DiscoveredPasskey.ask(authenticator)
    val library = found.second.userHandle?.toString(Charsets.UTF_8)?.takeIf { id -> id.length == 64 && id.all { it in '0'..'9' || it in 'a'..'f' } }
        ?: return null
    val home = try { settings.locate?.invoke(library) } catch (e: CancellationException) { throw e } catch (_: Exception) { null }
    // A wrong or old answer only fails to open: what it serves is checked with the passkey.
    return LibraryAddress(library, home ?: settings.homeFor(library)) to DiscoveredPasskey(authenticator, found)
}

/** Runs one step of joining a library beside the one here. Whatever it met, that one is as it was: the notice says why. */
internal suspend fun DeviceLibraryFlow.beside(join: suspend () -> Unit) {
    if (state.value !is LibraryFlowState.Open) return join()
    try { join() } catch (e: CancellationException) { throw e } catch (e: Exception) {
        if (generateSequence<Throwable>(e) { it.cause }.any { passkeys.isCancellation(it) || passkeys.isMissing(it) }) throw e
        say(LibraryFlowNotice.JoinFailed(joinProblem(e)))
    }
}

internal fun joinProblem(error: Exception): JoinProblem {
    val chain = generateSequence<Throwable>(error) { it.cause }.toList()
    return when {
        chain.any { it is HomeTransportException.Offline } -> JoinProblem.OFFLINE
        chain.any { it is JoinError.Refused && (it.status == 429 || it.status == 503) } -> JoinProblem.HOME_BUSY
        chain.any { it is JoinError.Refused || it is HomeTransportException || it is SessionError.InsecureHome ||
            it is JoinError.Rejected && it.code == "unavailable" } -> JoinProblem.HOME_UNREACHABLE
        else -> JoinProblem.OTHER
    }
}
