package com.luff.colophon.session

import com.luff.colophon.CameSecond
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

/**
 * Every sentence the shared library screens show on Android, for one app on one device: the twin of Swift's
 * `LibraryFlowWords`. Words used: library, key, passkey, security key, device, home, access. [items] is what the app
 * keeps, mid-sentence ("podcasts"); [device] is the device's kind ("phone"). Dates are in the person's locale.
 */
class LibraryFlowWords(
    val appName: String,
    val items: String,
    val device: String = "phone",
    private val locale: Locale = Locale.getDefault(),
    private val zone: ZoneId = ZoneId.systemDefault(),
) {
    private val thisDevice get() = "this $device"
    private val capitalThisDevice get() = "This $device"
    class Screen(val title: String, val lines: List<String>)

    /** A moment: "12 Dec 2026, 09:00". */
    fun moment(ms: Long): String = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT).withLocale(locale)
        .withZone(zone).format(Instant.ofEpochMilli(ms))

    /** A day: "today", "yesterday", "tomorrow" or "12 Dec 2026". */
    fun day(ms: Long, nowMs: Long = System.currentTimeMillis()): String {
        val date = Instant.ofEpochMilli(ms).atZone(zone).toLocalDate()
        val today = Instant.ofEpochMilli(nowMs).atZone(zone).toLocalDate()
        return when (date) {
            today -> "today"
            today.minusDays(1) -> "yesterday"
            today.plusDays(1) -> "tomorrow"
            else -> DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(locale).format(date)
        }
    }

    /** "on 12 Dec 2026" or "today"/"yesterday"/"tomorrow", mid-sentence. */
    internal fun onDay(ms: Long, nowMs: Long): String = day(ms, nowMs).let { if (it in setOf("today", "yesterday", "tomorrow")) it else "on $it" }

    /** The next try, mid-sentence: "at 09:14" today, else its day. */
    internal fun soon(ms: Long, nowMs: Long): String = if (day(ms, nowMs) != "today") onDay(ms, nowMs) else
        "at " + DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT).withLocale(locale).withZone(zone).format(Instant.ofEpochMilli(ms))

    /** "on 14 Dec 2026, 09:00", mid-sentence; "after the library’s waiting time" when not known. */
    private fun at(ms: Long?): String = ms?.let { "on ${moment(it)}" } ?: "after the library’s waiting time"

    private fun names(apps: List<String>, joiner: String = "or"): String = when (apps.size) {
        0 -> "another LUFF app"
        1 -> apps[0]
        else -> apps.dropLast(1).joinToString(", ") + " $joiner " + apps.last()
    }
    private fun count(n: Int): String = if (n == 1) "1 change" else "$n changes"
    private fun String.capitalized(): String = replaceFirstChar { it.uppercase() }
    /** What may only be read: [reads] less what may be changed or suggested. */
    private fun readOnly(reads: List<String>, changes: List<String>, suggests: List<String>): List<String> =
        reads - changes.toSet() - suggests.toSet()

    /**
     * The screen for a state; null for [LibraryFlowState.Open] and [LibraryFlowState.Starting]. [reason]: `flow.reason`, for
     * a library that can't open: an update, a full phone, a home that no longer has it. [cannotOpenWays] has its buttons.
     */
    fun screen(state: LibraryFlowState, nowMs: Long = System.currentTimeMillis(), reason: LibraryReason? = null): Screen? = when (state) {
        LibraryFlowState.Starting, is LibraryFlowState.Open -> null
        LibraryFlowState.FirstOpen -> Screen("Your library", listOf(
            "Already have a library on another device? Use it here with your passkey, or ask that device to let $thisDevice in.",
            "New to LUFF? Start a library on $thisDevice. Nothing is sent anywhere until you add a passkey."))
        is LibraryFlowState.FoundRecords -> Screen("Your records are on $thisDevice", listOf(
            "Enter the address of the library these records came from, then use its passkey to open it here."))
        is LibraryFlowState.NeedsPasskey -> Screen("Your library is on $thisDevice",
            if (state.note.passkey == null && state.note.home == null) listOf(
                "${names(state.apps).capitalized()} has your library but no passkey yet. Open ${names(state.apps)}, add a passkey in Library, then come back here.")
            else listOf("${names(state.apps).capitalized()} already uses your library on $thisDevice. Use your passkey once to open it in $appName."))
        is LibraryFlowState.Waiting -> if (state.declinedAtMs != null) Screen("Not let in ${onDay(state.declinedAtMs, nowMs)}", listOf(
            "Your library’s home says that a device with your library didn’t let $thisDevice in. If that was a mistake, ask again and allow the new request there. Or start over on $thisDevice."))
        else if (state.hasEnded(nowMs)) Screen("Your other device didn’t let $thisDevice in", listOf(
            "The request ended ${onDay(state.endsMs, nowMs)} before a device that has your library allowed it. Ask again for a new code, or stop asking."))
        else if (state.wasLetIn && state.comparesCheck) Screen(Check.title, listOfNotNull(state.check,
            "A library answered and says it let $thisDevice in. It opens here once you say that your other device shows the same.",
            "If your other device shows anything else, or shows nothing like this, choose ${Check.differ}."))
        else Screen("Let $thisDevice in", listOfNotNull(state.answeredBy?.let { "“$it” answered $thisDevice’s code." }) + listOf(
            if (state.atHome) "On a device that has your library, open a LUFF app and choose Let a Device In in Library: $thisDevice is listed there. Or scan this code."
            else "On a device that has your library, open a LUFF app, choose Let a Device In in Library, and scan this code.",
            "On a computer that has your library’s key, run colophon approve with the request.",
            "Asked on ${moment(state.askedAtMs)}. The request can be allowed until ${moment(state.endsMs)}.") +
            listOfNotNull(state.check?.let { if (state.comparesCheck) "Your other device should show $it before it lets $thisDevice in. Choose ${Check.match} here when it does, and ${Check.differ} when it shows anything else."
                else "$capitalThisDevice is $it. If your other device shows anything else, don’t allow it there." },
                waitingOffline.takeIf { state.cannotReachHome }, waitingChecked(state.checkedAtMs, nowMs)))
        is LibraryFlowState.ChooseLibrary -> Screen("Choose your library", listOf(
            "The LUFF apps on $thisDevice use different libraries. Choose the one $appName opens.") +
            state.choices.map { choice(it) })
        is LibraryFlowState.AppsNotAnswering -> Screen("Finding your library", listOf(
            "${names(state.apps).capitalized()} may already have your library, but didn’t answer. Open ${names(state.apps)} once, then try again.",
            "A new library here would stay separate from it."))
        is LibraryFlowState.Removed -> if (state.ownAccessEnded != null) ownAccessEnded(state.ownAccessEnded, nowMs).let { Screen(it.title, listOf(it.line)) }
        else Screen(
            "$capitalThisDevice was removed from your library" + (state.sinceMs?.let { " ${onDay(it, nowMs)}" } ?: ""),
            listOfNotNull(
                "What is already here stays on $thisDevice.",
                "You can ask a device that has your library to let $thisDevice back in, or leave and start again.",
                state.unsentItems?.takeIf { it > 0 }?.let { "${count(it).capitalized()} here never reached your library’s home. They stay on $thisDevice, and your library doesn’t get them." }))
        is LibraryFlowState.TestLibraryEnded -> Screen(
            state.endedMs?.let { "This test library ended ${onDay(it, nowMs)}" } ?: "This test library has ended",
            listOf("What is on $thisDevice stays here, but it no longer syncs. Leave it to start a new library; nothing else is deleted."))
        LibraryFlowState.Unreachable -> if (reason?.code == "homeBusy") reason(reason, nowMs).let { Screen(it.title, listOf(it.line)) } else Screen("Can’t reach your library yet", listOf("Check that $thisDevice is online. Nothing here is lost."))
        is LibraryFlowState.OtherLibrary -> Screen("$appName has $items from another library", listOf(
            "$capitalThisDevice now has your other library too. Your $items are still here, in the library $appName made.",
            "Bring them into your other library, keep the two separate, or decide later. Nothing changes until you choose."))
        LibraryFlowState.Unavailable -> reason?.takeIf { !it.info.bug }?.let { r -> reason(r, nowMs).let { Screen(it.title, listOf(it.line)) } }
            ?: Screen("Couldn’t open your library", listOf("Nothing here is lost. Try again."))
    }

    /** What a person can do on the screen of a library that can't open, in order. Leaving is never offered where waiting or an update helps. */
    enum class WayOn { UPDATE, FRESH_COPY, LEAVE, TRY_AGAIN }
    fun cannotOpenWays(state: LibraryFlowState, reason: LibraryReason?): List<WayOn> = when (state) {
        LibraryFlowState.Unreachable -> listOf(WayOn.TRY_AGAIN)
        is LibraryFlowState.TestLibraryEnded -> listOf(WayOn.LEAVE)
        LibraryFlowState.Unavailable -> when {
            reason?.info?.wayOn == "update" -> listOf(WayOn.UPDATE, WayOn.TRY_AGAIN)
            reason?.info?.wayOn == "getFreshCopy" -> listOf(WayOn.FRESH_COPY, WayOn.TRY_AGAIN)
            reason?.info?.wayOn == "leaveLibrary" || reason?.info?.bug == true -> listOf(WayOn.LEAVE, WayOn.TRY_AGAIN)
            else -> listOf(WayOn.TRY_AGAIN)
        }
        else -> listOf()
    }

    /** Before `flow.getFreshCopy()`, from [WayOn.FRESH_COPY]. */
    val confirmFreshCopy: Screen get() = Screen("Get a fresh copy of your library?", listOf(
        "Changes made on $thisDevice that weren’t sent yet stay in the damaged copy and won’t reach your other devices. The damaged copy is kept on $thisDevice, not deleted."))

    /** Before `flow.leave()`, from [WayOn.LEAVE], when the reason is `copyDamaged`. */
    val confirmLeaveDamaged: Screen get() = Screen("Leave this library on $thisDevice?", listOf(
        "The damaged copy is kept on $thisDevice, not deleted, but $appName can’t open it again. If another device has your library, use that device to come back to it."))

    /** Where the journey stands, for its screen and its row in Library. */
    fun journey(journey: LibraryJourney, nowMs: Long = System.currentTimeMillis()): Screen {
        val kept = journey.keptName
        return when (val step = journey.step) {
            LibraryJourney.Step.Found -> Screen("$appName has $items from another library", listOf("Bring them into $kept, keep the two separate, or decide later."))
            LibraryJourney.Step.NotNow -> Screen("Your $items are not in $kept yet", listOf("$appName keeps using ${journey.earlierName}. Bring them in whenever you like."))
            LibraryJourney.Step.Separate -> Screen("Two separate libraries", listOf("$appName uses ${journey.name(journey.working)}. The other stays on $thisDevice."))
            is LibraryJourney.Step.Approval -> step.approval.let { a ->
                val names = (a.route as? LibraryApproval.Route.AnotherDevice)?.names.orEmpty().ifEmpty { listOf("a device that has its key") }
                when {
                    a.expired -> Screen("The request ran out", listOf("Ask again to bring your $items into $kept."))
                    a.finishing -> Screen("Almost there", listOf("${names(names).capitalized()} still has to finish letting $thisDevice in."))
                    a.route is LibraryApproval.Route.AnotherDevice -> Screen("Allow it on ${names(names)}", listOfNotNull(
                        "$kept needs its key to let $thisDevice add your $items.", a.command?.let { "Run this there: $it" },
                        "$appName keeps using ${journey.earlierName} until then."))
                    else -> Screen("Allow $thisDevice to add your $items", listOf(
                        if (a.atOnce) "It takes effect at once." else "It takes effect after $kept’s waiting time. $appName keeps using ${journey.earlierName} until then."))
                }
            }
            is LibraryJourney.Step.Waiting -> Screen("Your $items come in ${onDay(step.wait.dueMs, nowMs)}", listOf(
                "$kept waits before it takes them, so its other devices can stop it. $appName keeps using ${journey.earlierName} until then.") +
                if (step.wait.finishOn.isEmpty()) listOf() else listOf("After that, run the same command again on ${names(step.wait.finishOn)}."))
            LibraryJourney.Step.Bringing -> Screen("Bringing your $items into $kept", listOf("Nothing is lost if this stops: it goes on the next time $appName opens."))
            LibraryJourney.Step.BroughtIn -> Screen("Your $items are in $kept", listOf(
                if (journey.returnPending) "Taking them out again hasn’t finished. Choose Take Them Out Again to finish it."
                else if (journey.closePending) "${journey.earlierName} is closed on $thisDevice, but its home doesn’t have that yet. Try again."
                else "$appName uses $kept now. You can take them out again, or close ${journey.earlierName}."))
        }
    }

    fun journeyFailure(failure: LibraryJourneyFailure): String = when (failure) {
        LibraryJourneyFailure.KEPT_UNREACHABLE -> "Your other library’s home isn’t answering. Your $items are safe on $thisDevice. Try again in a moment."
        LibraryJourneyFailure.EARLIER_UNREADABLE -> "$appName couldn’t open the library it used before. Its records are still on $thisDevice."
        LibraryJourneyFailure.EARLIER_UNREACHABLE -> "The home of the library $appName used before isn’t answering. It still works on $thisDevice. Try again in a moment."
        LibraryJourneyFailure.CHANGED -> "Something changed since you looked. Check what would come in, then choose again."
        LibraryJourneyFailure.KEY_ELSEWHERE -> "This needs a key that isn’t on $thisDevice. Use the device that has it."
        LibraryJourneyFailure.COULD_NOT_FINISH -> "That didn’t finish. Nothing here is lost. Try again."
    }

    /** Use a Library You Already Have: a way in's heading and the line under it, in the order `flow.waysIn` lists them. */
    fun wayIn(way: LibraryWayIn): Screen = when (way) {
        LibraryWayIn.PASSKEY -> Screen("With a Passkey", listOf("Use your library’s passkey."))
        LibraryWayIn.FIND_MY_LIBRARY -> Screen("From Your Purchase", listOf(
            "Your purchase in this app finds the library it pays for. A device that has your library then lets this one in."))
        LibraryWayIn.ANOTHER_DEVICE -> Screen(AnotherDevice.title, listOf("A device that has your library lets this one in."))
        LibraryWayIn.ADDRESS -> Screen("By Its Address", listOf(
            "Paste the library’s address. You can copy it from the library page on a device that has it, or with the colophon command."))
    }

    /** Asked before any way to another library, when the one here holds something ([contentsBeforeAnother]). */
    fun confirmUseAnother(contents: LibraryContents): Screen = Screen("Use another library on $thisDevice?", listOf(
        "The library here holds ${names(contents.parts.entries.sortedByDescending { it.value }.map { part(it.key) }, "and")} " +
            "(${if (contents.total == 1) "1 saved change" else "${contents.total} saved changes"}). They stay on $thisDevice. $appName asks before it brings them into the other library.",
        "Other LUFF apps on $thisDevice keep using this library."))

    /** One library to choose, named by the apps in it ("The library Taupe and Sepia use"). */
    fun choice(choice: LibraryChoice): String =
        "The library ${names(choice.apps, "and")} ${if (choice.apps.size == 1) "uses" else "use"}"

    /** The buttons, by action, in order (the flow call each one makes is named in brackets). */
    object Controls {
        const val startNew = "Start a New Library"             // startNewLibrary()
        const val startNewAnyway = "Start a Separate Library"  // startNewLibrary(evenIfAppsSilent = true)
        const val usePasskey = "Use Passkey"                   // signInWithPasskey(address) / letIn()
        const val askAnother = "Ask Another Device"            // askAnotherDevice(address)
        const val addressLabel = "Library address"
        const val addressHint = "On a device that has your library, open Library and copy its address."
        const val copyRequest = "Copy Request"
        const val checkAgain = "Check Now"                     // checkAgain()
        const val startOver = "Start Over"                     // stopAsking()
        const val askAgain = "Ask to Be Let Back In"           // askToBeLetInAgain()
        const val leave = "Leave Library"                      // leave()
        const val freshCopy = "Get a Fresh Copy"               // after confirmFreshCopy: getFreshCopy()
        const val tryAgain = "Try Again"                       // start()
        const val dismiss = "Dismiss"                          // dismissNotice()
        const val findLibrary = "Find My Library"              // findHostedLibrary()
        const val useAnother = "Continue"                      // after confirmUseAnother: the way in the person chose
        const val useExisting = "Use a Library You Have"       // useExistingLibrary(address) / askForExistingLibrary(address)
        const val bringIn = "Bring Them In"                    // reviewBringIn(), then bringIn()
        const val notNow = "Not Now"                           // continueWithoutCombining()
        const val keepSeparate = "Keep Them Separate"          // keepSeparate(side)
        const val stopHere = "Stop on This Device"             // continueWithoutCombining()
        const val takeOut = "Take Them Out Again"              // reviewTakeOut(), then takeOutAgain()
        const val closeEarlier = "Close the Earlier Library"   // reviewBringIn(), then closeEarlier()
    }

    /** The waiting screen's buttons. */
    object Waiting {
        const val stopAsking = "Stop Asking"                   // stopAsking()
        const val askAgain = "Ask Again"                       // askAgain(), once the request ended or was declined
        const val startOver = "Start Over"                     // stopAsking(), once it was declined
    }

    /** Beside the list of [ColophonSession.unsentChanges]. */
    object Unsent {
        const val keepOut = "Keep Out"                         // after confirmKeepOut: ColophonSession.keepOut(changes)
        const val show = "Show"                                // beside keptOut: lists UnsentChanges.keptOut
        const val stopTelling = "Don’t Tell Me Again"          // ColophonSession.stopTelling(shown)
    }

    /** From Another Device, by a short code. */
    object AnotherDevice {
        const val title = "From Another Device"                // askAnotherDevice()
        const val codeLabel = "Code"
        const val stop = "Cancel"                              // stopAskingAnotherDevice()
        const val newCode = "Show a New Code"                  // askAnotherDevice()
        const val ended = "This code ended before a device typed it."
    }

    /** Under the short code: what to do with it on the other device, and when it ends. */
    fun anotherDevice(code: AnotherDeviceCode): List<String> = if (code.hasEnded) listOf("${AnotherDevice.ended} Show a new one, or cancel.")
        else listOfNotNull(
            "On a device that has your library, open $appName, choose Let a Device In in Library, and type this code.",
            "The code ends ${moment(code.endsMs)}.",
            waitingOffline.takeIf { code.cannotReachHome })

    /** A short code spelled out for a screen reader, one character at a time. */
    fun spokenCode(code: String): String = code.filter { it != '-' }.toList().joinToString(" ")

    /** The person compares what both devices show: on the device that lets the other in, and on the one that joins by a short code. */
    object Check {
        const val title = "Do both devices show this?"
        const val match = "They Match"                         // joiningCheckMatches(shown), or confirmCheck(asking)
        const val differ = "They Don’t Match"                  // joiningCheckDiffers(shown), or checksDiffer(asking)
    }

    /** Let a Device In: the devices waiting at the home, and a short code. */
    object LetIn {
        const val waitingTitle = "Asking to join"
        const val listFailed = "The devices asking can’t be read now. More may be waiting."   // joinRequestList FAILED
        const val allow = "Allow"                              // read(request), compare the check, then allow()
        const val refuse = "Don’t Allow"                       // dontAllow(request)
        const val cannotAnswer = "Only a device that can change your library’s keys can let a device in. You can see who is asking here."
        const val enterCode = "Enter a Code"
        const val codePrompt = "K7Q4-MP2X"
        const val codeLine = "If the other device shows a short code, type it here."
        const val codeButton = "Continue"                      // letInByShortCode(code), compare the check, then allow()
        const val scanOrPaste = "Scan or Paste a Code"
        const val show = "Show"                                // the Library page's notice opens Let a Device In
    }

    /** A row in Let a Device In: who asks, what for, when it asked and when the request ends. */
    fun joinRequest(r: LibraryJoinRequest): Screen {
        val reads = readOnly(r.reads, r.changes, r.suggests)
        val asks = listOfNotNull(
            reads.takeIf { it.isNotEmpty() }?.let { "Asks to read ${it.joinToString(", ")}." },
            r.changes.takeIf { it.isNotEmpty() }?.let { "Asks to change ${it.joinToString(", ")}." },
            r.suggests.takeIf { it.isNotEmpty() }?.let { "Asks to suggest changes to ${it.joinToString(", ")}; you approve them." }) +
            r.services.map { "Asks to sign for ${service(it)}." } + listOfNotNull("Asks for more than can be given here.".takeIf { r.asksForMore })
        return Screen("“${r.name}”", asks.ifEmpty { listOf("It asks for nothing in your library.") } +
            "Asked ${moment(r.askedMs)}. The request ends ${moment(r.endsMs)}.")
    }

    /** The Library page's notice while devices wait. */
    fun joinRequestsNotice(requests: List<LibraryJoinRequest>): String = requests.singleOrNull()
        ?.let { "“${it.name}” is asking to join your library." } ?: "${requests.size} devices are asking to join your library."

    /** While Let a Device In waits for the device that showed a code to send its request. */
    fun awaitingCode(from: String): String = "Waiting for “$from” to send its request…"

    private fun service(s: ServiceTerms) = "${s.audience} (${if (s.purposes == listOf("*")) "all purposes" else s.purposes.joinToString(", ")})"

    /** For an app that warns of keys made earlier that are kept in software (Android: `KeystoreKeys.inSecureHardware` is false). */
    val keysInSoftware: String get() = "$capitalThisDevice keeps your library’s keys in software, where they are less protected than in secure hardware. Everything works. To be safer, use your library on another device and remove this one there."

    /** The waiting line while the library's home can't be reached. */
    val waitingOffline: String get() = "Not online. $capitalThisDevice keeps asking when it’s back."

    /** Under the code: when the home last answered whether this device was let in. */
    fun waitingChecked(atMs: Long?, nowMs: Long = System.currentTimeMillis()): String? =
        atMs?.let { if (nowMs - it < 60_000) "Checked just now" else "Checked ${soon(it, nowMs)}" }

    /** The Library row: where the library is kept, or what stops it syncing. */
    fun rowStatus(status: LibrarySyncStatus, home: LibraryHome?): String = when (status) {
        is LibrarySyncStatus.Refused -> when (status.refusal) {
            LibraryRefusal.HOME_FULL -> "Home full"
            LibraryRefusal.ACCESS_ENDED -> "Read-only at your home"
            else -> "Not syncing"
        }
        LibrarySyncStatus.NotYet -> "Not synced yet"
        LibrarySyncStatus.DeviceOnly, is LibrarySyncStatus.Synced -> if (home == null) "On $thisDevice only" else "Kept at ${home.name}"
        else -> "Not syncing"
    }

    private fun refusalLine(refusal: LibraryRefusal) = when (refusal) {
        LibraryRefusal.HOME_FULL -> "Your home is full, so new changes stay on $thisDevice only. Remove some $items or add a bigger home."
        LibraryRefusal.NOT_PAID_FOR -> "Your library’s home isn’t paid for $items from $appName, so they stay on $thisDevice. Add access in $appName > Settings > Library."
        LibraryRefusal.ACCESS_ENDED -> "Your home’s access ended, so your library can be read there but not changed. Renew it to sync again; changes stay on $thisDevice until then."
        LibraryRefusal.OTHER -> "Your home didn’t accept $thisDevice’s latest changes. They stay on $thisDevice."
    }

    /** Under the Library page's header, and over the content when something is wrong: when it last synced and what to do. Null: nothing to say. */
    fun syncLine(status: LibrarySyncStatus, nowMs: Long = System.currentTimeMillis()): String? {
        fun since(ms: Long?) = ms?.let { "Not synced since ${if (day(it, nowMs) == "today") soon(it, nowMs).removePrefix("at ") else moment(it)}. " } ?: ""
        return when (status) {
            LibrarySyncStatus.DeviceOnly -> null
            is LibrarySyncStatus.Synced -> if (nowMs - status.atMs < 60_000) "Synced just now" else "Synced ${soon(status.atMs, nowMs)}"
            LibrarySyncStatus.NotYet -> "Not synced yet since you opened $appName. Changes stay on $thisDevice until it has."
            is LibrarySyncStatus.Unfinished -> since(status.lastSyncedMs) + "The last sync didn’t finish, so some changes may not have reached your home or $thisDevice yet. $appName tries again by itself."
            is LibrarySyncStatus.Offline -> since(status.lastSyncedMs) + "Changes stay on $thisDevice until your home answers; $appName tries again by itself."
            is LibrarySyncStatus.HomeBusy -> since(status.lastSyncedMs) + "Your home can’t take changes right now. They stay on $thisDevice; $appName tries again by itself."
            is LibrarySyncStatus.Refused -> since(status.lastSyncedMs) + refusalLine(status.refusal)
            is LibrarySyncStatus.NotAccepted -> since(status.lastSyncedMs) + "Your home stopped accepting changes from $thisDevice. They stay here. Open Settings > Library to check your keys and homes."
            is LibrarySyncStatus.UpdateNeeded -> since(status.lastSyncedMs) + "This version of $appName can’t read your library’s latest changes. Yours stay on $thisDevice until you update $appName."
        }
    }

    fun notice(kind: LibraryFlowNotice, nowMs: Long = System.currentTimeMillis()): String = when (kind) {
        LibraryFlowNotice.PasskeyCancelled -> "No passkey was used. Nothing changed."
        LibraryFlowNotice.PasskeyNotHere -> "No passkey for your library is on $thisDevice. Use the device where you made it, or ask another device instead."
        LibraryFlowNotice.NoSecureHardware -> "$capitalThisDevice has no secure hardware to keep your library’s keys in, so $appName can’t have a library here. Nothing was made. Use your library on another device."
        is LibraryFlowNotice.NoPasskeyYet -> if (kind.apps.isEmpty()) "Your library has no passkey yet. Add one in the app that made it, then try again."
            else "Open ${names(kind.apps)} and add a passkey to your library in Library. Then come back here."
        LibraryFlowNotice.NotAnAddress -> "That isn’t a whole library address. Copy the full line from Library on a device that has your library."
        LibraryFlowNotice.LeaveOneLibraryFirst -> "$appName has two libraries on $thisDevice. Leave one of them, and then ask to be let back in to the other."
        LibraryFlowNotice.NotLetInYet -> "Not let in yet. Allow the request on a device that has your library."
        LibraryFlowNotice.HomeNotAnswering -> "Your library’s home isn’t answering. Your library is safe on $thisDevice. Try again in a moment."
        is LibraryFlowNotice.HomeRefusedChanges -> refusalLine(kind.refusal) + " Nothing was changed."
        LibraryFlowNotice.HomeBusy -> "Your library’s home is busy. Try again in a moment."
        LibraryFlowNotice.NotSyncing -> "Done on $thisDevice. It reaches your other devices once your library’s home answers; $appName keeps trying."
        is LibraryFlowNotice.KeyWaiting -> if ((kind.untilMs ?: Long.MAX_VALUE) <= nowMs) "“${kind.name}” can become a key now. Open Library > Keys and choose ${Page.finishKey}."
            else "“${kind.name}” is being added. It becomes a key of your library ${at(kind.untilMs)}; come back then and choose Finish."
        LibraryFlowNotice.SuggestionUnconfirmed -> "Your choice was saved here. The library’s decision couldn’t be confirmed."
        is LibraryFlowNotice.SuggestionChanged -> "A suggestion you ${if (kind.accepted) "declined now shows as accepted" else "accepted now shows as declined"}."
        is LibraryFlowNotice.AppChoiceSplit -> if (kind.detailsAccepted) "The app’s details were accepted. The proposed change of default app was declined."
            else "The proposed change of default app was accepted. The app’s details were declined."
        LibraryFlowNotice.BecameKey -> "$capitalThisDevice is a key of your library now. It can let devices in and change your library’s keys."
        is LibraryFlowNotice.KeyFromDeviceNotYet -> "$capitalThisDevice can’t become a key from ${kind.device} yet. Nothing changed. ${kind.device.capitalized()} and your passkey can still change your library’s keys."
        is LibraryFlowNotice.BecameKeyAnd -> listOfNotNull(notice(LibraryFlowNotice.BecameKey, nowMs), kind.stillIn?.let { "“$it” still has access to your library." },
            notice(kind.other, nowMs)).joinToString(" ")
        is LibraryFlowNotice.WaitsForKeyChange -> "A change to your library’s keys is waiting" + (kind.untilMs?.let { " until ${moment(it)}" } ?: "") +
            ", and devices can be let in once it has taken effect. Nothing changed. Try again after that."
        LibraryFlowNotice.ReplacementUnfinished -> "Your new key was added, but the old one still opens your library. Choose ${Page.replaceKey} on the old one again to finish."
        LibraryFlowNotice.KeyPending -> "Another key is still being added. Finish it in Keys first, or stop its change in ${Page.waitingChanges}."
        is LibraryFlowNotice.KeyRemovalWaiting -> "“${kind.name}” stops being a key ${at(kind.untilMs)}. Until then a device with another key can stop the removal."
        is LibraryFlowNotice.RemovedDeviceKeyStays -> "“${kind.name}” was removed, but ${if (kind.wasChosen) "the key “${kind.key}”, which you chose to remove too," else "its key"} can still change your library. " + removeKey(kind.key, kind.isLastOwner)
        is LibraryFlowNotice.RemovedDeviceMayHoldKey -> mayHoldKey(kind.name, kind.key)
        is LibraryFlowNotice.RemovedDeviceKeyWaits -> "“${kind.name}” was removed, but ${kind.chosenKey?.let { "the key “$it”, which you chose to remove too," } ?: "its key"} can still change your library. It stops being a key ${at(kind.untilMs)}."
        is LibraryFlowNotice.KeyRemovalEnded -> "“${kind.name}” is still a key of your library. Another change took effect before its removal, or someone stopped it. To remove it, choose ${Page.removeKey} again."
        is LibraryFlowNotice.ChangeNeedsProposal -> "Your library’s own rules make this change wait. Propose it with colophon on a computer that has your library’s key; it takes effect ${at(kind.untilMs)}."
        is LibraryFlowNotice.ChangeWaiting -> kind.untilMs?.let { "This change takes effect on ${moment(it)}, after your library’s waiting time." }
            ?: "This change takes effect after your library’s waiting time."
        is LibraryFlowNotice.KeyRemovedWithMore -> "“${kind.name}” is being removed with other changes. Read them all in ${Page.waitingChanges}, then finish them there."
        is LibraryFlowNotice.ChangesLost -> changesLost(kind.second) { kind.names[it] ?: "A device" }.let { "${it.title}. ${it.lines.joinToString(" ")}" }
        LibraryFlowNotice.ChangeStaysWaiting -> "The change stays waiting. Finishing it now would take back what someone wrote while it waited, or put out someone let in since. To keep that, stop the change and make it again."
        LibraryFlowNotice.ChangeReadsDifferently -> "Your library changed since you read this, so nothing was done. Read the change again, then finish it."
        LibraryFlowNotice.WaitingChanged -> "What waits changed since you read it, so nothing was stopped. Read all of it again, then stop it."
        LibraryFlowNotice.ChangeNoLongerWaits -> "That change isn’t waiting any more: it took effect, or someone stopped it."
        LibraryFlowNotice.ChangeNotFinishedHere -> "$capitalThisDevice can’t finish this change, so it stays waiting. Finish it on another device that can change your library’s keys."
        is LibraryFlowNotice.AccessWaiting -> "The new access for ${kind.name} takes effect ${at(kind.untilMs)}."
        is LibraryFlowNotice.WaitsToBeLetIn -> (if (kind.again) "The wait to let $thisDevice in starts over: it was stopped, or another change to your library came first. "
            else "Your library’s own rules make a new device wait. ") + "Sign in with your passkey again ${kind.untilMs?.let { "after ${moment(it)}" } ?: "after the library’s waiting time"}, and $thisDevice opens your library."
        is LibraryFlowNotice.OpensWithAnotherDevice -> if (!kind.exists) "Your library let $thisDevice in, but it can’t open here yet: the library is opened only with your passkey, and a passkey can’t hand on its keys to a new device."
            else "Your library let $thisDevice in. It opens here once another device that can change your library has been online with the app open."
        LibraryFlowNotice.PasskeyNotForLibrary -> "That passkey isn’t a library passkey, so it can’t open a library. Library passkeys are named “LUFF library, made in …”. If your library has none, choose ${Controls.askAnother} instead."
        LibraryFlowNotice.PasskeyLibraryNotReached -> "Your passkey’s library couldn’t be reached. Check that $thisDevice is online and try again, or start a new library here. You can open your other library later from Library."
        LibraryFlowNotice.AlreadyThisLibrary -> "That passkey opens the library you’re using now."
        is LibraryFlowNotice.JoinFailed -> when (kind.problem) {
            JoinProblem.OFFLINE -> "Not online. Try again when $thisDevice is online."
            JoinProblem.HOME_UNREACHABLE -> "Couldn’t reach that library’s home. Check the address, or try again later."
            JoinProblem.HOME_BUSY -> "That library’s home is busy. Try again in a few minutes."
            JoinProblem.OTHER -> "Asking to join didn’t finish."
        } + " Your library on $thisDevice is as it was."
        LibraryFlowNotice.FreshCopyUnchecked -> "Your library is open from a fresh copy. The damage also reached what $thisDevice knew of your library before, so it couldn’t check that the copy is up to date. Look in Library that every device you removed is still removed."
        LibraryFlowNotice.JoinStopped -> "Stopped asking. Your library on $thisDevice is as it was."
        is LibraryFlowNotice.HostedLibraryNotFound -> when (kind.why) {
            HomeLookupFailure.NOT_FOUND -> "No library was found for that purchase. Try your library’s passkey. On a device that has your library, open Library and tap Copy Library Address, then paste it here."
            HomeLookupFailure.UNREACHABLE -> "Couldn’t reach LUFF to look for your library. Check that $thisDevice is online and try again."
            HomeLookupFailure.NO_PURCHASE -> "$appName found no purchase here that pays for a library. Try a passkey, or ask a device that has your library."
            HomeLookupFailure.CODE_USED -> "That setup code has already been used. Ask for a new one where you got it."
        }
        LibraryFlowNotice.OwnerChangesKeys -> "Passkeys are added from a device that can change your library’s keys, such as the one that made it."
        LibraryFlowNotice.AccessChanged -> "This access changed since you looked, or can’t be given like this. Nothing changed. Look at it again."
        is LibraryFlowNotice.LetInNotSent -> "${kind.name} was let in, but the change hasn’t reached your library’s home yet. It gets in once $thisDevice syncs."
        is LibraryFlowNotice.LetInWithLess -> "“${kind.name}” was let in, but not with everything it asked for." +
            if (kind.sent) "" else " It gets in once $thisDevice syncs."
        is LibraryFlowNotice.LetInWaits -> "“${kind.name}” isn’t in yet. Your library’s own rules make this change wait; it takes effect ${at(kind.untilMs)}. Until then you can stop it."
        LibraryFlowNotice.CannotLetIn -> "Only a device that can change your library’s keys lets another device in. Use the device where you made your library, or its passkey."
        is LibraryFlowNotice.CompareCheckFirst -> "Not let in yet. First check that “${kind.name}” shows the same as $thisDevice."
        is LibraryFlowNotice.JoiningCheckDiffered -> "The two devices didn’t show the same, so $thisDevice stopped asking. " +
            (if (kind.keptLibrary) "Your library here is as it was. " else "") +
            "Don’t let $thisDevice in on the other device. To try again, scan $thisDevice’s code with the other device’s camera."
        is LibraryFlowNotice.CheckTooLate -> "“${kind.name}” wasn’t let in: more than 10 minutes passed. Choose Let a Device In and start again."
        is LibraryFlowNotice.RequestTurnedDown -> "“${kind.name}” wasn’t let in: another device turned this request down. To let it in, ask again there and allow the new request."
        is LibraryFlowNotice.AskedAnew -> "“${kind.name}” has asked again. Nothing was answered: look at the new request first."
        is LibraryFlowNotice.ChecksDiffered -> "“${kind.name}” wasn’t let in: the two devices didn’t show the same. Don’t let it in if it asks again this way. Scan the code on the other device with this camera instead. If it showed nothing to compare, " +
            (if (kind.kind == DeviceAsking.Kind.AGENT) "update the colophon command there" else "update it") + " and ask again."
        LibraryFlowNotice.NeedsHomeFirst -> "Add a passkey first: it gives your library a home, which a security key needs."
        LibraryFlowNotice.NotAvailableYet -> "Security keys can’t be added on $thisDevice yet. Add one from an iPhone or Mac that has your library."
        LibraryFlowNotice.HomeNeedsSecondKey -> "Add a second key first, such as a passkey. With one key, a home that went away could never be removed."
        LibraryFlowNotice.HomeAddressInvalid -> "No home can have that address. It is https:// and a name of letters, digits, dots and hyphens, or an IPv4 address written in full, such as https://home.example.org."
        LibraryFlowNotice.HomeRefused -> "That home didn’t take your library. Check the address and setup code, then try again."
        LibraryFlowNotice.HomeCannotRemove -> "The main home can’t be removed. Make another home the main one first."
        LibraryFlowNotice.LastKey -> "This is the last key that can change your library’s keys, so it can’t be removed. Add another key first."
        is LibraryFlowNotice.HomeNeedsUpdate -> "This home needs an update first. “${kind.name}” runs an older version that can’t keep this. Nothing changed. Try again once it is updated."
        LibraryFlowNotice.CouldNotFinish -> "That didn’t finish. Nothing changed. Try again."
    }

    /** What apps and agents suggested ([DeviceLibraryFlow.suggestions]). */
    object Suggestions {
        const val title = "Waiting for you"
        const val incomplete = "This device couldn’t check every suggestion. If trying again doesn’t help, reopen the library."
        const val footer = "Apps and agents that can only suggest changes leave them here. Nothing changes until you accept."
        const val accept = "Accept"                           // accept(suggestion)
        const val decline = "Don’t Accept"                    // decline(suggestion)
        fun from(name: String, part: String): String = "From $name, in ${part(part)}"
        /** A suggester the library has no name for. */
        internal const val UNKNOWN_SUGGESTER = "an app or agent you let in"
        /** A chat app that asked through a device or agent. Its name is only what it says. */
        internal fun chatApp(name: String, suggester: String): String = "a chat app that calls itself “$name”, through $suggester"
        /** Under a row that can't be accepted. */
        const val cannotAccept = "You can decline this suggestion. It can’t be accepted here."
        fun kind(kind: String): String = when (kind) {
            "capture" -> "A saved item"
            "default" -> "Which app opens this kind of item"
            "app" -> "An app to open items with"
            "colophon.suggest" -> "Several changes at once"
            else -> "A change"
        }
    }

    // The Library page

    object Page {
        const val title = "Library"
        const val devices = "Devices"
        const val keys = "Keys"
        const val access = "Access"
        const val homes = "Homes"
        const val waitingChanges = "Waiting Changes"
        const val finishChange = "Finish This Change"          // finishChange(change)
        const val stopChange = "Stop This Change"              // stopChanges(waitingChanges)
        const val letDeviceIn = "Let a Device In"
        const val addPasskey = "Add Passkey"
        const val addSecurityKey = "Add Security Key"
        const val securityKeyName = "Name"
        const val securityKeyNameHint = "A name you’ll recognise, such as “Blue key”"
        const val finishKey = "Finish"
        const val removeKey = "Remove Key"
        const val keepKey = "Keep Key"                         // keepKey(id)
        const val replaceKey = "Replace Key"                   // replaceKey(id)
        const val makeThisDeviceAKey = "Make This Device a Key"// makeThisDeviceAKey()
        const val copyCommand = "Copy Command"                 // keyApproval.command
        const val checkKeys = "Check Now"                      // checkKeys()
        const val removeDevice = "Remove Device"
        const val editAccess = "Edit Access"
        const val giveAccessAgain = "Give Access Again"        // renewalReview(access), then giveAccessAgain(review, untilMs)
        const val removeAccess = "End Access"
        const val addHome = "Add Home"
        const val homeAddress = "Home address"
        const val setupCode = "Setup code (if the home gave you one)"
        const val makeMain = "Make Main Home"
        const val removeHome = "Remove Home"
        const val copyAddress = "Copy Address"
        const val allow = "Let In"
        const val refuse = "Don’t Let In"
        const val checksMatch = Check.match                    // confirmCheck(asking)
        const val checksDiffer = Check.differ                  // checksDiffer(asking)
        const val scan = "Scan Code"
        const val pasteCode = "Paste Code"
        const val checkCode = "Check Code"
        const val code = "Code"
        const val securityKeyTitle = "Add a Security Key"
        const val homeTitle = "Add a Home"
        const val continueTitle = "Continue"
        const val none = "None yet"
        const val askingNow = "Asking to use your library"
        const val chatApps = "Chat Apps"
        const val ends = "Access ends"
        const val noEnd = "No end"
        const val save = "Save"
        const val cancel = "Cancel"
    }

    fun protection(p: LibraryProtection): String = when (p) {
        LibraryProtection.THIS_DEVICE_ONLY -> "Your library lives on $thisDevice only. Add a passkey so you can open it on another device if $thisDevice is lost."
        LibraryProtection.PASSKEY -> "Your passkey opens your library on any of your devices."
        LibraryProtection.SECURITY_KEYS_ONLY -> "Your security keys change your library’s keys."
        LibraryProtection.KEY_HELD_ELSEWHERE -> "Another device or a computer holds the key that changes your library’s keys."
    }

    /** Make This Device a Key, before it: what it does and where. */
    fun becomeKey(b: BecomeKey): Screen = Screen("Make $thisDevice a key", listOf(when (b) {
        BecomeKey.WithPasskey ->
            "$appName gets its own key on $thisDevice, so it can let devices in and change your library’s keys. You’re asked for your passkey a few times now; after that $appName doesn’t need it for this."
        is BecomeKey.AtComputer ->
            "${b.computer.capitalized()} has your library’s key. Run one command there, and $thisDevice can let devices in and change your library’s keys."
        is BecomeKey.NotYet ->
            "$capitalThisDevice can’t become a key from ${b.device} yet. ${b.device.capitalized()} and your passkey can change your library’s keys."
    }))

    /** The command for the computer that has the library's key. */
    fun keyApproval(a: LibraryKeyApproval): Screen = Screen("Approve on ${a.computer}", listOf(
        "On ${a.computer}, run this command. It asks you before it makes $thisDevice a key of your library.",
        "$appName notices when it’s done. To look at once, choose ${Page.checkKeys}."))

    fun testLibraryEnds(endsMs: Long): String = "Test library: ends ${moment(endsMs)}. After that it no longer syncs."

    fun key(key: LibraryKey, nowMs: Long = System.currentTimeMillis()): String = buildList {
        add(when (key.kind) {
            LibraryKey.Kind.THIS_DEVICE -> "$capitalThisDevice’s key"
            LibraryKey.Kind.OTHER_DEVICE -> "Another device’s key"
            LibraryKey.Kind.PASSKEY -> "Passkey"
            LibraryKey.Kind.SECURITY_KEY -> "Security key"
        })
        when {
            key.isUnfinished || key.canFinish -> add("not finished: finish adding it to use it")
            key.isWaiting -> add("becomes a key ${at(key.waitingUntilMs)}")
            key.isBeingRemoved && (key.removingAtMs ?: Long.MAX_VALUE) <= nowMs ->
                add(if (key.isRemovedWithMore) "being removed with other changes: finish them in ${Page.waitingChanges}" else "being removed: remove it again to finish")
            key.isBeingRemoved -> add("removed ${at(key.removingAtMs)}")
            key.removalEnded -> add("still a key: its removal ended without effect")
            key.madeMs != null -> add("added ${day(key.madeMs, nowMs)}")
        }
        if (key.removedDevice != null) add(if (key.removedDeviceIsByName) (if (key.removedDeviceMayBeBack) "may be a removed device’s, or another’s that is in your library" else "may be a removed device’s") else "its device was removed")
        if (key.changesKeys && !key.isWaiting) add("changes keys")
        key.lastUsedMs?.let { add("last used ${day(it, nowMs)}") }
    }.joinToString(" · ")

    /** Over the Library page for each of `facts.removedDeviceKeys`: a removed device's key is still a key. */
    fun removedDeviceKey(key: LibraryKey, nowMs: Long = System.currentTimeMillis()): String = if (key.removedDeviceMayBeBack)
        "“${key.removedDevice}” was removed. A key called “${key.name}” may be its own, or that of a device that is in your library. Open Library > Keys on your other devices: if one shows it as its own key, keep it. If none does, ${if (key.isLastOwner) "add another key first, then remove it" else "remove it"}."
        else if (key.removedDeviceIsByName) mayHoldKey(key.removedDevice ?: key.name, key.name) else "“${key.removedDevice}” was removed, but its key can still change your library. " + when {
        !key.isBeingRemoved -> removeKey(key.name, key.isLastOwner)
        key.removingAtMs?.let { it <= nowMs } != true -> "It stops being a key ${at(key.removingAtMs)}."
        key.isRemovedWithMore -> "Finish its removal in ${Page.waitingChanges}."
        else -> "Remove “${key.name}” again in Library > Keys to finish."
    }

    private fun mayHoldKey(name: String, key: String) =
        "“$name” was removed, but it may still hold a key of your library: a key called “$key” stays. Check Library > Keys, and remove that key if it was its own."

    /** Remove Key isn't offered for the last key that changes keys. */
    private fun removeKey(name: String, isLastOwner: Boolean) =
        if (isLastOwner) "Add another key first, then remove “$name” in Library > Keys." else "Open Library > Keys and remove “$name”."

    fun device(d: LibraryDevice, nowMs: Long = System.currentTimeMillis()): String = buildList {
        if (d.isThisDevice) add(capitalThisDevice)
        d.addedMs?.let { add("let in ${day(it, nowMs)}") }
        if (d.keyId != null) add("holds a key")
        if (d.mayHoldKey) add("may hold a key of your library")
        d.endsMs?.let { add("access ends ${day(it, nowMs)}") }
        if (!d.isThisDevice) d.lastSeenMs?.let { add("last seen ${day(it, nowMs)}") }
    }.joinToString(" · ")

    fun access(a: LibraryAccess, nowMs: Long = System.currentTimeMillis()): String = buildList {
        if (a.changes.isNotEmpty()) add("changes ${a.changes.joinToString(", ")}")
        if (a.suggests.isNotEmpty()) add("suggests changes to ${a.suggests.joinToString(", ")}")
        val reads = readOnly(a.reads, a.changes, a.suggests)
        if (reads.isNotEmpty()) add("reads ${reads.joinToString(", ")}")
        a.services?.forEach { add("signs for ${service(it)}") } ?: add("may sign for services $thisDevice can’t list")
        a.endsMs?.let { add(if (a.hasEnded) "access ended ${day(it, nowMs)}" else "until ${day(it, nowMs)}") }
        a.lastSeenMs?.let { add("last seen ${day(it, nowMs)}") }
    }.joinToString(" · ")

    /** What an app or agent has, or gets back with Give Access Again: all of it, to read before it is given. */
    fun renewal(r: LibraryRenewal): List<String> = r.records.map { record ->
        val part = part(record.part)
        val only = record.kinds?.let { " Only: ${it.joinToString(", ")}." } ?: ""
        when (record.level) {
            LibraryRenewal.Level.READ -> "Reads $part.$only"
            LibraryRenewal.Level.PROPOSE -> "Suggests changes to $part; you approve them.$only"
            LibraryRenewal.Level.WRITE -> "Reads and changes $part.$only"
        }
    } + r.services.map { "Signs for ${service(ServiceTerms(it.audience, it.purposes ?: listOf("*")))}." } + listOfNotNull(
        r.remaining?.let { "Can make ${count(it.toLong().coerceIn(0L, Int.MAX_VALUE.toLong()).toInt())} more." },
        r.latestEndMs?.let { "Your library’s rules end it ${moment(it)} at the latest." })

    /** A waiting change, whole: everything it does, whose it is, and when it can take effect. */
    fun waitingChange(c: LibraryWaitingChange, nowMs: Long = System.currentTimeMillis()): Screen = Screen(
        when {
            c.does.addsKeys.isNotEmpty() -> "A key is being added to your library"
            c.does.removesKeys.isNotEmpty() -> "A key is being removed from your library"
            else -> "A change to your library is waiting"
        }, effects(c.does) + listOfNotNull(
            if (c.madeBy.isThisDevice) "You made this change on $thisDevice." else "Made by ${party(c.madeBy, "a key")}.",
            when {
                !c.isRecorded -> "Your library’s home hasn’t recorded it yet, and its wait counts from then. It can take effect ${at(c.dueMs)} at the earliest."
                c.dueMs <= nowMs -> "Its wait is over."
                else -> "It can take effect ${at(c.dueMs)}."
            },
            "Finish it on another device that can change your library’s keys.".takeIf { c.finish == LibraryWaitingChange.Finish.ELSEWHERE }))

    /** Everything a waiting change does, a sentence each. What can't be told from here is said, never left out. */
    fun effects(does: LibraryWaitingChange.Effects): List<String> = buildList {
        val someone = "a device, app or agent"
        fun list(parties: List<LibraryWaitingChange.Party>, kind: String) = names(parties.map { party(it, kind) }, "and")
        if (does.isRecovery) add("Is a recovery, which can replace the keys that change your library.")
        for (new in does.addsKeys) {
            val key = party(new.key, "a key")
            if (new.changesRules) add("Adds $key as a key that can change your library’s keys and rules.")
            else {
                add("Adds $key as a key.")
                add("${key.capitalized()} can only let others in${if (new.hasLimits) ", within limits" else ""}.")
            }
        }
        if (does.removesKeys.isNotEmpty()) add("Removes ${list(does.removesKeys, "a key")} as a key.")
        if (does.letsIn.isNotEmpty()) add("Lets in ${list(does.letsIn, someone)}.")
        if (does.putsOut.isNotEmpty()) add("Ends access for ${list(does.putsOut, someone)}.")
        else if (does.takesWriting) add("Someone can change less of your library than now. Who can’t be shown here.")
        if (does.givesMore.isNotEmpty()) add("Gives more access to ${list(does.givesMore, someone)}.")
        if (does.changesHomes) add("Changes the homes that keep your library.")
        if (does.newHomes.isNotEmpty()) add("Adds a home at ${names(does.newHomes, "and")}.")
        for (rule in does.rules) add("Changes a rule: $rule.")
        if (does.mayDoMore) add("It may change other rules of your library too, such as who may read or change each part and how long changes wait. That can’t be shown here.")
    }
    private fun party(p: LibraryWaitingChange.Party, kind: String): String =
        if (p.isThisDevice) thisDevice else p.name?.let { "“$it”" } ?: "$kind without a name"

    /** A warning line for a device, app or agent that no longer follows; null when nothing is wrong or nothing is known. */
    fun followingLine(following: LibraryFollowing?, app: String?, nowMs: Long = System.currentTimeMillis()): String? = when (following) {
        null, LibraryFollowing.Current, LibraryFollowing.Away -> null
        is LibraryFollowing.Stopped -> "${app ?: "It"} hasn’t taken in new changes${since(following.sinceMs, nowMs)}. Updating ${if (app == null) "its apps" else "it"} there usually helps."
        is LibraryFollowing.NeedsUpdate -> "${app ?: "It"} can’t read changes made${since(following.sinceMs, nowMs).ifEmpty { " lately" }}. Update ${if (app == null) "its apps" else "it"} there."
    }
    private fun since(ms: Long?, nowMs: Long): String = ms?.let { " since ${day(it, nowMs)}" } ?: ""

    /** Asked before a change that some devices couldn't follow the library after, or wouldn't show. */
    fun leavingBehind(change: LibraryLeavingBehind, nowMs: Long = System.currentTimeMillis()): Screen {
        // Homes are named alone, for a change that only takes access away: no device holds such a change up.
        val homes = change.who.filter { it.isHome }.map { "“${it.name}”" }
        if (homes.isNotEmpty()) {
            val one = homes.size == 1
            return Screen("Go ahead without ${homes.joinToString(" and ")}?", listOf(
                "${homes.joinToString(" and ")} ${if (one) "has" else "have"} an older version and won’t take this change, or any change after it, until ${if (one) "it is" else "they are"} updated.",
                "Until then ${if (one) "it" else "they"} may still answer whoever this takes access from. You can also update the home first, then try again."))
        }
        val (miss, stop) = change.who.partition { it.stillFollows }
        fun lines(first: String, who: List<LibraryLeftBehind>) = if (who.isEmpty()) listOf() else listOf(first) + who.map { w ->
            "“${w.name}”" + (w.app?.let { ", $it${w.version?.let { v -> " $v" } ?: ""}" } ?: "") + (w.lastSeenMs?.let { ", last seen ${day(it, nowMs)}" } ?: "")
        }
        return Screen(
            if (stop.isEmpty()) miss.singleOrNull()?.let { "“${it.name}” won’t show these changes" } ?: "${miss.size} devices or apps won’t show these changes"
            else stop.singleOrNull()?.let { "Leave “${it.name}” behind?" } ?: "Leave ${stop.size} devices or apps behind?",
            lines("After this change, these stop getting new changes to your library until they are updated:", stop) +
                lines("These won’t show what this change adds until they are updated. Other changes still arrive:", miss) +
                "Nothing they have is lost. You can also update them first, then try again.")
    }
    object LeavingBehind {
        const val goAhead = "Change Anyway"   // continueLeavingBehind()
        const val cancel = "Not Now"          // keepEveryone()
    }

    /** This app may no longer use its part of the library. [LibraryReasonWords.action] calls `giveOwnAccessBack()`. */
    fun ownAccessEnded(ended: LibraryOwnAccessEnded, nowMs: Long = System.currentTimeMillis()): LibraryReasonWords {
        val on = ended.sinceMs?.let { " ${onDay(it, nowMs)}" } ?: ""
        return LibraryReasonWords(
            if (ended.removed) "$appName’s access to your library was removed$on" else "$appName’s access to your library ended or was removed$on",
            "What is already here stays on $thisDevice, but $appName can’t save or get $items. " +
                if (ended.canGiveBack) "$capitalThisDevice has a key to your library, so you can give it back here."
                // A device that was removed can't learn that it was, so nothing here promises that giving it back works.
                else "On a device with a key to your library, open Library to see whether $appName can have access again.",
            if (ended.canGiveBack) "Give Access Back" else null)
    }

    /** This app has been too old for its home's newest changes for an hour ([LibraryPageFacts.cannotFollowSinceMs]). */
    fun cannotFollow(sinceMs: Long, nowMs: Long = System.currentTimeMillis()): LibraryReasonWords = LibraryReasonWords(
        "$appName can’t read the newest changes to your library",
        "Changes made on your other devices haven’t arrived here since ${day(sinceMs, nowMs)}. Everything on $thisDevice still works. Update $appName from the Play Store.",
        "Update $appName")

    fun home(h: LibraryHome): String = buildList {
        if (h.isMain) add("Main home")
        if (h.unreachable) add("not answering")
    }.joinToString(" · ")

    private fun operations(o: DeviceAsking.Operations): List<String> {
        if (o.usual.isEmpty() && o.extra.isEmpty()) return listOf(
            if (o.suggests) "No limit on what it could suggest in ${o.namespace}. You still approve each suggestion."
            else "No limit on what it could do in ${o.namespace}, also beyond what an agent usually gets.")
        val what = if (o.suggests) "suggest" else "do"
        return listOfNotNull(
            o.usual.takeIf { it.isNotEmpty() }?.let { "In ${o.namespace} it could $what: ${it.joinToString(", ")}." },
            o.extra.takeIf { it.isNotEmpty() }?.let { "Beyond what an agent usually gets, in ${o.namespace} it could $what: ${it.joinToString(", ")}." })
    }

    fun asking(a: DeviceAsking, nowMs: Long = System.currentTimeMillis()): Screen {
        val what = when (a.kind) {
            DeviceAsking.Kind.DEVICE -> "A device calling itself “${a.name}”"
            DeviceAsking.Kind.APP -> "An app calling itself “${a.name}”"
            DeviceAsking.Kind.AGENT -> "An agent calling itself “${a.name}”"
        }
        val notGiven = a.services.map { "It asks to sign for ${service(it)}. It won’t get that." } +
            listOfNotNull("It asks for more than can be given here, such as starting sessions of its own. It won’t get that.".takeIf { a.asksForMore })
        return Screen("Let this device in?", listOfNotNull(
            // First, and without the asker's own name: a name could hold a false check. The title leaves it out too.
            a.check?.takeIf { a.comparesCheck }?.let { "The device that is asking must show $it. Look at it there, and let it in only if it shows the same." },
            "$what asks to use your library.",
            a.changes.takeIf { it.isNotEmpty() }?.let { "It could change ${it.joinToString(", ")}." },
            a.suggests.takeIf { it.isNotEmpty() }?.let { "It could suggest changes to ${it.joinToString(", ")}; you approve them." },
            readOnly(a.reads, a.changes, a.suggests).takeIf { it.isNotEmpty() }?.let { "It could read ${it.joinToString(", ")}." },
            *a.operations.flatMap(::operations).toTypedArray(),
            a.writes?.let { "It could make at most $it ${if (it == 1L) "change" else "changes"} in all." },
            "Its request sets conditions on its own access. They can only limit it.".takeIf { a.hasConditions },
            *notGiven.toTypedArray(),
            a.endsMs?.let { "Its access ends ${onDay(it, nowMs)}." } ?: "Its access has no end until you remove it.",
            "Only let it in if you just asked for this on your own device.",
            if (!a.needsNewVersion) null else "Make sure ${if (a.kind == DeviceAsking.Kind.AGENT) "the colophon command where it runs" else "the app that asks"} is up to date. An older version can’t open your library.",
            a.check?.takeIf { !a.comparesCheck }?.let { "If “${a.name}” asks, both devices show $it." },
            if (!a.comparesCheck) null else when (a.kind) {
                DeviceAsking.Kind.DEVICE -> null
                DeviceAsking.Kind.APP -> "If it shows nothing to compare, update it, then ask again."
                DeviceAsking.Kind.AGENT -> "If it shows nothing to compare, update the colophon command where it runs, then ask again."
            }))
    }

    fun letInIntro(): List<String> = listOf(
        "On the device that is asking, open its library screen and show the code. Scan it, or paste it here.",
        "Only let in a device you are setting up yourself.")

    fun securityKeyIntro(): List<String> = listOf(
        "Name the key so you know it later, then hold it to $thisDevice or plug it in when asked.",
        "A security key opens your library and changes its keys, like a passkey.")

    fun homeIntro(): List<String> = listOf(
        "A home keeps a copy of your library so your devices stay in step. Type the address of a home you run or trust, and its setup code if it gave you one.")

    /** What one part allows, for Edit Access, from none to most. */
    val accessLevels: List<String> = listOf("No access", "Reads", "Suggests changes", "Changes")

    fun editAccessIntro(name: String): List<String> = listOf(
        "Choose what $name may do in each part of your library. Here access can only be widened; to narrow it, end the access and let it in again.")

    fun letInProblem(p: LetInProblem, nowMs: Long = System.currentTimeMillis()): String = when (p) {
        LetInProblem.NotARequest -> "That code isn’t a request to use a library. On the other device, show the code again and scan it."
        LetInProblem.OtherLibrary -> "That request is for a different library, so it can’t be let in here."
        LetInProblem.ThisDevice -> "That is $thisDevice’s own request. Scan the code on the device that is asking."
        LetInProblem.TurnedDown -> "That request was turned down. On the other device, ask again for a new code."
        LetInProblem.AnotherBeingChecked -> "Another request is being checked on this device. Finish that one first, or try again in 10 minutes."
        LetInProblem.TooManyRequests -> "Too many requests were read on this device without being let in. Try again in an hour."
        LetInProblem.OnlyServices -> "That request asks only to use other services with your library, which can’t be allowed here. The computer that has your library’s key takes it with colophon."
        LetInProblem.HiddenCharacters -> "That request’s name or terms hold hidden characters or line breaks, which could show you something false. It can’t be let in here."
        LetInProblem.UnknownTerms -> "That request asks for something this version of $appName doesn’t know. Update $appName here, then read the code again."
        LetInProblem.KeyRequest -> "That code asks to become a key of your library. Run colophon keys add with it on the computer that made your library."
        LetInProblem.CodeNotFound -> "No device is showing that code now. Check it on the other device, or show a new one there: codes last 10 minutes."
        LetInProblem.CannotReachHome -> "Couldn’t reach your library’s home to look up that code. Check that you’re online, then try again."
        is LetInProblem.Ended -> "That request ended ${onDay(p.atMs, nowMs)}. On the other device, ask again for a new code."
    }

    /** Before the person's yes, not after it: their passkey's prompt can't say it. */
    private fun makesKey(it: Boolean) = if (!it) null else
        "To do this, $thisDevice becomes a key of your library, and stays one. It can then let devices in and change your library’s keys without your passkey."

    /** The choice to show beside [confirmRemoveDevice], off until the person turns it on; null when there is none. */
    fun alsoRemoveKey(d: LibraryDevice, nowMs: Long = System.currentTimeMillis()): String? = d.offeredKey?.let { key ->
        "Also remove the key “${key.name}”" + (key.lastUsedMs?.let { ", last used ${day(it, nowMs)}" } ?: "")
    }

    fun confirmRemoveDevice(d: LibraryDevice): Screen = Screen("Remove “${d.name}”?", listOfNotNull(
        makesKey(d.makesThisDeviceAKey),
        "It can’t open your library after this. What it already added stays in your library.",
        d.keyId?.let { if (d.keyIsLastOwner) "Its key stays, because no other key can change your library’s keys: add another key first." else "Its key goes with it, so it can’t change your library’s keys or homes either." },
        "It may also hold ${d.mayHoldKeyName?.let { "the key “$it”" } ?: "a key"} of your library, which stays${if (d.offeredKey != null) " unless you choose to remove it too." else ": check Library > Keys afterwards."}".takeIf { d.mayHoldKey }))

    fun confirmRemoveKey(k: LibraryKey): Screen = Screen("Remove “${k.name}”?", listOf(
        "It won’t open your library or change its keys after this. Your other keys keep working."))

    fun confirmEndAccess(a: LibraryAccess): Screen = Screen("End access for “${a.name}”?", listOfNotNull(
        makesKey(a.makesThisDeviceAKey),
        "It can’t read or change your library after this. What it already changed stays.",
        a.mayHoldKeyName?.let { "It may also hold the key “$it” of your library, which stays: check Library > Keys afterwards." }))

    /** Asked before a waiting change is finished: all it does again. */
    fun confirmFinishChange(c: LibraryWaitingChange): Screen = Screen("Finish this change?", effects(c.does) +
        "If finishing it would take back what someone wrote while it waited, it stays waiting instead.")

    fun confirmStopChange(): Screen = Screen("Stop this change?", listOf(
        "It won’t take effect, and neither will any other change that is waiting. If you didn’t make it, check your keys and devices afterwards."))

    fun confirmRemoveHome(h: LibraryHome): Screen = Screen("Remove “${h.name}”?", listOf(
        "Your devices stop syncing through it. Your library stays on your devices and your other homes."))

    fun confirmStopAsking(): Screen = Screen("Stop asking?", listOf(
        "The request is forgotten on $thisDevice. To use your library here later, ask again or use your passkey."))

    fun confirmLeave(unsentItems: Int?): Screen = Screen("Leave your library on $thisDevice?", listOfNotNull(
        "$appName stops opening your library here. Your other devices and apps keep it.",
        "Leaving doesn’t end this app’s access: to do that, remove it on another of your devices.",
        unsentItems?.takeIf { it > 0 }?.let { "${count(it).capitalized()} here haven’t reached your library’s home yet. They stay on $thisDevice, but your other devices don’t get them." }))

    /** Before [ColophonSession.keepOut]. The button is [Unsent.keepOut]. */
    fun confirmKeepOut(changes: List<UnsentChange>): Screen {
        val one = changes.size == 1
        return Screen("Keep ${if (one) "1 change" else "${changes.size} changes"} out of your library?", listOfNotNull(
            if (one) "It stays only on $thisDevice. You can add it later." else "They stay only on $thisDevice. You can add them later.",
            if (changes.any { it.holdsBack }) "Something you wrote later doesn’t show on your other devices without ${if (one) "it" else "one of them"}." else null))
    }

    /** What is kept out, for the library's settings, with [Unsent.show]. Null when nothing is. */
    fun keptOut(count: Int): String? = if (count > 0) "${if (count == 1) "1 change" else "$count changes"} kept out of your library" else null

    /**
     * Changes made here that did not happen (`notices.cameSecond`): which, who is in still, why, and what waits. [name]: what the
     * person calls a device or key. The buttons are [answerLost], for `answerCameSecond`, while there is a change to answer, and
     * "Write It Again", for `writeAgain`, while `again` is over 0.
     */
    fun changesLost(second: CameSecond, name: (String) -> String): Screen {
        val changes = second.changes
        val late = changes.count { it.tooLate }
        fun things(n: ULong) = if (n == 1uL) "1 thing" else "$n things"
        val one = second.stillIn.size == 1
        val still = second.stillIn.map { "“${name(it)}”" }
        return Screen(if (changes.isEmpty()) "Some of what you wrote here is waiting" else "A change you made didn’t happen", changes.map { it.text } + listOfNotNull(
            if (still.isEmpty()) null else "${names(still, "and")} ${if (one) "is" else "are"} still in your library.",
            if (still.isEmpty()) null else "What you write on $thisDevice stays here until you remove them again or let them stay." +
                (if (second.held == 0uL) "" else " ${things(second.held)} ${if (second.held == 1uL) "is" else "are"} waiting."),
            when {
                changes.isEmpty() -> null
                late == 0 -> "Another of your devices changed the library first. Make your change again if you still want it."
                late == changes.size -> "Your library’s home takes a change only within five minutes, and $thisDevice couldn’t reach it in time. If this keeps happening, check that its date and time are right. Make your change again if you still want it."
                else -> "Another of your devices changed the library first, or $thisDevice couldn’t reach your library’s home within five minutes. Make your changes again if you still want them."
            },
            if (second.waiting == 0uL) null else "${things(second.waiting)} you wrote on $thisDevice after a change that didn’t happen can’t reach your other devices yet. Nothing is deleted."))
    }
    fun answerLost(second: CameSecond): String = if (second.stillIn.isEmpty()) "I’ve Seen This" else "Let Them Stay"

    companion object {
        /** What a part of the library is called, mid-sentence. One not known here: its last word, never the dotted name. */
        fun part(namespace: String): String = when (namespace) {
            "listening.podcasts" -> "podcasts"
            "reading.saved" -> "saved articles"
            "reading.books" -> "books"
            "library" -> "app settings"
            "library.tiers" -> "access tiers"
            else -> namespace.substringAfterLast('.').replace('_', ' ')
        }
    }
}
