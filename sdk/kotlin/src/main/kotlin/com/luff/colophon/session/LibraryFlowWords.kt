package com.luff.colophon.session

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
    private fun onDay(ms: Long, nowMs: Long): String = day(ms, nowMs).let { if (it in setOf("today", "yesterday", "tomorrow")) it else "on $it" }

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

    /** The screen for a state; null for [LibraryFlowState.Open] and [LibraryFlowState.Starting]. */
    fun screen(state: LibraryFlowState, nowMs: Long = System.currentTimeMillis()): Screen? = when (state) {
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
            "A device that has your library chose Don’t Allow. If that was a mistake, ask again and allow the new request there. Or start over on $thisDevice."))
        else if (state.hasEnded(nowMs)) Screen("Your other device didn’t let $thisDevice in", listOf(
            "The request ended ${onDay(state.endsMs, nowMs)} before a device that has your library allowed it. Ask again for a new code, or start over."))
        else Screen("Let $thisDevice in", listOfNotNull(
            state.answeredBy?.let { "“$it” answered $thisDevice’s code." },
            if (state.atHome) "On a device that has your library, open a LUFF app and choose Let a Device In in Library: $thisDevice is listed there. Or scan this code."
            else "On a device that has your library, open a LUFF app, choose Let a Device In in Library, and scan this code.",
            "On a computer that has your library’s key, run colophon approve with the request.",
            "Asked on ${moment(state.askedAtMs)}. The request can be allowed until ${moment(state.endsMs)}."))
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
                state.unsentItems?.takeIf { it > 0 }?.let { "${count(it).capitalized()} here never reached your library’s home. Leaving removes them from $thisDevice." }))
        is LibraryFlowState.TestLibraryEnded -> Screen(
            state.endedMs?.let { "This test library ended ${onDay(it, nowMs)}" } ?: "This test library has ended",
            listOf("What is on $thisDevice stays here, but it no longer syncs. Leave it to start a new library; nothing else is deleted."))
        LibraryFlowState.Unreachable -> Screen("Can’t reach your library yet", listOf("Check that $thisDevice is online. Nothing here is lost."))
        is LibraryFlowState.OtherLibrary -> Screen("$appName has $items from another library", listOf(
            "$capitalThisDevice opens a different library. Your $items are still here. Check which library is open on your other device, then try again."))
        LibraryFlowState.Unavailable -> Screen("Couldn’t open your library", listOf("Nothing here is lost. Try again."))
    }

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
        const val askAgain = "Ask to Be Let Back In"           // askAgain()
        const val leave = "Leave Library"                      // leave()
        const val tryAgain = "Try Again"                       // start()
        const val dismiss = "Dismiss"                          // dismissNotice()
    }

    /** The waiting screen's buttons, by action. */
    object Waiting {
        const val stopAsking = "Stop Asking"                   // stopAsking()
        const val askAgain = "Ask Again"                       // askAgain(), once declined or ended
        const val startOver = "Start Over"                     // stopAsking(), once declined or ended
    }

    /** From Another Device, by a short code. */
    object AnotherDevice {
        const val title = "From Another Device"                // askAnotherDevice()
        const val codeLabel = "Code"
        const val stop = "Cancel"                              // stopAskingAnotherDevice()
        const val newCode = "Show a New Code"                  // askAnotherDevice()
        const val ended = "This code ended before a device typed it."
    }

    /** Let a Device In: the devices waiting at the home, and a short code. */
    object LetIn {
        const val waitingTitle = "Asking to join"
        const val allow = "Allow"                              // read(request.code), then allow()
        const val refuse = "Don’t Allow"                       // dontAllow(request)
        const val enterCode = "Enter a Code"
        const val codePrompt = "K7Q4-MP2X"
        const val codeLine = "If the other device shows a short code, type it here."
        const val codeButton = "Continue"                      // letInByShortCode(code)
        const val scanOrPaste = "Scan or Paste a Code"
        const val cannotAnswer = "Only a device that can change your library’s keys can let a device in. You can see who is asking here."
        const val show = "Show"
    }

    /** The line while the library's home can't be reached. */
    val waitingOffline: String get() = "Not online. $capitalThisDevice keeps asking when it’s back."

    /** Under the short code: what to do with it on the other device, and when it ends. */
    fun anotherDevice(code: AnotherDeviceCode): List<String> = if (code.hasEnded) listOf("${AnotherDevice.ended} Show a new one, or cancel.")
        else listOfNotNull(
            "On a device that has your library, open $appName, choose Let a Device In in Library, and type this code.",
            "The code ends ${moment(code.endsMs)}.",
            if (code.cannotReachHome) waitingOffline else null)

    /** A short code spelled out for a screen reader, one character at a time. */
    fun spokenCode(code: String): String = code.filter { it != '-' }.toList().joinToString(" ")

    /** A row in Let a Device In: who asks, what for, when it asked and when the request ends. */
    fun joinRequest(r: LibraryJoinRequest): Screen {
        val reads = readOnly(r.reads, r.changes, r.suggests)
        val asks = listOfNotNull(
            reads.takeIf { it.isNotEmpty() }?.let { "Asks to read ${it.joinToString(", ")}." },
            r.changes.takeIf { it.isNotEmpty() }?.let { "Asks to change ${it.joinToString(", ")}." },
            r.suggests.takeIf { it.isNotEmpty() }?.let { "Asks to suggest changes to ${it.joinToString(", ")}; you approve them." })
        val what = if (r.isApp) listOf("It’s an app or a browser.") else listOf()
        return Screen("“${r.name}”", what + asks.ifEmpty { listOf("It asks for nothing in your library.") } +
            "Asked ${moment(r.askedMs)}. The request ends ${moment(r.endsMs)}.")
    }

    val nudgeTitle: String get() = "Your library lives on $thisDevice only"
    val nudgeLine: String get() =
        "Nothing has been sent anywhere. If $thisDevice is lost or replaced, the library goes with it. A passkey keeps it safe and takes a moment."

    /** The Library page's notice while devices wait. */
    fun joinRequestsNotice(requests: List<LibraryJoinRequest>): String = requests.singleOrNull()
        ?.let { "“${it.name}” is asking to join your library." } ?: "${requests.size} ${if (requests.any { it.isApp }) "devices and apps" else "devices"} are asking to join your library."

    /** While Let a Device In waits for the device that showed a code to send its request. */
    fun awaitingCode(from: String): String = "Waiting for “$from” to send its request…"

    fun notice(kind: LibraryFlowNotice): String = when (kind) {
        LibraryFlowNotice.PasskeyCancelled -> "No passkey was used. Nothing changed."
        LibraryFlowNotice.PasskeyNotHere -> "No passkey for your library is on $thisDevice. Use the device where you made it, or ask another device instead."
        is LibraryFlowNotice.NoPasskeyYet -> if (kind.apps.isEmpty()) "Your library has no passkey yet. Add one in the app that made it, then try again."
            else "Open ${names(kind.apps)} and add a passkey to your library in Library. Then come back here."
        LibraryFlowNotice.NotAnAddress -> "That isn’t a whole library address. Copy the full line from Library on a device that has your library."
        LibraryFlowNotice.NotLetInYet -> "Not let in yet. Allow the request on a device that has your library."
        LibraryFlowNotice.HomeNotAnswering -> "Your library’s home isn’t answering. Your library is safe on $thisDevice. Try again in a moment."
        LibraryFlowNotice.HomeBusy -> "Your library’s home is busy. Try again in a moment."
        LibraryFlowNotice.NotSyncing -> "Done on $thisDevice. It reaches your other devices once your library’s home answers; $appName keeps trying."
        is LibraryFlowNotice.KeyWaiting -> "“${kind.name}” is being added. It becomes a key of your library ${at(kind.untilMs)}; come back then and choose Finish."
        is LibraryFlowNotice.KeyRemovalWaiting -> "“${kind.name}” stops being a key ${at(kind.untilMs)}. Until then a device with another key can stop the removal."
        is LibraryFlowNotice.ChangeNeedsProposal -> "Your library’s own rules make this change wait. Propose it with colophon on a computer that has your library’s key; it takes effect ${at(kind.untilMs)}."
        is LibraryFlowNotice.ChangeWaiting -> kind.untilMs?.let { "This change takes effect on ${moment(it)}, after your library’s waiting time." }
            ?: "This change takes effect after your library’s waiting time."
        is LibraryFlowNotice.AccessWaiting -> "The new access for ${kind.name} takes effect ${at(kind.untilMs)}."
        is LibraryFlowNotice.LetInNotSent -> "${kind.name} was let in, but the change hasn’t reached your library’s home yet. It gets in once $thisDevice syncs."
        LibraryFlowNotice.CannotLetIn -> "Only a device that can change your library’s keys lets another device in. Use the device where you made your library, or its passkey."
        LibraryFlowNotice.NeedsHomeFirst -> "Add a passkey first: it gives your library a home, which a security key needs."
        LibraryFlowNotice.NotAvailableYet -> "Security keys can’t be added on $thisDevice yet. Add one from an iPhone or Mac that has your library."
        LibraryFlowNotice.HomeNeedsSecondKey -> "Add a second key first, such as a passkey. With one key, a home that went away could never be removed."
        LibraryFlowNotice.HomeAddressInvalid -> "That isn’t a home address $appName can reach. It starts with https://."
        LibraryFlowNotice.HomeRefused -> "That home didn’t take your library. Check the address and setup code, then try again."
        LibraryFlowNotice.HomeCannotRemove -> "The main home can’t be removed. Make another home the main one first."
        LibraryFlowNotice.LastKey -> "This is the last key that can change your library’s keys, so it can’t be removed. Add another key first."
        LibraryFlowNotice.BecameKey -> "$capitalThisDevice is a key of your library now."
        is LibraryFlowNotice.KeyFromDeviceNotYet -> "$capitalThisDevice can’t become a key from ${kind.device} yet. Nothing changed. ${kind.device.capitalized()} and your passkey can still change your library’s keys."
        LibraryFlowNotice.KeyNotAddedYet -> "$capitalThisDevice isn’t a key yet. Run the command on the computer that has your library’s key, then check again."
        LibraryFlowNotice.KeyPending -> "Another key is still being added. Finish it in Keys first."
        LibraryFlowNotice.ReplacementUnfinished -> "Your new key was added, but the old one still opens your library. Choose Replace Key on the old one again to finish."
        LibraryFlowNotice.CouldNotFinish -> "That didn’t finish. Nothing changed. Try again."
    }

    // The Library page

    object Page {
        const val title = "Library"
        const val devices = "Devices"
        const val keys = "Keys"
        const val access = "Access"
        const val homes = "Homes"
        const val letDeviceIn = "Let a Device In"
        const val addPasskey = "Add Passkey"
        const val hideNudge = "Hide"
        const val addSecurityKey = "Add Security Key"
        const val securityKeyName = "Name"
        const val securityKeyNameHint = "A name you’ll recognise, such as “Blue key”"
        const val finishKey = "Finish"
        const val removeKey = "Remove Key"
        const val replaceKey = "Replace Key"
        const val makeThisDeviceAKey = "Make This Device a Key"
        const val copyCommand = "Copy Command"
        const val checkKeys = "Check Now"
        const val removeDevice = "Remove Device"
        const val editAccess = "Edit Access"
        const val removeAccess = "End Access"
        const val addHome = "Add Home"
        const val homeAddress = "Home address"
        const val setupCode = "Setup code (if the home gave you one)"
        const val makeMain = "Make Main Home"
        const val removeHome = "Remove Home"
        const val copyAddress = "Copy Address"
        const val allow = "Let In"
        const val refuse = "Don’t Let In"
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
        const val done = "Done"
    }

    /** What the code scanner says when it can't open. */
    val scannerFailed: String get() = "The scanner didn’t open. Try again in a moment, or paste the code."
    /** The request's QR code, for a screen reader. */
    val requestCode: String get() = "Code for $thisDevice’s request"

    fun protection(p: LibraryProtection): String = when (p) {
        LibraryProtection.THIS_DEVICE_ONLY -> "Your library lives on $thisDevice only. Add a passkey so you can open it on another device if $thisDevice is lost."
        LibraryProtection.PASSKEY -> "Your passkey opens your library on any of your devices."
        LibraryProtection.SECURITY_KEYS_ONLY -> "Your security keys change your library’s keys."
        LibraryProtection.KEY_HELD_ELSEWHERE -> "Another device or a computer holds the key that changes your library’s keys."
    }

    /** Make This Device a Key, before it: what it does and where. */
    fun becomeKey(b: BecomeKey): Screen = when (b) {
        BecomeKey.WithPasskey -> Screen("Make $thisDevice a key", listOf(
            "$appName gets its own key on $thisDevice, so it can let devices in and change your library’s keys. You’re asked for your passkey twice; after that $appName doesn’t need it for this."))
        is BecomeKey.AtComputer -> Screen("Make $thisDevice a key", listOf(
            "${b.computer.capitalized()} has your library’s key. Run one command there, and $thisDevice can let devices in and change your library’s keys."))
        is BecomeKey.NotYet -> Screen("Make $thisDevice a key", listOf(
            "$capitalThisDevice can’t become a key from ${b.device} yet. ${b.device.capitalized()} and your passkey can change your library’s keys."))
    }

    /** The command for the computer that has the library's key. */
    fun keyApproval(a: LibraryKeyApproval): Screen = Screen("Approve on ${a.computer}", listOf(
        "On ${a.computer}, run this command. It asks you before it makes $thisDevice a key of your library.",
        "Then come back here and choose ${Page.checkKeys}."))

    fun testLibraryEnds(endsMs: Long): String = "Test library: ends ${moment(endsMs)}. After that it no longer syncs."

    fun key(key: LibraryKey, nowMs: Long = System.currentTimeMillis()): String = buildList {
        add(when (key.kind) {
            LibraryKey.Kind.THIS_DEVICE -> "$capitalThisDevice’s key"
            LibraryKey.Kind.OTHER_DEVICE -> "Another device’s key"
            LibraryKey.Kind.PASSKEY -> "Passkey"
            LibraryKey.Kind.SECURITY_KEY -> "Security key"
        })
        when {
            key.isWaiting -> add("becomes a key ${at(key.waitingUntilMs)}")
            key.isBeingRemoved -> add("removed ${at(key.removingAtMs)}")
            key.madeMs != null -> add("added ${day(key.madeMs, nowMs)}")
        }
        if (key.changesKeys && !key.isWaiting) add("changes keys")
        key.lastUsedMs?.let { add("last used ${day(it, nowMs)}") }
    }.joinToString(" · ")

    fun device(d: LibraryDevice, nowMs: Long = System.currentTimeMillis()): String = buildList {
        if (d.isThisDevice) add(capitalThisDevice)
        d.addedMs?.let { add("let in ${day(it, nowMs)}") }
        if (d.keyId != null) add("holds a key")
        d.endsMs?.let { add("access ends ${day(it, nowMs)}") }
        if (!d.isThisDevice) d.lastSeenMs?.let { add("last seen ${day(it, nowMs)}") }
    }.joinToString(" · ")

    fun access(a: LibraryAccess, nowMs: Long = System.currentTimeMillis()): String = buildList {
        if (a.changes.isNotEmpty()) add("changes ${a.changes.joinToString(", ")}")
        if (a.suggests.isNotEmpty()) add("suggests changes to ${a.suggests.joinToString(", ")}")
        val reads = readOnly(a.reads, a.changes, a.suggests)
        if (reads.isNotEmpty()) add("reads ${reads.joinToString(", ")}")
        a.endsMs?.let { add(if (a.hasEnded) "access ended ${day(it, nowMs)}" else "until ${day(it, nowMs)}") }
        a.lastSeenMs?.let { add("last seen ${day(it, nowMs)}") }
    }.joinToString(" · ")

    /** A warning line for a device, app or agent that no longer follows; null when nothing is wrong or nothing is known. */
    fun followingLine(following: LibraryFollowing?, app: String?, nowMs: Long = System.currentTimeMillis()): String? = when (following) {
        null, LibraryFollowing.Current, LibraryFollowing.Away -> null
        is LibraryFollowing.Stopped -> "${app ?: "It"} hasn’t taken in new changes${since(following.sinceMs, nowMs)}. Updating ${if (app == null) "its apps" else "it"} there usually helps."
        is LibraryFollowing.NeedsUpdate -> "${app ?: "It"} can’t read changes made${since(following.sinceMs, nowMs).ifEmpty { " lately" }}. Update ${if (app == null) "its apps" else "it"} there."
    }
    private fun since(ms: Long?, nowMs: Long): String = ms?.let { " since ${day(it, nowMs)}" } ?: ""

    /** Asked before a change that some devices couldn't follow the library after. */
    fun leavingBehind(change: LibraryLeavingBehind, nowMs: Long = System.currentTimeMillis()): Screen = Screen(
        change.who.singleOrNull()?.let { "Leave “${it.name}” behind?" } ?: "Leave ${change.who.size} devices or apps behind?",
        listOf("After this change, these stop getting new changes to your library until they are updated:") +
            change.who.map { w ->
                "“${w.name}”" + (w.app?.let { ", $it${w.version?.let { v -> " $v" } ?: ""}" } ?: "") + (w.lastSeenMs?.let { ", last seen ${day(it, nowMs)}" } ?: "")
            } + "Nothing they have is lost. You can also update them first, then try again.")
    object LeavingBehind {
        const val goAhead = "Change Anyway"   // continueLeavingBehind()
        const val cancel = "Not Now"          // keepEveryone()
    }

    /** This app may no longer use its part of the library. [LibraryReasonWords.action] calls `giveOwnAccessBack()`. */
    fun ownAccessEnded(ended: LibraryOwnAccessEnded, nowMs: Long = System.currentTimeMillis()): LibraryReasonWords {
        val on = ended.sinceMs?.let { " ${onDay(it, nowMs)}" } ?: ""
        return LibraryReasonWords(
            if (ended.removed) "$appName’s access to your library was removed$on" else "$appName’s access to your library ended$on",
            "What is already here stays on $thisDevice, but $appName can’t save or get $items. " +
                if (ended.canGiveBack) "$capitalThisDevice has a key to your library, so you can give it back here."
                else "On a device with a key to your library, open Library and give $appName access again.",
            if (ended.canGiveBack) "Give Access Back" else null)
    }

    /** This app has read nothing new for an hour though its home has more ([LibraryPageFacts.cannotFollowSinceMs]). */
    fun cannotFollow(sinceMs: Long, nowMs: Long = System.currentTimeMillis()): LibraryReasonWords = LibraryReasonWords(
        "$appName can’t read the newest changes to your library",
        "Changes made on your other devices haven’t arrived here since ${day(sinceMs, nowMs)}. Everything on $thisDevice still works. Update $appName from the Play Store.",
        "Update $appName")

    fun home(h: LibraryHome): String = buildList {
        if (h.isMain) add("Main home")
        if (h.unreachable) add("not answering")
    }.joinToString(" · ")

    fun asking(a: DeviceAsking, nowMs: Long = System.currentTimeMillis()): Screen {
        val what = when (a.kind) {
            DeviceAsking.Kind.DEVICE -> "A device calling itself “${a.name}”"
            DeviceAsking.Kind.APP -> "An app or a browser calling itself “${a.name}”"
            DeviceAsking.Kind.AGENT -> "An agent calling itself “${a.name}”"
        }
        return Screen("Let “${a.name}” in?", listOfNotNull(
            "$what asks to use your library.",
            a.changes.takeIf { it.isNotEmpty() }?.let { "It could change ${it.joinToString(", ")}." },
            a.suggests.takeIf { it.isNotEmpty() }?.let { "It could suggest changes to ${it.joinToString(", ")}; you approve them." },
            readOnly(a.reads, a.changes, a.suggests).takeIf { it.isNotEmpty() }?.let { "It could read ${it.joinToString(", ")}." },
            a.endsMs?.let { "Its access ends ${onDay(it, nowMs)}." } ?: "Its access has no end until you remove it.",
            "Only let it in if you just asked for this on your own device."))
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
        LetInProblem.KeyRequest -> "That code asks to become a key of your library. The computer that has your library’s key takes it with colophon."
        LetInProblem.CodeNotFound -> "No device is showing that code now. Check it on the other device, or show a new one there: codes last 10 minutes."
        LetInProblem.CannotReachHome -> "Couldn’t reach your library’s home to look up that code. Check that you’re online, then try again."
        is LetInProblem.Ended -> "That request ended ${onDay(p.atMs, nowMs)}. On the other device, ask again for a new code."
    }

    fun confirmRemoveDevice(d: LibraryDevice): Screen = Screen("Remove “${d.name}”?", listOfNotNull(
        "It can’t open your library after this. What it already added stays in your library.",
        d.keyId?.let { "Its key goes with it, so it can’t change your library’s keys or homes either." }))

    fun confirmRemoveKey(k: LibraryKey): Screen = Screen("Remove “${k.name}”?", listOf(
        "It won’t open your library or change its keys after this. Your other keys keep working."))

    fun confirmEndAccess(a: LibraryAccess): Screen = Screen("End access for “${a.name}”?", listOf(
        "It can’t read or change your library after this. What it already changed stays."))

    fun confirmRemoveHome(h: LibraryHome): Screen = Screen("Remove “${h.name}”?", listOf(
        "Your devices stop syncing through it. Your library stays on your devices and your other homes."))

    fun confirmStopAsking(): Screen = Screen("Stop asking?", listOf(
        "The request is forgotten on $thisDevice. To use your library here later, ask again or use your passkey."))

    fun confirmLeave(unsentItems: Int?): Screen = Screen("Leave your library on $thisDevice?", listOfNotNull(
        "$appName stops opening your library here. Your other devices and apps keep it.",
        unsentItems?.takeIf { it > 0 }?.let { "${count(it).capitalized()} here haven’t reached your library’s home yet. Leaving removes them from $thisDevice." }))
}
