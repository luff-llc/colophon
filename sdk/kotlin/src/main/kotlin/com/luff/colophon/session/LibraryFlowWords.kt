package com.luff.colophon.session

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

/**
 * Every sentence the shared library screens show on Android, for one app on one device: the twin of Swift's
 * `LibraryFlowWords`. Words used: library, key, passkey, security key, device, home, access. [items] is what the app
 * keeps, mid-sentence ("podcasts"); [device] is the device's kind ("phone").
 */
class LibraryFlowWords(val appName: String, val items: String, val device: String = "phone", private val locale: Locale = Locale.getDefault()) {
    private val thisDevice get() = "this $device"
    private val capitalThisDevice get() = "This $device"
    class Screen(val title: String, val lines: List<String>)

    fun moment(ms: Long): String = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT).withLocale(locale)
        .withZone(ZoneId.systemDefault()).format(Instant.ofEpochMilli(ms))

    private fun names(apps: List<String>): String = when (apps.size) {
        0 -> "another LUFF app"
        1 -> apps[0]
        else -> apps.dropLast(1).joinToString(", ") + " or " + apps.last()
    }

    /** The screen for a state; null for [LibraryFlowState.Open] and [LibraryFlowState.Starting]. */
    fun screen(state: LibraryFlowState): Screen? = when (state) {
        LibraryFlowState.Starting, is LibraryFlowState.Open -> null
        LibraryFlowState.FirstOpen -> Screen("Your library", listOf(
            "Already have a library on another device? Use it here with your passkey, or ask that device to let $thisDevice in.",
            "New to LUFF? Start a library on $thisDevice. Nothing is sent anywhere until you add a passkey."))
        is LibraryFlowState.NeedsPasskey -> Screen("Your library is on $thisDevice",
            if (state.note.passkey == null && state.note.home == null) listOf(
                "${names(state.apps).replaceFirstChar { it.uppercase() }} has your library but no passkey yet. Open ${names(state.apps)}, add a passkey in Library, then come back here.")
            else listOf("${names(state.apps).replaceFirstChar { it.uppercase() }} already uses your library on $thisDevice. Use your passkey once to open it in $appName."))
        is LibraryFlowState.Waiting -> Screen("Let $thisDevice in", listOf(
            "On a device that has your library, open a LUFF app, choose Let a Device In in Library, and scan this code.",
            "On a computer that has your library’s key, run colophon approve with the request.",
            "Asked on ${moment(state.askedAtMs)}. The request stays open until it is let in or you start over."))
        is LibraryFlowState.ChooseLibrary -> Screen("Choose your library", listOf(
            "The LUFF apps on $thisDevice use different libraries. Choose the one $appName opens.") +
            state.choices.map { choice(it) })

        is LibraryFlowState.AppsNotAnswering -> Screen("Finding your library", listOf(
            "${names(state.apps).replaceFirstChar { it.uppercase() }} may already have your library, but didn’t answer. Open ${names(state.apps)} once, then try again.",
            "A new library here would stay separate from it."))
        is LibraryFlowState.Removed -> Screen("$capitalThisDevice was removed from your library", listOf(
            "What is already here stays on $thisDevice.",
            "You can ask a device that has your library to let $thisDevice back in, or leave and start again."))
        LibraryFlowState.Unreachable -> Screen("Can’t reach your library yet", listOf("Check that $thisDevice is online. Nothing here is lost."))
        is LibraryFlowState.OtherLibrary -> Screen("$appName has $items from another library", listOf(
            "$capitalThisDevice opens a different library. You can bring these $items into that library or keep them separate."))
        LibraryFlowState.Unavailable -> Screen("Couldn’t open your library", listOf("Nothing here is lost. Try again."))
    }

    /** One library to choose, named by the apps in it ("The library Taupe and Sepia use"). */
    fun choice(choice: LibraryChoice): String =
        "The library ${choice.apps.let { if (it.size <= 1) names(it) else it.dropLast(1).joinToString(", ") + " and " + it.last() }} ${if (choice.apps.size == 1) "uses" else "use"}"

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
        const val choose = "Open This Library"                 // choose(account)
        const val tryAgain = "Try Again"                       // start()
    }

    fun notice(kind: LibraryFlowNotice): String = when (kind) {
        LibraryFlowNotice.PASSKEY_CANCELLED -> "No passkey was used. Nothing changed."
        LibraryFlowNotice.PASSKEY_NOT_HERE -> "No passkey for your library is on $thisDevice. Use the device where you made it, or ask another device instead."
        LibraryFlowNotice.NO_PASSKEY_YET -> "Your library has no passkey yet. Add one in the app that made it, then try again."
        LibraryFlowNotice.PENDING -> "Your passkey is being added. Your library finishes it after its waiting time; $appName shows when it’s done."
        LibraryFlowNotice.NOT_AN_ADDRESS -> "That isn’t a whole library address. Copy the full line from Library on a device that has your library."
        LibraryFlowNotice.NOT_LET_IN_YET -> "Not let in yet. If the request was turned down, start over to ask again."
        LibraryFlowNotice.HOME_NOT_ANSWERING -> "Your library’s home isn’t answering. Your library is safe on $thisDevice. Try again in a moment."
        LibraryFlowNotice.HOME_BUSY -> "Your library’s home is busy. Try again in a moment."
        LibraryFlowNotice.COULD_NOT_FINISH -> "That didn’t finish. Nothing changed. Try again."
    }
}
