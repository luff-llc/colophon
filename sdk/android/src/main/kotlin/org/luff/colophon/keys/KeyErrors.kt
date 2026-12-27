package org.luff.colophon.keys

import com.luff.colophon.session.KeyCustodyException
import java.util.concurrent.CancellationException

/** Portable outcomes from Android platform key operations. */
enum class KeyOutcome(val value: String) {
    CANCELLED("cancelled"), PRESENCE_FAILED("presenceFailed"), UNSUPPORTED_HERE("unsupportedHere"),
    CREDENTIAL_MISSING("credentialMissing"), HARDWARE_UNAVAILABLE("hardwareUnavailable"),
}

private class PlatformKeyFailure(val outcome: KeyOutcome, detail: String) : Exception(detail)

/** Read a portable provider outcome. */
fun keyOutcome(error: Throwable): KeyOutcome? =
    if (error is KeyCustodyException.NoSecureHardware) KeyOutcome.HARDWARE_UNAVAILABLE else (error as? PlatformKeyFailure)?.outcome

internal fun keyFailure(outcome: KeyOutcome, detail: String): Nothing =
    throw PlatformKeyFailure(outcome, detail)

internal inline fun <T> keyCall(block: () -> T): T = try { block() } catch (error: Exception) {
    if (keyOutcome(error) != null) throw error
    var cause: Throwable? = error
    var outcome = KeyOutcome.HARDWARE_UNAVAILABLE
    while (cause != null) {
        when {
            cause is CancellationException -> { outcome = KeyOutcome.CANCELLED; break }
            cause.javaClass.simpleName in setOf("UserNotAuthenticatedException", "KeyPermanentlyInvalidatedException") -> {
                outcome = KeyOutcome.PRESENCE_FAILED; break
            }
        }
        cause = cause.cause
    }
    keyFailure(outcome, error.message ?: "Key operation failed")
}
