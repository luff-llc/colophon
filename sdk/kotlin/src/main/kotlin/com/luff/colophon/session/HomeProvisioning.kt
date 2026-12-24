package com.luff.colophon.session

import com.luff.colophon.Header
import com.luff.colophon.HttpMethod
import com.luff.colophon.HttpRequest

/**
 * A reference home's own provisioning API, the twin of Swift's `HomeProvisioning`: libraries live at
 * `<origin>/v1/libraries/<library>`, and `POST <origin>/v1/provision` asks the home to make a library's slot. The answer
 * is the home's signed request, which the library flow hands on as is before it registers a passkey.
 */
class HomeProvisioning(
    origin: String,
    /** Sent as `Authorization: Bearer` when the home's door is gated. Apps answer with one only in debug builds. */
    private val bearerToken: () -> String? = { null },
    /**
     * The one proof of purchase a paid home checks (an App Store transaction), sent as `X-Colophon-Entitlement`. Opaque
     * here; called on each request.
     */
    private val entitlement: (suspend () -> String?)? = null,
    private val transport: HomeTransport = HttpHomeTransport(),
) {
    val origin: String = origin.trimEnd('/')

    /** Where [account]'s library lives on this home. */
    fun libraryAddress(account: String): String = "$origin/v1/libraries/$account"

    /**
     * Asks the home to make the slot for [account] at [home] and returns the home's signed answer. Any answer but 200 is
     * a [ProvisionRefusal], with what the home named and when to come back.
     */
    suspend fun request(account: String, home: String): ByteArray {
        val base = home.trimEnd('/')
        if (base != libraryAddress(account)) throw SessionError.InvalidCommand("That address is not one of this home’s libraries.")
        val headers = listOfNotNull(
            Header("Content-Type", "application/json"),
            bearerToken()?.takeIf { it.isNotEmpty() }?.let { Header("Authorization", "Bearer $it") },
            entitlement?.invoke()?.takeIf { it.isNotEmpty() }?.let { Header("X-Colophon-Entitlement", it) },
        )
        val body = Json.write(mapOf("slot" to account, "base" to base, "account" to account)).toByteArray()
        val answer = transport.send(HttpRequest(0uL, "", HttpMethod.POST, "$origin/v1/provision", headers, body))
        val status = answer.status.toInt()
        if (status != 200) {
            val refusal = HomeRefusal.of(status, answer.headers, answer.body)
            throw ProvisionRefusal(status, refusal?.code, refusal?.retryAfterSeconds)
        }
        return answer.body
    }

    /** Settings whose default home is this one. */
    fun settings(appName: String, homeLabel: String, relyingParty: String, itemCount: ((ColophonSession) -> Int)? = null): LibraryFlowSettings =
        LibraryFlowSettings(appName, relyingParty, homeFor = ::libraryAddress, homeLabel = homeLabel, homeRequest = ::request,
            itemCount = itemCount)
}
