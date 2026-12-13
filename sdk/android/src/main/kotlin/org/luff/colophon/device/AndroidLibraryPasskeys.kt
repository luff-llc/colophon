package org.luff.colophon.device

import android.content.Context
import com.luff.colophon.session.AsyncKeyProvider
import com.luff.colophon.session.LibraryPasskeys
import com.luff.colophon.session.PasskeyAuthenticator
import com.luff.colophon.session.RegisteredPasskey
import org.luff.colophon.keys.CredentialClient
import org.luff.colophon.keys.CredentialManagerPasskeys
import org.luff.colophon.keys.KeyOutcome
import org.luff.colophon.keys.PasskeyProvider
import org.luff.colophon.keys.appPasskeyOrigins
import org.luff.colophon.keys.keyOutcome
import org.luff.colophon.session.PasskeyController

/**
 * The library's passkeys through Credential Manager, for `DeviceLibraryFlow`: the one passkey path for LUFF apps on
 * Android. [credentials] must reach the activity in front (Credential Manager shows its sheet there), for example
 * `CredentialManagerAdapter(activity)` refreshed as activities come and go.
 */
class AndroidLibraryPasskeys(
    context: Context,
    private val relyingParty: String,
    private val credentials: CredentialClient,
) : LibraryPasskeys {
    private val origins = appPasskeyOrigins(context.applicationContext) + "https://$relyingParty"

    override suspend fun register(account: String, name: String): RegisteredPasskey {
        val passkey = PasskeyProvider.register(relyingParty, "LUFF", PasskeyProvider.userID(account), name, credentials)
        return RegisteredPasskey(PasskeyController(passkey, origins), passkey.descriptor())
    }

    override fun authenticator(): PasskeyAuthenticator = CredentialManagerPasskeys(relyingParty, credentials)

    override fun restore(descriptor: ByteArray): AsyncKeyProvider = PasskeyController(PasskeyProvider.restore(descriptor, credentials), origins)

    override fun isCancellation(error: Throwable): Boolean = keyOutcome(error) == KeyOutcome.CANCELLED
    override fun isMissing(error: Throwable): Boolean = keyOutcome(error) == KeyOutcome.CREDENTIAL_MISSING
}
