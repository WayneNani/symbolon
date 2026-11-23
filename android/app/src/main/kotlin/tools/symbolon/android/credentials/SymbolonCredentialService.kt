package tools.symbolon.android.credentials

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import tools.symbolon.android.R
import tools.symbolon.android.SymbolonApp
import tools.symbolon.android.core.AutofillTarget
import tools.symbolon.android.core.BackendException
import tools.symbolon.android.core.LockState
import tools.symbolon.android.core.VaultBackend

/**
 * Credential Manager provider for passwords (Android 14+, AP 3.4). A request is matched against the calling
 * app's package name only (androidapp://<package>, spec/04 AF-4): the provider never trusts an origin that a
 * browser reports, because CallingAppInfo.getOrigin needs an allowlist of privileged browsers with their signing
 * certificates, which the app does not ship yet (OI-88). The entries carry user names only; the password of the
 * picked entry comes from [CredentialActivity] after the core checked the match again (AF-6). Passkeys are not
 * offered (OI-86); nothing is created through the provider.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class SymbolonCredentialService : CredentialProviderService() {
    private val worker = Executors.newSingleThreadExecutor()

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val pkg = request.callingAppInfo?.packageName
        val options = request.beginGetCredentialOptions.filterIsInstance<BeginGetPasswordOption>()
        if (pkg.isNullOrEmpty() || pkg == packageName || options.isEmpty()) {
            callback.onResult(BeginGetCredentialResponse())
            return
        }
        val backend = (application as SymbolonApp).backend
        if (backend.lockState.value == LockState.LOCKED) {
            val unlock = AuthenticationAction(
                getString(R.string.unlock_title),
                pending(this, CredentialActivity.intent(this, CredentialActivity.MODE_UNLOCK, pkg, null)),
            )
            callback.onResult(BeginGetCredentialResponse(authenticationActions = listOf(unlock)))
            return
        }
        worker.execute {
            if (cancellationSignal.isCanceled) return@execute
            callback.onResult(entries(this, backend, pkg, options))
        }
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        callback.onError(CreateCredentialUnsupportedException())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private val requestCodes = AtomicInteger(1)

        /** One password entry per login of the calling app; empty when the core is locked or nothing matches. */
        fun entries(
            ctx: Context,
            backend: VaultBackend,
            pkg: String,
            options: List<BeginGetPasswordOption>,
        ): BeginGetCredentialResponse {
            val candidates = try {
                backend.autofillCandidates(AutofillTarget.App(pkg))
            } catch (e: BackendException) {
                emptyList()
            }
            val list = mutableListOf<CredentialEntry>()
            for (option in options) {
                for (c in candidates) {
                    val intent = CredentialActivity.intent(ctx, CredentialActivity.MODE_PICK, pkg, c.itemId)
                    list += PasswordCredentialEntry.Builder(ctx, c.username.ifEmpty { c.title }, pending(ctx, intent), option)
                        .setDisplayName(c.title)
                        .build()
                }
            }
            return BeginGetCredentialResponse(credentialEntries = list)
        }

        fun pending(ctx: Context, intent: Intent): PendingIntent = PendingIntent.getActivity(
            ctx, requestCodes.getAndIncrement(), intent,
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE,
        )
    }
}
