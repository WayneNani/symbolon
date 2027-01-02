package space.symbolon.android.credentials

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialOption
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import space.symbolon.android.R
import space.symbolon.android.autofill.BrowserAllowlist
import space.symbolon.android.autofill.TargetResolver
import space.symbolon.android.SymbolonApp
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.PasskeyRequest
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.platform.PackageSigners

/**
 * Credential Manager provider for passwords (AP 3.4) and the passkeys of websites (spec/29). The target of a request
 * (spec/04 AF-2) is the web origin for a browser of [BrowserAllowlist] whose signing certificate is pinned there (the origin comes from
 * CallingAppInfo.getOrigin with that allowlist), the calling app's package name for every other app
 * (androidapp://<package>, AF-4); an app with a listed browser's package name but another signature gets nothing.
 * The entries carry user names only; the password of the picked entry comes from [CredentialActivity] after the
 * core checked the match again (AF-6). Passkeys are for those browsers alone ([passkeyRequest]): nobody else gets an entry, the
 * unlock or a reason (PA-8, PA-10). Of what can be created, only they are taken, in [PasskeyActivity].
 */
class SymbolonCredentialService : CredentialProviderService() {
    private val worker = Executors.newSingleThreadExecutor()

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val target = request.callingAppInfo?.let { callerTarget(it, packageName) }
        if (target == null) return callback.onResult(BeginGetCredentialResponse())
        worker.execute {
            if (cancellationSignal.isCanceled) return@execute
            callback.onResult(
                try {
                    entries(this, (application as SymbolonApp).backend, target, request.beginGetCredentialOptions)
                } catch (e: BackendException) { // locked
                    val unlock = CredentialActivity.intent(this, CredentialActivity.MODE_UNLOCK, target)
                    BeginGetCredentialResponse(
                        authenticationActions = listOf(AuthenticationAction(getString(R.string.unlock_title), pending(this, unlock))),
                    )
                },
            )
        }
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val target = request.callingAppInfo?.let { callerTarget(it, packageName) }
        val passkey = (request as? BeginCreatePublicKeyCredentialRequest)
            ?.let { passkeyRequest(target, it.requestJson, it.clientDataHash) }
            ?: return callback.onResult(BeginCreateCredentialResponse())
        worker.execute {
            if (cancellationSignal.isCanceled) return@execute
            val entries = if (creates((application as SymbolonApp).backend, passkey)) {
                listOf(CreateEntry(getString(R.string.app_name), pending(this, Intent(this, PasskeyActivity::class.java))))
            } else {
                emptyList()
            }
            callback.onResult(BeginCreateCredentialResponse(entries))
        }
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

        /**
         * The target of a request of [info] (AF-2, [TargetResolver.resolveCaller]); null when nothing may be
         * offered, also when getOrigin refuses the browser that the pinned digests accepted.
         */
        fun callerTarget(info: CallingAppInfo, ownPackage: String): AutofillTarget? = try {
            TargetResolver.resolveCaller(info.packageName, { info.getOrigin(BrowserAllowlist.json()) }, ownPackage) {
                PackageSigners.of(info.signingInfo)
            }
        } catch (e: IllegalStateException) {
            null
        } catch (e: IllegalArgumentException) {
            null
        }

        /**
         * The entries for what a caller with [target] asks for: the logins of the target, and its passkeys with account, item and
         * vault (PA-12). Fails with [ErrorCode.LOCKED] if the core is locked and there may be some.
         */
        fun entries(
            ctx: Context,
            backend: VaultBackend,
            target: AutofillTarget,
            options: List<BeginGetCredentialOption>,
        ): BeginGetCredentialResponse {
            val list = options.flatMap { option ->
                when (option) {
                    is BeginGetPasswordOption -> unlocked { backend.autofillCandidates(target) }.orEmpty().map { c ->
                        val intent = CredentialActivity.intent(ctx, CredentialActivity.MODE_PICK, target, c.itemId)
                        PasswordCredentialEntry.Builder(ctx, c.username.ifEmpty { c.title }, pending(ctx, intent), option)
                            .setDisplayName(c.title)
                            .build()
                    }
                    is BeginGetPublicKeyCredentialOption -> {
                        val request = passkeyRequest(target, option.requestJson, option.clientDataHash)
                        request?.let { unlocked { backend.passkeys(it) } }?.choices.orEmpty().map { c ->
                            val intent =
                                CredentialActivity.intent(ctx, CredentialActivity.MODE_PASSKEY, target, c.itemId, c.credentialId)
                            PublicKeyCredentialEntry.Builder(ctx, accountOf(c), pending(ctx, intent), option)
                                .setDisplayName(placeOf(c))
                                .build()
                        }
                    }
                    else -> emptyList()
                }
            }
            return BeginGetCredentialResponse(credentialEntries = list)
        }

        /** The result of [f]; null if it fails for another reason than the lock. */
        private fun <T> unlocked(f: () -> T): T? = try {
            f()
        } catch (e: BackendException) {
            if (e.code == ErrorCode.LOCKED) throw e
            null
        }

        /** Whether the app has a question to ask for [request]; a locked one finds out after the unlock. */
        private fun creates(backend: VaultBackend, request: PasskeyRequest): Boolean = try {
            unlocked { backend.beginPasskey(request) }?.close() != null
        } catch (e: BackendException) {
            true
        }

        fun pending(ctx: Context, intent: Intent): PendingIntent = PendingIntent.getActivity(
            ctx, requestCodes.getAndIncrement(), intent,
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE,
        )
    }
}
