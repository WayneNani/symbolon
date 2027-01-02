package space.symbolon.android.credentials

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.provider.PendingIntentHandler
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import kotlinx.coroutines.Dispatchers
import space.symbolon.android.SymbolonApp
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.LockState
import space.symbolon.android.platform.AsksFor
import space.symbolon.android.platform.Purpose

/**
 * The step of the Credential Manager provider that needs the user: unlock ([MODE_UNLOCK], then the entries of the
 * target), the password of the picked entry ([MODE_PICK]) or the sign-in with its passkey ([MODE_PASSKEY], spec/29). The
 * target derived again from the calling app of the request (spec/04 AF-2) must be the one the entry was made for; the core
 * checks the item against it again (AF-6).
 * Without something to mind it shows nothing of its own, else the page of [SignInScreen]. Not exported.
 */
class CredentialActivity : ComponentActivity(), AsksFor {
    private var signIn: SignInViewModel? = null

    override val purpose: Purpose? get() = signIn?.purpose

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val target = targetOf(intent) ?: return cancel()
        val backend = (application as SymbolonApp).backend
        val itemId = intent.getStringExtra(EXTRA_ITEM_ID)
        when (intent.getStringExtra(EXTRA_MODE)) {
            MODE_UNLOCK -> {
                val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) ?: return cancel()
                val caller = request.callingAppInfo ?: return cancel()
                if (SymbolonCredentialService.callerTarget(caller, packageName) != target) return cancel()
                work {
                    if (backend.lockState.value == LockState.LOCKED) backend.unlock()
                    Intent().also {
                        PendingIntentHandler.setBeginGetCredentialResponse(
                            it, SymbolonCredentialService.entries(this, backend, target, request.beginGetCredentialOptions),
                        )
                    }
                }
            }
            MODE_PICK -> {
                val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return cancel()
                if (SymbolonCredentialService.callerTarget(request.callingAppInfo, packageName) != target) return cancel()
                if (itemId == null) return cancel()
                work {
                    if (backend.lockState.value == LockState.LOCKED) backend.unlock()
                    val login = backend.autofillLogin(itemId, target)
                    Intent().also {
                        PendingIntentHandler.setGetCredentialResponse(
                            it, GetCredentialResponse(PasswordCredential(login.username, login.password)),
                        )
                    }
                }
            }
            MODE_PASSKEY -> {
                val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return cancel()
                val caller = SymbolonCredentialService.callerTarget(request.callingAppInfo, packageName)
                if (caller != target) return cancel()
                val passkey = request.credentialOptions.firstNotNullOfOrNull { it as? GetPublicKeyCredentialOption }
                    ?.let { passkeyRequest(caller, it.requestJson, it.clientDataHash) } ?: return cancel()
                val factory = viewModelFactory {
                    initializer {
                        SignInViewModel(backend, Dispatchers.IO, passkey, itemId, intent.getStringExtra(EXTRA_CREDENTIAL_ID))
                    }
                }
                val vm = ViewModelProvider(this, factory)[SignInViewModel::class.java].also { signIn = it }
                enableEdgeToEdge()
                setContent { SignInScreen(vm, done = { json -> answer { signedIn(json) } }, failed = { code -> answer { failed(code) } }) }
            }
            else -> cancel()
        }
    }

    /** Runs [f] off the main thread (it may prompt and talk to the server) and finishes with its result. */
    private fun work(f: () -> Intent) {
        Thread {
            val result = try {
                f()
            } catch (e: BackendException) {
                failed(e.code)
            } catch (e: IllegalArgumentException) { // a login without a password
                failed(ErrorCode.UNKNOWN)
            }
            runOnUiThread { answer { result } }
        }.start()
    }

    private fun signedIn(json: String) = Intent().also {
        PendingIntentHandler.setGetCredentialResponse(it, GetCredentialResponse(PublicKeyCredential(json)))
    }

    private fun failed(code: ErrorCode) = Intent().also {
        val reason = when (code) {
            ErrorCode.CANCELLED -> GetCredentialCancellationException()
            ErrorCode.NOT_FOUND, ErrorCode.LOCKED -> NoCredentialException()
            else -> GetCredentialUnknownException()
        }
        PendingIntentHandler.setGetCredentialException(it, reason)
    }

    private fun answer(result: () -> Intent) {
        setResult(RESULT_OK, result())
        finish()
    }

    private fun cancel() {
        setResult(RESULT_CANCELED)
        finish()
    }

    companion object {
        const val MODE_UNLOCK = "unlock"
        const val MODE_PICK = "pick"
        const val MODE_PASSKEY = "passkey"
        private const val EXTRA_MODE = "mode"
        private const val EXTRA_WEB = "web"
        private const val EXTRA_APP = "app"
        private const val EXTRA_ITEM_ID = "item"
        private const val EXTRA_CREDENTIAL_ID = "credential"

        fun intent(
            ctx: Context,
            mode: String,
            target: AutofillTarget,
            itemId: String? = null,
            credentialId: String? = null,
        ): Intent =
            Intent(ctx, CredentialActivity::class.java).apply {
                putExtra(EXTRA_MODE, mode)
                when (target) {
                    is AutofillTarget.Web -> putExtra(EXTRA_WEB, target.origin)
                    is AutofillTarget.App -> putExtra(EXTRA_APP, target.packageName)
                }
                itemId?.let { putExtra(EXTRA_ITEM_ID, it) }
                credentialId?.let { putExtra(EXTRA_CREDENTIAL_ID, it) }
            }

        private fun targetOf(i: Intent): AutofillTarget? {
            i.getStringExtra(EXTRA_WEB)?.let { return AutofillTarget.Web(it) }
            return i.getStringExtra(EXTRA_APP)?.let { AutofillTarget.App(it) }
        }
    }
}
