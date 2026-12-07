package space.symbolon.android.credentials

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.annotation.RequiresApi
import androidx.credentials.GetCredentialResponse
import androidx.credentials.PasswordCredential
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.PendingIntentHandler
import space.symbolon.android.SymbolonApp
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.LockState

/**
 * The step of the Credential Manager provider that needs the user: unlock ([MODE_UNLOCK], then the entries of the
 * target) or the password of the picked entry ([MODE_PICK]). The target derived again from the calling app of the
 * request (spec/04 AF-2) must be the one the entry was made for; the core checks the item against it again (AF-6).
 * Not exported.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class CredentialActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val target = targetOf(intent) ?: return cancel()
        val backend = (application as SymbolonApp).backend
        when (intent.getStringExtra(EXTRA_MODE)) {
            MODE_UNLOCK -> {
                val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) ?: return cancel()
                val caller = request.callingAppInfo ?: return cancel()
                if (SymbolonCredentialService.callerTarget(caller, packageName) != target) return cancel()
                val options = request.beginGetCredentialOptions.filterIsInstance<BeginGetPasswordOption>()
                work {
                    if (backend.lockState.value == LockState.LOCKED) backend.unlock()
                    Intent().also {
                        PendingIntentHandler.setBeginGetCredentialResponse(
                            it, SymbolonCredentialService.entries(this, backend, target, options),
                        )
                    }
                }
            }
            MODE_PICK -> {
                val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return cancel()
                if (SymbolonCredentialService.callerTarget(request.callingAppInfo, packageName) != target) return cancel()
                val itemId = intent.getStringExtra(EXTRA_ITEM_ID) ?: return cancel()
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
            else -> cancel()
        }
    }

    /** Runs [f] off the main thread (it may prompt and talk to the server) and finishes with its result. */
    private fun work(f: () -> Intent) {
        Thread {
            val result = try {
                f()
            } catch (e: BackendException) {
                Intent().also { PendingIntentHandler.setGetCredentialException(it, GetCredentialUnknownException()) }
            } catch (e: IllegalArgumentException) {
                Intent().also { PendingIntentHandler.setGetCredentialException(it, GetCredentialUnknownException()) }
            }
            runOnUiThread {
                setResult(RESULT_OK, result)
                finish()
            }
        }.start()
    }

    private fun cancel() {
        setResult(RESULT_CANCELED)
        finish()
    }

    companion object {
        const val MODE_UNLOCK = "unlock"
        const val MODE_PICK = "pick"
        private const val EXTRA_MODE = "mode"
        private const val EXTRA_WEB = "web"
        private const val EXTRA_APP = "app"
        private const val EXTRA_ITEM_ID = "item"

        fun intent(ctx: Context, mode: String, target: AutofillTarget, itemId: String?): Intent =
            Intent(ctx, CredentialActivity::class.java).apply {
                putExtra(EXTRA_MODE, mode)
                when (target) {
                    is AutofillTarget.Web -> putExtra(EXTRA_WEB, target.origin)
                    is AutofillTarget.App -> putExtra(EXTRA_APP, target.packageName)
                }
                itemId?.let { putExtra(EXTRA_ITEM_ID, it) }
            }

        private fun targetOf(i: Intent): AutofillTarget? {
            i.getStringExtra(EXTRA_WEB)?.let { return AutofillTarget.Web(it) }
            return i.getStringExtra(EXTRA_APP)?.let { AutofillTarget.App(it) }
        }
    }
}
