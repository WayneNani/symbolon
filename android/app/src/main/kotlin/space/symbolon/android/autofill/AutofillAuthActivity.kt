package space.symbolon.android.autofill

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.inline.InlinePresentationSpec
import space.symbolon.android.SymbolonApp
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.LockState

/**
 * The step between a fill request and the values (spec/04 AF-6, AF-7): unlocks the app if needed (the Keystore
 * prompt), then either answers the locked response with the candidates ([MODE_UNLOCK]) or gives the values of
 * the one login the user picked ([MODE_PICK]); the core checks the target again before it releases the secret.
 * The candidates after an unlock go to the keyboard as well when the fill request asked for inline suggestions
 * (AF-9): the request's limit and specs ride along in the intent. Started only through the service's immutable
 * PendingIntents; not exported.
 */
class AutofillAuthActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val mode = intent.getStringExtra(EXTRA_MODE)
        val target = targetOf(intent)
        val password = intent.autofillId(EXTRA_PASSWORD_ID)
        if (target == null || password == null) return finishCancelled()
        val fields = FillFields(intent.autofillId(EXTRA_USERNAME_ID), password)
        val itemId = intent.getStringExtra(EXTRA_ITEM_ID)
        val backend = (application as SymbolonApp).backend
        Thread {
            val result: Intent? = try {
                if (backend.lockState.value == LockState.LOCKED) backend.unlock()
                when (mode) {
                    MODE_UNLOCK -> Intent().putExtra(
                        AutofillManager.EXTRA_AUTHENTICATION_RESULT,
                        SymbolonAutofillService.candidatesResponse(
                            this, target, fields, backend.autofillCandidates(target), inlineOf(intent),
                        ),
                    )
                    MODE_PICK -> itemId?.let { dataset(target, fields, it) }
                    else -> null
                }
            } catch (e: BackendException) {
                null
            }
            runOnUiThread {
                if (result == null) finishCancelled() else {
                    setResult(RESULT_OK, result)
                    finish()
                }
            }
        }.start()
    }

    @Suppress("DEPRECATION") // Dataset.Builder() and setValue: the API of Android 11 and 12
    private fun dataset(target: AutofillTarget, fields: FillFields, itemId: String): Intent {
        val login = (application as SymbolonApp).backend.autofillLogin(itemId, target)
        val ds = Dataset.Builder()
        fields.username?.let { ds.setValue(it, AutofillValue.forText(login.username)) }
        ds.setValue(fields.password, AutofillValue.forText(login.password))
        return Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, ds.build())
    }

    private fun finishCancelled() {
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
        private const val EXTRA_USERNAME_ID = "username"
        private const val EXTRA_PASSWORD_ID = "password"
        private const val EXTRA_INLINE_MAX = "inlineMax"
        private const val EXTRA_INLINE_SPECS = "inlineSpecs"

        fun intent(
            ctx: Context,
            mode: String,
            target: AutofillTarget,
            fields: FillFields,
            itemId: String?,
            inline: InlineRequest?,
        ): Intent =
            Intent(ctx, AutofillAuthActivity::class.java).apply {
                putExtra(EXTRA_MODE, mode)
                when (target) {
                    is AutofillTarget.Web -> putExtra(EXTRA_WEB, target.origin)
                    is AutofillTarget.App -> putExtra(EXTRA_APP, target.packageName)
                }
                fields.username?.let { putExtra(EXTRA_USERNAME_ID, it) }
                putExtra(EXTRA_PASSWORD_ID, fields.password)
                itemId?.let { putExtra(EXTRA_ITEM_ID, it) }
                inline?.let {
                    putExtra(EXTRA_INLINE_MAX, it.maxCount)
                    putParcelableArrayListExtra(EXTRA_INLINE_SPECS, ArrayList(it.specs))
                }
            }

        private fun inlineOf(i: Intent): InlineRequest? {
            val specs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                i.getParcelableArrayListExtra(EXTRA_INLINE_SPECS, InlinePresentationSpec::class.java)
            } else {
                @Suppress("DEPRECATION")
                i.getParcelableArrayListExtra<InlinePresentationSpec>(EXTRA_INLINE_SPECS)
            } ?: return null
            return InlineRequest(i.getIntExtra(EXTRA_INLINE_MAX, 0), specs)
        }

        private fun Intent.autofillId(name: String): AutofillId? =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                getParcelableExtra(name, AutofillId::class.java)
            } else {
                @Suppress("DEPRECATION")
                getParcelableExtra(name)
            }

        private fun targetOf(i: Intent): AutofillTarget? {
            i.getStringExtra(EXTRA_WEB)?.let { return AutofillTarget.Web(it) }
            return i.getStringExtra(EXTRA_APP)?.let { AutofillTarget.App(it) }
        }
    }
}
