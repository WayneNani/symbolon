package tools.symbolon.android.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import tools.symbolon.android.R
import tools.symbolon.android.SymbolonApp
import tools.symbolon.android.core.AutofillTarget
import tools.symbolon.android.core.BackendException
import tools.symbolon.android.core.Candidate
import tools.symbolon.android.core.LockState
import tools.symbolon.android.platform.PackageSigners

/**
 * The autofill service (AP 3.4, spec/04 §1.2). A fill request gets, for a login form of a target the core
 * matches, one dataset per matching login with title and user name only; each dataset is locked behind
 * [AutofillAuthActivity], which fetches the secret of the picked login only (AF-6). A locked app answers with a
 * single "unlock" entry. Nothing is saved (no SaveInfo): new logins are created on another device for now (OI-89).
 */
class SymbolonAutofillService : AutofillService() {
    private val worker = Executors.newSingleThreadExecutor()

    override fun onFillRequest(request: FillRequest, cancel: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess(null)
        val form = FieldClassifier.classify(Structure.nodes(structure)) ?: return callback.onSuccess(null)
        val requester = structure.activityComponent.packageName
        val target = TargetResolver.resolve(requester, form.webDomain, form.webScheme, packageName) {
            PackageSigners.of(packageManager, requester)
        } ?: return callback.onSuccess(null)
        val backend = (application as SymbolonApp).backend
        val fields = FillFields(form.username, form.password)
        if (backend.lockState.value == LockState.LOCKED) {
            callback.onSuccess(unlockResponse(this, target, fields))
            return
        }
        worker.execute {
            val candidates = try {
                backend.autofillCandidates(target)
            } catch (e: BackendException) {
                emptyList()
            }
            if (cancel.isCanceled) return@execute
            callback.onSuccess(candidatesResponse(this, target, fields, candidates))
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onFailure(getString(R.string.autofill_no_match))
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private val requestCodes = AtomicInteger(1)

        /** The response of a locked app: one entry that unlocks and then offers the candidates. */
        @Suppress("DEPRECATION") // setAuthentication(ids, sender, RemoteViews): the API of Android 11 and 12
        fun unlockResponse(ctx: Context, target: AutofillTarget, fields: FillFields): FillResponse {
            val intent = AutofillAuthActivity.intent(ctx, AutofillAuthActivity.MODE_UNLOCK, target, fields, null)
            return FillResponse.Builder()
                .setAuthentication(fields.ids(), sender(ctx, intent), presentation(ctx, ctx.getString(R.string.unlock_title)))
                .build()
        }

        /** One dataset per candidate, each behind the pick activity; null when nothing matches. */
        @Suppress("DEPRECATION") // Dataset.Builder(RemoteViews) and setValue: the API of Android 11 and 12
        fun candidatesResponse(
            ctx: Context,
            target: AutofillTarget,
            fields: FillFields,
            candidates: List<Candidate>,
        ): FillResponse? {
            if (candidates.isEmpty()) return null
            val b = FillResponse.Builder()
            for (c in candidates) {
                val label = if (c.username.isEmpty()) c.title else "${c.title} · ${c.username}"
                val p = presentation(ctx, label)
                val intent = AutofillAuthActivity.intent(ctx, AutofillAuthActivity.MODE_PICK, target, fields, c.itemId)
                val ds = Dataset.Builder(p)
                fields.ids().forEach { ds.setValue(it, null, p) }
                ds.setAuthentication(sender(ctx, intent))
                b.addDataset(ds.build())
            }
            return b.build()
        }

        private fun sender(ctx: Context, intent: Intent) = PendingIntent.getActivity(
            ctx, requestCodes.getAndIncrement(), intent,
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        ).intentSender

        fun presentation(ctx: Context, text: String): RemoteViews =
            RemoteViews(ctx.packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, text)
            }
    }
}

/** The fields of a login form: the user-name field (if any) and the password field. */
data class FillFields(val username: AutofillId?, val password: AutofillId) {
    fun ids(): Array<AutofillId> = listOfNotNull(username, password).toTypedArray()
}
