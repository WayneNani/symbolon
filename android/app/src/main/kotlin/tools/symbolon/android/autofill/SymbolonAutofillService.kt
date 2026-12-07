package tools.symbolon.android.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.InlinePresentation
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import tools.symbolon.android.R
import tools.symbolon.android.SymbolonApp
import tools.symbolon.android.core.AutofillTarget
import tools.symbolon.android.core.BackendException
import tools.symbolon.android.core.Candidate
import tools.symbolon.android.core.LockState
import tools.symbolon.android.platform.PackageSigners
import tools.symbolon.android.ui.MainActivity

/**
 * The autofill service (AP 3.4, spec/04 §1.2). A fill request gets, for a login form of a target the core
 * matches, one dataset per matching login with title and user name only; each dataset is locked behind
 * [AutofillAuthActivity], which fetches the secret of the picked login only (AF-6). A locked app answers with a
 * single "unlock" entry. Every response carries a [SaveInfo] for the password field (and the user-name field): after
 * a sign-in with new values the system offers to save them, and [onSaveRequest] hands them to [SaveActivity] through
 * [PendingSaves] (OI-89). When the keyboard asks for inline suggestions, every entry is offered there too, with the
 * same text and behind the same pick (AF-9, [FillPlan]).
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
        // Null when the keyboard shows no inline suggestions: the dropdown only.
        val inline = request.inlineSuggestionsRequest?.let {
            InlineRequest(it.maxSuggestionCount, it.inlinePresentationSpecs)
        }
        if (backend.lockState.value == LockState.LOCKED) {
            callback.onSuccess(unlockResponse(this, target, fields, inline))
            return
        }
        worker.execute {
            val candidates = try {
                backend.autofillCandidates(target)
            } catch (e: BackendException) {
                emptyList()
            }
            if (cancel.isCanceled) return@execute
            callback.onSuccess(candidatesResponse(this, target, fields, candidates, inline))
        }
    }

    /**
     * The user signed in with values that no dataset filled: the target is resolved again from the request's
     * structure (as for filling, AF-2), the typed values go into [PendingSaves], and [SaveActivity] asks where to save
     * them. Nothing is written before the user confirms there.
     */
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess()
        val form = FieldClassifier.classify(Structure.nodes(structure)) ?: return callback.onSuccess()
        val requester = structure.activityComponent.packageName
        val target = TargetResolver.resolve(requester, form.webDomain, form.webScheme, packageName) {
            PackageSigners.of(packageManager, requester)
        } ?: return callback.onSuccess()
        val values = Structure.values(structure, setOfNotNull(form.username, form.password))
        val password = values[form.password].orEmpty()
        if (password.isEmpty()) return callback.onSuccess()
        val username = form.username?.let { values[it] }.orEmpty()
        val token = PendingSaves.put(PendingSave(target, username, password))
        callback.onSuccess(sender(this, SaveActivity.intent(this, token)))
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private val requestCodes = AtomicInteger(1)

        /**
         * The response of a locked app: one entry that unlocks and then offers the candidates (AF-7); in the keyboard
         * too if it asked for inline suggestions. The keyboard's request travels to [AutofillAuthActivity], whose
         * list of candidates follows it as well.
         */
        @Suppress("DEPRECATION") // setAuthentication(ids, sender, RemoteViews, InlinePresentation): Android 11 and 12
        fun unlockResponse(
            ctx: Context,
            target: AutofillTarget,
            fields: FillFields,
            inline: InlineRequest?,
        ): FillResponse {
            val e = FillPlan.unlock(ctx.getString(R.string.unlock_title), inline?.offer())
            val intent =
                AutofillAuthActivity.intent(ctx, AutofillAuthActivity.MODE_UNLOCK, target, fields, null, inline)
            return FillResponse.Builder()
                .setAuthentication(
                    fields.ids(), sender(ctx, intent), presentation(ctx, e.label), inlinePresentation(ctx, e, inline),
                )
                .setSaveInfo(saveInfo(fields))
                .build()
        }

        /** Asks the system to offer saving when the user leaves the form with a password (OI-89). */
        fun saveInfo(fields: FillFields): SaveInfo {
            val type = if (fields.username == null) {
                SaveInfo.SAVE_DATA_TYPE_PASSWORD
            } else {
                SaveInfo.SAVE_DATA_TYPE_PASSWORD or SaveInfo.SAVE_DATA_TYPE_USERNAME
            }
            val b = SaveInfo.Builder(type, arrayOf(fields.password)).setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            fields.username?.let { b.setOptionalIds(arrayOf(it)) }
            return b.build()
        }

        /**
         * One dataset per candidate, each behind its own pick in [AutofillAuthActivity] (AF-6), and the save info
         * (also without a candidate). With the keyboard's inline request each dataset also gets an inline
         * presentation, unless [FillPlan] keeps them all in the dropdown (AF-9).
         */
        @Suppress("DEPRECATION") // Dataset.Builder(RemoteViews), setValue, setInlinePresentation: Android 11 and 12
        fun candidatesResponse(
            ctx: Context,
            target: AutofillTarget,
            fields: FillFields,
            candidates: List<Candidate>,
            inline: InlineRequest?,
        ): FillResponse {
            val b = FillResponse.Builder().setSaveInfo(saveInfo(fields))
            for (e in FillPlan.candidates(candidates, inline?.offer())) {
                val p = presentation(ctx, e.label)
                val intent =
                    AutofillAuthActivity.intent(ctx, AutofillAuthActivity.MODE_PICK, target, fields, e.itemId, null)
                val ds = Dataset.Builder(p)
                inlinePresentation(ctx, e, inline)?.let { ds.setInlinePresentation(it) }
                fields.ids().forEach { ds.setValue(it, null, p) }
                ds.setAuthentication(sender(ctx, intent))
                b.addDataset(ds.build())
            }
            return b.build()
        }

        /**
         * The inline presentation of [entry] with the keyboard's spec that [FillPlan] chose, or null for the
         * dropdown only. It shows exactly the dropdown's text and sets no slice hints: the hints are the only part
         * of a presentation the keyboard reads; the text is drawn by the platform's renderer (AF-9).
         */
        private fun inlinePresentation(ctx: Context, entry: FillEntry, inline: InlineRequest?): InlinePresentation? {
            val spec = entry.inlineSpec?.let { inline?.specs?.get(it) } ?: return null
            val content = InlineSuggestionUi.newContentBuilder(attribution(ctx))
                .setTitle(entry.title)
                .setContentDescription(entry.label)
            entry.subtitle?.let { content.setSubtitle(it) }
            // Through the public interface: the class's own getSlice is marked library-internal (RestrictedApi).
            val built: UiVersions.Content = content.build()
            return InlinePresentation(built.slice, spec, false)
        }

        /**
         * What a long press on an inline suggestion opens (the slice requires one): the app's start screen, as from
         * the launcher (locked or unlocked as the app is). One PendingIntent, reused for every suggestion.
         */
        private fun attribution(ctx: Context): PendingIntent = PendingIntent.getActivity(
            ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        fun sender(ctx: Context, intent: Intent) = PendingIntent.getActivity(
            ctx, requestCodes.getAndIncrement(), intent,
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        ).intentSender

        fun presentation(ctx: Context, text: String): RemoteViews =
            RemoteViews(ctx.packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, text)
            }
    }
}

/**
 * The keyboard's inline request as far as a response needs it (AF-9): its limit and its presentation specs. It goes
 * along to [AutofillAuthActivity] so that the list after the unlock is shown inline as well.
 */
class InlineRequest(val maxCount: Int, val specs: List<InlinePresentationSpec>) {
    /** The limit and, per spec, whether its style supports the inline UI version this app draws with. */
    fun offer() =
        InlineOffer(maxCount, specs.map { UiVersions.INLINE_UI_VERSION_1 in UiVersions.getVersions(it.style) })
}

/** The fields of a login form: the user-name field (if any) and the password field. */
data class FillFields(val username: AutofillId?, val password: AutofillId) {
    fun ids(): Array<AutofillId> = listOfNotNull(username, password).toTypedArray()
}
