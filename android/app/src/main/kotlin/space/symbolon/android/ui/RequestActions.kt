package space.symbolon.android.ui

import kotlinx.coroutines.Job
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.CreatedLink
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.RequestDraft
import space.symbolon.android.core.RequestLinkInfo
import space.symbolon.android.core.Submission

/*
 * The links of the account, as LinksView of the desktop app: what came in for its requests (spec/18), the requests, and the
 * share links (spec/08). Links go to the clipboard in the core and are never shown.
 */

/** Field [index] of answer [seq] to a request. */
data class AnswerField(val requestId: String, val seq: Int, val index: Int)

/** A step of a request that waits for the user's yes. */
sealed interface RequestConfirm : Confirm {
    data class Accept(val answer: Submission) : RequestConfirm {
        override val input get() = Confirm.Input("Titel des neuen Eintrags", answer.purpose)
    }

    data class Discard(val answer: Submission) : RequestConfirm
    data class End(val request: RequestLinkInfo) : RequestConfirm
}

private fun AppViewModel.shows(s: Submission) = state.value.screen == Screen.Links && s in state.value.account.inbox

/** Opens the links; a server without request links still shows the shared ones. */
fun AppViewModel.openLinks(): Job = launch {
    val shares = call { backend.shareLinks() }
    val inbox = call { backend.requestInbox() }
    val requests = call { backend.requestLinks() }
    if (shares == null && inbox == null && requests == null) return@launch
    goTo(Screen.Links) {
        it.copy(links = shares.orEmpty(), account = AccountState(inbox = inbox.orEmpty(), requests = requests.orEmpty()))
    }
}

/** Loads what the page shows anew; the revealed values belong to the old answers. */
internal suspend fun AppViewModel.reloadLinks(a: AppViewModel.Action): Unit = with(a) {
    val shares = call { backend.shareLinks() } ?: return
    val inbox = call { backend.requestInbox() } ?: return
    val requests = call { backend.requestLinks() } ?: return
    show {
        if (it.screen != Screen.Links) return@show it
        it.copy(links = shares, account = AccountState(inbox = inbox, requests = requests))
    }
}

/** The core only touches the answer that the last inbox showed. */
private fun answerProblem(e: BackendException): String =
    if (e.code == ErrorCode.CHANGED) AccountTexts.ANSWER_CHANGED else AppViewModel.messageOf(e)

/** Shows or hides the concealed field [index] of [s]. */
fun AppViewModel.toggleAnswer(s: Submission, index: Int): Job = launch {
    val key = AnswerField(s.requestId, s.seq, index)
    if (key in state.value.account.revealed) {
        account(this) { it.copy(revealed = it.revealed - key) }
        return@launch
    }
    if (!shows(s)) return@launch
    val v = call(::answerProblem) { backend.revealSubmissionValue(s.requestId, s.seq, index) } ?: return@launch reloadLinks(this)
    account(this) { if (s in it.inbox) it.copy(revealed = it.revealed + (key to v)) else it }
}

/** Asks for a title before [s] becomes an item. */
fun AppViewModel.askAccept(s: Submission) {
    if (shows(s) && s.writable && !s.damaged) action().show { it.copy(confirm = RequestConfirm.Accept(s)) }
}

fun AppViewModel.askDiscard(s: Submission) {
    if (shows(s)) action().show { it.copy(confirm = RequestConfirm.Discard(s)) }
}

/** Asks before nobody can answer [r] any more. */
fun AppViewModel.askEndRequest(r: RequestLinkInfo) {
    if (r in state.value.account.requests && r.state == "active") action().show { it.copy(confirm = RequestConfirm.End(r)) }
}

/** The step of a request the user confirmed. */
internal suspend fun AppViewModel.changeRequest(a: AppViewModel.Action, c: RequestConfirm, typed: String): Unit = with(a) {
    when (c) {
        is RequestConfirm.Accept ->
            call(::answerProblem) { backend.acceptSubmission(c.answer.requestId, c.answer.seq, typed.trim()) }?.let { say("Übernommen.") }
        is RequestConfirm.Discard -> call { backend.discardSubmission(c.answer.requestId, c.answer.seq) }?.let { say("Verworfen.") }
        is RequestConfirm.End -> call { backend.revokeRequestLink(c.request.id) }?.let { say("Anfrage beendet.") }
    }
    reloadLinks(a) // also after a failure: the answer may be gone
}

/** Opens the form of a new request if there is a vault for the answers. */
fun AppViewModel.openNewRequest() {
    if (state.value.writableVaults.isEmpty()) {
        action().tell(AppViewModel.NO_VAULT)
        return
    }
    action().show { if (it.screen == Screen.Links) it.copy(screen = Screen.NewRequest, sharing = SharingState()) else it }
}

/** What stands on the form of a link when its address is the problem. */
internal fun linkProblem(code: ErrorCode): String? =
    if (code == ErrorCode.MAIL_ADDRESS || code == ErrorCode.NO_MAIL) AppViewModel.messageOf(code) else null

/**
 * Says that the link [c] is on the clipboard, and with an [email] that it must not go there (spec/18 MC-15): on its own
 * screen, or as a message if the user left [form] meanwhile. True if the form is still to be left.
 */
internal fun AppViewModel.linkCreated(a: AppViewModel.Action, form: Screen, c: CreatedLink, email: String, itemId: String?): Boolean = with(a) {
    val there = state.value.screen == form
    if (there && email.isNotEmpty()) {
        goTo(Screen.LinkSent(c, email, itemId)) { it.says(null) }
        return false
    }
    tell(Texts.linkCopied(c) + if (email.isEmpty()) "" else " Schick den Link nicht an $email.")
    return there
}

/** Creates the request [d] and copies its link. */
fun AppViewModel.createRequest(d: RequestDraft): Job = launch {
    val c = callOn(Screen.NewRequest, { if (it == ErrorCode.INVALID) AccountTexts.REQUEST_INVALID else linkProblem(it) }) {
        backend.createRequestLink(d)
    } ?: return@launch
    if (linkCreated(this, Screen.NewRequest, c, d.email.orEmpty(), null)) leaveTo(Screen.Links)
    reloadLinks(this)
}
