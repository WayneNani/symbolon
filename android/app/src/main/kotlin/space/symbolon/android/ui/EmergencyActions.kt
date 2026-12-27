package space.symbolon.android.ui

import kotlinx.coroutines.Job
import space.symbolon.android.core.EmergencyRequest
import space.symbolon.android.core.EmergencyTrust
import space.symbolon.android.core.EmergencyView
import space.symbolon.android.core.ErrorCode

/*
 * Emergency access (spec/12), as EmergencyCard of the desktop app: who can open this account together, for whom this
 * account is a trustee, and the requests. The owner's account opens on the desktop only. The state is in [SharingState].
 */

sealed interface EmergencyScreen : Screen {
    data object Overview : EmergencyScreen
    data object Setup : EmergencyScreen
}

/** A step that lets somebody into an account, or nobody any more; it waits for the user's yes. */
sealed interface EmergencyConfirm : Confirm {
    data object Revoke : EmergencyConfirm
    data class Request(val trust: EmergencyTrust) : EmergencyConfirm
    data class Approve(val request: EmergencyRequest) : EmergencyConfirm {
        override val check: String get() = EmergencyTexts.tried(request)
    }
}

/** The waiting periods to choose from, in days, and the fewest trustees: nobody opens the account alone (spec/12 EA-2). */
val WAIT_DAYS = listOf(3, 7, 14, 30, 60, 90)
const val FEWEST_TRUSTEES = 2

/** This account can ask [t] for access: its terms are known and no request of its own is open. */
fun EmergencyView.mayRequest(t: EmergencyTrust): Boolean =
    t in trusts && t.threshold > 0 && requests.none { it.state == "mine" && it.ownerId == t.id }

/** The emergency access while its screen shows it. */
private fun AppViewModel.shownEmergency(): EmergencyView? =
    state.value.sharing.emergency?.takeIf { state.value.screen == EmergencyScreen.Overview }

/** Opens the emergency access, or loads it again. */
fun AppViewModel.openEmergency(): Job = launch {
    val from = state.value.screen
    val v = call { backend.emergency() } ?: return@launch
    if (state.value.screen == from) goTo(EmergencyScreen.Overview) { it.copy(sharing = SharingState(emergency = v)) }
}

fun AppViewModel.openEmergencySetup(): Job = launch {
    if (shownEmergency()?.setup != null) return@launch
    val l = call { backend.contacts() } ?: return@launch
    if (shownEmergency() != null) show { it.copy(screen = EmergencyScreen.Setup, sharing = it.sharing.copy(contacts = l)) }
}

/** Gives the compared contacts [ids] a share each: [threshold] of them together open the account after [days]. */
fun AppViewModel.setupEmergency(ids: List<String>, threshold: Int, days: Int): Job = launch {
    if (state.value.screen != EmergencyScreen.Setup) return@launch
    val done = call { backend.setupEmergency(ids, threshold, days) } != null
    if (done) say(EmergencyTexts.FINISHED)
    reloadSharing()
    // A setup that broke off is there too, and the overview offers to finish it.
    val left = done || state.value.sharing.emergency?.setup != null
    if (left && state.value.screen == EmergencyScreen.Setup) leaveTo(EmergencyScreen.Overview)
}

fun AppViewModel.finishEmergency(): Job = launch {
    if (call { backend.finishEmergency() } != null) say(EmergencyTexts.FINISHED)
    reloadSharing()
}

/** Asks before the own emergency access ends, which also refuses the requests against this account. */
fun AppViewModel.askRevokeEmergency() {
    if (shownEmergency() != null) action().show { it.copy(confirm = EmergencyConfirm.Revoke) }
}

fun AppViewModel.askRequestEmergency(t: EmergencyTrust) {
    if (shownEmergency()?.mayRequest(t) == true) action().show { it.copy(confirm = EmergencyConfirm.Request(t)) }
}

fun AppViewModel.askApproveEmergency(r: EmergencyRequest) {
    if (r.state != "ready" || shownEmergency()?.requests?.contains(r) != true) return
    action().show { it.copy(confirm = EmergencyConfirm.Approve(r)) }
}

/** The step the user confirmed. */
internal suspend fun AppViewModel.changeEmergency(a: AppViewModel.Action, c: EmergencyConfirm): Unit = with(a) {
    when (c) {
        EmergencyConfirm.Revoke -> call { backend.revokeEmergency() }?.let { say(EmergencyTexts.REVOKED) }
        is EmergencyConfirm.Request -> call { backend.requestEmergency(c.trust.id) }?.let { say(EmergencyTexts.REQUESTED) }
        is EmergencyConfirm.Approve ->
            call({ if (it.code == ErrorCode.CHANGED) EmergencyTexts.CHANGED else AppViewModel.messageOf(it) }) {
                backend.approveEmergency(c.request.id, c.request.hash)
            }?.let { say(EmergencyTexts.APPROVED) }
    }
    reloadSharing() // also after a failure: a veto the server refused has removed the emergency access all the same
    refreshOverview()
}
