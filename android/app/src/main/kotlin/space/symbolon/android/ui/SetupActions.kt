package space.symbolon.android.ui

import kotlinx.coroutines.Job
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.RecoverySheet

/*
 * The way of this phone to an account (spec/05 §1, §4) beside the pairing: a new account, or an old one with a recovery
 * code. The core keeps one started setup in memory; leaving its screens drops it.
 */

/** The steps after the choice on [Screen.Setup]. The core is locked meanwhile, so each step carries what it shows. */
sealed interface SetupStep : Screen {
    data object Pair : SetupStep
    data object Create : SetupStep
    data object Recover : SetupStep
    data object KeyForm : SetupStep

    /** The sign-in with a security key to the account of [KeyForm]. */
    data class Key(val step: KeyStep = KeyStep()) : SetupStep

    /** The codes of the account that is created once one of them was typed back. */
    data class Codes(val sheet: RecoverySheet) : SetupStep

    /** The account the server names, to compare with the sheet before a code is typed. */
    data class Compare(val fingerprint: String) : SetupStep {
        override fun toString(): String = "Compare"
    }
}

/** Goes from the choice to the form of [step]. */
fun AppViewModel.chooseSetup(step: SetupStep) {
    if (state.value.screen == Screen.Setup) showSetup(step)
}

/** Leaves the setup: the core forgets what was started, and the choice shows. */
fun AppViewModel.cancelSetup(): Job = launch {
    if (state.value.screen !is SetupStep) return@launch
    showSetup(Screen.Setup)
    call { backend.cancelSetup() }
}

/** Prepares a new account at [server] and shows its codes. */
fun AppViewModel.startAccount(server: String, handle: String, deviceName: String, rpId: String, invite: String): Job = launch {
    if (state.value.screen != SetupStep.Create) return@launch
    val sheet = call({ if (it.code == ErrorCode.INVALID) AccountTexts.CREATE_INVALID else AppViewModel.messageOf(it) }) {
        backend.startAccount(server.trim(), handle.trim(), deviceName.trim(), rpId.trim(), invite.trim())
    } ?: return@launch
    showSetup(SetupStep.Codes(sheet))
}

/** Creates the account if [code] is one of the codes shown. */
fun AppViewModel.confirmAccount(code: String): Job = launch {
    if (state.value.screen !is SetupStep.Codes) return@launch
    val r = call({ if (it.code == ErrorCode.INVALID) AccountTexts.CREATE_REFUSED else AppViewModel.messageOf(it) }) {
        backend.confirmAccount(code.trim())
    }
    when {
        r == null -> begin() // the core dropped the account
        r.stored -> {
            enter()
            say(AccountTexts.CREATED)
        }
        r.attemptsLeft > 0 -> say(AccountTexts.wrongCode(r.attemptsLeft), Notice.Kind.ERROR)
        else -> {
            showSetup(Screen.Setup)
            say(AccountTexts.CREATE_DROPPED, Notice.Kind.ERROR)
        }
    }
}

/** Looks up the account to recover and shows its fingerprint. */
fun AppViewModel.startRecovery(server: String, handle: String, deviceName: String, rpId: String): Job = launch {
    if (state.value.screen != SetupStep.Recover) return@launch
    val fingerprint = call({ if (it.code == ErrorCode.INVALID) AccountTexts.RECOVER_INVALID else AppViewModel.messageOf(it) }) {
        backend.startRecovery(server.trim(), handle.trim(), deviceName.trim(), rpId.trim())
    } ?: return@launch
    showSetup(SetupStep.Compare(fingerprint))
}

/** Joins the account shown with a recovery [code]. The phone only reads then, so its confirmation comes next. */
fun AppViewModel.finishRecovery(code: String): Job = launch {
    if (state.value.screen !is SetupStep.Compare) return@launch
    var again = false
    val done = call({
        // The core keeps the recovery for another code, and when the user closed the system's prompt.
        again = it.code == ErrorCode.INVALID || it.code == ErrorCode.CANCELLED
        when (it.code) {
            ErrorCode.INVALID -> AccountTexts.CODE_INVALID
            ErrorCode.NOT_FOUND -> AccountTexts.RECOVER_ENDED
            else -> AppViewModel.messageOf(it)
        }
    }) { backend.finishRecovery(code.trim()) }
    if (done == null) {
        if (!again) begin()
        return@launch
    }
    joined(this)
}

/** This phone joined an account: it only reads until it is confirmed, so that comes next. */
internal suspend fun AppViewModel.joined(a: AppViewModel.Action): Unit = with(a) {
    enter()
    if (state.value.screen == Screen.Vault) confirmDevice()
}
