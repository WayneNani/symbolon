package space.symbolon.android.ui

import kotlinx.coroutines.Job
import space.symbolon.android.core.Account
import space.symbolon.android.core.AccountHistory
import space.symbolon.android.core.DeviceInfo
import space.symbolon.android.core.DeviceRemoval
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.RecoverySheet
import space.symbolon.android.core.RequestLinkInfo
import space.symbolon.android.core.Submission
import space.symbolon.android.push.PushStatus

/*
 * The own account (spec/05): the confirmation of this device without another one, the devices, the recovery codes and the
 * deletion. The state is in [AccountState].
 */

sealed interface AccountScreen : Screen {
    data object Devices : AccountScreen

    /** The codes of a new set, until one of them is typed back. */
    data object NewCodes : AccountScreen

    /** A new security key of the account. */
    data class AddKey(val step: KeyStep = KeyStep()) : AccountScreen

    /** Everything that ever had access, for the confirmation without another device (spec/05 CF-5). */
    data object Alone : AccountScreen
}

/** What the pages of the account and of its requests show; leaving them drops it all. */
data class AccountState(
    val info: Account? = null,
    val codes: RecoverySheet? = null,
    val history: AccountHistory? = null,
    /** The user recognises everything in [history]; a new history asks anew. */
    val recognised: Boolean = false,
    val inbox: List<Submission> = emptyList(),
    val requests: List<RequestLinkInfo> = emptyList(),
    /** The concealed values of [inbox] the user looks at. */
    val revealed: Map<AnswerField, String> = emptyMap(),
)

/** A step of the account that waits for the user's yes. */
sealed interface AccountConfirm : Confirm {
    data class Remove(val device: DeviceInfo, val removal: DeviceRemoval) : AccountConfirm
    data class Rename(val device: DeviceInfo) : AccountConfirm {
        override val input get() = Confirm.Input("Name", device.name, optional = false)
    }
    data class Delete(val account: Account) : AccountConfirm {
        override val input get() = Confirm.Input("Zur Bestätigung „${account.handle}“ eingeben", expected = account.handle)
    }

    /** The new security key [name], for whose origin nobody vouches. */
    data class Unconfirmed(val name: String) : AccountConfirm
}

/** The history allows the confirmation: the transparency log was read and does not contradict it. */
val AccountHistory.confirmable: Boolean get() = own == "exact" || own == "unwitnessed"

internal fun AppViewModel.account(a: AppViewModel.Action, change: (AccountState) -> AccountState) =
    a.show { it.copy(account = change(it.account)) }

/** Stops waiting for another device and lists everything that ever had access. */
fun AppViewModel.openAlone(): Job = launch {
    val from = state.value.screen
    val h = call { backend.accountHistory() } ?: return@launch
    if (state.value.screen != from) return@launch
    goTo(AccountScreen.Alone) { it.copy(account = AccountState(history = h), sharing = SharingState()) }
    cancelConfirmation()
}

fun AppViewModel.setRecognised(on: Boolean) {
    account(action()) { it.copy(recognised = on) }
}

/** Confirms this device by the history on screen (spec/05 CF-5). */
fun AppViewModel.confirmAlone(): Job = launch {
    val s = state.value.account
    val h = s.history?.takeIf { it.confirmable && s.recognised } ?: return@launch
    val done = callOn(AccountScreen.Alone, { if (it == ErrorCode.CHANGED) AccountTexts.HISTORY_CHANGED else null }) {
        backend.confirmByHistory(h.head, h.own)
    } != null
    if (done) {
        say(AccountTexts.CONFIRMED)
        if (state.value.screen == AccountScreen.Alone) toVault()
        return@launch
    }
    account(this) { it.copy(recognised = false) }
    val now = call { backend.accountHistory() } ?: return@launch
    account(this) { if (it.history == null) it else it.copy(history = now, recognised = false) }
}

/** Opens the devices and the account. */
fun AppViewModel.openDevices(): Job = launch {
    val info = call { backend.account() } ?: return@launch
    val r = call { backend.securityReport() } ?: return@launch
    goTo(AccountScreen.Devices) { it.copy(report = r, account = AccountState(info), sharing = SharingState()) }
}

/** Loads the devices anew while a page shows them. */
internal suspend fun AppViewModel.reloadDevices(a: AppViewModel.Action): Unit = with(a) {
    val r = call { backend.securityReport() } ?: return
    show { if (it.report != null) it.copy(report = r) else it }
}

/** Asks before [d] loses the account; what the removal does is loaded first. */
fun AppViewModel.askRemoveDevice(d: DeviceInfo): Job = launch {
    if (d.current || state.value.report?.devices?.contains(d) != true) return@launch
    val p = call { backend.previewDeviceRemoval(d.id) } ?: return@launch
    show { if (it.screen == AccountScreen.Devices) it.copy(confirm = AccountConfirm.Remove(d, p)) else it }
}

/** Asks for another name of [d]. */
fun AppViewModel.askRenameDevice(d: DeviceInfo) {
    action().show { if (it.screen == AccountScreen.Devices) it.copy(confirm = AccountConfirm.Rename(d)) else it }
}

/** Shows the codes of a new set. The old ones hold until one of the new ones was typed back. */
fun AppViewModel.newCodes(): Job = launch {
    if (state.value.screen != AccountScreen.Devices) return@launch
    val sheet = call { backend.newRecoveryCodes() } ?: return@launch
    show {
        if (it.screen != AccountScreen.Devices) return@show it
        it.copy(screen = AccountScreen.NewCodes, account = it.account.copy(codes = sheet))
    }
    if (live && state.value.account.codes != sheet) call { backend.discardRecoveryCodes() } // left meanwhile
}

/** Replaces the old codes if [code] is one of the codes on screen. */
fun AppViewModel.confirmCodes(code: String): Job = launch {
    if (state.value.account.codes == null) return@launch
    var outcome = ""
    val r = call({
        // The core signs with the right code; a failure after that can leave either set in force.
        outcome = AppViewModel.messageOf(it) + if (it.code == ErrorCode.NOT_STORED) "" else " ${AccountTexts.CODES_OPEN}"
        outcome
    }) { backend.confirmRecoveryCodes(code.trim()) }
    if (r != null) {
        if (!r.stored && r.attemptsLeft > 0) return@launch say(AccountTexts.wrongCode(r.attemptsLeft), Notice.Kind.ERROR)
        outcome = if (r.stored) AccountTexts.CODES_STORED else AccountTexts.CODES_KEPT
    }
    // The codes go with the message, so that a lock right now does not call them dropped.
    say(outcome, if (r?.stored == true) Notice.Kind.SUCCESS else Notice.Kind.ERROR) { it.copy(account = it.account.copy(codes = null)) }
    show { if (it.screen == AccountScreen.NewCodes) it.copy(screen = AccountScreen.Devices) else it }
    reloadDevices(this)
}

/** Back one level. */
internal fun AppViewModel.backFromAccount(a: AppViewModel.Action, s: AccountScreen): Unit = with(a) {
    if (s != AccountScreen.NewCodes) return leave()
    if (state.value.busy) return // a code is being checked: its outcome comes first
    account(a) { it.copy(codes = null) }
    leaveTo(AccountScreen.Devices)
    say(AccountTexts.CODES_KEPT, Notice.Kind.HINT)
    launch { call { backend.discardRecoveryCodes() } }
}

/** Asks for the name of the account before it is deleted. */
fun AppViewModel.askDeleteAccount() {
    val info = state.value.account.info ?: return
    action().show { it.copy(confirm = AccountConfirm.Delete(info)) }
}

/** The step the user confirmed, with what was [typed] for it. */
internal suspend fun AppViewModel.changeAccount(a: AppViewModel.Action, c: AccountConfirm, typed: String): Unit = with(a) {
    when (c) {
        is AccountConfirm.Remove -> {
            val done = call({ if (live) AppViewModel.messageOf(it) else AccountTexts.REMOVE_CUT_OFF }) { backend.removeDevice(c.device.id) }
            if (done != null) say(AccountTexts.REMOVED)
            reloadDevices(a) // also after a failure: the server may refuse the device already
        }
        is AccountConfirm.Rename -> {
            if (call { backend.renameDevice(c.device.id, typed) } != null) reloadDevices(a)
        }
        is AccountConfirm.Delete -> deleteAccount(a, typed)
        is AccountConfirm.Unconfirmed -> addKeyAnyway(a, c.name)
    }
}

/** Deletes the account. The core locks itself and has none afterwards: the setup shows instead of the lock screen. */
private suspend fun AppViewModel.deleteAccount(a: AppViewModel.Action, typed: String): Unit = with(a) {
    val d = call({ if (live) AppViewModel.messageOf(it) else AccountTexts.NOT_DELETED }) { backend.deleteAccount(typed) } ?: return
    if (!d.deleted) {
        sharing { it.copy(problem = AccountTexts.notDeleted(d)) }
        return
    }
    showSetup(Screen.Setup)
    if (d.localRemoved) say(AccountTexts.DELETED) else say(AccountTexts.DELETED_NOT_HERE, Notice.Kind.ERROR)
    if (state.value.push != PushStatus.OFF) setPush(false) // its address and keys are for this account
}
