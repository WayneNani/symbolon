package space.symbolon.android.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import space.symbolon.android.core.AgentRequest
import space.symbolon.android.core.Alert
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.BrokenChain
import space.symbolon.android.core.DiffEntry
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.History
import space.symbolon.android.core.IdpOrg
import space.symbolon.android.core.ItemDetail
import space.symbolon.android.core.ItemDraft
import space.symbolon.android.core.ItemSummary
import space.symbolon.android.core.LockState
import space.symbolon.android.core.Overview
import space.symbolon.android.core.PairingRequestInfo
import space.symbolon.android.core.SecurityReport
import space.symbolon.android.core.Settings
import space.symbolon.android.core.ShareDraft
import space.symbolon.android.core.ShareLinkInfo
import space.symbolon.android.core.SyncStatus
import space.symbolon.android.core.TotpCode
import space.symbolon.android.core.Transparency
import space.symbolon.android.core.TrashedItem
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.core.WaitingVault
import space.symbolon.android.push.DistributorApp
import space.symbolon.android.push.PushController
import space.symbolon.android.push.PushStatus

/** The screens of the app. */
sealed interface Screen {
    data object Loading : Screen
    data object Setup : Screen

    /** This device waits to be added: its code and the QR payload of the code ("" when it has none). */
    data class Pairing(val code: String, val qr: String = "") : Screen
    data object Locked : Screen
    data object Vault : Screen
    data class Item(val id: String) : Screen

    /** The editor: a new item without [itemId], else that item. */
    data class Edit(val itemId: String?) : Screen
    data class History(val itemId: String) : Screen
    data object Trash : Screen
    data object Alerts : Screen

    /** The acceptance of a transparency alarm: the evidence, then an explicit check (spec/20 TL-7). */
    data class AcceptAlarm(val alertId: String) : Screen
    data object Transparency : Screen
    data object Report : Screen
    data object Settings : Screen

    /** The share-link dialog of an item (spec/08). */
    data class Share(val itemId: String) : Screen

    /** The account's share links. */
    data object Links : Screen

    /** Adding a new device of the account from this one (spec/05 PR-9, PR-10): code, scan, confirmation. */
    data object AddDevice : Screen
    data object Scan : Screen

    /** The orgs whose policy requires an IdP login (spec/24 IP-8b). */
    data object IdP : Screen

    /** The approval of the open agent requests, one at a time (spec/23 AG-10). */
    data object Agents : Screen

    /** Vaults whose owner the user did not accept (spec/05 SH-11), and the acceptance of the owner of one. */
    data object Waiting : Screen
    data class AcceptOwner(val vaultId: String) : Screen

    /** This unconfirmed device shows the code to type on another device (spec/05 §3.1). */
    data object ConfirmDevice : Screen

    /** Screens that show vault data: only while the core is unlocked. */
    val unlocked: Boolean
        get() = this !is Loading && this !is Setup && this !is Pairing && this !is Locked
}

/** A destructive step that waits for the user's confirmation in a dialog. */
sealed interface Confirm {
    data class Purge(val itemId: String, val title: String) : Confirm
    data class RestoreVersion(val itemId: String, val rev: Long) : Confirm
    data class RemoveAttachment(val itemId: String, val attachmentId: String, val name: String) : Confirm
    data class RevokeLink(val id: String) : Confirm

    /** A decision of the notification area that changes something at the server: "end" or "veto". */
    data class Decide(val alert: Alert) : Confirm
    data class DeclineVault(val vaultId: String, val name: String) : Confirm

    /** Giving up the missing client state of the locked device (spec/07 CS-23). */
    data object NewState : Confirm
}

/** The choices of the share-link dialog (as the desktop dialog: every field, the URLs, a week, one view). */
data class ShareState(
    val itemId: String,
    val fields: Set<String>,
    val urls: Boolean,
    val notes: Boolean = false,
    val hours: Int = 168,
    val views: Int = 1,
    val allowKey: Boolean = false,
)

/**
 * Everything the screens show. Decrypted values ([items], [item], [revealed], [totp], [editor], [diffRevealed], …)
 * are dropped as soon as the core locks, so that nothing outlives the core's own keys (spec/07 KS-5).
 */
data class UiState(
    val screen: Screen = Screen.Loading,
    val busy: Boolean = false,
    val message: String? = null,
    /** [message] belongs to the unlocked app: it names something of the vault or the clipboard. A lock drops it. */
    val messageOfVault: Boolean = false,
    val query: String = "",
    val items: List<ItemSummary> = emptyList(),
    val item: ItemDetail? = null,
    val revealed: Map<String, String> = emptyMap(),
    val totp: TotpCode? = null,
    val sync: SyncStatus? = null,
    val push: PushStatus = PushStatus.OFF,
    /** The distributor app the notifications go through (shown by name and package, NT-9). */
    val pushApp: DistributorApp? = null,
    /** The installed distributors while the user picks one (push is CHOOSE). */
    val pushChoices: List<DistributorApp> = emptyList(),
    val overview: Overview? = null,
    val alerts: List<Alert> = emptyList(),
    val transparency: Transparency? = null,
    /** The user ticked "Ich kenne die Ursache" on the acceptance screen. */
    val acceptChecked: Boolean = false,
    /** The new scan after an acceptance found a contradiction again: the alarm stays. */
    val acceptAgain: Boolean = false,
    val editor: EditorState? = null,
    val trash: List<TrashedItem> = emptyList(),
    val history: History? = null,
    /** The changes from version [diffFrom] to the current one. */
    val diff: List<DiffEntry>? = null,
    val diffFrom: Long? = null,
    /** Revealed secret changes: entry id to (old, new). */
    val diffRevealed: Map<String, Pair<String, String>> = emptyMap(),
    val report: SecurityReport? = null,
    val settings: Settings? = null,
    val confirm: Confirm? = null,
    val share: ShareState? = null,
    val links: List<ShareLinkInfo> = emptyList(),
    /** The pairing request this device verified and shows until it is approved or declined. */
    val pairRequest: PairingRequestInfo? = null,
    val idpOrgs: List<IdpOrg> = emptyList(),
    /** The open agent requests this device checked (spec/23 AG-9), oldest first. */
    val agents: List<AgentRequest> = emptyList(),
    /** The agent request on the approval screen; the screen is keyed by its hash (AG-10). */
    val agentShown: AgentRequest? = null,
    /** "Freigeben" works only a moment after the request shown appeared, so a tap meant elsewhere never approves. */
    val agentArmed: Boolean = false,
    /** The vaults that wait as far as they are loaded, and where the next page starts ("" at the end). */
    val waiting: List<WaitingVault> = emptyList(),
    val waitingNext: String = "",
    /** Why the acceptance was refused, on its screen. */
    val acceptProblem: String? = null,
    /** The unlock found no client state: the lock screen offers to start anew (spec/07 CS-23). */
    val stateMissing: Boolean = false,
    /** The user gave the missing state up; the next unlock starts anew. */
    val newState: Boolean = false,
    /** The question of a running operation about damaged changes (spec/04 HD-12); its yes is armed after a moment. */
    val broken: BrokenChain? = null,
    val brokenArmed: Boolean = false,
    /** The confirmation code of this device while it waits for the other one. */
    val confirmCode: String? = null,
) {
    /** With [text] as the message; [ofVault] as in [messageOfVault]. */
    fun says(text: String?, ofVault: Boolean = false) = copy(message = text, messageOfVault = ofVault)

    /** What remains of this state while the core is locked. */
    fun locked() = UiState(
        screen = if (screen.unlocked) Screen.Locked else screen,
        busy = busy,
        message = if (messageOfVault) null else message,
        push = push,
        pushApp = pushApp,
        confirm = confirm.takeIf { it == Confirm.NewState },
        stateMissing = stateMissing,
        newState = newState,
    )

    override fun toString(): String = "UiState($screen, busy=$busy)"
}

/**
 * The state machine of the app over [VaultBackend]: setup and pairing, unlock, the vault list with search, an
 * item with reveal, copy and TOTP, the editor, trash, history, the notification area with the transparency alarm,
 * the transparency status, the security report and the settings. Every backend call runs on [io]. Everything that
 * changes the state is an [Action]; [UiStore] keeps what it shows out of the lock screen.
 */
class AppViewModel(
    private val backend: VaultBackend,
    private val io: CoroutineDispatcher,
    private val now: () -> Long = System::currentTimeMillis,
    private val push: PushController? = null,
    private val onUnlocked: () -> Unit = {},
    /** The approval screen shows a request (the agent notification is no longer needed). */
    private val onAgentShown: () -> Unit = {},
) : ViewModel() {
    private val store = UiStore(backend)
    val state: StateFlow<UiState> = store.state
    private var totpJob: Job? = null
    private var agentArmJob: Job? = null
    private var agentPollJob: Job? = null
    private var brokenArmJob: Job? = null

    init {
        viewModelScope.launch { backend.locks.collect { onLocked() } }
        viewModelScope.launch { backend.questions.collect { showBroken() } }
        viewModelScope.launch {
            action().run {
                val setup = call { backend.setup() } ?: return@launch
                val screen = when {
                    setup.kind == "pairing" -> Screen.Pairing(setup.code, qrOf(setup.code))
                    setup.kind == "new" -> Screen.Setup
                    backend.lockState.value == LockState.UNLOCKED -> Screen.Vault
                    else -> Screen.Locked
                }
                store.update { it.copy(screen = screen) }
                if (screen == Screen.Vault) {
                    refreshList()
                    refreshOverview()
                }
            }
        }
    }

    /** What the user or the app does, with the session it began in. */
    private inner class Action(val session: Long) {
        /** The session is still open. */
        val live: Boolean get() = store.live(session)

        /** The only way to vault data and to the screens of the unlocked app; false when the session is over. */
        fun show(change: (UiState) -> UiState): Boolean = store.show(session, change)

        /** A message that says nothing about the vault; it also stands on the lock screen. */
        fun say(text: String) = store.update { it.says(text) }

        /** A message that names something of the vault or the clipboard: gone with the lock. */
        fun tell(text: String) = show { it.says(text, ofVault = true) }

        /** The message of a failure. That a call found the core locked needs none once the lock screen says it. */
        fun failed(e: BackendException, text: String = messageOf(e)) {
            if (e.code != ErrorCode.LOCKED || text != messageOf(e) || store.current(session)) say(text)
        }
    }

    /** An action that begins now. */
    private fun action() = Action(store.session())

    /** After every unlock: drop the locked-app notification and bring the subscription up to date (NT-10, NT-13). */
    private suspend fun Action.unlocked() {
        refreshOverview()
        onUnlocked()
        refreshAgents(open = true)
        val p = push ?: return
        val status = withContext(io) { p.refresh() }
        val app = withContext(io) { p.current() }
        store.update { it.copy(push = status, pushApp = app) }
    }

    /**
     * Switches notifications on or off for this device (NT-6). On: at [chosen], else at the only installed
     * distributor; with several the state lists them (CHOOSE) and the user picks with [chosen] (NT-9).
     */
    fun setPush(on: Boolean, chosen: String? = null) = launch {
        val p = push ?: return@launch
        val status = withContext(io) { if (on) p.enable(chosen) else p.disable() }
        val choices = if (status == PushStatus.CHOOSE) withContext(io) { p.distributors() } else emptyList()
        val app = withContext(io) { p.current() }
        store.update { it.copy(push = status, pushApp = app, pushChoices = choices) }
    }

    /**
     * Chooses the distributor again after it unregistered this app or needs VAPID (spec/17 NT-22): the user's
     * switching off and on in one step (NT-6a), so with several distributors installed the list comes up again.
     */
    fun reselectPush() = launch {
        val p = push ?: return@launch
        val status = withContext(io) {
            p.disable()
            p.enable()
        }
        val choices = if (status == PushStatus.CHOOSE) withContext(io) { p.distributors() } else emptyList()
        val app = withContext(io) { p.current() }
        store.update { it.copy(push = status, pushApp = app, pushChoices = choices) }
    }

    /** Closes the choice of a distributor without switching notifications on. */
    fun cancelPushChoice() {
        store.update { it.copy(push = PushStatus.OFF, pushChoices = emptyList()) }
    }

    private fun onLocked() {
        totpJob?.cancel()
        agentArmJob?.cancel()
        agentPollJob?.cancel()
        brokenArmJob?.cancel()
        store.lock()
    }

    fun startPairing(server: String, handle: String, deviceName: String) = launch {
        val code = call { backend.startPairing(server.trim(), handle.trim(), deviceName.trim()) } ?: return@launch
        val qr = withContext(io) { qrOf(code) }
        store.update { it.copy(screen = Screen.Pairing(code, qr)) }
        if (call { backend.awaitPairing() } == null) {
            store.update { it.copy(screen = Screen.Setup) }
            return@launch
        }
        if (!show { it.copy(screen = Screen.Vault) }) {
            store.update { it.copy(screen = Screen.Locked) } // paired, and locked again before the list came up
            return@launch
        }
        refreshList()
        unlocked()
    }

    /** The QR payload of a code; "" when the core refuses it (the code stays readable). */
    private fun qrOf(code: String): String = try {
        backend.pairingQr(code)
    } catch (_: BackendException) {
        ""
    }

    fun cancelPairing() = launch {
        call { backend.cancelPairing() }
        store.update { it.copy(screen = Screen.Setup) }
    }

    fun unlock() = launch {
        try {
            withContext(io) { backend.unlock() }
        } catch (e: BackendException) {
            store.update { it.says(messageOf(e)).copy(stateMissing = e.code == ErrorCode.STATE_MISSING) }
            return@launch
        }
        // Locked again meanwhile (the screen went off): the lock screen stays.
        if (!show { it.says(null).copy(screen = Screen.Vault, stateMissing = false, newState = false) }) return@launch
        refreshList()
        unlocked()
    }

    fun lock() = launch { withContext(io) { backend.lock() } }

    fun search(query: String) {
        action().show { it.copy(query = query) }
        launch { refreshList() }
    }

    private suspend fun Action.refreshList() {
        val q = state.value.query
        val items = call { backend.listItems(q) } ?: return
        val sync = call { backend.syncStatus() }
        show { it.copy(items = items, sync = sync) }
    }

    /** Counts, vaults and the alarm of the notification area (the banner on every screen). */
    private suspend fun Action.refreshOverview() {
        val o = call { backend.overview() } ?: return
        show { it.copy(overview = o) }
    }

    fun syncNow() = launch {
        val sync = call { backend.syncNow() } ?: return@launch
        show { it.copy(sync = sync) }
        refreshList()
        refreshOverview()
        refreshAgents(open = true)
    }

    fun open(id: String) = launch { showItem(id) }

    /** Shows item [id]; false when it cannot be read (the message says why). */
    private suspend fun Action.showItem(id: String): Boolean {
        val item = call { backend.item(id) } ?: return false
        val shown = show {
            it.copy(screen = Screen.Item(id), item = item, revealed = emptyMap(), totp = null, editor = null,
                history = null, diff = null, diffFrom = null, diffRevealed = emptyMap())
        }
        if (shown && item.hasTotp) startTotp(id)
        return shown
    }

    /** Back one level; the vault list is the top. Data of the screen left is dropped. */
    fun back() {
        action().back()
    }

    private fun Action.back() {
        totpJob?.cancel()
        when (val s = state.value.screen) {
            is Screen.Item -> toVault()
            is Screen.Edit -> {
                show { it.copy(editor = null) }
                if (s.itemId != null) open(s.itemId) else toVault()
            }
            is Screen.History -> open(s.itemId)
            is Screen.AcceptAlarm -> show {
                it.copy(screen = Screen.Alerts, acceptChecked = false, acceptAgain = false, transparency = null)
            }
            Screen.Trash, Screen.Alerts, Screen.Transparency, Screen.Report, Screen.Settings, Screen.Links,
            Screen.IdP -> toVault()
            // Back decides nothing (AG-10): the request stays open and comes back after the next check.
            Screen.Agents -> {
                stopAgents()
                toVault()
            }
            is Screen.Share -> {
                show { it.copy(share = null) }
                open(s.itemId)
            }
            Screen.AddDevice -> {
                declinePairing()
                toVault()
            }
            Screen.Scan -> show { it.copy(screen = Screen.AddDevice) }
            Screen.Waiting -> toVault()
            is Screen.AcceptOwner -> show { it.copy(screen = Screen.Waiting, acceptProblem = null) }
            Screen.ConfirmDevice -> {
                cancelConfirmation()
                toVault()
            }
            else -> Unit
        }
    }

    private fun Action.toVault() {
        val shown = show {
            it.copy(screen = Screen.Vault, item = null, revealed = emptyMap(), totp = null, editor = null,
                history = null, diff = null, diffFrom = null, diffRevealed = emptyMap(), trash = emptyList(),
                report = null, settings = null, alerts = emptyList(), transparency = null, confirm = null,
                share = null, links = emptyList(), pairRequest = null, idpOrgs = emptyList(), agentShown = null,
                agentArmed = false, waiting = emptyList(), waitingNext = "", acceptProblem = null)
        }
        if (!shown) return
        launch {
            refreshList()
            refreshOverview()
        }
    }

    fun toggleReveal(fieldId: String) = launch {
        val item = state.value.item ?: return@launch
        if (fieldId in state.value.revealed) {
            show { it.copy(revealed = it.revealed - fieldId) }
            return@launch
        }
        val v = call { backend.revealField(item.id, fieldId) } ?: return@launch
        show { it.copy(revealed = it.revealed + (fieldId to v)) }
    }

    fun copy(itemId: String, fieldId: String) = launch {
        val secs = call { backend.copyField(itemId, fieldId) } ?: return@launch
        tell("Kopiert. Die Zwischenablage wird nach $secs s geleert.")
    }

    fun copyTotp(itemId: String) = launch {
        val secs = call { backend.copyTotpCode(itemId) } ?: return@launch
        tell("Code kopiert. Die Zwischenablage wird nach $secs s geleert.")
    }

    fun openUrl(itemId: String, index: Int) = launch { call { backend.openUrl(itemId, index) } }

    fun dismissMessage() = store.update { it.says(null) }

    // The editor (OI-89).

    /** A new item in the first writable vault. */
    fun newItem() = launch {
        if (state.value.overview == null) refreshOverview()
        val vault = state.value.overview?.vaults?.firstOrNull { it.writable }
        if (vault == null) {
            tell("Es gibt keinen Tresor, in den du schreiben darfst.")
            return@launch
        }
        totpJob?.cancel()
        show { it.copy(screen = Screen.Edit(null), editor = EditorState.create(vault.id)) }
    }

    /** Edits the item shown. */
    fun editItem() {
        val item = state.value.item ?: return
        if (item.type !in Schemas.types) return
        totpJob?.cancel()
        action().show {
            it.copy(screen = Screen.Edit(item.id), editor = EditorState.edit(item), revealed = emptyMap(), totp = null)
        }
    }

    /** Changes the editor's state (typing, adding and removing fields, the type of a new item). */
    fun edit(change: (EditorState) -> EditorState) = action().changeEditor(change)

    private fun Action.changeEditor(change: (EditorState) -> EditorState) {
        show { s -> s.editor?.let { s.copy(editor = change(it).copy(problem = null)) } ?: s }
    }

    /** Puts a generated password into field [key] of the editor. */
    fun generate(key: Int) = launch {
        val pw = call { backend.generatePassword() } ?: return@launch
        changeEditor { it.setField(key, pw) }
    }

    fun saveEditor() = launch {
        save { e, draft ->
            if (e.itemId == null) {
                backend.createItem(e.vaultId, draft)
            } else {
                backend.updateItem(e.itemId, draft)
                e.itemId
            }
        }
    }

    /**
     * Saves the input as a new item of the personal vault after the vault took no changes any more, only on the user's
     * explicit choice.
     */
    fun saveToPersonal() = launch {
        if (state.value.editor?.lost != true) return@launch
        save { e, draft -> backend.saveToPersonal(e.itemId ?: "", draft) }
    }

    private suspend fun Action.save(write: (EditorState, ItemDraft) -> String) {
        val e = state.value.editor ?: return
        val draft = when (val r = e.draft()) {
            is EditorState.Result.Problem -> {
                show { it.copy(editor = e.copy(problem = r.text)) }
                return
            }
            is EditorState.Result.Ok -> r.draft
        }
        var lost = e.lost
        var unread = false
        // The lock drops the typed values and may cut the call off: whether it was stored is then open.
        val failure = { x: BackendException ->
            unread = x.code == ErrorCode.SAVED_UNREAD
            lost = x.code == ErrorCode.WRITE_LOST || (lost && x.code != ErrorCode.NO_COPIES)
            if (store.current(session)) messageOf(x) else SAVE_CUT_OFF
        }
        val id = call(failure) { write(e, draft) }
        if (unread) { // stored: the input is not kept, so that it is not saved twice
            show { it.copy(editor = null) }
            refreshOverview()
            toVault()
            return
        }
        if (id == null) {
            show { it.copy(editor = it.editor?.copy(lost = lost)) }
            return
        }
        say("Gespeichert.")
        show { it.copy(editor = null) }
        refreshOverview()
        if (!showItem(id)) toVault()
    }

    // Trash.

    fun trashItem() = launch {
        val item = state.value.item ?: return@launch
        call { backend.moveToTrash(item.id) } ?: return@launch
        tell("„${item.title}“ liegt im Papierkorb.")
        toVault()
    }

    fun openTrash() = launch {
        val t = call { backend.listTrash() } ?: return@launch
        totpJob?.cancel()
        show { it.copy(screen = Screen.Trash, trash = t, item = null, revealed = emptyMap(), totp = null) }
    }

    private suspend fun Action.reloadTrash() {
        val t = call { backend.listTrash() } ?: return
        show { it.copy(trash = t) }
        refreshOverview()
    }

    fun restoreItem(id: String) = launch {
        val title = state.value.trash.firstOrNull { it.id == id }?.title ?: return@launch
        call { backend.restoreItem(id) } ?: return@launch
        tell("„$title“ wiederhergestellt.")
        reloadTrash()
    }

    /** Asks before an item is deleted for good. */
    fun askPurge(id: String) {
        val t = state.value.trash.firstOrNull { it.id == id } ?: return
        action().show { it.copy(confirm = Confirm.Purge(id, t.title)) }
    }

    fun dismissConfirm() = store.update { it.copy(confirm = null) }

    /** Runs the step the user confirmed. */
    fun confirm() = launch {
        val c = state.value.confirm ?: return@launch
        store.update { it.copy(confirm = null) }
        when (c) {
            is Confirm.Purge -> {
                call { backend.purgeItem(c.itemId) } ?: return@launch
                tell("„${c.title}“ endgültig gelöscht.")
                reloadTrash()
            }
            is Confirm.RestoreVersion -> {
                call { backend.restoreVersion(c.itemId, c.rev) } ?: return@launch
                say("Version ${c.rev} wiederhergestellt.")
                showItem(c.itemId)
            }
            is Confirm.RemoveAttachment -> {
                call { backend.removeAttachment(c.itemId, c.attachmentId) } ?: return@launch
                tell("Anhang „${c.name}“ entfernt.")
                reloadItem(c.itemId)
            }
            is Confirm.RevokeLink -> {
                call { backend.revokeShareLink(c.id) } ?: return@launch
                say("Link widerrufen.")
                reloadLinks()
            }
            is Confirm.Decide -> {
                val done = call { backend.resolveAlert(c.alert.id, c.alert.decision) } != null
                if (done) say(Texts.decided(c.alert))
                // Also after a failure: a veto the server refused has removed the emergency access all the same.
                reloadAlerts()
            }
            is Confirm.DeclineVault -> {
                call { backend.declineVault(c.vaultId) } ?: return@launch
                say("Der Tresor wird nicht mehr benutzt.")
                reloadWaiting()
            }
            Confirm.NewState -> {
                call { backend.startNewState() } ?: return@launch
                store.update { it.says(null).copy(stateMissing = false, newState = true) }
            }
        }
    }

    // A missing client state and the confirmation of this device (spec/07 CS-23, spec/05 §3.1; OI-326).

    /** Asks before the missing client state is given up; only after an unlock found none. */
    fun askNewState() {
        if (state.value.stateMissing) store.update { it.copy(confirm = Confirm.NewState) }
    }

    /** Shows this device's confirmation code and waits for the other device. */
    fun confirmDevice() = launch {
        val code = call { backend.startConfirmation() } ?: return@launch
        totpJob?.cancel()
        val shown = show {
            it.copy(screen = Screen.ConfirmDevice, confirmCode = code, item = null, revealed = emptyMap(), totp = null)
        }
        if (!shown) return@launch // the lock ended the confirmation in the core as well
        val onScreen = { live && state.value.screen == Screen.ConfirmDevice }
        val done = try {
            withContext(io) { backend.awaitConfirmation() }
            true
        } catch (e: BackendException) {
            // Leaving the screen cancels; only an end without the user's doing needs a message.
            if (onScreen()) failed(e)
            false
        }
        val here = onScreen()
        show { it.copy(confirmCode = null) }
        if (done) say("Dieses Gerät ist bestätigt.")
        if (here) toVault()
    }

    private fun Action.cancelConfirmation() {
        if (state.value.confirmCode == null) return
        show { it.copy(confirmCode = null) }
        launch { call { backend.cancelConfirmation() } }
    }

    // Vaults whose owner the user did not accept (spec/05 SH-11, OI-327).

    fun openWaiting() = launch {
        val p = call { backend.waitingVaults("") } ?: return@launch
        totpJob?.cancel()
        show {
            it.copy(screen = Screen.Waiting, waiting = p.vaults, waitingNext = p.next, item = null,
                revealed = emptyMap(), totp = null)
        }
    }

    private suspend fun Action.reloadWaiting() {
        val p = call { backend.waitingVaults("") } ?: return
        show { it.copy(waiting = p.vaults, waitingNext = p.next) }
        refreshOverview()
    }

    fun moreWaiting() = launch {
        val next = state.value.waitingNext
        if (next.isEmpty()) return@launch
        val p = call { backend.waitingVaults(next) } ?: return@launch
        show { s ->
            val known = s.waiting.map { it.id }.toSet()
            s.copy(waiting = s.waiting + p.vaults.filter { it.id !in known }, waitingNext = p.next)
        }
    }

    /** Opens the acceptance of the owner of a listed vault: safety number and name. */
    fun askAcceptOwner(vaultId: String) {
        if (state.value.waiting.none { it.id == vaultId && it.kind == "account" }) return
        action().show { it.copy(screen = Screen.AcceptOwner(vaultId), acceptProblem = null) }
    }

    /** Accepts the owner on screen under [name]; another key than the one shown is refused by the core. */
    fun acceptOwner(name: String) = launch {
        val s = state.value.screen as? Screen.AcceptOwner ?: return@launch
        show { it.copy(acceptProblem = null) }
        try {
            withContext(io) { backend.acceptVaultOwner(s.vaultId, name.trim()) }
        } catch (e: BackendException) {
            show {
                it.copy(acceptProblem = when (e.code) {
                    ErrorCode.INVALID -> Texts.OWNER_NAME_INVALID
                    ErrorCode.INTEGRITY -> Texts.OWNER_CHANGED
                    else -> messageOf(e)
                })
            }
            if (e.code != ErrorCode.INVALID) reloadWaiting() // the screen then shows the number of the key served now
            return@launch
        }
        say("Angenommen: Die Tresore dieses Kontos sind jetzt da.")
        show { it.copy(screen = Screen.Waiting) }
        reloadWaiting()
    }

    /** Asks before a vault in use is given up; one that only waits needs no decision. */
    fun askDeclineVault(vaultId: String) {
        val v = state.value.waiting.firstOrNull { it.id == vaultId && it.inUse } ?: return
        action().show { it.copy(confirm = Confirm.DeclineVault(v.id, v.name)) }
    }

    // History.

    fun openHistory() = launch {
        val item = state.value.item ?: return@launch
        val h = call { backend.history(item.id) } ?: return@launch
        totpJob?.cancel()
        show {
            it.copy(screen = Screen.History(item.id), history = h, diff = null, diffFrom = null,
                diffRevealed = emptyMap(), revealed = emptyMap(), totp = null)
        }
    }

    private fun currentRev(): Long? = state.value.history?.versions?.firstOrNull { it.current }?.rev

    /** Compares version [rev] with the current one. */
    fun compare(rev: Long) = launch {
        val s = state.value.screen as? Screen.History ?: return@launch
        val cur = currentRev() ?: return@launch
        val d = call { backend.diff(s.itemId, rev, cur) } ?: return@launch
        show { it.copy(diff = d, diffFrom = rev, diffRevealed = emptyMap()) }
    }

    /** Shows or hides the two values of one secret change (two calls, one value each). */
    fun toggleDiffValue(entryId: String) = launch {
        val s = state.value.screen as? Screen.History ?: return@launch
        if (entryId in state.value.diffRevealed) {
            show { it.copy(diffRevealed = it.diffRevealed - entryId) }
            return@launch
        }
        val from = state.value.diffFrom ?: return@launch
        val cur = currentRev() ?: return@launch
        val old = call { backend.revealDiffValue(s.itemId, from, cur, entryId, false) } ?: return@launch
        val new = call { backend.revealDiffValue(s.itemId, from, cur, entryId, true) } ?: return@launch
        show { it.copy(diffRevealed = it.diffRevealed + (entryId to (old to new))) }
    }

    fun askRestoreVersion(rev: Long) {
        val s = state.value.screen as? Screen.History ?: return
        action().show { it.copy(confirm = Confirm.RestoreVersion(s.itemId, rev)) }
    }

    // The notification area and the transparency log (OI-203).

    fun openAlerts() = launch {
        val a = call { backend.alerts() } ?: return@launch
        totpJob?.cancel()
        show {
            it.copy(screen = Screen.Alerts, alerts = a, item = null, revealed = emptyMap(), totp = null,
                editor = null, acceptChecked = false, acceptAgain = false)
        }
        refreshOverview()
    }

    private suspend fun Action.reloadAlerts() {
        val a = call { backend.alerts() } ?: return
        show { it.copy(alerts = a) }
        refreshOverview()
    }

    /** Acknowledges an event; conditions have no decision and cannot be dismissed. */
    fun acknowledge(id: String) = launch {
        val a = state.value.alerts.firstOrNull { it.id == id } ?: return@launch
        if (a.decision != "acknowledge") return@launch
        call { backend.resolveAlert(id, "acknowledge") } ?: return@launch
        say("Zur Kenntnis genommen.")
        reloadAlerts()
    }

    /** Changes the key that a damaged vault still owes; the core asks before it (showBroken). */
    fun complete(id: String) = launch {
        val a = state.value.alerts.firstOrNull { it.id == id } ?: return@launch
        if (a.decision != "complete") return@launch
        if (call { backend.resolveAlert(id, "complete") } != null) say("Der Schlüssel ist erneuert.")
        reloadAlerts()
    }

    /**
     * Shows the question of the operation that runs now, over every screen, or takes it away when it is closed. The
     * operation holds "busy"; the question does not wait for it.
     */
    private suspend fun showBroken() {
        val a = action()
        val q = try {
            withContext(io) { backend.brokenChain() }
        } catch (_: BackendException) {
            null
        }
        brokenArmJob?.cancel()
        if (!a.show { it.copy(broken = q, brokenArmed = false) } || q == null) return
        brokenArmJob = viewModelScope.launch {
            delay(BROKEN_ARM_MS)
            a.show { if (it.broken?.id == q.id) it.copy(brokenArmed = true) else it }
        }
    }

    /** The user's answer; a yes counts only once it is armed. */
    fun answerBroken(confirmed: Boolean): Job {
        val a = action()
        return viewModelScope.launch {
            val st = state.value
            val q = st.broken ?: return@launch
            if (confirmed && !st.brokenArmed) return@launch
            if (!a.show { it.copy(broken = null, brokenArmed = false) }) return@launch
            try {
                withContext(io) { backend.answerBrokenChain(q.id, confirmed) }
            } catch (e: BackendException) {
                // Closed meanwhile: the operation that asked reports how it ended.
                if (e.code != ErrorCode.NOT_FOUND) a.failed(e)
            }
        }
    }

    /** Asks before a sign-in is ended or an emergency request vetoed. */
    fun askDecide(id: String) {
        val a = state.value.alerts.firstOrNull { it.id == id } ?: return
        if (a.decision != "end" && a.decision != "veto") return
        action().show { it.copy(confirm = Confirm.Decide(a)) }
    }

    /** Opens the acceptance of an alarm: the evidence is loaded (a scan) before anything can be confirmed. */
    fun review(id: String) = launch {
        val a = state.value.alerts.firstOrNull { it.id == id } ?: return@launch
        if (a.decision != "accept") return@launch
        show { it.copy(transparency = null, acceptChecked = false, acceptAgain = false) }
        val t = call { backend.transparency() } ?: return@launch
        show { it.copy(screen = Screen.AcceptAlarm(id), transparency = t) }
    }

    fun setAcceptChecked(checked: Boolean) {
        action().show { it.copy(acceptChecked = checked) }
    }

    /**
     * Accepts the alarm (TL-7), only on the acceptance screen, after the evidence was shown and the user ticked the
     * check. The core drops its view and scans again; a new contradiction keeps the alarm.
     */
    fun accept() = launch {
        val st = state.value
        val s = st.screen as? Screen.AcceptAlarm ?: return@launch
        if (!st.acceptChecked || st.transparency == null) return@launch
        try {
            withContext(io) { backend.resolveAlert(s.alertId, "accept") }
        } catch (e: BackendException) {
            if (e.code == ErrorCode.INTEGRITY) {
                show { it.copy(acceptAgain = true, acceptChecked = false) }
            } else {
                failed(e)
            }
            val t = call { backend.transparency() }
            if (t != null) show { it.copy(transparency = t) }
            reloadAlerts()
            return@launch
        }
        say("Bestätigt; die neue Prüfung fand keinen Widerspruch.")
        show { it.copy(screen = Screen.Alerts, acceptChecked = false, acceptAgain = false, transparency = null) }
        reloadAlerts()
    }

    /** The transparency status (a scan, TL-3b). */
    fun openTransparency() = launch {
        val t = call { backend.transparency() } ?: return@launch
        totpJob?.cancel()
        show { it.copy(screen = Screen.Transparency, transparency = t, item = null, revealed = emptyMap()) }
    }

    /** Sets the witnesses (TL-5): kids separated by white space and the number that must co-sign. */
    fun saveWitnesses(kids: String, threshold: String) = launch {
        val n = threshold.trim().toIntOrNull()
        if (n == null) {
            say(messageOf(ErrorCode.INVALID))
            return@launch
        }
        call { backend.setWitnesses(kids, n) } ?: return@launch
        say("Zeugen gespeichert.")
        val t = call { backend.transparency() } ?: return@launch
        show { it.copy(transparency = t) }
        refreshOverview()
    }

    // Security report and settings.

    fun openReport() = launch {
        val r = call { backend.securityReport() } ?: return@launch
        totpJob?.cancel()
        show { it.copy(screen = Screen.Report, report = r, item = null, revealed = emptyMap()) }
    }

    fun openSettings() = launch {
        val s = call { backend.settings() } ?: return@launch
        totpJob?.cancel()
        show { it.copy(screen = Screen.Settings, settings = s, item = null, revealed = emptyMap()) }
    }

    fun saveSettings(idleLockMinutes: Int, clipboardSeconds: Int) = launch {
        call { backend.setSettings(idleLockMinutes, clipboardSeconds) } ?: return@launch
        say("Gespeichert.")
        val s = call { backend.settings() } ?: return@launch
        show { it.copy(settings = s) }
    }

    // Attachments (OI-89). The activity opens the document; [open] runs on the IO dispatcher right before the core
    // takes the descriptor over, so that nothing is opened for a call that does not happen.

    /** Reloads the item shown after a change, keeping the screen. */
    private suspend fun Action.reloadItem(id: String) {
        val item = call { backend.item(id) } ?: return
        show { if (it.screen == Screen.Item(id)) it.copy(item = item) else it }
        refreshOverview()
    }

    /** Attaches the picked document to the item shown; [open] returns its descriptor and display name. */
    fun addAttachment(open: () -> Pair<Int, String>) = launch {
        val item = state.value.item ?: return@launch
        val a = call {
            val (fd, name) = open()
            if (fd < 0) throw BackendException(ErrorCode.UNAVAILABLE)
            backend.addAttachment(item.id, fd, name)
        } ?: return@launch
        tell("Anhang „${a.name}“ hinzugefügt.")
        reloadItem(item.id)
    }

    /** Saves an attachment of the item shown into the created document; a failed save removes it ([discard]). */
    fun saveAttachment(attachmentId: String, open: () -> Int, discard: () -> Unit) = launch {
        val item = state.value.item ?: return@launch
        val name = item.attachments.firstOrNull { it.id == attachmentId }?.name ?: return@launch
        val done = call {
            val fd = open()
            if (fd < 0) throw BackendException(ErrorCode.UNAVAILABLE)
            backend.saveAttachment(item.id, attachmentId, fd)
        }
        if (done == null) {
            withContext(io) { discard() }
            return@launch
        }
        tell("„$name“ gespeichert.")
    }

    fun askRemoveAttachment(attachmentId: String) {
        val item = state.value.item ?: return
        val a = item.attachments.firstOrNull { it.id == attachmentId } ?: return
        action().show { it.copy(confirm = Confirm.RemoveAttachment(item.id, a.id, a.name)) }
    }

    // Share links (spec/08), as the desktop app: the link goes to the clipboard in the core.

    fun openShare() {
        val item = state.value.item ?: return
        totpJob?.cancel()
        action().show {
            it.copy(screen = Screen.Share(item.id), revealed = emptyMap(), totp = null,
                share = ShareState(item.id, item.fields.map { f -> f.id }.toSet(), item.urls.isNotEmpty()))
        }
    }

    fun editShare(change: (ShareState) -> ShareState) {
        action().show { s -> s.share?.let { s.copy(share = change(it)) } ?: s }
    }

    /** Creates the link; [password] is optional. A private SSH key needs the extra confirmation. */
    fun createShareLink(password: String) = launch {
        val st = state.value
        val sh = st.share ?: return@launch
        val item = st.item ?: return@launch
        val ids = item.fields.filter { it.id in sh.fields }
        val key = ids.any { it.kind == "ssh-private-key" }
        if (ids.isEmpty() && !sh.urls && !sh.notes) {
            say("Wähle mindestens ein Feld, die Webseiten oder die Notizen.")
            return@launch
        }
        if (key && !sh.allowKey) {
            say("Bestätige, dass der private Schlüssel geteilt werden darf.")
            return@launch
        }
        val draft = ShareDraft(ids.map { it.id }, sh.urls && item.urls.isNotEmpty(), sh.notes && item.notes.isNotEmpty(),
            sh.hours, sh.views, password, key && sh.allowKey)
        val c = call { backend.createShareLink(item.id, draft) } ?: return@launch
        show { it.copy(share = null) }
        tell("Link kopiert. Die Zwischenablage wird nach ${c.clearsAfterSeconds} s geleert. Gültig bis " +
            "${Texts.time(c.expiresAt)}.")
        showItem(item.id)
    }

    fun openLinks() = launch {
        val l = call { backend.shareLinks() } ?: return@launch
        totpJob?.cancel()
        show { it.copy(screen = Screen.Links, links = l, item = null, revealed = emptyMap(), totp = null) }
    }

    private suspend fun Action.reloadLinks() {
        val l = call { backend.shareLinks() } ?: return
        show { it.copy(links = l) }
    }

    fun askRevokeLink(id: String) {
        if (state.value.links.none { it.id == id }) return
        action().show { it.copy(confirm = Confirm.RevokeLink(id)) }
    }

    // Adding a new device from this one (spec/05 PR-9, PR-10).

    fun openAddDevice() {
        totpJob?.cancel()
        val shown = action().show {
            it.copy(screen = Screen.AddDevice, pairRequest = null, item = null, revealed = emptyMap(), totp = null)
        }
        if (!shown) return
        // The server accepts the new device's request only while this window is open (spec/05 PR-11).
        launch { call { backend.expectPairing() } }
    }

    /**
     * The camera scanner; [permitted] is false when the user refused the camera permission. The answer to the
     * system's question can come after a lock: then the lock screen stays.
     */
    fun openScan(permitted: Boolean) {
        if (!permitted) {
            action().say("Ohne Kamera-Berechtigung bitte den Code eintippen.")
            return
        }
        action().show { it.copy(screen = Screen.Scan) }
    }

    fun scanFailed() {
        val shown = action().show { it.copy(screen = Screen.AddDevice) }
        if (shown) action().say("Die Kamera lässt sich nicht öffnen. Bitte den Code eintippen.")
    }

    /** A typed code: the core fetches and verifies the request (PR-1) and keeps it. */
    fun receivePairing(code: String) = launch {
        val r = callPairing { backend.receivePairing(code.trim()) } ?: return@launch
        show { it.copy(screen = Screen.AddDevice, pairRequest = r) }
    }

    /** A scanned payload (QrScanner hands only pairing candidates; the core checks the exact form). */
    fun scanned(payload: String) = launch {
        show { it.copy(screen = Screen.AddDevice) }
        val r = callPairing { backend.receivePairingQr(payload) } ?: return@launch
        show { it.copy(pairRequest = r) }
    }

    /** Adds exactly the device shown. */
    fun approvePairing() = launch {
        val r = state.value.pairRequest ?: return@launch
        show { it.copy(pairRequest = null) }
        callPairing { backend.approvePairing(r.authorityId) } ?: return@launch
        tell("„${r.name}“ ist jetzt ein Gerät deines Kontos.")
        toVault()
    }

    /** Drops the request shown (at once, so that a following navigation sees none) and tells the core. */
    fun declinePairing() {
        if (state.value.pairRequest == null) return
        action().show { it.copy(pairRequest = null) }
        launch { call { backend.declinePairing() } }
    }

    /** A pairing call with the messages of its errors. */
    private suspend fun <T> Action.callPairing(f: () -> T): T? = call({ e ->
        when (e.code) {
            ErrorCode.INVALID -> "Kein gültiger Kopplungscode, schon benutzt, oder dieses Gerät darf keine Geräte " +
                "hinzufügen."
            ErrorCode.NOT_FOUND -> "Zu diesem Code wartet kein Gerät. Prüfe den Code auf dem neuen Gerät."
            ErrorCode.INTEGRITY -> "Die Anfrage hat sich geändert; es wurde kein Gerät hinzugefügt."
            else -> messageOf(e)
        }
    }, f)

    // The IdP login of an org (spec/24 IP-8b, OI-250).

    fun openIdp() = launch {
        val o = call { backend.idpOrgs() } ?: return@launch
        totpJob?.cancel()
        show { it.copy(screen = Screen.IdP, idpOrgs = o, item = null, revealed = emptyMap(), totp = null) }
    }

    /** Starts the login and opens the IdP in the browser ([browse]: Custom Tab, false when none opened). */
    fun startIdp(orgId: String, browse: (String) -> Boolean) = launch {
        val url = callIdp { backend.startIdpLogin(orgId, IdpRedirect.URI) } ?: return@launch
        if (!live) return@launch // the lock ended the login in the core: no browser over the lock screen
        if (!browse(url)) {
            call { backend.cancelIdpLogin() }
            say("Es gibt keinen Browser für die Anmeldung.")
        }
    }

    /** The redirect Android handed to the app (MainActivity); the core checks it. */
    fun idpRedirect(callback: String) = launch {
        val r = callIdp { backend.finishIdpLogin(callback) } ?: return@launch
        say("Angemeldet bis ${Texts.time(r.validUntil)}." +
            (if (r.enforced) "" else " Der Server setzt die Richtlinie noch nicht durch; ein Owner oder Admin der " +
                "Organisation richtet das ein.") +
            if (r.subjectChanged) " Achtung: ein anderes IdP-Konto als bei der letzten Anmeldung." else "")
        refreshList()
        refreshOverview()
        if (state.value.screen == Screen.IdP) {
            val o = call { backend.idpOrgs() } ?: return@launch
            show { it.copy(idpOrgs = o) }
        }
    }

    fun cancelIdp() = launch {
        call { backend.cancelIdpLogin() } ?: return@launch
        say("Anmeldung abgebrochen.")
    }

    /** An IdP call with the messages of its errors; the org's vaults stay closed on each. */
    private suspend fun <T> Action.callIdp(f: () -> T): T? = call({ e ->
        when (e.code) {
            ErrorCode.CANCELLED -> "Anmeldung abgebrochen oder abgelaufen. Die Tresore der Organisation bleiben gesperrt."
            ErrorCode.INTEGRITY -> "Die Antwort gehört nicht zu dieser Anmeldung oder besteht die Prüfung nicht. Die " +
                "Tresore der Organisation bleiben gesperrt."
            ErrorCode.NOT_FOUND -> "Es wartet keine Anmeldung. Bitte die Anmeldung neu starten."
            ErrorCode.UNAVAILABLE -> "Der IdP oder der Server ist nicht erreichbar."
            ErrorCode.INVALID -> "Diese Organisation verlangt keine Anmeldung oder ihre Richtlinie ist unbekannt."
            else -> messageOf(e)
        }
    }, f)

    // AI agents (spec/23 §5, AG-10, OI-243): one request at a time, keyed by its hash; approve and deny are explicit,
    // back decides nothing. The core checks every request again at the decision and refuses another one under the id
    // (CHANGED): the screen then shows what the core finds now, with "Freigeben" armed anew.

    /** Opens the approval screen (menu, the notification, after unlock) with the open requests. */
    fun openAgents() = launch {
        val list = call { backend.agentRequests() } ?: return@launch
        totpJob?.cancel()
        val shown = show {
            it.copy(screen = Screen.Agents, item = null, revealed = emptyMap(), totp = null, editor = null)
        }
        if (!shown) return@launch
        showAgents(list)
        startAgentPoll()
    }

    /** The app came to the front: open requests show if the vault list is up (no busy state, nothing else moves). */
    fun resumed() {
        if (state.value.screen == Screen.Vault) viewModelScope.launch { action().refreshAgents(open = true) }
    }

    /**
     * The agent notification was tapped. Locked: the unlock shows the requests. On the vault list (or the approval
     * screen) the approval screen opens; elsewhere (the editor with typed values, …) nothing is dropped and a message
     * points to the menu.
     */
    fun agentsRequested() {
        when (state.value.screen) {
            Screen.Vault, Screen.Agents -> openAgents()
            else -> if (state.value.screen.unlocked) {
                action().say("Ein Agent wartet auf eine Entscheidung: Menü → „$AGENTS_MENU“.")
            }
        }
    }

    /**
     * Asks the core for the open requests. [open]: go to the approval screen if there are any and the vault list is
     * shown (after unlock, a sync, the app coming to the front), never away from another screen.
     */
    private suspend fun Action.refreshAgents(open: Boolean) {
        val list = try {
            withContext(io) { backend.agentRequests() }
        } catch (_: BackendException) {
            return // locked or the server unreachable: the menu and the next check show them
        }
        if (!show { it.copy(agents = list) }) return
        if (state.value.screen == Screen.Agents) {
            showAgents(list)
        } else if (open && list.isNotEmpty() && state.value.screen == Screen.Vault) {
            totpJob?.cancel()
            show { it.copy(screen = Screen.Agents) }
            showAgents(list)
            startAgentPoll()
        }
    }

    /**
     * Shows the request on screen if it is still open with the same hash, else the oldest. A request with another
     * hash (a new one, or one swapped under the shown id) is a new screen: "Freigeben" is armed only after
     * [AGENT_ARM_MS].
     */
    private fun Action.showAgents(list: List<AgentRequest>) {
        val shown = state.value.agentShown
        val next = list.firstOrNull { it.hash == shown?.hash } ?: list.firstOrNull()
        if (!show { it.copy(agents = list) }) return
        if (next?.hash == shown?.hash) return
        agentArmJob?.cancel()
        show { it.copy(agentShown = next, agentArmed = false) }
        if (next == null) return
        onAgentShown()
        agentArmJob = viewModelScope.launch {
            delay(AGENT_ARM_MS)
            show { if (it.agentShown?.hash == next.hash) it.copy(agentArmed = true) else it }
        }
    }

    /** While the approval screen is up, the open requests are checked again every [AGENT_POLL_MS] (like the desktop). */
    private fun Action.startAgentPoll() {
        agentPollJob?.cancel()
        agentPollJob = viewModelScope.launch {
            while (true) {
                delay(AGENT_POLL_MS)
                if (state.value.screen != Screen.Agents) return@launch
                refreshAgents(open = false)
            }
        }
    }

    private fun stopAgents() {
        agentArmJob?.cancel()
        agentPollJob?.cancel()
        action().show { it.copy(agentShown = null, agentArmed = false) }
    }

    /**
     * Approves ([approve]) or denies exactly the request shown; approval only once armed. The request leaves the
     * screen at once (one request per decision); the next one, or the same one swapped, is shown after the answer.
     */
    fun decideAgent(approve: Boolean) = launch {
        val st = state.value
        val r = st.agentShown ?: return@launch
        if (st.screen != Screen.Agents || (approve && !st.agentArmed)) return@launch
        agentArmJob?.cancel()
        show { it.copy(agentShown = null, agentArmed = false) }
        val done = call({ e ->
            when (e.code) {
                ErrorCode.CHANGED -> Texts.AGENT_CHANGED
                ErrorCode.NOT_FOUND -> Texts.AGENT_GONE
                else -> messageOf(e)
            }
        }) { backend.decideAgent(r.id, r.hash, approve) }
        if (done != null) {
            if (approve) tell("Freigegeben für ${r.agent}.") else say("Abgelehnt.")
        }
        val list = call { backend.agentRequests() } ?: return@launch
        showAgents(list)
    }

    private fun Action.startTotp(itemId: String) {
        totpJob?.cancel()
        totpJob = viewModelScope.launch {
            // Only while the item is shown: the loop ends by itself after back or lock, even before a cancel.
            while (state.value.screen == Screen.Item(itemId)) {
                val code = call { backend.totpCode(itemId) } ?: return@launch
                show { it.copy(totp = code) }
                delay((code.validUntilMillis - now()).coerceIn(MIN_TOTP_WAIT, code.period * 1000))
            }
        }
    }

    /** Runs [f] as an action of the session open now; one whose session ended before it began does nothing. */
    private fun launch(f: suspend Action.() -> Unit): Job {
        val a = action()
        return viewModelScope.launch {
            if (!store.current(a.session)) return@launch
            store.update { it.copy(busy = true) }
            try {
                a.f()
            } finally {
                // After a lock "busy" belongs to the actions that began since.
                if (store.current(a.session)) store.update { it.copy(busy = false) }
            }
        }
    }

    /** Runs a backend call on [io]; a failure becomes the message ([text]) of the state and null. */
    private suspend fun <T> Action.call(text: (BackendException) -> String, f: () -> T): T? = try {
        withContext(io) { f() }
    } catch (e: BackendException) {
        failed(e, text(e))
        null
    }

    private suspend fun <T> Action.call(f: () -> T): T? = call({ messageOf(it) }, f)

    companion object {
        private const val SAVE_CUT_OFF =
            "Symbolon wurde beim Speichern gesperrt. Prüfe nach dem Entsperren, ob die Änderung da ist."

        const val MIN_TOTP_WAIT = 250L

        /** The menu entry of the approval screen. */
        const val AGENTS_MENU = "Anfragen von Agenten"

        /** How long "Freigeben" stays off after a request appeared (the desktop's ARM_MS). */
        const val AGENT_ARM_MS = 1_000L

        /** How long "Endgültig bestätigen" stays off after the question appeared (the desktop's ARM_MS). */
        const val BROKEN_ARM_MS = 1_000L

        /** How often the approval screen checks the open requests again (the desktop's AGENT_POLL_MS). */
        const val AGENT_POLL_MS = 5_000L

        /** The bounds of the device-local settings (internal/vaultapp settings.go). */
        val IDLE_MINUTES = 1..60
        val CLIPBOARD_SECONDS = 10..120

        /** The user-facing text of a failed call. */
        fun messageOf(e: BackendException): String = messageOf(e.code, e.raw)

        /** The user-facing text of a code the core reports as a value (the last sync, an alert). */
        fun messageOf(code: String): String = messageOf(ErrorCode.of(code), ErrorCode.raw(code))

        /**
         * The user-facing text of an error code (German, like the desktop UI). A code this app does not know ([raw])
         * is named, so that the user can report it.
         */
        fun messageOf(code: ErrorCode, raw: String = ""): String = when (code) {
            ErrorCode.LOCKED -> "Symbolon ist gesperrt."
            ErrorCode.NOT_FOUND -> "Nicht gefunden oder inzwischen geändert."
            ErrorCode.INTEGRITY ->
                "Der Server hat Daten geliefert, die die Prüfung nicht bestehen. Symbolon verwendet sie nicht."
            ErrorCode.INVALID -> "Eingabe ungültig."
            ErrorCode.UNAVAILABLE -> "Server oder Schlüsselspeicher nicht erreichbar."
            ErrorCode.CANCELLED -> "Abgebrochen."
            ErrorCode.UNLOCK_FAILED -> "Entsperren fehlgeschlagen."
            ErrorCode.WITHHELD -> "Der Server hält Daten zurück."
            ErrorCode.QUOTA -> "Zu viele Anfragen, bitte später erneut versuchen."
            ErrorCode.UPDATE ->
                "Daten auf dem Server nutzen ein neueres Format. Bitte Symbolon aktualisieren; bis dahin wird nichts davon übernommen."
            ErrorCode.CHANGED -> Texts.AGENT_CHANGED
            ErrorCode.NO_PAIRING_WINDOW ->
                "Kein Gerät deines Kontos erwartet gerade eine Kopplung. Öffne zuerst auf einem Gerät, das schon zu " +
                    "deinem Konto gehört, „Gerät hinzufügen“ und starte die Kopplung hier danach innerhalb von 10 Minuten."
            ErrorCode.STATE_MISSING ->
                "Der lokale Zustand dieses Geräts fehlt. Es wurde nichts geändert. In der App Symbolon kannst du neu " +
                    "beginnen."
            ErrorCode.STATE_CHANGED ->
                "Die Daten dieses Geräts wurden inzwischen geändert. Es wurde nichts gespeichert; bitte noch einmal " +
                    "versuchen."
            ErrorCode.STORAGE_FULL ->
                "Der Speicherplatz für Einträge auf dem Server ist voll. Es wurde nichts gespeichert. Der Betreiber " +
                    "des Servers kann das Limit erhöhen; lösche sonst Einträge endgültig aus dem Papierkorb."
            ErrorCode.NOT_STORED ->
                "NICHT gespeichert: Der Server hat die Änderung bestätigt, liefert sie aber nicht aus. Sie gilt nicht. " +
                    "Prüfe den Stand und versuche es noch einmal; passiert es wieder, vertraue diesem Server nicht."
            ErrorCode.SERVER_UPDATE ->
                "Der Server ist zu alt: Er kann Entzug, neue Schlüssel und Freigaben nicht sicher speichern. Der " +
                    "Vorgang wurde nicht ausgeführt. Bitte den Betreiber, den Server zu aktualisieren, und versuche es danach erneut."
            ErrorCode.CONTESTED ->
                "Ein anderes Gerät ändert gerade ständig etwas, deshalb wurde der Vorgang nicht fertig. Wolltest du " +
                    "jemandem den Zugriff entziehen: Schreiben kann die Person am Server nicht mehr, lesen aber noch. " +
                    "Bitte erneut versuchen."
            ErrorCode.BROKEN_HEADS ->
                "Der Server liefert für diesen Tresor Änderungen, die der Prüfung nicht standhalten. Der Vorgang wurde " +
                    "nicht abgeschlossen. Wolltest du jemandem den Zugriff entziehen: Schreiben kann die Person am " +
                    "Server nicht mehr, lesen aber noch. Was offen ist, steht bei den Meldungen."
            ErrorCode.WRITE_LOST ->
                "Dieser Tresor nimmt keine Änderungen von dir mehr an. Es wurde nichts gespeichert."
            ErrorCode.KEY_PENDING ->
                "Der Tresor bekommt gerade einen neuen Schlüssel, und dieses Gerät hat ihn noch nicht. Es wurde nichts " +
                    "gespeichert. Bitte versuche es gleich noch einmal."
            ErrorCode.VAULT_BUSY ->
                "Andere Geräte ändern diesen Tresor gerade ständig. Es wurde nichts gespeichert. Bitte versuche es noch einmal."
            ErrorCode.NO_COPIES ->
                "Die Organisation erlaubt keine Kopien aus diesem Tresor. Es wurde nichts gespeichert."
            ErrorCode.SAVED_UNREAD ->
                "Die Änderung ist gespeichert, aber noch nicht zurückgelesen. Gib sie nicht noch einmal ein: Nach dem " +
                    "nächsten Abgleich ist sie zu sehen."
            ErrorCode.VAULT_STOPPED ->
                "Dieser Tresor ist angehalten. Du kannst seine Einträge hier lesen und kopieren; Teilen-Links bekommen " +
                    "nichts daraus. Mehr dazu steht bei den Meldungen."
            ErrorCode.UNKNOWN ->
                if (raw.isEmpty() || raw == code.code) "Etwas ist schiefgegangen." else "Etwas ist schiefgegangen (Code „$raw“)."
        }
    }
}
