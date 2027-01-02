package space.symbolon.android.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import space.symbolon.android.core.AgentChoice
import space.symbolon.android.core.AgentInfo
import space.symbolon.android.core.AgentRefusal
import space.symbolon.android.core.AgentRequest
import space.symbolon.android.core.AgentRequests
import space.symbolon.android.core.Alert
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.Backup
import space.symbolon.android.core.BrokenChain
import space.symbolon.android.core.Contact
import space.symbolon.android.core.ContactCheck
import space.symbolon.android.core.CreatedLink
import space.symbolon.android.core.DiffEntry
import space.symbolon.android.core.EmergencyView
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.ExposedItem
import space.symbolon.android.core.History
import space.symbolon.android.core.Holder
import space.symbolon.android.core.HolderKey
import space.symbolon.android.core.IdpOrg
import space.symbolon.android.core.ItemDetail
import space.symbolon.android.core.ItemDraft
import space.symbolon.android.core.ItemSummary
import space.symbolon.android.core.LockState
import space.symbolon.android.core.Org
import space.symbolon.android.core.OrgView
import space.symbolon.android.core.Overview
import space.symbolon.android.core.OwnAccessRequest
import space.symbolon.android.core.PairingRequestInfo
import space.symbolon.android.core.RemovalPreview
import space.symbolon.android.core.SecurityReport
import space.symbolon.android.core.Settings
import space.symbolon.android.core.ShareDraft
import space.symbolon.android.core.ShareLinkInfo
import space.symbolon.android.core.SyncStatus
import space.symbolon.android.core.TotpCode
import space.symbolon.android.core.Transparency
import space.symbolon.android.core.TrashedItem
import space.symbolon.android.core.Vault
import space.symbolon.android.core.VaultAccess
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.core.VaultGroup
import space.symbolon.android.core.VaultMember
import space.symbolon.android.core.VaultRead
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

    /** Moving or copying items to another vault; what it shows is in [TransferState]. */
    data object Transfer : Screen
    data object Alerts : Screen

    /** The acceptance of a transparency alarm: the evidence, then an explicit check (spec/20 TL-7). */
    data class AcceptAlarm(val alertId: String) : Screen
    data object Transparency : Screen
    data object Report : Screen
    data object Settings : Screen

    /** The share-link dialog of an item (spec/08). */
    data class Share(val itemId: String) : Screen

    /** The other screens of the unlocked app, in a tab for each [group]. */
    data class Menu(val group: Group) : Screen
    enum class Group { SHARING, SECURITY, ACCOUNT }

    /** What came in for the account's requests, the requests and the share links; and the form of a new request. */
    data object Links : Screen
    data object NewRequest : Screen

    /** What to do with the new [link] of an item (null: a request) whose code goes to [email]; stays until the user goes on. */
    data class LinkSent(val link: CreatedLink, val email: String, val itemId: String?) : Screen {
        override fun toString(): String = "LinkSent"
    }

    /** Adding a new device of the account from this one (spec/05 PR-9, PR-10): code, scan, confirmation. */
    data object AddDevice : Screen
    data object Scan : Screen

    /** The orgs whose policy requires an IdP login (spec/24 IP-8b). */
    data object IdP : Screen

    /** The approval of the open agent requests, one at a time (spec/23 AG-10). */
    data object Agents : Screen

    /** The account's agents (spec/23 AG-5); [AgentScreen] shows one. */
    data object AgentList : Screen

    /** Vaults whose owner the user did not accept (spec/05 SH-11), and the acceptance of the owner of one. */
    data object Waiting : Screen
    data class AcceptOwner(val vaultId: String) : Screen

    /** Creating a vault, who holds one, and adding a person or a group to it (spec/05 §8, §9). */
    data object NewVault : Screen
    data class Access(val vaultId: String) : Screen
    data class AddMember(val vaultId: String) : Screen

    /** The accounts this device pinned; adding one and comparing its safety number (spec/02 PN-1) go back to [from]. */
    data object Contacts : Screen
    data class NewContact(val from: Screen) : Screen
    data class Contact(val id: String, val from: Screen) : Screen

    /** This unconfirmed device shows the code to type on another device (spec/05 §3.1). */
    data object ConfirmDevice : Screen

    /** Screens that show vault data: only while the core is unlocked. */
    val unlocked: Boolean
        get() = this !is Loading && this !is Setup && this !is SetupStep && this !is Pairing && this !is Locked
}

/** A destructive step that waits for the user's confirmation in a dialog. */
sealed interface Confirm {
    /** What the user has to tick before the yes, null without. */
    val check: String? get() = null

    /** What the user has to type before the yes, null without. */
    val input: Input? get() = null

    /** A field that starts with [text] and may stay empty only if [optional]; with [expected] nothing else counts. */
    data class Input(val label: String, val text: String = "", val expected: String? = null, val optional: Boolean = true)

    data class Purge(val itemId: String, val title: String) : Confirm
    data class RestoreVersion(val itemId: String, val rev: Long) : Confirm
    data class RemoveAttachment(val itemId: String, val attachmentId: String, val name: String) : Confirm
    data class RemovePasskey(val itemId: String, val rpId: String) : Confirm
    data class RevokeLink(val id: String) : Confirm
    data class RevokeAgent(val agent: AgentInfo) : Confirm

    /** Removing [who] from a vault: [people] lose it, [preview] is what else the removal accepts. */
    data class Unshare(
        val vaultId: String,
        val who: Holder,
        val people: List<VaultMember>,
        val preview: RemovalPreview,
    ) : Confirm

    /** A decision of the notification area that changes something at the server: "end" or "veto". */
    data class Decide(val alert: Alert) : Confirm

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

/** What the screens of the contacts, one vault's access, the orgs and the emergency access show; leaving them drops it all. */
data class SharingState(
    val contacts: List<Contact> = emptyList(),
    /** What the server shows for the contact on screen. */
    val check: ContactCheck? = null,
    val access: VaultAccess? = null,
    val reads: List<VaultRead>? = null,
    /** The choices on the add screen. */
    val who: HolderKey? = null,
    val role: String = "read",
    val end: End = End.Never,
    /** Why the last step on this screen was refused. */
    val problem: String? = null,
    /** The account's orgs, and the one on screen unless it still waits for its admission. */
    val orgs: List<Org> = emptyList(),
    val org: OrgView? = null,
    val emergency: EmergencyView? = null,
    /** The own requests for access that are open. */
    val requests: List<OwnAccessRequest> = emptyList(),
) {
    /** Only one person who reads or writes can get access for a time (spec/15 TG-1). */
    val timed: Boolean get() = who is HolderKey.Person && role != "admin"
}

/**
 * A message. With [ofVault] it belongs to the unlocked app, because it names something of the vault or the clipboard: a
 * lock drops it. [nr] tells it from the same text said before.
 */
data class Notice(val text: String, val kind: Kind, val ofVault: Boolean, val nr: Int) {
    /** An error stays until the user closes it. */
    enum class Kind { SUCCESS, HINT, ERROR }
}

/** The items that [name] could read before the removal. */
data class Removed(val name: String, val items: List<ExposedItem>)

/**
 * Everything the screens show. Decrypted values ([items], [item], [revealed], [totp], [editor], [diffRevealed], …)
 * are dropped as soon as the core locks, so that nothing outlives the core's own keys (spec/07 KS-5).
 */
data class UiState(
    val screen: Screen = Screen.Loading,
    val busy: Boolean = false,
    val notice: Notice? = null,
    val query: String = "",
    /** The vault whose items the list shows, "" for all. */
    val vaultId: String = "",
    /** The tag whose items are listed instead of those of a vault, "" for none. */
    val tag: String = "",
    /** The list shows the favourites instead. */
    val favorites: Boolean = false,
    val items: List<ItemSummary> = emptyList(),
    /** [items] are loaded, so that an empty list means that there are none. */
    val listed: Boolean = false,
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
    /** The items picked in the list, null while nothing is being selected. */
    val selection: Selection? = null,
    val transfer: TransferState? = null,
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
    /** The open requests that the agents' records do not allow (AG-31). */
    val agentsRefused: List<AgentRefusal> = emptyList(),
    val agentList: List<AgentInfo> = emptyList(),
    /** What the agent on screen may be allowed to ask for, and the access that is being changed. */
    val agentChoices: List<AgentChoice> = emptyList(),
    val agentForm: AgentForm? = null,

    /** The tab the user came from: back goes there. */
    val fromMenu: Screen.Group? = null,
    /** How many answers to requests the tabs found waiting. */
    val answers: Int = 0,
    val account: AccountState = AccountState(),
    val sharing: SharingState = SharingState(),
    /** Stays until the user closes it, also when the access screen was left meanwhile. */
    val removed: Removed? = null,
    /** The backup just written; its code is shown until the user wrote it down. */
    val backup: Backup? = null,

    /** The agent request on the approval screen; the screen is keyed by its hash (AG-10). */
    val agentShown: AgentRequest? = null,
    /** "Freigeben" works only a moment after the request shown appeared, so a tap meant elsewhere never approves. */
    val agentArmed: Boolean = false,
    /** The request shown, or named by the notification, is no longer open; no other one takes its place by itself. */
    val agentMissed: Boolean = false,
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
    val writableVaults: List<Vault> get() = overview?.vaults.orEmpty().filter { it.writable }

    /** Favourites are a record of the personal vault (spec/04 IT-17); before the counts are there, the core decides. */
    val favoritesWritable: Boolean get() = overview == null || writableVaults.any { it.section == "personal" }

    /** With another choice of what the list shows, whose items are still to come. */
    fun lists(vaultId: String = "", tag: String = "", favorites: Boolean = false) =
        copy(vaultId = vaultId, tag = tag, favorites = favorites, items = emptyList(), listed = false)

    val message: String? get() = notice?.text

    /** With [text] as the message, null for none. */
    fun says(text: String?, kind: Notice.Kind = Notice.Kind.SUCCESS, ofVault: Boolean = false) =
        copy(notice = text?.let { Notice(it, kind, ofVault, (notice?.nr ?: 0) + 1) })

    /** What remains of this state while the core is locked. */
    fun locked() = UiState(
        screen = if (screen.unlocked) Screen.Locked else screen,
        busy = busy,
        notice = when {
            backup != null -> says(Texts.BACKUP_LOCKED, Notice.Kind.ERROR).notice
            account.codes != null -> says(AccountTexts.CODES_LOCKED, Notice.Kind.ERROR).notice
            transfer?.run != null -> says(TransferTexts.interrupted(transfer.moves), Notice.Kind.ERROR).notice
            else -> notice?.takeIf { !it.ofVault }
        },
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
    internal val backend: VaultBackend,
    internal val io: CoroutineDispatcher,
    internal val now: () -> Long = System::currentTimeMillis,
    private val push: PushController? = null,
    private val onUnlocked: () -> Unit = {},
    /** The confirmation code in the agent notification on display, if any. */
    private val agentNotified: () -> String? = { null },
    /** The approval screen took over the request with this code: a notification that names it is no longer needed. */
    private val onAgentShown: (String) -> Unit = {},
) : ViewModel() {
    private val store = UiStore(backend)
    val state: StateFlow<UiState> = store.state
    private var totpJob: Job? = null
    private var agentArmJob: Job? = null
    private var agentPollJob: Job? = null
    private var brokenArmJob: Job? = null

    /** The code the agent notification had when the user came to the locked app: a newer ping may replace it since. */
    private var agentAsked: String? = null

    /** The notification was tapped while the app was locked: the unlock also says when nothing is open any more. */
    private var agentTapped = false

    /** A decision is under way: a list asked for before it must not choose what shows next. */
    private var agentDeciding = false

    init {
        viewModelScope.launch { backend.locks.collect { onLocked() } }
        viewModelScope.launch { backend.synced.drop(1).collect { (_, code) -> onSynced(code) } }
        viewModelScope.launch { backend.questions.collect { showBroken() } }
        viewModelScope.launch { action().begin() }
    }

    /** Shows where this phone stands: without an account, pairing, locked or open. */
    internal suspend fun Action.begin() {
        val setup = call { backend.setup() } ?: return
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
            refreshAgents(open = true)
        }
    }

    /** Shows [screen] of the setup. */
    internal fun showSetup(screen: Screen) = store.update { it.says(null).copy(screen = screen) }

    /** This phone has an account now and is unlocked: shows the list, or the lock screen if it locked again meanwhile. */
    internal suspend fun Action.enter() {
        if (!show { it.says(null).copy(screen = Screen.Vault) }) return store.update { it.copy(screen = Screen.Locked) }
        refreshList()
        unlocked()
    }

    /** What the user or the app does, with the session it began in. */
    internal inner class Action(val session: Long) {
        /** The session is still open. */
        val live: Boolean get() = store.live(session)

        /** The only way to vault data and to the screens of the unlocked app; false when the session is over. */
        fun show(change: (UiState) -> UiState): Boolean = store.show(session, change)

        /** A message that says nothing about the vault; it also stands on the lock screen. [change] goes with it. */
        fun say(text: String, kind: Notice.Kind = Notice.Kind.SUCCESS, change: (UiState) -> UiState = { it }) =
            store.update { change(it).says(text, kind) }

        /** A message that names something of the vault or the clipboard: gone with the lock. */
        fun tell(text: String, kind: Notice.Kind = Notice.Kind.SUCCESS) = show { it.says(text, kind, ofVault = true) }

        /** The message of a failure. That a call found the core locked needs none once the lock screen says it. */
        fun failed(e: BackendException, text: String = messageOf(e)) {
            if (e.code != ErrorCode.LOCKED || text != messageOf(e) || store.current(session)) say(text, Notice.Kind.ERROR)
        }
    }

    /** One comparison after the other, so that the core did the one on screen last (openFork). */
    internal val comparing = Mutex()

    /** An action that begins now. */
    internal fun action() = Action(store.session())

    /** After every unlock: drop the locked-app notification and bring the subscription up to date (NT-10, NT-13). */
    private suspend fun Action.unlocked() {
        opening = false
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
        enter()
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

    /** An unlock whose first sync has not ended: [unlocked] is still to run. */
    private var opening = false

    fun unlock() = launch {
        opening = true
        try {
            withContext(io) { backend.unlock() }
        } catch (e: BackendException) {
            store.update { it.says(messageOf(e), Notice.Kind.ERROR).copy(stateMissing = e.code == ErrorCode.STATE_MISSING) }
            return@launch
        }
        // Locked again meanwhile (the screen went off): the lock screen stays.
        if (!show { it.says(null).copy(screen = Screen.Vault, stateMissing = false, newState = false) }) return@launch
        refreshList()
        // During the first sync only the items answer; onSynced does the rest.
        if (state.value.sync?.state == "syncing") refreshOverview() else unlocked()
    }

    /** A sync ended that nobody asked for here: shows what it brought, or why the app locked again. */
    private fun onSynced(code: String) {
        if (code.isNotEmpty()) return store.update { it.says(messageOf(code), Notice.Kind.ERROR) }
        launch {
            refreshList()
            if (opening) unlocked() else refreshOverview()
        }
    }

    fun lock() = launch { withContext(io) { backend.lock() } }

    fun search(query: String) {
        action().show { it.copy(query = query) }
        launch { refreshList() }
    }

    /** Lists the items of one vault, or of all for "". */
    fun showVault(id: String) {
        action().show { it.lists(vaultId = id) }
        launch { refreshList() }
    }

    fun showFavorites() {
        action().show { it.lists(favorites = true) }
        launch { refreshList() }
    }

    /** Lists all items with a tag, also from the screen of an item. */
    fun showTag(tag: String) = launch {
        val list = { s: UiState -> s.left().lists(tag = tag).copy(fromMenu = null, query = "") }
        if (!goTo(Screen.Vault, list)) return@launch
        refreshList()
        refreshOverview()
    }

    private suspend fun Action.refreshList() {
        val q = state.value.query
        val vault = state.value.vaultId
        val tag = state.value.tag
        val favorites = state.value.favorites
        val items = try {
            withContext(io) { backend.listItems(q, vault, tag, favorites) }
        } catch (e: BackendException) {
            if (vault.isEmpty() || e.code != ErrorCode.NOT_FOUND) return failed(e)
            show { if (it.vaultId == vault) it.copy(vaultId = "") else it } // the account lost the vault
            return refreshList()
        }
        val sync = call { backend.syncStatus() }
        // Not the items of another vault or search than the one chosen by now, whose own call follows.
        show {
            val now = it.copy(sync = sync)
            val asked = it.vaultId == vault && it.tag == tag && it.favorites == favorites && it.query == q
            if (asked) now.copy(items = items, listed = true).pruned() else now
        }
    }

    /** Counts, vaults and the alarm of the notification area (the banner on every screen). */
    internal suspend fun Action.refreshOverview() {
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
        val shown = goTo(Screen.Item(id)) { it.copy(item = item) }
        if (shown && item.totp != null) startTotp(id)
        return shown
    }

    /** Opens [screen]. Everything of the item shown until now is gone; [change] adds what the new screen shows. */
    internal fun Action.goTo(screen: Screen, change: (UiState) -> UiState = { it }): Boolean {
        val shown = show {
            change(it.copy(screen = screen, item = null, revealed = emptyMap(), totp = null, editor = null,
                history = null, diff = null, diffFrom = null, diffRevealed = emptyMap(), share = null, selection = null, transfer = null))
        }
        if (shown) totpJob?.cancel()
        return shown
    }

    /** Back one level; the vault list is the top. Data of the screen left is dropped. */
    fun back() {
        action().back()
    }

    private fun Action.back() {
        when (val s = state.value.screen) {
            Screen.Vault -> endSelection()
            Screen.Transfer -> backFromTransfer(this)
            is Screen.Item -> toVault()
            is Screen.Edit -> if (s.itemId != null) open(s.itemId) else toVault()
            is Screen.History -> open(s.itemId)
            is Screen.AcceptAlarm -> show {
                it.copy(screen = Screen.Alerts, acceptChecked = false, acceptAgain = false, transparency = null)
            }
            Screen.AgentList, Screen.Trash, Screen.Alerts, Screen.Transparency, Screen.Report, Screen.Settings, Screen.Links,
            Screen.IdP, Screen.Waiting, Screen.Contacts, EmergencyScreen.Overview -> leave()
            is Screen.Menu -> toVault()
            Screen.NewRequest -> leaveTo(Screen.Links)
            is Screen.LinkSent -> if (s.itemId != null) open(s.itemId) else openLinks()
            is SetupStep.Key, is AccountScreen.AddKey -> cancelKey()
            is AccountScreen -> backFromAccount(this, s)
            is ForkScreen.Resolve -> show { it.copy(screen = s.from, sharing = SharingState()) }
            is AlertScreen -> leaveTo(Screen.Alerts)
            is SetupStep -> if (!state.value.busy) cancelSetup()
            // Back decides nothing (AG-10): the request stays open and comes back after the next check.
            Screen.Agents -> {
                stopAgents()
                leave()
            }
            is Screen.Share -> open(s.itemId)
            Screen.AddDevice -> {
                declinePairing()
                leaveTo(AccountScreen.Devices)
            }
            Screen.Scan -> show { it.copy(screen = Screen.AddDevice) }
            Screen.NewVault -> if (state.value.transfer != null) backToTransfer() else toVault()
            is Screen.Access -> toVault()
            is Screen.AddMember -> leaveTo(Screen.Access(s.vaultId))
            is Screen.NewContact -> leaveTo(s.from)
            is Screen.Contact -> leaveTo(s.from)
            is Screen.AcceptOwner -> show { it.copy(screen = Screen.Waiting, acceptProblem = null) }
            Screen.ConfirmDevice -> {
                cancelConfirmation()
                toVault()
            }
            is OrgScreen -> backFromOrg(this, s)
            is AgentScreen -> backFromAgent(this, s)
            EmergencyScreen.Setup -> leaveTo(EmergencyScreen.Overview)
            else -> Unit
        }
    }

    /** Leaves a page and everything on it: back to the tab the user came from. */
    internal fun Action.leave() = state.value.fromMenu?.let { openMenu(it) } ?: toVault()

    internal fun Action.toVault() {
        if (!goTo(Screen.Vault) { it.left().copy(fromMenu = null) }) return
        launch {
            refreshList()
            refreshOverview()
        }
    }

    /** Opens the tab of [group]; its counts follow without holding up a tap. */
    fun openMenu(group: Screen.Group) {
        val a = action()
        if (!a.goTo(Screen.Menu(group)) { it.left().copy(fromMenu = group) }) return
        viewModelScope.launch {
            a.refreshOverview()
            val inbox = try {
                withContext(io) { backend.requestInbox() }
            } catch (_: BackendException) {
                return@launch // the page of the links says why
            }
            a.show { it.copy(answers = inbox.size) }
        }
    }

    /** Without what the pages show. */
    private fun UiState.left() = copy(trash = emptyList(), report = null, settings = null, alerts = emptyList(),
        transparency = null, confirm = null, links = emptyList(), pairRequest = null, idpOrgs = emptyList(), agentShown = null,
        agentArmed = false, agentMissed = false, agentList = emptyList(), agentChoices = emptyList(), agentForm = null, waiting = emptyList(), waitingNext = "", acceptProblem = null,
        account = AccountState(), sharing = SharingState())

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
        tell("Kopiert. Die Zwischenablage wird nach $secs s geleert.", Notice.Kind.HINT)
    }

    fun copyTotp(itemId: String) = launch {
        val secs = call { backend.copyTotpCode(itemId) } ?: return@launch
        tell("Code kopiert. Die Zwischenablage wird nach $secs s geleert.", Notice.Kind.HINT)
    }

    fun openUrl(itemId: String, index: Int) = launch { call { backend.openUrl(itemId, index) } }

    fun dismissMessage() = store.update { it.says(null) }

    // The editor (OI-89).

    /** A new item in the vault listed, or in the first writable one. */
    fun newItem() = launch {
        if (state.value.overview == null) refreshOverview()
        val writable = state.value.writableVaults
        val vault = writable.firstOrNull { it.id == state.value.vaultId } ?: writable.firstOrNull()
        if (vault == null) {
            tell(NO_VAULT, Notice.Kind.ERROR)
            return@launch
        }
        goTo(Screen.Edit(null)) { it.copy(editor = EditorState.create(vault.id)) }
    }

    /** Edits the item shown. */
    fun editItem() {
        val item = state.value.item ?: return
        if (item.type !in Schemas.types) return
        action().goTo(Screen.Edit(item.id)) { it.copy(editor = EditorState.edit(item)) }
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
            if (e.newKey != null) {
                backend.generateSshKey(e.vaultId, draft.title, e.newKey.comment, e.newKey.kind)
            } else if (e.itemId == null) {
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
            // A key that was never made has nothing to save elsewhere.
            lost = e.newKey == null && (x.code == ErrorCode.WRITE_LOST || (lost && x.code != ErrorCode.NO_COPIES))
            when {
                !store.current(session) -> SAVE_CUT_OFF
                e.newKey != null && x.code == ErrorCode.INVALID -> Texts.SSH_COMMENT_INVALID
                else -> messageOf(x)
            }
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

    /** Turns the star of the item shown: at once, and back if that fails. Meanwhile "busy" keeps the next tap away. */
    fun toggleFavorite() {
        if (!state.value.favoritesWritable) return action().say(Texts.FAVORITES_BLOCKED, Notice.Kind.ERROR)
        launch {
            val item = state.value.item ?: return@launch
            val turn = { on: Boolean -> show { if (it.item?.id == item.id) it.copy(item = it.item.copy(favorite = on)) else it } }
            turn(!item.favorite)
            call({ if (it.code == ErrorCode.INVALID) Texts.FAVORITES_FULL else messageOf(it) }) {
                backend.setFavorites(listOf(item.id), !item.favorite)
            } ?: turn(item.favorite)
        }
    }

    // Trash.

    fun trashItem() = launch {
        val item = state.value.item ?: return@launch
        call { backend.trashItems(listOf(item.id)) } ?: return@launch
        tell("„${item.title}“ liegt im Papierkorb.")
        toVault()
    }

    fun openTrash() = launch {
        val t = call { backend.listTrash() } ?: return@launch
        goTo(Screen.Trash) { it.copy(trash = t) }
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

    /** Runs the step the user confirmed, with what was [typed] for it. */
    fun confirm(typed: String = "") = launch {
        val c = state.value.confirm ?: return@launch
        if (typed != (c.input?.expected ?: typed)) return@launch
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
            is Confirm.RemovePasskey -> {
                call { backend.removePasskey(c.itemId) } ?: return@launch
                tell("Passkey für ${c.rpId} entfernt.")
                reloadItem(c.itemId)
            }
            is Confirm.RevokeLink -> {
                call { backend.revokeShareLink(c.id) } ?: return@launch
                say("Link widerrufen.")
                reloadLinks(this)
            }
            is Confirm.RevokeAgent -> {
                if (call { backend.revokeAgent(c.agent.id) } != null) tell(AgentTexts.revoked(c.agent))
                showAgent(this, c.agent.id) // also after a failure: the server may refuse the agent already
            }
            is Confirm.Unshare -> {
                val items = call { backend.unshareVault(c.vaultId, c.people.map { it.id }) }
                if (items != null && !show { it.copy(removed = Removed(SharingTexts.name(c.who), items)) }) {
                    say(SharingTexts.REMOVED) // locked meanwhile: that it is done stands on the lock screen
                }
                reloadSharing() // also after a failure: the server may refuse the account already
            }
            is OrgConfirm -> changeOrg(this, c)
            is EmergencyConfirm -> changeEmergency(this, c)
            is AccountConfirm -> changeAccount(this, c, typed)
            is AgentConfirm -> changeAgent(this, c)
            is RequestConfirm -> changeRequest(this, c, typed)
            is RefuseRequest -> refuse(this, c.alert)
            is TrashConfirm -> trash(this, c.plan.items)
            ReuploadLost -> reupload(this)
            is Confirm.Decide -> {
                val done = call { backend.resolveAlert(c.alert.id, c.alert.decision) } != null
                if (done) say(Texts.decided(c.alert))
                // Also after a failure: a veto the server refused has removed the emergency access all the same.
                reloadAlerts()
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
        val shown = goTo(Screen.ConfirmDevice) { it.copy(confirmCode = code) }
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
        if (done) say(AccountTexts.CONFIRMED)
        if (here) toVault()
    }

    internal fun Action.cancelConfirmation() {
        if (state.value.confirmCode == null) return
        show { it.copy(confirmCode = null) }
        launch { call { backend.cancelConfirmation() } }
    }

    // Vaults whose owner the user did not accept (spec/05 SH-11, OI-327).

    fun openWaiting() = launch {
        val p = call { backend.waitingVaults("") } ?: return@launch
        goTo(Screen.Waiting) { it.copy(waiting = p.vaults, waitingNext = p.next) }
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
                    ErrorCode.KEY_CHANGED -> Texts.OWNER_CHANGED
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

    // History.

    fun openHistory() = launch {
        val item = state.value.item ?: return@launch
        val h = call { backend.history(item.id) } ?: return@launch
        goTo(Screen.History(item.id)) { it.copy(history = h) }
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
        goTo(Screen.Alerts) { it.copy(alerts = a, acceptChecked = false, acceptAgain = false) }
        refreshOverview()
    }

    internal suspend fun Action.reloadAlerts() {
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
        goTo(Screen.Transparency) { it.copy(transparency = t) }
    }

    /** Sets the witnesses (TL-5): verifier keys separated by white space and the number that must co-sign. */
    fun saveWitnesses(keys: String, threshold: String) =
        changeTransparency(threshold, "Zeugen gespeichert.") { backend.setWitnesses(keys, it) }

    /** Takes a new generation of the tree, which the user knows from the operator (CL-1). */
    fun confirmGeneration(generation: String) =
        changeTransparency(generation, "Generation bestätigt.") { backend.confirmGeneration(it) }

    private fun changeTransparency(number: String, done: String, change: (Int) -> Unit) = launch {
        val n = number.trim().toIntOrNull()
        if (n == null) {
            say(messageOf(ErrorCode.INVALID), Notice.Kind.ERROR)
            return@launch
        }
        call { change(n) } ?: return@launch
        say(done)
        val t = call { backend.transparency() } ?: return@launch
        show { it.copy(transparency = t) }
        refreshOverview()
    }

    // Security report and settings.

    fun openReport() = launch {
        val r = call { backend.securityReport() } ?: return@launch
        goTo(Screen.Report) { it.copy(report = r) }
    }

    fun openSettings() = launch {
        val s = call { backend.settings() } ?: return@launch
        goTo(Screen.Settings) { it.copy(settings = s) }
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

    /** Writes the encrypted backup into the created document. One whose code nobody saw is of no use: it goes ([discard]). */
    fun saveBackup(open: () -> Int, discard: () -> Unit) = launch {
        val b = call({ if (live) messageOf(it) else Texts.BACKUP_CUT_OFF }) {
            val fd = open()
            if (fd < 0) throw BackendException(ErrorCode.UNAVAILABLE)
            backend.backup(fd)
        }
        if (b != null && show { it.copy(backup = b) }) return@launch
        withContext(io) { discard() }
        if (b != null) say(Texts.BACKUP_CUT_OFF, Notice.Kind.ERROR)
    }

    /** The user wrote the code down. */
    fun closeBackup() {
        action().show { it.copy(backup = null) }
    }

    fun askRemoveAttachment(attachmentId: String) {
        val item = state.value.item ?: return
        val a = item.attachments.firstOrNull { it.id == attachmentId } ?: return
        action().show { it.copy(confirm = Confirm.RemoveAttachment(item.id, a.id, a.name)) }
    }

    fun askRemovePasskey() {
        val item = state.value.item ?: return
        val passkey = item.passkey ?: return
        action().show { it.copy(confirm = Confirm.RemovePasskey(item.id, passkey.rpId)) }
    }

    // Share links (spec/08), as the desktop app: the link goes to the clipboard in the core.

    fun openShare() {
        val item = state.value.item ?: return
        action().goTo(Screen.Share(item.id)) {
            val fields = item.fields.map { f -> f.id }.toSet()
            it.copy(item = item, share = ShareState(item.id, fields, item.urls.isNotEmpty()), sharing = SharingState())
        }
    }

    fun editShare(change: (ShareState) -> ShareState) {
        action().show { s -> s.share?.let { s.copy(share = change(it)) } ?: s }
    }

    /** Creates the link; [password] and [email] are optional. A private SSH key needs the extra confirmation. */
    fun createShareLink(password: String, email: String) = launch {
        val st = state.value
        val sh = st.share ?: return@launch
        val item = st.item ?: return@launch
        val ids = item.fields.filter { it.id in sh.fields }
        val key = ids.any { it.kind == "ssh-private-key" }
        if (ids.isEmpty() && !sh.urls && !sh.notes) {
            say("Wähle mindestens ein Feld, die Webseiten oder die Notizen.", Notice.Kind.ERROR)
            return@launch
        }
        if (key && !sh.allowKey) {
            say("Bestätige, dass der private Schlüssel geteilt werden darf.", Notice.Kind.ERROR)
            return@launch
        }
        val draft = ShareDraft(ids.map { it.id }, sh.urls && item.urls.isNotEmpty(), sh.notes && item.notes.isNotEmpty(),
            sh.hours, sh.views, password, key && sh.allowKey, email.trim().ifEmpty { null })
        val c = callOn(Screen.Share(item.id), ::linkProblem) { backend.createShareLink(item.id, draft) } ?: return@launch
        // Whoever went on meanwhile (and may be editing) stays there.
        if (linkCreated(this, Screen.Share(item.id), c, draft.email.orEmpty(), item.id)) showItem(item.id)
    }

    fun askRevokeLink(id: String) {
        if (state.value.links.none { it.id == id }) return
        action().show { it.copy(confirm = Confirm.RevokeLink(id)) }
    }

    // Adding a new device from this one (spec/05 PR-9, PR-10).

    fun openAddDevice() {
        if (!action().goTo(Screen.AddDevice) { it.copy(pairRequest = null) }) return
        // The server accepts the new device's request only while this window is open (spec/05 PR-11).
        launch { call { backend.expectPairing() } }
    }

    /**
     * The camera scanner; [permitted] is false when the user refused the camera permission. The answer to the
     * system's question can come after a lock: then the lock screen stays.
     */
    fun openScan(permitted: Boolean) {
        if (!permitted) {
            action().say("Ohne Kamera-Berechtigung bitte den Code eintippen.", Notice.Kind.ERROR)
            return
        }
        action().show { it.copy(screen = Screen.Scan) }
    }

    fun scanFailed() {
        val shown = action().show { it.copy(screen = Screen.AddDevice) }
        if (shown) action().say("Die Kamera lässt sich nicht öffnen. Bitte den Code eintippen.", Notice.Kind.ERROR)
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
        if (state.value.screen == Screen.AddDevice) leaveTo(AccountScreen.Devices)
        reloadDevices(this)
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
        goTo(Screen.IdP) { it.copy(idpOrgs = o) }
    }

    /** Starts the login and opens the IdP in the browser ([browse]: Custom Tab, false when none opened). */
    fun startIdp(orgId: String, browse: (String) -> Boolean) = launch {
        val url = callIdp { backend.startIdpLogin(orgId, IdpRedirect.URI) } ?: return@launch
        if (!live) return@launch // the lock ended the login in the core: no browser over the lock screen
        if (!browse(url)) {
            call { backend.cancelIdpLogin() }
            say("Es gibt keinen Browser für die Anmeldung.", Notice.Kind.ERROR)
        }
    }

    /** The redirect Android handed to the app (MainActivity); the core checks it. */
    fun idpRedirect(callback: String) = launch {
        val r = callIdp { backend.finishIdpLogin(callback) } ?: return@launch
        say("Angemeldet bis ${Texts.time(r.validUntil)}." +
            (if (r.enforced) "" else " Der Server setzt die Richtlinie noch nicht durch; ein Besitzer oder Admin der " +
                "Organisation richtet das ein.") +
            if (r.subjectChanged) " Achtung: ein anderes IdP-Konto als bei der letzten Anmeldung." else "",
            if (r.subjectChanged) Notice.Kind.ERROR else Notice.Kind.SUCCESS)
        refreshList()
        refreshOverview()
        if (state.value.screen == Screen.IdP) {
            val o = call { backend.idpOrgs() } ?: return@launch
            show { it.copy(idpOrgs = o) }
        }
    }

    fun cancelIdp() = launch {
        call { backend.cancelIdpLogin() } ?: return@launch
        say("Anmeldung abgebrochen.", Notice.Kind.HINT)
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
    // (CHANGED). The screen opens with the request of the notification, whose code the user may have compared already.
    // From then on no other request takes the place of the one shown by itself: only the user's own decision that went
    // through brings the next one, or a tap. If the one shown is no longer open, the screen says so.

    /** Opens the approval screen (menu, the notification, after unlock) with the open requests. */
    fun openAgents() = launch {
        val code = agentNotified()
        val list = call { backend.agentRequests() } ?: return@launch
        if (!goTo(Screen.Agents)) return@launch
        showAgents(list, code)
        startAgentPoll()
    }

    /** The app came to the front: open requests show if the vault list is up (no busy state, nothing else moves). */
    fun resumed() {
        // While the first sync of an unlock runs, unlocked() does it at its end.
        if (state.value.screen == Screen.Vault && !opening) viewModelScope.launch { action().refreshAgents(open = true) }
    }

    /**
     * The window of the locked app has the focus (again): the user may have read the notification until now. The unlock
     * shows its request, also if another one replaces it while the unlock runs.
     */
    fun focused() {
        val s = state.value
        if (!s.screen.unlocked && !s.busy) agentAsked = agentNotified()
    }

    /**
     * The agent notification was tapped. Locked: the unlock shows the requests. On the vault list (or the approval
     * screen) the approval screen opens; elsewhere (the editor with typed values, …) nothing is dropped and a message
     * points to the menu.
     */
    fun agentsRequested() {
        agentTapped = !state.value.screen.unlocked
        if (!agentTapped) agentAsked = null // what the notification says now counts
        when (state.value.screen) {
            Screen.Vault, is Screen.Menu, Screen.Agents -> openAgents()
            else -> if (state.value.screen.unlocked) {
                action().say("Ein Agent wartet auf eine Entscheidung: Sicherheit → „$AGENTS_MENU“.", Notice.Kind.HINT)
            }
        }
    }

    /**
     * Asks the core for the open requests. [open]: go to the approval screen if there are any, or the user tapped the
     * notification of one, and the vault list is shown (after unlock, a sync, the app coming to the front), never away
     * from another screen or a selection.
     */
    private suspend fun Action.refreshAgents(open: Boolean) {
        val code = if (open && state.value.screen == Screen.Vault) agentAsked ?: agentNotified() else null
        val tapped = agentTapped
        if (open) {
            agentAsked = null
            agentTapped = false
        }
        val list = try {
            withContext(io) { backend.agentRequests() }
        } catch (_: BackendException) {
            return // locked or the server unreachable: the menu and the next check show them
        }
        if (!show { it.copy(agents = list.open, agentsRefused = list.refused) }) return
        if (state.value.screen == Screen.Agents) {
            if (!agentDeciding) showAgents(list)
        } else if (code != null && list.open.isEmpty() && !tapped) {
            onAgentShown(code) // decided elsewhere or expired, and nobody asked for it
        } else if (open && (code != null || list.open.isNotEmpty()) && state.value.screen == Screen.Vault &&
            state.value.selection == null) {
            goTo(Screen.Agents)
            showAgents(list, code)
            startAgentPoll()
        }
    }

    /**
     * Shows the request with the [code] of the notification, without one that on the screen (the same hash), or that it
     * is no longer open. Only if there is neither, the oldest. A request that appears is a new screen: "Freigeben" is
     * armed only after [AGENT_ARM_MS].
     */
    private fun Action.showAgents(list: AgentRequests, code: String? = null) {
        val shown = state.value.agentShown
        val wanted = code != null || shown != null || state.value.agentMissed
        val next = when {
            code != null -> list.open.firstOrNull { it.confirm == code }
            wanted -> list.open.firstOrNull { it.hash == shown?.hash }
            else -> list.open.firstOrNull()
        }
        val missed = wanted && next == null
        if (!show { it.copy(agents = list.open, agentsRefused = list.refused, agentMissed = missed) }) return
        if (code != null) onAgentShown(code)
        if (next?.hash != shown?.hash) putAgent(next)
    }

    /** Puts [next] on the screen, or nothing, and arms its approval after a moment. */
    private fun Action.putAgent(next: AgentRequest?) {
        agentArmJob?.cancel()
        show { it.copy(agentShown = next, agentArmed = false) }
        if (next == null) return
        onAgentShown(next.confirm)
        agentArmJob = viewModelScope.launch {
            delay(AGENT_ARM_MS)
            show { if (it.agentShown?.hash == next.hash) it.copy(agentArmed = true) else it }
        }
    }

    /** After a request was no longer open: shows the oldest of the others. */
    fun showOtherAgents() {
        val a = action()
        a.show { it.copy(agentMissed = false) }
        a.showAgents(AgentRequests(state.value.agents, state.value.agentsRefused))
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
        action().show { it.copy(agentShown = null, agentArmed = false, agentMissed = false) }
    }

    /**
     * Approves ([approve]) or denies exactly the request shown; approval only once armed. The request leaves the
     * screen at once (one request per decision). Only after a decision that went through the next one shows; otherwise
     * the same one is back, armed anew, until the list says that it is no longer open.
     */
    fun decideAgent(approve: Boolean) = launch {
        val st = state.value
        val r = st.agentShown ?: return@launch
        if (agentDeciding || st.screen != Screen.Agents || (approve && !st.agentArmed)) return@launch
        agentDeciding = true
        agentPollJob?.cancel()
        putAgent(null)
        onAgentShown(r.confirm)
        val done = call({ e ->
            when (e.code) {
                ErrorCode.CHANGED -> Texts.AGENT_CHANGED
                ErrorCode.NOT_FOUND -> Texts.AGENT_GONE
                else -> messageOf(e)
            }
        }) { backend.decideAgent(r.id, r.hash, approve) }
        if (done != null) {
            if (approve) tell("Freigegeben für ${r.agent}.") else say("Abgelehnt.")
        } else if (state.value.let { it.screen == Screen.Agents && it.agentShown == null && !it.agentMissed }) {
            putAgent(r)
        }
        val list = call { backend.agentRequests() }
        agentDeciding = false
        if (!live || state.value.screen != Screen.Agents) return@launch
        if (list != null) showAgents(list)
        startAgentPoll()
    }

    // Vaults, contacts and sharing (spec/05 §8, §9), as the desktop app. A result counts only for the vault or the
    // contact it was asked for: the user may have gone on meanwhile.

    fun openNewVault() {
        action().goTo(Screen.NewVault)
    }

    /** Creates a vault, [kind] "shared" or "secrets", and lists it. */
    fun createVault(name: String, kind: String) = launch {
        val title = name.trim()
        val id = callOn(Screen.NewVault, { if (it == ErrorCode.NAME_TAKEN) SharingTexts.VAULT_NAME else null }) {
            backend.createVault(title, kind)
        } ?: return@launch
        tell("Tresor „$title“ ist angelegt.")
        when {
            state.value.screen != Screen.NewVault -> refreshOverview()
            state.value.transfer != null -> backToTransfer()
            else -> {
                show { it.lists(vaultId = id) }
                toVault()
            }
        }
    }

    /** Shows who holds the vault listed. */
    fun openAccess() = launch {
        val id = state.value.vaultId
        val a = call { backend.vaultAccess(id) } ?: return@launch
        goTo(Screen.Access(id)) { it.copy(sharing = SharingState(access = a)) }
    }

    fun loadReads() = launch {
        val vault = state.value.sharing.access?.id ?: return@launch
        val r = call { backend.vaultReads(vault) } ?: return@launch
        sharing { if (it.access?.id == vault) it.copy(reads = r) else it }
    }

    fun openAddMember() {
        val a = state.value.sharing.access ?: return
        if (!a.canAdd) return
        action().show { it.copy(screen = Screen.AddMember(a.id), sharing = SharingState(access = a, reads = it.sharing.reads)) }
    }

    /** The choices of the add screen. */
    fun chooseMember(who: HolderKey?, role: String) {
        action().sharing { it.copy(who = who, role = role, problem = null) }
    }

    fun chooseEnd(end: End) {
        action().sharing { it.copy(end = end, problem = null) }
    }

    fun share() = launch {
        val s = state.value.screen as? Screen.AddMember ?: return@launch
        val sh = state.value.sharing
        val a = sh.access ?: return@launch
        val who = a.addable.firstOrNull { it.key == sh.who } ?: return@launch
        val until = if (sh.timed) untilOf(this, sh.end) ?: return@launch else ""
        val done = callOn(s, {
            when (it) {
                ErrorCode.INVALID -> SharingTexts.ADD_REFUSED
                ErrorCode.KEY_CHANGED -> SharingTexts.KEY_CHANGED
                ErrorCode.CHANGED -> SharingTexts.ACCESS_CHANGED
                else -> null
            }
        }) {
            when (who) {
                is VaultMember -> backend.shareVault(s.vaultId, who.id, sh.role, until)
                is VaultGroup ->
                    backend.shareVaultWithGroup(s.vaultId, who.orgId, who.id, who.people.map { it.id }, sh.role)
            }
        }
        if (done != null) {
            tell(SharingTexts.added(SharingTexts.name(who), a.name))
            if (state.value.screen == s) leaveTo(Screen.Access(s.vaultId))
        }
        reloadSharing() // also after a failure: somebody else may have changed the access
    }

    /** Asks before a person or a group loses the vault; what the removal accepts beside it is loaded first. */
    fun askUnshare(key: HolderKey) = launch {
        val s = state.value.screen
        val a = state.value.sharing.access?.takeIf { it.manage } ?: return@launch
        val who = (a.members + a.groups).firstOrNull { it.key == key } ?: return@launch
        val people = when (who) {
            is VaultMember -> listOf(who)
            is VaultGroup -> a.members.filter { it.id in who.holding }
        }
        if (people.isEmpty()) return@launch
        val p = call { backend.previewUnshare(a.id, people.map { it.id }) } ?: return@launch
        show { if (it.screen == s) it.copy(confirm = Confirm.Unshare(a.id, who, people, p)) else it }
    }

    /** Closes the list of what a removed account could read. */
    fun closeRemoved() {
        action().show { it.copy(removed = null) }
    }

    fun openContacts() = launch {
        val l = call { backend.contacts() } ?: return@launch
        goTo(Screen.Contacts) { it.copy(sharing = SharingState(contacts = l)) }
    }

    fun openNewContact() {
        action().show { it.copy(screen = Screen.NewContact(it.screen), sharing = it.sharing.copy(problem = null)) }
    }

    /** Adds the account [handle] as a contact and shows its safety number. */
    fun addContact(handle: String) = launch {
        val s = state.value.screen as? Screen.NewContact ?: return@launch
        val name = handle.trim()
        val c = callOn(s, {
            when (it) {
                ErrorCode.KEY_CHANGED -> SharingTexts.KEY_CHANGED
                ErrorCode.NAME_TAKEN -> SharingTexts.otherAccount(name)
                ErrorCode.NOT_FOUND, ErrorCode.INVALID -> SharingTexts.contactFailed(name)
                else -> null
            }
        }) { backend.addContact(name) } ?: return@launch
        show {
            if (it.screen != s) return@show it
            val others = it.sharing.contacts.filter { o -> o.id != c.id }
            it.copy(screen = Screen.Contact(c.id, s.from), sharing = it.sharing.copy(contacts = others + c, who = HolderKey.Person(c.id)))
        }
        reloadSharing()
    }

    /** Shows the safety number of an account: a contact, or somebody who holds the vault or can be added to it. */
    fun openContact(id: String) = launch {
        val from = state.value.screen
        val l = call { backend.contacts() } ?: return@launch
        if (l.none { it.id == id }) return@launch say(messageOf(ErrorCode.NOT_FOUND), Notice.Kind.ERROR)
        show {
            if (it.screen != from) return@show it
            it.copy(screen = Screen.Contact(id, from), sharing = it.sharing.copy(contacts = l, problem = null))
        }
    }

    /** Marks the contact on screen compared if [typed], which the contact read out, is the number shown. */
    fun verifyContact(typed: String) = launch {
        changePin({ "$it ist geprüft." }) { backend.verifyContact(it, typed) }
    }

    /** Compares what the server shows for the contact on screen with the pin (spec/13 AV-7b). */
    fun checkContact() = launch {
        val s = state.value.screen as? Screen.Contact ?: return@launch
        val c = call { backend.checkContact(s.id) } ?: return@launch
        show { if (it.screen == s) it.copy(sharing = it.sharing.copy(check = c, problem = null)) else it }
    }

    /** Pins the key the server shows if [typed] is its number (spec/02 PN-3). */
    fun acceptKeyChange(typed: String) = launch {
        changePin({ "$it ist neu angepinnt und geprüft." }) { backend.acceptKeyChange(it, typed) }
    }

    /** Moves the pin to the resolution of the fork on screen (spec/03 FR-12); refused, it needs a new check. */
    fun acceptResolution() = launch {
        val s = state.value.screen
        val hash = state.value.sharing.check?.resolution.orEmpty()
        if (hash.isEmpty()) return@launch
        changePin({ "Der Pin von $it steht auf der Auflösung." }, mismatch = { null }) {
            backend.acceptContactResolution(it, hash)
        }
        show { if (it.screen == s) it.copy(sharing = it.sharing.copy(check = null)) else it }
    }

    /** Changes the pin of the contact on screen, then goes back; [done] and [mismatch] get the contact's name. */
    private suspend fun Action.changePin(
        done: (String) -> String,
        mismatch: (String) -> String? = SharingTexts::mismatch,
        change: (String) -> Unit,
    ) {
        val s = state.value.screen as? Screen.Contact ?: return
        val name = state.value.sharing.contacts.firstOrNull { it.id == s.id }?.name ?: return
        callOn(s, { if (it == ErrorCode.INVALID) mismatch(name) else null }) { change(s.id) } ?: return
        tell(done(name))
        if (state.value.screen == s) leaveTo(s.from)
        reloadSharing()
    }

    internal fun Action.sharing(change: (SharingState) -> SharingState) = show { it.copy(sharing = change(it.sharing)) }

    internal fun Action.leaveTo(screen: Screen) =
        show { it.copy(screen = screen, sharing = it.sharing.copy(check = null, problem = null)) }

    /** Loads the access, org, emergency access or contacts shown anew; nothing if their screens were left meanwhile. */
    internal suspend fun Action.reloadSharing() {
        val vault = state.value.sharing.access?.id
        val org = state.value.sharing.org?.id
        val emergency = state.value.sharing.emergency
        if (vault != null) {
            val a = call { backend.vaultAccess(vault) } ?: return
            sharing { if (it.access?.id == vault) it.copy(access = a) else it }
        } else if (org != null) {
            val v = call { backend.org(org) } ?: return
            sharing { if (it.org?.id == org) it.copy(org = v) else it }
        } else if (emergency != null) {
            val v = call { backend.emergency() } ?: return
            sharing { if (it.emergency != null) it.copy(emergency = v) else it }
        } else if (state.value.sharing.contacts.isNotEmpty()) {
            val l = call { backend.contacts() } ?: return
            sharing { if (it.contacts.isEmpty()) it else it.copy(contacts = l) }
        }
    }

    /** A call from [screen]: a failure that [explain] knows stands there, any other (or after leaving) is a message. */
    internal suspend fun <T> Action.callOn(screen: Screen, explain: (ErrorCode) -> String?, f: () -> T): T? {
        sharing { it.copy(problem = null) }
        return try {
            withContext(io) { f() }
        } catch (e: BackendException) {
            val text = explain(e.code)
            when {
                text == null -> failed(e)
                state.value.screen == screen -> sharing { it.copy(problem = text) }
                else -> tell(text, Notice.Kind.ERROR)
            }
            null
        }
    }

    private fun Action.startTotp(itemId: String) {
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
    internal fun launch(f: suspend Action.() -> Unit): Job {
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
    internal suspend fun <T> Action.call(text: (BackendException) -> String, f: () -> T): T? = try {
        withContext(io) { f() }
    } catch (e: BackendException) {
        failed(e, text(e))
        null
    }

    internal suspend fun <T> Action.call(f: () -> T): T? = call({ messageOf(it) }, f)

    companion object {
        internal const val SAVE_CUT_OFF =
            "Symbolon wurde beim Speichern gesperrt. Prüfe nach dem Entsperren, ob die Änderung da ist."

        const val MIN_TOTP_WAIT = 250L

        const val NO_VAULT = "Es gibt keinen Tresor, in den du schreiben darfst."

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
            ErrorCode.CHANGED -> "Währenddessen hat sich etwas geändert. Prüfe es noch einmal und versuche es erneut."
            ErrorCode.NO_PAIRING_WINDOW ->
                "Kein Gerät deines Kontos erwartet gerade eine Kopplung. Öffne zuerst auf einem Gerät, das schon zu " +
                    "deinem Konto gehört, „Gerät hinzufügen“ und starte die Kopplung hier danach innerhalb von 10 Minuten."
            ErrorCode.STATE_MISSING ->
                "Der lokale Zustand dieses Geräts fehlt. Es wurde nichts geändert. In der App Symbolon kannst du neu " +
                    "beginnen."
            ErrorCode.STATE_CHANGED ->
                "Die Daten dieses Geräts wurden inzwischen geändert. Es wurde nichts gespeichert. Bitte versuche es " +
                    "noch einmal."
            ErrorCode.STORAGE_FULL ->
                "Der Speicherplatz für Einträge auf dem Server ist voll. Es wurde nichts gespeichert. Der Betreiber " +
                    "des Servers kann das Limit erhöhen; lösche sonst Einträge endgültig aus dem Papierkorb."
            ErrorCode.NOT_STORED ->
                "NICHT gespeichert: Der Server hat die Änderung bestätigt, liefert sie aber nicht aus. Sie gilt nicht. " +
                    "Prüfe den Stand und versuche es noch einmal; passiert es wieder, vertraue diesem Server nicht."
            ErrorCode.TREE_GENERATION ->
                "Der Server führt das Transparenzprotokoll in einer anderen Generation. " +
                    "Bestätige eine neue Generation nur, wenn der Betreiber sie dir auf einem zweiten Weg angekündigt hat."
            ErrorCode.CONTESTED ->
                "Ein anderes Gerät ändert gerade ständig etwas, deshalb wurde der Vorgang nicht fertig. Wolltest du " +
                    "jemandem den Zugriff entziehen: Schreiben kann die Person am Server nicht mehr, lesen aber noch. " +
                    "Bitte erneut versuchen."
            ErrorCode.BROKEN_HEADS ->
                "Der Server liefert für diesen Tresor Änderungen, die der Prüfung nicht standhalten. Der Vorgang wurde " +
                    "nicht abgeschlossen. Wolltest du jemandem den Zugriff entziehen: Schreiben kann die Person am " +
                    "Server nicht mehr, lesen aber noch. Was offen ist, steht bei den Meldungen."
            ErrorCode.NO_COPY ->
                "Dieses Gerät kann nicht vergleichen, weil seine eigene Kopie dafür nicht weit genug zurückreicht. Nimm ein " +
                    "anderes Gerät. Hat keins eine Kopie, hilft nur, das Gerät neu zu koppeln oder einen neuen Tresor anzulegen."
            ErrorCode.WRITE_LOST ->
                "Dieser Tresor nimmt keine Änderungen von dir mehr an. Es wurde nichts gespeichert."
            ErrorCode.AGENT_RESTORE -> "Ein KI-Agent lässt sich nicht wiederherstellen. Richte ihn neu ein."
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
            ErrorCode.NAME_TAKEN -> "Dieser Name geht nicht oder ist schon vergeben. Wähle einen anderen."
            ErrorCode.KEY_CHANGED ->
                "Der Server zeigt jetzt einen anderen Schlüssel für diesen Kontakt. Es wurde nichts geändert. Öffne " +
                    "„Kontakte“ und wähle dort „Beim Server prüfen“."
            ErrorCode.TOO_FEW_ADMINS ->
                "So blieben zu wenige Besitzer und Admins übrig, um später noch etwas zu ändern. Es wurde nichts geändert."
            ErrorCode.RP_MISMATCH ->
                "Der Server nutzt für Passkeys eine andere Domain als angegeben. Prüfe sie unter „Erweitert“."
            ErrorCode.PIN_REQUIRED -> "Der Security Key braucht seine PIN."
            ErrorCode.PIN_INVALID ->
                "Diese PIN stimmt nicht. Nach zu vielen falschen Versuchen sperrt sich der Security Key."
            ErrorCode.SECURITY_KEY ->
                "Das hat mit dem Security Key nicht geklappt. Steck genau einen ein und berühre ihn, wenn er blinkt. Nach zu " +
                    "vielen falschen PINs ist er gesperrt."
            ErrorCode.KEY_UNSUITABLE ->
                "Dieser Security Key geht nicht: Er braucht eine PIN oder einen Fingerabdruck und die Funktion „hmac-secret“."
            ErrorCode.KEY_UNCONFIRMED ->
                "Es wurde nichts hinzugefügt: Die Herkunft dieses Security Keys ist nicht bestätigt."
            ErrorCode.KEY_ENROLLED -> "Dieser Security Key ist schon in deinem Konto eingetragen."
            ErrorCode.KEY_UNKNOWN ->
                "Dieser Security Key ist nicht in diesem Konto eingetragen. Nimm einen anderen oder geh einen anderen Weg."
            ErrorCode.KEY_BUSY -> "Der Security Key arbeitet noch. Warte kurz und versuche es noch einmal."
            ErrorCode.NO_ACCOUNT_KEY ->
                "Dein Konto hat noch keinen Security Key zum Anmelden. Geh zurück und koppele dieses Handy mit einem anderen Gerät."
            ErrorCode.NOT_OFFERED -> "Dein Server bietet das nicht an. Wer ihn betreibt, kann es einschalten."
            ErrorCode.MAIL_ADDRESS -> "Diese E-Mail-Adresse geht nicht. Sie braucht die Form name@example.org, ohne Umlaute."
            ErrorCode.NO_MAIL ->
                "Dein Server verschickt keine Bestätigungs-Mails. Lass das Feld leer und nimm stattdessen ein Passwort."
            ErrorCode.IDP_LOGIN ->
                "Diese Organisation verlangt erst eine Anmeldung bei ihrem Identitätsanbieter: Konto → „Anmeldung bei " +
                    "Organisationen“."
            ErrorCode.UNKNOWN ->
                if (raw.isEmpty() || raw == code.code) "Etwas ist schiefgegangen." else "Etwas ist schiefgegangen (Code „$raw“)."
        }
    }
}
