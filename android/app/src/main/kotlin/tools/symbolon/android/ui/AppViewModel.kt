package tools.symbolon.android.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import tools.symbolon.android.core.Alert
import tools.symbolon.android.core.BackendException
import tools.symbolon.android.core.DiffEntry
import tools.symbolon.android.core.ErrorCode
import tools.symbolon.android.core.History
import tools.symbolon.android.core.ItemDetail
import tools.symbolon.android.core.ItemSummary
import tools.symbolon.android.core.LockState
import tools.symbolon.android.core.Overview
import tools.symbolon.android.core.SecurityReport
import tools.symbolon.android.core.Settings
import tools.symbolon.android.core.SyncStatus
import tools.symbolon.android.core.TotpCode
import tools.symbolon.android.core.Transparency
import tools.symbolon.android.core.TrashedItem
import tools.symbolon.android.core.VaultBackend
import tools.symbolon.android.push.PushController
import tools.symbolon.android.push.PushStatus

/** The screens of the app. */
sealed interface Screen {
    data object Loading : Screen
    data object Setup : Screen
    data class Pairing(val code: String) : Screen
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

    /** Screens that show vault data: only while the core is unlocked. */
    val unlocked: Boolean
        get() = this !is Loading && this !is Setup && this !is Pairing && this !is Locked
}

/** A destructive step that waits for the user's confirmation in a dialog. */
sealed interface Confirm {
    data class Purge(val itemId: String, val title: String) : Confirm
    data class RestoreVersion(val itemId: String, val rev: Long) : Confirm
}

/**
 * Everything the screens show. Decrypted values ([items], [item], [revealed], [totp], [editor], [diffRevealed], …)
 * are dropped as soon as the core locks, so that nothing outlives the core's own keys (spec/07 KS-5).
 */
data class UiState(
    val screen: Screen = Screen.Loading,
    val busy: Boolean = false,
    val message: String? = null,
    val query: String = "",
    val items: List<ItemSummary> = emptyList(),
    val item: ItemDetail? = null,
    val revealed: Map<String, String> = emptyMap(),
    val totp: TotpCode? = null,
    val sync: SyncStatus? = null,
    val push: PushStatus = PushStatus.OFF,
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
) {
    override fun toString(): String = "UiState($screen, busy=$busy)"
}

/**
 * The state machine of the app over [VaultBackend]: setup and pairing, unlock, the vault list with search, an
 * item with reveal, copy and TOTP, the editor, trash, history, the notification area with the transparency alarm,
 * the transparency status, the security report and the settings. Every backend call runs on [io].
 */
class AppViewModel(
    private val backend: VaultBackend,
    private val io: CoroutineDispatcher,
    private val now: () -> Long = System::currentTimeMillis,
    private val push: PushController? = null,
    private val onUnlocked: () -> Unit = {},
) : ViewModel() {
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()
    private var totpJob: Job? = null

    init {
        viewModelScope.launch {
            backend.lockState.collect { s -> if (s == LockState.LOCKED) onLocked() }
        }
        viewModelScope.launch {
            val setup = call { backend.setup() } ?: return@launch
            _state.update {
                it.copy(screen = when {
                    setup.kind == "pairing" -> Screen.Pairing(setup.code)
                    setup.kind == "new" -> Screen.Setup
                    backend.lockState.value == LockState.UNLOCKED -> Screen.Vault
                    else -> Screen.Locked
                })
            }
            if (_state.value.screen == Screen.Vault) {
                refreshList()
                refreshOverview()
            }
        }
    }

    /** After every unlock: drop the locked-app notification and bring the subscription up to date (NT-10, NT-13). */
    private suspend fun unlocked() {
        refreshOverview()
        onUnlocked()
        val p = push ?: return
        val status = withContext(io) { p.refresh() }
        _state.update { it.copy(push = status) }
    }

    /** Switches notifications on or off for this device (NT-6). */
    fun setPush(on: Boolean) = launch {
        val p = push ?: return@launch
        val status = withContext(io) { if (on) p.enable() else p.disable() }
        _state.update { it.copy(push = status) }
    }

    private fun onLocked() {
        totpJob?.cancel()
        _state.update {
            UiState(screen = if (it.screen.unlocked) Screen.Locked else it.screen, busy = it.busy,
                message = it.message, push = it.push)
        }
    }

    fun startPairing(server: String, handle: String, deviceName: String) = launch {
        val code = call { backend.startPairing(server.trim(), handle.trim(), deviceName.trim()) } ?: return@launch
        _state.update { it.copy(screen = Screen.Pairing(code)) }
        if (call { backend.awaitPairing() } == null) {
            _state.update { it.copy(screen = Screen.Setup) }
            return@launch
        }
        _state.update { it.copy(screen = Screen.Vault) }
        refreshList()
        unlocked()
    }

    fun cancelPairing() = launch {
        call { backend.cancelPairing() }
        _state.update { it.copy(screen = Screen.Setup) }
    }

    fun unlock() = launch {
        call { backend.unlock() } ?: return@launch
        _state.update { it.copy(screen = Screen.Vault, message = null) }
        refreshList()
        unlocked()
    }

    fun lock() = launch { withContext(io) { backend.lock() } }

    fun search(query: String) {
        _state.update { it.copy(query = query) }
        launch { refreshList() }
    }

    private suspend fun refreshList() {
        val q = _state.value.query
        val items = call { backend.listItems(q) } ?: return
        val sync = call { backend.syncStatus() }
        _state.update { it.copy(items = items, sync = sync) }
    }

    /** Counts, vaults and the alarm of the notification area (the banner on every screen). */
    private suspend fun refreshOverview() {
        val o = call { backend.overview() } ?: return
        _state.update { it.copy(overview = o) }
    }

    fun syncNow() = launch {
        val sync = call { backend.syncNow() } ?: return@launch
        _state.update { it.copy(sync = sync) }
        refreshList()
        refreshOverview()
    }

    fun open(id: String) = launch { show(id) }

    /** Shows item [id]; false when it cannot be read (the message says why). */
    private suspend fun show(id: String): Boolean {
        val item = call { backend.item(id) } ?: return false
        _state.update {
            it.copy(screen = Screen.Item(id), item = item, revealed = emptyMap(), totp = null, editor = null,
                history = null, diff = null, diffFrom = null, diffRevealed = emptyMap())
        }
        if (item.hasTotp) startTotp(id)
        return true
    }

    /** Back one level; the vault list is the top. Data of the screen left is dropped. */
    fun back() {
        totpJob?.cancel()
        when (val s = _state.value.screen) {
            is Screen.Item -> toVault()
            is Screen.Edit -> {
                _state.update { it.copy(editor = null) }
                if (s.itemId != null) open(s.itemId) else toVault()
            }
            is Screen.History -> open(s.itemId)
            is Screen.AcceptAlarm -> _state.update {
                it.copy(screen = Screen.Alerts, acceptChecked = false, acceptAgain = false, transparency = null)
            }
            Screen.Trash, Screen.Alerts, Screen.Transparency, Screen.Report, Screen.Settings -> toVault()
            else -> Unit
        }
    }

    private fun toVault() {
        _state.update {
            it.copy(screen = Screen.Vault, item = null, revealed = emptyMap(), totp = null, editor = null,
                history = null, diff = null, diffFrom = null, diffRevealed = emptyMap(), trash = emptyList(),
                report = null, settings = null, alerts = emptyList(), transparency = null, confirm = null)
        }
        launch {
            refreshList()
            refreshOverview()
        }
    }

    fun toggleReveal(fieldId: String) = launch {
        val item = _state.value.item ?: return@launch
        if (fieldId in _state.value.revealed) {
            _state.update { it.copy(revealed = it.revealed - fieldId) }
            return@launch
        }
        val v = call { backend.revealField(item.id, fieldId) } ?: return@launch
        _state.update { it.copy(revealed = it.revealed + (fieldId to v)) }
    }

    fun copy(itemId: String, fieldId: String) = launch {
        val secs = call { backend.copyField(itemId, fieldId) } ?: return@launch
        _state.update { it.copy(message = "Kopiert. Die Zwischenablage wird nach $secs s geleert.") }
    }

    fun copyTotp(itemId: String) = launch {
        val secs = call { backend.copyTotpCode(itemId) } ?: return@launch
        _state.update { it.copy(message = "Code kopiert. Die Zwischenablage wird nach $secs s geleert.") }
    }

    fun openUrl(itemId: String, index: Int) = launch { call { backend.openUrl(itemId, index) } }

    fun dismissMessage() = _state.update { it.copy(message = null) }

    // The editor (OI-89).

    /** A new item in the first writable vault. */
    fun newItem() = launch {
        if (_state.value.overview == null) refreshOverview()
        val vault = _state.value.overview?.vaults?.firstOrNull { it.writable }
        if (vault == null) {
            _state.update { it.copy(message = "Es gibt keinen Tresor, in den du schreiben darfst.") }
            return@launch
        }
        totpJob?.cancel()
        _state.update { it.copy(screen = Screen.Edit(null), editor = EditorState.create(vault.id)) }
    }

    /** Edits the item shown. */
    fun editItem() {
        val item = _state.value.item ?: return
        if (item.type !in Schemas.types) return
        totpJob?.cancel()
        _state.update {
            it.copy(screen = Screen.Edit(item.id), editor = EditorState.edit(item), revealed = emptyMap(), totp = null)
        }
    }

    /** Changes the editor's state (typing, adding and removing fields, the type of a new item). */
    fun edit(change: (EditorState) -> EditorState) {
        _state.update { s -> s.editor?.let { s.copy(editor = change(it).copy(problem = null)) } ?: s }
    }

    /** Puts a generated password into field [key] of the editor. */
    fun generate(key: Int) = launch {
        val pw = call { backend.generatePassword() } ?: return@launch
        edit { it.setField(key, pw) }
    }

    fun saveEditor() = launch {
        val e = _state.value.editor ?: return@launch
        val draft = when (val r = e.draft()) {
            is EditorState.Result.Problem -> {
                _state.update { it.copy(editor = e.copy(problem = r.text)) }
                return@launch
            }
            is EditorState.Result.Ok -> r.draft
        }
        val itemId = e.itemId
        val id = if (itemId == null) {
            call { backend.createItem(e.vaultId, draft) } ?: return@launch
        } else {
            call { backend.updateItem(itemId, draft) } ?: return@launch
            itemId
        }
        _state.update { it.copy(editor = null, message = "Gespeichert.") }
        refreshOverview()
        if (!show(id)) toVault()
    }

    // Trash.

    fun trashItem() = launch {
        val item = _state.value.item ?: return@launch
        call { backend.moveToTrash(item.id) } ?: return@launch
        _state.update { it.copy(message = "„${item.title}“ liegt im Papierkorb.") }
        toVault()
    }

    fun openTrash() = launch {
        val t = call { backend.listTrash() } ?: return@launch
        totpJob?.cancel()
        _state.update { it.copy(screen = Screen.Trash, trash = t, item = null, revealed = emptyMap(), totp = null) }
    }

    private suspend fun reloadTrash() {
        val t = call { backend.listTrash() } ?: return
        _state.update { it.copy(trash = t) }
        refreshOverview()
    }

    fun restoreItem(id: String) = launch {
        val title = _state.value.trash.firstOrNull { it.id == id }?.title ?: return@launch
        call { backend.restoreItem(id) } ?: return@launch
        _state.update { it.copy(message = "„$title“ wiederhergestellt.") }
        reloadTrash()
    }

    /** Asks before an item is deleted for good. */
    fun askPurge(id: String) {
        val t = _state.value.trash.firstOrNull { it.id == id } ?: return
        _state.update { it.copy(confirm = Confirm.Purge(id, t.title)) }
    }

    fun dismissConfirm() = _state.update { it.copy(confirm = null) }

    /** Runs the step the user confirmed. */
    fun confirm() = launch {
        val c = _state.value.confirm ?: return@launch
        _state.update { it.copy(confirm = null) }
        when (c) {
            is Confirm.Purge -> {
                call { backend.purgeItem(c.itemId) } ?: return@launch
                _state.update { it.copy(message = "„${c.title}“ endgültig gelöscht.") }
                reloadTrash()
            }
            is Confirm.RestoreVersion -> {
                call { backend.restoreVersion(c.itemId, c.rev) } ?: return@launch
                _state.update { it.copy(message = "Version ${c.rev} wiederhergestellt.") }
                open(c.itemId)
            }
        }
    }

    // History.

    fun openHistory() = launch {
        val item = _state.value.item ?: return@launch
        val h = call { backend.history(item.id) } ?: return@launch
        totpJob?.cancel()
        _state.update {
            it.copy(screen = Screen.History(item.id), history = h, diff = null, diffFrom = null,
                diffRevealed = emptyMap(), revealed = emptyMap(), totp = null)
        }
    }

    private fun currentRev(): Long? = _state.value.history?.versions?.firstOrNull { it.current }?.rev

    /** Compares version [rev] with the current one. */
    fun compare(rev: Long) = launch {
        val s = _state.value.screen as? Screen.History ?: return@launch
        val cur = currentRev() ?: return@launch
        val d = call { backend.diff(s.itemId, rev, cur) } ?: return@launch
        _state.update { it.copy(diff = d, diffFrom = rev, diffRevealed = emptyMap()) }
    }

    /** Shows or hides the two values of one secret change (two calls, one value each). */
    fun toggleDiffValue(entryId: String) = launch {
        val s = _state.value.screen as? Screen.History ?: return@launch
        if (entryId in _state.value.diffRevealed) {
            _state.update { it.copy(diffRevealed = it.diffRevealed - entryId) }
            return@launch
        }
        val from = _state.value.diffFrom ?: return@launch
        val cur = currentRev() ?: return@launch
        val old = call { backend.revealDiffValue(s.itemId, from, cur, entryId, false) } ?: return@launch
        val new = call { backend.revealDiffValue(s.itemId, from, cur, entryId, true) } ?: return@launch
        _state.update { it.copy(diffRevealed = it.diffRevealed + (entryId to (old to new))) }
    }

    fun askRestoreVersion(rev: Long) {
        val s = _state.value.screen as? Screen.History ?: return
        _state.update { it.copy(confirm = Confirm.RestoreVersion(s.itemId, rev)) }
    }

    // The notification area and the transparency log (OI-203).

    fun openAlerts() = launch {
        val a = call { backend.alerts() } ?: return@launch
        totpJob?.cancel()
        _state.update {
            it.copy(screen = Screen.Alerts, alerts = a, item = null, revealed = emptyMap(), totp = null,
                editor = null, acceptChecked = false, acceptAgain = false)
        }
        refreshOverview()
    }

    private suspend fun reloadAlerts() {
        val a = call { backend.alerts() } ?: return
        _state.update { it.copy(alerts = a) }
        refreshOverview()
    }

    /** Acknowledges an event; conditions have no decision and cannot be dismissed. */
    fun acknowledge(id: String) = launch {
        val a = _state.value.alerts.firstOrNull { it.id == id } ?: return@launch
        if (a.decision != "acknowledge") return@launch
        call { backend.resolveAlert(id, "acknowledge") } ?: return@launch
        _state.update { it.copy(message = "Zur Kenntnis genommen.") }
        reloadAlerts()
    }

    /** Opens the acceptance of an alarm: the evidence is loaded (a scan) before anything can be confirmed. */
    fun review(id: String) = launch {
        val a = _state.value.alerts.firstOrNull { it.id == id } ?: return@launch
        if (a.decision != "accept") return@launch
        _state.update { it.copy(transparency = null, acceptChecked = false, acceptAgain = false) }
        val t = call { backend.transparency() } ?: return@launch
        _state.update { it.copy(screen = Screen.AcceptAlarm(id), transparency = t) }
    }

    fun setAcceptChecked(checked: Boolean) = _state.update { it.copy(acceptChecked = checked) }

    /**
     * Accepts the alarm (TL-7), only on the acceptance screen, after the evidence was shown and the user ticked the
     * check. The core drops its view and scans again; a new contradiction keeps the alarm.
     */
    fun accept() = launch {
        val st = _state.value
        val s = st.screen as? Screen.AcceptAlarm ?: return@launch
        if (!st.acceptChecked || st.transparency == null) return@launch
        try {
            withContext(io) { backend.resolveAlert(s.alertId, "accept") }
        } catch (e: BackendException) {
            _state.update {
                if (e.code == ErrorCode.INTEGRITY) {
                    it.copy(acceptAgain = true, acceptChecked = false)
                } else {
                    it.copy(message = messageOf(e.code))
                }
            }
            val t = call { backend.transparency() }
            if (t != null) _state.update { it.copy(transparency = t) }
            reloadAlerts()
            return@launch
        }
        _state.update {
            it.copy(screen = Screen.Alerts, acceptChecked = false, acceptAgain = false, transparency = null,
                message = "Bestätigt; die neue Prüfung fand keinen Widerspruch.")
        }
        reloadAlerts()
    }

    /** The transparency status (a scan, TL-3b). */
    fun openTransparency() = launch {
        val t = call { backend.transparency() } ?: return@launch
        totpJob?.cancel()
        _state.update { it.copy(screen = Screen.Transparency, transparency = t, item = null, revealed = emptyMap()) }
    }

    /** Sets the witnesses (TL-5): kids separated by white space and the number that must co-sign. */
    fun saveWitnesses(kids: String, threshold: String) = launch {
        val n = threshold.trim().toIntOrNull()
        if (n == null) {
            _state.update { it.copy(message = messageOf(ErrorCode.INVALID)) }
            return@launch
        }
        call { backend.setWitnesses(kids, n) } ?: return@launch
        _state.update { it.copy(message = "Zeugen gespeichert.") }
        val t = call { backend.transparency() } ?: return@launch
        _state.update { it.copy(transparency = t) }
        refreshOverview()
    }

    // Security report and settings.

    fun openReport() = launch {
        val r = call { backend.securityReport() } ?: return@launch
        totpJob?.cancel()
        _state.update { it.copy(screen = Screen.Report, report = r, item = null, revealed = emptyMap()) }
    }

    fun openSettings() = launch {
        val s = call { backend.settings() } ?: return@launch
        totpJob?.cancel()
        _state.update { it.copy(screen = Screen.Settings, settings = s, item = null, revealed = emptyMap()) }
    }

    fun saveSettings(idleLockMinutes: Int, clipboardSeconds: Int) = launch {
        call { backend.setSettings(idleLockMinutes, clipboardSeconds) } ?: return@launch
        val s = call { backend.settings() } ?: return@launch
        _state.update { it.copy(settings = s, message = "Gespeichert.") }
    }

    private fun startTotp(itemId: String) {
        totpJob?.cancel()
        totpJob = viewModelScope.launch {
            // Only while the item is shown: the loop ends by itself after back or lock, even before a cancel.
            while (_state.value.screen == Screen.Item(itemId)) {
                val code = call { backend.totpCode(itemId) } ?: return@launch
                _state.update { it.copy(totp = code) }
                delay((code.validUntilMillis - now()).coerceIn(MIN_TOTP_WAIT, code.period * 1000))
            }
        }
    }

    private fun launch(f: suspend () -> Unit) = viewModelScope.launch {
        _state.update { it.copy(busy = true) }
        try {
            f()
        } finally {
            _state.update { it.copy(busy = false) }
        }
    }

    /** Runs a backend call on [io]; a failure becomes the message of the state and null. */
    private suspend fun <T> call(f: () -> T): T? = try {
        withContext(io) { f() }
    } catch (e: BackendException) {
        _state.update { it.copy(message = messageOf(e.code)) }
        null
    }

    companion object {
        const val MIN_TOTP_WAIT = 250L

        /** The bounds of the device-local settings (internal/vaultapp settings.go). */
        val IDLE_MINUTES = 1..60
        val CLIPBOARD_SECONDS = 10..120

        /** The user-facing text of an error code (German, like the desktop UI). */
        fun messageOf(code: ErrorCode): String = when (code) {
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
            ErrorCode.UNKNOWN -> "Unbekannter Fehler."
        }
    }
}
