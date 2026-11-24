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
import tools.symbolon.android.core.BackendException
import tools.symbolon.android.core.ErrorCode
import tools.symbolon.android.core.ItemDetail
import tools.symbolon.android.core.ItemSummary
import tools.symbolon.android.core.LockState
import tools.symbolon.android.core.SyncStatus
import tools.symbolon.android.core.TotpCode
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
}

/**
 * Everything the screens show. Decrypted values ([items], [item], [revealed], [totp]) are dropped as soon as the
 * core locks, so that nothing outlives the core's own keys (spec/07 KS-5).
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
)

/**
 * The state machine of the app over [VaultBackend]: setup and pairing, unlock, the vault list with search, an
 * item with reveal, copy and TOTP. Every backend call runs on [io].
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
            if (_state.value.screen == Screen.Vault) refreshList()
        }
    }

    /** After every unlock: drop the locked-app notification and bring the subscription up to date (NT-10, NT-13). */
    private suspend fun unlocked() {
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
            val screen = if (it.screen is Screen.Vault || it.screen is Screen.Item) Screen.Locked else it.screen
            it.copy(screen = screen, items = emptyList(), item = null, revealed = emptyMap(), totp = null, sync = null)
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

    fun syncNow() = launch {
        val sync = call { backend.syncNow() } ?: return@launch
        _state.update { it.copy(sync = sync) }
        refreshList()
    }

    fun open(id: String) = launch {
        val item = call { backend.item(id) } ?: return@launch
        _state.update { it.copy(screen = Screen.Item(id), item = item, revealed = emptyMap(), totp = null) }
        if (item.hasTotp) startTotp(id)
    }

    fun back() {
        totpJob?.cancel()
        _state.update {
            when (it.screen) {
                is Screen.Item -> it.copy(screen = Screen.Vault, item = null, revealed = emptyMap(), totp = null)
                else -> it
            }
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

        /** The user-facing text of an error code (German, like the desktop UI). */
        fun messageOf(code: ErrorCode): String = when (code) {
            ErrorCode.LOCKED -> "Symbolon ist gesperrt."
            ErrorCode.NOT_FOUND -> "Nicht gefunden."
            ErrorCode.INTEGRITY ->
                "Der Server hat Daten geliefert, die die Prüfung nicht bestehen. Symbolon verwendet sie nicht."
            ErrorCode.INVALID -> "Eingabe ungültig."
            ErrorCode.UNAVAILABLE -> "Server oder Schlüsselspeicher nicht erreichbar."
            ErrorCode.CANCELLED -> "Abgebrochen."
            ErrorCode.UNLOCK_FAILED -> "Entsperren fehlgeschlagen."
            ErrorCode.WITHHELD -> "Der Server hält Daten zurück."
            ErrorCode.QUOTA -> "Zu viele Anfragen, bitte später erneut versuchen."
            ErrorCode.UNKNOWN -> "Unbekannter Fehler."
        }
    }
}
