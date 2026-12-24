package space.symbolon.android.autofill

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import java.security.MessageDigest
import java.security.SecureRandom
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.Candidate
import space.symbolon.android.core.LockState
import space.symbolon.android.core.Vault
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.ui.AppViewModel

/** What a save request carries: the target as resolved for filling (AF-2) and the values the user typed. */
class PendingSave(val target: AutofillTarget, val username: String, val password: String) {
    override fun toString(): String = "PendingSave($target, redacted)"
}

/**
 * The save request between the autofill service and [SaveActivity]. The values stay in the app's memory: the
 * PendingIntent carries a random token only, so that no password lies in an intent the system keeps. One request at
 * a time; it is taken once and expires after [TTL_MILLIS].
 */
object PendingSaves {
    const val TTL_MILLIS = 10 * 60 * 1000L
    private val random = SecureRandom()
    private var entry: Triple<String, PendingSave, Long>? = null

    @Synchronized
    fun put(save: PendingSave, now: Long = System.currentTimeMillis()): String {
        val token = ByteArray(16).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        entry = Triple(token, save, now)
        return token
    }

    @Synchronized
    fun take(token: String, now: Long = System.currentTimeMillis()): PendingSave? {
        val e = entry ?: return null
        if (!MessageDigest.isEqual(e.first.toByteArray(), token.toByteArray())) return null
        entry = null
        if (now - e.third > TTL_MILLIS) return null
        return e.second
    }
}

/** The steps of saving: unlock, choose (new login or update of a matching one), done. */
data class SaveState(
    val phase: Phase,
    val title: String = "",
    val vaults: List<Vault> = emptyList(),
    val vaultId: String = "",
    /** Logins of the same target and user name: the save may replace their password instead. */
    val matches: List<Candidate> = emptyList(),
    val busy: Boolean = false,
    val message: String? = null,
) {
    enum class Phase { GONE, LOCKED, READY, DONE }
}

/**
 * Saving a login from an autofill save request (OI-89): a new login for exactly the request's target in a writable
 * vault, or the new password for a login of the same target and user name. The core derives the URL from the
 * target and checks an update against it again (mobile.AutofillSave, AutofillUpdate).
 */
class SaveViewModel(
    private val backend: VaultBackend,
    private val io: CoroutineDispatcher,
    private var save: PendingSave?,
) : ViewModel() {
    private val _state = MutableStateFlow(SaveState(if (save == null) SaveState.Phase.GONE else SaveState.Phase.LOCKED))
    val state: StateFlow<SaveState> = _state.asStateFlow()

    /** What the login is for, as the user sees it: the web origin or the app's package name. */
    val targetText: String = when (val t = save?.target) {
        is AutofillTarget.Web -> t.origin
        is AutofillTarget.App -> t.packageName
        null -> ""
    }

    val username: String get() = save?.username ?: ""

    init {
        viewModelScope.launch { backend.locks.collect { onLocked() } }
        val s = save
        if (s != null) {
            _state.update { it.copy(title = defaultTitle(s.target)) }
            if (backend.lockState.value == LockState.UNLOCKED) step { load() }
        }
    }

    /** The core locked: what came from the vault goes, and the unlock is offered again. The typed login stays. */
    private fun onLocked() = _state.update {
        if (it.phase != SaveState.Phase.READY) return@update it
        it.copy(phase = SaveState.Phase.LOCKED, vaults = emptyList(), vaultId = "", matches = emptyList())
    }

    fun unlock() = step {
        if (backend.lockState.value == LockState.LOCKED) withContext(io) { backend.unlock() }
        load()
    }

    private suspend fun load() {
        val s = save ?: return
        val session = backend.locks.value
        val vaults = withContext(io) { backend.overview() }.vaults.filter { it.writable }
        val matches = withContext(io) { backend.autofillCandidates(s.target) }.filter { it.username == s.username }
        // Locked or cancelled meanwhile: nothing of the vault shows any more.
        if (save == null || backend.locks.value != session) return
        _state.update {
            it.copy(phase = SaveState.Phase.READY, vaults = vaults, vaultId = vaults.firstOrNull()?.id ?: "",
                matches = matches,
                message = if (vaults.isEmpty()) "Es gibt keinen Tresor, in den du schreiben darfst." else null)
        }
    }

    fun setTitle(t: String) = _state.update { it.copy(title = t) }

    fun setVault(id: String) = _state.update { st -> if (st.vaults.any { it.id == id }) st.copy(vaultId = id) else st }

    /** Saves a new login. */
    fun saveNew() = step {
        val s = save ?: return@step
        val st = _state.value
        if (st.phase != SaveState.Phase.READY || st.vaultId.isEmpty()) return@step
        val title = st.title.trim().ifEmpty { defaultTitle(s.target) }
        withContext(io) { backend.autofillSave(st.vaultId, s.target, title, s.username, s.password) }
        done()
    }

    /** Replaces the password of a matching login. */
    fun update(itemId: String) = step {
        val s = save ?: return@step
        if (_state.value.phase != SaveState.Phase.READY || _state.value.matches.none { it.itemId == itemId }) return@step
        withContext(io) { backend.autofillUpdate(itemId, s.target, s.password) }
        done()
    }

    private fun done() {
        save = null
        _state.update { it.copy(phase = SaveState.Phase.DONE, message = null) }
    }

    /** Drops the values (cancel, or the activity goes away). */
    fun cancel() {
        save = null
        _state.update { it.copy(phase = SaveState.Phase.GONE) }
    }

    override fun onCleared() {
        save = null
    }

    private fun step(f: suspend () -> Unit) = viewModelScope.launch {
        _state.update { it.copy(busy = true, message = null) }
        try {
            f()
        } catch (e: BackendException) {
            _state.update { it.copy(message = AppViewModel.messageOf(e)) }
        } finally {
            _state.update { it.copy(busy = false) }
        }
    }

    companion object {
        fun defaultTitle(t: AutofillTarget): String = when (t) {
            is AutofillTarget.Web -> t.origin.substringAfter("://")
            is AutofillTarget.App -> t.packageName
        }
    }
}
