package space.symbolon.android.ui

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import space.symbolon.android.core.LockState
import space.symbolon.android.core.VaultBackend

/**
 * The state of the screens, and the only code that writes it. The core can lock at any moment, also while a call of
 * an action runs: what the action shows afterwards must neither bring back decrypted values nor leave the lock
 * screen (spec/07 KS-5). So there are two ways to change the state:
 *
 * - [show] for vault data and the screens of the unlocked app. It needs the session the action began in and does
 *   nothing once that session was locked, even if another one is open by now.
 * - [update] for what also stands while the core is locked: setup, the lock screen, notifications, neutral messages.
 *   While the core is locked it drops everything else.
 *
 * A session is named by the number of locks before it ([VaultBackend.locks]).
 */
internal class UiStore(private val backend: VaultBackend) {
    private val flow = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = flow.asStateFlow()

    /** The session now; an action keeps the one it began in. */
    fun session(): Long = backend.locks.value

    /** No lock since [session] was read (it may not have been unlocked at all). */
    fun current(session: Long): Boolean = backend.locks.value == session

    /** [session] is unlocked and was not locked since. */
    fun live(session: Long): Boolean = current(session) && backend.lockState.value == LockState.UNLOCKED

    /** Shows vault data or a screen of the unlocked app; false, with nothing changed, when [session] is over. */
    fun show(session: Long, change: (UiState) -> UiState): Boolean {
        if (!live(session)) return false
        flow.update(change)
        return true
    }

    /** Changes what also stands while the core is locked. */
    fun update(change: (UiState) -> UiState) = flow.update {
        val next = change(it)
        if (backend.lockState.value == LockState.LOCKED) next.locked() else next
    }

    /** The core locked. Actions that still run belong to the session that ended: they keep no button waiting. */
    fun lock() = flow.update { it.locked().copy(busy = false) }
}
