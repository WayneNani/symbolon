package space.symbolon.android.ui

import kotlinx.coroutines.Job
import kotlinx.coroutines.withContext
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.KeyAccess

/*
 * Security keys on the USB port (spec/05 §2.1): the sign-in of this phone with a key, and a new key of the account. The PIN is
 * only an argument here: it is never part of the state, and the field that took it goes with each try.
 */

enum class KeyPhase {
    /** Waits for the user to plug the key in, also after a failure. */
    PLUG,

    /** The system asks whether the app may use the key. */
    ASK,
    TOUCH,

    /** The key wants its PIN. */
    PIN,

    /** Cancelled, but the core has not ended yet: the key may still have done it. */
    ENDING,
}

/**
 * Where the work with a key stands, and what went wrong before. [anyway]: the user wants the key although nobody vouches for it.
 * That holds for one try with its PIN: after any other end the next key is checked again.
 */
data class KeyStep(val phase: KeyPhase = KeyPhase.PLUG, val problem: String? = null, val anyway: Boolean = false)

private val AppViewModel.keyStep: KeyStep?
    get() = when (val s = state.value.screen) {
        is SetupStep.Key -> s.step
        is AccountScreen.AddKey -> s.step
        else -> null
    }

private fun AppViewModel.toStep(a: AppViewModel.Action, step: KeyStep) {
    if (state.value.screen is SetupStep.Key) return showSetup(SetupStep.Key(step))
    a.show { if (it.screen is AccountScreen.AddKey) it.copy(screen = AccountScreen.AddKey(step)) else it }
}

/**
 * Runs [f] with the connected key. Null: it did not come to that. Otherwise its outcome; after a failure the step for another
 * try shows, except when the user cancelled.
 */
private suspend fun AppViewModel.withKey(a: AppViewModel.Action, f: () -> Unit): Result<Unit>? = with(a) {
    val from = keyStep?.takeIf { it.phase == KeyPhase.PLUG || it.phase == KeyPhase.PIN } ?: return null
    toStep(a, KeyStep(KeyPhase.ASK, anyway = from.anyway))
    val access = call { backend.prepareSecurityKey() }
    if (keyStep?.phase != KeyPhase.ASK) return null // left meanwhile
    toStep(a, when (access) {
        KeyAccess.READY -> KeyStep(KeyPhase.TOUCH, anyway = from.anyway)
        KeyAccess.MISSING -> KeyStep(problem = AccountTexts.KEY_MISSING)
        KeyAccess.DENIED -> KeyStep(problem = AccountTexts.KEY_DENIED)
        null -> KeyStep()
    })
    if (access != KeyAccess.READY) return null
    try {
        withContext(io) { f() }
        Result.success(Unit)
    } catch (e: BackendException) {
        if (keyStep?.phase == KeyPhase.TOUCH) {
            toStep(a, when (e.code) {
                ErrorCode.PIN_REQUIRED -> KeyStep(KeyPhase.PIN, anyway = from.anyway)
                ErrorCode.PIN_INVALID -> KeyStep(KeyPhase.PIN, AppViewModel.messageOf(e), from.anyway)
                else -> KeyStep(problem = AccountTexts.keyProblem(e))
            })
        }
        Result.failure(e)
    }
}

/** Looks up the account to sign in to; the key comes next. */
fun AppViewModel.startKeySignIn(server: String, handle: String, deviceName: String, rpId: String): Job = launch {
    if (state.value.screen != SetupStep.KeyForm) return@launch
    call({ if (it.code == ErrorCode.INVALID) AccountTexts.RECOVER_INVALID else AppViewModel.messageOf(it) }) {
        backend.startKeySignIn(server.trim(), handle.trim(), deviceName.trim(), rpId.trim())
    } ?: return@launch
    showSetup(SetupStep.Key())
}

/** Signs this phone in with the connected key; [pin] is "" until the key asks for it. */
fun AppViewModel.signInWithKey(pin: String): Job = launch {
    if (state.value.screen !is SetupStep.Key) return@launch
    val r = withKey(this) { backend.finishKeySignIn(pin) } ?: return@launch
    val e = r.exceptionOrNull() as BackendException? ?: return@launch joined(this)
    if (keyStep?.phase == KeyPhase.PIN) return@launch
    if (keyStep?.phase == KeyPhase.ENDING) return@launch begin()
    // The core keeps the sign-in for another try, unless it is gone, the server lied or this phone has joined already.
    val over = e.code == ErrorCode.NOT_FOUND || e.code == ErrorCode.INTEGRITY || call { backend.setup() }?.kind != "new"
    if (!over) return@launch
    begin()
    failed(e, if (e.code == ErrorCode.NOT_FOUND) AccountTexts.KEY_ENDED else AppViewModel.messageOf(e))
}

/** Opens the page for a new key of the account. */
fun AppViewModel.openAddKey() {
    action().show { if (it.screen == AccountScreen.Devices) it.copy(screen = AccountScreen.AddKey()) else it }
}

/** Registers the connected key as [name]; [pin] is "" until the key asks for it. */
fun AppViewModel.addKey(name: String, pin: String): Job = launch {
    val anyway = (state.value.screen as? AccountScreen.AddKey ?: return@launch).step.anyway
    val r = withKey(this) { backend.addSecurityKey(pin, name.trim(), anyway) } ?: return@launch
    if (r.isFailure && !live) return@launch say(AccountTexts.KEY_CUT_OFF, Notice.Kind.ERROR)
    if (r.isFailure && keyStep?.phase != KeyPhase.ENDING) {
        val e = r.exceptionOrNull() as BackendException
        if (e.code == ErrorCode.KEY_UNCONFIRMED) show { it.copy(confirm = AccountConfirm.Unconfirmed(name)) }
        return@launch
    }
    if (r.isSuccess) say(AccountTexts.KEY_ADDED)
    leaveTo(AccountScreen.Devices)
    reloadDevices(this) // also after a cancellation, which may have come too late
}

/** The user wants the key [name] although nobody vouches for it. The PIN was not kept: the key asks again. */
internal fun AppViewModel.addKeyAnyway(a: AppViewModel.Action, name: String) {
    if (keyStep?.phase != KeyPhase.PLUG) return
    toStep(a, KeyStep(anyway = true))
    addKey(name, "")
}

/** Leaves the page of a key. While the key works, its outcome decides what shows next. */
fun AppViewModel.cancelKey(): Job = launch {
    val setup = state.value.screen is SetupStep
    val phase = keyStep?.phase ?: return@launch
    if (phase == KeyPhase.TOUCH || phase == KeyPhase.ENDING) {
        toStep(this, KeyStep(KeyPhase.ENDING))
        call { if (setup) backend.cancelSetup() else backend.cancelSecurityKey() }
        return@launch
    }
    // The page goes first, so that a permission that comes now starts nothing.
    if (setup) showSetup(Screen.Setup) else leaveTo(AccountScreen.Devices)
    if (phase == KeyPhase.ASK) call { backend.cancelSecurityKey() }
    if (setup) call { backend.cancelSetup() }
}
