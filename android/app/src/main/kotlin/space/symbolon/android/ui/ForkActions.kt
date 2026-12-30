package space.symbolon.android.ui

import kotlinx.coroutines.Job
import kotlinx.coroutines.sync.withLock
import space.symbolon.android.core.AccountFork
import space.symbolon.android.core.Alert
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.LogFork
import space.symbolon.android.core.Reuploaded

/*
 * The server shows something else than this device knows (spec/03 FR-4…FR-8, spec/28 W-B), as Forks.tsx of the desktop app: compare
 * both versions and decide, or upload what the server lost. The core takes a decision only for what it compared last.
 */

sealed interface ForkScreen : AlertScreen {
    /** Both versions of the account. */
    data class Account(val fork: AccountFork) : ForkScreen {
        override fun toString(): String = "Account"
    }

    /** Cleans up the server's version of [from] with a recovery code. */
    data class Resolve(val from: Account) : ForkScreen {
        override fun toString(): String = "Resolve"
    }

    /** Both versions of the vault or org of [alert]. */
    data class Log(val alert: Alert, val fork: LogFork) : ForkScreen {
        override fun toString(): String = "Log"
    }

    data class Uploaded(val result: Reuploaded) : ForkScreen {
        override fun toString(): String = "Uploaded"
    }
}

/** The yes to the upload of what the server lost. */
data object ReuploadLost : Confirm

/** Compares both versions of what [a] is about. */
fun AppViewModel.openFork(a: Alert): Job = launch {
    comparing.withLock {
        if (!shows(a)) return@launch // another comparison came first and is on screen
        val s = call({ if (it.code == ErrorCode.NOT_FOUND) ForkTexts.GONE else AppViewModel.messageOf(it) }) {
            if (a.kind == "account-fork") ForkScreen.Account(backend.accountFork()) else ForkScreen.Log(a, backend.logFork(a.id))
        } ?: return@launch reloadAlerts()
        show { if (it.screen == Screen.Alerts) it.copy(screen = s, sharing = SharingState()) else it }
    }
}

/** Follows the server's version on screen, which another device or an admin resolved. */
fun AppViewModel.acceptFork(): Job = launch {
    val s = state.value.screen as? ForkScreen ?: return@launch
    val accept = when {
        s is ForkScreen.Account && s.fork.resolved -> backend::acceptAccountFork
        s is ForkScreen.Log && s.fork.resolved -> { -> backend.acceptLogFork(s.alert.id) }
        else -> return@launch
    }
    answer(this, s, ForkTexts.CHANGED, accept) { say(ForkTexts.ACCEPTED) }
}

/** Opens the form that cleans up the server's version of the account on screen. */
fun AppViewModel.openResolve() {
    val s = state.value.screen as? ForkScreen.Account ?: return
    if (s.fork.resolvable) action().show { it.copy(screen = ForkScreen.Resolve(s), sharing = SharingState()) }
}

/** Cleans it up with [code], which goes only to the core, and removes the signers [remove]. */
fun AppViewModel.resolveAccount(code: String, remove: Set<String>): Job = launch {
    val s = state.value.screen as? ForkScreen.Resolve ?: return@launch
    val ids = s.from.fork.signers.map { it.id }.filter { it in remove }
    answer(this, s, ForkTexts.CHANGED, { backend.resolveAccountFork(code.trim(), ids) },
        explain = { if (it == ErrorCode.INVALID) ForkTexts.WRONG_CODE else null }) { say(ForkTexts.RESOLVED) }
}

/** Keeps the server's version of the vault or org on screen, with the restrictions of this device's. */
fun AppViewModel.resolveLog(): Job = launch {
    val s = (state.value.screen as? ForkScreen.Log)?.takeIf { it.fork.open } ?: return@launch
    answer(this, s, ForkTexts.CHANGED, { backend.resolveLogFork(s.alert.id) }) {
        if (it.done) say(ForkTexts.LOG_RESOLVED) else say(ForkTexts.proposed(it), Notice.Kind.HINT)
    }
}

fun AppViewModel.askReupload(a: Alert) {
    if (shows(a)) action().show { it.copy(confirm = ReuploadLost) }
}

/** The upload the user confirmed. */
internal suspend fun AppViewModel.reupload(a: AppViewModel.Action): Unit = with(a) {
    val r = call { backend.reupload() }
    if (r != null && !show { if (it.screen == Screen.Alerts) it.copy(screen = ForkScreen.Uploaded(r)) else it }) {
        say(ForkTexts.uploaded(r.uploaded)) // locked meanwhile
    }
    reloadAlerts()
}
