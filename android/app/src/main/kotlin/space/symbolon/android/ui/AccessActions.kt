package space.symbolon.android.ui

import java.text.Normalizer
import java.time.Instant
import java.time.LocalDate
import java.time.LocalTime
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.temporal.ChronoUnit
import kotlinx.coroutines.Job
import space.symbolon.android.core.Alert
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.VaultRelease

/*
 * Access for a time, requests for access and the release of a waiting vault (spec/15, spec/03 AN-4), as AccessRequests.tsx of
 * the desktop app. An answer goes to the request that was on screen, never to the one that took its place.
 */

/** When an access ends (spec/15 TG-1). */
sealed interface End {
    data object Never : End
    data class Days(val days: Long) : End

    /** An RFC 3339 time. */
    data class At(val time: String) : End

    /** As the core takes it, "" for no end; null if the time is over. */
    fun until(now: Long): String? = when (this) {
        Never -> ""
        is Days -> Instant.ofEpochMilli(now).truncatedTo(ChronoUnit.SECONDS).plus(days, ChronoUnit.DAYS).toString()
        is At -> time.takeIf { OffsetDateTime.parse(it).toInstant().toEpochMilli() > now }
    }

    companion object {
        /** The longest access for a time. */
        const val MAX_DAYS = 365L

        /** The last second of [day]. */
        fun of(day: LocalDate, zone: ZoneId = ZoneId.systemDefault()): End =
            At(day.atTime(LocalTime.MAX).atZone(zone).toInstant().truncatedTo(ChronoUnit.SECONDS).toString())
    }
}

/** The forms that an alert opens. */
sealed interface AlertScreen : Screen {
    /** The yes to the request of [alert]; [end] is what the form starts with. */
    data class Grant(val alert: Alert, val end: End) : AlertScreen {
        override fun toString(): String = "Grant"
    }

    /** What the release of the waiting vault of [alert] accepts. */
    data class Release(val alert: Alert, val shown: VaultRelease) : AlertScreen {
        override fun toString(): String = "Release"
    }
}

/** The no to the request of [alert]. */
data class RefuseRequest(val alert: Alert) : Confirm

/** An emergency request that comes through by itself: the no ends the setup behind it. */
internal val Alert.comesBySelf: Boolean get() = kind == "breakglass-request" && request?.unmatched == false

internal fun AppViewModel.shows(a: Alert) = state.value.screen == Screen.Alerts && a in state.value.alerts

fun AppViewModel.askRefuse(a: Alert) {
    if (shows(a) && a.request != null) action().show { it.copy(confirm = RefuseRequest(a)) }
}

/** The no the user confirmed. */
internal suspend fun AppViewModel.refuse(a: AppViewModel.Action, alert: Alert): Unit = with(a) {
    val r = alert.request ?: return
    if (alert.comesBySelf) {
        val items = call { backend.endBreakGlass(r.vaultId, r.accountId) }
        when {
            items == null -> Unit
            items.isEmpty() -> finished(a, AccessTexts.objected(alert.name))
            // The access had begun already.
            !show { it.copy(removed = Removed(alert.name, items)) } -> say(SharingTexts.REMOVED)
        }
    } else if (call { backend.denyRequest(r.vaultId, r.requestId) } != null) {
        finished(a, AccessTexts.denied(alert.name))
    }
    reloadAlerts() // also after a failure: the request may be gone
}

/** Opens the yes to the request of [a], with the end that was asked for unless it is over. */
fun AppViewModel.openGrant(a: Alert) {
    val r = a.request?.takeIf { shows(a) && !it.unmatched } ?: return
    val asked = if (r.until.isEmpty()) End.Never else End.At(r.until)
    val end = if (asked.until(now()) == null) End.Days(1) else asked
    action().show { it.copy(screen = AlertScreen.Grant(a, end), sharing = SharingState()) }
}

/** Says yes to the request on screen, with [role] until [end]. */
fun AppViewModel.grant(role: String, end: End): Job = launch {
    val s = state.value.screen as? AlertScreen.Grant ?: return@launch
    val r = s.alert.request ?: return@launch
    val until = untilOf(this, end) ?: return@launch
    answer(this, s, AccessTexts.GRANT_CHANGED, { backend.grantRequest(r.vaultId, r.requestId, r.hash, role, until) }) {
        finished(this, SharingTexts.added(s.alert.name, s.alert.vault))
    }
}

/**
 * Runs the decision [f] about what [s] shows, says with [done] what came of it and loads the alerts again. If that is gone,
 * [changed] says so over the alerts. After any other failure the form stays for another try; [explain] tells it there.
 */
internal suspend fun <T> AppViewModel.answer(a: AppViewModel.Action, s: AlertScreen, changed: String, f: () -> T,
    explain: (ErrorCode) -> String? = { null }, done: (T) -> Unit): Unit = with(a) {
    var over = true
    val r = callOn(s, explain) {
        try {
            f()
        } catch (e: BackendException) {
            over = e.code == ErrorCode.CHANGED || e.code == ErrorCode.NOT_FOUND
            throw e
        }
    }
    if (r != null) done(r) else if (over) say(changed, Notice.Kind.ERROR)
    if (over && state.value.screen == s) leaveTo(Screen.Alerts)
    reloadAlerts()
}

/** [end] as the core takes it; null, with the reason on screen, if it is over. */
internal fun AppViewModel.untilOf(a: AppViewModel.Action, end: End): String? = with(a) {
    end.until(now()).also { until -> sharing { it.copy(problem = if (until == null) AccessTexts.END_OVER else null) } }
}

/** Shows what the release of the waiting vault of [a] accepts. */
fun AppViewModel.openRelease(a: Alert): Job = launch {
    if (!shows(a)) return@launch
    val r = call { backend.vaultRelease(a.id) } ?: return@launch reloadAlerts()
    show { if (it.screen == Screen.Alerts) it.copy(screen = AlertScreen.Release(a, r)) else it }
}

/** Releases what is on screen. The core releases what it showed last, which can be newer: so it shows it once more. */
fun AppViewModel.release(): Job = launch {
    val s = state.value.screen as? AlertScreen.Release ?: return@launch
    if (!s.shown.allowed) return@launch
    val done = call({ if (it.code == ErrorCode.CHANGED) AccessTexts.RELEASE_CHANGED else AppViewModel.messageOf(it) }) {
        if (backend.vaultRelease(s.alert.id) != s.shown) throw BackendException(ErrorCode.CHANGED)
        backend.releaseVault(s.alert.id)
    }
    if (done != null) say(AccessTexts.RELEASED)
    if (state.value.screen == s) leaveTo(Screen.Alerts)
    reloadAlerts()
}

/** The most bytes of a reason (spec/15 AR-1). */
private const val MAX_REASON = 256

/** The core counts the normalised text. */
internal fun reasonTooLong(reason: String): Boolean =
    Normalizer.normalize(reason.trim(), Normalizer.Form.NFC).toByteArray().size > MAX_REASON

/** Opens the form that asks for access to a vault, with the requests that are still open. */
fun AppViewModel.openRequestAccess(): Job = launch {
    val from = (state.value.screen as? OrgScreen)?.takeIf { it !is OrgScreen.Request } ?: return@launch
    val s = OrgScreen.Request(from)
    show { it.copy(screen = s, sharing = it.sharing.copy(problem = null, requests = emptyList())) }
    val l = call { backend.ownAccessRequests() } ?: return@launch
    show { if (it.screen == s) it.copy(sharing = it.sharing.copy(requests = l)) else it }
}

/** Asks the admins of the vault for access; in an [emergency] it comes by itself, for a time the admins set. */
fun AppViewModel.requestAccess(vaultId: String, role: String, end: End, reason: String, emergency: Boolean): Job = launch {
    val s = state.value.screen as? OrgScreen.Request ?: return@launch
    if (reasonTooLong(reason)) return@launch
    val until = if (emergency) "" else untilOf(this, end) ?: return@launch
    callOn(s, { if (it == ErrorCode.INVALID || it == ErrorCode.NOT_FOUND) AccessTexts.REQUEST_REFUSED else null }) {
        backend.requestAccess(vaultId.trim(), role, until, reason.trim(), emergency)
    } ?: return@launch
    say(if (emergency) AccessTexts.EMERGENCY_REQUESTED else AccessTexts.REQUESTED)
    if (state.value.screen == s) leaveTo(s.from)
}
