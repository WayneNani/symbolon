package tools.symbolon.android.core

import kotlinx.coroutines.flow.StateFlow

/**
 * The app's view of the core (AP 3.1): the calls of the gomobile surface `tools.symbolon.mobile.App` with Kotlin
 * types. [GoBackend] is the only implementation that touches the generated bindings; view models and the autofill
 * code use this interface, so that the JVM unit tests run without the native library.
 *
 * Every call may block (the core serialises calls, and unlock, pairing and sync talk to the server): callers run
 * them off the main thread. Failures are [BackendException] with a fixed [ErrorCode].
 */
interface VaultBackend {
    /** The lock state as the core reports it, including the idle lock. */
    val lockState: StateFlow<LockState>

    fun setup(): Setup
    fun unlock()
    fun lock()
    fun startPairing(server: String, handle: String, deviceName: String): String
    fun awaitPairing()
    fun cancelPairing()
    fun syncStatus(): SyncStatus
    fun syncNow(): SyncStatus
    fun listItems(text: String): List<ItemSummary>
    fun item(id: String): ItemDetail
    fun revealField(itemId: String, fieldId: String): String
    fun copyField(itemId: String, fieldId: String): Int
    fun totpCode(itemId: String): TotpCode
    fun copyTotpCode(itemId: String): Int
    fun openUrl(itemId: String, index: Int)
    fun autofillCandidates(target: AutofillTarget): List<Candidate>
    fun autofillLogin(itemId: String, target: AutofillTarget): Login

    /** Notifications (spec/17): the server's configuration and this device's subscription. */
    fun pushConfig(): PushConfig
    fun registerPush(endpoint: String, p256dh: ByteArray, auth: ByteArray)
    fun unregisterPush()

    /** A checked ping arrived: the normal sync; [ErrorCode.LOCKED] while locked (NT-12, NT-13). */
    fun pushReceived()
}

/** What the server reports about notifications (a claim, shown only). */
data class PushConfig(val enabled: Boolean, val origins: List<String>, val subscribed: Boolean)

enum class LockState { LOCKED, UNLOCKED }

/** The error codes of the surface (mobile.Code*); the message of a core error never reaches the app. */
enum class ErrorCode(val code: String) {
    LOCKED("locked"),
    NOT_FOUND("not-found"),
    INTEGRITY("integrity"),
    INVALID("invalid"),
    UNAVAILABLE("unavailable"),
    CANCELLED("cancelled"),
    UNLOCK_FAILED("unlock-failed"),
    WITHHELD("withheld"),
    QUOTA("quota"),
    UNKNOWN("unknown");

    companion object {
        /** Maps the message of an exception from the bindings (the code, possibly after a class-name prefix). */
        fun of(message: String?): ErrorCode {
            if (message == null) return UNKNOWN
            return entries.firstOrNull { message == it.code || message.endsWith(": " + it.code) } ?: UNKNOWN
        }
    }
}

class BackendException(val code: ErrorCode) : Exception(code.code)

/** Whether this installation holds a device ("ready"), none yet ("new") or a pairing waits ("pairing"). */
data class Setup(val kind: String, val keyStore: String, val code: String)

data class SyncStatus(
    val state: String,
    val lastSync: String,
    val problem: String,
    val device: String,
    val failedVaults: Int,
    val maintenancePending: Boolean,
    /** The app reads its own validated copy (server unreachable or forked at unlock, spec/07 CS-19): read-only. */
    val localCopy: Boolean = false,
)

data class ItemSummary(
    val id: String,
    val title: String,
    val subtitle: String,
    val type: String,
    val badges: List<String>,
    val copyFieldId: String,
)

data class FieldView(
    val id: String,
    val kind: String,
    val label: String,
    val concealed: Boolean,
    val value: String,
)

data class ItemDetail(
    val id: String,
    val title: String,
    val type: String,
    val urls: List<String>,
    val fields: List<FieldView>,
    val notes: String,
    val tags: List<String>,
    val hasTotp: Boolean,
    val passkeyRpId: String,
)

data class TotpCode(val code: String, val period: Long, val validUntilMillis: Long)

/** The target of an autofill request (spec/04 AF-1): a web origin vouched for by a trusted browser, or an app. */
sealed class AutofillTarget {
    data class Web(val origin: String) : AutofillTarget()
    data class App(val packageName: String) : AutofillTarget()
}

/** A login that matches an autofill target: no secret (AF-6). */
data class Candidate(val itemId: String, val title: String, val username: String)

/** The credential of the login the user picked. */
class Login(val username: String, val password: String) {
    override fun toString(): String = "Login(redacted)"
}
