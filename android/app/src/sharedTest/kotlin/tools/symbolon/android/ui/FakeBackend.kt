package tools.symbolon.android.ui

import kotlinx.coroutines.flow.MutableStateFlow
import tools.symbolon.android.core.AutofillTarget
import tools.symbolon.android.core.BackendException
import tools.symbolon.android.core.Candidate
import tools.symbolon.android.core.ErrorCode
import tools.symbolon.android.core.FieldView
import tools.symbolon.android.core.ItemDetail
import tools.symbolon.android.core.ItemSummary
import tools.symbolon.android.core.LockState
import tools.symbolon.android.core.Login
import tools.symbolon.android.core.PushConfig
import tools.symbolon.android.core.Setup
import tools.symbolon.android.core.SyncStatus
import tools.symbolon.android.core.TotpCode
import tools.symbolon.android.core.VaultBackend

/** A backend in memory for the view-model tests: one login with a password and a TOTP. */
class FakeBackend(var setupKind: String = "ready") : VaultBackend {
    override val lockState = MutableStateFlow(LockState.LOCKED)
    var unlockError: ErrorCode? = null
    var awaitError: ErrorCode? = null
    val calls = mutableListOf<String>()
    var totpCalls = 0

    private val mail = ItemDetail(
        id = "v:1", title = "Mail", type = "login", urls = listOf("https://mail.example.org"),
        fields = listOf(
            FieldView("0.0", "username", "", false, "alice"),
            FieldView("0.1", "password", "", true, ""),
        ),
        notes = "", tags = emptyList(), hasTotp = true, passkeyRpId = "",
    )

    override fun setup() = Setup(setupKind, "android-keystore", if (setupKind == "pairing") "CODE" else "")

    override fun unlock() {
        calls += "unlock"
        unlockError?.let { throw BackendException(it) }
        lockState.value = LockState.UNLOCKED
    }

    override fun lock() {
        calls += "lock"
        lockState.value = LockState.LOCKED
    }

    override fun startPairing(server: String, handle: String, deviceName: String): String {
        calls += "pair $server $handle $deviceName"
        if (!server.startsWith("https://")) throw BackendException(ErrorCode.INVALID)
        return "ABCD-EFGH"
    }

    override fun awaitPairing() {
        awaitError?.let { throw BackendException(it) }
        lockState.value = LockState.UNLOCKED
    }

    override fun cancelPairing() {
        calls += "cancel"
    }

    private var lastSync = "2026-11-23T10:00:00Z"

    override fun syncStatus() = SyncStatus("ok", lastSync, "", "confirmed", 0, false)
    override fun syncNow(): SyncStatus {
        lastSync = "2026-11-23T11:00:00Z"
        return syncStatus()
    }

    override fun listItems(text: String): List<ItemSummary> {
        locked()
        val all = listOf(ItemSummary("v:1", "Mail", "alice", "login", emptyList(), "0.1"))
        return all.filter { it.title.contains(text, ignoreCase = true) }
    }

    override fun item(id: String): ItemDetail {
        locked()
        if (id != mail.id) throw BackendException(ErrorCode.NOT_FOUND)
        return mail
    }

    override fun revealField(itemId: String, fieldId: String): String {
        locked()
        return "s3cret"
    }

    override fun copyField(itemId: String, fieldId: String): Int {
        calls += "copy $fieldId"
        return 30
    }

    override fun totpCode(itemId: String): TotpCode {
        locked()
        totpCalls++
        return TotpCode("12345$totpCalls", 30, 30_000L * totpCalls)
    }

    override fun copyTotpCode(itemId: String) = 30
    override fun openUrl(itemId: String, index: Int) {
        calls += "open $index"
    }

    override fun autofillCandidates(target: AutofillTarget) = listOf(Candidate("v:1", "Mail", "alice"))
    override fun autofillLogin(itemId: String, target: AutofillTarget) = Login("alice", "s3cret")

    var pushEnabled = true
    var registerError: ErrorCode? = null
    var registered: Triple<String, ByteArray, ByteArray>? = null
    var pushes = 0

    override fun pushConfig(): PushConfig {
        locked()
        return PushConfig(pushEnabled, listOf("https://push.example.org"), registered != null)
    }

    override fun registerPush(endpoint: String, p256dh: ByteArray, auth: ByteArray) {
        locked()
        registerError?.let { throw BackendException(it) }
        calls += "register $endpoint"
        registered = Triple(endpoint, p256dh, auth)
    }

    override fun unregisterPush() {
        locked()
        calls += "unregister"
        registered = null
    }

    override fun pushReceived() {
        locked()
        pushes++
    }

    private fun locked() {
        if (lockState.value == LockState.LOCKED) throw BackendException(ErrorCode.LOCKED)
    }
}
