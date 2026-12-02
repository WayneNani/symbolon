package tools.symbolon.android.ui

import kotlinx.coroutines.flow.MutableStateFlow
import tools.symbolon.android.core.AccountChange
import tools.symbolon.android.core.Alert
import tools.symbolon.android.core.AutofillTarget
import tools.symbolon.android.core.BackendException
import tools.symbolon.android.core.Candidate
import tools.symbolon.android.core.DeviceInfo
import tools.symbolon.android.core.DiffEntry
import tools.symbolon.android.core.ErrorCode
import tools.symbolon.android.core.FieldView
import tools.symbolon.android.core.Finding
import tools.symbolon.android.core.History
import tools.symbolon.android.core.ItemDetail
import tools.symbolon.android.core.ItemDraft
import tools.symbolon.android.core.ItemSummary
import tools.symbolon.android.core.LockState
import tools.symbolon.android.core.Login
import tools.symbolon.android.core.Overview
import tools.symbolon.android.core.PushConfig
import tools.symbolon.android.core.SecurityReport
import tools.symbolon.android.core.Settings
import tools.symbolon.android.core.Setup
import tools.symbolon.android.core.SyncStatus
import tools.symbolon.android.core.TotpCode
import tools.symbolon.android.core.Transparency
import tools.symbolon.android.core.TrashedItem
import tools.symbolon.android.core.Vault
import tools.symbolon.android.core.VaultBackend
import tools.symbolon.android.core.Version
import tools.symbolon.android.core.Witness

/**
 * A backend in memory for the view-model and screen tests: one login with a password and a TOTP (unless
 * [withTotp] is false: then a view-model test can run until idle while the item is shown) in a writable
 * vault, the trash, a history of two versions, a notification area with an account change and (on demand) a
 * transparency alarm, settings and a security report.
 */
class FakeBackend(var setupKind: String = "ready", withTotp: Boolean = true) : VaultBackend {
    override val lockState = MutableStateFlow(LockState.LOCKED)
    var unlockError: ErrorCode? = null
    var awaitError: ErrorCode? = null
    val calls = mutableListOf<String>()
    var totpCalls = 0

    private var mail = ItemDetail(
        id = "v:1", title = "Mail", type = "login", urls = listOf("https://mail.example.org"),
        fields = listOf(
            FieldView("0.0", "username", "", false, "alice"),
            FieldView("0.1", "password", "", true, ""),
        ),
        notes = "", tags = emptyList(), hasTotp = withTotp, passkeyRpId = "", vaultId = "v",
    )
    private var mailTrashed = false

    /** Drafts written (create and update), in order. */
    val drafts = mutableListOf<ItemDraft>()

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
        if (mailTrashed) return emptyList()
        val all = listOf(ItemSummary("v:1", mail.title, "alice", "login", emptyList(), "0.1"))
        return all.filter { it.title.contains(text, ignoreCase = true) }
    }

    override fun item(id: String): ItemDetail {
        locked()
        if (id != mail.id || mailTrashed) throw BackendException(ErrorCode.NOT_FOUND)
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

    // Notification area and transparency (OI-203).

    /** A transparency alarm stands; [acceptError] is what accepting it fails with (INTEGRITY: a new contradiction). */
    var alarm = false
    var acceptError: ErrorCode? = null
    private var changeAcked = false
    var transparencyScans = 0
    var witnesses: Pair<String, Int>? = null

    override fun overview(): Overview {
        locked()
        return Overview(if (mailTrashed) 0 else 1, if (mailTrashed) 1 else 0, 0,
            listOf(Vault("v", "Persönlich", "personal", true)), alerts().size, alarm)
    }

    override fun alerts(): List<Alert> {
        locked()
        val out = mutableListOf<Alert>()
        if (alarm) {
            out += Alert("tl", "transparency-alarm", "alarm", "", "", "rollback", emptyList(), "", "", "accept")
        }
        out += Alert("stale", "witness-stale", "warning", "abcdef01", "", "", emptyList(), "", "", "")
        if (!changeAcked) {
            out += Alert("chg", "account-change", "info", "Laptop", "", "",
                List(8) { AccountChange("add-authority", "recovery", "") }, "2026-11-23T10:00:00Z", "", "acknowledge")
        }
        return out
    }

    override fun resolveAlert(id: String, decision: String) {
        locked()
        calls += "resolve $id $decision"
        when {
            id == "chg" && decision == "acknowledge" && !changeAcked -> changeAcked = true
            id == "tl" && decision == "accept" && alarm -> {
                acceptError?.let { throw BackendException(it) }
                alarm = false
            }
            else -> throw BackendException(ErrorCode.INVALID)
        }
    }

    override fun transparency(): Transparency {
        locked()
        transparencyScans++
        val ws = witnesses?.first?.split(Regex("\\s+"))?.filter { it.isNotEmpty() }.orEmpty()
        return Transparency(true, 42, 40, witnesses?.second ?: 0,
            ws.map { Witness(it, 40, "2026-11-23T10:00:00Z", false) }, 0,
            if (alarm) "rollback" else "", "", if (alarm) 42 else 0, if (alarm) 50 else 0, 0, 0, false,
            if (alarm) "contradicted" else "exact", "")
    }

    override fun setWitnesses(kids: String, threshold: Int) {
        locked()
        if (threshold < 0) throw BackendException(ErrorCode.INVALID)
        witnesses = kids to threshold
    }

    // Editor, trash and history (OI-89).

    override fun generatePassword(): String = "generated-password-20"

    override fun createItem(vaultId: String, draft: ItemDraft): String {
        locked()
        if (vaultId != "v") throw BackendException(ErrorCode.NOT_FOUND)
        drafts += draft
        calls += "create ${draft.type} ${draft.title}"
        return "v:2"
    }

    override fun updateItem(itemId: String, draft: ItemDraft) {
        locked()
        if (itemId != mail.id) throw BackendException(ErrorCode.NOT_FOUND)
        drafts += draft
        calls += "update ${draft.title}"
        mail = mail.copy(title = draft.title)
    }

    override fun moveToTrash(itemId: String) {
        locked()
        calls += "trash $itemId"
        mailTrashed = true
    }

    override fun restoreItem(itemId: String) {
        locked()
        calls += "restore $itemId"
        mailTrashed = false
    }

    override fun purgeItem(itemId: String) {
        locked()
        calls += "purge $itemId"
        mailTrashed = false
        mail = mail.copy(id = "gone")
    }

    override fun listTrash(): List<TrashedItem> {
        locked()
        if (!mailTrashed) return emptyList()
        return listOf(TrashedItem(mail.id, mail.title, "login", "2026-11-23T10:00:00Z", "2026-12-23T10:00:00Z", true))
    }

    override fun history(itemId: String): History {
        locked()
        return History(listOf(Version(1, "alice", "changed", listOf("field"), true),
            Version(0, "alice", "created", emptyList(), false)), false)
    }

    override fun diff(itemId: String, fromRev: Long, toRev: Long): List<DiffEntry> {
        locked()
        calls += "diff $fromRev $toRev"
        return listOf(DiffEntry("0", "field", "password", "", "changed", true, "", ""),
            DiffEntry("1", "title", "", "", "changed", false, "Post", "Mail"))
    }

    override fun revealDiffValue(itemId: String, fromRev: Long, toRev: Long, entryId: String, newer: Boolean): String {
        locked()
        calls += "reveal-diff $entryId $newer"
        return if (newer) "new-secret" else "old-secret"
    }

    override fun restoreVersion(itemId: String, rev: Long) {
        locked()
        calls += "restore-version $rev"
    }

    private var settings = Settings(5, 30)

    override fun settings(): Settings {
        locked()
        return settings
    }

    override fun setSettings(idleLockMinutes: Int, clipboardSeconds: Int) {
        locked()
        if (idleLockMinutes !in 1..60 || clipboardSeconds !in 10..120) throw BackendException(ErrorCode.INVALID)
        settings = Settings(idleLockMinutes, clipboardSeconds)
    }

    override fun securityReport(): SecurityReport {
        locked()
        return SecurityReport(0, 2, 1, 0, 1, 0, 9, 10,
            listOf(Finding("v:1", "Mail", "reused", 2), Finding("v:1", "Mail", "weak", 30)),
            listOf(DeviceInfo("Emulator", "desktop", "tpm", true), DeviceInfo("Laptop", "desktop", "software", false)))
    }

    var saved: Triple<String, AutofillTarget, String>? = null

    override fun autofillSave(vaultId: String, target: AutofillTarget, title: String, username: String, password: String): String {
        locked()
        if (password.isEmpty()) throw BackendException(ErrorCode.INVALID)
        saved = Triple(vaultId, target, title)
        calls += "save $title $username"
        return "v:3"
    }

    override fun autofillUpdate(itemId: String, target: AutofillTarget, password: String) {
        locked()
        if (itemId != mail.id) throw BackendException(ErrorCode.NOT_FOUND)
        calls += "update-password $itemId"
    }

    private fun locked() {
        if (lockState.value == LockState.LOCKED) throw BackendException(ErrorCode.LOCKED)
    }
}
