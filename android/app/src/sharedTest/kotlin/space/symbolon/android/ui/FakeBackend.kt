package space.symbolon.android.ui

import java.util.concurrent.CountDownLatch
import kotlinx.coroutines.flow.MutableStateFlow
import space.symbolon.android.core.AccessRequest
import space.symbolon.android.core.Account
import space.symbolon.android.core.AccountChange
import space.symbolon.android.core.AccountFork
import space.symbolon.android.core.AccountHistory
import space.symbolon.android.core.AgentChoice
import space.symbolon.android.core.AgentField
import space.symbolon.android.core.AgentHint
import space.symbolon.android.core.AgentInfo
import space.symbolon.android.core.AgentRefusal
import space.symbolon.android.core.AgentRequest
import space.symbolon.android.core.AgentRequests
import space.symbolon.android.core.AgentRule
import space.symbolon.android.core.AgentSecretInfo
import space.symbolon.android.core.Alert
import space.symbolon.android.core.Approval
import space.symbolon.android.core.AttachmentInfo
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.Backup
import space.symbolon.android.core.BrokenChain
import space.symbolon.android.core.Candidate
import space.symbolon.android.core.CodeCheck
import space.symbolon.android.core.CodeCount
import space.symbolon.android.core.Contact
import space.symbolon.android.core.ContactCheck
import space.symbolon.android.core.CreatedLink
import space.symbolon.android.core.Deletion
import space.symbolon.android.core.DeviceInfo
import space.symbolon.android.core.DeviceRemoval
import space.symbolon.android.core.DeviceVault
import space.symbolon.android.core.DiffEntry
import space.symbolon.android.core.EmergencyRequest
import space.symbolon.android.core.EmergencySetup
import space.symbolon.android.core.EmergencyTrust
import space.symbolon.android.core.EmergencyView
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.ExposedItem
import space.symbolon.android.core.FieldView
import space.symbolon.android.core.Finding
import space.symbolon.android.core.ForkChange
import space.symbolon.android.core.ForkFact
import space.symbolon.android.core.ForkSigner
import space.symbolon.android.core.History
import space.symbolon.android.core.IdpLoginResult
import space.symbolon.android.core.IdpOrg
import space.symbolon.android.core.Invitation
import space.symbolon.android.core.ItemDetail
import space.symbolon.android.core.ItemDraft
import space.symbolon.android.core.ItemSummary
import space.symbolon.android.core.KeptItem
import space.symbolon.android.core.KeyAccess
import space.symbolon.android.core.LockState
import space.symbolon.android.core.LogChange
import space.symbolon.android.core.LogFork
import space.symbolon.android.core.Login
import space.symbolon.android.core.Org
import space.symbolon.android.core.OrgGroup
import space.symbolon.android.core.OrgJoined
import space.symbolon.android.core.OrgMember
import space.symbolon.android.core.OrgView
import space.symbolon.android.core.Overview
import space.symbolon.android.core.OwnAccessRequest
import space.symbolon.android.core.PairingRequestInfo
import space.symbolon.android.core.PasskeyChoice
import space.symbolon.android.core.PasskeyCreationOffer
import space.symbolon.android.core.PasskeyInfo
import space.symbolon.android.core.PasskeyOffer
import space.symbolon.android.core.PasskeyQuestion
import space.symbolon.android.core.PasskeyRequest
import space.symbolon.android.core.PasskeyTarget
import space.symbolon.android.core.PastAuthority
import space.symbolon.android.core.Place
import space.symbolon.android.core.PlacedLogin
import space.symbolon.android.core.PolicyChange
import space.symbolon.android.core.Proposal
import space.symbolon.android.core.ProposalChange
import space.symbolon.android.core.PushConfig
import space.symbolon.android.core.RecoverySheet
import space.symbolon.android.core.RemovalPreview
import space.symbolon.android.core.RequestDraft
import space.symbolon.android.core.RequestLinkInfo
import space.symbolon.android.core.Reuploaded
import space.symbolon.android.core.SecurityReport
import space.symbolon.android.core.Settings
import space.symbolon.android.core.Setup
import space.symbolon.android.core.ShareDraft
import space.symbolon.android.core.ShareLinkInfo
import space.symbolon.android.core.SignInWay
import space.symbolon.android.core.SourceVault
import space.symbolon.android.core.StayingItem
import space.symbolon.android.core.Submission
import space.symbolon.android.core.SubmissionField
import space.symbolon.android.core.SyncStatus
import space.symbolon.android.core.TagCount
import space.symbolon.android.core.TotpCode
import space.symbolon.android.core.TotpInfo
import space.symbolon.android.core.TransferPlan
import space.symbolon.android.core.TransferResult
import space.symbolon.android.core.TransferTarget
import space.symbolon.android.core.TransferredItem
import space.symbolon.android.core.Transparency
import space.symbolon.android.core.TransparencyAlarm
import space.symbolon.android.core.TrashPlan
import space.symbolon.android.core.TrashResult
import space.symbolon.android.core.TrashedItem
import space.symbolon.android.core.Vault
import space.symbolon.android.core.VaultAccess
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.core.VaultGroup
import space.symbolon.android.core.VaultMember
import space.symbolon.android.core.VaultRead
import space.symbolon.android.core.VaultRelease
import space.symbolon.android.core.Version
import space.symbolon.android.core.WaitingChange
import space.symbolon.android.core.WaitingPage
import space.symbolon.android.core.WaitingVault
import space.symbolon.android.core.Witness

/**
 * A backend in memory for the view-model and screen tests: one login with a password and a TOTP (unless
 * [withTotp] is false: then a view-model test can run until idle while the item is shown) in a writable
 * vault, the trash, a history of two versions, a notification area with an account change and (on demand) a
 * transparency alarm, settings and a security report.
 */
class FakeBackend(var setupKind: String = "ready", withTotp: Boolean = true) : VaultBackend {
    override val lockState = MutableStateFlow(LockState.LOCKED)
    override val locks = MutableStateFlow(0L)
    override val synced = MutableStateFlow(0L to "")
    override val questions = MutableStateFlow(0L)
    private var broken: BrokenChain? = null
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
        notes = "", tags = listOf("Arbeit"), totp = if (withTotp) TotpInfo() else null, vaultId = "v",
        signIn = listOf(SignInWay("passkey", "YubiKey A"), SignInWay("codes", "")),
        passkey = PasskeyInfo("mail.example.org", "alice"),
    )
    private var mailTrashed = false

    /** Drafts written (create and update), in order. */
    val drafts = mutableListOf<ItemDraft>()

    override fun setup() = Setup(setupKind, "android-keystore", if (setupKind == "pairing") "CODE" else "")

    /** Holds the unlock, the new account and the list until it opens. */
    var gate: CountDownLatch? = null

    override fun unlock() {
        calls += "unlock"
        gate?.await()
        unlockError?.let { throw BackendException(it) }
        lockState.value = LockState.UNLOCKED
    }

    override fun lock() {
        calls += "lock"
        if (lockState.value == LockState.LOCKED) return // the core tells only changes
        lockState.value = LockState.LOCKED
        locks.value++
        if (broken != null) ask(null) // the core takes a lock as a no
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

    // The account on this phone alone (spec/05 §1, §4): the codes shown count, the third wrong one drops them.

    private var onboarding = ""
    private var attempts = 0
    var setupError: ErrorCode? = null

    /** [finishRecovery] fails after the join: the device is there. */
    var failsLate = false

    private fun check(code: String): CodeCheck {
        if (code in sheet.codes) return CodeCheck(true, 0)
        attempts++
        return CodeCheck(false, 3 - attempts)
    }

    private fun failSetup() {
        duringCall()
        setupError?.let { throw BackendException(it) }
    }

    override fun startAccount(server: String, handle: String, deviceName: String, rpId: String, invite: String): RecoverySheet {
        calls += "account $server $handle $deviceName '$rpId' $invite"
        failSetup()
        onboarding = "account"
        attempts = 0
        return sheet.copy(replaces = 0)
    }

    override fun confirmAccount(code: String): CodeCheck {
        gate?.await()
        if (onboarding != "account") throw BackendException(ErrorCode.NOT_FOUND)
        val c = check(code)
        if (c.stored || c.attemptsLeft == 0) onboarding = ""
        if (!c.stored) return c
        failSetup()
        setupKind = "ready"
        lockState.value = LockState.UNLOCKED
        duringCall()
        return c
    }

    override fun startRecovery(server: String, handle: String, deviceName: String, rpId: String): String {
        calls += "recover $server $handle $deviceName '$rpId'"
        failSetup()
        onboarding = "recovery"
        return FINGERPRINT
    }

    override fun finishRecovery(code: String) {
        if (onboarding != "recovery") throw BackendException(ErrorCode.NOT_FOUND)
        if (code !in sheet.codes) throw BackendException(ErrorCode.INVALID)
        if (setupError != ErrorCode.CANCELLED) onboarding = "" // the user closed the system's prompt: nothing happened yet
        if (failsLate) setupKind = "ready"
        failSetup()
        finish()
    }

    override fun startKeySignIn(server: String, handle: String, deviceName: String, rpId: String) {
        calls += "key-sign-in $server $handle $deviceName '$rpId'"
        failSetup()
        onboarding = "key"
    }

    override fun finishKeySignIn(pin: String) {
        duringCall()
        if (onboarding != "key") throw BackendException(ErrorCode.NOT_FOUND)
        if (failsLate) setupKind = "ready"
        useKey(pin)
        finish()
    }

    /** The phone joined and is open. */
    private fun finish() {
        onboarding = ""
        setupKind = "ready"
        confirmed = false
        if (!alone) confirmError = ErrorCode.UNAVAILABLE
        lockState.value = LockState.UNLOCKED
        duringCall()
    }

    override fun cancelSetup() {
        calls += "cancel-setup"
        onboarding = ""
        keyWait?.countDown()
    }

    // The security key on the USB port: it wants [KEY_PIN].

    var keyAccess = KeyAccess.READY
    var keyError: ErrorCode? = null

    /** Nobody touches the key: it waits until the work is cancelled. */
    var keyWait: CountDownLatch? = null

    override fun prepareSecurityKey(): KeyAccess {
        duringCall()
        return keyAccess
    }

    private fun useKey(pin: String) {
        calls += "key"
        keyWait?.let {
            it.await()
            throw BackendException(ErrorCode.CANCELLED)
        }
        keyError?.let { throw BackendException(it) }
        if (pin.isEmpty()) throw BackendException(ErrorCode.PIN_REQUIRED)
        if (pin != KEY_PIN) throw BackendException(ErrorCode.PIN_INVALID)
    }

    /** Nobody vouches for the key. */
    var keyUnconfirmed = false

    override fun addSecurityKey(pin: String, name: String, anyway: Boolean) {
        locked()
        useKey(pin)
        if (keyUnconfirmed && !anyway) throw BackendException(ErrorCode.KEY_UNCONFIRMED)
        calls += "add-key '$name' $anyway"
        devices = devices + DeviceInfo("d3", name, "security-key", "prf-device-bound", false)
    }

    override fun cancelSecurityKey() {
        calls += "cancel-key"
        keyWait?.countDown()
    }

    var lastSync = "2026-11-23T10:00:00Z"

    /** What the last sync left open: vaults that failed, and a rotation this device cannot do. */
    var failedVaults = emptyList<String>()
    var maintenancePending = false

    /** The first sync after the unlock runs until [endFirstSync]. */
    var syncing = false

    /** Ends it; with a [failure] the core locked again. */
    fun endFirstSync(failure: String = "") {
        syncing = false
        if (failure.isNotEmpty()) lock()
        synced.value = synced.value.first + 1 to failure
    }

    override fun syncStatus() = SyncStatus(if (syncing) "syncing" else "ok", if (syncing) "" else lastSync, "",
        if (confirmed) "confirmed" else "unconfirmed", failedVaults, maintenancePending)
    override fun syncNow(): SyncStatus {
        lastSync = "2026-11-23T11:00:00Z"
        return syncStatus()
    }

    /** The vaults of the account; the only item is in "v". */
    var vaults = listOf(Vault("v", "Persönlich", "personal", true))

    override fun listItems(text: String, vaultId: String, tag: String, favorites: Boolean): List<ItemSummary> {
        gate?.await()
        locked()
        if (vaultId.isNotEmpty() && vaults.none { it.id == vaultId }) throw BackendException(ErrorCode.NOT_FOUND)
        val own = ItemSummary("v:1", mail.title, "alice", "login", emptyList(), "0.1", mail.favorite)
        val shown = !mailTrashed && vaultId in setOf("", mail.vaultId) && tag in mail.tags + "" && (!favorites || mail.favorite)
        return (listOf(own).filter { shown } + more).filter { it.title.contains(text, ignoreCase = true) }
    }

    override fun item(id: String): ItemDetail {
        locked()
        if (id != mail.id || mailTrashed) throw BackendException(ErrorCode.NOT_FOUND)
        return mail
    }

    /** What the next changes of the favourites fail with. */
    var favoritesFail: ErrorCode? = null

    override fun setFavorites(itemIds: List<String>, favorite: Boolean) {
        gate?.await()
        locked()
        favoritesFail?.let { throw BackendException(it) }
        calls += "favorite $itemIds $favorite"
        mail = mail.copy(favorite = favorite)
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

    override fun autofillCandidates(target: AutofillTarget): List<Candidate> {
        locked()
        return listOf(Candidate("v:1", "Mail", "alice"))
    }

    override fun autofillLogin(itemId: String, target: AutofillTarget) = Login("alice", "s3cret")

    // Passkeys of websites (spec/29).

    /** What a page finds; null: the request is not for this app. */
    var passkeys: PasskeyOffer? = PasskeyOffer("example.org", "www.example.org",
        listOf(PasskeyChoice("v:1", "k1", "alice", "Mail", "Persönlich", false), PasskeyChoice("f:2", "k2", "", "", "Familie", true)))
    var creation: PasskeyCreationOffer? = PasskeyCreationOffer("example.org", "www.example.org", "alice", false, null,
        listOf(PasskeyTarget("v:1", "Mail", "alice", "Persönlich", false, true), PasskeyTarget("f:2", "", "", "Familie", true, false)),
        listOf(PasskeyTarget("v", "", "", "Persönlich", false, false), PasskeyTarget("f", "", "", "Familie", true, false)))
    var savePasskeyError: ErrorCode? = null

    /** Questions that are not closed or answered. */
    var openPasskeys = 0

    override fun passkeys(request: PasskeyRequest): PasskeyOffer? = passkeys?.also { locked() }

    override fun signInWithPasskey(request: PasskeyRequest, choice: PasskeyChoice): String {
        locked()
        calls += "passkey-sign-in ${request.origin} ${choice.credentialId}"
        return """{"id":"${choice.credentialId}"}"""
    }

    override fun beginPasskey(request: PasskeyRequest): PasskeyQuestion? {
        val asked = creation ?: return null
        locked()
        openPasskeys++
        return object : PasskeyQuestion {
            override val offer = asked
            private var open = true

            override fun save(target: String): String {
                calls += "passkey-save $target"
                duringCall()
                savePasskeyError?.let { throw BackendException(it) }
                locked()
                close()
                return """{"id":"new"}"""
            }

            override fun close() {
                if (open) openPasskeys--
                open = false
            }
        }
    }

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
            vaults, alerts().size, alarm, waiting.size, false,
            listOf(TagCount("Arbeit", 1), TagCount("leer", 0)), listOf("Handy", "YubiKey A"))
    }

    /** Further entries of the notification area (sign-ins, emergency requests); "end" and "veto" remove one. */
    var extraAlerts: List<Alert> = emptyList()
    var decisionError: ErrorCode? = null

    override fun alerts(): List<Alert> {
        locked()
        val out = mutableListOf<Alert>()
        out += extraAlerts
        if (alarm) {
            out += Alert("tl", "transparency-alarm", "alarm", "", "", "rollback", emptyList(), "", "", "accept")
        }
        out += Alert("stale", "witness-stale", "warning", "w1.example", "", "", emptyList(), "", "", "")
        if (!changeAcked) {
            out += Alert("chg", "account-change", "info", "Laptop", "", "",
                List(8) { AccountChange("add-authority", "recovery", "") }, "2026-11-23T10:00:00Z", "", "acknowledge")
        }
        return out
    }

    // Requests for access and a waiting vault (spec/15, spec/03 AN-4): each is one of [extraAlerts], and its answer ends it.

    var requestAnswerError: ErrorCode? = null
    var release = VaultRelease(listOf("kim"), listOf(WaitingChange(7, "kim", "set-role")), listOf(WaitingChange(12, "kim")), 1, true)

    /** What an emergency access showed before its end. */
    var seenInEmergency: List<ExposedItem> = emptyList()
    var ownRequests = emptyList<OwnAccessRequest>()

    private fun answer(call: String, gone: ErrorCode = ErrorCode.NOT_FOUND, ends: (Alert) -> Boolean) {
        locked()
        calls += call
        requestAnswerError?.let { throw BackendException(it) }
        if (extraAlerts.none(ends)) throw BackendException(gone)
        extraAlerts = extraAlerts.filterNot(ends)
    }

    override fun grantRequest(vaultId: String, requestId: String, hash: String, role: String, until: String) =
        answer("grant $vaultId $requestId $hash $role $until".trimEnd(), ErrorCode.CHANGED) {
            it.request?.requestId == requestId && it.request.hash == hash
        }

    override fun denyRequest(vaultId: String, requestId: String) =
        answer("deny $vaultId $requestId") { it.request?.requestId == requestId }

    override fun endBreakGlass(vaultId: String, accountId: String): List<ExposedItem> {
        answer("object $vaultId $accountId") { it.request?.accountId == accountId }
        return seenInEmergency
    }

    override fun requestAccess(vaultId: String, role: String, until: String, reason: String, emergency: Boolean) =
        change("request $vaultId $role '$until' '$reason' $emergency")

    override fun ownAccessRequests(): List<OwnAccessRequest> {
        locked()
        return ownRequests
    }

    override fun vaultRelease(alertId: String): VaultRelease {
        locked()
        return release
    }

    override fun releaseVault(alertId: String) = answer("release $alertId") { it.id == alertId }

    // A server that shows something else (spec/03 FR-4…FR-8, spec/28 W-B): each is one of [extraAlerts] too. As in the core a decision
    // counts for what was compared last; requestAnswerError fails it.

    var account = AccountFork("2026-11-20T10:00:00Z",
        listOf(ForkChange("remove-authority", "device", "Altes Handy (d7730b4e)", "Laptop (5c20e9f1)")),
        listOf(ForkChange("add-authority", "device", "Tablet (09ab6e35)", "Altes Handy (d7730b4e)")),
        resolved = false, resolvable = true, signers = listOf(ForkSigner("d1", "Laptop (5c20e9f1)", "device"), ForkSigner("d2", "Tablet (09ab6e35)", "device")))
    var log = LogFork("vault", "9 (3f6a1c02)", "9 (b81d44e7)", listOf(LogChange("revoke", "robin", "dir", "2026-11-21T10:00:00Z")),
        LogChange("grant", "tom", "kim", "2026-11-22T10:00:00Z"), listOf(ForkFact("role", "robin", ""), ForkFact("only-own", "ida", "")),
        listOf(ForkFact("role", "robin", "")), List(3) { WaitingChange(30L + it, "robin") },
        forged = listOf(LogChange("grant", "tom", "kim")),
        incomplete = false, resolved = false, resolvedBy = "", resolvable = true, threshold = 1)
    var compareError: ErrorCode? = null
    var afterCompare: () -> Unit = {}
    var reuploaded = Reuploaded(8, emptyList(), "")
    private var compared: Any? = null

    private fun <T : Any> compare(now: T): T {
        locked()
        compareError?.let { throw BackendException(it) }
        compared = now
        afterCompare()
        return now
    }

    private fun decide(call: String, now: Any, id: String) =
        answer(call, ErrorCode.CHANGED) { it.id == id && compared == now }

    override fun accountFork(): AccountFork = compare(account)

    override fun acceptAccountFork() = decide("accept-fork", account, parted.id)

    override fun resolveAccountFork(code: String, signerIds: List<String>) =
        decide("resolve-fork $code $signerIds", account, parted.id)

    override fun logFork(alertId: String): LogFork = compare(log)

    override fun acceptLogFork(alertId: String) = decide("accept-log $alertId", log, alertId)

    override fun resolveLogFork(alertId: String): Approval {
        if (approval.done) decide("resolve-log $alertId", log, alertId) else change("propose-log $alertId")
        return approval
    }

    override fun reupload(): Reuploaded {
        answer("reupload") { it.id == lost.id }
        return reuploaded
    }

    /** Opens a question as a running operation does; null closes it. */
    fun ask(q: BrokenChain?) {
        broken = q
        questions.value++
    }

    override fun brokenChain(): BrokenChain? = broken

    override fun answerBrokenChain(id: String, confirmed: Boolean) {
        duringCall()
        if (broken?.id != id) throw BackendException(ErrorCode.NOT_FOUND)
        calls += "answer $id $confirmed"
        ask(null)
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
            extraAlerts.any { it.id == id && it.decision == decision } -> {
                decisionError?.let { throw BackendException(it) }
                extraAlerts = extraAlerts.filter { it.id != id }
            }
            else -> throw BackendException(ErrorCode.INVALID)
        }
    }

    // Vaults that wait for the acceptance of their owner (spec/05 SH-11), two a page.

    var waiting: List<WaitingVault> = emptyList()

    /** What an acceptance fails with; [servedKey] is the safety number the server's key gives from then on. */
    var ownerError: ErrorCode? = null
    var servedKey: String? = null

    override fun waitingVaults(after: String): WaitingPage {
        locked()
        val rest = waiting.drop(waiting.indexOfFirst { it.id == after } + 1)
        val page = rest.take(2)
        return WaitingPage(page, if (rest.size > page.size) page.last().id else "")
    }

    override fun acceptVaultOwner(vaultId: String, name: String) {
        locked()
        calls += "accept $vaultId $name"
        val v = waiting.firstOrNull { it.id == vaultId } ?: throw BackendException(ErrorCode.NOT_FOUND)
        ownerError?.let { e ->
            servedKey?.let { n -> waiting = waiting.map { if (it.id == vaultId) it.copy(safetyNumber = n) else it } }
            throw BackendException(e)
        }
        if (v.ownerName.isEmpty() && (name.isEmpty() || ' ' in name)) throw BackendException(ErrorCode.INVALID)
        waiting = waiting.filter { it.ownerId != v.ownerId }
    }

    // A missing client state and the confirmation (spec/07 CS-23).

    var confirmed = true
    var confirmError: ErrorCode? = null

    override fun startNewState() {
        calls += "new-state"
        if (unlockError != ErrorCode.STATE_MISSING) throw BackendException(ErrorCode.INVALID)
        unlockError = null
        confirmed = false
    }

    override fun startConfirmation(): String {
        locked()
        calls += "confirm"
        return "WXYZ-1234"
    }

    /** No other device answers: the call ends only when it is cancelled or the core locks. */
    var alone = false
    private val ended = CountDownLatch(1)

    override fun awaitConfirmation() {
        if (alone) {
            ended.await()
            throw BackendException(ErrorCode.CANCELLED)
        }
        confirmError?.let { throw BackendException(it) }
        confirmed = true
    }

    override fun cancelConfirmation() {
        calls += "cancel-confirm"
        ended.countDown()
    }

    // The own account: its history, its codes, its devices and its end.

    var past = FakeBackend.pastAccess

    override fun accountHistory(): AccountHistory {
        locked()
        if (confirmed) throw BackendException(ErrorCode.INVALID)
        return past
    }

    override fun confirmByHistory(head: String, own: String) {
        locked()
        calls += "alone $head $own"
        if (head != past.head || own != past.own) throw BackendException(ErrorCode.CHANGED)
        confirmed = true
    }

    override fun account(): Account {
        locked()
        return Account("alice", "https://symbolon.example", "Emulator")
    }

    private var pending = false
    var codesError: ErrorCode? = null
    private var recoveryLeft = 7

    override fun newRecoveryCodes(): RecoverySheet {
        locked()
        pending = true
        attempts = 0
        return sheet
    }

    override fun confirmRecoveryCodes(code: String): CodeCheck {
        locked()
        if (!pending) throw BackendException(ErrorCode.NOT_FOUND)
        val c = check(code)
        if (c.stored || c.attemptsLeft == 0) pending = false
        if (c.stored) {
            codesError?.let { throw BackendException(it) }
            calls += "codes"
            recoveryLeft = 10
        }
        return c
    }

    override fun discardRecoveryCodes() {
        calls += "discard-codes"
        pending = false
    }

    private var devices = listOf(DeviceInfo("d1", "Emulator", "device", "tpm", true), DeviceInfo("d2", "Laptop", "device", "software", false))
    var removeError: ErrorCode? = null

    override fun previewDeviceRemoval(deviceId: String): DeviceRemoval {
        locked()
        return DeviceRemoval(listOf(DeviceVault("Persönlich", "rotate"), DeviceVault("Haushalt", "rotate"), DeviceVault("Verein", "stay")), 212, devices.first { it.id == deviceId }.registered)
    }

    override fun renameDevice(deviceId: String, name: String) {
        locked()
        calls += "rename-device $deviceId $name"
        devices = devices.map { if (it.id == deviceId) it.copy(name = name, registered = it.name) else it }
    }

    override fun removeDevice(deviceId: String) {
        locked()
        calls += "remove-device $deviceId"
        removeError?.let { throw BackendException(it) }
        devices = devices.filter { it.id != deviceId }
    }

    /** What keeps the account from being deleted. */
    var refusal: Deletion? = null

    override fun deleteAccount(handle: String): Deletion {
        locked()
        calls += "delete $handle"
        refusal?.let { return it }
        lock()
        setupKind = "new"
        return Deletion(true, emptyList(), "", true)
    }

    override fun transparency(): Transparency {
        locked()
        transparencyScans++
        val ws = witnesses?.first?.split(Regex("\\s+"))?.filter { it.isNotEmpty() }.orEmpty()
        return Transparency(true, 42, 40, witnesses?.second ?: 0,
            ws.map { Witness(it.substringBefore('+'), listOf(it), true, false, 40, "2026-11-23T10:00:00Z", false) },
            if (alarm) TransparencyAlarm("rollback", "", 42, 50) else null, emptyList(), false,
            if (alarm) "contradicted" else "exact", "", generation)
    }

    /** The confirmed generation; the server of the fake runs 2. */
    var generation = 1L

    override fun confirmGeneration(generation: Int) {
        locked()
        if (generation != 2) throw BackendException(ErrorCode.TREE_GENERATION)
        this.generation = 2
    }

    override fun setWitnesses(keys: String, threshold: Int) {
        locked()
        if (threshold < 0) throw BackendException(ErrorCode.INVALID)
        witnesses = keys to threshold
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

    /** The error of the next writes of items, and of the copy into the personal vault. */
    var writeError: ErrorCode? = null
    var copyError: ErrorCode? = null

    override fun generateSshKey(vaultId: String, title: String, comment: String, kind: String): String {
        locked()
        calls += "ssh-key $vaultId $title '$comment' $kind"
        writeError?.let { throw BackendException(it) }
        return mail.id
    }

    override fun saveToPersonal(itemId: String, draft: ItemDraft): String {
        locked()
        copyError?.let { throw BackendException(it) }
        drafts += draft
        calls += "personal $itemId ${draft.title}"
        return mail.id
    }

    override fun updateItem(itemId: String, draft: ItemDraft) {
        locked()
        writeError?.let { throw BackendException(it) }
        if (itemId != mail.id) throw BackendException(ErrorCode.NOT_FOUND)
        drafts += draft
        calls += "update ${draft.title}"
        mail = mail.copy(title = draft.title)
    }

    /** More items of the list, by id "vault:item"; they have no screen. */
    var more = listOf<ItemSummary>()

    /** Changes each plan, and what the next steps answer or fail with; without an answer they do what they should. */
    var target: (TransferTarget) -> TransferTarget = { it }
    val answers = ArrayDeque<() -> TransferResult>()

    override fun planTransfer(itemIds: List<String>, move: Boolean): TransferPlan {
        locked()
        calls += "plan $itemIds $move"
        val readOnly = vaults.none { v -> v.writable && itemIds.any { it.startsWith("${v.id}:") } }
        return TransferPlan(readOnly, vaults.filter { v -> itemIds.any { !it.startsWith("${v.id}:") } }.map { v ->
            val (there, going) = itemIds.partition { it.startsWith("${v.id}:") }
            target(TransferTarget(v.id, v.name, owner = "", ofOrg = false, blocked = if (v.writable) "" else "read-only",
                steps = if (v.writable) listOf(going) else emptyList(), machines = 0, noReturn = false,
                stays = there.map { StayingItem(it, it, "there") }, sources = listOf(SourceVault("v", "Persönlich", going.size))))
        })
    }

    override fun transferItems(itemIds: List<String>, vaultId: String, move: Boolean, shown: List<String>): TransferResult {
        locked()
        calls += "${if (move) "move" else "copy"} $itemIds $vaultId $shown"
        answers.removeFirstOrNull()?.let { return it() }
        if (move) remove(itemIds)
        return TransferResult(itemIds.map { TransferredItem(it, "target") }, "", true)
    }

    private fun remove(itemIds: List<String>) {
        if (mail.id in itemIds) mailTrashed = true
        more = more.filter { it.id !in itemIds }
    }

    /** What the next question about the trash finds, and what the next items in it leave behind. */
    var trashPlan: TrashPlan? = null
    var kept = listOf<KeptItem>()

    override fun planTrash(itemIds: List<String>): TrashPlan {
        locked()
        return trashPlan ?: TrashPlan(itemIds, sources = listOf(SourceVault("v", "Persönlich", itemIds.size)))
    }

    override fun trashItems(itemIds: List<String>): TrashResult {
        locked()
        calls += "trash $itemIds"
        remove(itemIds)
        return TrashResult(kept)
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
        return SecurityReport(0, 2, 1, 0, 1, 0, CodeCount(recoveryLeft, 10),
            listOf(Finding("v:1", "Mail", "reused", 2), Finding("v:1", "Mail", "weak", 30)),
            devices, 1, 0, listOf(Place("YubiKey A", listOf(PlacedLogin("v:1", "Mail", listOf("passkey"), true)))))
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

    // Attachments, share links, pairing from this device, IdP login (OI-89, OI-250).

    var saveAttachmentError: ErrorCode? = null

    override fun addAttachment(itemId: String, fd: Int, name: String): AttachmentInfo {
        locked()
        calls += "attach $fd $name"
        if (itemId != mail.id) throw BackendException(ErrorCode.NOT_FOUND)
        val a = AttachmentInfo("a${mail.attachments.size + 1}", name, "text/plain", 2048)
        mail = mail.copy(attachments = mail.attachments + a)
        return a
    }

    override fun saveAttachment(itemId: String, attachmentId: String, fd: Int) {
        locked()
        calls += "save-attachment $attachmentId $fd"
        saveAttachmentError?.let { throw BackendException(it) }
    }

    override fun removeAttachment(itemId: String, attachmentId: String) {
        locked()
        calls += "remove-attachment $attachmentId"
        mail = mail.copy(attachments = mail.attachments.filter { it.id != attachmentId })
    }

    override fun removePasskey(itemId: String) {
        locked()
        calls += "remove-passkey $itemId"
        mail = mail.copy(passkey = null)
    }

    val shareDrafts = mutableListOf<ShareDraft>()
    var shareError: ErrorCode? = null
    private var links = listOf(ShareLinkInfo("l1", "active", "2026-11-20T10:00:00Z", "2026-11-27T10:00:00Z", 1, 0, "", true, 1, 0))

    override fun createShareLink(itemId: String, draft: ShareDraft): CreatedLink {
        locked()
        shareError?.let { throw BackendException(it) }
        shareDrafts += draft
        return CreatedLink("l2", "2026-11-30T10:00:00Z", 30)
    }

    override fun shareLinks(): List<ShareLinkInfo> {
        locked()
        return links
    }

    override fun revokeShareLink(id: String) {
        locked()
        calls += "revoke $id"
        links = links.map { if (it.id == id) it.copy(state = "revoked") else it }
    }

    // Requests (spec/18): one answer waits.

    var inbox = listOf(answer)
    var requests = listOf(request)
    var requestError: ErrorCode? = null
    val requestDrafts = mutableListOf<RequestDraft>()

    private fun requested() {
        locked()
        requestError?.let { throw BackendException(it) }
    }

    override fun createRequestLink(draft: RequestDraft): CreatedLink {
        requested()
        requestDrafts += draft
        requests = requests + request.copy(id = "r2", purpose = draft.purpose, submissions = 0)
        return CreatedLink("r2", "2026-11-30T10:00:00Z", 30)
    }

    override fun requestLinks(): List<RequestLinkInfo> {
        requested()
        return requests
    }

    override fun revokeRequestLink(id: String) {
        requested()
        calls += "end $id"
        requests = requests.map { if (it.id == id) it.copy(state = "revoked") else it }
    }

    override fun requestInbox(): List<Submission> {
        requested()
        return inbox
    }

    /** The server shows another answer under the same number. */
    var answerChanged = false

    private fun sameAnswer() {
        if (answerChanged) throw BackendException(ErrorCode.CHANGED)
    }

    override fun revealSubmissionValue(requestId: String, seq: Int, index: Int): String {
        requested()
        sameAnswer()
        return ANSWER_SECRET
    }

    override fun acceptSubmission(requestId: String, seq: Int, title: String): String {
        requested()
        sameAnswer()
        calls += "accept-answer $requestId $seq '$title'"
        inbox = inbox.filter { it.requestId != requestId || it.seq != seq }
        return "v:9"
    }

    override fun discardSubmission(requestId: String, seq: Int) {
        requested()
        calls += "discard-answer $requestId $seq"
        inbox = inbox.filter { it.requestId != requestId || it.seq != seq }
    }

    override fun pairingQr(code: String): String {
        if (code.isEmpty()) throw BackendException(ErrorCode.INVALID)
        return "SYMBOLON:PAIR:$code"
    }

    private val tablet = PairingRequestInfo("auth-1", "Tablet", "hardware")

    override fun expectPairing() {
        locked()
        calls += "expect pairing"
    }

    override fun receivePairing(code: String): PairingRequestInfo {
        locked()
        calls += "receive $code"
        if (code != "GOOD-CODE") throw BackendException(ErrorCode.INVALID)
        return tablet
    }

    override fun receivePairingQr(payload: String): PairingRequestInfo {
        locked()
        calls += "receive-qr $payload"
        if (payload != "SYMBOLON:PAIR:GOOD-CODE") throw BackendException(ErrorCode.INVALID)
        return tablet
    }

    override fun approvePairing(authorityId: String) {
        locked()
        calls += "approve $authorityId"
        if (authorityId != tablet.authorityId) throw BackendException(ErrorCode.INTEGRITY)
    }

    override fun declinePairing() {
        locked()
        calls += "decline"
    }

    private var idpValid = false

    override fun idpOrgs(): List<IdpOrg> {
        locked()
        return listOf(IdpOrg("o1", "Team", "https://idp.example.org", if (idpValid) "2026-11-23T22:00:00Z" else "",
            idpValid))
    }

    override fun startIdpLogin(orgId: String, redirectUri: String): String {
        locked()
        calls += "idp-start $orgId $redirectUri"
        if (orgId != "o1") throw BackendException(ErrorCode.INVALID)
        return "https://idp.example.org/authorize?state=ok"
    }

    override fun finishIdpLogin(callback: String): IdpLoginResult {
        locked()
        calls += "idp-finish"
        if (!callback.endsWith("state=ok&code=c")) throw BackendException(ErrorCode.INTEGRITY)
        idpValid = true
        return IdpLoginResult("2026-11-23T22:00:00Z", true, false)
    }

    override fun cancelIdpLogin() {
        locked()
        calls += "idp-cancel"
    }

    // AI agents (spec/23 §5): open requests as the core lists them; decisions remove them.

    /** The open agent requests, oldest first. */
    var agents: List<AgentRequest> = emptyList()
    var agentsRefused: List<AgentRefusal> = emptyList()

    /** What the listing of them fails with. */
    var agentsError: ErrorCode? = null

    /** The request the core finds under an id at the next decision instead of the listed one (AG-10). */
    var agentSwap: AgentRequest? = null

    /** What a decision fails with (besides a swap). */
    var decideError: ErrorCode? = null
    var agentListings = 0

    override fun agentRequests(): AgentRequests {
        locked()
        agentListings++
        agentsError?.let { throw BackendException(it) }
        return AgentRequests(agents, agentsRefused)
    }

    override fun decideAgent(id: String, hash: String, approve: Boolean) {
        locked()
        calls += "agent ${if (approve) "approve" else "deny"} $id $hash"
        decideError?.let { throw BackendException(it) }
        agentSwap?.let { swapped ->
            agentSwap = null
            agents = agents.map { if (it.id == swapped.id) swapped else it }
            throw BackendException(ErrorCode.CHANGED)
        }
        val r = agents.firstOrNull { it.id == id } ?: throw BackendException(ErrorCode.NOT_FOUND)
        if (r.hash != hash) throw BackendException(ErrorCode.CHANGED)
        agents = agents - r
    }

    /** The account's agents; [revokeAgent] takes one away. */
    var agentList: List<AgentInfo> = emptyList()

    /** What [revokeAgent] fails with. */
    var revokeError: ErrorCode? = null

    override fun revokeAgent(agentId: String) {
        locked()
        calls += "revoke $agentId"
        revokeError?.let { throw BackendException(it) }
        agentList = agentList.filter { it.id != agentId }
    }

    override fun agents(): List<AgentInfo> {
        locked()
        return agentList
    }

    var agentChoices: List<AgentChoice> = emptyList()

    /** What a change of an agent fails with. */
    var agentError: ErrorCode? = null

    override fun agentChoices(vaultId: String): List<AgentChoice> {
        locked()
        return if (vaultId == "v") agentChoices else throw BackendException(ErrorCode.NOT_FOUND)
    }

    private fun changeAgent(id: String, revision: String, call: String, change: (AgentInfo) -> AgentInfo) {
        locked()
        calls += call
        agentError?.let { throw BackendException(it) }
        val a = agentList.firstOrNull { it.id == id } ?: throw BackendException(ErrorCode.NOT_FOUND)
        if (a.revision != revision) throw BackendException(ErrorCode.CHANGED)
        agentList = agentList - a + change(a).copy(revision = "$revision+")
    }

    override fun setAgentSecret(agentId: String, revision: String, handle: String, secret: AgentSecretInfo) =
        changeAgent(agentId, revision, "agent-set $handle ${secret.handle} ${secret.hosts}") { a ->
            a.copy(secrets = a.secrets.filter { it.handle != handle } + secret)
        }

    override fun removeAgentSecret(agentId: String, revision: String, handle: String) =
        changeAgent(agentId, revision, "agent-remove $handle") { a -> a.copy(secrets = a.secrets.filter { it.handle != handle }) }

    override fun setAgentExpiry(agentId: String, revision: String, days: Int) =
        changeAgent(agentId, revision, "agent-expire $days") { it.copy(expiresAt = if (days == 0) "" else "in $days") }

    // Vaults, contacts and sharing (spec/05 §8, §9).

    var contacts = listOf(mara, tom)

    /** Who holds the vault "h"; sharing and removing change it. */
    var access = household

    /** What the next changes of vaults and contacts fail with. */
    var sharingError: ErrorCode? = null
    var check = ContactCheck("current")
    var preview = RemovalPreview(emptyList(), false)
    var reads: List<VaultRead> = emptyList()
    var exposed = listOf(ExposedItem("Router", "login"),
        ExposedItem("Server", "ssh-key", "ssh-ed25519", "SHA256:abc", "ssh-ed25519 AAAA server"))
    var accessError: ErrorCode? = null

    private fun change(call: String) {
        locked()
        calls += call
        sharingError?.let { throw BackendException(it) }
    }

    override fun contacts(): List<Contact> {
        locked()
        return contacts
    }

    override fun addContact(handle: String): Contact {
        change("contact $handle")
        val c = Contact("c-$handle", handle, "tofu", "", mara.safetyNumber)
        contacts = contacts + c
        access = access.copy(candidates = access.candidates + VaultMember(c.id, c.name, c.pin))
        return c
    }

    override fun verifyContact(accountId: String, number: String) {
        change("verify $accountId")
        if (number != contacts.first { it.id == accountId }.safetyNumber) throw BackendException(ErrorCode.INVALID)
        verified(accountId)
    }

    private fun verified(accountId: String) {
        fun List<VaultMember>.verified() = map { if (it.id == accountId) it.copy(pin = "verified") else it }
        contacts = contacts.map { if (it.id == accountId) it.copy(pin = "verified") else it }
        access = access.copy(members = access.members.verified(), candidates = access.candidates.verified())
    }

    override fun checkContact(accountId: String): ContactCheck {
        change("check $accountId")
        return check
    }

    override fun acceptKeyChange(accountId: String, number: String) {
        change("accept-key $accountId")
        if (number != check.servedNumber) throw BackendException(ErrorCode.INVALID)
        verified(accountId)
    }

    override fun acceptContactResolution(accountId: String, resolution: String) = change("resolution $accountId $resolution")

    override fun createVault(name: String, kind: String): String {
        change("vault $kind $name")
        vaults = vaults + Vault("new", name, if (kind == "secrets") "secrets" else "family", true)
        return "new"
    }

    override fun vaultAccess(vaultId: String): VaultAccess {
        locked()
        accessError?.let { throw BackendException(it) }
        if (vaults.none { it.id == vaultId }) throw BackendException(ErrorCode.NOT_FOUND)
        return if (vaultId == access.id) access else VaultAccess(vaultId, vaults.first { it.id == vaultId }.name, "", true,
            "admin", 0, emptyList(), access.members + access.candidates, emptyList())
    }

    override fun shareVault(vaultId: String, accountId: String, role: String, until: String) {
        change("share $vaultId $accountId $role $until".trimEnd())
        val (added, rest) = access.candidates.partition { it.id == accountId }
        access = access.copy(members = access.members + added.map { it.copy(role = role, until = until) }, candidates = rest)
    }

    override fun shareVaultWithGroup(vaultId: String, orgId: String, groupId: String, shown: List<String>, role: String) =
        change("share-group $vaultId $orgId $groupId ${shown.joinToString(",")} $role")

    override fun previewUnshare(vaultId: String, accountIds: List<String>): RemovalPreview {
        locked()
        return preview
    }

    override fun unshareVault(vaultId: String, accountIds: List<String>): List<ExposedItem> {
        change("unshare $vaultId ${accountIds.joinToString(" ")}")
        access = access.copy(members = access.members.filter { it.id !in accountIds })
        return exposed
    }

    override fun vaultReads(vaultId: String): List<VaultRead> {
        locked()
        return reads
    }

    // Families and organisations (spec/05 §8, spec/13 §4).

    var orgs: List<Org> = emptyList()

    /** The org "o1"; its changes apply to it. */
    var org = family
    var orgError: ErrorCode? = null

    /** What changes that may need several signatures answer. */
    var approval = Approval(true, 1, 1)
    var joined = OrgJoined("o2", "Verein", tom)

    override fun orgs(): List<Org> {
        locked()
        return orgs
    }

    override fun org(id: String): OrgView {
        locked()
        orgError?.let { throw BackendException(it) }
        val o = orgs.firstOrNull { it.id == id && it.role != "waiting" } ?: throw BackendException(ErrorCode.NOT_FOUND)
        return (if (id == org.id) org else OrgView(o, org.members.take(1))).also { viewed = it }
    }

    /** The org as it was loaded last; a role or a group is changed on it only, and once. */
    private var viewed: OrgView? = null

    private fun changeViewed(call: String) {
        change(call)
        val v = viewed
        if (v == null || v.members != org.members || v.groups != org.groups) throw BackendException(ErrorCode.CHANGED)
        viewed = null
    }

    override fun createOrg(name: String): String {
        change("org $name")
        orgs = orgs + Org("new", name, "owner")
        return "new"
    }

    override fun joinOrg(invitation: String, name: String): OrgJoined {
        change("join $invitation $name")
        orgs = orgs + Org(joined.orgId, joined.name, "waiting")
        return joined
    }

    override fun inviteMember(orgId: String): String {
        change("invite $orgId")
        org = org.copy(invitations = org.invitations + Invitation("open"))
        return INVITATION
    }

    override fun copyInvitation(invitation: String): Int {
        change("copy $invitation")
        return 30
    }

    /** What the core knows about the applicant. */
    var applicant = Contact("a1b2c3d4e5", "a1b2c3d4", "tofu", "", NUMBER)

    override fun meetApplicant(orgId: String, accountId: String): Contact {
        change("meet $orgId $accountId")
        return applicant
    }

    override fun admitMember(orgId: String, accountId: String, name: String, number: String) {
        change("admit $orgId $accountId $name $number")
        if (applicant.pin != "verified" && number != NUMBER) throw BackendException(ErrorCode.INVALID)
        org = org.copy(invitations = emptyList(), members = org.members + OrgMember(accountId, name, "member", "verified", 1))
    }

    override fun setMemberRole(orgId: String, accountId: String, role: String): Approval {
        changeViewed("role $orgId $accountId $role")
        if (approval.done) org = org.copy(members = org.members.map { if (it.id == accountId) it.copy(role = role) else it })
        return approval
    }

    override fun removeMember(orgId: String, accountId: String): Approval {
        change("remove $orgId $accountId")
        if (approval.done) org = org.copy(members = org.members.filter { it.id != accountId })
        return approval
    }

    override fun setOrgGroup(orgId: String, groupId: String, name: String, members: List<String>, managers: List<String>) =
        changeViewed("group $orgId '$groupId' $name ${members.joinToString(",")} ${managers.joinToString(",")}")

    override fun approveProposal(orgId: String, proposalId: String): Approval {
        change("sign $orgId $proposalId")
        return approval
    }

    override fun withdrawProposal(orgId: String, proposalId: String, cancel: Boolean) {
        change("withdraw $orgId $proposalId $cancel")
        org = org.copy(proposals = org.proposals.filter { it.id != proposalId })
    }

    override fun releaseOrg(orgId: String) {
        change("release $orgId")
        org = org.copy(waiting = emptyList())
    }

    // Emergency access (spec/12) and the backup (spec/05 EX-3).

    var emergency = EmergencyView()

    /** What the next changes of the emergency access and the next backups end with. */
    var emergencyError: ErrorCode? = null
    var backupError: ErrorCode? = null

    private fun changeEmergency(call: String, change: (EmergencyView) -> EmergencyView) {
        locked()
        calls += call
        emergencyError?.let { throw BackendException(it) }
        emergency = change(emergency)
    }

    override fun emergency(): EmergencyView {
        locked()
        return emergency
    }

    override fun setupEmergency(accountIds: List<String>, threshold: Int, days: Int) =
        changeEmergency("emergency-setup ${accountIds.joinToString(",")} $threshold $days") {
            it.copy(setup = EmergencySetup(contacts.filter { c -> c.id in accountIds }.map { c -> c.name }, threshold, days, true))
        }

    override fun finishEmergency() = changeEmergency("emergency-finish") { it.copy(setup = it.setup?.copy(ready = true)) }

    override fun revokeEmergency() = changeEmergency("emergency-revoke") {
        it.copy(setup = null, requests = it.requests.filter { r -> r.state != "own" })
    }

    override fun requestEmergency(ownerId: String) = changeEmergency("emergency-request $ownerId") {
        val t = it.trusts.first { t -> t.id == ownerId }
        it.copy(requests = it.requests + EmergencyRequest("mine", "h", "mine", t.id, t.name, "alice", shares = 1, needed = t.threshold))
    }

    override fun approveEmergency(requestId: String, hash: String) = changeEmergency("emergency-approve $requestId") {
        if (it.requests.none { r -> r.id == requestId && r.hash == hash }) throw BackendException(ErrorCode.CHANGED)
        it.copy(requests = it.requests.map { r -> if (r.id == requestId) r.copy(state = "released") else r })
    }

    override fun backup(fd: Int): Backup {
        locked()
        calls += "backup $fd"
        backupError?.let { throw BackendException(it) }
        return Backup(BACKUP_CODE, listOf("Verein"))
    }

    /** The table the unlocked core hands out; [openAgentHint] opens any slot but zeros with it. */
    val hintTable = byteArrayOf(1)
    var hint = AgentHint("claude-ci", "forgejo", "api.forgejo.example.org", "Release-Tag v1.4.0 pushen", "K7F3-QX9M")

    override fun agentHints(): ByteArray {
        locked()
        return hintTable
    }

    override fun openAgentHint(table: ByteArray, slot: ByteArray): AgentHint? =
        if (table.contentEquals(hintTable) && slot.any { it != 0.toByte() }) hint else null

    private fun locked() {
        if (lockState.value == LockState.LOCKED) throw BackendException(ErrorCode.LOCKED)
        duringCall()
    }

    /** Runs inside every call that needs the unlocked core, after the check: what happens while the call runs. */
    var duringCall: () -> Unit = {}

    companion object {
        private const val NUMBER = "12345 67890 11111 22222 33333 44444 55555 66666 77777 88888 99999 00000"
        val mara = Contact("c1", "mara", "tofu", "", NUMBER)
        val tom = Contact("c2", "tom", "verified", "2026-11-23T10:00:00Z", NUMBER.reversed())

        /** A shared vault to add to [vaults]: mara holds it with a group of two, tom can be added. */
        val householdVault = Vault("h", "Haushalt", "family", true)
        val household = VaultAccess(
            id = "h", name = "Haushalt", owner = "", manage = true, role = "admin", machines = 0,
            members = listOf(VaultMember("c1", "mara", "tofu", "write"), VaultMember("c3", "kim", "verified", "admin")),
            candidates = listOf(VaultMember("c2", "tom", "verified"), VaultMember("c4", "luca", "seen")),
            groups = listOf(VaultGroup("o1", "g1", "Eltern", "Familie", listOf(VaultMember("c1", "mara", "tofu"),
                VaultMember("c3", "kim", "verified"), VaultMember("c4", "luca", "seen")), listOf("c1", "c3"))),
        )

        /** tom asks for "Projekt" until a day long after today, kim comes in by an emergency, ida asked for one without a setup. */
        val wish = Alert("request:p:r1", "access-request", "info", "tom", "Projekt", "Umzug", emptyList(), "2026-11-23T10:00:00Z", "",
            "", request = AccessRequest("p", "r1", "hash1", "c2", "write", "2099-01-03T14:00:00Z"))
        val urgent = Alert("request:p:r2", "breakglass-request", "alarm", "kim", "Projekt", "Server steht", emptyList(),
            "2026-11-23T10:00:00Z", "2026-11-23T11:00:00Z", "", request = AccessRequest("p", "r2", "hash2", "c3", "read", "2099-01-03T14:00:00Z"))
        val vain = urgent.copy(id = "request:p:r3", name = "ida", detail = "", until = "",
            request = AccessRequest("p", "r3", "hash3", "c5", "write", "", unmatched = true))
        val parted = Alert("account-fork", "account-fork", "alarm", "", "", "", emptyList(), "", "", "")
        val partedVault = Alert("fork:vault:h", "log-fork", "alarm", "", "Haushalt", "", emptyList(), "", "", "")
        val lost = Alert("server-behind", "server-behind", "alarm", "", "", "", emptyList(), "", "", "")
        val waits = Alert("waits:h", "vault-waits", "warning", "", "Haushalt", "", emptyList(), "", "", "")

        const val INVITATION = "symbolon-org:7Q2MXW3C"
        const val FINGERPRINT = "4F2A-91C0-77DE-K3XZ"
        const val KEY_PIN = "2468"
        const val ANSWER_SECRET = "gast-1234"

        /** The sheet of new codes; they replace seven. */
        val sheet = RecoverySheet(List(10) { "K7QF-92MD-${1000 + it}-P3XA" }, "https://symbolon.example", "alice", FINGERPRINT,
            "symbolon.space", 7)

        /** A laptop that was removed, the codes, and this phone, which one of them brought in. */
        val pastAccess = AccountHistory("h1", "exact", listOf(
            PastAuthority("Laptop", "device", 1, "2026-05-03T10:00:00Z", "", "2026-11-20T10:00:00Z", false),
            PastAuthority("Wiederherstellungscode", "recovery", 9, "2026-05-03T10:00:00Z", "Laptop", "", false),
            PastAuthority("Emulator", "device", 1, "2026-11-23T10:00:00Z", "Wiederherstellungscode", "", true),
        ))

        val answer = Submission(1, "2026-11-23T10:00:00Z", null, false,
            listOf(SubmissionField("Name", false, "Werkstatt-Gast"), SubmissionField("Passwort", true)),
            "r1", "WLAN der Werkstatt", "Persönlich", true)
        val request = RequestLinkInfo("r1", "active", "WLAN der Werkstatt", "Persönlich", "2026-11-30T10:00:00Z", 2, 1)

        const val BACKUP_CODE = "7Q2M-XW3C-9KTR-4HVD"

        /** Kim and mara are trustees, but their shares are missing; this account is a trustee of tom and ida. */
        val readyRequest = EmergencyRequest("r2", "h2", "ready", "c2", "tom", "ida", "2026-11-01T10:00:00Z", "2026-11-15T10:00:00Z")
        val emergencyAccess = EmergencyView(EmergencySetup(listOf("kim", "mara"), 2, 14, false),
            trusts = listOf(EmergencyTrust("c2", "tom", 2, 7), EmergencyTrust("c5", "ida", 0, 0)),
            requests = listOf(EmergencyRequest("r1", "h1", "own", "me", "alice", "mara"), readyRequest))

        /** An org of the account to add to [orgs]: somebody waits, two changes need signatures, mara may edit the group. */
        val familyOrg = Org("o1", "Familie", "owner")
        val policyProposal = Proposal("p1", "open", ProposalChange("set-policy", settings = listOf(PolicyChange("export", "true", "false"),
            PolicyChange("min_version", "3", "3", false), PolicyChange("new_rule", "", "7"))),
            approvers = listOf("kim"), needed = 2, expiresAt = "2026-11-30T10:00:00Z")
        val keyProposal = Proposal("p2", "open",
            ProposalChange("add-member", member = "ida", accountId = "ffee0011", key = "5f5f", keyState = "differs", role = "member"),
            approvers = listOf("kim"), needed = 2, forged = 1, expiresAt = "2026-11-30T10:00:00Z")
        val family = OrgView(familyOrg,
            members = listOf(OrgMember("me", "alice", "owner", "me", 2), OrgMember("c1", "mara", "member", "tofu", 1),
                OrgMember("c3", "kim", "admin", "verified", 3)),
            groups = listOf(OrgGroup("g1", "Eltern", listOf("me", "c3"), listOf("c1"))),
            invitations = listOf(Invitation("waiting", "a1b2c3d4", "a1b2c3d4e5")), proposals = listOf(policyProposal, keyProposal))

        /** A vault of an account the user does not know. */
        val strangersVault = WaitingVault("aaaaaaaa01", "account", "b81e6f0201", "", "12345 67890", "read", "")

        val agentInfo = AgentInfo(
            id = "v:agent", name = "claude-ci", fingerprint = "B4NK-7Q2M-XW3C-9TJD-5ZPF-6HRA-8EGV", vault = "Privat",
            state = "active", expiresAt = "", secrets = listOf(
                AgentSecretInfo("forgejo", "Forgejo token", "api.forgejo.example.org", false, 43_200, "v:tok"),
                AgentSecretInfo("db", "Datenbank", "db.example.org", true, 300, "v:db"),
            ),
            vaultId = "v", revision = "r1",
        )

        /** What the agent's vault offers: a token, a short password with a one-time code, and an item of somebody else. */
        val agentChoices = listOf(
            AgentChoice("v:build", "Bau-Token", listOf(AgentField("", false), AgentField("Name", true)), totp = false, foreign = false),
            AgentChoice("v:db", "Datenbank", listOf(AgentField("", true)), totp = true, foreign = false),
            AgentChoice("v:tok", "Forgejo token", listOf(AgentField("", false)), totp = false, foreign = false),
            AgentChoice("v:web", "Web-Hosting", listOf(AgentField("", false)), totp = false, foreign = true),
        )

        val agentRefusal = AgentRefusal("v:agent", "claude-ci", "forgejo", "Forgejo token", "uploads.example.org", "host", "Release hochladen")

        /** A token for symbolon-proxy with two allow rules (the desktop's sample request). */
        val proxyRequest = AgentRequest(
            id = "a1", hash = "h1", confirm = "K7F3-QX9M", agent = "claude-ci",
            agentFingerprint = "B4NK-7Q2M-XW3C-9TJD-5ZPF-6HRA-8EGV", secret = "Forgejo token", field = "",
            handle = "forgejo", destination = "api.forgejo.example.org", mode = "proxy", windowSeconds = 300,
            allow = listOf(
                AgentRule(listOf("GET", "HEAD"), "/api/v1/repos/*/issues/**"),
                AgentRule(listOf("POST"), "/api/v1/repos/me/x/issues/*/comments"),
            ),
            broker = "", sshKey = "", totp = false, purpose = "Release-Tag v1.4.0 pushen",
            requestedAt = "2026-11-25T09:59:00Z",
        )

        /** A one-time code of a TOTP item, plain mode (AG-23). */
        val totpRequest = proxyRequest.copy(
            id = "a2", hash = "h2", confirm = "R2D2-C3P0", secret = "PyPI", handle = "otp", destination = "pypi.org",
            mode = "plain", windowSeconds = 120, allow = emptyList(), totp = true, purpose = "",
        )

        /** An SSH certificate of a broker role through the proxy (AG-20). */
        val sshRequest = proxyRequest.copy(
            id = "a3", hash = "h3", confirm = "SSH1-KEY2", secret = "deploy-ssh", handle = "web",
            destination = "web-01.example.org", windowSeconds = 60, allow = emptyList(),
            broker = "b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5", sshKey = "SHA256:AAAAexamplefingerprint",
        )
    }
}
