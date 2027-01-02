package space.symbolon.android.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.serialization.json.Json
import space.symbolon.mobile.App
import space.symbolon.mobile.Clipboard
import space.symbolon.mobile.KeyStore
import space.symbolon.mobile.LockListener
import space.symbolon.mobile.Mobile
import space.symbolon.mobile.URLOpener

/** [VaultBackend] over the gomobile bindings of the core (`make android-aar`). */
class GoBackend(dir: String, keys: KeyStore, clipboard: Clipboard, urls: URLOpener, private val usb: UsbKeys) : VaultBackend {
    private val state = MutableStateFlow(LockState.LOCKED)
    override val lockState: StateFlow<LockState> = state.asStateFlow()
    private val lockCount = MutableStateFlow(0L)
    override val locks: StateFlow<Long> = lockCount.asStateFlow()
    private val syncCount = MutableStateFlow(0L to "")
    override val synced: StateFlow<Pair<Long, String>> = syncCount.asStateFlow()
    private val questionCount = MutableStateFlow(0L)
    override val questions: StateFlow<Long> = questionCount.asStateFlow()

    private val app: App = call {
        Mobile.open(dir, keys, clipboard, urls, object : LockListener {
            override fun lockChanged(s: String) {
                if (s == Mobile.StateUnlocked) {
                    state.value = LockState.UNLOCKED
                } else {
                    state.value = LockState.LOCKED // before the count: who sees the new count finds the core locked
                    lockCount.update { it + 1 }
                }
            }

            override fun synced(code: String) = syncCount.update { (n, _) -> n + 1 to code }
        }, usb).also { a -> a.setQuestionListener { questionCount.update { n -> n + 1 } } }
    }

    override fun setup(): Setup = call {
        val s = app.setup()
        Setup(s.kind, s.keyStore, s.code)
    }

    override fun unlock() = call { app.unlock() }

    override fun lock() = app.lock()

    override fun startPairing(server: String, handle: String, deviceName: String): String =
        call { app.startPairing(server, handle, deviceName) }

    override fun awaitPairing() = call { app.awaitPairing() }

    override fun cancelPairing() = call { app.cancelPairing() }

    override fun startAccount(server: String, handle: String, deviceName: String, rpId: String, invite: String) =
        call { sheet(app.startAccount(server, handle, deviceName, rpId, invite)) }

    override fun confirmAccount(code: String): CodeCheck = read { app.confirmAccount(code) }

    override fun startRecovery(server: String, handle: String, deviceName: String, rpId: String): String =
        call { app.startRecovery(server, handle, deviceName, rpId) }

    override fun finishRecovery(code: String) = call { app.finishRecovery(code) }

    override fun startKeySignIn(server: String, handle: String, deviceName: String, rpId: String) =
        call { app.startKeySignIn(server, handle, deviceName, rpId) }

    override fun finishKeySignIn(pin: String) = call { app.finishKeySignIn(pin) }

    override fun prepareSecurityKey(): KeyAccess = usb.prepare()

    override fun addSecurityKey(pin: String, name: String, anyway: Boolean) = call { app.addSecurityKey(pin, name, anyway) }

    override fun cancelSecurityKey() {
        usb.stopAsking()
        app.cancelSecurityKey()
    }

    override fun cancelSetup() = call { app.cancelSetup() }

    private fun sheet(s: space.symbolon.mobile.RecoverySheet) =
        RecoverySheet(s.codes.lines(), s.server, s.handle, s.fingerprint, s.rpid, s.replaces.toInt())

    override fun syncStatus(): SyncStatus = read { app.syncStatus() }

    override fun syncNow(): SyncStatus = read { app.syncNow() }

    override fun listItems(text: String, vaultId: String, tag: String, favorites: Boolean): List<ItemSummary> = read {
        val scope = when {
            favorites -> "favorites"
            tag.isNotEmpty() -> "tag"
            vaultId.isNotEmpty() -> "vault"
            else -> "all"
        }
        app.listItems(scope, tag.ifEmpty { vaultId }, text, "")
    }

    override fun item(id: String): ItemDetail = read { app.item(id) }

    override fun revealField(itemId: String, fieldId: String): String = call { app.revealField(itemId, fieldId) }

    override fun copyField(itemId: String, fieldId: String): Int = call { app.copyField(itemId, fieldId).toInt() }

    override fun totpCode(itemId: String): TotpCode = call {
        val c = app.totpCode(itemId)
        TotpCode(c.code, c.period, c.validUntil)
    }

    override fun copyTotpCode(itemId: String): Int = call { app.copyTotpCode(itemId).toInt() }

    override fun openUrl(itemId: String, index: Int) = call { app.openURL(itemId, index.toLong()) }

    override fun setFavorites(itemIds: List<String>, favorite: Boolean) =
        call { app.setFavorites(itemIds.joinToString(" "), favorite) }

    override fun autofillCandidates(target: AutofillTarget): List<Candidate> =
        read { parts(target).let { (web, pkg) -> app.autofillCandidates(web, pkg) } }

    override fun autofillLogin(itemId: String, target: AutofillTarget): Login = call {
        val (web, pkg) = parts(target)
        val l = app.autofillLogin(itemId, web, pkg)
        Login(l.username, l.password)
    }

    override fun passkeys(request: PasskeyRequest): PasskeyOffer? =
        read { app.findPasskeys(request.options, request.origin, request.clientDataHash) }

    override fun signInWithPasskey(request: PasskeyRequest, choice: PasskeyChoice): String = call {
        app.signInWithPasskey(request.options, request.origin, request.clientDataHash, choice.itemId, choice.credentialId)
    }

    override fun beginPasskey(request: PasskeyRequest): PasskeyQuestion? =
        call { app.beginPasskey(request.options, request.origin, request.clientDataHash) }?.let { q ->
            object : PasskeyQuestion {
                override val offer: PasskeyCreationOffer = read { q.offer() }
                override fun save(target: String): String = call { q.save(target) }
                override fun close() = q.close()
            }
        }

    override fun pushConfig(): PushConfig = read { app.pushConfig() }

    override fun registerPush(endpoint: String, p256dh: ByteArray, auth: ByteArray) =
        call { app.registerPush(endpoint, p256dh, auth) }

    override fun unregisterPush() = call { app.unregisterPush() }

    override fun pushReceived() = call { app.pushReceived() }

    override fun overview(): Overview = read { app.overview() }

    override fun alerts(): List<Alert> = read { app.alerts() }

    override fun resolveAlert(id: String, decision: String) = call { app.resolveAlert(id, decision) }

    override fun grantRequest(vaultId: String, requestId: String, hash: String, role: String, until: String) =
        call { app.grantRequest(vaultId, requestId, hash, role, until) }

    override fun denyRequest(vaultId: String, requestId: String) = call { app.denyRequest(vaultId, requestId) }

    override fun endBreakGlass(vaultId: String, accountId: String): List<ExposedItem> =
        read { app.endBreakGlass(vaultId, accountId) }

    override fun requestAccess(vaultId: String, role: String, until: String, reason: String, emergency: Boolean) =
        call { app.requestAccess(vaultId, role, until, reason, emergency) }

    override fun ownAccessRequests(): List<OwnAccessRequest> = read { app.ownAccessRequests() }

    override fun vaultRelease(alertId: String): VaultRelease = read { app.vaultRelease(alertId) }

    override fun releaseVault(alertId: String) = call { app.releaseVault(alertId) }

    override fun accountFork(): AccountFork = read { app.accountFork() }

    override fun acceptAccountFork() = call { app.acceptAccountFork() }

    override fun resolveAccountFork(code: String, signerIds: List<String>) =
        call { app.resolveAccountFork(code, signerIds.joinToString(" ")) }

    override fun logFork(alertId: String): LogFork = read { app.logFork(alertId) }

    override fun acceptLogFork(alertId: String) = call { app.acceptLogFork(alertId) }

    override fun resolveLogFork(alertId: String): Approval = read { app.resolveLogFork(alertId) }

    override fun reupload(): Reuploaded = read { app.reupload() }

    override fun transparency(): Transparency = read { app.transparency() }

    override fun setWitnesses(keys: String, threshold: Int) = call { app.setWitnesses(keys, threshold.toLong()) }

    override fun confirmGeneration(generation: Int) = call { app.confirmGeneration(generation.toLong()) }

    override fun waitingVaults(after: String): WaitingPage = read { app.waitingVaults(after) }

    override fun acceptVaultOwner(vaultId: String, name: String) = call { app.acceptVaultOwner(vaultId, name) }

    override fun startNewState() = call { app.startNewState() }

    override fun startConfirmation(): String = call { app.startConfirmation() }

    override fun awaitConfirmation() = call { app.awaitConfirmation() }

    override fun cancelConfirmation() = call { app.cancelConfirmation() }

    override fun generatePassword(): String = call { app.generatePassword() }

    override fun createItem(vaultId: String, draft: ItemDraft): String = call { app.createItem(vaultId, write(draft)) }

    override fun generateSshKey(vaultId: String, title: String, comment: String, kind: String): String =
        call { app.generateSSHKey(vaultId, title, comment, kind) }

    override fun updateItem(itemId: String, draft: ItemDraft) = call { app.updateItem(itemId, write(draft)) }

    override fun brokenChain(): BrokenChain? = read { app.brokenChain() }

    override fun answerBrokenChain(id: String, confirmed: Boolean) = call { app.answerBrokenChain(id, confirmed) }

    override fun saveToPersonal(itemId: String, draft: ItemDraft): String = call { app.saveToPersonal(itemId, write(draft)) }

    override fun planTransfer(itemIds: List<String>, move: Boolean): TransferPlan =
        read { app.planTransfer(itemIds.joinToString(" "), move) }

    override fun transferItems(itemIds: List<String>, vaultId: String, move: Boolean, shown: List<String>): TransferResult =
        read { app.transferItems(itemIds.joinToString(" "), vaultId, move, shown.joinToString(" ")) }

    override fun planTrash(itemIds: List<String>): TrashPlan = read { app.planTrash(itemIds.joinToString(" ")) }

    override fun trashItems(itemIds: List<String>): TrashResult = read { app.trashItems(itemIds.joinToString(" ")) }

    override fun restoreItem(itemId: String) = call { app.restoreItem(itemId) }

    override fun purgeItem(itemId: String) = call { app.purgeItem(itemId) }

    override fun listTrash(): List<TrashedItem> = read { app.listTrash() }

    override fun history(itemId: String): History = read { app.history(itemId) }

    override fun diff(itemId: String, fromRev: Long, toRev: Long): List<DiffEntry> = read { app.diff(itemId, fromRev, toRev) }

    override fun revealDiffValue(itemId: String, fromRev: Long, toRev: Long, entryId: String, newer: Boolean): String =
        call { app.revealDiffValue(itemId, fromRev, toRev, entryId, newer) }

    override fun restoreVersion(itemId: String, rev: Long) = call { app.restoreVersion(itemId, rev) }

    override fun settings(): Settings = read { app.settings() }

    override fun setSettings(idleLockMinutes: Int, clipboardSeconds: Int) =
        call { app.setSettings(idleLockMinutes.toLong(), clipboardSeconds.toLong()) }

    override fun securityReport(): SecurityReport =
        read<SecurityReport> { app.securityReport() }.copy(places = read { app.signInPlaces() })

    override fun autofillSave(
        vaultId: String,
        target: AutofillTarget,
        title: String,
        username: String,
        password: String,
    ): String = call {
        val (web, pkg) = parts(target)
        app.autofillSave(vaultId, web, pkg, title, username, password)
    }

    override fun autofillUpdate(itemId: String, target: AutofillTarget, password: String) = call {
        val (web, pkg) = parts(target)
        app.autofillUpdate(itemId, web, pkg, password)
    }

    override fun addAttachment(itemId: String, fd: Int, name: String): AttachmentInfo =
        read { app.addAttachment(itemId, fd.toLong(), name) }

    override fun saveAttachment(itemId: String, attachmentId: String, fd: Int) =
        call { app.saveAttachment(itemId, attachmentId, fd.toLong()) }

    override fun removeAttachment(itemId: String, attachmentId: String) =
        call { app.removeAttachment(itemId, attachmentId) }

    override fun removePasskey(itemId: String) = call { app.removePasskey(itemId) }

    override fun createShareLink(itemId: String, draft: ShareDraft): CreatedLink =
        read { app.createShareLink(itemId, write(draft), draft.password) }

    override fun shareLinks(): List<ShareLinkInfo> = read { app.shareLinks() }

    override fun revokeShareLink(id: String) = call { app.revokeShareLink(id) }

    override fun createRequestLink(draft: RequestDraft): CreatedLink = read { app.createRequestLink(write(draft), draft.password) }

    override fun requestLinks(): List<RequestLinkInfo> = read { app.requestLinks() }

    override fun revokeRequestLink(id: String) = call { app.revokeRequestLink(id) }

    override fun requestInbox(): List<Submission> = read<List<RequestInbox>> { app.requestInbox() }.flatMap { it.answers }

    override fun revealSubmissionValue(requestId: String, seq: Int, index: Int): String =
        call { app.revealSubmissionValue(requestId, seq.toLong(), index.toLong()) }

    override fun acceptSubmission(requestId: String, seq: Int, title: String): String =
        call { app.acceptSubmission(requestId, seq.toLong(), title) }

    override fun discardSubmission(requestId: String, seq: Int) = call { app.discardSubmission(requestId, seq.toLong()) }

    override fun pairingQr(code: String): String = call { Mobile.pairingQR(code) }

    override fun expectPairing() = call { app.expectPairing() }

    override fun receivePairing(code: String): PairingRequestInfo = read { app.receivePairing(code) }

    override fun receivePairingQr(payload: String): PairingRequestInfo = read { app.receivePairingQR(payload) }

    override fun approvePairing(authorityId: String) = call { app.approvePairing(authorityId) }

    override fun declinePairing() = call { app.declinePairing() }

    override fun idpOrgs(): List<IdpOrg> = read { app.idPOrgs() }

    override fun startIdpLogin(orgId: String, redirectUri: String): String =
        call { app.startIdPLogin(orgId, redirectUri) }

    override fun finishIdpLogin(callback: String): IdpLoginResult = read { app.finishIdPLogin(callback) }

    override fun cancelIdpLogin() = call { app.cancelIdPLogin() }

    override fun agentRequests(): AgentRequests = read { app.agentRequests() }

    override fun decideAgent(id: String, hash: String, approve: Boolean) = call { app.decideAgent(id, hash, approve) }

    override fun revokeAgent(agentId: String) = call { app.revokeAgent(agentId) }

    override fun agents(): List<AgentInfo> = read { app.agents() }

    override fun agentChoices(vaultId: String): List<AgentChoice> = read { app.agentChoices(vaultId) }

    override fun setAgentSecret(agentId: String, revision: String, handle: String, secret: AgentSecretInfo) =
        call { app.setAgentSecret(agentId, revision, handle, write(secret)) }

    override fun removeAgentSecret(agentId: String, revision: String, handle: String) =
        call { app.removeAgentSecret(agentId, revision, handle) }

    override fun setAgentExpiry(agentId: String, revision: String, days: Int) =
        call { app.setAgentExpiry(agentId, revision, days.toLong()) }

    override fun contacts(): List<Contact> = read { app.contacts() }

    override fun addContact(handle: String): Contact = read { app.addContact(handle) }

    override fun verifyContact(accountId: String, number: String) = call { app.verifyContact(accountId, number) }

    override fun checkContact(accountId: String): ContactCheck = read { app.checkContact(accountId) }

    override fun acceptKeyChange(accountId: String, number: String) = call { app.acceptKeyChange(accountId, number) }

    override fun acceptContactResolution(accountId: String, resolution: String) =
        call { app.acceptContactResolution(accountId, resolution) }

    override fun createVault(name: String, kind: String): String = call { app.createVault(name, kind) }

    override fun vaultAccess(vaultId: String): VaultAccess = read<VaultAccess> { app.vaultAccess(vaultId) }.copy(id = vaultId)

    override fun shareVault(vaultId: String, accountId: String, role: String, until: String) =
        call { app.shareVault(vaultId, accountId, role, until) }

    override fun shareVaultWithGroup(vaultId: String, orgId: String, groupId: String, shown: List<String>, role: String) =
        call { app.shareVaultWithGroup(vaultId, orgId, groupId, shown.joinToString(" "), role) }

    override fun previewUnshare(vaultId: String, accountIds: List<String>): RemovalPreview =
        read { app.previewUnshare(vaultId, accountIds.joinToString(" ")) }

    override fun unshareVault(vaultId: String, accountIds: List<String>): List<ExposedItem> =
        read { app.unshareVault(vaultId, accountIds.joinToString(" ")) }

    override fun vaultReads(vaultId: String): List<VaultRead> = read { app.vaultReads(vaultId) }

    override fun orgs(): List<Org> = read { app.orgs() }

    override fun org(id: String): OrgView = read { app.orgDetails(id) }

    override fun createOrg(name: String): String = call { app.createOrg(name) }

    override fun joinOrg(invitation: String, name: String): OrgJoined = read { app.joinOrg(invitation, name) }

    override fun inviteMember(orgId: String): String = call { app.inviteMember(orgId) }

    override fun copyInvitation(invitation: String): Int = call { app.copyInvitation(invitation).toInt() }

    override fun meetApplicant(orgId: String, accountId: String): Contact = read { app.meetApplicant(orgId, accountId) }

    override fun admitMember(orgId: String, accountId: String, name: String, number: String) =
        call { app.admitMember(orgId, accountId, name, number) }

    override fun setMemberRole(orgId: String, accountId: String, role: String): Approval =
        read { app.setMemberRole(orgId, accountId, role) }

    override fun removeMember(orgId: String, accountId: String): Approval = read { app.removeMember(orgId, accountId) }

    override fun setOrgGroup(orgId: String, groupId: String, name: String, members: List<String>, managers: List<String>) =
        call { app.setOrgGroup(orgId, groupId, name, members.joinToString(" "), managers.joinToString(" ")) }

    override fun approveProposal(orgId: String, proposalId: String): Approval = read { app.approveProposal(orgId, proposalId) }

    override fun withdrawProposal(orgId: String, proposalId: String, cancel: Boolean) =
        call { app.withdrawProposal(orgId, proposalId, cancel) }

    override fun releaseOrg(orgId: String) = call { app.releaseOrg(orgId) }

    override fun emergency(): EmergencyView = read { app.emergency() }

    override fun setupEmergency(accountIds: List<String>, threshold: Int, days: Int) =
        call { app.setupEmergency(accountIds.joinToString(" "), threshold.toLong(), days.toLong()) }

    override fun finishEmergency() = call { app.finishEmergency() }

    override fun revokeEmergency() = call { app.revokeEmergency() }

    override fun requestEmergency(ownerId: String) = call { app.requestEmergency(ownerId) }

    override fun approveEmergency(requestId: String, hash: String) = call { app.approveEmergency(requestId, hash) }

    override fun accountHistory(): AccountHistory = read { app.accountHistory() }

    override fun confirmByHistory(head: String, own: String) = call { app.confirmByHistory(head, own) }

    override fun account(): Account = read { app.account() }

    override fun newRecoveryCodes(): RecoverySheet = call { sheet(app.newRecoveryCodes()) }

    override fun confirmRecoveryCodes(code: String): CodeCheck = read { app.confirmRecoveryCodes(code) }

    override fun discardRecoveryCodes() = call { app.discardRecoveryCodes() }

    override fun previewDeviceRemoval(deviceId: String): DeviceRemoval = read { app.previewDeviceRemoval(deviceId) }

    override fun removeDevice(deviceId: String) = call { app.removeDevice(deviceId) }

    override fun renameDevice(deviceId: String, name: String) = call { app.renameDevice(deviceId, name) }

    override fun deleteAccount(handle: String): Deletion = read { app.deleteAccount(handle) }

    override fun backup(fd: Int): Backup =
        call { app.backup(fd.toLong()).let { Backup(it.code, it.left.lines().filter(String::isNotEmpty)) } }

    override fun agentHints(): ByteArray = call { app.agentHints() }

    override fun openAgentHint(table: ByteArray, slot: ByteArray): AgentHint? = try {
        Mobile.openAgentHint(table, slot).let { AgentHint(it.agent, it.handle, it.destination, it.purpose, it.confirm) }
    } catch (_: Exception) {
        null
    }

    private fun parts(t: AutofillTarget): Pair<String, String> = when (t) {
        is AutofillTarget.Web -> Pair(t.origin, "")
        is AutofillTarget.App -> Pair("", t.packageName)
    }

    /** Runs a call of the bindings and turns its exception into a [BackendException] with the code only. */
    private inline fun <T> call(f: () -> T): T =
        try {
            f()
        } catch (e: BackendException) {
            throw e
        } catch (e: Exception) {
            throw BackendException(ErrorCode.of(e.message), ErrorCode.raw(e.message))
        }

    /** Runs a call that returns a JSON document and reads it; the error of a document that does not fit would quote it. */
    private inline fun <reified T> read(document: () -> String): T = call {
        val s = document()
        try {
            JSON.decodeFromString<T>(s)
        } catch (_: IllegalArgumentException) {
            throw BackendException(ErrorCode.UNKNOWN, "")
        }
    }

    private inline fun <reified T> write(draft: T): String = JSON.encodeToString(draft)

    companion object {
        /** The form of the documents: null is the default of a property, and a draft names every property. */
        val JSON = Json {
            ignoreUnknownKeys = true
            coerceInputValues = true
            encodeDefaults = true
        }
    }
}
