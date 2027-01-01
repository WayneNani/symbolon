package space.symbolon.android.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import space.symbolon.mobile.AgentRuleList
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

    override fun confirmAccount(code: String): CodeCheck = call { check(app.confirmAccount(code)) }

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

    private fun check(c: space.symbolon.mobile.CodeCheck) = CodeCheck(c.stored, c.attemptsLeft.toInt())

    override fun syncStatus(): SyncStatus = call { sync(app.syncStatus()) }

    override fun syncNow(): SyncStatus = call { sync(app.syncNow()) }

    private fun sync(s: space.symbolon.mobile.SyncStatus) =
        SyncStatus(s.state, s.lastSync, s.problem, s.device, s.failedVaults.toInt(), s.maintenancePending, s.localCopy)

    override fun listItems(text: String, vaultId: String, tag: String): List<ItemSummary> = call {
        val scope = if (tag.isNotEmpty()) "tag" else if (vaultId.isNotEmpty()) "vault" else "all"
        val l = app.listItems(scope, tag.ifEmpty { vaultId }, text, "")
        (0 until l.len().toInt()).map { i ->
            val s = l.get(i.toLong())
            ItemSummary(s.id, s.title, s.subtitle, s.type, strings(s.badges), s.copyFieldID)
        }
    }

    override fun item(id: String): ItemDetail = call {
        val d = app.item(id)
        val fs = d.fields
        ItemDetail(
            id = d.id, title = d.title, type = d.type, urls = strings(d.urLs),
            fields = (0 until fs.len().toInt()).map { i ->
                val f = fs.get(i.toLong())
                FieldView(f.id, f.kind, f.label, f.concealed, f.value)
            },
            notes = d.notes, tags = strings(d.tags), hasTotp = d.hasTotp, passkeyRpId = d.passkeyRPID,
            vaultId = d.vaultID,
            attachments = (0 until d.attachments.len().toInt()).map { i -> attachment(d.attachments.get(i.toLong())) },
            signIn = (0 until d.signIn.len().toInt()).map { i -> d.signIn.get(i.toLong()).let { SignInWay(it.kind, it.where) } },
        )
    }

    override fun revealField(itemId: String, fieldId: String): String = call { app.revealField(itemId, fieldId) }

    override fun copyField(itemId: String, fieldId: String): Int = call { app.copyField(itemId, fieldId).toInt() }

    override fun totpCode(itemId: String): TotpCode = call {
        val c = app.totpCode(itemId)
        TotpCode(c.code, c.period, c.validUntil)
    }

    override fun copyTotpCode(itemId: String): Int = call { app.copyTotpCode(itemId).toInt() }

    override fun openUrl(itemId: String, index: Int) = call { app.openURL(itemId, index.toLong()) }

    override fun autofillCandidates(target: AutofillTarget): List<Candidate> = call {
        val (web, pkg) = parts(target)
        val l = app.autofillCandidates(web, pkg)
        (0 until l.len().toInt()).map { i ->
            val c = l.get(i.toLong())
            Candidate(c.itemID, c.title, c.username)
        }
    }

    override fun autofillLogin(itemId: String, target: AutofillTarget): Login = call {
        val (web, pkg) = parts(target)
        val l = app.autofillLogin(itemId, web, pkg)
        Login(l.username, l.password)
    }

    override fun pushConfig(): PushConfig = call {
        val c = app.pushConfig()
        PushConfig(c.enabled, c.origins.split(' ').filter { it.isNotEmpty() }, c.subscribed)
    }

    override fun registerPush(endpoint: String, p256dh: ByteArray, auth: ByteArray) =
        call { app.registerPush(endpoint, p256dh, auth) }

    override fun unregisterPush() = call { app.unregisterPush() }

    override fun pushReceived() = call { app.pushReceived() }

    override fun overview(): Overview = call {
        val o = app.overview()
        val vs = o.vaults
        Overview(
            allCount = o.allCount.toInt(), trashCount = o.trashCount.toInt(),
            securityAttention = o.securityAttention.toInt(),
            vaults = (0 until vs.len().toInt()).map { i ->
                val v = vs.get(i.toLong())
                Vault(v.id, v.name, v.section, v.writable)
            },
            alerts = o.alerts.toInt(), alarm = o.alarm, waiting = o.waiting.toInt(), moreWaiting = o.moreWaiting,
            tags = (0 until o.tags.len().toInt()).map { i -> o.tags.get(i.toLong()).let { it.name to it.count.toInt() } },
            places = strings(o.places),
        )
    }

    override fun alerts(): List<Alert> = call {
        val l = app.alerts()
        (0 until l.len().toInt()).map { i ->
            val a = l.get(i.toLong())
            val cs = a.changes
            Alert(
                id = a.id, kind = a.kind, severity = a.severity, name = a.name, vault = a.vault, detail = a.detail,
                changes = (0 until cs.len().toInt()).map { j ->
                    val c = cs.get(j.toLong())
                    AccountChange(c.type, c.kind, c.subject)
                },
                at = a.at, until = a.until, decision = a.decision, own = a.own, named = a.named,
                entries = strings(a.entries),
                request = a.request?.let {
                    AccessRequest(it.vaultID, it.requestID, it.hash, it.accountID, it.role, it.until, it.unmatched)
                },
            )
        }
    }

    override fun resolveAlert(id: String, decision: String) = call { app.resolveAlert(id, decision) }

    override fun grantRequest(vaultId: String, requestId: String, hash: String, role: String, until: String) =
        call { app.grantRequest(vaultId, requestId, hash, role, until) }

    override fun denyRequest(vaultId: String, requestId: String) = call { app.denyRequest(vaultId, requestId) }

    override fun endBreakGlass(vaultId: String, accountId: String): List<ExposedItem> =
        call { exposed(app.endBreakGlass(vaultId, accountId)) }

    override fun requestAccess(vaultId: String, role: String, until: String, reason: String, emergency: Boolean) =
        call { app.requestAccess(vaultId, role, until, reason, emergency) }

    override fun ownAccessRequests(): List<OwnAccessRequest> = call {
        val l = app.ownAccessRequests()
        (0 until l.len().toInt()).map { i ->
            val r = l.get(i.toLong())
            OwnAccessRequest(r.vaultID, r.emergency, r.role, r.until, r.reason)
        }
    }

    override fun vaultRelease(alertId: String): VaultRelease = call {
        val r = app.vaultRelease(alertId)
        VaultRelease(strings(r.accounts), waiting(r.entries), waiting(r.changes), r.new, r.allowed)
    }

    override fun releaseVault(alertId: String) = call { app.releaseVault(alertId) }

    override fun accountFork(): AccountFork = call {
        val f = app.accountFork()
        AccountFork(f.since, forkChanges(f.own), forkChanges(f.served), f.resolved, f.resolvable,
            (0 until f.signers.len()).map { i -> f.signers.get(i).let { ForkSigner(it.id, it.name, it.kind) } })
    }

    private fun forkChanges(l: space.symbolon.mobile.ForkChangeList) = (0 until l.len()).map { i ->
        val c = l.get(i)
        ForkChange(AccountChange(c.change.type, c.change.kind, c.change.subject), c.signers)
    }

    override fun acceptAccountFork() = call { app.acceptAccountFork() }

    override fun resolveAccountFork(code: String, signerIds: List<String>) =
        call { app.resolveAccountFork(code, signerIds.joinToString(" ")) }

    override fun logFork(alertId: String): LogFork = call {
        val f = app.logFork(alertId)
        LogFork(
            org = f.kind == "org", ownHead = f.ownHead, servedHead = f.servedHead,
            own = (0 until f.own.len()).map { logChange(f.own.get(it)) }, served = f.served?.let(::logChange),
            lost = forkFacts(f.lost), carried = forkFacts(f.carried), readmitted = waiting(f.readmitted),
            forged = f.forged.len().toInt(), suspect = f.suspect.len().toInt(), incomplete = f.incomplete,
            resolved = f.resolved, resolvedBy = f.resolvedBy, resolvable = f.resolvable, threshold = f.threshold,
        )
    }

    private fun logChange(c: space.symbolon.mobile.LogChange) = LogChange(c.type, c.subject, c.signers, c.at)

    private fun forkFacts(l: space.symbolon.mobile.ForkFactList) =
        (0 until l.len()).map { i -> l.get(i).let { ForkFact(it.kind, it.name, it.detail) } }

    override fun acceptLogFork(alertId: String) = call { app.acceptLogFork(alertId) }

    override fun resolveLogFork(alertId: String): Approval = call { approval(app.resolveLogFork(alertId)) }

    override fun reupload(): Reuploaded = call {
        val r = app.reupload()
        Reuploaded(r.uploaded.toInt(),
            (0 until r.failed.len()).map { i -> r.failed.get(i).let { ReuploadFailure(it.name, it.code) } }, r.problem)
    }

    override fun transparency(): Transparency = call {
        val t = app.transparency()
        val ws = t.witnesses
        Transparency(
            on = t.on, size = t.size, witnessed = t.witnessed, threshold = t.threshold.toInt(),
            witnesses = (0 until ws.len().toInt()).map { i ->
                val w = ws.get(i.toLong())
                Witness(w.name, w.keys, w.postQuantum, w.invalid, w.size, w.at, w.stale)
            },
            stale = t.stale.toInt(), alarm = t.alarm, alarmAccount = t.alarmAccount, alarmSize = t.alarmSize,
            alarmOther = t.alarmOther, conflicts = t.conflicts.toInt(), allConflicts = t.allConflicts.toInt(),
            ownStale = t.ownStale, own = t.own, problem = t.problem, generation = t.generation,
            pqLow = t.pqLow,
        )
    }

    override fun setWitnesses(keys: String, threshold: Int) = call { app.setWitnesses(keys, threshold.toLong()) }

    override fun confirmGeneration(generation: Int) = call { app.confirmGeneration(generation.toLong()) }

    override fun waitingVaults(after: String): WaitingPage = call {
        val l = app.waitingVaults(after)
        WaitingPage(
            vaults = (0 until l.len().toInt()).map { i ->
                val v = l.get(i.toLong())
                WaitingVault(
                    id = v.id, kind = v.kind, ownerId = v.ownerID, ownerName = v.ownerName,
                    safetyNumber = v.safetyNumber, role = v.role, problem = v.problem,
                )
            },
            next = l.next,
        )
    }

    override fun acceptVaultOwner(vaultId: String, name: String) = call { app.acceptVaultOwner(vaultId, name) }

    override fun startNewState() = call { app.startNewState() }

    override fun startConfirmation(): String = call { app.startConfirmation() }

    override fun awaitConfirmation() = call { app.awaitConfirmation() }

    override fun cancelConfirmation() = call { app.cancelConfirmation() }

    override fun generatePassword(): String = call { app.generatePassword() }

    override fun createItem(vaultId: String, draft: ItemDraft): String = call { app.createItem(vaultId, bind(draft)) }

    override fun generateSshKey(vaultId: String, title: String, comment: String, kind: String): String =
        call { app.generateSSHKey(vaultId, title, comment, kind) }

    override fun updateItem(itemId: String, draft: ItemDraft) = call { app.updateItem(itemId, bind(draft)) }

    override fun brokenChain(): BrokenChain? = call {
        app.brokenChain()?.let { BrokenChain(it.id, it.vault, it.change, it.hash, it.reason) }
    }

    override fun answerBrokenChain(id: String, confirmed: Boolean) = call { app.answerBrokenChain(id, confirmed) }

    override fun saveToPersonal(itemId: String, draft: ItemDraft): String =
        call { app.saveToPersonal(itemId, bind(draft)) }

    /** The draft of the bindings: changed and new fields with their values, untouched concealed ones by id. */
    private fun bind(d: ItemDraft): space.symbolon.mobile.ItemDraft {
        val b = space.symbolon.mobile.ItemDraft(d.type, d.title, d.notes)
        d.urls.forEach { b.addURL(it) }
        d.tags.forEach { b.addTag(it) }
        for (f in d.fields) {
            val v = f.value
            if (v != null) b.addField(f.kind, f.label, v) else f.id?.let { b.keepField(it, f.kind, f.label) }
        }
        d.totpSecret?.let { b.setTotpSecret(it) }
        d.signIn.forEach { b.addSignIn(it.kind, it.where) }
        return b
    }

    override fun moveToTrash(itemId: String) = call { app.moveToTrash(itemId) }

    override fun restoreItem(itemId: String) = call { app.restoreItem(itemId) }

    override fun purgeItem(itemId: String) = call { app.purgeItem(itemId) }

    override fun listTrash(): List<TrashedItem> = call {
        val l = app.listTrash()
        (0 until l.len().toInt()).map { i ->
            val t = l.get(i.toLong())
            TrashedItem(t.id, t.title, t.type, t.trashedAt, t.purgeAt, t.writable)
        }
    }

    override fun history(itemId: String): History = call {
        val h = app.history(itemId)
        val vs = h.versions
        History(
            versions = (0 until vs.len().toInt()).map { i ->
                val v = vs.get(i.toLong())
                Version(v.rev, v.by, v.change, strings(v.changedPaths), v.current)
            },
            withheld = h.withheld,
        )
    }

    override fun diff(itemId: String, fromRev: Long, toRev: Long): List<DiffEntry> = call {
        val l = app.diff(itemId, fromRev, toRev)
        (0 until l.len().toInt()).map { i ->
            val d = l.get(i.toLong())
            DiffEntry(d.id, d.path, d.fieldKind, d.label, d.kind, d.secret, d.old, d.new)
        }
    }

    override fun revealDiffValue(itemId: String, fromRev: Long, toRev: Long, entryId: String, newer: Boolean): String =
        call { app.revealDiffValue(itemId, fromRev, toRev, entryId, newer) }

    override fun restoreVersion(itemId: String, rev: Long) = call { app.restoreVersion(itemId, rev) }

    override fun settings(): Settings = call {
        val s = app.settings()
        Settings(s.idleLockMinutes.toInt(), s.clipboardSeconds.toInt())
    }

    override fun setSettings(idleLockMinutes: Int, clipboardSeconds: Int) =
        call { app.setSettings(idleLockMinutes.toLong(), clipboardSeconds.toLong()) }

    override fun securityReport(): SecurityReport = call {
        val r = app.securityReport()
        val fs = r.findings
        val ds = r.devices
        val ps = app.signInPlaces()
        SecurityReport(
            exposed = r.exposed.toInt(), reused = r.reused.toInt(), weak = r.weak.toInt(), old = r.old.toInt(),
            totpCapable = r.totpCapable.toInt(), passkeyCapable = r.passkeyCapable.toInt(),
            recoveryRemaining = r.recoveryRemaining.toInt(), recoveryTotal = r.recoveryTotal.toInt(),
            findings = (0 until fs.len().toInt()).map { i ->
                val f = fs.get(i.toLong())
                Finding(f.itemID, f.title, f.category, f.detail)
            },
            devices = (0 until ds.len().toInt()).map { i ->
                val d = ds.get(i.toLong())
                DeviceInfo(d.id, d.name, d.kind, d.keyStorage, d.current, d.registered)
            },
            oneWay = r.oneWay.toInt(), weakWay = r.weakWay.toInt(),
            places = (0 until ps.len().toInt()).map { i ->
                val p = ps.get(i.toLong())
                Place(p.name, (0 until p.len().toInt()).map { j ->
                    p.get(j.toLong()).let { PlacedLogin(it.itemID, it.title, strings(it.kinds), it.only) }
                })
            },
        )
    }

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
        call { attachment(app.addAttachment(itemId, fd.toLong(), name)) }

    override fun saveAttachment(itemId: String, attachmentId: String, fd: Int) =
        call { app.saveAttachment(itemId, attachmentId, fd.toLong()) }

    override fun removeAttachment(itemId: String, attachmentId: String) =
        call { app.removeAttachment(itemId, attachmentId) }

    private fun attachment(a: space.symbolon.mobile.Attachment) = AttachmentInfo(a.id, a.name, a.mediaType, a.size)

    override fun createShareLink(itemId: String, draft: ShareDraft): CreatedLink = call {
        val d = Mobile.newShareLinkDraft(draft.expiresHours.toLong(), draft.maxViews.toLong(), draft.urls, draft.notes)
        draft.fieldIds.forEach { d.addField(it) }
        if (draft.password.isNotEmpty()) d.setPassword(draft.password)
        d.setEmail(draft.email)
        if (draft.allowPrivateKey) d.allowPrivateKey()
        val c = app.createShareLink(itemId, d)
        CreatedLink(c.id, c.expiresAt, c.clearsAfterSeconds.toInt())
    }

    override fun shareLinks(): List<ShareLinkInfo> = call {
        val l = app.shareLinks()
        (0 until l.len().toInt()).map { i ->
            val s = l.get(i.toLong())
            ShareLinkInfo(s.id, s.state, s.createdAt, s.expiresAt, s.maxViews.toInt(), s.views.toInt(), s.lastViewAt,
                mail(s.email, s.codesSent, s.codeFailures))
        }
    }

    private fun mail(email: Boolean, sent: Long, failed: Long) = if (email) LinkMail(sent.toInt(), failed.toInt()) else null

    override fun revokeShareLink(id: String) = call { app.revokeShareLink(id) }

    override fun createRequestLink(draft: RequestDraft): CreatedLink = call {
        val d = Mobile.newRequestLinkDraft(draft.vaultId, draft.purpose, draft.expiresHours.toLong(), draft.maxSubmissions.toLong())
        for ((name, concealed) in draft.fields) d.addField(name, concealed)
        if (draft.password.isNotEmpty()) d.setPassword(draft.password)
        d.setEmail(draft.email)
        val c = app.createRequestLink(d)
        CreatedLink(c.id, c.expiresAt, c.clearsAfterSeconds.toInt())
    }

    override fun requestLinks(): List<RequestLinkInfo> = call {
        val l = app.requestLinks()
        each(l.len()) { i ->
            l.get(i).let {
                RequestLinkInfo(it.id, it.state, it.purpose, it.vaultName, it.expiresAt, it.maxSubmissions.toInt(), it.submissions.toInt(),
                    mail(it.email, it.codesSent, it.codeFailures))
            }
        }
    }

    override fun revokeRequestLink(id: String) = call { app.revokeRequestLink(id) }

    override fun requestInbox(): List<Submission> = call {
        val l = app.requestInbox()
        each(l.len()) { i ->
            val s = l.get(i)
            Submission(s.requestID, s.seq.toInt(), s.purpose, s.vaultName, s.writable, s.receivedAt, s.repeated, s.damaged,
                each(s.len()) { f -> s.get(f).let { SubmissionField(it.name, it.concealed, it.value) } })
        }
    }

    override fun revealSubmissionValue(requestId: String, seq: Int, index: Int): String =
        call { app.revealSubmissionValue(requestId, seq.toLong(), index.toLong()) }

    override fun acceptSubmission(requestId: String, seq: Int, title: String): String =
        call { app.acceptSubmission(requestId, seq.toLong(), title) }

    override fun discardSubmission(requestId: String, seq: Int) = call { app.discardSubmission(requestId, seq.toLong()) }

    override fun pairingQr(code: String): String = call { Mobile.pairingQR(code) }

    override fun expectPairing() = call { app.expectPairing() }

    override fun receivePairing(code: String): PairingRequestInfo = call { request(app.receivePairing(code)) }

    override fun receivePairingQr(payload: String): PairingRequestInfo =
        call { request(app.receivePairingQR(payload)) }

    private fun request(r: space.symbolon.mobile.PairingRequest) = PairingRequestInfo(r.authorityID, r.name, r.storage)

    override fun approvePairing(authorityId: String) = call { app.approvePairing(authorityId) }

    override fun declinePairing() = call { app.declinePairing() }

    override fun idpOrgs(): List<IdpOrg> = call {
        val l = app.idPOrgs()
        (0 until l.len().toInt()).map { i ->
            val o = l.get(i.toLong())
            IdpOrg(o.orgID, o.name, o.issuer, o.validUntil, o.valid)
        }
    }

    override fun startIdpLogin(orgId: String, redirectUri: String): String =
        call { app.startIdPLogin(orgId, redirectUri) }

    override fun finishIdpLogin(callback: String): IdpLoginResult = call {
        val r = app.finishIdPLogin(callback)
        IdpLoginResult(r.validUntil, r.enforced, r.subjectChanged)
    }

    override fun cancelIdpLogin() = call { app.cancelIdPLogin() }

    override fun agentRequests(): AgentRequests = call {
        val l = app.agentRequests()
        val refused = l.refused()
        AgentRequests((0 until l.len().toInt()).map { i ->
            val r = l.get(i.toLong())
            AgentRequest(
                id = r.id, hash = r.hash, confirm = r.confirm, agent = r.agent, agentFingerprint = r.agentFingerprint,
                secret = r.secret, field = r.field, handle = r.handle, destination = r.destination, mode = r.mode,
                windowSeconds = r.windowSeconds.toInt(),
                allow = rules(r.allow),
                broker = r.broker, sshKey = r.sshKey, totp = r.totp, purpose = r.purpose, requestedAt = r.requestedAt,
            )
        }, (0 until refused.len().toInt()).map { i ->
            val r = refused.get(i.toLong())
            AgentRefusal(r.agentID, r.agent, r.handle, r.secret, r.destination, r.reason, r.purpose)
        })
    }

    private fun rules(l: AgentRuleList): List<AgentRule> = (0 until l.len().toInt()).map { i ->
        val r = l.get(i.toLong())
        AgentRule(strings(r.methods), r.path)
    }

    override fun decideAgent(id: String, hash: String, approve: Boolean) = call { app.decideAgent(id, hash, approve) }

    override fun revokeAgent(agentId: String) = call { app.revokeAgent(agentId) }

    override fun agents(): List<AgentInfo> = call {
        val l = app.agents()
        (0 until l.len().toInt()).map { i ->
            val a = l.get(i.toLong())
            val secrets = a.secrets
            AgentInfo(a.id, a.name, a.fingerprint, a.vault, a.state, a.expiresAt, (0 until secrets.len().toInt()).map { j ->
                val s = secrets.get(j.toLong())
                AgentSecretInfo(s.handle, s.secret, s.destination.split(", "), s.plain, s.windowSeconds.toInt(), s.itemID, s.field,
                    s.totp, s.broker, rules(s.allow))
            }, a.vaultID, a.revision)
        }
    }

    override fun agentChoices(vaultId: String): List<AgentChoice> = call {
        val l = app.agentChoices(vaultId)
        (0 until l.len().toInt()).map { i ->
            val c = l.get(i.toLong())
            val fields = (0 until c.fieldCount().toInt()).map { j -> c.field(j.toLong()).let { AgentField(it.name, it.short) } }
            AgentChoice(c.itemID, c.title, fields, c.totp, c.foreign)
        }
    }

    override fun setAgentSecret(agentId: String, revision: String, handle: String, secret: AgentSecretInfo) = call {
        val d = Mobile.newAgentSecretDraft(secret.handle, secret.itemId, secret.field, secret.totp, secret.plain,
            secret.windowSeconds.toLong())
        for (h in secret.hosts) d.addHost(h)
        for (r in secret.allow) d.addRule(r.methods.joinToString(","), r.path)
        app.setAgentSecret(agentId, revision, handle, d)
    }

    override fun removeAgentSecret(agentId: String, revision: String, handle: String) =
        call { app.removeAgentSecret(agentId, revision, handle) }

    override fun setAgentExpiry(agentId: String, revision: String, days: Int) =
        call { app.setAgentExpiry(agentId, revision, days.toLong()) }

    override fun contacts(): List<Contact> = call {
        val l = app.contacts()
        (0 until l.len().toInt()).map { i -> contact(l.get(i.toLong())) }
    }

    override fun addContact(handle: String): Contact = call { contact(app.addContact(handle)) }

    private fun contact(c: space.symbolon.mobile.Contact) = Contact(c.id, c.name, c.pin, c.verified, c.safetyNumber)

    override fun verifyContact(accountId: String, number: String) = call { app.verifyContact(accountId, number) }

    override fun checkContact(accountId: String): ContactCheck = call {
        val c = app.checkContact(accountId)
        ContactCheck(c.status, c.servedSafetyNumber, c.forkSeq, c.resolution, c.resolutionSeq)
    }

    override fun acceptKeyChange(accountId: String, number: String) = call { app.acceptKeyChange(accountId, number) }

    override fun acceptContactResolution(accountId: String, resolution: String) =
        call { app.acceptContactResolution(accountId, resolution) }

    override fun createVault(name: String, kind: String): String = call { app.createVault(name, kind) }

    override fun vaultAccess(vaultId: String): VaultAccess = call {
        val a = app.vaultAccess(vaultId)
        val gs = a.groups
        VaultAccess(
            id = vaultId, name = a.name, owner = a.owner, manage = a.manage, role = a.role, machines = a.machines.toInt(),
            members = members(a.members), candidates = members(a.candidates),
            groups = (0 until gs.len().toInt()).map { i ->
                val g = gs.get(i.toLong())
                VaultGroup(g.orgID, g.groupID, g.name, g.org, members(g.people), strings(g.holding))
            },
            ofOrg = a.ofOrg,
        )
    }

    private fun members(l: space.symbolon.mobile.VaultMemberList) = (0 until l.len().toInt()).map { i ->
        val m = l.get(i.toLong())
        VaultMember(m.id, m.name, m.pin, m.role, m.until)
    }

    override fun shareVault(vaultId: String, accountId: String, role: String, until: String) =
        call { app.shareVault(vaultId, accountId, role, until) }

    override fun shareVaultWithGroup(vaultId: String, orgId: String, groupId: String, shown: List<String>, role: String) =
        call { app.shareVaultWithGroup(vaultId, orgId, groupId, shown.joinToString(" "), role) }

    override fun previewUnshare(vaultId: String, accountIds: List<String>): RemovalPreview = call {
        val p = app.previewUnshare(vaultId, accountIds.joinToString(" "))
        RemovalPreview(waiting(p.changes), p.unknown)
    }

    private fun waiting(l: space.symbolon.mobile.WaitingChangeList) = (0 until l.len().toInt()).map { i ->
        val c = l.get(i.toLong())
        WaitingChange(c.seq, c.account, c.type)
    }

    override fun unshareVault(vaultId: String, accountIds: List<String>): List<ExposedItem> =
        call { exposed(app.unshareVault(vaultId, accountIds.joinToString(" "))) }

    private fun exposed(l: space.symbolon.mobile.ExposedItemList) = (0 until l.len().toInt()).map { i ->
        val e = l.get(i.toLong())
        ExposedItem(e.title, e.type, e.keyType, e.fingerprint, e.line)
    }

    override fun vaultReads(vaultId: String): List<VaultRead> = call {
        val l = app.vaultReads(vaultId)
        (0 until l.len().toInt()).map { i ->
            val r = l.get(i.toLong())
            VaultRead(r.at, r.who, r.machine, r.kind, r.title)
        }
    }

    override fun orgs(): List<Org> = call {
        val l = app.orgs()
        each(l.len()) { i -> l.get(i).let { Org(it.id, it.name, it.role) } }
    }

    override fun org(id: String): OrgView = call {
        val v = app.orgDetails(id)
        val gs = v.groups
        val ps = v.proposals
        OrgView(
            id = v.id, name = v.name, role = v.role, members = orgMembers(v.members),
            groups = each(gs.len()) { i -> gs.get(i).let { OrgGroup(it.id, it.name, strings(it.members), strings(it.managers)) } },
            applicants = orgMembers(v.applicants), invited = v.invited.toInt(),
            proposals = each(ps.len()) { proposal(ps.get(it)) }, stuck = strings(v.stuck),
        )
    }

    private fun orgMembers(l: space.symbolon.mobile.OrgMemberList) =
        each(l.len()) { i -> l.get(i).let { OrgMember(it.id, it.name, it.role, it.pin, it.devices.toInt()) } }

    private fun proposal(p: space.symbolon.mobile.Proposal): Proposal {
        val ss = p.settings
        return Proposal(
            id = p.id, status = p.status, kind = p.kind, member = p.member, accountId = p.accountID, key = p.key,
            keyState = p.keyState, oldRole = p.oldRole, role = p.role, oldThreshold = p.oldThreshold,
            threshold = p.threshold, settings = each(ss.len()) { i -> ss.get(i).let { PolicyChange(it.key, it.old, it.new) } },
            seq = p.seq, hash = p.hash, type = p.type, approvers = strings(p.approvers), needed = p.needed,
            forged = p.forged.toInt(), expiresAt = p.expiresAt, approvedByMe = p.approvedByMe,
        )
    }

    override fun createOrg(name: String): String = call { app.createOrg(name) }

    override fun joinOrg(invitation: String, name: String): OrgJoined = call {
        val j = app.joinOrg(invitation, name)
        OrgJoined(j.orgID, j.name, j.owner?.let(::contact))
    }

    override fun inviteMember(orgId: String): String = call { app.inviteMember(orgId) }

    override fun copyInvitation(invitation: String): Int = call { app.copyInvitation(invitation).toInt() }

    override fun meetApplicant(orgId: String, accountId: String): Contact = call { contact(app.meetApplicant(orgId, accountId)) }

    override fun admitMember(orgId: String, accountId: String, name: String, number: String) =
        call { app.admitMember(orgId, accountId, name, number) }

    override fun setMemberRole(orgId: String, accountId: String, role: String): Approval =
        call { approval(app.setMemberRole(orgId, accountId, role)) }

    override fun removeMember(orgId: String, accountId: String): Approval = call { approval(app.removeMember(orgId, accountId)) }

    private fun approval(a: space.symbolon.mobile.Approval) = Approval(a.done, a.approvals.toInt(), a.needed)

    override fun setOrgGroup(orgId: String, groupId: String, name: String, members: List<String>, managers: List<String>) =
        call { app.setOrgGroup(orgId, groupId, name, members.joinToString(" "), managers.joinToString(" ")) }

    override fun approveProposal(orgId: String, proposalId: String): Approval =
        call { approval(app.approveProposal(orgId, proposalId)) }

    override fun withdrawProposal(orgId: String, proposalId: String, cancel: Boolean) =
        call { app.withdrawProposal(orgId, proposalId, cancel) }

    override fun releaseOrg(orgId: String) = call { app.releaseOrg(orgId) }

    override fun emergency(): EmergencyView = call {
        val v = app.emergency()
        val ts = v.trusts
        val rs = v.requests
        EmergencyView(
            setup = v.setup?.let { EmergencySetup(strings(it.trustees), it.threshold.toInt(), it.waitDays.toInt(), it.ready) },
            trusts = each(ts.len()) { i ->
                ts.get(i).let { EmergencyTrust(it.accountID, it.name, it.threshold.toInt(), it.waitDays.toInt()) }
            },
            requests = each(rs.len()) { i ->
                rs.get(i).let {
                    EmergencyRequest(it.id, it.hash, it.state, it.ownerID, it.owner, it.requester, it.seen,
                        it.releaseAt, it.shares.toInt(), it.needed.toInt())
                }
            },
            incomplete = v.incomplete,
        )
    }

    override fun setupEmergency(accountIds: List<String>, threshold: Int, days: Int) =
        call { app.setupEmergency(accountIds.joinToString(" "), threshold.toLong(), days.toLong()) }

    override fun finishEmergency() = call { app.finishEmergency() }

    override fun revokeEmergency() = call { app.revokeEmergency() }

    override fun requestEmergency(ownerId: String) = call { app.requestEmergency(ownerId) }

    override fun approveEmergency(requestId: String, hash: String) = call { app.approveEmergency(requestId, hash) }

    override fun accountHistory(): AccountHistory = call {
        val h = app.accountHistory()
        AccountHistory(h.head, h.own, each(h.len()) { i ->
            h.get(i).let { PastAuthority(it.name, it.kind, it.count.toInt(), it.addedAt, it.addedBy, it.removedAt, it.current) }
        })
    }

    override fun confirmByHistory(head: String, own: String) = call { app.confirmByHistory(head, own) }

    override fun account(): Account = call { app.account().let { Account(it.handle, it.server, it.device) } }

    override fun newRecoveryCodes(): RecoverySheet = call { sheet(app.newRecoveryCodes()) }

    override fun confirmRecoveryCodes(code: String): CodeCheck = call { check(app.confirmRecoveryCodes(code)) }

    override fun discardRecoveryCodes() = call { app.discardRecoveryCodes() }

    override fun previewDeviceRemoval(deviceId: String): DeviceRemoval =
        call { app.previewDeviceRemoval(deviceId).let { DeviceRemoval(strings(it.rotated), it.items.toInt(), it.registered) } }

    override fun removeDevice(deviceId: String) = call { app.removeDevice(deviceId) }

    override fun renameDevice(deviceId: String, name: String) = call { app.renameDevice(deviceId, name) }

    override fun deleteAccount(handle: String): Deletion =
        call { app.deleteAccount(handle).let { Deletion(it.deleted, strings(it.blockers), it.allowedFrom, it.localRemoved) } }

    override fun backup(fd: Int): Backup = call { app.backup(fd.toLong()).let { Backup(it.code, strings(it.left)) } }

    override fun agentHints(): ByteArray = call { app.agentHints() }

    override fun openAgentHint(table: ByteArray, slot: ByteArray): AgentHint? = try {
        Mobile.openAgentHint(table, slot).let { AgentHint(it.agent, it.handle, it.destination, it.purpose) }
    } catch (_: Exception) {
        null
    }

    private fun parts(t: AutofillTarget): Pair<String, String> = when (t) {
        is AutofillTarget.Web -> Pair(t.origin, "")
        is AutofillTarget.App -> Pair("", t.packageName)
    }

    private inline fun <T> each(n: Long, f: (Long) -> T): List<T> = (0 until n).map(f)

    private fun strings(l: space.symbolon.mobile.StringList): List<String> =
        (0 until l.len().toInt()).map { l.get(it.toLong()) }

    /** Runs a call of the bindings and turns its exception into a [BackendException] with the code only. */
    private inline fun <T> call(f: () -> T): T =
        try {
            f()
        } catch (e: BackendException) {
            throw e
        } catch (e: Exception) {
            throw BackendException(ErrorCode.of(e.message), ErrorCode.raw(e.message))
        }
}
