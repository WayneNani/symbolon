package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
import java.lang.reflect.Modifier
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import space.symbolon.android.core.Alert
import space.symbolon.android.core.Blocker
import space.symbolon.android.core.BrokenChain
import space.symbolon.android.core.ContactCheck
import space.symbolon.android.core.ContactFork
import space.symbolon.android.core.Deletion
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.HolderKey.Group
import space.symbolon.android.core.HolderKey.Person
import space.symbolon.android.core.ItemSummary
import space.symbolon.android.core.LockState
import space.symbolon.android.core.LogPosition
import space.symbolon.android.core.OwnAccessRequest
import space.symbolon.android.core.RequestDraft
import space.symbolon.android.core.RequestField
import space.symbolon.android.core.ReuploadFailure
import space.symbolon.android.core.Reuploaded
import space.symbolon.android.core.TransferResult
import space.symbolon.android.core.WaitingChange
import space.symbolon.android.push.FakeDistributor
import space.symbolon.android.push.MemoryPushStore
import space.symbolon.android.push.PushController
import space.symbolon.android.ui.FakeBackend.Companion.agentInfo

/**
 * The core locks while an action runs (idle, screen off, "Sperren"): whatever the action does afterwards, the lock
 * screen with its button stands, nothing of the vault shows, and the next unlock starts clean (spec/07 KS-5). Every
 * action of the view model runs once for each of its calls and each [Moment] of the lock.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LockDuringActionTest {
    private val main = StandardTestDispatcher()

    @Before
    fun setUp() = Dispatchers.setMain(main)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private enum class Moment {
        /** While the call runs, which still succeeds: the lock is known before its result. */
        IN_CALL,

        /** Right after the call: the result arrives first. */
        AFTER_CALL,

        /** While the call runs, and something else (autofill) unlocks the core again at once. */
        RELOCKED,
    }

    /** [base] with a step before and after everything it runs. */
    private class Stepping(private val base: CoroutineDispatcher) : CoroutineDispatcher() {
        var before: () -> Unit = {}
        var after: () -> Unit = {}
        override fun dispatch(context: CoroutineContext, block: Runnable) = base.dispatch(context) {
            before()
            block.run()
            after()
        }
    }

    /** Runs nothing until [run]. */
    private class Held : CoroutineDispatcher() {
        private val queue = ArrayDeque<Runnable>()
        override fun dispatch(context: CoroutineContext, block: Runnable) {
            queue += block
        }

        fun run() {
            while (queue.isNotEmpty()) queue.removeFirst().run()
        }
    }

    /** One action, named like its function: what comes before it, and the call. */
    private class Case(
        val name: String,
        val before: World.() -> Unit = {},
        val backend: FakeBackend.() -> Unit = {},
        val act: World.() -> Unit,
    )

    private inner class World(val scope: TestScope, configure: FakeBackend.() -> Unit, kind: String = "ready") {
        val b = FakeBackend(kind).apply(configure)
        val io = Stepping(StandardTestDispatcher(scope.testScheduler))
        val vm = AppViewModel(b, io, now = { scope.testScheduler.currentTime },
            push = PushController(MemoryPushStore(), b, FakeDistributor()))
        private var left = -1
        var calls = 0

        /** Lets everything run that needs no time (the TOTP code and the agent requests are asked again for ever). */
        fun settle() = scope.advanceTimeBy(10)

        /** Locks at the [n]th call from now. */
        fun lockAt(n: Int, moment: Moment) {
            left = n
            calls = 0
            val step = {
                calls++
                if (left-- == 0) {
                    b.lock()
                    if (moment == Moment.RELOCKED) b.unlock()
                }
            }
            if (moment == Moment.AFTER_CALL) io.after = step else b.duringCall = step
        }

        fun unlocked() {
            settle()
            vm.unlock()
            settle()
            assertEquals(Screen.Vault, vm.state.value.screen)
        }

        fun item() = go { open("v:1") }
        /** Two items on their way to "Haushalt", in a step each. */
        fun transfer() {
            vm.pickAll()
            go { openTransfer() }
            vm.chooseTarget("h")
        }
        fun alerts() = go { openAlerts() }
        fun compare(a: Alert) {
            alerts()
            go { openFork(a) }
        }
        fun waiting() = go { openWaiting() }
        fun access() {
            go { showVault("h") }
            go { openAccess() }
        }
        fun contact() {
            go { openContacts() }
            go { openContact("c1") }
        }
        fun family() = go { openOrgs() }
        fun agent() {
            go { openAgentList() }
            go { openAgent(agentInfo.id) }
        }
        fun emergency() = go { openEmergency() }
        fun links() = go { openLinks() }
        fun devices() = go { openDevices() }
        fun addKey() {
            devices()
            vm.openAddKey()
        }
        fun alone() {
            go { openAlone() }
            vm.setRecognised(true)
        }
        fun go(f: AppViewModel.() -> Unit) {
            vm.f()
            settle()
        }
    }

    private fun world(configure: FakeBackend.() -> Unit = {}, kind: String = "ready", f: World.() -> Unit) =
        runTest(main, timeout = 60.seconds) {
            val w = World(this, configure, kind)
            try {
                w.f()
            } finally {
                w.vm.viewModelScope.cancel()
            }
        }

    private val trashed: FakeBackend.() -> Unit = {
        unlock()
        trashItems(listOf("v:1"))
        lock()
    }
    private val strangers = listOf(FakeBackend.strangersVault, FakeBackend.strangersVault.copy(id = "b", ownerId = "b"),
        FakeBackend.strangersVault.copy(id = "c", ownerId = "c"))
    private val end = Alert("x", "registration-unknown", "warning", "abcd", "", "device", emptyList(), "", "", "end")
    private val owed = Alert("x", "broken-chain", "alarm", "", "Haushalt", "invalid", emptyList(), "", "", "complete")

    private val forks: FakeBackend.() -> Unit = {
        extraAlerts = listOf(FakeBackend.parted, FakeBackend.partedVault, FakeBackend.lost)
        reuploaded = Reuploaded(1, listOf(ReuploadFailure("Haushalt", "write-lost")), "integrity")
    }

    private val agents: FakeBackend.() -> Unit = {
        agentList = listOf(agentInfo)
        agentChoices = FakeBackend.agentChoices
    }

    private val requests: FakeBackend.() -> Unit = {
        extraAlerts = listOf(FakeBackend.wish, FakeBackend.urgent, FakeBackend.waits)
    }

    private val shared: FakeBackend.() -> Unit = { vaults = vaults + FakeBackend.householdVault }

    private val several: FakeBackend.() -> Unit = {
        shared()
        more = listOf(ItemSummary("v:9", "Werkstatt", "", "login", emptyList(), "", false))
        target = { it.copy(steps = it.steps.flatten().map { id -> listOf(id) }) }
    }

    private val unconfirmed: FakeBackend.() -> Unit = { confirmed = false }

    private val inFamily: FakeBackend.() -> Unit = {
        orgs = listOf(FakeBackend.familyOrg)
        ownRequests = listOf(OwnAccessRequest("p", false, "read", "", "Umzug"))
    }

    private val emergency: FakeBackend.() -> Unit = { emergency = FakeBackend.emergencyAccess }

    private val cases = listOf(
        Case("open") { vm.open("v:1") },
        Case("back", { item() }) { vm.back() },
        Case("search") { vm.search("mai") },
        Case("syncNow", backend = { agents = listOf(FakeBackend.proxyRequest) }) { vm.syncNow() },
        Case("toggleReveal", { item() }) { vm.toggleReveal("0.1") },
        Case("copy") { vm.copy("v:1", "0.1") },
        Case("copyTotp") { vm.copyTotp("v:1") },
        Case("openUrl") { vm.openUrl("v:1", 0) },
        Case("newItem") { vm.newItem() },
        Case("generate", { go { newItem() } }) { vm.generate(vm.state.value.editor!!.fields[1].key) },
        Case("saveEditor", { item(); vm.editItem() }) { vm.saveEditor() },
        Case("saveEditor", { go { newItem() }; vm.edit { it.copy(title = "Bank") } }) { vm.saveEditor() },
        Case("saveToPersonal", { item(); vm.editItem(); go { saveEditor() } }, { writeError = ErrorCode.WRITE_LOST }) {
            vm.saveToPersonal()
        },
        Case("trashItem", { item() }) { vm.trashItem() },
        Case("askTrash", { vm.togglePicked("v:1") }, several) { vm.askTrash() },
        Case("askTrash", { vm.pickAll() }, several) { vm.askTrash() },
        Case("confirm", { vm.pickAll(); go { askTrash() } }, several) { vm.confirm() },
        Case("addFavorites", { vm.pickAll() }, several) { vm.addFavorites() },
        Case("openTransfer", { item() }, shared) { vm.openTransfer() },
        Case("setMoves", { transfer() }, several) { vm.setMoves(false) },
        Case("reloadPlan", { transfer() }, several) { vm.reloadPlan() },
        Case("createVault", { transfer(); vm.newTarget() }, several) { vm.createVault("Haushalt", "shared") },
        Case("startTransfer", { transfer() }, several) { vm.startTransfer() },
        Case("startTransfer", { transfer() }, { several(); answers += { TransferResult(code = "changed", retry = false) } }) { vm.startTransfer() },
        Case("retryTransfer", { transfer(); go { startTransfer() } }, { several(); answers += { TransferResult(code = "unavailable", retry = true) } }) {
            vm.retryTransfer()
        },
        Case("openTrash", backend = trashed) { vm.openTrash() },
        Case("restoreItem", { go { openTrash() } }, trashed) { vm.restoreItem("v:1") },
        Case("confirm", { go { openTrash() }; vm.askPurge("v:1") }, trashed) { vm.confirm() },
        Case("confirm", { item(); go { openHistory() }; vm.askRestoreVersion(0) }) { vm.confirm() },
        Case("confirm", { item(); go { addAttachment { 7 to "Rechnung.pdf" } }; vm.askRemoveAttachment("a1") }) {
            vm.confirm()
        },
        Case("confirm", { item(); vm.askRemovePasskey() }) { vm.confirm() },
        Case("confirm", { go { openLinks() }; vm.askRevokeLink("l1") }) { vm.confirm() },
        Case("openLinks") { vm.openLinks() },
        Case("toggleAnswer", { links() }) { vm.toggleAnswer(FakeBackend.answer, 1) },
        Case("createRequest", { links(); vm.openNewRequest() }) {
            vm.createRequest(RequestDraft("v", "WLAN", listOf(RequestField("Passwort", true)), 168, 1))
        },
        Case("confirm", { links(); go { toggleAnswer(FakeBackend.answer, 1) }; vm.askAccept(FakeBackend.answer) }) {
            vm.confirm("Rechnung")
        },
        Case("confirm", { links(); vm.askDiscard(FakeBackend.answer) }) { vm.confirm() },
        Case("confirm", { links(); vm.askEndRequest(FakeBackend.request) }) { vm.confirm() },
        Case("openDevices") { vm.openDevices() },
        Case("askRemoveDevice", { devices() }) { vm.askRemoveDevice(vm.state.value.report!!.devices[1]) },
        Case("confirm", { devices(); go { askRemoveDevice(vm.state.value.report!!.devices[1]) } }) { vm.confirm() },
        Case("confirm", { devices(); vm.askRenameDevice(vm.state.value.report!!.devices[1]) }) { vm.confirm("Neu") },
        Case("confirm", { devices(); vm.askDeleteAccount() }, { refusal = Deletion(false, listOf(Blocker("Haushalt")), "", false) }) {
            vm.confirm("alice")
        },
        Case("newCodes", { devices() }) { vm.newCodes() },
        Case("confirmCodes", { devices(); go { newCodes() } }) { vm.confirmCodes(FakeBackend.sheet.codes[0]) },
        Case("confirmCodes", { devices(); go { newCodes() } }) { vm.confirmCodes("falsch") },
        Case("confirmCodes", { devices(); go { newCodes() } }, { codesError = ErrorCode.UNAVAILABLE }) {
            vm.confirmCodes(FakeBackend.sheet.codes[0])
        },
        Case("back", { devices(); go { newCodes() } }) { vm.back() },
        Case("openAlone", backend = unconfirmed) { vm.openAlone() },
        Case("confirmAlone", { alone() }, unconfirmed) { vm.confirmAlone() },
        Case("confirmAlone", { alone(); b.past = b.past.copy(head = "h2") }, unconfirmed) { vm.confirmAlone() },
        Case("addKey", { addKey() }) { vm.addKey("YubiKey", "") },
        Case("addKey", { addKey(); go { addKey("YubiKey", "") } }) { vm.addKey("YubiKey", FakeBackend.KEY_PIN) },
        Case("cancelKey", { addKey() }) { vm.cancelKey() },
        Case("confirm", { addKey(); go { addKey("YubiKey", FakeBackend.KEY_PIN) } }, { keyUnconfirmed = true }) { vm.confirm() },
        Case("openMenu") { vm.openMenu(Screen.Group.SHARING) },
        Case("confirm", { alerts(); vm.askDecide("x") }, { extraAlerts = listOf(end) }) { vm.confirm() },
        Case("confirm", { alerts(); vm.askRefuse(FakeBackend.wish) }, requests) { vm.confirm() },
        Case("confirm", { alerts(); vm.askRefuse(FakeBackend.urgent) }, requests) { vm.confirm() },
        Case("confirm", { alerts(); vm.askRefuse(FakeBackend.urgent) }, { requests(); seenInEmergency = exposed }) { vm.confirm() },
        Case("grant", { alerts(); vm.openGrant(FakeBackend.wish) }, requests) { vm.grant("read", End.Days(1)) },
        Case("grant", { alerts(); vm.openGrant(FakeBackend.wish) }, { requests(); requestAnswerError = ErrorCode.UNAVAILABLE }) {
            vm.grant("read", End.Days(1))
        },
        Case("openRelease", { alerts() }, requests) { vm.openRelease(FakeBackend.waits) },
        Case("release", { alerts(); go { openRelease(FakeBackend.waits) } }, requests) { vm.release() },
        Case("openFork", { alerts() }, forks) { vm.openFork(FakeBackend.parted) },
        Case("openFork", { alerts() }, forks) { vm.openFork(FakeBackend.partedVault) },
        Case("openFork", { alerts() }, { forks(); compareError = ErrorCode.NO_COPY }) { vm.openFork(FakeBackend.parted) },
        Case("acceptFork", { compare(FakeBackend.parted) }, { forks(); account = account.copy(resolved = true) }) { vm.acceptFork() },
        Case("acceptFork", { compare(FakeBackend.partedVault) }, { forks(); log = log.copy(resolved = true) }) { vm.acceptFork() },
        Case("resolveAccount", { compare(FakeBackend.parted); vm.openResolve() }, forks) { vm.resolveAccount("code7", setOf("d1")) },
        Case("resolveAccount", { compare(FakeBackend.parted); vm.openResolve() }, { forks(); requestAnswerError = ErrorCode.INVALID }) {
            vm.resolveAccount("code7", setOf("d1"))
        },
        Case("resolveLog", { compare(FakeBackend.partedVault) }, forks) { vm.resolveLog() },
        Case("confirm", { alerts(); vm.askReupload(FakeBackend.lost) }, forks) { vm.confirm() },
        Case("openRequestAccess", { family() }, inFamily) { vm.openRequestAccess() },
        Case("requestAccess", { family(); go { openRequestAccess() } }, inFamily) {
            vm.requestAccess("p", "read", End.Days(7), "Rechnung", false)
        },
        Case("confirmDevice", backend = { confirmed = false }) { vm.confirmDevice() },
        Case("openAgentList", backend = { agentList = listOf(agentInfo) }) { vm.openAgentList() },
        Case("openAgent", { go { openAgentList() } }, agents) { vm.openAgent(agentInfo.id) },
        Case("confirm", { agent(); vm.askRevokeAgent() }, agents) { vm.confirm() },
        Case("confirm", { agent(); vm.askExpireAgent(30) }, agents) { vm.confirm() },
        Case("pickAccess", { agent() }, agents) { vm.pickAccess() },
        Case("openAccess", { agent() }, agents) { vm.openAccess(agentInfo.secrets[0]) },
        Case("openWaiting", backend = { waiting = strangers }) { vm.openWaiting() },
        Case("moreWaiting", { waiting() }, { waiting = strangers }) { vm.moreWaiting() },
        Case("acceptOwner", { waiting(); vm.askAcceptOwner("aaaaaaaa01") }, { waiting = strangers }) {
            vm.acceptOwner("mara")
        },
        Case("acceptOwner", { waiting(); vm.askAcceptOwner("aaaaaaaa01") }, {
            waiting = strangers
            ownerError = ErrorCode.KEY_CHANGED
        }) { vm.acceptOwner("mara") },
        Case("showVault", backend = shared) { vm.showVault("h") },
        Case("showFavorites") { vm.showFavorites() },
        Case("toggleFavorite", { item() }) { vm.toggleFavorite() },
        Case("showTag", { go { open("v:1") } }) { vm.showTag("Arbeit") },
        Case("createVault", { vm.openNewVault() }) { vm.createVault("Haushalt", "shared") },
        Case("openAccess", { go { showVault("h") } }, shared) { vm.openAccess() },
        Case("loadReads", { access() }, shared) { vm.loadReads() },
        Case("share", { access(); vm.openAddMember(); vm.chooseMember(Person("c2"), "write") }, shared) { vm.share() },
        Case("share", { access(); vm.openAddMember(); vm.chooseMember(Group("o1", "g1"), "read") }, {
            shared()
            sharingError = ErrorCode.INVALID
        }) { vm.share() },
        Case("askUnshare", { access() }, shared) { vm.askUnshare(Person("c1")) },
        Case("confirm", { access(); go { askUnshare(Group("o1", "g1")) } }, shared) { vm.confirm() },
        Case("openContacts") { vm.openContacts() },
        Case("addContact", { access(); vm.openAddMember(); vm.openNewContact() }, shared) { vm.addContact("mara") },
        Case("openContact", { access() }, shared) { vm.openContact("c1") },
        Case("verifyContact", { contact() }) { vm.verifyContact(FakeBackend.mara.safetyNumber) },
        Case("checkContact", { contact() }) { vm.checkContact() },
        Case("acceptKeyChange", { contact(); go { checkContact() } }, { check = ContactCheck("key-changed", "1 2") }) {
            vm.acceptKeyChange("1 2")
        },
        Case("acceptResolution", { contact(); go { checkContact() } }, { check = ContactCheck("forked", "", ContactFork(3, LogPosition(5, "ab"))) }) {
            vm.acceptResolution()
        },
        Case("openOrgs", backend = inFamily) { vm.openOrgs() },
        Case("openOrg", { family() }, inFamily) { vm.openOrg("o1") },
        Case("createOrg", { family(); vm.openCreateOrg() }, inFamily) { vm.createOrg("Verein") },
        Case("joinOrg", { family(); vm.openJoinOrg() }, inFamily) { vm.joinOrg(FakeBackend.INVITATION, "Verein") },
        Case("invite", { family() }, inFamily) { vm.invite() },
        Case("copyInvitation", { family(); go { invite() } }, inFamily) { vm.copyInvitation() },
        Case("meetApplicant", { family() }, inFamily) { vm.meetApplicant("a1b2c3d4e5") },
        Case("admit", { family(); go { meetApplicant("a1b2c3d4e5") } }, inFamily) { vm.admit("mara", FakeBackend.mara.safetyNumber) },
        Case("admit", { family(); go { meetApplicant("a1b2c3d4e5") } }, inFamily) { vm.admit("mara", "1") },
        Case("confirm", { family(); vm.askRole("c1", "admin") }, inFamily) { vm.confirm() },
        Case("confirm", { family(); vm.askRemoveMember("c1") }, inFamily) { vm.confirm() },
        Case("confirm", { family(); vm.askApprove(FakeBackend.policyProposal) }, inFamily) { vm.confirm() },
        Case("confirm", { family(); vm.askWithdraw(FakeBackend.policyProposal, true) }, inFamily) { vm.confirm() },
        Case("confirm", { family(); vm.askRelease() }, { inFamily(); org = org.copy(waiting = listOf(WaitingChange(1, "mara"))) }) { vm.confirm() },
        Case("saveGroup", { family(); vm.openGroup("g1") }, inFamily) { vm.saveGroup("Eltern", listOf("c1"), emptyList()) },
        Case("openEmergency", backend = emergency) { vm.openEmergency() },
        Case("openEmergencySetup", { emergency() }) { vm.openEmergencySetup() },
        Case("setupEmergency", { emergency(); go { openEmergencySetup() } }) { vm.setupEmergency(listOf("c1", "c2"), 2, 14) },
        Case("finishEmergency", { emergency() }, emergency) { vm.finishEmergency() },
        Case("confirm", { emergency(); vm.askRevokeEmergency() }, emergency) { vm.confirm() },
        Case("confirm", { emergency(); vm.askRequestEmergency(FakeBackend.emergencyAccess.trusts[0]) }, emergency) { vm.confirm() },
        Case("confirm", { emergency(); vm.askApproveEmergency(FakeBackend.readyRequest) }, emergency) { vm.confirm() },
        Case("saveEditor", { go { newItem() }; vm.edit { it.withType("ssh-key").copy(title = "Bank") } }) { vm.saveEditor() },
        Case("saveBackup") { vm.saveBackup({ 9 }, {}) },
        Case("openHistory", { item() }) { vm.openHistory() },
        Case("compare", { item(); go { openHistory() } }) { vm.compare(0) },
        Case("toggleDiffValue", { item(); go { openHistory() }; go { compare(0) } }) { vm.toggleDiffValue("0") },
        Case("openAlerts") { vm.openAlerts() },
        Case("acknowledge", { alerts() }) { vm.acknowledge("chg") },
        Case("complete", { alerts() }, { extraAlerts = listOf(owed) }) { vm.complete("x") },
        Case("answerBroken", {
            b.ask(BrokenChain("1", "Haushalt", 3u, "ab", "invalid"))
            scope.advanceTimeBy(AppViewModel.BROKEN_ARM_MS + 10)
        }) { vm.answerBroken(true) },
        Case("review", { alerts() }, { alarm = true }) { vm.review("tl") },
        Case("accept", { alerts(); go { review("tl") }; vm.setAcceptChecked(true) }, { alarm = true }) { vm.accept() },
        Case("accept", { alerts(); go { review("tl") }; vm.setAcceptChecked(true) }, {
            alarm = true
            acceptError = ErrorCode.INTEGRITY
        }) { vm.accept() },
        Case("openTransparency") { vm.openTransparency() },
        Case("saveWitnesses", { go { openTransparency() } }) { vm.saveWitnesses("w1+0a1b2c3d+AQ==", "1") },
        Case("confirmGeneration", { go { openTransparency() } }) { vm.confirmGeneration("2") },
        Case("openReport") { vm.openReport() },
        Case("openSettings") { vm.openSettings() },
        Case("saveSettings", { go { openSettings() } }) { vm.saveSettings(15, 60) },
        Case("addAttachment", { item() }) { vm.addAttachment { 7 to "Rechnung.pdf" } },
        Case("saveAttachment", { item(); go { addAttachment { 7 to "Rechnung.pdf" } } }) {
            vm.saveAttachment("a1", { 9 }, {})
        },
        Case("createShareLink", { item(); vm.openShare() }) { vm.createShareLink("", "") },
        Case("createShareLink", { item(); vm.openShare() }) { vm.createShareLink("", "jo@example.net") },
        Case("openAddDevice") { vm.openAddDevice() },
        Case("receivePairing", { go { openAddDevice() } }) { vm.receivePairing("GOOD-CODE") },
        Case("scanned", { go { openAddDevice() }; vm.openScan(true) }) { vm.scanned("SYMBOLON:PAIR:GOOD-CODE") },
        Case("approvePairing", { go { openAddDevice() }; go { receivePairing("GOOD-CODE") } }) { vm.approvePairing() },
        Case("openIdp") { vm.openIdp() },
        Case("startIdp", { go { openIdp() } }) {
            vm.startIdp("o1") {
                assertTrue("no browser over the lock screen", b.lockState.value == LockState.UNLOCKED)
                false
            }
        },
        Case("idpRedirect", { go { openIdp() } }) { vm.idpRedirect("${IdpRedirect.URI}?state=ok&code=c") },
        Case("cancelIdp", { go { openIdp() } }) { vm.cancelIdp() },
        Case("openAgents", backend = { agents = listOf(FakeBackend.proxyRequest) }) { vm.openAgents() },
        Case("resumed", { b.agents = listOf(FakeBackend.proxyRequest) }) { vm.resumed() },
        Case("decideAgent", { scope.advanceTimeBy(AppViewModel.AGENT_ARM_MS + 10) }, {
            agents = listOf(FakeBackend.proxyRequest, FakeBackend.totpRequest)
        }) { vm.decideAgent(true) },
        Case("setPush") { vm.setPush(true) },
        Case("reselectPush") { vm.reselectPush() },
    )

    private fun World.prepare(c: Case) {
        settle()
        vm.unlock()
        settle()
        c.before(this)
    }

    @Test
    fun everyActionLeavesTheLockScreenAndNothingElse() {
        val withoutCall = mutableSetOf<String>()
        for (c in cases) {
            for (moment in Moment.entries) {
                var n = 0
                do {
                    var calls = 0
                    world(c.backend) {
                        prepare(c)
                        lockAt(n, moment)
                        c.act(this)
                        settle()
                        calls = this.calls
                        val what = "${c.name}, $moment $n"
                        if (calls <= n) { // the action has no such call
                            b.lock()
                            settle()
                        }
                        check(what)
                    }
                    n++
                } while (calls >= n)
                if (moment == Moment.AFTER_CALL && n == 1) withoutCall += c.name
            }
        }
        // A new item asks for the vaults only before the overview is there, and a key is only cancelled while it works
        // (KeyViewModelTest); every other action was locked in a call.
        assertEquals(setOf("newItem", "cancelKey"), withoutCall)
    }

    /** The lock screen with a working button and nothing of the vault; the next unlock shows the list alone. */
    private fun World.check(what: String) {
        val s = vm.state.value
        assertEquals(what, Screen.Locked, s.screen)
        assertEquals(what, s.locked(), s)
        assertFalse(what, s.busy)
        for (name in listOf("Mail", "s3cret", "Rechnung", "Tablet", "claude-ci", "Haushalt", "mara", "Eltern", "Familie", "Verein", FakeBackend.BACKUP_CODE, "Laptop",
            "alice", "Werkstatt", "Projekt", "tom", "kim", "robin", "code7", FakeBackend.ANSWER_SECRET, FakeBackend.sheet.codes[0], "Zwischenablage")) {
            assertFalse("$what: ${s.message}", s.message.orEmpty().contains(name))
        }
        assertFalse(what, s.toString().contains("Mail"))
        b.duringCall = {}
        io.after = {}
        b.agents = emptyList()
        vm.unlock()
        settle()
        val open = vm.state.value
        assertEquals(what, Screen.Vault, open.screen)
        assertEquals(what, UiState(screen = Screen.Vault, items = open.items, listed = true, sync = open.sync, overview = open.overview,
            push = open.push, pushApp = open.pushApp), open)
        assertTrue(what, open.overview != null && open.sync != null)
    }

    /** The table above has every action of the view model that waits for the core. */
    @Test
    fun everyActionIsInTheTable() {
        val own = setOf("unlock", "lock", "startPairing", "cancelPairing", "startAccount", "confirmAccount", "startRecovery",
            "finishRecovery", "cancelSetup", "startKeySignIn", "signInWithKey") // tested below
        val files = listOf("Family", "Emergency", "Account", "Request", "Setup", "Key", "Access", "Fork", "Transfer").map { Class.forName("space.symbolon.android.ui.${it}ActionsKt") }
        val actions = (files + AppViewModel::class.java).flatMap { it.declaredMethods.toList() }
            .filter { Modifier.isPublic(it.modifiers) && !it.isSynthetic && it.returnType == Job::class.java }
            .filter { '$' !in it.name } // an internal function
            .map { it.name }.toSet()
        assertTrue(actions.size > 30)
        assertEquals(emptySet<String>(), actions - own - cases.map { it.name }.toSet())
    }

    /** Locked again before the list came up (the screen went off during the prompt): the button is still there. */
    @Test
    fun aLockDuringUnlockAndPairing() {
        for (moment in listOf(Moment.IN_CALL, Moment.AFTER_CALL)) for (n in 0..12) {
            world {
                settle()
                lockAt(n, moment)
                vm.unlock()
                settle()
                b.lock()
                settle()
                check("unlock, $moment $n")
            }
            world(kind = "new") {
                settle()
                lockAt(n, moment)
                vm.startPairing("https://vault.example.org", "alice", "Pixel")
                settle()
                assertEquals(if (b.lockState.value == LockState.LOCKED) Screen.Locked else Screen.Vault,
                    vm.state.value.screen)
                b.lock()
                settle()
                check("startPairing, $moment $n")
            }
        }
    }

    /** The phone gets its account and locks at once: the lock screen, never the setup and never a code of the sheet. */
    @Test
    fun aLockDuringTheSetup() {
        val ways = mapOf<String, World.() -> Unit>(
            "confirmAccount" to {
                go { chooseSetup(SetupStep.Create) }
                go { startAccount("https://symbolon.example", "alice", "Pixel", "", "token") }
            },
            "finishRecovery" to {
                go { chooseSetup(SetupStep.Recover) }
                go { startRecovery("https://symbolon.example", "alice", "Pixel", "") }
            },
            "signInWithKey" to {
                go { chooseSetup(SetupStep.KeyForm) }
                go { startKeySignIn("https://symbolon.example", "alice", "Pixel", "") }
                go { signInWithKey("") }
            },
        )
        for ((name, start) in ways) for (moment in listOf(Moment.IN_CALL, Moment.AFTER_CALL)) for (n in 0..14) {
            world(kind = "new") {
                settle()
                start()
                assertEquals(vm.state.value.locked(), vm.state.value)
                lockAt(n, moment)
                when (name) {
                    "confirmAccount" -> vm.confirmAccount(FakeBackend.sheet.codes[0])
                    "finishRecovery" -> vm.finishRecovery(FakeBackend.sheet.codes[0])
                    else -> vm.signInWithKey(FakeBackend.KEY_PIN)
                }
                settle()
                assertFalse("$name, $moment $n", vm.state.value.screen is SetupStep)
                b.lock()
                settle()
                check("$name, $moment $n")
            }
        }
    }

    /** The deleted account leaves the setup, not a lock screen that nothing opens. */
    @Test
    fun theDeletionEndsInTheSetup() {
        for (moment in listOf(Moment.IN_CALL, Moment.AFTER_CALL)) world {
            unlocked()
            devices()
            vm.askDeleteAccount()
            lockAt(0, moment)
            vm.confirm("alice")
            settle()
            assertEquals(Screen.Setup, vm.state.value.screen)
            assertEquals(AccountTexts.DELETED, vm.state.value.message)
            assertEquals(vm.state.value.locked(), vm.state.value)
            assertFalse(vm.state.value.busy)
        }
    }

    /** What came before the lock and only then reaches the app (a tap, the answer to the camera question). */
    @Test
    fun lateEventsDoNotLeaveTheLockScreen() = world {
        unlocked()
        item()
        vm.copy("v:1", "0.1")
        settle()
        assertTrue(vm.state.value.message!!.startsWith("Kopiert."))
        b.lock()
        settle()
        assertEquals(null, vm.state.value.message) // the lock emptied the clipboard, and the name of an item is gone
        val events = listOf<AppViewModel.() -> Unit>({ openScan(true) }, { scanFailed() }, { openAddDevice() },
            { scanned("SYMBOLON:PAIR:GOOD-CODE") }, { back() }, { editItem() }, { openShare() }, { newItem() },
            { search("m") }, { open("v:1") }, { openAlerts() }, { openAgents() }, { agentsRequested() }, { resumed() }, { focused() },
            { showOtherAgents() },
            { askPurge("v:1") }, { askRevokeLink("l1") }, { setAcceptChecked(true) }, { showVault("v") }, { openNewVault() },
            { openAddMember() }, { chooseMember(Person("c2"), "read") }, { askUnshare(Person("c1")) }, { openNewContact() },
            { openCreateOrg() }, { openJoinOrg() }, { openGroup("g1") }, { askRole("c1", "admin") }, { askRemoveMember("c1") },
            { askApprove(FakeBackend.policyProposal) }, { askWithdraw(FakeBackend.policyProposal, false) }, { askRelease() },
            { askRevokeEmergency() }, { askRequestEmergency(FakeBackend.emergencyAccess.trusts[0]) },
            { askApproveEmergency(FakeBackend.readyRequest) }, { saveBackup({ 9 }, {}) },
            { edit { it.addField("text") } }, { chooseSetup(SetupStep.Create) }, { cancelSetup() }, { openNewRequest() },
            { askAccept(FakeBackend.answer) }, { askDiscard(FakeBackend.answer) }, { askEndRequest(FakeBackend.request) },
            { setRecognised(true) }, { openAddKey() }, { cancelKey() }, { askRefuse(FakeBackend.wish) }, { openGrant(FakeBackend.wish) },
            { openRelease(FakeBackend.waits) }, { openRequestAccess() }, { chooseEnd(End.Days(1)) },
            { openFork(FakeBackend.parted) }, { openResolve() }, { askReupload(FakeBackend.lost) }, { askDeleteAccount() }, { confirm("alice") })
        events.forEachIndexed { i, event ->
            go(event)
            val s = vm.state.value
            assertEquals("event $i", Screen.Locked, s.screen)
            assertEquals("event $i", s.locked(), s)
        }
    }

    /** An action that hangs does not hold up the unlock, and its end does not touch what began since. */
    @Test
    fun aHangingCallDoesNotDisableTheUnlock() = runTest(main, timeout = 60.seconds) {
        val b = FakeBackend().apply { unlock() }
        val io = Held()
        val vm = AppViewModel(b, io, now = { testScheduler.currentTime })
        try {
            repeat(5) {
                advanceTimeBy(10)
                io.run()
            }
            advanceTimeBy(10)
            assertEquals(Screen.Vault, vm.state.value.screen)
            vm.open("v:1")
            advanceTimeBy(10)
            assertTrue(vm.state.value.busy)
            b.lock()
            advanceTimeBy(10)
            assertEquals(Screen.Locked, vm.state.value.screen)
            assertFalse(vm.state.value.busy)
            vm.unlock()
            advanceTimeBy(10)
            assertTrue(vm.state.value.busy)
            io.run() // both calls end: the item of before the lock is not shown
            advanceTimeBy(10)
            assertEquals(Screen.Vault, vm.state.value.screen)
            assertEquals(null, vm.state.value.item)
            assertTrue(vm.state.value.busy) // the unlock still loads the list
        } finally {
            vm.viewModelScope.cancel()
        }
    }

    /** The typed values go with the lock; that they may not be stored is said, not left for the user to find out. */
    @Test
    fun aSaveCutOffByTheLockSaysSo() {
        for (edit in listOf(true, false)) world {
            unlocked()
            if (edit) {
                item()
                vm.editItem()
            } else {
                go { newItem() }
                vm.edit { it.copy(title = "Bank") }
            }
            io.before = { b.lock() } // the save began, its call has not reached the core
            vm.saveEditor()
            settle()
            assertEquals(Screen.Locked, vm.state.value.screen)
            assertEquals(0, b.drafts.size)
            assertEquals("Symbolon wurde beim Speichern gesperrt. Prüfe nach dem Entsperren, ob die Änderung da ist.",
                vm.state.value.message)
        }
    }

    @Test
    fun aChangeOfAnAgentCutOffByTheLockSaysSo() = world(configure = agents) {
        unlocked()
        agent()
        vm.askExpireAgent(30)
        io.before = { b.lock() }
        vm.confirm()
        settle()
        assertEquals("Symbolon wurde beim Speichern gesperrt. Prüfe nach dem Entsperren, ob die Änderung da ist.",
            vm.state.value.message)
    }

    /** How a write ended is known on the lock screen too, in words that name nothing. */
    @Test
    fun theOutcomeOfAWriteOutlivesTheLock() {
        for (after in listOf(Moment.IN_CALL, Moment.AFTER_CALL)) world {
            unlocked()
            item()
            vm.editItem()
            lockAt(0, after)
            vm.saveEditor()
            settle()
            assertEquals(1, b.drafts.size)
            assertEquals(Screen.Locked, vm.state.value.screen)
            assertEquals("Gespeichert.", vm.state.value.message)
        }
        world({ decisionError = ErrorCode.NOT_STORED; extraAlerts = listOf(end) }) {
            unlocked()
            alerts()
            vm.askDecide("x")
            lockAt(0, Moment.IN_CALL)
            vm.confirm()
            settle()
            assertEquals(Screen.Locked, vm.state.value.screen)
            assertEquals(AppViewModel.messageOf(ErrorCode.NOT_STORED), vm.state.value.message)
        }
    }
}
