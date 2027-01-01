package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import space.symbolon.android.core.Alert
import space.symbolon.android.core.Approval
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.ForkFact
import space.symbolon.android.core.LogChange
import space.symbolon.android.core.ReuploadFailure
import space.symbolon.android.core.Reuploaded
import space.symbolon.android.core.WaitingChange
import space.symbolon.android.ui.FakeBackend.Companion.lost
import space.symbolon.android.ui.FakeBackend.Companion.parted
import space.symbolon.android.ui.FakeBackend.Companion.partedVault

/** Two versions of the account or a vault, and an older backup (spec/03 FR-4…FR-8, spec/28 W-B): nothing is decided unseen. */
@OptIn(ExperimentalCoroutinesApi::class)
class ForkViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private val b = FakeBackend(withTotp = false).apply { extraAlerts = listOf(parted, partedVault, lost) }
    private val vm by lazy { AppViewModel(b, dispatcher, now = { 0 }) }
    private val state get() = vm.state.value

    /** The decisions the core got. */
    private val decisions get() = b.calls.filter { c -> listOf("accept-", "resolve-", "propose-", "reupload").any { c.startsWith(it) } }

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            b.unlock()
            go { openAlerts() }
            body()
        } finally {
            vm.viewModelScope.cancel()
        }
    }

    private fun TestScope.go(f: AppViewModel.() -> Unit) {
        vm.f()
        advanceUntilIdle()
    }

    private fun open(a: Alert) = state.alerts.any { it.id == a.id }

    @Test
    fun cleansUpTheAccount() = test {
        go { openFork(parted) }
        val page = ForkScreen.Account(b.account)
        assertEquals(page, state.screen)
        go { acceptFork() } // nobody resolved it yet
        go { openResolve() }
        go { back() }
        assertEquals(page, state.screen)
        go { openResolve() }
        b.requestAnswerError = ErrorCode.INVALID
        go { resolveAccount(" code7 ", setOf("d2", "other")) }
        assertEquals(ForkScreen.Resolve(page), state.screen)
        assertEquals(ForkTexts.WRONG_CODE, state.sharing.problem)
        assertNull("the code stays out of the state", state.message)
        b.requestAnswerError = null
        go { resolveAccount("code7", setOf("d2")) }
        assertEquals(List(2) { "resolve-fork code7 [d2]" }, decisions)
        assertEquals(ForkTexts.RESOLVED, state.message)
        assertEquals(Screen.Alerts, state.screen)
        assertFalse(open(parted))
    }

    @Test
    fun followsWhatSomebodyResolved() = test {
        b.account = b.account.copy(resolved = true, resolvable = false)
        b.log = b.log.copy(resolved = true)
        go { openFork(parted) }
        go { openResolve() }
        assertTrue(state.screen is ForkScreen.Account)
        go { acceptFork() }
        go { openFork(partedVault) }
        go { resolveLog() } // it is resolved already
        go { acceptFork() }
        assertEquals(listOf("accept-fork", "accept-log fork:vault:h"), decisions)
        assertEquals(ForkTexts.ACCEPTED, state.message)
        assertEquals(listOf(lost), b.extraAlerts)
    }

    @Test
    fun aDeviceThatMayNotDecidesNothing() = test {
        b.account = b.account.copy(resolvable = false)
        b.log = b.log.copy(resolvable = false)
        for (a in listOf(parted, partedVault)) {
            go { openFork(a) }
            go { acceptFork() }
            go { openResolve() }
            go { resolveLog() }
            assertFalse(state.screen is ForkScreen.Resolve)
            go { back() }
            assertEquals(Screen.Alerts, state.screen)
        }
        assertTrue(decisions.isEmpty())
    }

    /** The core refuses what it did not compare last; any other failure leaves the page for another try. */
    @Test
    fun somethingElseByNow() = test {
        go { openFork(partedVault) }
        b.requestAnswerError = ErrorCode.UNAVAILABLE
        b.extraAlerts = b.extraAlerts - lost
        go { resolveLog() }
        assertTrue(state.screen is ForkScreen.Log)
        assertFalse(open(lost))
        for (code in listOf(ErrorCode.CHANGED, ErrorCode.NOT_FOUND)) {
            b.requestAnswerError = code
            go { resolveLog() }
            assertEquals(Screen.Alerts, state.screen)
            assertEquals(ForkTexts.CHANGED, state.message)
            go { openFork(partedVault) }
        }
    }

    /** Two taps: the core compares once, so that it has compared last what is on screen. */
    @Test
    fun comparesOnceForThePage() = test {
        val first = b.log
        b.afterCompare = { b.log = first.copy(served = null) }
        vm.openFork(partedVault)
        go { openFork(partedVault) }
        assertEquals(ForkScreen.Log(partedVault, first), state.screen)
        b.afterCompare = {}
        b.log = first
        go { resolveLog() }
        assertEquals(ForkTexts.LOG_RESOLVED, state.message)
    }

    @Test
    fun nothingToCompare() = test {
        b.compareError = ErrorCode.NO_COPY
        go { openFork(parted) }
        assertEquals(AppViewModel.messageOf(ErrorCode.NO_COPY), state.message)
        b.compareError = ErrorCode.NOT_FOUND
        b.extraAlerts = emptyList()
        go { openFork(parted) }
        assertEquals(ForkTexts.GONE, state.message)
        assertEquals(Screen.Alerts, state.screen)
        assertFalse(open(parted))
        go { askReupload(lost) } // the tap on the card from before
        assertNull(state.confirm)
    }

    @Test
    fun anOrgMayNeedMoreApprovals() = test {
        b.approval = Approval(false, 1, 2)
        go { openFork(partedVault) }
        go { resolveLog() }
        assertEquals("Vorgeschlagen: 1 von 2 haben zugestimmt. Danach vergleichst du hier noch einmal.", state.message)
        assertTrue(open(partedVault))
    }

    @Test
    fun uploadsAfterTheYes() = test {
        go { askReupload(lost) }
        assertTrue(decisions.isEmpty())
        b.requestAnswerError = ErrorCode.UNAVAILABLE
        go { confirm() }
        assertEquals(Screen.Alerts, state.screen)
        b.requestAnswerError = null
        go { askReupload(lost) }
        go { confirm() }
        assertEquals(ForkScreen.Uploaded(b.reuploaded), state.screen)
        assertFalse(open(lost))
    }

    @Test
    fun aLockDropsThePages() = test {
        for (f in listOf<AppViewModel.() -> Unit>({}, { openResolve() })) {
            go { openAlerts() }
            go { openFork(parted) }
            go(f)
            assertFalse(state.toString(), state.toString().contains("Laptop"))
            b.lock()
            advanceUntilIdle()
            assertEquals(state.locked(), state)
            go { resolveAccount("code7", setOf("d1")) }
            go { acceptFork() }
            assertTrue(decisions.isEmpty())
            go { unlock() }
        }
    }

    private val facts = listOf(ForkFact("role", "robin", ""), ForkFact("role", "kim", "admin"), ForkFact("group", "ida, tom", "Eltern"),
        ForkFact("group", "", "Kinder"), ForkFact("manager", "ida", "Eltern"), ForkFact("manager", "", "Kinder"), ForkFact("emergency", "tom", ""), ForkFact("threshold", "", "2"), ForkFact("policy", "false", "export"))

    /** A group and a role without a name mean something else in what is taken over than in what is lost. */
    @Test
    fun factsHaveTheirOwnWords() {
        assertEquals(listOf("robin bekommt keinen Zugriff", "kim behält nur: Admin", "In der Gruppe „Eltern“ bleiben nur: ida, tom",
            "In der Gruppe „Kinder“ bleibt niemand", "Die Gruppe „Eltern“ verwalten nur noch: ida", "Die Gruppe „Kinder“ verwalten nur noch die Admins", "Der Notfallzugriff von tom ist beendet", "2 Zustimmungen sind nötig",
            "Die Regel „Export erlaubt“ wird strenger: nein"), facts.map { ForkTexts.carried(it, org = true) })
        assertEquals("robin hat weniger Rechte", ForkTexts.lost(facts[0], org = false))
        assertEquals("kim behält nur: Verwalten", ForkTexts.lost(facts[1], org = false))
        assertEquals("tom ist nicht mehr in der Gruppe „Eltern“", ForkTexts.lost(ForkFact("group", "tom", "Eltern"), org = true))
        assertEquals("tom verwaltet die Gruppe „Eltern“ nicht mehr", ForkTexts.lost(ForkFact("manager", "tom", "Eltern"), org = true))
        assertEquals("Die Regel „Export erlaubt“ ist strenger", ForkTexts.lost(ForkFact("policy", "", "export"), org = true))
        assertEquals("Auf dem Server mit zu wenigen Zustimmungen: Regeln geändert · unterschrieben von kim",
            ForkTexts.lost(ForkFact("underquorum", "kim", "set-policy"), org = true))
        assertEquals("Änderung vom Typ later · unterschrieben von dir", ForkTexts.entry(LogChange("later", "", "dir", "")))
    }

    /** After a resolution the restrictions stand on the server, also for another admin, who could resolve it too. */
    @Test
    fun aResolutionKeepsTheRestrictions() {
        fun sides(resolved: Boolean, resolvable: Boolean, threshold: Long = 1) =
            ForkTexts.sides(b.log.copy(resolved = resolved, resolvable = resolvable, threshold = threshold)).drop(2).toMap()
        val ida = listOf("ida hat Zugriff")
        val robin = listOf("robin hat weniger Rechte")
        for (may in listOf(true, false)) for (n in 1L..2L) {
            assertEquals(mapOf(ForkTexts.KEPT to robin, ForkTexts.LOST to ida), sides(true, may, n))
        }
        assertEquals(mapOf(ForkTexts.CARRIED to listOf("robin bekommt keinen Zugriff"), ForkTexts.LOST to ida), sides(false, true))
        assertEquals("a proposal takes over nothing", setOf(ForkTexts.REPEAT, ForkTexts.LOST), sides(false, true, 2).keys)
        assertEquals(mapOf(ForkTexts.LOST to robin + ida), sides(false, false))
    }

    @Test
    fun warnsOfWhatCountsAgain() {
        val w = ForkTexts.warnings(b.log.copy(forged = b.log.forged + b.log.own, readmitted = b.log.readmitted + WaitingChange(40, "ida"), incomplete = true))
        assertTrue(w[0], w[0].startsWith("Vorsicht: 2 Änderungen") && w[0].endsWith("Sie gelten dann."))
        assertEquals(listOf("3 Änderungen von robin an Einträgen gelten dann wieder.", "1 Änderung von ida an Einträgen gilt dann wieder.",
            ForkTexts.INCOMPLETE), w.drop(1))
        assertTrue(ForkTexts.warnings(b.log.copy(forged = emptyList(), readmitted = emptyList())).isEmpty())
        assertEquals("", ForkTexts.suspect(0))
    }

    @Test
    fun saysWhetherTheDeviceSyncsAgain() {
        val r = Reuploaded(1, listOf(ReuploadFailure("", "write-lost")), "withheld")
        assertEquals("1 Änderung ist wieder auf dem Server.", ForkTexts.uploaded(r.uploaded))
        assertEquals("Dein Konto: ${AppViewModel.messageOf("write-lost")}", ForkTexts.failed(r.failed[0]))
        assertEquals(AppViewModel.messageOf(ErrorCode.WITHHELD), ForkTexts.after(r.problem))
    }
}
