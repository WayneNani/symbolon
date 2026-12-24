package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import kotlin.time.Duration.Companion.seconds
import space.symbolon.android.core.Alert
import space.symbolon.android.core.BrokenChain
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.WaitingVault

/**
 * Vaults that wait for the acceptance of their owner (spec/05 SH-11), a missing client state (spec/07 CS-23), and the
 * decisions about sign-ins and emergency requests (spec/05 RV-8, spec/12 EA-21).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ConsentViewModelTest {
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private val models = mutableListOf<AppViewModel>()

    private fun TestScope.locked(b: FakeBackend): AppViewModel {
        val vm = AppViewModel(b, dispatcher, now = { testScheduler.currentTime }).also { models += it }
        advanceUntilIdle()
        return vm
    }

    private fun TestScope.unlocked(b: FakeBackend): AppViewModel {
        val vm = locked(b)
        vm.unlock()
        advanceUntilIdle()
        return vm
    }

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            body()
        } finally {
            models.forEach { it.viewModelScope.cancel() }
        }
    }

    private val stranger = FakeBackend.strangersVault

    @Test
    fun acceptsAnOwnerWithANameAfterTheSafetyNumber() = test {
        val b = FakeBackend(withTotp = false).apply { waiting = listOf(stranger, stranger.copy(id = "aaaaaaaa02")) }
        val vm = unlocked(b)
        assertEquals("Wartende Tresore (2)", Texts.waitingMenu(vm.state.value.overview))
        vm.openWaiting()
        advanceUntilIdle()
        assertEquals(Screen.Waiting, vm.state.value.screen)
        vm.acceptOwner("mara") // nothing without the screen that shows the number
        vm.askAcceptOwner("unlisted")
        advanceUntilIdle()
        assertEquals(Screen.Waiting, vm.state.value.screen)
        vm.askAcceptOwner(stranger.id)
        assertEquals(Screen.AcceptOwner(stranger.id), vm.state.value.screen)
        vm.acceptOwner("zwei Wörter")
        advanceUntilIdle()
        assertEquals(Texts.OWNER_NAME_INVALID, vm.state.value.acceptProblem)
        assertEquals(2, vm.state.value.waiting.size)
        vm.acceptOwner(" mara ")
        advanceUntilIdle()
        assertTrue("accept ${stranger.id} mara" in b.calls)
        assertEquals(Screen.Waiting, vm.state.value.screen)
        assertTrue(vm.state.value.waiting.isEmpty())
        assertEquals(0, vm.state.value.overview!!.waiting)
    }

    /** The server shows another key than the one on screen: nothing is accepted, the new number shows. */
    @Test
    fun aChangedKeyIsShownAnew() = test {
        val b = FakeBackend(withTotp = false).apply {
            waiting = listOf(stranger)
            ownerError = ErrorCode.INTEGRITY
            servedKey = "99999 00000"
        }
        val vm = unlocked(b)
        vm.openWaiting()
        advanceUntilIdle()
        vm.askAcceptOwner(stranger.id)
        vm.acceptOwner("mara")
        advanceUntilIdle()
        assertEquals(Screen.AcceptOwner(stranger.id), vm.state.value.screen)
        assertEquals(Texts.OWNER_CHANGED, vm.state.value.acceptProblem)
        assertEquals("99999 00000", vm.state.value.waiting.single().safetyNumber)
        vm.back()
        assertEquals(Screen.Waiting, vm.state.value.screen)
        assertNull(vm.state.value.acceptProblem)
        vm.back()
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertTrue(vm.state.value.waiting.isEmpty())
    }

    @Test
    fun loadsFurtherPages() = test {
        val all = (1..5).map { stranger.copy(id = "id$it", ownerId = "owner$it") }
        val vm = unlocked(FakeBackend(withTotp = false).apply { waiting = all })
        vm.openWaiting()
        advanceUntilIdle()
        assertEquals(2, vm.state.value.waiting.size)
        repeat(3) {
            vm.moreWaiting()
            advanceUntilIdle()
        }
        assertEquals(all, vm.state.value.waiting)
        assertEquals("", vm.state.value.waitingNext)
    }

    /** A vault from before the question is marked; giving it up asks first, a vault that only waits has no such step. */
    @Test
    fun marksAndGivesUpAVaultInUse() = test {
        val used = stranger.copy(id = "used", inUse = true, name = "Haushalt")
        val b = FakeBackend(withTotp = false).apply { waiting = listOf(used, stranger) }
        val vm = unlocked(b)
        assertEquals("Besitzer nie angenommen: „Haushalt“", Texts.notAccepted(vm.state.value.overview))
        vm.openWaiting()
        advanceUntilIdle()
        vm.askDeclineVault(stranger.id)
        assertNull(vm.state.value.confirm)
        vm.askDeclineVault("used")
        assertEquals(Confirm.DeclineVault("used", "Haushalt"), vm.state.value.confirm)
        assertFalse(b.calls.any { it.startsWith("decline-vault") })
        vm.confirm()
        advanceUntilIdle()
        assertTrue("decline-vault used" in b.calls)
        assertNull(Texts.notAccepted(vm.state.value.overview))
    }

    /** Without its state the device starts anew only after the question; the code then confirms it. */
    @Test
    fun startsANewStateAfterAQuestion() = test {
        val b = FakeBackend(withTotp = false)
        val vm = locked(b)
        vm.askNewState()
        assertNull(vm.state.value.confirm)
        b.unlockError = ErrorCode.STATE_MISSING
        vm.unlock()
        advanceUntilIdle()
        assertEquals(Screen.Locked, vm.state.value.screen)
        assertTrue(vm.state.value.stateMissing)
        vm.askNewState()
        vm.dismissConfirm()
        advanceUntilIdle()
        assertFalse("new-state" in b.calls)
        vm.askNewState()
        vm.confirm()
        advanceUntilIdle()
        assertTrue(vm.state.value.newState)
        assertFalse(vm.state.value.stateMissing)
        vm.unlock()
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertEquals("unconfirmed", vm.state.value.sync!!.device)
        vm.confirmDevice()
        advanceUntilIdle()
        assertEquals("Dieses Gerät ist bestätigt.", vm.state.value.message)
        assertNull(vm.state.value.confirmCode)
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertEquals("confirmed", vm.state.value.sync!!.device)
    }

    @Test
    fun aFailedConfirmationSaysWhy() = test {
        val b = FakeBackend(withTotp = false).apply {
            confirmed = false
            confirmError = ErrorCode.CANCELLED
        }
        val vm = unlocked(b)
        vm.confirmDevice()
        advanceUntilIdle()
        assertEquals("Abgebrochen.", vm.state.value.message)
        assertEquals("unconfirmed", vm.state.value.sync!!.device)
        assertEquals(Screen.Vault, vm.state.value.screen)
    }

    private fun alert(kind: String, decision: String, name: String = "abcd0102", detail: String = "") =
        Alert("x", kind, "warning", name, "", detail, emptyList(), "", "", decision)

    /** Ending a sign-in and a veto ask first; a failed veto shows the alerts anew. */
    @Test
    fun decisionsAskFirst() = test {
        val end = alert("registration-unknown", "end", detail = "device")
        val veto = alert("emergency-request", "veto", "Bob").copy(id = "y")
        val b = FakeBackend(withTotp = false).apply { extraAlerts = listOf(end, veto) }
        val vm = unlocked(b)
        vm.openAlerts()
        advanceUntilIdle()
        vm.askDecide("stale")
        assertNull(vm.state.value.confirm)
        vm.askDecide("x")
        assertEquals(Confirm.Decide(end), vm.state.value.confirm)
        assertTrue(b.calls.none { it.startsWith("resolve") })
        vm.confirm()
        advanceUntilIdle()
        assertTrue("resolve x end" in b.calls)
        assertEquals("Anmeldung beendet.", vm.state.value.message)
        b.decisionError = ErrorCode.UNAVAILABLE
        vm.askDecide("y")
        vm.confirm()
        advanceUntilIdle()
        assertEquals(AppViewModel.messageOf(ErrorCode.UNAVAILABLE), vm.state.value.message)
        assertTrue(vm.state.value.alerts.any { it.id == "y" })
        b.decisionError = null
        vm.askDecide("y")
        vm.confirm()
        advanceUntilIdle()
        assertTrue("resolve y veto" in b.calls)
        assertFalse(vm.state.value.alerts.any { it.id == "y" })
    }

    /** The question of a running operation: over any screen, the yes only after a moment, gone with a lock (HD-12). */
    @Test
    fun brokenChainIsAskedInTheRunningOperation() = test {
        val q = BrokenChain("3", "Ops", 12, "bb0c", "malformed")
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        b.ask(q)
        runCurrent()
        assertEquals(q, vm.state.value.broken)
        vm.answerBroken(true)
        runCurrent()
        assertEquals(q, vm.state.value.broken) // not armed yet
        advanceTimeBy(AppViewModel.BROKEN_ARM_MS + 1)
        vm.answerBroken(true)
        advanceUntilIdle()
        assertNull(vm.state.value.broken)
        assertTrue("answer 3 true" in b.calls)

        b.ask(q.copy(id = "4"))
        runCurrent()
        assertFalse(vm.state.value.brokenArmed)
        vm.answerBroken(false)
        advanceUntilIdle()
        assertTrue("answer 4 false" in b.calls)

        b.ask(q.copy(id = "5"))
        runCurrent()
        vm.lock()
        advanceUntilIdle()
        assertNull(vm.state.value.broken)
        vm.answerBroken(true)
        advanceUntilIdle()
        assertTrue(b.calls.none { it.startsWith("answer 5") })
    }

    /** The key that a damaged vault still owes: no question of the app's own, the core asks. */
    @Test
    fun owedKeyIsChanged() = test {
        val owed = alert("broken-chain", "complete", detail = "invalid")
        val b = FakeBackend(withTotp = false).apply { extraAlerts = listOf(owed) }
        val vm = unlocked(b)
        vm.openAlerts()
        advanceUntilIdle()
        vm.complete("stale")
        b.decisionError = ErrorCode.BROKEN_HEADS
        vm.complete("x")
        advanceUntilIdle()
        assertEquals(AppViewModel.messageOf(ErrorCode.BROKEN_HEADS), vm.state.value.message)
        assertTrue(vm.state.value.alerts.any { it.id == "x" })
        b.decisionError = null
        vm.complete("x")
        advanceUntilIdle()
        assertEquals("Der Schlüssel ist erneuert.", vm.state.value.message)
        assertFalse(vm.state.value.alerts.any { it.id == "x" })
    }

    @Test
    fun everyNewKindHasATitleAndAText() {
        val kinds = listOf("registration-recent", "registration-unknown", "registration-removed", "registration-changed",
            "registration-truncated", "registration-check-failed", "emergency-request", "emergency-used",
            "emergency-trustee", "emergency-more", "emergency-unverified", "emergency-truncated-own",
            "emergency-truncated", "emergency-check-failed")
        for (k in kinds) {
            val a = alert(k, "", detail = "2")
            assertFalse(k, Texts.alertTitle(a).startsWith("Meldung „"))
            assertTrue(k, Texts.alertBody(a) { "Fehler." }.isNotEmpty())
        }
        assertEquals("Unbekannte Anmeldung beim Server: Passkey-Anmeldung abcd0102…",
            Texts.alertTitle(alert("registration-unknown", "end", detail = "credential")))
        assertEquals(2, Texts.alertBody(alert("emergency-request", "", detail = "unverified")) { it }.size)
        assertEquals(1, Texts.alertBody(alert("emergency-request", "veto")) { it }.size)
        assertEquals("1 weitere Notfallanfrage gegen dein Konto",
            Texts.alertTitle(alert("emergency-more", "", "own", "1")))
    }

    @Test
    fun waitingVaultsSayWhoAndWhatToDo() {
        assertEquals("Von einem unbekannten Konto (b81e6f02…)", Texts.waitingTitle(stranger))
        assertEquals("Von Mara", Texts.waitingTitle(stranger.copy(ownerName = "Mara")))
        assertEquals("„Haushalt“ von Mara",
            Texts.waitingTitle(stranger.copy(ownerName = "Mara", inUse = true, name = "Haushalt")))
        val org = WaitingVault("aaaaaaaa03", "org", "cccccccc01", "", "", "", false, "", "")
        assertTrue(Texts.waitingBody(org) { it }.single().startsWith("Das behauptet nur der Server."))
        val bad = org.copy(kind = "problem", problem = "withheld")
        assertEquals("Tresor aaaaaaaa… lässt sich nicht prüfen", Texts.waitingTitle(bad))
        assertEquals(listOf("Der Server hält Daten zurück."),
            Texts.waitingBody(bad) { AppViewModel.messageOf(it) })
    }
}
