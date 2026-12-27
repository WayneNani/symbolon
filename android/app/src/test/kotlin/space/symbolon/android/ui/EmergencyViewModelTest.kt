package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
import java.time.ZoneOffset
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
import space.symbolon.android.core.EmergencyRequest
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.ui.FakeBackend.Companion.emergencyAccess
import space.symbolon.android.ui.FakeBackend.Companion.readyRequest

/** Emergency access (spec/12): only what the screen shows is asked, approved or ended, and only after a question. */
@OptIn(ExperimentalCoroutinesApi::class)
class EmergencyViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private val b = FakeBackend(withTotp = false).apply { emergency = emergencyAccess }
    private val vm by lazy { AppViewModel(b, dispatcher, now = { 0 }) }
    private val state get() = vm.state.value
    private val shown get() = state.sharing.emergency!!
    private val tom = emergencyAccess.trusts[0]

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            b.unlock()
            go { dismissMessage() }
            body()
        } finally {
            vm.viewModelScope.cancel()
        }
    }

    private fun TestScope.go(f: AppViewModel.() -> Unit) {
        vm.f()
        advanceUntilIdle()
    }

    private fun called(prefix: String) = b.calls.any { it.startsWith(prefix) }

    @Test
    fun setsUpOnceAndGoesBack() = test {
        b.emergency = emergencyAccess.copy(setup = null)
        go { openEmergency() }
        assertEquals(EmergencyScreen.Overview, state.screen)
        go { setupEmergency(listOf("c1", "c2"), 2, 14) } // not on its screen
        assertFalse(called("emergency-setup"))
        go { openEmergencySetup() }
        assertEquals(EmergencyScreen.Setup, state.screen)
        go { back() }
        assertEquals(EmergencyScreen.Overview, state.screen)
        go { openEmergencySetup() }
        b.emergencyError = ErrorCode.UNAVAILABLE
        go { setupEmergency(listOf("c1", "c2"), 2, 14) }
        assertEquals(EmergencyScreen.Setup, state.screen) // nothing happened: the choices stay
        b.emergencyError = null
        go { setupEmergency(listOf("c1", "c2"), 2, 14) }
        assertEquals("emergency-setup c1,c2 2 14", b.calls.last())
        assertEquals(EmergencyScreen.Overview, state.screen)
        assertEquals(EmergencyTexts.FINISHED, state.message)
        go { openEmergencySetup() } // there is one
        assertEquals(EmergencyScreen.Overview, state.screen)
        go { back() }
        assertEquals(Screen.Vault, state.screen)
        assertNull(state.sharing.emergency)
    }

    /** A setup that broke off is there without its shares: the overview offers to finish it (EA-7). */
    @Test
    fun finishesASetupThatBrokeOff() = test {
        b.emergency = emergencyAccess.copy(setup = null)
        go { openEmergency() }
        go { openEmergencySetup() }
        b.emergencyError = ErrorCode.UNAVAILABLE
        b.emergency = emergencyAccess
        go { setupEmergency(listOf("c1", "c3"), 2, 14) }
        assertEquals(EmergencyScreen.Overview, state.screen)
        assertEquals(AppViewModel.messageOf(ErrorCode.UNAVAILABLE), state.message)
        assertFalse(shown.setup!!.ready)
        b.emergencyError = null
        go { finishEmergency() }
        assertTrue(shown.setup!!.ready)
        assertEquals(EmergencyTexts.FINISHED, state.message)
    }

    @Test
    fun revokesAndAsksOnlyAfterTheQuestion() = test {
        go { askRevokeEmergency() } // not on its screen
        assertNull(state.confirm)
        go { openEmergency() }
        go { askRequestEmergency(emergencyAccess.trusts[1]) } // terms unknown
        go { askRequestEmergency(tom.copy(threshold = 1)) } // not the one shown
        assertNull(state.confirm)
        go { askRequestEmergency(tom) }
        assertFalse(called("emergency-request"))
        go { confirm() }
        assertEquals("emergency-request c2", b.calls.last())
        assertEquals(EmergencyTexts.REQUESTED, state.message)
        go { askRequestEmergency(tom) } // one is open
        assertNull(state.confirm)
        go { askRevokeEmergency() }
        // The server refuses, but the access is gone all the same: the screen shows what is there now.
        b.emergencyError = ErrorCode.UNAVAILABLE
        b.emergency = b.emergency.copy(setup = null)
        go { confirm() }
        assertTrue(called("emergency-revoke"))
        assertNull(shown.setup)
        assertEquals(AppViewModel.messageOf(ErrorCode.UNAVAILABLE), state.message)
    }

    @Test
    fun approvesOnlyTheReadyRequestShown() = test {
        go { openEmergency() }
        for (r in listOf(emergencyAccess.requests[0], readyRequest.copy(state = "waiting"), readyRequest.copy(requester = "kim"))) {
            go { askApproveEmergency(r) }
            assertNull(state.confirm)
        }
        go { askApproveEmergency(readyRequest) }
        assertEquals("Ich habe versucht, tom zu erreichen", state.confirm!!.check)
        go { confirm() }
        assertTrue(called("emergency-approve r2"))
        assertEquals(EmergencyTexts.APPROVED, state.message)
        assertEquals("released", shown.requests[1].state)
    }

    /** Another request under the id, found by a sync since the question, is not approved (EA-17). */
    @Test
    fun aSwappedRequestIsNotApproved() = test {
        go { openEmergency() }
        go { askApproveEmergency(readyRequest) }
        val other = readyRequest.copy(hash = "h3", requester = "kim")
        b.emergency = emergencyAccess.copy(requests = listOf(other))
        go { confirm() }
        assertEquals(EmergencyTexts.CHANGED, state.message)
        assertEquals(listOf(other), shown.requests)
    }

    /** The overview was left while it loaded: it does not come back. */
    @Test
    fun aLateOverviewStaysAway() = test {
        go { openEmergency() }
        b.duringCall = {
            b.duringCall = {}
            vm.back()
        }
        go { openEmergency() }
        assertEquals(Screen.Vault, state.screen)
    }

    @Test
    fun everyStateHasItsText() {
        fun text(state: String, shares: Int = 0, needed: Int = 0) =
            EmergencyTexts.status(readyRequest.copy(state = state, shares = shares, needed = needed), ZoneOffset.UTC)
        assertEquals(listOf("Freigeben kannst du ab 15.11.2026 10:00"), text("waiting"))
        assertEquals(listOf("1 von 2 Anteilen da"), text("mine", 1, 2))
        assertTrue(text("mine", 2, 2)[1].contains("Desktop-App"))
        val states = listOf("own", "mine", "waiting", "ready", "released", "unchecked", "invalid")
        assertEquals(states.size, states.map { text(it) }.toSet().size)
        assertEquals(text("invalid"), text("new-state"))
        assertEquals("Deine Anfrage für das Konto von tom", EmergencyTexts.request(readyRequest.copy(state = "mine")))
        assertEquals("ida möchte an dein Konto", EmergencyTexts.request(EmergencyRequest("r", "h", "own", "me", "alice", "ida")))
        assertEquals("2 von 2 müssen zustimmen · 14 Tage Wartezeit", EmergencyTexts.terms(emergencyAccess.setup!!))
        val approve = EmergencyTexts.question(EmergencyConfirm.Approve(readyRequest), ZoneOffset.UTC).second
        assertTrue("am 01.11.2026 10:00 zuerst gesehen" in approve && "Sprich vorher mit tom" in approve)
        assertTrue("7 Tage lang widersprechen" in EmergencyTexts.question(EmergencyConfirm.Request(tom)).second)
    }
}
