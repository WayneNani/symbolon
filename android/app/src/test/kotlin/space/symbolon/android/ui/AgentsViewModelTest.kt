package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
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
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.ui.AppViewModel.Companion.AGENT_ARM_MS
import space.symbolon.android.ui.AppViewModel.Companion.AGENT_POLL_MS
import space.symbolon.android.ui.FakeBackend.Companion.agentInfo
import space.symbolon.android.ui.FakeBackend.Companion.proxyRequest
import space.symbolon.android.ui.FakeBackend.Companion.sshRequest
import space.symbolon.android.ui.FakeBackend.Companion.totpRequest

/**
 * The approval of agent requests (spec/23 §5, AG-10, OI-243): one request at a time, keyed by its hash, approval armed
 * only a moment after a request appeared (again after a swap), deny and back explicit, back decides nothing, a lock
 * drops everything. The approval screen checks the requests every few seconds, so these tests step the virtual clock
 * (runCurrent, advanceTimeBy) instead of running it until idle.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AgentsViewModelTest {
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private val models = mutableListOf<AppViewModel>()
    private var shown = 0

    private fun TestScope.unlocked(b: FakeBackend): AppViewModel {
        val vm = AppViewModel(b, dispatcher, now = { testScheduler.currentTime }, onAgentShown = { shown++ })
            .also { models += it }
        runCurrent()
        vm.unlock()
        runCurrent()
        return vm
    }

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            body()
        } finally {
            models.forEach { it.viewModelScope.cancel() }
        }
    }

    private fun TestScope.arm() {
        advanceTimeBy(AGENT_ARM_MS)
        runCurrent()
    }

    private fun decisions(b: FakeBackend) = b.calls.filter { it.startsWith("agent ") }

    @Test
    fun unlockShowsTheOldestRequestAndApprovalNeedsTheArming() = test {
        val b = FakeBackend(withTotp = false).apply { agents = listOf(proxyRequest, totpRequest) }
        val vm = unlocked(b)
        val s = vm.state.value
        assertEquals(Screen.Agents, s.screen)
        assertEquals("h1", s.agentShown?.hash)
        assertEquals("K7F3-QX9M", s.agentShown?.confirm)
        assertEquals(2, s.agents.size)
        assertFalse(s.agentArmed)
        assertEquals(1, shown)
        // A tap on "Freigeben" before it is armed approves nothing.
        vm.decideAgent(true)
        runCurrent()
        assertEquals(emptyList<String>(), decisions(b))
        arm()
        assertTrue(vm.state.value.agentArmed)
        vm.decideAgent(true)
        runCurrent()
        assertEquals(listOf("agent approve a1 h1"), decisions(b))
        assertEquals("Freigegeben für claude-ci.", vm.state.value.message)
        // The next request is a new screen: armed anew. Deny needs no arming.
        assertEquals("h2", vm.state.value.agentShown?.hash)
        assertFalse(vm.state.value.agentArmed)
        assertEquals(2, shown)
        vm.decideAgent(false)
        runCurrent()
        assertEquals(listOf("agent approve a1 h1", "agent deny a2 h2"), decisions(b))
        assertEquals("Abgelehnt.", vm.state.value.message)
        assertNull(vm.state.value.agentShown)
        assertEquals(Screen.Agents, vm.state.value.screen)
        assertTrue(vm.state.value.agents.isEmpty())
        // Nothing shown: nothing to decide.
        vm.decideAgent(false)
        runCurrent()
        assertEquals(2, decisions(b).size)
    }

    @Test
    fun backDecidesNothingAndStopsChecking() = test {
        val b = FakeBackend(withTotp = false).apply { agents = listOf(sshRequest) }
        val vm = unlocked(b)
        assertEquals("h3", vm.state.value.agentShown?.hash)
        vm.back()
        runCurrent()
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertNull(vm.state.value.agentShown)
        assertEquals(emptyList<String>(), decisions(b))
        val listings = b.agentListings
        advanceTimeBy(3 * AGENT_POLL_MS)
        runCurrent()
        assertEquals(listings, b.agentListings)
        // A decision that arrives after back does nothing either.
        vm.decideAgent(false)
        runCurrent()
        assertEquals(emptyList<String>(), decisions(b))
        // The request is still open: it shows again when the app comes to the front.
        vm.resumed()
        runCurrent()
        assertEquals(Screen.Agents, vm.state.value.screen)
        assertEquals("h3", vm.state.value.agentShown?.hash)
    }

    @Test
    fun aChangedRequestIsShownAnewAndArmedAnew() = test {
        val swapped = totpRequest.copy(id = "a1", hash = "h9", confirm = "NEW0-C0DE")
        val b = FakeBackend(withTotp = false).apply {
            agents = listOf(proxyRequest)
            agentSwap = swapped
        }
        val vm = unlocked(b)
        arm()
        vm.decideAgent(true)
        runCurrent()
        assertEquals(listOf("agent approve a1 h1"), decisions(b))
        assertEquals(Texts.AGENT_CHANGED, vm.state.value.message)
        assertEquals(swapped, vm.state.value.agentShown)
        assertFalse(vm.state.value.agentArmed)
        vm.decideAgent(true)
        runCurrent()
        assertEquals(1, decisions(b).size)
        arm()
        vm.decideAgent(true)
        runCurrent()
        assertEquals(listOf("agent approve a1 h1", "agent approve a1 h9"), decisions(b))
    }

    @Test
    fun theCheckEveryFewSecondsKeysTheScreenByHash() = test {
        val b = FakeBackend(withTotp = false).apply { agents = listOf(proxyRequest) }
        val vm = unlocked(b)
        arm()
        // The same request again: the screen stays, armed. (From here on the clock stands half an arming time after
        // each check, so a new screen is seen before its arming.)
        advanceTimeBy(AGENT_POLL_MS - AGENT_ARM_MS / 2)
        runCurrent()
        assertEquals("h1", vm.state.value.agentShown?.hash)
        assertTrue(vm.state.value.agentArmed)
        // Swapped under the same id: a new screen with the new code, not armed.
        b.agents = listOf(proxyRequest.copy(hash = "h8", confirm = "ZZZZ-1111", mode = "plain"))
        advanceTimeBy(AGENT_POLL_MS)
        runCurrent()
        assertEquals("ZZZZ-1111", vm.state.value.agentShown?.confirm)
        assertFalse(vm.state.value.agentArmed)
        // A newer request does not push the one shown away.
        arm()
        b.agents = b.agents + totpRequest
        advanceTimeBy(AGENT_POLL_MS)
        runCurrent()
        assertEquals("h8", vm.state.value.agentShown?.hash)
        assertTrue(vm.state.value.agentArmed)
        assertEquals(2, vm.state.value.agents.size)
        // Decided elsewhere: the next one shows.
        b.agents = listOf(totpRequest)
        advanceTimeBy(AGENT_POLL_MS)
        runCurrent()
        assertEquals("h2", vm.state.value.agentShown?.hash)
    }

    @Test
    fun failuresKeepTheRequestOpen() = test {
        val b = FakeBackend(withTotp = false).apply {
            agents = listOf(proxyRequest)
            decideError = ErrorCode.NOT_FOUND
        }
        val vm = unlocked(b)
        vm.decideAgent(false)
        runCurrent()
        assertEquals(Texts.AGENT_GONE, vm.state.value.message)
        b.decideError = ErrorCode.UNAVAILABLE
        arm()
        vm.decideAgent(true)
        runCurrent()
        assertEquals(AppViewModel.messageOf(ErrorCode.UNAVAILABLE), vm.state.value.message)
        // Still listed by the core: shown again, armed anew.
        assertEquals("h1", vm.state.value.agentShown?.hash)
        assertFalse(vm.state.value.agentArmed)
        assertEquals(Texts.AGENT_CHANGED, AppViewModel.messageOf(ErrorCode.CHANGED))
    }

    @Test
    fun lockDropsTheRequestAndTheChecks() = test {
        val b = FakeBackend(withTotp = false).apply { agents = listOf(proxyRequest) }
        val vm = unlocked(b)
        arm()
        vm.lock()
        runCurrent()
        val s = vm.state.value
        assertEquals(Screen.Locked, s.screen)
        assertNull(s.agentShown)
        assertFalse(s.agentArmed)
        assertTrue(s.agents.isEmpty())
        val listings = b.agentListings
        advanceTimeBy(3 * AGENT_POLL_MS)
        runCurrent()
        assertEquals(listings, b.agentListings)
        vm.decideAgent(true)
        runCurrent()
        assertEquals(emptyList<String>(), decisions(b))
        // The notification while locked: the unlock shows the request.
        vm.agentsRequested()
        runCurrent()
        assertEquals(Screen.Locked, vm.state.value.screen)
        vm.unlock()
        runCurrent()
        assertEquals("h1", vm.state.value.agentShown?.hash)
    }

    @Test
    fun menuNotificationAndSync() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        assertEquals(Screen.Vault, vm.state.value.screen)
        // The menu without requests: the empty screen.
        vm.openAgents()
        runCurrent()
        assertEquals(Screen.Agents, vm.state.value.screen)
        assertNull(vm.state.value.agentShown)
        vm.back()
        runCurrent()
        // On another screen the notification moves nothing (typed values stay); the message names the menu.
        vm.open("v:1")
        runCurrent()
        vm.agentsRequested()
        runCurrent()
        assertTrue(vm.state.value.screen is Screen.Item)
        assertTrue(vm.state.value.message!!.contains(AppViewModel.AGENTS_MENU))
        vm.back()
        runCurrent()
        // A sync finds a request: the vault list moves to the approval screen.
        b.agents = listOf(totpRequest)
        vm.syncNow()
        runCurrent()
        assertEquals(Screen.Agents, vm.state.value.screen)
        assertEquals("h2", vm.state.value.agentShown?.hash)
        vm.back()
        runCurrent()
        // The notification on the vault list opens the approval screen.
        vm.agentsRequested()
        runCurrent()
        assertEquals(Screen.Agents, vm.state.value.screen)
        assertEquals(1, vm.state.value.agents.size)
        // The app coming to the front on another screen moves nothing.
        vm.back()
        runCurrent()
        vm.open("v:1")
        runCurrent()
        vm.resumed()
        runCurrent()
        assertTrue(vm.state.value.screen is Screen.Item)
    }

    /** The list of agents (AG-5): one is revoked after a confirmation; a failure shows what the server has now. */
    @Test
    fun revokesAnAgent() = test {
        val b = FakeBackend(withTotp = false).apply { agentList = listOf(agentInfo) }
        val vm = unlocked(b)
        vm.openAgentList()
        runCurrent()
        assertEquals(Screen.AgentList, vm.state.value.screen)
        assertEquals(listOf(agentInfo), vm.state.value.agentList)
        vm.askRevokeAgent("nope")
        assertNull(vm.state.value.confirm)
        vm.askRevokeAgent(agentInfo.id)
        assertEquals(Confirm.RevokeAgent(agentInfo), vm.state.value.confirm)
        vm.dismissConfirm()
        assertFalse("revoke ${agentInfo.id}" in b.calls)

        b.revokeError = ErrorCode.UNAVAILABLE
        b.agentList = listOf(agentInfo.copy(state = "revoked"))
        vm.askRevokeAgent(agentInfo.id)
        vm.confirm()
        runCurrent()
        assertEquals("revoked", vm.state.value.agentList.single().state)

        b.revokeError = null
        vm.askRevokeAgent(agentInfo.id)
        vm.confirm()
        runCurrent()
        assertTrue(vm.state.value.agentList.isEmpty())
        assertEquals("Eintrag von „claude-ci“ ist im Papierkorb.", vm.state.value.message)
        vm.back()
        runCurrent()
        assertEquals(Screen.Vault, vm.state.value.screen)
    }
}
