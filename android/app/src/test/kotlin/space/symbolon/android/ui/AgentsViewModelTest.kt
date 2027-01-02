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
import space.symbolon.android.core.AgentRequests
import space.symbolon.android.core.AgentRule
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.LockState
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.ui.AppViewModel.Companion.AGENT_ARM_MS
import space.symbolon.android.ui.AppViewModel.Companion.AGENT_POLL_MS
import space.symbolon.android.ui.FakeBackend.Companion.agentChoices
import space.symbolon.android.ui.FakeBackend.Companion.agentInfo
import space.symbolon.android.ui.FakeBackend.Companion.proxyRequest
import space.symbolon.android.ui.FakeBackend.Companion.agentRefusal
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
    private var shown: String? = null

    /** The code in the agent notification on display. */
    private var notified: String? = null

    private fun TestScope.model(b: VaultBackend): AppViewModel {
        val vm = AppViewModel(b, dispatcher, now = { testScheduler.currentTime }, agentNotified = { notified },
            onAgentShown = {
                shown = it
                if (notified == it) notified = null
            }).also { models += it }
        runCurrent()
        return vm
    }

    private fun TestScope.unlocked(b: FakeBackend): AppViewModel {
        val vm = model(b)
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
        assertEquals(proxyRequest.confirm, shown)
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
        assertEquals(totpRequest.confirm, shown)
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
    fun aChangedRequestIsNotReplacedByTheNewOne() = test {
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
        assertTrue(vm.state.value.agentMissed)
        arm()
        vm.decideAgent(true)
        runCurrent()
        assertEquals(1, decisions(b).size)
        vm.showOtherAgents()
        assertEquals(swapped, vm.state.value.agentShown)
        assertFalse(vm.state.value.agentArmed)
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
        // Swapped under the same id: no longer open; the new one is a new screen with its code, not armed.
        b.agents = listOf(proxyRequest.copy(hash = "h8", confirm = "ZZZZ-1111", mode = "plain"))
        advanceTimeBy(AGENT_POLL_MS)
        runCurrent()
        assertTrue(vm.state.value.agentMissed)
        assertNull(vm.state.value.agentShown)
        vm.showOtherAgents()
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
        // Decided elsewhere or expired: the next one shows only after a tap.
        b.agents = listOf(totpRequest)
        advanceTimeBy(AGENT_POLL_MS)
        runCurrent()
        assertTrue(vm.state.value.agentMissed)
        vm.decideAgent(true)
        runCurrent()
        assertEquals(emptyList<String>(), decisions(b))
        vm.showOtherAgents()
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
    }

    /** A decision that fails keeps its request on the screen, also when the list fails too: no second tap hits another. */
    @Test
    fun aFailedDecisionBringsNoOtherRequest() = test {
        val b = FakeBackend(withTotp = false).apply {
            agents = listOf(proxyRequest, totpRequest)
            decideError = ErrorCode.UNAVAILABLE
        }
        notified = totpRequest.confirm
        val vm = unlocked(b)
        for (listing in listOf(null, ErrorCode.UNAVAILABLE)) {
            b.agentsError = listing
            arm()
            vm.decideAgent(true)
            runCurrent()
            assertEquals(totpRequest, vm.state.value.agentShown)
            assertFalse(vm.state.value.agentArmed)
        }
        b.agentsError = null
        advanceTimeBy(AGENT_POLL_MS)
        runCurrent()
        assertEquals(totpRequest, vm.state.value.agentShown)
        assertTrue(vm.state.value.agentArmed)
        // Gone meanwhile: the decision finds that out, and the screen says so.
        b.decideError = ErrorCode.NOT_FOUND
        b.agents = listOf(proxyRequest)
        vm.decideAgent(true)
        runCurrent()
        assertTrue(vm.state.value.agentMissed)
        assertNull(vm.state.value.agentShown)
        // The check goes on.
        b.agents = emptyList()
        advanceTimeBy(AGENT_POLL_MS)
        runCurrent()
        assertTrue(vm.state.value.agents.isEmpty())
        assertEquals(List(3) { "agent approve a2 h2" }, decisions(b))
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

    /** The user compared the code in the notification: unlocking shows its request first, with or without a tap on it. */
    @Test
    fun theUnlockShowsTheRequestOfTheNotification() = test {
        for (tap in listOf(true, false)) {
            val b = FakeBackend(withTotp = false).apply { agents = listOf(proxyRequest, sshRequest, totpRequest) }
            notified = totpRequest.confirm
            val vm = model(b)
            if (tap) vm.agentsRequested()
            vm.focused()
            runCurrent()
            assertEquals(Screen.Locked, vm.state.value.screen)
            assertEquals(totpRequest.confirm, notified) // it stays until the app took it over
            vm.unlock()
            runCurrent()
            assertEquals(totpRequest, vm.state.value.agentShown)
            assertFalse(vm.state.value.agentArmed)
            assertNull(notified)
            // Only the order changed: the check keeps it, and after the decision the oldest follows.
            advanceTimeBy(AGENT_POLL_MS)
            runCurrent()
            assertEquals(totpRequest, vm.state.value.agentShown)
            vm.decideAgent(false)
            runCurrent()
            assertEquals(listOf("agent deny a2 h2"), decisions(b))
            assertEquals(proxyRequest, vm.state.value.agentShown)
        }
    }

    /** The prompt of the unlock takes the focus and gives it back; the request the user came for stays the first. */
    @Test
    fun aNotificationReplacedDuringTheUnlockDoesNotChangeTheRequest() = test {
        val b = FakeBackend(withTotp = false).apply { agents = listOf(proxyRequest, sshRequest, totpRequest) }
        lateinit var vm: AppViewModel
        vm = model(object : VaultBackend by b {
            override fun unlock() {
                notified = totpRequest.confirm
                vm.focused()
                b.unlock()
            }
        })
        notified = sshRequest.confirm
        vm.focused()
        vm.unlock()
        runCurrent()
        assertEquals(sshRequest, vm.state.value.agentShown)
    }

    @Test
    fun aRequestNoLongerOpenIsNotReplacedByAnother() = test {
        val b = FakeBackend(withTotp = false).apply { agents = listOf(proxyRequest) }
        notified = totpRequest.confirm
        val vm = unlocked(b)
        assertEquals(Screen.Agents, vm.state.value.screen)
        assertTrue(vm.state.value.agentMissed)
        assertNull(vm.state.value.agentShown)
        assertNull(notified)
        // Neither the check nor a tap decides on or shows another one.
        advanceTimeBy(AGENT_POLL_MS)
        runCurrent()
        arm()
        vm.decideAgent(true)
        runCurrent()
        assertNull(vm.state.value.agentShown)
        assertEquals(emptyList<String>(), decisions(b))
        vm.showOtherAgents()
        runCurrent()
        assertEquals(proxyRequest, vm.state.value.agentShown)
        assertFalse(vm.state.value.agentMissed)
        assertFalse(vm.state.value.agentArmed)
        // Nothing else open: the app says so too, and the next visit starts without it.
        vm.back()
        runCurrent()
        b.agents = emptyList()
        notified = totpRequest.confirm
        vm.agentsRequested()
        runCurrent()
        assertTrue(vm.state.value.agentMissed)
        vm.back()
        runCurrent()
        vm.openAgents()
        runCurrent()
        assertFalse(vm.state.value.agentMissed)
    }

    @Test
    fun onlyATapOnTheNotificationReplacesTheRequestShown() = test {
        val b = FakeBackend(withTotp = false).apply { agents = listOf(proxyRequest, totpRequest) }
        val vm = unlocked(b)
        arm()
        notified = totpRequest.confirm
        vm.focused() // the notification shade was open, or a split screen
        vm.resumed()
        advanceTimeBy(AGENT_POLL_MS)
        runCurrent()
        assertEquals(proxyRequest, vm.state.value.agentShown)
        assertTrue(vm.state.value.agentArmed)
        vm.agentsRequested()
        runCurrent()
        assertEquals(totpRequest, vm.state.value.agentShown)
        assertFalse(vm.state.value.agentArmed)
        assertNull(notified)
        vm.decideAgent(false)
        runCurrent()
        assertEquals(proxyRequest, vm.state.value.agentShown)
        // A decision takes the notification of the same request along, also when no other one follows.
        notified = proxyRequest.confirm
        vm.decideAgent(false)
        runCurrent()
        assertNull(vm.state.value.agentShown)
        assertNull(notified)
    }

    /** A sync asked for the list before the decision and gets it while that runs: it chooses nothing. */
    @Test
    fun aListFromBeforeTheDecisionChoosesNothing() = test {
        val b = FakeBackend(withTotp = false).apply {
            agents = listOf(proxyRequest, totpRequest)
            decideError = ErrorCode.UNAVAILABLE
        }
        lateinit var vm: AppViewModel
        var decide = false
        vm = model(object : VaultBackend by b {
            override fun agentRequests(): AgentRequests {
                if (decide) vm.decideAgent(false)
                decide = false
                return b.agentRequests()
            }
        })
        notified = totpRequest.confirm
        vm.focused()
        vm.unlock()
        runCurrent()
        assertEquals(totpRequest, vm.state.value.agentShown)
        decide = true
        vm.syncNow()
        runCurrent()
        assertEquals(listOf("agent deny a2 h2"), decisions(b))
        assertEquals(totpRequest, vm.state.value.agentShown)
    }

    /** What the notification said before an unlock counts for that unlock only. */
    @Test
    fun aTapOnANewerNotificationCounts() = test {
        val b = FakeBackend(withTotp = false).apply {
            agents = listOf(proxyRequest, sshRequest, totpRequest)
            syncing = true
        }
        val vm = model(b)
        notified = sshRequest.confirm
        vm.focused()
        vm.unlock()
        runCurrent()
        notified = totpRequest.confirm
        vm.agentsRequested()
        runCurrent()
        assertEquals(totpRequest, vm.state.value.agentShown)
        vm.back()
        b.endFirstSync()
        runCurrent()
        assertEquals(proxyRequest, vm.state.value.agentShown)
        // The same after an unlock whose list failed.
        vm.lock()
        runCurrent()
        notified = sshRequest.confirm
        vm.focused()
        b.agentsError = ErrorCode.UNAVAILABLE
        vm.unlock()
        runCurrent()
        assertEquals(Screen.Vault, vm.state.value.screen)
        b.agentsError = null
        notified = totpRequest.confirm
        vm.resumed()
        runCurrent()
        assertEquals(totpRequest, vm.state.value.agentShown)
    }

    @Test
    fun aNewerNotificationStaysUntilItsOwnRequestShows() = test {
        val b = FakeBackend(withTotp = false).apply { agents = listOf(proxyRequest, totpRequest) }
        val vm = model(b)
        notified = proxyRequest.confirm
        vm.focused()
        notified = totpRequest.confirm
        vm.unlock()
        runCurrent()
        assertEquals(proxyRequest, vm.state.value.agentShown)
        assertEquals(totpRequest.confirm, notified)
        vm.decideAgent(false)
        runCurrent()
        assertEquals(totpRequest, vm.state.value.agentShown)
        assertNull(notified)
    }

    /** Decided on the desktop meanwhile: only who tapped the notification is told; for the others it just goes. */
    @Test
    fun withNothingOpenOnlyATapOpensTheScreen() = test {
        for (tap in listOf(false, true)) {
            val vm = model(FakeBackend(withTotp = false))
            notified = totpRequest.confirm
            if (tap) vm.agentsRequested()
            vm.focused()
            vm.unlock()
            runCurrent()
            assertEquals(if (tap) Screen.Agents else Screen.Vault, vm.state.value.screen)
            assertEquals(tap, vm.state.value.agentMissed)
            assertNull(notified)
        }
    }

    /** While the first sync of an unlock runs, the list may be incomplete: the return to the app leaves it to its end. */
    @Test
    fun theFirstSyncEndsBeforeTheListIsAsked() = test {
        val b = FakeBackend(withTotp = false).apply { syncing = true }
        notified = totpRequest.confirm
        val vm = unlocked(b)
        vm.resumed()
        runCurrent()
        assertEquals(totpRequest.confirm, notified)
        b.agents = listOf(proxyRequest, totpRequest)
        b.endFirstSync()
        runCurrent()
        assertEquals(totpRequest, vm.state.value.agentShown)
    }

    /** Any app can send the intent of the tap: without a notification it is the menu's way, and decides nothing. */
    @Test
    fun aForeignIntentOnlyOpensTheScreen() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        b.agents = listOf(proxyRequest, totpRequest)
        vm.agentsRequested()
        runCurrent()
        assertEquals(proxyRequest, vm.state.value.agentShown)
        assertFalse(vm.state.value.agentArmed)
        arm()
        vm.agentsRequested()
        runCurrent()
        assertEquals(proxyRequest, vm.state.value.agentShown)
        assertEquals(emptyList<String>(), decisions(b))
    }

    /** The core was unlocked already (autofill) when the window opens: the request shows too. */
    @Test
    fun aWindowOfAnUnlockedCoreShowsTheRequest() = test {
        val b = FakeBackend(withTotp = false).apply {
            agents = listOf(proxyRequest, totpRequest)
            lockState.value = LockState.UNLOCKED
        }
        notified = totpRequest.confirm
        assertEquals(totpRequest, model(b).state.value.agentShown)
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
        vm.askRevokeAgent() // no agent on screen
        assertNull(vm.state.value.confirm)
        vm.openAgent("nope")
        runCurrent()
        assertEquals(Screen.AgentList, vm.state.value.screen)
        assertEquals(AgentTexts.GONE, vm.state.value.message)
        vm.openAgent(agentInfo.id)
        runCurrent()
        vm.askRevokeAgent()
        assertEquals(Confirm.RevokeAgent(agentInfo), vm.state.value.confirm)
        vm.dismissConfirm()
        assertFalse("revoke ${agentInfo.id}" in b.calls)

        b.revokeError = ErrorCode.UNAVAILABLE
        b.agentList = listOf(agentInfo.copy(state = "revoked"))
        vm.askRevokeAgent()
        vm.confirm()
        runCurrent()
        assertEquals("revoked", vm.state.value.agentList.single().state)

        b.revokeError = null
        vm.askRevokeAgent()
        vm.confirm()
        runCurrent()
        assertTrue(vm.state.value.agentList.isEmpty())
        assertEquals("Eintrag von „claude-ci“ ist im Papierkorb.", vm.state.value.message)
        assertEquals(Screen.AgentList, vm.state.value.screen)
        vm.back()
        runCurrent()
        assertEquals(Screen.Vault, vm.state.value.screen)
    }

    private fun TestScope.onPage(b: FakeBackend): AppViewModel {
        b.agentList = listOf(agentInfo)
        b.agentChoices = agentChoices
        val vm = unlocked(b)
        vm.openAgentList()
        runCurrent()
        vm.openAgent(agentInfo.id)
        runCurrent()
        return vm
    }

    private fun changes(b: FakeBackend) = b.calls.filter { it.startsWith("agent-") }

    /** A new access starts with the safest settings and is saved only after the yes. */
    @Test
    fun allowsAnotherAccess() = test {
        val b = FakeBackend(withTotp = false)
        val vm = onPage(b)
        val page = AgentScreen.Page(agentInfo.id, Screen.AgentList)
        assertEquals(page, vm.state.value.screen)
        vm.pickAccess()
        runCurrent()
        assertEquals(AgentScreen.Pick(page), vm.state.value.screen)
        vm.newAccess(agentChoices[3]) // of somebody else
        assertNull(vm.state.value.agentForm)
        vm.newAccess(agentChoices[0])
        assertEquals(AgentScreen.Access(page), vm.state.value.screen)
        val f = vm.state.value.agentForm!!
        assertEquals(listOf("bau-token", "v:build", "", false, 3_600), f.now.run { listOf(handle, itemId, field, plain, windowSeconds) })
        assertFalse(f.ready)
        vm.askSaveAccess() // no address yet
        assertNull(vm.state.value.confirm)
        vm.changeAccess { it.copy(host = " https://CI.example.org/x, b.example.org") } // typed, not taken over
        vm.askSaveAccess()
        assertEquals(listOf("b.example.org", "ci.example.org"), (vm.state.value.confirm as AgentConfirm.Save).now.hosts)
        assertEquals(emptyList<String>(), changes(b))
        vm.dismissConfirm()
        vm.back()
        assertEquals(AgentScreen.Pick(page), vm.state.value.screen)
        vm.newAccess(agentChoices[0])
        vm.changeAccess { it.copy(host = "ci.example.org").addHost() }
        vm.askSaveAccess()
        vm.confirm()
        runCurrent()
        assertEquals(listOf("agent-set  bau-token [ci.example.org]"), changes(b))
        assertEquals(page, vm.state.value.screen)
        assertNull(vm.state.value.agentForm)
        assertEquals(3, vm.state.value.agentOnScreen?.secrets?.size)
        assertEquals("„claude-ci“ darf jetzt nach Bau-Token fragen.", vm.state.value.message)
        vm.back()
        assertEquals(Screen.AgentList, vm.state.value.screen)
    }

    @Test
    fun changesAndRemovesAnAccess() = test {
        val b = FakeBackend(withTotp = false)
        val vm = onPage(b)
        vm.openAccess(agentInfo.secrets[0])
        runCurrent()
        assertFalse(vm.state.value.agentForm!!.ready) // nothing changed yet
        vm.changeAccess { it.withWindow(900) }
        // Refused: what was entered stays.
        b.agentError = ErrorCode.INVALID
        vm.askSaveAccess()
        vm.confirm()
        runCurrent()
        assertEquals(AgentTexts.INVALID, vm.state.value.message)
        assertEquals(900, vm.state.value.agentForm?.now?.windowSeconds)
        // Changed on another device: nothing is written over it, and the page shows what there is.
        b.agentError = null
        b.agentList = listOf(agentInfo.copy(revision = "r2", name = "neu"))
        vm.askSaveAccess()
        vm.confirm()
        runCurrent()
        assertEquals(AgentTexts.CHANGED, vm.state.value.message)
        assertTrue(vm.state.value.screen is AgentScreen.Page)
        assertEquals("neu", vm.state.value.agentOnScreen?.name)
        vm.openAccess(agentInfo.secrets[1])
        runCurrent()
        vm.askRemoveAccess()
        vm.confirm()
        runCurrent()
        assertEquals("agent-remove db", changes(b).last())
        assertEquals(listOf("forgejo"), vm.state.value.agentOnScreen?.secrets?.map { it.handle })
        vm.askExpireAgent(30)
        b.agentError = ErrorCode.INVALID
        vm.confirm()
        runCurrent()
        assertEquals(AgentTexts.NOT_POSSIBLE, vm.state.value.message)
        b.agentError = null
        vm.askExpireAgent(30)
        vm.confirm()
        runCurrent()
        assertEquals("in 30", vm.state.value.agentOnScreen?.expiresAt)
        // The user goes on while a change is saved: nothing pulls them back.
        vm.askExpireAgent(90)
        b.duringCall = {
            b.duringCall = {}
            vm.back()
            vm.back()
            vm.newItem()
        }
        vm.confirm()
        runCurrent()
        assertTrue(vm.state.value.screen.toString(), vm.state.value.screen is Screen.Edit)
        assertEquals("agent-expire 90", changes(b).last())
        vm.back()
        vm.openAgentList()
        runCurrent()
        vm.openAgent(agentInfo.id)
        runCurrent()
        // Gone meanwhile: the list.
        b.agentList = emptyList()
        vm.askExpireAgent(0)
        b.agentError = ErrorCode.CHANGED
        vm.confirm()
        runCurrent()
        assertEquals(Screen.AgentList, vm.state.value.screen)
        vm.lock()
        runCurrent()
        assertTrue(vm.state.value.agentList.isEmpty() && vm.state.value.agentChoices.isEmpty() && vm.state.value.agentForm == null)
    }

    /** The settings that go together: what only the agent itself can get, for how long, and the short name. */
    @Test
    fun theFormOfAnAccess() {
        val (build, db, tok) = agentChoices
        val f = AgentForm.of(db, agentInfo.secrets) // a short value: only the agent itself
        assertEquals("datenbank" to true, f.now.handle to f.now.plain)
        assertTrue(f.onlyPlain)
        assertEquals(listOf(300, 900, 3_600), f.windows)
        val code = f.withField(null)
        assertTrue(code.now.totp && code.onlyPlain && code.now.field.isEmpty())
        assertTrue(code.copy(rules = "GET /a").now.allow.isEmpty())
        val long = AgentForm.of(tok, agentInfo.secrets).withWindow(43_200)
        assertEquals(3_600, long.withMode(true).now.windowSeconds)
        assertEquals(43_200, long.withMode(false).now.windowSeconds)
        assertEquals(listOf(AgentRule(listOf("GET", "POST"), "/a"), AgentRule(listOf("GET"), "/b")),
            long.copy(rules = "get /b\n\npost, get  /a").now.allow)
        assertEquals(listOf(AgentRule(listOf("GET"), "/a,b")), long.copy(rules = "GET /a,b").now.allow)
        // A value that became short since: only the agent itself can still get it, and that is a change to agree to.
        val shrunk = AgentForm(agentInfo.secrets[0], agentInfo.secrets[0], db.copy(totp = false))
        assertTrue(shrunk.ready && shrunk.now.plain && shrunk.now.windowSeconds == 3_600)
        assertTrue(AgentForm.of(build, emptyList()).withField("Name").now.plain)
        assertFalse(AgentForm.of(build, emptyList()).withField("Name").withField("").now.plain)
        val taken = listOf("bau-token", "bau-token-2").map { agentInfo.secrets[0].copy(handle = it) }
        assertEquals("bau-token-3", AgentForm.of(build, taken).now.handle)
        assertEquals("aerger-ss", AgentForm.of(build.copy(title = "  Ärger & ß!"), emptyList()).now.handle)
        assertEquals("secret", AgentForm.of(build.copy(title = "??"), emptyList()).now.handle)
        val odd = AgentForm(agentInfo.secrets[0], agentInfo.secrets[0].copy(windowSeconds = 120), null)
        assertTrue(120 in odd.windows)
        assertFalse(odd.ready) // without its item it can only go
        assertEquals(emptyList<String>(), odd.removeHost("api.forgejo.example.org").now.hosts)
    }

    /** A request the record does not allow is only shown (AG-31): no screen opens by itself, and it hands nothing on. */
    @Test
    fun aRefusedRequestLeadsToTheRights() = test {
        val b = FakeBackend(withTotp = false).apply {
            agentsRefused = listOf(agentRefusal)
            agentList = listOf(agentInfo)
            agentChoices = FakeBackend.agentChoices
        }
        val vm = unlocked(b)
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertEquals(listOf(agentRefusal), vm.state.value.agentsRefused)
        vm.openAgents()
        runCurrent()
        assertNull(vm.state.value.agentShown)
        vm.openAgent(agentRefusal.agentId)
        runCurrent()
        assertEquals(AgentScreen.Page(agentInfo.id, Screen.Agents), vm.state.value.screen)
        vm.openAccess(agentInfo.secrets[0])
        runCurrent()
        assertFalse(agentRefusal.destination in vm.state.value.agentForm!!.now.hosts)
        vm.back()
        b.agentsError = ErrorCode.UNAVAILABLE // back also works without a connection
        vm.back()
        runCurrent()
        assertEquals(Screen.Agents, vm.state.value.screen)
        b.agentsError = null
        vm.openAgents()
        runCurrent()
        // A request to decide came meanwhile: a tap on the refused one does not lead away from it.
        b.agents = listOf(proxyRequest)
        advanceTimeBy(AGENT_POLL_MS)
        runCurrent()
        vm.openAgent(agentRefusal.agentId)
        runCurrent()
        assertEquals(Screen.Agents, vm.state.value.screen)
        assertEquals("h1", vm.state.value.agentShown?.hash)
    }
}
