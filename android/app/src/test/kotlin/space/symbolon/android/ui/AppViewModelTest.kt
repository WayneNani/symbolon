package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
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
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.push.DistributorApp
import space.symbolon.android.push.FakeDistributor
import space.symbolon.android.push.MemoryPushStore
import space.symbolon.android.push.PushController
import space.symbolon.android.push.PushProblem
import space.symbolon.android.push.PushStatus

@OptIn(ExperimentalCoroutinesApi::class)
class AppViewModelTest {
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private val models = mutableListOf<AppViewModel>()

    private fun TestScope.model(b: FakeBackend, onUnlocked: () -> Unit = {}) =
        AppViewModel(b, dispatcher, now = { testScheduler.currentTime }, onUnlocked = onUnlocked).also {
            models += it
            advanceUntilIdle()
        }

    /** Runs a test and cancels the view models' coroutines (the TOTP refresh) even when an assertion fails. */
    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            body()
        } finally {
            models.forEach { it.viewModelScope.cancel() }
        }
    }

    /** Notifications (spec/17): switched on in the vault, registered at the server after the next unlock (NT-10). */
    @Test
    fun pushToggle() = test {
        val b = FakeBackend()
        val store = MemoryPushStore()
        val dist = FakeDistributor()
        var unlockedCalls = 0
        val vm = AppViewModel(b, dispatcher, now = { testScheduler.currentTime },
            push = PushController(store, b, dist), onUnlocked = { unlockedCalls++ }).also {
            models += it
            advanceUntilIdle()
        }
        vm.unlock()
        advanceUntilIdle()
        assertEquals(1, unlockedCalls)
        assertEquals(PushStatus.OFF, vm.state.value.push)
        vm.setPush(true)
        advanceUntilIdle()
        assertEquals(PushStatus.WAITING, vm.state.value.push)
        store.endpoint = "https://push.example.org/up"
        vm.lock()
        advanceUntilIdle()
        vm.unlock()
        advanceUntilIdle()
        assertEquals(PushStatus.ACTIVE, vm.state.value.push)
        assertTrue(b.calls.contains("register https://push.example.org/up"))
        vm.setPush(false)
        advanceUntilIdle()
        assertEquals(PushStatus.OFF, vm.state.value.push)
        assertTrue(b.calls.contains("unregister"))
    }

    /** Several distributors: the user picks one (NT-9); cancelling registers nothing. */
    @Test
    fun pushChoice() = test {
        val b = FakeBackend()
        val store = MemoryPushStore()
        val dist = FakeDistributor(listOf("com.example.a.push", "io.heckel.ntfy"))
        val vm = AppViewModel(b, dispatcher, now = { testScheduler.currentTime },
            push = PushController(store, b, dist)).also {
            models += it
            advanceUntilIdle()
        }
        vm.unlock()
        advanceUntilIdle()
        assertNull(vm.state.value.pushApp)
        vm.setPush(true)
        advanceUntilIdle()
        assertEquals(PushStatus.CHOOSE, vm.state.value.push)
        assertEquals(listOf("com.example.a.push", "io.heckel.ntfy"), vm.state.value.pushChoices.map { it.pkg })
        assertTrue(dist.sent.isEmpty())
        vm.cancelPushChoice()
        assertEquals(PushStatus.OFF, vm.state.value.push)
        assertTrue(vm.state.value.pushChoices.isEmpty())
        vm.setPush(true)
        advanceUntilIdle()
        vm.setPush(true, "io.heckel.ntfy")
        advanceUntilIdle()
        assertEquals(PushStatus.WAITING, vm.state.value.push)
        assertEquals(DistributorApp("io.heckel.ntfy", "ntfy"), vm.state.value.pushApp)
        assertTrue(vm.state.value.pushChoices.isEmpty())
        assertEquals("ntfy (io.heckel.ntfy)", appName(vm.state.value.pushApp!!))
        assertEquals("com.example.a.push", appName(DistributorApp("com.example.a.push", "com.example.a.push")))
        assertEquals("UnifiedPush-App wählen", pushText(PushStatus.CHOOSE))
        assertTrue("nothing is registered before the choice", pushIsOff(PushStatus.CHOOSE))
        assertFalse(pushIsOff(PushStatus.WAITING))
        // The name stays across a lock and comes back from the store after the next unlock.
        vm.lock()
        advanceUntilIdle()
        assertEquals(DistributorApp("io.heckel.ntfy", "ntfy"), vm.state.value.pushApp)
        vm.unlock()
        advanceUntilIdle()
        assertEquals(DistributorApp("io.heckel.ntfy", "ntfy"), vm.state.value.pushApp)
    }

    /**
     * spec/17 NT-22: after the distributor unregistered the app the settings show it and offer a new choice; the
     * choice is the user's (NT-6a): with several distributors the list comes up, nothing is registered before.
     */
    @Test
    fun pushReselect() = test {
        val b = FakeBackend()
        val store = MemoryPushStore()
        val dist = FakeDistributor()
        val vm = AppViewModel(b, dispatcher, now = { testScheduler.currentTime },
            push = PushController(store, b, dist)).also {
            models += it
            advanceUntilIdle()
        }
        vm.unlock()
        advanceUntilIdle()
        vm.setPush(true)
        advanceUntilIdle()
        store.token = null
        store.endpoint = null
        store.problem = PushProblem.UNREGISTERED
        vm.lock()
        advanceUntilIdle()
        vm.unlock()
        advanceUntilIdle()
        assertEquals(PushStatus.UNREGISTERED, vm.state.value.push)
        assertEquals("die UnifiedPush-App hat abgemeldet", pushText(vm.state.value.push))
        dist.installed = listOf("com.example.a.push", "io.heckel.ntfy")
        dist.sent.clear()
        vm.reselectPush()
        advanceUntilIdle()
        assertEquals(PushStatus.CHOOSE, vm.state.value.push)
        assertEquals(listOf("com.example.a.push", "io.heckel.ntfy"), vm.state.value.pushChoices.map { it.pkg })
        assertTrue(dist.sent.isEmpty())
        assertNull(store.problem)
        vm.setPush(true, "com.example.a.push")
        advanceUntilIdle()
        assertEquals(PushStatus.WAITING, vm.state.value.push)
        // A single distributor is used again directly.
        store.problem = PushProblem.VAPID_REQUIRED
        dist.installed = listOf("io.heckel.ntfy")
        vm.reselectPush()
        advanceUntilIdle()
        assertEquals(PushStatus.WAITING, vm.state.value.push)
        assertEquals("io.heckel.ntfy", store.distributor)
        for (s in PushStatus.entries) assertTrue(pushText(s).isNotEmpty())
    }

    @Test
    fun startScreens() = test {
        assertEquals(Screen.Setup, model(FakeBackend("new")).state.value.screen)
        assertEquals(Screen.Pairing("CODE", "SYMBOLON:PAIR:CODE"), model(FakeBackend("pairing")).state.value.screen)
        assertEquals(Screen.Locked, model(FakeBackend()).state.value.screen)
        val open = FakeBackend().apply { unlock() }
        val vm = model(open)
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertEquals(1, vm.state.value.items.size)
    }

    @Test
    fun pairingShowsTheCodeThenTheVault() = test {
        val b = FakeBackend("new")
        val vm = model(b)
        vm.startPairing(" https://vault.example.org ", "alice ", "Pixel")
        runCurrent()
        assertTrue(b.calls.contains("pair https://vault.example.org alice Pixel"))
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertEquals("Mail", vm.state.value.items.single().title)
    }

    @Test
    fun pairingErrorsReturnToSetup() = test {
        val b = FakeBackend("new").apply { awaitError = ErrorCode.CANCELLED }
        val vm = model(b)
        vm.startPairing("http://vault.example.org", "alice", "Pixel")
        advanceUntilIdle()
        assertEquals(Screen.Setup, vm.state.value.screen)
        assertEquals(AppViewModel.messageOf(ErrorCode.INVALID), vm.state.value.message)
        vm.startPairing("https://vault.example.org", "alice", "Pixel")
        advanceUntilIdle()
        assertEquals(Screen.Setup, vm.state.value.screen)
        assertEquals(AppViewModel.messageOf(ErrorCode.CANCELLED), vm.state.value.message)
        vm.cancelPairing()
        advanceUntilIdle()
        assertTrue("cancel" in b.calls)
    }

    @Test
    fun unlockFailureStaysLocked() = test {
        val b = FakeBackend().apply { unlockError = ErrorCode.CANCELLED }
        val vm = model(b)
        vm.unlock()
        advanceUntilIdle()
        assertEquals(Screen.Locked, vm.state.value.screen)
        assertEquals("Abgebrochen.", vm.state.value.message)
        vm.dismissMessage()
        assertNull(vm.state.value.message)
        b.unlockError = null
        vm.unlock()
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
    }

    @Test
    fun itemsShowWhileTheFirstSyncRuns() = test {
        val b = FakeBackend().apply { syncing = true }
        var unlocked = 0
        val vm = model(b, onUnlocked = { unlocked++ })
        vm.unlock()
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertTrue(vm.state.value.items.isNotEmpty())
        assertNotNull(vm.state.value.overview)
        assertFalse(vm.state.value.busy)
        assertEquals(listOf("Synchronisiere …"), Texts.syncLines(vm.state.value.sync!!))
        assertEquals(0, unlocked)
        b.endFirstSync()
        advanceUntilIdle()
        assertEquals("ok", vm.state.value.sync!!.state)
        assertEquals(1, unlocked)
        // A later sync shows what it brought and repeats nothing that belongs to an unlock.
        b.lastSync = "2027-01-01T12:00:00Z"
        b.endFirstSync()
        advanceUntilIdle()
        assertEquals("2027-01-01T12:00:00Z", vm.state.value.sync!!.lastSync)
        assertEquals(1, unlocked)
    }

    @Test
    fun aFirstSyncThatLocksSaysWhy() = test {
        val b = FakeBackend().apply { syncing = true }
        val vm = model(b)
        vm.unlock()
        advanceUntilIdle()
        b.endFirstSync("unlock-failed")
        advanceUntilIdle()
        assertEquals(Screen.Locked, vm.state.value.screen)
        assertTrue(vm.state.value.items.isEmpty())
        assertEquals(AppViewModel.messageOf("unlock-failed"), vm.state.value.message)
    }

    @Test
    fun itemRevealCopyTotpAndLock() = test {
        val b = FakeBackend()
        val vm = model(b)
        vm.unlock()
        advanceUntilIdle()
        vm.search("nothing")
        advanceUntilIdle()
        assertTrue(vm.state.value.items.isEmpty())
        vm.search("mai")
        advanceUntilIdle()
        vm.open("v:1")
        runCurrent()
        assertEquals(Screen.Item("v:1"), vm.state.value.screen)
        assertEquals("123451", vm.state.value.totp?.code)
        // The next code is fetched when the period ends.
        advanceTimeBy(30_001)
        runCurrent()
        assertEquals("123452", vm.state.value.totp?.code)

        vm.toggleReveal("0.1")
        runCurrent()
        assertEquals("s3cret", vm.state.value.revealed["0.1"])
        vm.toggleReveal("0.1")
        runCurrent()
        assertTrue(vm.state.value.revealed.isEmpty())
        vm.toggleReveal("0.1")
        vm.copy("v:1", "0.1")
        vm.copyTotp("v:1")
        vm.openUrl("v:1", 0)
        vm.syncNow()
        runCurrent()
        assertTrue("copy 0.1" in b.calls)
        assertTrue("open 0" in b.calls)
        assertEquals("2026-11-23T11:00:00Z", vm.state.value.sync?.lastSync)

        // The idle lock of the core: every decrypted value is dropped at once.
        b.lock()
        runCurrent()
        val s = vm.state.value
        assertEquals(Screen.Locked, s.screen)
        assertNull(s.item)
        assertTrue(s.revealed.isEmpty())
        assertTrue(s.items.isEmpty())
        assertNull(s.totp)
        advanceUntilIdle()
    }

    /** Whatever opens next, no value and no code of the item left stays in the state, and its codes stop. */
    /** An empty list says that there is nothing only once it was loaded. */
    @Test
    fun aListIsEmptyOnlyOnceItWasLoaded() = test {
        val b = FakeBackend(withTotp = false)
        val vm = model(b)
        advanceUntilIdle()
        val seen = mutableListOf<Pair<Boolean, Int>>()
        val watch = launch { vm.state.collect { if (it.screen == Screen.Vault) seen += it.listed to it.items.size } }
        vm.unlock()
        advanceUntilIdle()
        assertEquals(listOf(false to 0, true to 1), seen.distinct())
        seen.clear()
        vm.showTag("leer")
        advanceUntilIdle()
        assertEquals(listOf(false to 0, true to 0), seen.distinct().drop(if (seen.first().first) 1 else 0))
        vm.lock()
        advanceUntilIdle()
        assertFalse(vm.state.value.listed)
        watch.cancel()
    }

    /** What went wrong stays on the screen, so it must not be told like a success; the same message twice is two. */
    @Test
    fun messagesHaveAKind() = test {
        val b = FakeBackend(withTotp = false).apply { unlockError = ErrorCode.UNLOCK_FAILED }
        val vm = model(b)
        advanceUntilIdle()
        val notice = { vm.state.value.notice!! }
        vm.unlock()
        advanceUntilIdle()
        assertEquals(Notice.Kind.ERROR, notice().kind)
        b.unlockError = null
        vm.unlock()
        advanceUntilIdle()
        assertNull(vm.state.value.notice)
        vm.copy("v:1", "0.1")
        advanceUntilIdle()
        val first = notice()
        assertEquals(Notice.Kind.HINT, first.kind)
        vm.copy("v:1", "0.1")
        advanceUntilIdle()
        assertEquals(first.text, notice().text)
        assertNotEquals(first, notice())
        vm.open("v:1")
        advanceUntilIdle()
        vm.trashItem()
        advanceUntilIdle()
        assertEquals(Notice.Kind.SUCCESS, notice().kind)
        vm.lock()
        advanceUntilIdle()
        assertNull(vm.state.value.notice) // it named the item
    }

    @Test
    fun leavingAnItemDropsItsValues() = test {
        val b = FakeBackend()
        val vm = model(b)
        vm.unlock()
        advanceUntilIdle()
        val open = listOf(vm::openTrash, vm::openAlerts, vm::openTransparency, vm::openReport, vm::openSettings,
            vm::openLinks, vm::openWaiting, vm::openIdp, vm::openAgents, vm::openAddDevice, vm::openHistory,
            vm::openShare, vm::editItem, vm::newItem, vm::confirmDevice, vm::back)
        for (leave in open) {
            vm.open("v:1")
            runCurrent()
            vm.toggleReveal("0.1")
            runCurrent()
            assertNotNull(leave.name, vm.state.value.totp)
            assertTrue(leave.name, vm.state.value.revealed.isNotEmpty())
            leave()
            runCurrent()
            val s = vm.state.value
            assertNotEquals(leave.name, Screen.Item("v:1"), s.screen)
            assertNull(leave.name, s.totp)
            assertTrue(leave.name, s.revealed.isEmpty())
            if (s.screen !is Screen.Share) assertNull(leave.name, s.item)
            val codes = b.totpCalls
            advanceTimeBy(31_000)
            assertEquals(leave.name, codes, b.totpCalls)
        }
    }

    @Test
    fun backFromItemAndUnknownItem() = test {
        val b = FakeBackend()
        val vm = model(b)
        vm.unlock()
        advanceUntilIdle()
        vm.open("v:2")
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertEquals(AppViewModel.messageOf(ErrorCode.NOT_FOUND), vm.state.value.message)
        vm.open("v:1")
        runCurrent()
        vm.back()
        runCurrent()
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertNull(vm.state.value.item)
        vm.back()
        assertEquals(Screen.Vault, vm.state.value.screen)
        vm.lock()
        advanceUntilIdle()
        assertEquals(Screen.Locked, vm.state.value.screen)
    }

    @Test
    fun everyCodeHasAText() {
        for (c in ErrorCode.entries) assertTrue(AppViewModel.messageOf(c).isNotEmpty())
    }
}
