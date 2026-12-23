package space.symbolon.android.autofill

import androidx.lifecycle.viewModelScope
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
import kotlin.time.Duration.Companion.seconds
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.ui.AppViewModel
import space.symbolon.android.ui.FakeBackend

/** Saving a login from an autofill save request (OI-89). */
@OptIn(ExperimentalCoroutinesApi::class)
class SaveFlowTest {
    private val dispatcher = StandardTestDispatcher()
    private val models = mutableListOf<SaveViewModel>()
    private val web = AutofillTarget.Web("https://mail.example.org")

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun TestScope.model(b: FakeBackend, save: PendingSave?) =
        SaveViewModel(b, dispatcher, save).also {
            models += it
            advanceUntilIdle()
        }

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            body()
        } finally {
            models.forEach { it.viewModelScope.cancel() }
        }
    }

    @Test
    fun pendingSavesAreTakenOnceAndExpire() {
        val s = PendingSave(web, "alice", "pw")
        val token = PendingSaves.put(s, now = 0)
        assertEquals(32, token.length)
        assertNull(PendingSaves.take("other", now = 0))
        assertEquals(s, PendingSaves.take(token, now = 1))
        assertNull(PendingSaves.take(token, now = 1))
        val late = PendingSaves.put(s, now = 0)
        assertNull(PendingSaves.take(late, now = PendingSaves.TTL_MILLIS + 1))
        // A new request replaces an older one.
        val first = PendingSaves.put(s, now = 0)
        val second = PendingSaves.put(PendingSave(web, "bob", "pw2"), now = 0)
        assertNull(PendingSaves.take(first, now = 0))
        assertEquals("bob", PendingSaves.take(second, now = 0)?.username)
        assertFalse(s.toString().contains("pw"))
    }

    @Test
    fun withoutARequestTheActivityCloses() = test {
        val vm = model(FakeBackend(), null)
        assertEquals(SaveState.Phase.GONE, vm.state.value.phase)
        vm.saveNew()
        advanceUntilIdle()
        assertEquals("", vm.targetText)
    }

    /** Locked: unlock first; a login of the same target and user name may get the new password. */
    @Test
    fun unlockThenUpdateTheMatchingLogin() = test {
        val b = FakeBackend()
        val vm = model(b, PendingSave(web, "alice", "new"))
        assertEquals(SaveState.Phase.LOCKED, vm.state.value.phase)
        assertEquals("mail.example.org", vm.state.value.title)
        assertEquals("https://mail.example.org", vm.targetText)
        // Nothing is written before the unlock.
        vm.saveNew()
        vm.update("v:1")
        advanceUntilIdle()
        assertNull(b.saved)
        b.unlockError = ErrorCode.CANCELLED
        vm.unlock()
        advanceUntilIdle()
        assertEquals(AppViewModel.messageOf(ErrorCode.CANCELLED), vm.state.value.message)
        assertEquals(SaveState.Phase.LOCKED, vm.state.value.phase)
        b.unlockError = null
        vm.unlock()
        advanceUntilIdle()
        val s = vm.state.value
        assertEquals(SaveState.Phase.READY, s.phase)
        assertEquals(listOf("v:1"), s.matches.map { it.itemId })
        assertEquals("v", s.vaultId)
        vm.update("v:9")
        advanceUntilIdle()
        assertFalse(b.calls.any { it.startsWith("update-password") })
        vm.update("v:1")
        advanceUntilIdle()
        assertTrue("update-password v:1" in b.calls)
        assertEquals(SaveState.Phase.DONE, vm.state.value.phase)
    }

    /** Unlocked: a new login with the edited title in the chosen vault. */
    @Test
    fun saveANewLogin() = test {
        val b = FakeBackend().apply { unlock() }
        val vm = model(b, PendingSave(AutofillTarget.App("org.example.app"), "bob", "pw"))
        val s = vm.state.value
        assertEquals(SaveState.Phase.READY, s.phase)
        assertTrue(s.matches.isEmpty())
        assertEquals("org.example.app", s.title)
        vm.setVault("unknown")
        assertEquals("v", vm.state.value.vaultId)
        vm.setVault("v")
        vm.setTitle("  ")
        vm.saveNew()
        advanceUntilIdle()
        assertEquals(Triple("v", AutofillTarget.App("org.example.app") as AutofillTarget, "org.example.app"), b.saved)
        assertTrue("save org.example.app bob" in b.calls)
        assertEquals(SaveState.Phase.DONE, vm.state.value.phase)
        // After done, nothing more is written.
        vm.saveNew()
        advanceUntilIdle()
        assertEquals(1, b.calls.count { it.startsWith("save ") })
    }

    /** A lock takes away what came from the vault and offers the unlock again; the typed login can still be saved. */
    @Test
    fun aLockOffersTheUnlockAgain() = test {
        val b = FakeBackend().apply { unlock() }
        val vm = model(b, PendingSave(web, "alice", "new"))
        assertEquals(SaveState.Phase.READY, vm.state.value.phase)
        vm.setTitle("Post")
        b.lock()
        advanceUntilIdle()
        assertEquals(SaveState(SaveState.Phase.LOCKED, title = "Post"), vm.state.value)
        vm.unlock()
        advanceUntilIdle()
        assertEquals(SaveState.Phase.READY, vm.state.value.phase)
        vm.saveNew()
        advanceUntilIdle()
        assertEquals("Post", b.saved?.third)
        assertEquals(SaveState.Phase.DONE, vm.state.value.phase)
    }

    /** Locked or cancelled while the choices load: they do not show up afterwards. */
    @Test
    fun aLockOrCancelWhileLoadingShowsNothing() = test {
        val b = FakeBackend()
        var end: () -> Unit = {}
        b.duringCall = { end() }
        val io = StandardTestDispatcher(testScheduler)
        for (relock in listOf(false, true)) {
            val vm = SaveViewModel(b, io, PendingSave(web, "alice", "new")).also { models += it }
            end = {
                end = {}
                b.lock()
                if (relock) b.unlock()
            }
            vm.unlock()
            advanceUntilIdle()
            assertEquals(SaveState.Phase.LOCKED, vm.state.value.phase)
            assertTrue(vm.state.value.vaults.isEmpty() && vm.state.value.matches.isEmpty())
            assertFalse(vm.state.value.busy)
            b.lock()
        }
        val vm = SaveViewModel(b, io, PendingSave(web, "alice", "new")).also { models += it }
        end = { vm.cancel() }
        vm.unlock()
        advanceUntilIdle()
        assertEquals(SaveState.Phase.GONE, vm.state.value.phase)
    }

    @Test
    fun cancelDropsTheValues() = test {
        val b = FakeBackend().apply { unlock() }
        val vm = model(b, PendingSave(web, "alice", "pw"))
        vm.cancel()
        assertEquals(SaveState.Phase.GONE, vm.state.value.phase)
        vm.saveNew()
        advanceUntilIdle()
        assertNull(b.saved)
    }
}
