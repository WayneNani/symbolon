package space.symbolon.android.push

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import space.symbolon.android.core.AgentHint
import space.symbolon.android.core.AgentRequests
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.LockState
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.ui.FakeBackend

/**
 * The job of a ping (spec/17 NT-12, NT-13, NT-24; spec/23 §5): locked, at most the hint of the ping; unlocked, the
 * normal sync and then the question whether an agent request this device checked is open.
 */
class PushSyncTest {
    private val store = MemoryPushStore()

    @Test
    fun lockedSyncsNothing() {
        val b = FakeBackend().apply { agents = listOf(FakeBackend.proxyRequest) }
        assertEquals(PushOutcome(true, null), PushSync.run(b, store))
        assertEquals(0, b.pushes)
        assertEquals(0, b.agentListings)
    }

    @Test
    fun lockedNamesTheRequestOfTheHint() {
        val b = FakeBackend()
        store.slot = ByteArray(WebPush.SLOT_SIZE) { 1 }
        assertEquals(PushOutcome(true, null), PushSync.run(b, store)) // no table yet
        store.hints = b.hintTable
        assertEquals(PushOutcome(true, b.hint), PushSync.run(b, store))
        store.slot = ByteArray(WebPush.SLOT_SIZE)
        assertEquals(PushOutcome(true, null), PushSync.run(b, store))
        assertEquals(0, b.pushes)
    }

    @Test
    fun theSyncFindsAnAgentRequest() {
        val b = FakeBackend().apply { lockState.value = LockState.UNLOCKED }
        store.slot = ByteArray(WebPush.SLOT_SIZE) { 1 }
        store.hints = b.hintTable
        assertEquals(PushOutcome(false, null), PushSync.run(b, store)) // the checked list counts, not the hint
        assertEquals(1, b.pushes)
        b.agents = listOf(FakeBackend.totpRequest, FakeBackend.proxyRequest)
        assertEquals(PushOutcome(false, AgentHint("claude-ci", "PyPI", "pypi.org", "", "R2D2-C3P0")), PushSync.run(b, store))
        assertEquals(2, b.pushes)
    }

    @Test
    fun aPingDuringASyncIsFollowedByOneMore() {
        val run = SyncRun()
        assertFalse(run.follow())
        run.begin()
        assertTrue(run.follow())
        assertTrue(run.follow())
        assertTrue(run.end())
        run.begin()
        assertFalse(run.end())
        assertFalse(run.follow())
    }

    @Test
    fun aFailedListingIsNoRequest() {
        val failing = object : VaultBackend by FakeBackend() {
            override fun pushReceived() {
                throw BackendException(ErrorCode.UNAVAILABLE)
            }

            override fun agentRequests(): AgentRequests {
                throw BackendException(ErrorCode.UNAVAILABLE)
            }
        }
        assertEquals(PushOutcome(false, null), PushSync.run(failing, store))
    }
}
