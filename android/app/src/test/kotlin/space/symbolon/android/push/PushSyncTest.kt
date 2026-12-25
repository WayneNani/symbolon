package space.symbolon.android.push

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import space.symbolon.android.core.AgentRequest
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.LockState
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.ui.FakeBackend

/**
 * The job of a ping (spec/17 NT-12, NT-13; spec/23 §5): locked, only the content-free notification; unlocked, the
 * normal sync and then the question whether an agent request this device checked is open.
 */
class PushSyncTest {
    @Test
    fun lockedShowsOnlyTheContentFreeNotification() {
        val b = FakeBackend().apply { agents = listOf(FakeBackend.proxyRequest) }
        assertEquals(PushOutcome.LOCKED, PushSync.run(b))
        assertEquals(0, b.pushes)
        assertEquals(0, b.agentListings)
    }

    @Test
    fun theSyncFindsAnAgentRequest() {
        val b = FakeBackend().apply { lockState.value = LockState.UNLOCKED }
        assertEquals(PushOutcome.SYNCED, PushSync.run(b))
        assertEquals(1, b.pushes)
        b.agents = listOf(FakeBackend.totpRequest)
        assertEquals(PushOutcome.AGENT_REQUEST, PushSync.run(b))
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

            override fun agentRequests(): List<AgentRequest> {
                throw BackendException(ErrorCode.UNAVAILABLE)
            }
        }
        assertEquals(PushOutcome.SYNCED, PushSync.run(failing))
    }
}
