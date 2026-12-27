package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
import java.time.LocalDate
import java.time.ZoneId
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
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.OwnAccessRequest
import space.symbolon.android.core.WaitingChange
import space.symbolon.android.ui.FakeBackend.Companion.urgent
import space.symbolon.android.ui.FakeBackend.Companion.vain
import space.symbolon.android.ui.FakeBackend.Companion.waits
import space.symbolon.android.ui.FakeBackend.Companion.wish

/** Requests for access and the release of a vault (spec/15, spec/03 AN-4): an answer counts for what was on screen. */
@OptIn(ExperimentalCoroutinesApi::class)
class AccessViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private val b = FakeBackend(withTotp = false).apply { extraAlerts = listOf(wish, urgent, vain, waits) }
    private val vm by lazy { AppViewModel(b, dispatcher, now = { 0 }) }
    private val state get() = vm.state.value

    /** The answers the core got. */
    private val answers get() = b.calls.filter { it.substringBefore(' ') in setOf("grant", "deny", "object", "release", "request") }

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            b.unlock()
            go { openAlerts() }
            assertEquals(Screen.Alerts, state.screen)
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
    fun endsAreCountedFromNow() {
        assertEquals("", End.Never.until(5))
        assertEquals("1970-01-02T00:00:00Z", End.Days(1).until(999))
        assertEquals("1970-01-01T00:00:01Z", End.At("1970-01-01T00:00:01Z").until(999))
        assertNull(End.At("1970-01-01T00:00:01Z").until(1000))
        assertEquals(End.At("2026-12-31T22:59:59Z"), End.of(LocalDate.of(2026, 12, 31), ZoneId.of("Europe/Berlin")))
    }

    @Test
    fun grantsLessThanWasAsked() = test {
        go { openGrant(wish) }
        assertEquals(AlertScreen.Grant(wish, End.At("2099-01-03T14:00:00Z")), state.screen)
        go { grant("read", End.At("1970-01-01T00:00:00Z")) }
        assertEquals(AccessTexts.END_OVER, state.sharing.problem)
        assertTrue(answers.isEmpty())
        go { grant("read", End.Days(7)) }
        assertEquals(listOf("grant p r1 hash1 read 1970-01-08T00:00:00Z"), answers)
        assertEquals(SharingTexts.added("tom", "Projekt"), state.message)
        assertEquals(Screen.Alerts, state.screen)
        assertFalse(open(wish))
    }

    /** An end that is over is not offered again; one that was never asked for stays none. */
    @Test
    fun startsWithAnEndAhead() = test {
        fun until(end: String) = wish.copy(request = wish.request!!.copy(until = end))
        for ((asked, start) in mapOf("1969-12-31T00:00:00Z" to End.Days(1), "" to End.Never)) {
            b.extraAlerts = listOf(until(asked))
            go { openAlerts() }
            go { openGrant(until(asked)) }
            assertEquals(start, (state.screen as AlertScreen.Grant).end)
            go { back() }
            assertEquals(Screen.Alerts, state.screen)
        }
    }

    /** Another request took the place of the one on screen: it gets no answer, and the alerts show it. */
    @Test
    fun answersOnlyTheRequestShown() = test {
        go { openGrant(wish) }
        val other = wish.copy(detail = "Anderes", request = wish.request!!.copy(hash = "hash9", role = "read"))
        b.extraAlerts = listOf(other)
        b.requestAnswerError = ErrorCode.UNAVAILABLE
        go { grant("write", End.Never) } // the form stays, over a list that has the other one now
        assertTrue(other in state.alerts)
        b.requestAnswerError = null
        go { grant("write", End.Never) }
        assertEquals(List(2) { "grant p r1 hash1 write" }, answers)
        assertEquals(AccessTexts.GRANT_CHANGED, state.message)
        assertEquals(Screen.Alerts, state.screen)
        assertTrue(other in state.alerts)
        go { openGrant(wish) } // the tap on the card from before
        go { askRefuse(wish) }
        assertEquals(Screen.Alerts, state.screen)
        assertNull(state.confirm)
    }

    @Test
    fun aFailureKeepsTheFormAndLoadsTheAlerts() = test {
        go { openGrant(wish) }
        b.requestAnswerError = ErrorCode.UNAVAILABLE
        b.extraAlerts = b.extraAlerts - urgent
        go { grant("read", End.Never) }
        assertTrue(state.screen is AlertScreen.Grant)
        assertEquals(AppViewModel.messageOf(ErrorCode.UNAVAILABLE), state.message)
        assertFalse(open(urgent))
        b.requestAnswerError = ErrorCode.NOT_FOUND
        go { grant("read", End.Never) }
        assertEquals(Screen.Alerts, state.screen)
    }

    @Test
    fun deniesARequest() = test {
        go { askRefuse(wish) }
        assertTrue(answers.isEmpty())
        go { confirm() }
        assertEquals(listOf("deny p r1"), answers)
        assertEquals(AccessTexts.denied("tom"), state.message)
        assertFalse(open(wish))
        go { askRefuse(urgent) }
        b.extraAlerts = emptyList()
        go { confirm() } // gone meanwhile
        assertEquals(AppViewModel.messageOf(ErrorCode.NOT_FOUND), state.message)
        assertFalse(open(urgent))
    }

    /** The objection ends the setup, and shows what was readable if the access had begun. */
    @Test
    fun objectsToAnEmergency() = test {
        go { askRefuse(urgent) }
        go { confirm() }
        assertEquals("object p c3", answers.last())
        assertEquals(AccessTexts.objected("kim"), state.message)
        assertNull(state.removed)
        b.extraAlerts = listOf(urgent)
        b.seenInEmergency = b.exposed
        go { openAlerts() }
        go { askRefuse(urgent) }
        go { confirm() }
        assertEquals(Removed("kim", b.exposed), state.removed)
    }

    /** Nobody gets in by an emergency request without a setup: it can only be deleted. */
    @Test
    fun anEmergencyWithoutASetupIsOnlyDenied() = test {
        go { openGrant(vain) }
        assertEquals(Screen.Alerts, state.screen)
        go { askRefuse(vain) }
        assertEquals("Ablehnen", AccessTexts.refuseQuestion(state.confirm as RefuseRequest).third)
        go { confirm() }
        assertEquals(listOf("deny p r3"), answers)
    }

    @Test
    fun releasesWhatWasShown() = test {
        go { openRelease(waits) }
        assertEquals(AlertScreen.Release(waits, b.release), state.screen)
        b.release = b.release.copy(changes = b.release.changes + WaitingChange(13, "kim"))
        go { release() }
        assertTrue("another one than shown", answers.isEmpty())
        assertEquals(AccessTexts.RELEASE_CHANGED, state.message)
        assertEquals(Screen.Alerts, state.screen)
        go { openRelease(waits) }
        go { release() }
        assertEquals(listOf("release waits:h"), answers)
        assertEquals(AccessTexts.RELEASED, state.message)
        assertFalse(open(waits))
        go { openRelease(waits) }
        assertEquals(Screen.Alerts, state.screen)
    }

    @Test
    fun onlyAnotherAdminMayRelease() = test {
        b.release = b.release.copy(allowed = false)
        go { openRelease(waits) }
        go { release() }
        assertTrue(answers.isEmpty())
        assertTrue(state.screen is AlertScreen.Release)
    }

    @Test
    fun asksForAccess() = test {
        val own = OwnAccessRequest("p2", true, "read", "", "")
        b.ownRequests = listOf(own)
        b.orgs = listOf(FakeBackend.familyOrg)
        go { openOrgs() }
        val page = state.screen
        go { openRequestAccess() }
        assertEquals(OrgScreen.Request(page), state.screen)
        assertEquals(listOf(own), state.sharing.requests)
        b.sharingError = ErrorCode.NOT_FOUND
        go { requestAccess(" p ", "write", End.Days(7), " Umzug ", false) }
        assertEquals(AccessTexts.REQUEST_REFUSED, state.sharing.problem)
        b.sharingError = null
        b.calls.clear()
        go { requestAccess("p", "read", End.Never, "ü".repeat(129), false) } // 258 bytes
        assertTrue(answers.isEmpty())
        go { requestAccess(" p ", "write", End.Days(7), " Umzug ", false) }
        assertEquals(listOf("request p write '1970-01-08T00:00:00Z' 'Umzug' false"), answers)
        assertEquals(page, state.screen)
        assertEquals(AccessTexts.REQUESTED, state.message)
        go { openRequestAccess() }
        go { requestAccess("p", "read", End.Days(7), "", true) } // the admins set the end of an emergency
        assertEquals("request p read '' '' true", answers.last())
    }

    /** The core counts the bytes of the composed text. */
    @Test
    fun countsAReasonAsTheCoreDoes() {
        assertFalse(reasonTooLong("u\u0308".repeat(128)))
        assertTrue(reasonTooLong("ü".repeat(128) + "a"))
        assertFalse(reasonTooLong(" " + "a".repeat(256) + " "))
    }

    /** What asks, what was asked and the form are gone with a lock. */
    @Test
    fun aLockDropsTheForms() = test {
        for (f in listOf<AppViewModel.() -> Unit>({ openGrant(wish) }, { openRelease(waits) }, { askRefuse(urgent) })) {
            go { openAlerts() }
            go(f)
            assertTrue(state.screen is AlertScreen || state.confirm != null)
            assertFalse(state.toString(), state.toString().contains("tom") || state.toString().contains("Haushalt"))
            b.lock()
            advanceUntilIdle()
            assertEquals(Screen.Locked, state.screen)
            assertEquals(state.locked(), state)
            go { grant("read", End.Never) }
            go { release() }
            go { confirm() }
            assertTrue(answers.isEmpty())
            go { unlock() }
        }
    }
}
