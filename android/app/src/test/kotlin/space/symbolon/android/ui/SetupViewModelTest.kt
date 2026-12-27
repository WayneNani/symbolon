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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.ui.FakeBackend.Companion.FINGERPRINT
import space.symbolon.android.ui.FakeBackend.Companion.sheet

/** A new account and the recovery of an old one (spec/05 §1, §4), up to the open vault. */
@OptIn(ExperimentalCoroutinesApi::class)
class SetupViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private val b = FakeBackend("new", withTotp = false)
    private val vm by lazy { AppViewModel(b, dispatcher, now = { 0 }) }
    private val state get() = vm.state.value

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            go {}
            body()
        } finally {
            vm.viewModelScope.cancel()
        }
    }

    private fun TestScope.go(f: AppViewModel.() -> Unit) {
        vm.f()
        advanceUntilIdle()
    }

    private fun TestScope.create() {
        go { chooseSetup(SetupStep.Create) }
        go { startAccount(" https://symbolon.example ", "alice ", "Pixel", "", " token ") }
    }

    private fun TestScope.recover() {
        go { chooseSetup(SetupStep.Recover) }
        go { startRecovery("https://symbolon.example", "alice", "Pixel", "passkey.example.org") }
    }

    @Test
    fun createsAnAccountAfterACodeWasTypedBack() = test {
        go { startAccount("https://symbolon.example", "alice", "Pixel", "", "token") } // not on its screen
        assertTrue(b.calls.isEmpty())
        b.setupError = ErrorCode.INVALID
        create()
        assertEquals(SetupStep.Create, state.screen) // the form stays with what was typed
        assertEquals(AccountTexts.CREATE_INVALID, state.message)
        b.setupError = null
        go { startAccount("https://symbolon.example", "alice", "Pixel", "", "token") }
        assertTrue(b.calls.toString(), "account https://symbolon.example alice Pixel '' token" in b.calls)
        assertEquals(sheet.codes, (state.screen as SetupStep.Codes).sheet.codes)
        assertEquals(null, state.message)
        assertFalse(state.toString(), state.toString().contains(sheet.codes[0]))
        go { confirmAccount("falsch") }
        assertEquals(AccountTexts.wrongCode(2), state.message)
        assertTrue(state.screen is SetupStep.Codes)
        go { confirmAccount(" ${sheet.codes[3]} ") }
        assertEquals(Screen.Vault, state.screen)
        assertEquals(AccountTexts.CREATED, state.message)
        assertEquals(1, state.items.size)
    }

    @Test
    fun threeWrongCodesCreateNothing() = test {
        create()
        repeat(3) { go { confirmAccount("falsch") } }
        assertEquals(Screen.Setup, state.screen)
        assertEquals(AccountTexts.CREATE_DROPPED, state.message)
    }

    /** The core drops the account with every failure after the right code, so its codes must not stay. */
    @Test
    fun aRefusedAccountStartsAnew() = test {
        create()
        b.setupError = ErrorCode.INVALID
        go { confirmAccount(sheet.codes[0]) }
        assertEquals(Screen.Setup, state.screen)
        assertEquals(AccountTexts.CREATE_REFUSED, state.message)
    }

    @Test
    fun leavingDropsWhatWasStarted() = test {
        create()
        go { back() }
        assertEquals(Screen.Setup, state.screen)
        assertTrue("cancel-setup" in b.calls)
        go { confirmAccount(sheet.codes[0]) }
        assertEquals(Screen.Setup, state.screen)
        // While the server is asked, back waits: the answer would come after the end.
        vm.chooseSetup(SetupStep.Create)
        b.duringCall = { vm.back() }
        go { startAccount("https://symbolon.example", "alice", "Pixel", "", "token") }
        assertTrue(state.screen is SetupStep.Codes)
    }

    @Test
    fun recoversAndConfirmsFirst() = test {
        recover()
        assertTrue(b.calls.toString(), "recover https://symbolon.example alice Pixel 'passkey.example.org'" in b.calls)
        assertEquals(SetupStep.Compare(FINGERPRINT), state.screen)
        assertFalse(state.toString().contains(FINGERPRINT))
        go { finishRecovery("falsch") }
        assertEquals(SetupStep.Compare(FINGERPRINT), state.screen)
        assertEquals(AccountTexts.CODE_INVALID, state.message)
        b.setupError = ErrorCode.CANCELLED // the prompt of the system closed
        go { finishRecovery(sheet.codes[0]) }
        assertEquals(SetupStep.Compare(FINGERPRINT), state.screen)
        b.setupError = null
        go { finishRecovery(sheet.codes[0]) }
        assertTrue("confirm" in b.calls) // the phone only reads: the confirmation opened by itself
        assertEquals("unconfirmed", state.sync?.device)
    }

    /** After the join the phone has a device, even when the unlock right after it failed. */
    @Test
    fun aRecoveryThatFailedLateShowsTheLockScreen() = test {
        recover()
        b.setupError = ErrorCode.UNAVAILABLE
        b.failsLate = true
        go { finishRecovery(sheet.codes[0]) }
        assertEquals(Screen.Locked, state.screen)
        assertEquals(AppViewModel.messageOf(ErrorCode.UNAVAILABLE), state.message)
    }

    @Test
    fun aRecoveryThatFailedEarlyStartsAnew() = test {
        recover()
        b.setupError = ErrorCode.UNAVAILABLE
        go { finishRecovery(sheet.codes[0]) }
        assertEquals(Screen.Setup, state.screen)
        recover() // fails as well: the form stays
        assertEquals(SetupStep.Recover, state.screen)
    }
}
