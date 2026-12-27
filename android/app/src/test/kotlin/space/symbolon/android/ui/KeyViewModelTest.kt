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
import space.symbolon.android.core.KeyAccess
import space.symbolon.android.ui.FakeBackend.Companion.KEY_PIN

/** Security keys: the sign-in of a new phone and a new key of the account (spec/05 SK-4, SK-7). */
@OptIn(ExperimentalCoroutinesApi::class)
class KeyViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private lateinit var b: FakeBackend
    private lateinit var vm: AppViewModel
    private val state get() = vm.state.value

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun test(kind: String, body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        b = FakeBackend(kind, withTotp = false)
        if (kind == "ready") b.unlock()
        vm = AppViewModel(b, dispatcher, now = { 0 })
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

    /** Runs [f] while the [n]th call from now runs. */
    private fun during(n: Int, f: AppViewModel.() -> Unit) {
        var left = n
        b.duringCall = { if (left-- == 0) vm.f() }
    }

    private fun TestScope.signIn() {
        go { chooseSetup(SetupStep.KeyForm) }
        go { startKeySignIn(" https://symbolon.example ", "alice ", "Pixel", "") }
        assertEquals(SetupStep.Key(), state.screen)
    }

    private fun TestScope.adding() {
        go { openDevices() }
        go { openAddKey() }
        assertEquals(AccountScreen.AddKey(), state.screen)
    }

    private fun added() = b.calls.count { it.startsWith("add-key") }

    @Test
    fun signsInWithThePinTheKeyAsksFor() = test("new") {
        signIn()
        assertTrue(b.calls.toString(), "key-sign-in https://symbolon.example alice Pixel ''" in b.calls)
        go { signInWithKey("") }
        assertEquals(SetupStep.Key(KeyStep(KeyPhase.PIN)), state.screen)
        go { signInWithKey("1357") }
        assertEquals(SetupStep.Key(KeyStep(KeyPhase.PIN, AppViewModel.messageOf(ErrorCode.PIN_INVALID))), state.screen)
        assertFalse(state.toString().contains("1357"))
        go { signInWithKey(KEY_PIN) }
        assertTrue("confirm" in b.calls) // the phone only reads: the confirmation opened by itself
        assertEquals("unconfirmed", state.sync?.device)
        assertFalse(state.toString().contains(KEY_PIN))
    }

    @Test
    fun saysWhatIsMissing() = test("new") {
        signIn()
        for ((access, text) in mapOf(KeyAccess.MISSING to AccountTexts.KEY_MISSING, KeyAccess.DENIED to AccountTexts.KEY_DENIED)) {
            b.keyAccess = access
            go { signInWithKey("") }
            assertEquals(SetupStep.Key(KeyStep(problem = text)), state.screen)
        }
        assertFalse("key" in b.calls)
        b.keyAccess = KeyAccess.READY
        for (code in listOf(ErrorCode.UNKNOWN, ErrorCode.SECURITY_KEY)) { // unplugged, or not touched
            b.keyError = code
            go { signInWithKey("") }
            assertEquals(SetupStep.Key(KeyStep(problem = AppViewModel.messageOf(ErrorCode.SECURITY_KEY))), state.screen)
        }
    }

    @Test
    fun aSignInThatIsGoneStartsAnew() = test("new") {
        signIn()
        b.cancelSetup()
        go { signInWithKey("") }
        assertEquals(Screen.Setup, state.screen)
        assertEquals(AccountTexts.KEY_ENDED, state.message)
        signIn()
        b.keyError = ErrorCode.INTEGRITY
        go { signInWithKey("") }
        assertEquals(Screen.Setup, state.screen)
        assertEquals(AppViewModel.messageOf(ErrorCode.INTEGRITY), state.message)
        signIn()
        b.keyError = ErrorCode.UNAVAILABLE // after the join: the phone has its account
        b.failsLate = true
        go { signInWithKey("") }
        assertEquals(Screen.Locked, state.screen)
    }

    @Test
    fun aCancelledSignInLeadsToTheChoice() = test("new") {
        signIn()
        go { back() }
        assertEquals(Screen.Setup, state.screen)
        signIn()
        during(0) { cancelKey() } // the system asks
        go { signInWithKey("") }
        assertEquals(Screen.Setup, state.screen)
        assertFalse("key" in b.calls)
        signIn()
        b.keyError = ErrorCode.CANCELLED
        during(1) { cancelKey() } // the key waits
        go { signInWithKey("") }
        assertEquals(Screen.Setup, state.screen)
        assertEquals(null, state.message)
    }

    @Test
    fun addsAKey() = test("ready") {
        adding()
        go { addKey(" YubiKey ", "") }
        assertEquals(AccountScreen.AddKey(KeyStep(KeyPhase.PIN)), state.screen)
        go { addKey(" YubiKey ", KEY_PIN) }
        assertEquals(AccountScreen.Devices, state.screen)
        assertEquals(AccountTexts.KEY_ADDED, state.message)
        assertTrue("add-key 'YubiKey' false" in b.calls)
        assertEquals("Security Key", AccountTexts.device(state.report!!.devices.last()))
        go { addKey("YubiKey", KEY_PIN) } // not on its page
        assertEquals(1, added())
    }

    private fun TestScope.unconfirmed() {
        b.keyUnconfirmed = true
        go { addKey("YubiKey", KEY_PIN) }
        assertEquals(AccountConfirm.Unconfirmed("YubiKey"), state.confirm)
        assertEquals(0, added())
        assertFalse(state.toString().contains(KEY_PIN))
    }

    /** Only the user's yes adds a key nobody vouches for, and only that one try (spec/05 SK-4a). */
    @Test
    fun anUnconfirmedKeyNeedsAYes() = test("ready") {
        adding()
        unconfirmed()
        go { dismissConfirm() }
        val refused = AppViewModel.messageOf(ErrorCode.KEY_UNCONFIRMED)
        assertEquals(AccountScreen.AddKey(KeyStep(problem = refused)), state.screen)
        unconfirmed() // the next try asks again
        b.keyAccess = KeyAccess.MISSING
        go { confirm() }
        assertEquals(AccountScreen.AddKey(KeyStep(problem = AccountTexts.KEY_MISSING)), state.screen)
        b.keyAccess = KeyAccess.READY
        unconfirmed() // the yes was for the key that is gone
        go { confirm() }
        assertEquals(AccountScreen.AddKey(KeyStep(KeyPhase.PIN, anyway = true)), state.screen)
        go { addKey("YubiKey", "1357") }
        assertEquals(KeyStep(KeyPhase.PIN, AppViewModel.messageOf(ErrorCode.PIN_INVALID), true),
            (state.screen as AccountScreen.AddKey).step)
        go { addKey("YubiKey", KEY_PIN) }
        assertTrue("add-key 'YubiKey' true" in b.calls)
        assertEquals(AccountScreen.Devices, state.screen)
    }

    /** The key decides whether a cancellation came in time: until it has, the page says so and stays. */
    @Test
    fun aCancellationWaitsForTheKey() = test("ready") {
        adding()
        val seen = mutableListOf<Screen>()
        b.keyError = ErrorCode.CANCELLED
        during(1) { cancelKey(); seen += state.value.screen }
        go { addKey("YubiKey", KEY_PIN) }
        assertEquals(AccountScreen.AddKey(KeyStep(KeyPhase.TOUCH)), seen.single())
        assertTrue("cancel-key" in b.calls)
        assertEquals(AccountScreen.Devices, state.screen)
        assertEquals(null, state.message)
        b.keyError = null
        go { openAddKey() }
        during(1) { cancelKey() } // too late: the key is in the account
        go { addKey("YubiKey", KEY_PIN) }
        assertEquals(AccountTexts.KEY_ADDED, state.message)
        assertEquals(3, state.report!!.devices.size)
    }

    /** A page left while the system asked does nothing, also when it is open again. */
    @Test
    fun aKeyAllowedTooLateIsNotUsed() = test("ready") {
        adding()
        during(0) { cancelKey() }
        go { addKey("YubiKey", KEY_PIN) }
        assertEquals(AccountScreen.Devices, state.screen)
        assertFalse("key" in b.calls)
        go { openAddKey() }
        assertEquals(AccountScreen.AddKey(), state.screen)
    }

    @Test
    fun aLockWhileTheKeyWorksIsSaid() = test("ready") {
        adding()
        b.keyError = ErrorCode.LOCKED
        during(1) { b.lock() }
        go { addKey("YubiKey", KEY_PIN) }
        assertEquals(Screen.Locked, state.screen)
        assertEquals(AccountTexts.KEY_CUT_OFF, state.message)
    }
}
