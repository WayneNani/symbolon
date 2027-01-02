package space.symbolon.android.credentials

import androidx.lifecycle.viewModelScope
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import space.symbolon.android.autofill.BrowserAllowlist
import space.symbolon.android.autofill.CallerSigners
import space.symbolon.android.autofill.TargetResolver
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.PasskeyChoice
import space.symbolon.android.core.PasskeyRequest
import space.symbolon.android.platform.Purpose
import space.symbolon.android.ui.AppViewModel
import space.symbolon.android.ui.FakeBackend

/** Passkeys of websites on Android (spec/29). */
@OptIn(ExperimentalCoroutinesApi::class)
class PasskeyFlowTest {
    private val dispatcher = StandardTestDispatcher()
    private val models = mutableListOf<PasskeyViewModel>()
    private val signIns = mutableListOf<SignInViewModel>()
    private val request = PasskeyRequest("{}", "https://www.example.org", ByteArray(32))

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun TestScope.model(b: FakeBackend) = PasskeyViewModel(b, dispatcher, request).also {
        models += it
        advanceUntilIdle()
    }

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            body()
        } finally {
            (models + signIns).forEach { it.viewModelScope.cancel() }
        }
    }

    private val PasskeyViewModel.phase get() = state.value.phase

    /** PA-8: the whole way from what the system says about a caller to the request for the core. */
    @Test
    fun rulePa8OnlyAListedBrowserWithItsSignatureAnOriginAndAHash() {
        val chrome = BrowserAllowlist.BROWSERS.getValue("com.android.chrome").single()
        val hash = ByteArray(32) { 7 }
        fun ask(pkg: String = "com.android.chrome", origin: String? = "https://www.example.org", signer: String = chrome,
            clientDataHash: ByteArray? = hash): PasskeyRequest? {
            val target = TargetResolver.resolveCaller(pkg, { origin }, "space.symbolon.android") { CallerSigners(listOf(signer), false) }
            return passkeyRequest(target, "{}", clientDataHash)
        }
        val r = ask()!!
        assertEquals("{}" to "https://www.example.org", r.options to r.origin)
        assertArrayEquals(hash, r.clientDataHash)
        assertNull("another package, even with the signature of a browser", ask(pkg = "com.evil.game"))
        assertNull("this app", ask(pkg = "space.symbolon.android"))
        assertNull("another signature", ask(signer = "AA:".repeat(31) + "AA"))
        assertNull("the signature of another browser", ask(signer = BrowserAllowlist.BROWSERS.getValue("org.mozilla.firefox").first()))
        assertNull("no origin", ask(origin = null))
        assertNull("an origin that is none", ask(origin = "android:apk-key-hash:AAAA"))
        assertNull("no hash", ask(clientDataHash = null))
    }

    /** PA-12: the prompt names the page, the account and the vault. PA-8, PA-11: what there is to mind before. */
    @Test
    fun whatTheUserReads() {
        val offer = FakeBackend().passkeys!!
        val (own, foreign) = offer.choices
        assertEquals(Purpose("Bei www.example.org anmelden", "alice · Persönlich"), signInPurpose(offer, own))
        assertEquals("(ohne Titel) · Familie", signInPurpose(offer, foreign).subtitle)
        val warning = "Andere können oder konnten in „Familie“ schreiben. Prüfe, ob das dein Konto ist."
        assertEquals(emptyList<String>(), signInNotes(offer, own))
        assertEquals(emptyList<String>(), signInNotes(offer.copy(host = "example.org"), own))
        assertEquals(listOf(warning), signInNotes(offer, foreign))
        val elsewhere = "Der Passkey gehört zu example.org, einer anderen Adresse."
        assertEquals(listOf(elsewhere), signInNotes(offer.copy(host = "notexample.org"), own))
        assertEquals(listOf(elsewhere, warning), signInNotes(offer.copy(host = "example.com"), foreign))
        val creation = FakeBackend().creation!!
        assertEquals(Purpose("Passkey für example.org speichern", "alice"), savePurpose(creation))
        assertEquals("Mail" to "Vorhandener Eintrag · alice · Persönlich", textsOf(creation.items[0], false))
        assertEquals("(ohne Titel)" to "Vorhandener Eintrag · Familie", textsOf(creation.items[1], false))
        assertEquals("Neuer Eintrag" to "Tresor: Familie", textsOf(creation.vaults[1], true))
    }

    private fun TestScope.signIn(b: FakeBackend, itemId: String = "v:1", credentialId: String = "k1") =
        SignInViewModel(b, dispatcher, request, itemId, credentialId).also {
            signIns += it
            runCurrent()
        }

    private val signed = "passkey-sign-in https://www.example.org"

    /** With nothing to mind there is no page; the unlock before is not for this sign-in (PA-5). */
    @Test
    fun rulePa5SignInWithoutAPage() = test {
        val b = FakeBackend()
        var asked: Purpose? = null
        b.duringCall = { asked = signIns.lastOrNull()?.purpose }
        val vm = signIn(b)
        assertEquals(SignInState(busy = false, response = """{"id":"k1"}"""), vm.state.value.copy(busy = false))
        assertEquals(listOf("unlock", "$signed k1"), b.calls)
        assertNull(vm.purpose)
        // The prompt says what it is for.
        val second = SignInViewModel(b, dispatcher, request, "v:1", "k1").also { signIns += it }
        runCurrent()
        assertEquals("Bei www.example.org anmelden", asked?.title)
        assertNull(second.purpose)
    }

    /** PA-11: a passkey that others may have put there is not signed with before the user has read that and said yes. */
    @Test
    fun rulePa11NothingIsSignedWithoutAYes() = test {
        val b = FakeBackend()
        val vm = signIn(b, "f:2", "k2")
        val (own, foreign) = b.passkeys!!.choices
        val q = SignInState.Question(b.passkeys!!, foreign, signInNotes(b.passkeys!!, foreign))
        assertEquals(SignInState(q, armed = false, busy = false), vm.state.value)
        // The tap that was meant for the system's list.
        vm.confirm()
        advanceTimeBy(AppViewModel.AGENT_ARM_MS - 1)
        vm.confirm()
        runCurrent()
        assertEquals(listOf("unlock"), b.calls)
        advanceTimeBy(2)
        assertEquals(SignInState(q, armed = true, busy = false), vm.state.value)
        advanceTimeBy(60_000)
        assertEquals(listOf("unlock"), b.calls)
        vm.confirm()
        vm.confirm()
        runCurrent()
        assertEquals(listOf("unlock", "$signed k2"), b.calls)
        assertEquals("""{"id":"k2"}""", vm.state.value.response)
        vm.confirm()
        runCurrent()
        assertEquals(2, b.calls.size)
        // PA-8: another domain is something to mind as well.
        b.passkeys = b.passkeys!!.copy(host = "example.com")
        val other = signIn(b)
        assertEquals(own, other.state.value.question?.choice)
        assertEquals(2, b.calls.size)
    }

    /** A lock takes the page away and ends the sign-in; so does a passkey that is gone, or a refused prompt. */
    @Test
    fun whatEndsASignIn() = test {
        val b = FakeBackend().apply { unlock() }
        val page = signIn(b, "f:2", "k2")
        advanceTimeBy(AppViewModel.AGENT_ARM_MS + 1)
        b.lock()
        runCurrent()
        assertEquals(ErrorCode.LOCKED to null, page.state.value.run { failure to question })
        page.confirm()
        b.unlock()
        for ((item, credential) in listOf("v:1" to "k2", "x" to "k1")) assertEquals(ErrorCode.NOT_FOUND, signIn(b, item, credential).state.value.failure)
        b.passkeys = null
        assertEquals(ErrorCode.NOT_FOUND, signIn(b).state.value.failure)
        b.lock()
        b.unlockError = ErrorCode.CANCELLED
        assertEquals(ErrorCode.CANCELLED, signIn(b).state.value.failure)
        assertEquals(emptyList<String>(), b.calls.filter { it.startsWith(signed) })
    }

    /** A lock while the list loads: the page does not come up afterwards, and nothing is signed. */
    @Test
    fun aLockBeforeThePage() = test {
        for (credential in listOf("v:1" to "k1", "f:2" to "k2")) {
            val b = FakeBackend().apply { unlock() }
            b.duringCall = { b.lock() }
            val vm = signIn(b, credential.first, credential.second)
            advanceTimeBy(AppViewModel.AGENT_ARM_MS + 1)
            assertEquals(SignInState(failure = ErrorCode.LOCKED), vm.state.value)
            assertEquals(emptyList<String>(), b.calls.filter { it.startsWith(signed) })
        }
    }

    /** Locked: nothing of the vault before the unlock, which does not save; then the fitting login is chosen. */
    @Test
    fun unlockChooseAndSave() = test {
        val b = FakeBackend()
        val vm = model(b)
        assertEquals(PasskeyState(PasskeyState.Phase.LOCKED), vm.state.value)
        assertEquals("www.example.org", vm.host)
        vm.save()
        advanceUntilIdle()
        b.unlockError = ErrorCode.CANCELLED
        vm.unlock()
        advanceUntilIdle()
        assertEquals(PasskeyState(PasskeyState.Phase.LOCKED, message = AppViewModel.messageOf(ErrorCode.CANCELLED)), vm.state.value)
        b.unlockError = null
        vm.unlock()
        advanceUntilIdle()
        assertEquals(PasskeyState(PasskeyState.Phase.READY, b.creation, "v:1"), vm.state.value)
        assertEquals(listOf("unlock", "unlock"), b.calls)
        vm.choose("unknown")
        assertEquals("v:1", vm.state.value.target)
        vm.choose("f")
        var asked: Purpose? = null
        b.duringCall = { asked = vm.purpose }
        vm.save()
        advanceUntilIdle()
        assertEquals("passkey-save f", b.calls.last())
        assertEquals(savePurpose(b.creation!!), asked)
        assertNull(vm.purpose)
        assertEquals(PasskeyState.Phase.DONE to """{"id":"new"}""", vm.phase to vm.state.value.response)
        // The answer stays, and nothing is saved twice.
        b.lock()
        vm.save()
        advanceUntilIdle()
        assertEquals(PasskeyState.Phase.DONE to 1, vm.phase to b.calls.count { it.startsWith("passkey-save") })
    }

    /** Without a fitting login the first vault is chosen that nobody else reads, else none (PA-11); what is not for this app and what the page knows ends at once. */
    @Test
    fun whatThePageGets() = test {
        val b = FakeBackend().apply { unlock() }
        val offer = b.creation!!
        b.creation = offer.copy(items = offer.items.drop(1))
        assertEquals("v", model(b).state.value.target)
        b.creation = offer.copy(items = offer.items.drop(1), vaults = offer.vaults.drop(1))
        assertEquals(PasskeyState.Phase.READY to "", model(b).state.value.run { phase to target })
        b.creation = offer.copy(excluded = true, existing = b.passkeys!!.choices[0])
        assertEquals(PasskeyState.Phase.KNOWN, model(b).phase)
        b.creation = null
        assertEquals(PasskeyState.Phase.NOTHING, model(b).phase)
    }

    /** PA-9: after an error the same question is asked again, which finds a passkey that arrived after all. */
    @Test
    fun rulePa9TryAgainAfterAnError() = test {
        val b = FakeBackend().apply { unlock() }
        val vm = model(b)
        b.savePasskeyError = ErrorCode.UNAVAILABLE
        vm.save()
        advanceUntilIdle()
        assertEquals(PasskeyState.Phase.UNSAVED to AppViewModel.messageOf(ErrorCode.UNAVAILABLE), vm.phase to vm.state.value.message)
        assertEquals(1, b.openPasskeys)
        b.savePasskeyError = null
        vm.save()
        advanceUntilIdle()
        assertEquals(PasskeyState.Phase.DONE, vm.phase)
        assertEquals(listOf("passkey-save v:1", "passkey-save v:1"), b.calls.takeLast(2))
        assertEquals(0, b.openPasskeys)
    }

    /** A changed target or a refused prompt leads back to the choice, which stays where it can. */
    @Test
    fun theChoiceIsAskedAnew() = test {
        val b = FakeBackend().apply { unlock() }
        val vm = model(b)
        val offer = b.creation!!
        vm.choose("v")
        b.savePasskeyError = ErrorCode.CANCELLED
        vm.save()
        advanceUntilIdle()
        assertEquals(PasskeyState(PasskeyState.Phase.READY, offer, "v", message = AppViewModel.messageOf(ErrorCode.CANCELLED)), vm.state.value)
        b.creation = offer.copy(vaults = offer.vaults.drop(1))
        b.savePasskeyError = ErrorCode.NOT_FOUND
        vm.save()
        advanceUntilIdle()
        assertEquals(PasskeyState.Phase.READY to "v:1", vm.phase to vm.state.value.target)
        assertEquals(1, b.openPasskeys)
    }

    /** A lock takes away what came from the vault, also while the question loads or is saved. */
    @Test
    fun aLockShowsNothing() = test {
        val b = FakeBackend().apply { unlock() }
        val vm = model(b)
        b.lock()
        advanceUntilIdle()
        assertEquals(PasskeyState(PasskeyState.Phase.LOCKED), vm.state.value)
        assertEquals(0, b.openPasskeys)
        vm.unlock()
        advanceUntilIdle()
        b.duringCall = { b.lock() }
        vm.save()
        advanceUntilIdle()
        val s = vm.state.value
        assertEquals(PasskeyState.Phase.LOCKED to null, s.phase to s.offer)
        assertEquals("Symbolon wurde gesperrt. Der Passkey kann trotzdem gespeichert sein.", s.message)
        vm.unlock() // the lock comes while the question loads
        advanceUntilIdle()
        assertEquals(PasskeyState.Phase.LOCKED to null, vm.phase to vm.state.value.offer)
        assertFalse(vm.state.value.busy)
        b.duringCall = {}
        vm.unlock()
        advanceUntilIdle()
        vm.onCleared()
        advanceUntilIdle()
        assertEquals(0, b.openPasskeys)
    }
}
