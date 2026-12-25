package space.symbolon.android

import android.view.autofill.AutofillManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.util.concurrent.CopyOnWriteArrayList
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.Candidate
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.LockState
import space.symbolon.android.core.Login
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.platform.AndroidKeyStore
import space.symbolon.android.platform.BiometricAuthenticator
import space.symbolon.android.ui.FakeBackend

/**
 * Autofill through the system (spec/04 AF-2, AF-6, AF-7): Symbolon is the device's autofill service, the form is in
 * another app (LoginActivity of the test APK), the suggestions are the system's. The vault is the in-memory backend,
 * which matches a login by its exact target as the core does; its unlock uses the real Keystore and prompt.
 */
@RunWith(AndroidJUnit4::class)
class AutofillTest {
    private val keys = AndroidKeyStore(BiometricAuthenticator(Device.app), strongBox = false)
    private val fake = FakeBackend()
    private val asked = CopyOnWriteArrayList<AutofillTarget>()
    private val picked = CopyOnWriteArrayList<String>()
    private lateinit var loginOf: AutofillTarget

    private val backend = object : VaultBackend by fake {
        override fun unlock() {
            try {
                keys.load(ID)
            } catch (_: Exception) {
                throw BackendException(ErrorCode.CANCELLED)
            }
            fake.unlock()
        }

        override fun autofillCandidates(target: AutofillTarget): List<Candidate> {
            asked += target
            return if (target == loginOf) fake.autofillCandidates(target) else emptyList()
        }

        override fun autofillLogin(itemId: String, target: AutofillTarget): Login {
            assertEquals(loginOf, target)
            picked += itemId
            return fake.autofillLogin(itemId, target)
        }
    }
    private lateinit var core: VaultBackend

    @Before
    fun setUp() {
        core = Device.replaceBackend(backend)
        Device.shell("settings put secure autofill_service ${Device.app.packageName}/.autofill.SymbolonAutofillService")
        val manager = Device.app.getSystemService(AutofillManager::class.java)
        Device.awaitTrue("autofill service") { manager.hasEnabledAutofillServices() }
    }

    @After
    fun tearDown() {
        Device.shell("settings delete secure autofill_service")
        Device.replaceBackend(core)
        keys.delete(ID)
    }

    private fun openForm(extras: String = "") {
        Device.shell("am start -W --activity-clear-task -n ${Device.TEST_APP}/space.symbolon.testapp.LoginActivity $extras")
    }

    @Test
    fun aLockedAppAsksForThePinAndFillsThePickedLogin() {
        loginOf = AutofillTarget.App(Device.TEST_APP)
        Device.setPin()
        try {
            // The key of a paired device; create derives the secret as well, which needs no answer here.
            runCatching { AndroidKeyStore({ it }, strongBox = false).create(ID) }
            openForm()
            Device.awaitText("Symbolon entsperren")
            assertNull("a title before the unlock", Device.find("Mail · alice"))
            Device.tap("Symbolon entsperren")
            Device.enterPin()
            Device.awaitText("Mail · alice")
            assertEquals("secrets before the pick", emptyList<String>(), picked)
            Device.tap("Mail · alice")
            Device.awaitText("alice")
            Device.tap("Anmelden")
            Device.awaitText("alice / s3cret")
            assertEquals(listOf("v:1"), picked)
        } finally {
            Device.clearPin()
        }
    }

    /** Any app can claim a web domain for its form; only a browser of the allowlist is believed (AF-2). */
    @Test
    fun anAppThatClaimsADomainGetsNothing() {
        loginOf = AutofillTarget.Web("https://mail.example.org")
        fake.lockState.value = LockState.UNLOCKED
        openForm("--es domain https://mail.example.org")
        Device.awaitText("kein Vorschlag")
        assertEquals(setOf<AutofillTarget>(AutofillTarget.App(Device.TEST_APP)), asked.toSet())
    }

    private companion object {
        const val ID = "autofill-test"
    }
}
