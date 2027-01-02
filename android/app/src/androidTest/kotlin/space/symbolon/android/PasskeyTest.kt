package space.symbolon.android

import android.content.ComponentName
import android.credentials.CredentialManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.util.concurrent.CopyOnWriteArrayList
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import space.symbolon.android.autofill.BrowserAllowlist
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.Candidate
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.PasskeyChoice
import space.symbolon.android.core.PasskeyOffer
import space.symbolon.android.core.PasskeyQuestion
import space.symbolon.android.core.PasskeyRequest
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.platform.AndroidKeyStore
import space.symbolon.android.platform.BiometricAuthenticator
import space.symbolon.android.platform.PackageSigners
import space.symbolon.android.ui.FakeBackend

/**
 * Passkeys through the system's Credential Manager (spec/29 PA-5, PA-8): Symbolon is the device's provider, the request comes from
 * another app (PageActivity of the test APK) with the origin of a page, the picker is the system's. That app is a browser only
 * where a test puts it into the list of this process. The vault is the in-memory backend, its prompt the real one.
 */
@RunWith(AndroidJUnit4::class)
class PasskeyTest {
    private val keys = AndroidKeyStore(BiometricAuthenticator(Device.app), strongBox = false)
    private val fake = FakeBackend()
    private val asked = CopyOnWriteArrayList<String>()

    private val backend = object : VaultBackend by fake {
        /** The app has a password, the website has none: that would be a second "alice". */
        override fun autofillCandidates(target: AutofillTarget): List<Candidate> =
            if (target is AutofillTarget.App) fake.autofillCandidates(target) else emptyList()

        override fun passkeys(request: PasskeyRequest): PasskeyOffer? {
            asked += request.origin
            return fake.passkeys(request)
        }

        override fun signInWithPasskey(request: PasskeyRequest, choice: PasskeyChoice): String {
            try {
                keys.load(ID)
            } catch (_: Exception) {
                throw BackendException(ErrorCode.CANCELLED)
            }
            return fake.signInWithPasskey(request, choice)
        }

        override fun beginPasskey(request: PasskeyRequest): PasskeyQuestion? {
            asked += request.origin
            return fake.beginPasskey(request)
        }
    }
    private lateinit var core: VaultBackend

    @Before
    fun setUp() {
        core = Device.replaceBackend(backend)
        val provider = ComponentName(Device.app, "space.symbolon.android.credentials.SymbolonCredentialService")
        for (s in listOf("credential_service", "credential_service_primary")) {
            Device.shell("settings put secure $s ${provider.flattenToString()}")
        }
        val manager = Device.app.getSystemService(CredentialManager::class.java)
        Device.awaitTrue("credential provider") { manager.isEnabledCredentialProviderService(provider) }
    }

    @After
    fun tearDown() {
        for (s in listOf("credential_service", "credential_service_primary")) Device.shell("settings delete secure $s")
        listed.remove(Device.TEST_APP)
        Device.replaceBackend(core)
        keys.delete(ID)
    }

    @Suppress("UNCHECKED_CAST")
    private val listed = BrowserAllowlist.BROWSERS as MutableMap<String, Set<String>>

    private fun listAsBrowser(signer: String? = null) {
        listed[Device.TEST_APP] = setOf(signer ?: PackageSigners.of(Device.app.packageManager, Device.TEST_APP)!!.digests.single())
    }

    private fun openPage(extras: String = "") {
        Device.shell("am start -W --activity-clear-task -n ${Device.TEST_APP}/space.symbolon.testapp.PageActivity $extras")
    }

    /** Unlock, pick, and then the prompt for this sign-in; the page gets the answer. */
    @Test
    fun aBrowserSignsIn() {
        listAsBrowser()
        Device.setPin()
        try {
            runCatching { AndroidKeyStore({ it }, strongBox = false).create(ID) }
            openPage()
            Device.tap("Symbolon entsperren")
            Device.awaitText("alice")
            assertEquals("signed before the pick", listOf("unlock"), fake.calls)
            Device.tap("alice")
            Device.awaitText("Bei www.example.org anmelden")
            Device.enterPin() // with a PIN the prompt of Android 17 has no more than that title
            Device.awaitText("""{"id":"k1"}""")
            assertEquals(listOf("unlock", "passkey-sign-in https://www.example.org k1"), fake.calls)
        } finally {
            Device.clearPin()
        }
    }

    /** PA-11: the warning stands on a page of the app, which the system's prompt only follows. */
    @Test
    fun rulePa11TheWarningComesBeforeThePrompt() {
        listAsBrowser()
        fake.passkeys = fake.passkeys!!.run { copy(choices = choices.drop(1)) }
        fake.unlock()
        Device.setPin()
        try {
            runCatching { AndroidKeyStore({ it }, strongBox = false).create(ID) }
            openPage()
            Device.tap("(ohne Titel)")
            Device.awaitText("Andere können oder konnten in „Familie“ schreiben. Prüfe, ob das dein Konto ist.")
            Device.awaitTrue("armed button") { Device.find("Anmelden")?.let { it.isEnabled && it.parent?.isEnabled != false } == true }
            assertEquals("signed without a yes", listOf("unlock"), fake.calls)
            Device.tap("Anmelden")
            Device.enterPin()
            Device.awaitText("""{"id":"k2"}""")
        } finally {
            Device.clearPin()
        }
    }

    @Test
    fun aBrowserSavesAPasskey() {
        listAsBrowser()
        fake.unlock()
        openPage("--ez create true")
        Device.tap("Continue")
        Device.awaitText("Wohin?")
        Device.tap("Speichern")
        Device.awaitText("""{"id":"new"}""")
        assertEquals("passkey-save v:1", fake.calls.last())
    }

    /** PA-8: an app that only claims an origin gets its own passwords and no passkey; the core is not even asked. */
    @Test
    fun rulePa8AnotherAppGetsNothing() {
        fake.unlock()
        openPage()
        Device.awaitText("alice")
        assertNull("a passkey", Device.find("Mail · Persönlich"))
        openPage("--ez create true")
        Device.awaitText("android.credentials.CreateCredentialException.TYPE_NO_CREATE_OPTIONS")
        assertEquals(emptyList<String>(), asked)
    }

    /** PA-8: an app with the name of a browser and another signature gets nothing at all. */
    @Test
    fun rulePa8AnotherSignatureGetsNothing() {
        listAsBrowser(BrowserAllowlist.BROWSERS.getValue("com.android.chrome").single())
        fake.unlock()
        openPage()
        Device.awaitText("android.credentials.GetCredentialException.TYPE_NO_CREDENTIAL")
        openPage("--ez create true")
        Device.awaitText("android.credentials.CreateCredentialException.TYPE_NO_CREATE_OPTIONS")
        assertEquals(emptyList<String>(), asked)
    }

    private companion object {
        const val ID = "passkey-test"
    }
}
