package space.symbolon.android

import android.security.KeyStoreException
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.KeyStore
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import space.symbolon.android.platform.AndroidKeyStore
import space.symbolon.android.platform.Authenticator
import space.symbolon.android.platform.BiometricAuthenticator
import space.symbolon.android.ui.MainActivity
import space.symbolon.mobile.Mobile

/**
 * The platform secret with the real Android Keystore and the system's BiometricPrompt, answered with a device PIN
 * (spec/07 §2.5, KA-1…KA-3). The core is not involved: the test makes the calls the core makes.
 */
@RunWith(AndroidJUnit4::class)
class KeystoreTest {
    private val keys = keyStore(BiometricAuthenticator(Device.app))
    private val core = Executors.newSingleThreadExecutor()
    private lateinit var activity: ActivityScenario<MainActivity>

    private fun keyStore(a: Authenticator) =
        AndroidKeyStore(a, AndroidKeyStore.strongBoxAvailable(Device.app.packageManager))

    @Before
    fun setUp() {
        Device.setPin()
        activity = ActivityScenario.launch(MainActivity::class.java)
    }

    @After
    fun tearDown() {
        keys.delete(ID)
        activity.close()
        core.shutdownNow()
        Device.clearPin()
    }

    /** Runs [call] as the core does, on a thread that waits for the user, while [user] answers the prompt. */
    private fun prompted(user: () -> Unit, call: () -> ByteArray): ByteArray {
        val result = core.submit(Callable(call))
        user()
        return result.get(20, TimeUnit.SECONDS)
    }

    @Test
    fun onlyThePinGivesTheSecret() {
        val secret = prompted(Device::enterPin) { keys.create(ID) }
        assertEquals(32, secret.size)

        val cancelled = assertThrows(ExecutionException::class.java) {
            prompted(Device::cancelPrompt) { keys.load(ID) }
        }
        assertEquals(Mobile.KeyStoreCancelled, cancelled.cause?.message)

        // The key without a prompt: the Keystore itself refuses it, although the PIN was entered a moment ago.
        val refused = assertThrows(Exception::class.java) { keyStore { mac -> mac }.load(ID) }
        val reason = generateSequence<Throwable>(refused) { it.cause }.filterIsInstance<KeyStoreException>().first()
        assertEquals(KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED, reason.numericErrorCode)

        assertArrayEquals(secret, prompted(Device::enterPin) { keys.load(ID) })
    }

    /** Without a screen lock the key is gone for good (a new PIN does not bring it back), and none can be made. */
    @Test
    fun removingTheScreenLockEndsTheKey() {
        prompted(Device::enterPin) { keys.create(ID) }
        Device.clearPin()
        assertThrows(ExecutionException::class.java) { prompted({}) { keys.create("$ID-2") } }
        assertFalse(KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            .containsAlias(AndroidKeyStore.alias("$ID-2")))
        Device.setPin()
        val gone = assertThrows(ExecutionException::class.java) { prompted({}) { keys.load(ID) } }
        assertEquals(Mobile.KeyStoreNotFound, gone.cause?.message)
    }

    private companion object {
        const val ID = "keystore-test"
    }
}
