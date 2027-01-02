package space.symbolon.android.platform

import android.app.Activity
import android.app.Application
import android.hardware.biometrics.BiometricManager.Authenticators
import android.hardware.biometrics.BiometricPrompt
import android.os.Bundle
import android.os.CancellationSignal
import java.lang.ref.WeakReference
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.Mac
import kotlin.concurrent.withLock
import space.symbolon.android.R
import space.symbolon.mobile.Mobile

/**
 * What the system's prompt asks the user for, in place of the unlock. With the device PIN Android 17 shows the title only: what the
 * user has to know stands on a page of the app before.
 */
data class Purpose(val title: String, val subtitle: String)

/** An activity that asks for more than the unlock while [purpose] is set. */
interface AsksFor {
    val purpose: Purpose?
}

/** Asks the user to authenticate for one use of a Keystore key (spec/07 KA-2). */
fun interface Authenticator {
    /** Returns [mac] unlocked for one use, or throws with a KeyStore* message (mobile.KeyStore). */
    fun authenticate(mac: Mac): Mac
}

/**
 * [Authenticator] with the platform's BiometricPrompt (strong biometrics or the device credential), shown over
 * the app's activity in the foreground. The core calls it on its own thread and waits; the prompt runs on the main
 * thread. An activity that is just opening is waited for: autofill and credential requests unlock from onCreate.
 * Without a resumed activity of the app there is no prompt: the call fails as cancelled. The prompt names the [Purpose] of
 * that activity.
 */
class BiometricAuthenticator(app: Application) : Authenticator, Application.ActivityLifecycleCallbacks {
    private val lock = ReentrantLock()
    private val resumed = lock.newCondition()
    private var current: WeakReference<Activity> = WeakReference(null)

    init {
        app.registerActivityLifecycleCallbacks(this)
    }

    private fun foreground(): Activity? = lock.withLock {
        var left = TimeUnit.SECONDS.toNanos(RESUME_TIMEOUT_SECONDS)
        while (current.get() == null && left > 0) left = resumed.awaitNanos(left)
        current.get()
    }

    override fun authenticate(mac: Mac): Mac {
        val activity = foreground() ?: throw Exception(Mobile.KeyStoreCancelled)
        val done = CountDownLatch(1)
        var result: Mac? = null
        var failure: String = Mobile.KeyStoreCancelled
        val cancel = CancellationSignal()
        activity.runOnUiThread {
            val purpose = (activity as? AsksFor)?.purpose
                ?: Purpose(activity.getString(R.string.unlock_title), activity.getString(R.string.unlock_subtitle))
            val prompt = BiometricPrompt.Builder(activity)
                .setTitle(purpose.title)
                .setSubtitle(purpose.subtitle)
                .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
                .setConfirmationRequired(false)
                .build()
            prompt.authenticate(
                BiometricPrompt.CryptoObject(mac), cancel, activity.mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                        result = r.cryptoObject?.mac
                        done.countDown()
                    }

                    override fun onAuthenticationError(code: Int, message: CharSequence) {
                        failure = when (code) {
                            BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT,
                            BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE,
                            BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL,
                            -> Mobile.KeyStoreUnavailable
                            else -> Mobile.KeyStoreCancelled
                        }
                        done.countDown()
                    }
                },
            )
        }
        if (!done.await(PROMPT_TIMEOUT_MINUTES, TimeUnit.MINUTES)) {
            cancel.cancel()
            throw Exception(Mobile.KeyStoreCancelled)
        }
        return result ?: throw Exception(failure)
    }

    override fun onActivityResumed(activity: Activity) = lock.withLock {
        current = WeakReference(activity)
        resumed.signalAll()
    }

    override fun onActivityPaused(activity: Activity) = lock.withLock {
        if (current.get() === activity) current = WeakReference(null)
    }

    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
    override fun onActivityStarted(activity: Activity) = Unit
    override fun onActivityStopped(activity: Activity) = Unit
    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
    override fun onActivityDestroyed(activity: Activity) = Unit

    private companion object {
        const val PROMPT_TIMEOUT_MINUTES = 5L
        const val RESUME_TIMEOUT_SECONDS = 5L
    }
}
