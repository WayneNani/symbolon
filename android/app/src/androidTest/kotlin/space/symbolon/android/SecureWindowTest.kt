package space.symbolon.android

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.os.Bundle
import android.view.WindowInsets
import android.view.WindowManager
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.accessibility.enableAccessibilityChecks
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.tryPerformAccessibilityChecks
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import space.symbolon.android.autofill.AutofillAuthActivity
import space.symbolon.android.autofill.SaveActivity
import space.symbolon.android.credentials.CredentialActivity
import space.symbolon.android.credentials.PasskeyActivity
import space.symbolon.android.ui.MainActivity
import space.symbolon.android.ui.strictAccessibility

/**
 * The real app on the device: the Go core (gomobile, x86_64) opens its store, the first screen renders, and every
 * window of the app is FLAG_SECURE (no screenshots, no recording, spec/07). The autofill, save and credential
 * activities finish at once without a request from the system; their window flags are read right after onCreate.
 */
@OptIn(ExperimentalTestApi::class)
@RunWith(AndroidJUnit4::class)
class SecureWindowTest {
    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    // A fresh install shows the setup; a paired one (a manual run before) the lock screen.
    private val firstHeading = hasText("Willkommen bei Symbolon") or hasText("Symbolon ist gesperrt")

    @Test
    fun mainWindowIsSecureAndTheCoreStarts() {
        compose.enableAccessibilityChecks(strictAccessibility())
        compose.waitUntilAtLeastOneExists(firstHeading, 20_000)
        compose.onRoot().tryPerformAccessibilityChecks()
        compose.activityRule.scenario.onActivity { assertSecure(it) }
    }

    /** Edge-to-edge (enforced from targetSdk 35): the first heading must lie below the status bar. */
    @Test
    fun contentStaysClearOfTheSystemBars() {
        compose.waitUntilAtLeastOneExists(firstHeading, 20_000)
        val top = compose.onAllNodes(firstHeading)[0].fetchSemanticsNode().boundsInWindow.top
        var bar = 0
        compose.activityRule.scenario.onActivity {
            bar = it.window.decorView.rootWindowInsets.getInsets(WindowInsets.Type.systemBars()).top
        }
        assertTrue("heading at $top, status bar ends at $bar", bar > 0 && top >= bar)
    }

    @Test
    fun autofillWindowIsSecure() = assertSecureAfterCreate(AutofillAuthActivity::class.java)

    /** The save activity without a token has no request: it shows nothing and finishes. */
    @Test
    fun saveWindowIsSecure() = assertSecureAfterCreate(SaveActivity::class.java)

    @Test
    fun credentialWindowIsSecure() = assertSecureAfterCreate(CredentialActivity::class.java)

    @Test
    fun passkeyWindowIsSecure() = assertSecureAfterCreate(PasskeyActivity::class.java)

    private fun assertSecure(a: Activity) {
        val flags = a.window.attributes.flags
        assertTrue("${a.javaClass.simpleName} without FLAG_SECURE", flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
    }

    /** Starts [cls] without extras (it cancels itself) and checks the flags its onCreate set. */
    private fun assertSecureAfterCreate(cls: Class<out Activity>) {
        val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as Application
        val created = CountDownLatch(1)
        var flags = 0
        val callbacks = object : Application.ActivityLifecycleCallbacks {
            override fun onActivityPostCreated(activity: Activity, savedInstanceState: Bundle?) {
                if (cls.isInstance(activity)) {
                    flags = activity.window.attributes.flags
                    created.countDown()
                }
            }

            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityResumed(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        }
        app.registerActivityLifecycleCallbacks(callbacks)
        try {
            app.startActivity(Intent(app, cls).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            assertTrue("${cls.simpleName} not created", created.await(20, TimeUnit.SECONDS))
            assertEquals("${cls.simpleName} without FLAG_SECURE", WindowManager.LayoutParams.FLAG_SECURE,
                flags and WindowManager.LayoutParams.FLAG_SECURE)
        } finally {
            app.unregisterActivityLifecycleCallbacks(callbacks)
        }
    }
}
