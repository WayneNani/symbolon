package space.symbolon.android

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.KeyguardManager
import android.graphics.Rect
import android.graphics.Region
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.platform.app.InstrumentationRegistry
import space.symbolon.android.core.VaultBackend

/**
 * What a test does to the device outside the app: shell commands, the device PIN, and the windows of the system and
 * of other apps (through UiAutomation, no further library). Every wait is for a state, with a time limit.
 */
object Device {
    /** The package of the test APK: an app of its own with another UID. */
    const val TEST_APP = "space.symbolon.android.test"
    private const val PIN = "2580"
    private const val TIMEOUT_MS = 20_000L

    val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as SymbolonApp
    private val keyguard = app.getSystemService(KeyguardManager::class.java)
    private val ui = InstrumentationRegistry.getInstrumentation().uiAutomation.apply {
        serviceInfo = serviceInfo.apply { flags = flags or AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS }
    }

    fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(ui.executeShellCommand(command)).use { it.reader().readText() }

    fun <T : Any> await(what: String, probe: () -> T?): T {
        val end = SystemClock.uptimeMillis() + TIMEOUT_MS
        while (true) {
            probe()?.let { return it }
            if (SystemClock.uptimeMillis() > end) throw AssertionError("no $what; on screen: ${texts()}")
            keepWaitingForHangingApps()
            SystemClock.sleep(100)
        }
    }

    fun awaitTrue(what: String, probe: () -> Boolean) {
        await(what) { if (probe()) Unit else null }
    }

    /**
     * On a slow machine SystemUI or the launcher takes so long to start that the system asks whether to close it, and
     * the question then covers every other window. A hang of Symbolon itself still fails the smoke test (logcat).
     */
    private fun keepWaitingForHangingApps() = roots()
        .flatMap { it.findAccessibilityNodeInfosByViewId("android:id/aerr_wait") }
        .forEach { it.performAction(AccessibilityNodeInfo.ACTION_CLICK) }

    fun setPin() {
        shell("locksettings set-pin $PIN")
        awaitTrue("device PIN") { keyguard.isDeviceSecure }
    }

    fun clearPin() {
        shell("locksettings clear --old $PIN")
        awaitTrue("removed device PIN") { !keyguard.isDeviceSecure }
    }

    /** Answers the system's prompt with the device PIN. */
    fun enterPin() {
        awaitPrompt()
        shell("input text $PIN")
        shell("input keyevent KEYCODE_ENTER")
    }

    fun cancelPrompt() {
        awaitPrompt()
        shell("input keyevent KEYCODE_BACK")
    }

    /**
     * The PIN pad of the system's prompt (its id in Android 17), once its window takes key events. The pad is Compose,
     * which the search by id does not reach.
     */
    private fun awaitPrompt() = await("PIN prompt") {
        roots().filter { it.packageName == "com.android.systemui" && it.window?.isFocused == true }
            .flatMap(::tree).firstOrNull { it.viewIdResourceName == "cred_pin_pad" }
    }

    fun awaitText(text: String): AccessibilityNodeInfo = await("“$text”") { find(text) }

    /** Goes through the tree itself: the search by text finds nothing in the window of the Credential Manager. */
    fun find(text: String): AccessibilityNodeInfo? = roots().flatMap(::tree).firstOrNull { it.text?.toString() == text }

    /** Taps once the window of the text is on top there: a closing notification shade takes taps after its text is gone. */
    fun tap(text: String) {
        val at = await("“$text” on top") {
            find(text)?.let { node ->
                val at = Rect().also(node::getBoundsInScreen)
                val top = ui.windows.firstOrNull { Region().also(it::getRegionInScreen).contains(at.centerX(), at.centerY()) }
                at.takeIf { top?.id == node.windowId }
            }
        }
        shell("input tap ${at.centerX()} ${at.centerY()}")
    }

    /** The windows on the screen, whichever app they belong to, as they are now: a cached empty one can stay empty. */
    private fun roots(): List<AccessibilityNodeInfo> {
        ui.clearCache()
        return ui.windows.mapNotNull { it.root }
    }

    private fun tree(n: AccessibilityNodeInfo): List<AccessibilityNodeInfo> =
        listOf(n) + (0 until n.childCount).mapNotNull(n::getChild).flatMap(::tree)

    private fun texts() = roots().flatMap(::tree).mapNotNull { it.text }

    /** Puts [b] in place of the app's core for the services of this process; returns the one before. */
    fun replaceBackend(b: VaultBackend): VaultBackend {
        val old = app.backend
        SymbolonApp::class.java.getDeclaredField("backend").apply { isAccessible = true }.set(app, b)
        return old
    }
}
