package tools.symbolon.android.platform

import android.content.ClipData
import android.content.ClipboardManager
import android.os.PersistableBundle
import tools.symbolon.mobile.Clipboard

/**
 * The clipboard for the core: values are marked sensitive (no preview on Android 13+). The core clears a copied
 * value after 30 seconds or at the lock, but only while the clipboard still holds it. Since Android 10 an app in
 * the background cannot read the clipboard; then [getText] answers with the value this app set, and the core
 * clears it without checking (docs/android.md).
 */
class SensitiveClipboard(private val cm: ClipboardManager) : Clipboard {
    private var last: String = ""
    private var stamp: Long = -1

    @Synchronized
    override fun setSensitiveText(text: String) {
        if (text.isEmpty()) {
            if (stamp >= 0) cm.clearPrimaryClip()
            last = ""
            stamp = -1
            return
        }
        val clip = ClipData.newPlainText(LABEL, text)
        clip.description.extras = PersistableBundle().apply { putBoolean(EXTRA_IS_SENSITIVE, true) }
        cm.setPrimaryClip(clip)
        last = text
        stamp = cm.primaryClipDescription?.timestamp ?: 0
    }

    @Synchronized
    override fun getText(): String {
        val d = cm.primaryClipDescription ?: return last
        if (stamp > 0 && d.timestamp != stamp) return ""
        if (d.label != LABEL) return ""
        return last
    }

    private companion object {
        const val LABEL = "Symbolon"

        // ClipDescription.EXTRA_IS_SENSITIVE (API 33); older versions ignore the extra.
        const val EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"
    }
}
