package space.symbolon.android.platform

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.core.net.toUri

/**
 * Opens the authorization URL of an IdP login (spec/24 IP-8b) in a Custom Tab of the user's browser, or the browser
 * itself when it has none; never in a web view of the app (RFC 8252 §8.12). The Custom Tab is asked for with the
 * extras of the Custom Tabs protocol, without the androidx.browser library. Only https URLs are opened.
 */
object LoginBrowser {
    private const val EXTRA_SESSION = "android.support.customtabs.extra.SESSION"

    fun open(context: Context, url: String): Boolean {
        val uri = url.toUri()
        if (uri.scheme != "https") return false
        val intent = Intent(Intent.ACTION_VIEW, uri)
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .putExtras(Bundle().apply { putBinder(EXTRA_SESSION, null) })
        return try {
            context.startActivity(intent)
            true
        } catch (_: Exception) {
            false
        }
    }
}
