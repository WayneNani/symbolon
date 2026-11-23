package tools.symbolon.android.platform

import android.content.Context
import android.content.Intent
import androidx.core.net.toUri
import tools.symbolon.mobile.URLOpener

/** Opens an http or https URL of an item in the user's browser (the core checked the scheme already, IT-8). */
class BrowserOpener(private val context: Context) : URLOpener {
    override fun openURL(url: String) {
        val uri = url.toUri()
        if (uri.scheme != "https" && uri.scheme != "http") throw Exception("invalid")
        val intent = Intent(Intent.ACTION_VIEW, uri)
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
    }
}
