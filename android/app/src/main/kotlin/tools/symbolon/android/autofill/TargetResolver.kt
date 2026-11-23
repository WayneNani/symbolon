package tools.symbolon.android.autofill

import tools.symbolon.android.core.AutofillTarget

/**
 * Decides the target of an autofill request (spec/04 AF-2): the web origin only for a browser in [TRUSTED_BROWSERS]
 * (a browser reports the page's origin for its web views; any other app could claim any domain for its own views),
 * the requesting app's package name otherwise. The core then matches exactly (core/autofill).
 */
object TargetResolver {
    /**
     * Browsers whose reported web domain the app trusts. Package names only: a sideloaded app could take a package
     * name of a browser that is not installed, so a later version pins their signing certificates as well (OI-88).
     */
    val TRUSTED_BROWSERS: Set<String> = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.brave.browser",
        "com.microsoft.emmx",
        "com.vivaldi.browser",
        "com.duckduckgo.mobile.android",
        "com.sec.android.app.sbrowser",
        "org.chromium.chrome",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "org.mozilla.focus",
        "org.mozilla.fennec_fdroid",
        "org.mozilla.fenix",
    )

    /**
     * Returns the target, or null when nothing may be filled: a request of this app itself, a web form in a
     * trusted browser without a scheme, with another scheme than http or https, or with a domain that is not a
     * plain host name (the core checks the host again).
     */
    fun resolve(requester: String, webDomain: String?, webScheme: String?, ownPackage: String): AutofillTarget? {
        if (requester.isEmpty() || requester == ownPackage) return null
        if (webDomain.isNullOrEmpty() || requester !in TRUSTED_BROWSERS) return AutofillTarget.App(requester)
        val scheme = webScheme?.lowercase() ?: return null
        if (scheme != "https" && scheme != "http") return null
        if (webDomain.any { it == '/' || it == '@' || it == '?' || it == '#' || it.isWhitespace() }) return null
        return AutofillTarget.Web("$scheme://${webDomain.lowercase()}")
    }
}
