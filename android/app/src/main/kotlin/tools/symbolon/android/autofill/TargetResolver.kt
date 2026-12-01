package tools.symbolon.android.autofill

import java.util.Locale
import tools.symbolon.android.core.AutofillTarget

/**
 * Decides the target of an autofill or Credential Manager request (spec/04 AF-2): the web origin only for a
 * browser of [BrowserAllowlist] whose signing certificate is pinned there (a browser reports the page's origin;
 * any other app could claim any domain for its own views), the requesting app's package name for every other app.
 * An app that carries a listed browser's package name but is signed otherwise (a sideloaded look-alike of a
 * browser that is not installed) gets nothing at all. The core then matches exactly (core/autofill).
 */
object TargetResolver {
    /**
     * Returns the target of an autofill request, or null when nothing may be filled: a request of this app itself,
     * a listed browser whose signing does not match, a web form in a trusted browser without a scheme, with another
     * scheme than http or https, or with a domain that is not a plain host name (the core checks the host again).
     * [signers] is asked only for a listed browser.
     */
    fun resolve(
        requester: String,
        webDomain: String?,
        webScheme: String?,
        ownPackage: String,
        signers: () -> CallerSigners?,
    ): AutofillTarget? {
        if (requester.isEmpty() || requester == ownPackage) return null
        if (!BrowserAllowlist.isBrowser(requester)) return AutofillTarget.App(requester)
        if (!BrowserAllowlist.trusts(requester, signers())) return null
        if (webDomain.isNullOrEmpty()) return AutofillTarget.App(requester)
        val scheme = webScheme ?: return null
        return web(scheme, webDomain)
    }

    /**
     * Returns the target of a Credential Manager request: like [resolve], with the [origin] the system hands the
     * provider (`CallingAppInfo.getOrigin` with [BrowserAllowlist.json], which checks the signing a second time)
     * in place of the reported web domain. An origin is `scheme://host[:port]`, optionally with one trailing `/`.
     * [origin] and [signers] are asked only for a listed browser.
     */
    fun resolveCaller(
        requester: String,
        origin: () -> String?,
        ownPackage: String,
        signers: () -> CallerSigners?,
    ): AutofillTarget? {
        if (requester.isEmpty() || requester == ownPackage) return null
        if (!BrowserAllowlist.isBrowser(requester)) return AutofillTarget.App(requester)
        if (!BrowserAllowlist.trusts(requester, signers())) return null
        val o = origin() ?: return AutofillTarget.App(requester)
        val sep = o.indexOf("://")
        if (sep <= 0) return null
        return web(o.substring(0, sep), o.substring(sep + 3).removeSuffix("/"))
    }

    private fun web(scheme: String, host: String): AutofillTarget? {
        val s = scheme.lowercase(Locale.ROOT)
        if (s != "https" && s != "http") return null
        if (host.isEmpty()) return null
        if (host.any { it == '/' || it == '@' || it == '?' || it == '#' || it.isWhitespace() }) return null
        return AutofillTarget.Web("$s://${host.lowercase(Locale.ROOT)}")
    }
}
