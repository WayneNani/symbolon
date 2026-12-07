package space.symbolon.android.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import space.symbolon.android.core.AutofillTarget

class TargetResolverTest {
    private val own = "space.symbolon.android"
    private val chrome = BrowserAllowlist.BROWSERS.getValue("com.android.chrome").single()
    private val firefox = BrowserAllowlist.BROWSERS.getValue("org.mozilla.firefox").single()
    private val other = "AA:".repeat(31) + "AA"

    private fun signed(vararg d: String) = { CallerSigners(d.toList(), false) }

    private fun r(req: String, domain: String?, scheme: String?, s: () -> CallerSigners? = signed(chrome)) =
        TargetResolver.resolve(req, domain, scheme, own, s)

    @Test
    fun trustedBrowserGivesTheWebOrigin() {
        assertEquals(AutofillTarget.Web("https://mail.example.org"), r("com.android.chrome", "Mail.Example.ORG", "https"))
        assertEquals(
            AutofillTarget.Web("http://intranet.example:8080"),
            r("org.mozilla.firefox", "intranet.example:8080", "HTTP", signed(firefox)),
        )
    }

    @Test
    fun otherAppsGetTheirPackageEvenWithAWebDomain() {
        // AF-2: an ordinary app may claim any domain for its own web views; it gets its package name, and its
        // signing is never looked at.
        val untouched = { throw AssertionError("signers read for a non-browser") }
        assertEquals(AutofillTarget.App("com.evil.game"), r("com.evil.game", "bank.example", "https", untouched))
        assertEquals(AutofillTarget.App("org.example.bank"), r("org.example.bank", null, null, untouched))
        assertEquals(AutofillTarget.App("com.android.chrome"), r("com.android.chrome", "", "https"))
    }

    @Test
    fun sideloadedBrowserLookAlikeGetsNothing() {
        // OI-88 (spec/06): an app that took the package name of a browser that is not installed, signed with its
        // own key, gets no web origin and not even the browser's app target.
        assertNull(r("com.android.chrome", "bank.example", "https", signed(other)))
        assertNull(r("com.android.chrome", null, null, signed(other)))
        assertNull(r("com.android.chrome", "bank.example", "https", signed(firefox)))
        assertNull(r("com.android.chrome", "bank.example", "https") { null })
        assertNull(r("com.android.chrome", "bank.example", "https") { CallerSigners(emptyList(), false) })
        // A browser that was on the former list but is not in Google's allowlist is an ordinary app now.
        assertEquals(AutofillTarget.App("org.mozilla.fennec_fdroid"), r("org.mozilla.fennec_fdroid", "bank.example", "https"))
    }

    @Test
    fun rotatedAndMultipleSigners() {
        // Rotation history: the pinned certificate anywhere in the proven lineage is enough.
        assertEquals(AutofillTarget.Web("https://a.example"), r("com.android.chrome", "a.example", "https", signed(chrome, other)))
        assertEquals(AutofillTarget.Web("https://a.example"), r("com.android.chrome", "a.example", "https", signed(other, chrome)))
        assertEquals(
            AutofillTarget.Web("https://a.example"),
            r("com.android.chrome", "a.example", "https", signed(chrome.lowercase())),
        )
        // Several signers: every one must be pinned.
        val beta = BrowserAllowlist.BROWSERS.getValue("com.chrome.beta").toList()
        assertEquals(
            AutofillTarget.Web("https://a.example"),
            r("com.chrome.beta", "a.example", "https") { CallerSigners(beta, true) },
        )
        assertNull(r("com.chrome.beta", "a.example", "https") { CallerSigners(listOf(beta[0], other), true) })
        assertFalse(BrowserAllowlist.trusts("com.evil.game", CallerSigners(listOf(chrome), false)))
    }

    @Test
    fun nothingForItselfOrAnUnclearOrigin() {
        assertNull(r(own, null, null))
        assertNull(r("", null, null))
        assertNull(r("com.android.chrome", "mail.example.org", null))
        assertNull(r("com.android.chrome", "mail.example.org", "ftp"))
        assertNull(r("com.android.chrome", "mail.example.org/login", "https"))
        assertNull(r("com.android.chrome", "user@mail.example.org", "https"))
        assertNull(r("com.android.chrome", "mail.example.org?x", "https"))
        assertNull(r("com.android.chrome", "mail.example.org#x", "https"))
        assertNull(r("com.android.chrome", "mail example.org", "https"))
    }

    @Test
    fun credentialManagerCaller() {
        fun c(req: String, origin: String?, s: () -> CallerSigners? = signed(chrome)) =
            TargetResolver.resolveCaller(req, { origin }, own, s)
        assertEquals(AutofillTarget.Web("https://mail.example.org"), c("com.android.chrome", "https://Mail.Example.org/"))
        assertEquals(AutofillTarget.Web("http://intranet.example:8080"), c("com.android.chrome", "HTTP://intranet.example:8080"))
        assertEquals(AutofillTarget.App("com.android.chrome"), c("com.android.chrome", null))
        val untouched = { throw AssertionError("origin read for a non-browser") }
        assertEquals(
            AutofillTarget.App("org.example.bank"),
            TargetResolver.resolveCaller("org.example.bank", untouched, own, untouched),
        )
        assertNull(c("com.android.chrome", "https://bank.example", signed(other)))
        assertNull(c("com.android.chrome", null, signed(other)))
        assertNull(c(own, null))
        assertNull(c("", null))
        assertNull(c("com.android.chrome", "bank.example"))
        assertNull(c("com.android.chrome", "://bank.example"))
        assertNull(c("com.android.chrome", "ftp://bank.example"))
        assertNull(c("com.android.chrome", "https://"))
        assertNull(c("com.android.chrome", "https://bank.example/login"))
        assertNull(c("com.android.chrome", "https://user@bank.example"))
    }
}
