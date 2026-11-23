package tools.symbolon.android.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import tools.symbolon.android.core.AutofillTarget

class TargetResolverTest {
    private val own = "tools.symbolon.android"

    @Test
    fun trustedBrowserGivesTheWebOrigin() {
        assertEquals(
            AutofillTarget.Web("https://mail.example.org"),
            TargetResolver.resolve("com.android.chrome", "Mail.Example.ORG", "https", own),
        )
        assertEquals(
            AutofillTarget.Web("http://intranet.example:8080"),
            TargetResolver.resolve("org.mozilla.firefox", "intranet.example:8080", "HTTP", own),
        )
    }

    @Test
    fun otherAppsGetTheirPackageEvenWithAWebDomain() {
        // AF-2: an ordinary app may claim any domain for its own web views; it gets its package name.
        assertEquals(
            AutofillTarget.App("com.evil.game"),
            TargetResolver.resolve("com.evil.game", "bank.example", "https", own),
        )
        assertEquals(AutofillTarget.App("org.example.bank"), TargetResolver.resolve("org.example.bank", null, null, own))
        assertEquals(AutofillTarget.App("com.android.chrome"), TargetResolver.resolve("com.android.chrome", "", "https", own))
    }

    @Test
    fun nothingForItselfOrAnUnclearOrigin() {
        assertNull(TargetResolver.resolve(own, null, null, own))
        assertNull(TargetResolver.resolve("", null, null, own))
        assertNull(TargetResolver.resolve("com.android.chrome", "mail.example.org", null, own))
        assertNull(TargetResolver.resolve("com.android.chrome", "mail.example.org", "ftp", own))
        assertNull(TargetResolver.resolve("com.android.chrome", "mail.example.org/login", "https", own))
        assertNull(TargetResolver.resolve("com.android.chrome", "user@mail.example.org", "https", own))
        assertNull(TargetResolver.resolve("com.android.chrome", "mail.example.org?x", "https", own))
        assertNull(TargetResolver.resolve("com.android.chrome", "mail.example.org#x", "https", own))
        assertNull(TargetResolver.resolve("com.android.chrome", "mail example.org", "https", own))
    }
}
