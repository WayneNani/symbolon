package tools.symbolon.android.autofill

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BrowserAllowlistTest {
    @Test
    fun digestsAreSha256Fingerprints() {
        val form = Regex("^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
        for ((pkg, digests) in BrowserAllowlist.BROWSERS) {
            assertTrue(pkg, digests.isNotEmpty())
            digests.forEach { assertTrue("$pkg $it", form.matches(it)) }
        }
        assertEquals("00:0F:A0:FF", BrowserAllowlist.fingerprint(byteArrayOf(0x00, 0x0f, 0xa0.toByte(), 0xff.toByte())))
    }

    @Test
    fun jsonHasTheFormatOfGetOrigin() {
        val json = BrowserAllowlist.json()
        assertTrue(json.startsWith("{\"apps\":[{\"type\":\"android\",\"info\":{\"package_name\":\"com.android.chrome\",\"signatures\":[{\"build\":\"release\",\"cert_fingerprint_sha256\":\"F0:FD:"))
        assertTrue(json.endsWith("\"}]}}]}"))
        assertEquals(BrowserAllowlist.BROWSERS.size, Regex("\"type\":\"android\"").findAll(json).count())
        assertEquals(BrowserAllowlist.BROWSERS.values.sumOf { it.size }, Regex("cert_fingerprint_sha256").findAll(json).count())
    }

    @Test
    fun manifestQueriesEveryListedBrowser() {
        // Package visibility (Android 11+): without a <queries> entry the app cannot read a browser's signing, and
        // autofill would refuse that browser. The manifest's packages must equal the allowlist.
        val manifest = File("src/main/AndroidManifest.xml").readText()
        val queried = Regex("<package android:name=\"([^\"]+)\" />").findAll(manifest).map { it.groupValues[1] }.toSet()
        assertEquals(BrowserAllowlist.BROWSERS.keys, queried)
    }
}
