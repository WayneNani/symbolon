package tools.symbolon.android.ui

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IdpRedirectTest {
    @Test
    fun manifestClaimsTheRedirect() {
        // The verified app link of MainActivity must be the redirect URI the core is given (spec/24 IP-8b).
        val manifest = File("src/main/AndroidManifest.xml").readText()
        val data = Regex("<data android:scheme=\"https\" android:host=\"([^\"]+)\" android:path=\"([^\"]+)\" />")
            .findAll(manifest).map { it.groupValues[1] to it.groupValues[2] }.toList()
        assertEquals(listOf(IdpRedirect.HOST to IdpRedirect.PATH), data)
        assertTrue(manifest.contains("android:autoVerify=\"true\""))
    }

    @Test
    fun onlyCallbacksAreHandedOn() {
        assertTrue(IdpRedirect.isCallback("https://symbolon.tools/idp-callback?code=a&state=b"))
        assertFalse(IdpRedirect.isCallback(null))
        assertFalse(IdpRedirect.isCallback("https://symbolon.tools/idp-callback"))
        assertFalse(IdpRedirect.isCallback("https://symbolon.tools/idp-callbackx?code=a"))
        assertFalse(IdpRedirect.isCallback("https://evil.example.org/idp-callback?code=a"))
        assertFalse(IdpRedirect.isCallback("http://symbolon.tools/idp-callback?code=a"))
    }
}
