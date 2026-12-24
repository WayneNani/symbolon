package space.symbolon.android.core

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/** The values of [list] in the Go core (internal/vaultapp TestValuesFile); the tests run in the module's directory. */
internal fun goValues(list: String): Set<String> {
    val text = File("../../ui/src/backend/values.json").readText()
    val body = Regex("\"$list\": \\[(.*?)]", RegexOption.DOT_MATCHES_ALL).find(text)!!.groupValues[1]
    return Regex("\"(.*?)\"").findAll(body).map { it.groupValues[1] }.toSet()
}

class ErrorCodeTest {
    /** The codes of what only the desktop app does: security keys, an account set up with keys or with another RP ID. */
    private fun desktopOnly(code: String) =
        code.startsWith("security-key") || code.startsWith("pin-") || code == "setup-refused" || code == "rp-mismatch"

    @Test
    fun knowsTheCodesOfTheCore() {
        assertEquals(goValues("errorCodes").filterNot(::desktopOnly).toSet(), ErrorCode.entries.map { it.code }.toSet())
    }

    @Test
    fun mapsTheMessagesOfTheBindings() {
        for (c in ErrorCode.entries) {
            assertEquals(c, ErrorCode.of(c.code))
            assertEquals(c, ErrorCode.of("java.lang.Exception: ${c.code}"))
        }
        assertEquals(ErrorCode.UNKNOWN, ErrorCode.of("lockedx"))
        assertEquals(ErrorCode.UNKNOWN, ErrorCode.of("the server said: something"))
        assertEquals(ErrorCode.UNKNOWN, ErrorCode.of(null))
    }

    @Test
    fun loginNeverPrintsItsSecret() {
        assertFalse(Login("alice", "s3cret").toString().contains("s3cret"))
    }
}
