package space.symbolon.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class ErrorCodeTest {
    @Test
    fun mapsTheMessagesOfTheBindings() {
        assertEquals(ErrorCode.LOCKED, ErrorCode.of("locked"))
        assertEquals(ErrorCode.UNLOCK_FAILED, ErrorCode.of("java.lang.Exception: unlock-failed"))
        assertEquals(ErrorCode.NOT_FOUND, ErrorCode.of("not-found"))
        assertEquals(ErrorCode.CHANGED, ErrorCode.of("java.lang.Exception: changed"))
        assertEquals(ErrorCode.UNKNOWN, ErrorCode.of("lockedx"))
        assertEquals(ErrorCode.UNKNOWN, ErrorCode.of("the server said: something"))
        assertEquals(ErrorCode.UNKNOWN, ErrorCode.of(null))
    }

    @Test
    fun loginNeverPrintsItsSecret() {
        assertFalse(Login("alice", "s3cret").toString().contains("s3cret"))
    }
}
