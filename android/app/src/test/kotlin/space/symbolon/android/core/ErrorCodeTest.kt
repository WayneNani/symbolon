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
        assertEquals(ErrorCode.STATE_MISSING, ErrorCode.of("java.lang.Exception: state-missing"))
        assertEquals(ErrorCode.STATE_CHANGED, ErrorCode.of("state-changed"))
        assertEquals(ErrorCode.STORAGE_FULL, ErrorCode.of("storage-full"))
        assertEquals(ErrorCode.NOT_STORED, ErrorCode.of("not-stored"))
        assertEquals(ErrorCode.SERVER_UPDATE, ErrorCode.of("java.lang.Exception: server-update"))
        assertEquals(ErrorCode.CONTESTED, ErrorCode.of("contested"))
        assertEquals(ErrorCode.BROKEN_HEADS, ErrorCode.of("broken-heads"))
        assertEquals(ErrorCode.WRITE_LOST, ErrorCode.of("java.lang.Exception: write-lost"))
        assertEquals(ErrorCode.KEY_PENDING, ErrorCode.of("key-pending"))
        assertEquals(ErrorCode.VAULT_BUSY, ErrorCode.of("vault-busy"))
        assertEquals(ErrorCode.NO_COPIES, ErrorCode.of("no-copies"))
        assertEquals(ErrorCode.SAVED_UNREAD, ErrorCode.of("java.lang.Exception: saved-unread"))
        assertEquals(ErrorCode.VAULT_STOPPED, ErrorCode.of("vault-stopped"))
        assertEquals(ErrorCode.UNKNOWN, ErrorCode.of("lockedx"))
        assertEquals(ErrorCode.UNKNOWN, ErrorCode.of("the server said: something"))
        assertEquals(ErrorCode.UNKNOWN, ErrorCode.of(null))
    }

    @Test
    fun loginNeverPrintsItsSecret() {
        assertFalse(Login("alice", "s3cret").toString().contains("s3cret"))
    }
}
