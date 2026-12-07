package space.symbolon.android.qr

import kotlin.random.Random
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QrCodesTest {
    private val payload = "SYMBOLON:PAIR:0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV"

    /** Renders [m] as a luminance image with [scale] pixels per module, rows padded to [stride]. */
    private fun render(m: QrMatrix, scale: Int, stride: Int): ByteArray {
        val side = m.size * scale
        val out = ByteArray(stride * side) { 0x40 }
        for (y in 0 until side) {
            for (x in 0 until side) {
                out[y * stride + x] = if (m.get(x / scale, y / scale)) 0x10 else 0xF0.toByte()
            }
        }
        return out
    }

    @Test
    fun encodedPayloadDecodes() {
        val m = QrCodes.encode(payload)
        assertTrue("version 3 or smaller with the quiet zone", m.size <= 29 + 8)
        val side = m.size * 6
        assertEquals(payload, QrCodes.decode(render(m, 6, side + 16), side, side, side + 16))
        assertEquals(payload, QrCodes.pairingCandidate(QrCodes.decode(render(m, 6, side), side, side, side)))
    }

    @Test
    fun unreadableImagesAreNoCode() {
        val noise = Random(7).nextBytes(320 * 240)
        assertNull(QrCodes.decode(noise, 320, 240, 320))
        assertNull(QrCodes.decode(ByteArray(64 * 64) { 0x7F }, 64, 64, 64))
        // Inconsistent dimensions are refused before the decoder sees them.
        assertNull(QrCodes.decode(ByteArray(10), 4, 4, 4))
        assertNull(QrCodes.decode(ByteArray(16), 4, 4, 3))
        assertNull(QrCodes.decode(ByteArray(16), 0, 4, 4))
        assertNull(QrCodes.decode(ByteArray(16), 4, 0, 4))
    }

    @Test
    fun onlyPairingPayloadsArePassedOn() {
        assertEquals(payload, QrCodes.pairingCandidate(payload))
        assertNull(QrCodes.pairingCandidate(null))
        assertNull(QrCodes.pairingCandidate("https://example.org/"))
        assertNull(QrCodes.pairingCandidate(payload + "X"))
        assertNull(QrCodes.pairingCandidate("SYMBOLON:CONFIRM:0123-4567-89AB-CDEF-GHJK-MNPQ-RS"))
        // Another QR code in view is read but not passed on.
        val m = QrCodes.encode("WIFI:S:example;;")
        val side = m.size * 4
        assertNull(QrCodes.pairingCandidate(QrCodes.decode(render(m, 4, side), side, side, side)))
    }
}
