package space.symbolon.android.qr

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/** The modules of a QR code, row-major, [size] × [size], quiet zone included; true is dark. */
class QrMatrix(val size: Int, private val dark: BooleanArray) {
    fun get(x: Int, y: Int): Boolean = dark[y * size + x]
}

/**
 * QR codes of the pairing (spec/05 PR-9) with ZXing's core library (pure Java, no network, no Android parts): the
 * new device draws its code, the existing device reads it from camera frames. What a camera reads is untrusted:
 * the decoder runs on the scanner's own thread, every failure is "no code", and only a short text with the pairing
 * prefix is passed on; the core checks it exactly (account.PairingCodeFromQR).
 */
object QrCodes {
    /** The start of a pairing payload (account.PairingQRPrefix). */
    const val PAIRING_PREFIX = "SYMBOLON:PAIR:"

    /** The length of a pairing payload: the prefix and 28 symbols in 7 groups of 4. */
    const val PAIRING_LENGTH = 48

    /** The modules of [text] with error correction M and a quiet zone of 4 modules. */
    fun encode(text: String): QrMatrix {
        val hints = mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 4)
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
        return QrMatrix(m.width, BooleanArray(m.width * m.height) { m.get(it % m.width, it / m.width) })
    }

    private val decodeHints = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))

    /**
     * The text of a QR code in a luminance image ([luma]: [height] rows of [rowStride] bytes, the first [width] of
     * each used; the Y plane of a camera frame), null without a readable code.
     */
    fun decode(luma: ByteArray, width: Int, height: Int, rowStride: Int): String? {
        if (width <= 0 || height <= 0 || rowStride < width || luma.size < rowStride * height) return null
        val source = PlanarYUVLuminanceSource(luma, rowStride, height, 0, 0, width, height, false)
        return try {
            QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), decodeHints).text
        } catch (_: ReaderException) {
            null
        } catch (_: RuntimeException) {
            null // a decoder bug on a crafted image must not end the app; the frame counts as unreadable
        }
    }

    /** A decoded text worth passing to the core: the pairing prefix and the exact length; the core checks the rest. */
    fun pairingCandidate(text: String?): String? =
        text?.takeIf { it.length == PAIRING_LENGTH && it.startsWith(PAIRING_PREFIX) }
}
