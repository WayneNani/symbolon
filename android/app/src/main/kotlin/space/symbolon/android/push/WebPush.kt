package space.symbolon.android.push

import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The receiving side of WebPush message encryption (RFC 8291, content coding aes128gcm of RFC 8188), with the
 * platform's JCA only: the app's half of spec/17 NT-4 and NT-12. The server's half is `core/crypto/webpush.go`; both
 * pass `spec/test-vectors/webpush.json`.
 *
 * The keys only authenticate pings (a ping proves nothing beyond "the holder of auth sent this"); they protect no
 * vault data. They live in the app's private, no-backup preferences.
 */
object WebPush {
    const val PUBLIC_KEY_SIZE = 65
    const val AUTH_SIZE = 16
    const val HEADER_SIZE = 16 + 4 + 1 + PUBLIC_KEY_SIZE
    const val MAX_BODY = 4096
    private const val TAG_SIZE = 16

    /** The size of a ping's slot: the hint of an open agent request, or zeros (spec/17 NT-4). */
    const val SLOT_SIZE = 16 + 1097
    private val PING = "symbolon/v1/push-sync".toByteArray(Charsets.US_ASCII)

    /** The slot of a ping's plaintext LABEL("push-sync") ‖ slot, null for any other plaintext (NT-12). */
    fun slot(plain: ByteArray): ByteArray? {
        if (plain.size != PING.size + SLOT_SIZE || !plain.copyOf(PING.size).contentEquals(PING)) return null
        return plain.copyOfRange(PING.size, plain.size)
    }

    private val P256: ECParameterSpec by lazy {
        AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
    }

    /** A subscription's keys: the PKCS#8 private key, the uncompressed public key and the auth secret. */
    class Keys(val private: ByteArray, val public: ByteArray, val auth: ByteArray) {
        override fun toString(): String = "WebPush.Keys(redacted)"
    }

    /** Generates the keys of a new subscription (NT-7, NT-10). */
    fun generate(random: SecureRandom = SecureRandom()): Keys {
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1"), random) }
            .generateKeyPair()
        val auth = ByteArray(AUTH_SIZE).also(random::nextBytes)
        return Keys(kp.private.encoded, encode(kp.public as ECPublicKey), auth)
    }

    /** The private key of a raw scalar (test vectors). */
    fun privateFromScalar(d: ByteArray): ByteArray =
        KeyFactory.getInstance("EC").generatePrivate(java.security.spec.ECPrivateKeySpec(BigInteger(1, d), P256)).encoded

    /**
     * Decrypts a message for the subscription, or returns null for anything that is not one well-formed, authentic
     * record: wrong size, idlen other than 65, a record larger than rs, a sender key off the curve, a failed tag or a
     * delimiter other than 0x02. The caller learns nothing else about a rejected message.
     */
    fun open(keys: Keys, body: ByteArray): ByteArray? = try {
        openOrThrow(keys, body)
    } catch (_: Exception) {
        null
    }

    private fun openOrThrow(keys: Keys, body: ByteArray): ByteArray? {
        if (keys.auth.size != AUTH_SIZE) return null
        if (body.size > MAX_BODY) return null
        if (body.size < HEADER_SIZE + 1 + TAG_SIZE) return null
        val salt = body.copyOfRange(0, 16)
        val rs = ByteBuffer.wrap(body, 16, 4).int.toLong() and 0xffffffffL
        if (body[20].toInt() != PUBLIC_KEY_SIZE) return null
        val record = body.copyOfRange(HEADER_SIZE, body.size)
        if (record.size > rs) return null
        val sender = decode(body.copyOfRange(21, HEADER_SIZE)) ?: return null
        val priv = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(keys.private)) as ECPrivateKey
        val secret = KeyAgreement.getInstance("ECDH").run {
            init(priv)
            doPhase(sender, true)
            generateSecret()
        }
        val keyInfo = "WebPush: info".toByteArray(Charsets.US_ASCII) + 0 + keys.public + body.copyOfRange(21, HEADER_SIZE)
        val ikm = hkdf(keys.auth, secret, keyInfo, 32)
        val cek = hkdf(salt, ikm, "Content-Encoding: aes128gcm".toByteArray(Charsets.US_ASCII) + 0, 16)
        val nonce = hkdf(salt, ikm, "Content-Encoding: nonce".toByteArray(Charsets.US_ASCII) + 0, 12)
        val plain = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(TAG_SIZE * 8, nonce))
            doFinal(record)
        }
        var end = plain.size
        while (end > 0 && plain[end - 1].toInt() == 0) end--
        if (end == 0 || plain[end - 1].toInt() != 2) return null
        return plain.copyOfRange(0, end - 1)
    }

    /** HKDF-SHA-256 with one output block (RFC 5869; length at most 32). */
    private fun hkdf(salt: ByteArray, ikm: ByteArray, info: ByteArray, length: Int): ByteArray {
        val prk = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(salt, "HmacSHA256"))
            doFinal(ikm)
        }
        val okm = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(prk, "HmacSHA256"))
            update(info)
            doFinal(byteArrayOf(1))
        }
        return okm.copyOf(length)
    }

    /** 0x04 ‖ X ‖ Y with 32-byte coordinates. */
    fun encode(k: ECPublicKey): ByteArray =
        byteArrayOf(4) + fixed(k.w.affineX) + fixed(k.w.affineY)

    private fun fixed(v: BigInteger): ByteArray {
        val b = v.toByteArray()
        return when {
            b.size == 32 -> b
            b.size > 32 -> b.copyOfRange(b.size - 32, b.size)
            else -> ByteArray(32 - b.size) + b
        }
    }

    /** An uncompressed point on P-256, or null (the provider checks that the point is on the curve). */
    private fun decode(b: ByteArray): ECPublicKey? {
        if (b.size != PUBLIC_KEY_SIZE || b[0].toInt() != 4) return null
        val x = BigInteger(1, b.copyOfRange(1, 33))
        val y = BigInteger(1, b.copyOfRange(33, 65))
        if (!onCurve(x, y)) return null
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), P256)) as ECPublicKey
    }

    /** y² = x³ + ax + b mod p, with coordinates below p: not every provider checks it in generatePublic. */
    private fun onCurve(x: BigInteger, y: BigInteger): Boolean {
        val field = P256.curve.field as java.security.spec.ECFieldFp
        val p = field.p
        if (x >= p || y >= p) return false
        val left = y.modPow(BigInteger.valueOf(2), p)
        val right = x.modPow(BigInteger.valueOf(3), p).add(P256.curve.a.multiply(x)).add(P256.curve.b).mod(p)
        return left == right
    }
}
