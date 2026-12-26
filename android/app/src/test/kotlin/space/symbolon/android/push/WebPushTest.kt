package space.symbolon.android.push

import java.io.File
import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** WebPush decryption (spec/17 NT-4, NT-12) against RFC 8291 Appendix A and spec/test-vectors/webpush.json. */
class WebPushTest {
    private fun b64u(s: String): ByteArray = Base64.getUrlDecoder().decode(s)
    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun keys(priv: ByteArray, pub: ByteArray, auth: ByteArray) =
        WebPush.Keys(WebPush.privateFromScalar(priv), pub, auth)

    @Test
    fun rfc8291() {
        val k = keys(b64u("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"),
            b64u("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
            b64u("BTBZMqHH6r4Tts7J_aSIgg"))
        val body = b64u("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8") +
            b64u("8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ")
        assertEquals("When I grow up, I want to be a watermelon", String(WebPush.open(k, body)!!))
    }

    /** Every vector of the shared file: the valid ones open to their plaintext, the negative ones to nothing. */
    @Test
    fun sharedVectors() {
        val file = File("../../spec/test-vectors/webpush.json")
        val json = file.readText()
        val blocks = json.split("\"name\":").drop(1)
        assertTrue("vectors", blocks.size >= 9)
        var valid = 0
        for (b in blocks) {
            fun field(k: String) = Regex("\"$k\": \"([0-9a-f]*)\"").find(b)?.groupValues?.get(1)
            val k = keys(hex(field("ua_private")!!), hex(field("ua_public")!!), hex(field("auth")!!))
            val got = WebPush.open(k, hex(field("body")!!))
            if (b.contains("\"valid\": true")) {
                assertArrayEquals(b.substringBefore(","), hex(field("pt")!!), got)
                valid++
            } else {
                assertNull(b.substringBefore(","), got)
            }
        }
        assertEquals(2, valid)
    }

    /** Only LABEL("push-sync") and a slot of its size are a ping (NT-12). */
    @Test
    fun slots() {
        val label = "symbolon/v1/push-sync".toByteArray()
        val slot = ByteArray(WebPush.SLOT_SIZE) { it.toByte() }
        assertArrayEquals(slot, WebPush.slot(label + slot))
        for (other in listOf(label, label + slot + 0, label + slot.copyOf(slot.size - 1), slot + label, ByteArray(0))) {
            assertNull(WebPush.slot(other))
        }
    }

    @Test
    fun generatedKeysMatchTheVectorForm() {
        val k = WebPush.generate()
        assertEquals(WebPush.PUBLIC_KEY_SIZE, k.public.size)
        assertEquals(4, k.public[0].toInt())
        assertEquals(WebPush.AUTH_SIZE, k.auth.size)
        assertEquals("WebPush.Keys(redacted)", k.toString())
        assertNotNull(WebPush.privateFromScalar(ByteArray(32) { 1 }))
    }

    @Test
    fun malformedBodies() {
        val k = WebPush.generate()
        for (body in listOf(ByteArray(0), ByteArray(102), ByteArray(4097), ByteArray(200) { 0x41 })) {
            assertNull(WebPush.open(k, body))
        }
        assertNull(WebPush.open(WebPush.Keys(k.private, k.public, ByteArray(15)), ByteArray(200)))
    }
}
