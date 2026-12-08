package space.symbolon.android.push

import java.io.File
import java.security.SecureRandom
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.LockState
import space.symbolon.android.ui.FakeBackend

class MemoryPushStore : PushStore {
    override var enabled = false
    override var token: String? = null
    override var distributor: String? = null
    override var keys: WebPush.Keys? = null
    override var endpoint: String? = null
    override var rotatedAt = 0L
}

class FakeDistributor(var installed: List<String> = listOf("io.heckel.ntfy")) : Distributor {
    val sent = mutableListOf<String>()
    override fun available() = installed
    override fun label(distributor: String) = if (distributor == "io.heckel.ntfy") "ntfy" else distributor
    override fun register(distributor: String, token: String) {
        sent += "register $distributor $token"
    }
    override fun unregister(distributor: String, token: String) {
        sent += "unregister $distributor $token"
    }
    override fun acknowledge(distributor: String, token: String, id: String) {
        sent += "ack $id"
    }
}

/** The "ping" vector of spec/test-vectors/webpush.json: the subscription's keys and one ping body. */
private object PingVector {
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private val block = File("../../spec/test-vectors/webpush.json").readText().split("\"name\":").drop(1)
        .first { it.trimStart().startsWith("\"ping\"") }
    private fun field(k: String) = hex(Regex("\"$k\": \"([0-9a-f]*)\"").find(block)!!.groupValues[1])
    val keys = WebPush.Keys(WebPush.privateFromScalar(field("ua_private")), field("ua_public"), field("auth"))
    val body = field("body")
}

/**
 * spec/17 NT-12: a ping only schedules the sync. Broadcasts with another token, garbled or forged messages, other
 * plaintexts and messages for other keys do nothing; a valid ping and its replays schedule the sync and nothing
 * else (the content goes nowhere).
 */
class PushHandlerTest {
    private val store = MemoryPushStore().apply {
        enabled = true
        token = "t0k3n"
        keys = PingVector.keys
    }
    private var scheduled = 0
    private val handler = PushHandler(store) { scheduled++ }

    @Test
    fun validPingSchedulesTheSync() {
        assertTrue(handler.onMessage("t0k3n", PingVector.body))
        assertTrue(handler.onMessage("t0k3n", PingVector.body)) // a replay is one more sync, nothing else
        assertEquals(2, scheduled)
        assertNull(store.endpoint)
    }

    @Test
    fun forgedPingsDoNothing() {
        val flipped = PingVector.body.clone().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val other = WebPush.generate()
        val rfc = File("../../spec/test-vectors/webpush.json").readText().split("\"name\":").drop(1)
            .first { it.trimStart().startsWith("\"RFC 8291") }
        val rfcBody = Regex("\"body\": \"([0-9a-f]*)\"").find(rfc)!!.groupValues[1]
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val cases = listOf(
            "t0k3n" to flipped, // modified tag
            "t0k3n" to ByteArray(124), // zeros
            "t0k3n" to "sync".toByteArray(), // plaintext
            "t0k3n" to rfcBody, // a valid WebPush message for other keys
            "other" to PingVector.body, // another token
            null to PingVector.body, // no token
            "t0k3n" to null, // no message
        )
        for ((token, msg) in cases) assertFalse(handler.onMessage(token, msg))
        store.keys = WebPush.Keys(other.private, other.public, other.auth)
        assertFalse(handler.onMessage("t0k3n", PingVector.body)) // the ping of the old keys after a rotation
        store.keys = null
        assertFalse(handler.onMessage("t0k3n", PingVector.body))
        store.keys = PingVector.keys
        store.enabled = false
        assertFalse(handler.onMessage("t0k3n", PingVector.body)) // switched off
        store.enabled = true
        store.token = null
        assertFalse(handler.onMessage(null, PingVector.body))
        assertEquals(0, scheduled)
    }

    @Test
    fun endpoints() {
        assertFalse(handler.onNewEndpoint("other", "https://push.example.org/up"))
        assertFalse(handler.onNewEndpoint("t0k3n", ""))
        assertFalse(handler.onNewEndpoint("t0k3n", null))
        assertFalse(handler.onNewEndpoint("t0k3n", "https://push.example.org/" + "a".repeat(1000)))
        assertNull(store.endpoint)
        assertTrue(handler.onNewEndpoint("t0k3n", "https://push.example.org/up"))
        assertEquals("https://push.example.org/up", store.endpoint)
        assertEquals(1, scheduled)
        assertFalse(handler.onUnregistered("other"))
        assertEquals("https://push.example.org/up", store.endpoint)
        assertTrue(handler.onUnregistered("t0k3n"))
        assertNull(store.endpoint)
    }
}

/** The settings side (NT-6, NT-10): enable, register after unlock, rotate after 30 days, disable. */
class PushControllerTest {
    private val store = MemoryPushStore()
    private val backend = FakeBackend()
    private val dist = FakeDistributor()
    private var clock = 1_000_000L
    private val controller = PushController(store, backend, dist, now = { clock }, random = SecureRandom())

    @Test
    fun lifecycle() {
        assertEquals(PushStatus.OFF, controller.status())
        assertEquals(PushStatus.OFF, controller.refresh())
        assertEquals(PushStatus.NO_DISTRIBUTOR, PushController(store, backend, FakeDistributor(emptyList())).enable())
        assertEquals(PushStatus.WAITING, controller.enable())
        val token = store.token!!
        assertEquals(32, token.length)
        assertEquals(listOf("register io.heckel.ntfy $token"), dist.sent)
        assertEquals(PushStatus.WAITING, controller.status())
        assertEquals(PushStatus.WAITING, controller.refresh()) // no endpoint yet

        store.endpoint = "https://push.example.org/up"
        assertEquals(PushStatus.ACTIVE, controller.status())
        assertEquals(PushStatus.WAITING, controller.refresh()) // locked: at the next unlock
        backend.lockState.value = LockState.UNLOCKED
        assertEquals(PushStatus.ACTIVE, controller.refresh())
        assertEquals("https://push.example.org/up", backend.registered!!.first)
        assertEquals(store.keys!!.public.toList(), backend.registered!!.second.toList())

        backend.registerError = ErrorCode.INVALID
        assertEquals(PushStatus.REFUSED, controller.refresh())
        backend.registerError = ErrorCode.UNAVAILABLE
        assertEquals(PushStatus.SERVER_OFF, controller.refresh())
        backend.registerError = ErrorCode.UNKNOWN
        assertEquals(PushStatus.ERROR, controller.refresh())
        backend.registerError = null
        backend.pushEnabled = false
        assertEquals(PushStatus.SERVER_OFF, controller.refresh())
        backend.pushEnabled = true
        val keys = store.keys
        store.keys = null
        assertEquals(PushStatus.ERROR, controller.refresh())
        store.keys = keys

        // Rotation after 30 days: the old token is unregistered, new token and keys are registered.
        clock += PushController.ROTATE_AFTER_MS
        assertEquals(PushStatus.WAITING, controller.refresh())
        assertNotEquals(token, store.token)
        assertNull(store.endpoint)
        assertTrue(dist.sent.contains("unregister io.heckel.ntfy $token"))
        store.distributor = null
        assertEquals(PushStatus.NO_DISTRIBUTOR, controller.refresh())
        store.distributor = "io.heckel.ntfy"

        // Off: unregistered at the distributor and the server, everything forgotten.
        val t2 = store.token!!
        assertEquals(PushStatus.OFF, controller.disable())
        assertTrue(dist.sent.contains("unregister io.heckel.ntfy $t2"))
        assertTrue(backend.calls.contains("unregister"))
        assertFalse(store.enabled)
        assertNull(store.token)
        assertNull(store.keys)
        assertEquals(PushStatus.OFF, controller.disable()) // again: nothing to unregister at the distributor
        backend.lockState.value = LockState.LOCKED
        assertEquals(PushStatus.OFF, controller.disable()) // locked: the server keeps it until the next refresh
    }

    /**
     * spec/17 NT-9: any app can declare itself a distributor and would learn when this device gets pings (and could
     * drop them). With several installed nothing is registered until the user picks one; a pick that is not
     * installed is refused; with one it is used; the one in use is shown by name and package.
     */
    @Test
    fun distributorIsTheUsersChoice() {
        dist.installed = listOf("com.example.a.push", "io.heckel.ntfy")
        assertEquals(PushStatus.CHOOSE, controller.enable())
        assertFalse(store.enabled)
        assertNull(store.token)
        assertTrue(dist.sent.isEmpty())
        assertEquals(listOf(DistributorApp("com.example.a.push", "com.example.a.push"), DistributorApp("io.heckel.ntfy", "ntfy")),
            controller.distributors())
        assertNull(controller.current())
        assertEquals(PushStatus.CHOOSE, controller.enable("org.example.not.installed"))
        assertTrue(dist.sent.isEmpty())

        assertEquals(PushStatus.WAITING, controller.enable("io.heckel.ntfy"))
        assertEquals("io.heckel.ntfy", store.distributor)
        assertEquals(listOf("register io.heckel.ntfy ${store.token}"), dist.sent)
        assertEquals(DistributorApp("io.heckel.ntfy", "ntfy"), controller.current())
        // Rotation keeps the chosen one, even if another app sorts first.
        clock += PushController.ROTATE_AFTER_MS
        assertEquals(PushStatus.WAITING, controller.refresh())
        assertTrue(dist.sent.last().startsWith("register io.heckel.ntfy "))

        assertEquals(PushStatus.OFF, controller.disable())
        assertNull(controller.current())
        dist.installed = listOf("com.example.a.push")
        assertEquals(PushStatus.WAITING, controller.enable())
        assertEquals(DistributorApp("com.example.a.push", "com.example.a.push"), controller.current())
        store.enabled = false
        assertNull(controller.current()) // a stored package of a switched-off subscription is not shown
    }
}
