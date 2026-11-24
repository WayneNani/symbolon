package tools.symbolon.android.push

import java.security.SecureRandom
import tools.symbolon.android.core.BackendException
import tools.symbolon.android.core.ErrorCode
import tools.symbolon.android.core.VaultBackend

/**
 * Notifications without content (spec/17 §5): the app's state of its push subscription. Kept in private,
 * no-backup storage; nothing in it protects vault data (the keys only authenticate pings).
 */
interface PushStore {
    /** The user switched notifications on for this device (NT-6). */
    var enabled: Boolean
    /** The UnifiedPush connection token (secret between app and distributor, 128 random bits). */
    var token: String?
    /** The package of the distributor app. */
    var distributor: String?
    /** The WebPush keys of the subscription (NT-7). */
    var keys: WebPush.Keys?
    /** The endpoint the distributor gave for [token], or null while none arrived. */
    var endpoint: String?
    /** When the token and keys were made (milliseconds), for the rotation of NT-10. */
    var rotatedAt: Long
}

/** The distributor side of UnifiedPush (AND_3), as the Android implementation sends it. */
interface Distributor {
    /** Packages of installed distributors, in a stable order. */
    fun available(): List<String>
    fun register(distributor: String, token: String)
    fun unregister(distributor: String, token: String)
    fun acknowledge(distributor: String, token: String, id: String)
}

/**
 * What arrives from the distributor. Every broadcast is untrusted: any app can send one to the exported receiver,
 * so everything is checked against the stored token and, for messages, the subscription's keys (NT-12). A message
 * that passes only schedules the normal sync; its content is never shown, stored or parsed beyond the comparison
 * with the constant ping.
 */
class PushHandler(private val store: PushStore, private val schedule: () -> Unit) {
    private fun ours(token: String?): Boolean {
        val mine = store.token ?: return false
        return store.enabled && token == mine
    }

    /** A message; true if it scheduled a sync. */
    fun onMessage(token: String?, message: ByteArray?): Boolean {
        if (!ours(token) || message == null) return false
        val keys = store.keys ?: return false
        val plain = WebPush.open(keys, message) ?: return false
        if (!plain.contentEquals(WebPush.PING)) return false
        schedule()
        return true
    }

    /** A new endpoint for our token: registered at the server with the next sync job or unlock. */
    fun onNewEndpoint(token: String?, endpoint: String?): Boolean {
        if (!ours(token) || endpoint.isNullOrEmpty() || endpoint.length > MAX_ENDPOINT) return false
        store.endpoint = endpoint
        schedule()
        return true
    }

    /** The distributor dropped our registration (or refused it): no endpoint until the user enables it again. */
    fun onUnregistered(token: String?): Boolean {
        if (!ours(token)) return false
        store.endpoint = null
        return true
    }

    companion object {
        const val MAX_ENDPOINT = 1000
    }
}

/** What the settings show. */
enum class PushStatus { OFF, NO_DISTRIBUTOR, WAITING, ACTIVE, SERVER_OFF, REFUSED, ERROR }

/**
 * Turns notifications on and off and keeps the server's copy of the subscription current: after every unlock the
 * app registers its subscription again (an unchanged one changes nothing at the server, a dropped one comes back),
 * and every 30 days it rotates token, endpoint and keys (NT-10).
 */
class PushController(
    private val store: PushStore,
    private val backend: VaultBackend,
    private val distributor: Distributor,
    private val now: () -> Long = System::currentTimeMillis,
    private val random: SecureRandom = SecureRandom(),
) {
    fun status(): PushStatus = when {
        !store.enabled -> PushStatus.OFF
        store.endpoint == null -> PushStatus.WAITING
        else -> PushStatus.ACTIVE
    }

    /** Switches notifications on: a fresh token and keys, registration at the first distributor. */
    fun enable(): PushStatus {
        val d = distributor.available().firstOrNull() ?: return PushStatus.NO_DISTRIBUTOR
        store.enabled = true
        renew(d)
        return PushStatus.WAITING
    }

    /** Switches notifications off at the distributor and the server and forgets token and keys (NT-6). */
    fun disable(): PushStatus {
        val d = store.distributor
        val t = store.token
        if (d != null && t != null) distributor.unregister(d, t)
        store.enabled = false
        store.token = null
        store.keys = null
        store.endpoint = null
        store.distributor = null
        return try {
            backend.unregisterPush()
            PushStatus.OFF
        } catch (e: BackendException) {
            if (e.code == ErrorCode.LOCKED) PushStatus.OFF else PushStatus.ERROR
        }
    }

    /**
     * Brings the server's copy up to date (after an unlock and in the sync job): rotates when due, else registers
     * the current endpoint. Needs the unlocked core; a locked one leaves it for the next unlock.
     */
    fun refresh(): PushStatus {
        if (!store.enabled) return PushStatus.OFF
        val d = store.distributor ?: return PushStatus.NO_DISTRIBUTOR
        if (now() - store.rotatedAt >= ROTATE_AFTER_MS) {
            store.token?.let { distributor.unregister(d, it) }
            renew(d)
            return PushStatus.WAITING
        }
        val endpoint = store.endpoint ?: return PushStatus.WAITING
        val keys = store.keys ?: return PushStatus.ERROR
        return try {
            if (!backend.pushConfig().enabled) return PushStatus.SERVER_OFF
            backend.registerPush(endpoint, keys.public, keys.auth)
            PushStatus.ACTIVE
        } catch (e: BackendException) {
            when (e.code) {
                ErrorCode.LOCKED -> PushStatus.WAITING
                ErrorCode.INVALID -> PushStatus.REFUSED
                ErrorCode.UNAVAILABLE -> PushStatus.SERVER_OFF
                else -> PushStatus.ERROR
            }
        }
    }

    private fun renew(d: String) {
        val token = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
        store.token = token
        store.keys = WebPush.generate(random)
        store.endpoint = null
        store.distributor = d
        store.rotatedAt = now()
        distributor.register(d, token)
    }

    companion object {
        const val ROTATE_AFTER_MS = 30L * 24 * 60 * 60 * 1000
    }
}
