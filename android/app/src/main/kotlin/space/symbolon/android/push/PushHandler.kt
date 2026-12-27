package space.symbolon.android.push

import java.security.SecureRandom
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.VaultBackend

/**
 * Notifications without content (spec/17 §5): the app's state of its push subscription. Kept in private,
 * no-backup storage; nothing in it protects vault data (the keys only authenticate pings and open their hints).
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
    /** What the distributor last reported against our registration (NT-22), null while nothing is wrong. */
    var problem: PushProblem?
    /** Consecutive registration failures that are retried automatically (NT-22), for the backoff. */
    var attempts: Int
    /** When the next automatic registration attempt is due (milliseconds), 0 for none. */
    var retryAt: Long
    /** The slot of the last ping, for its job (NT-14): ciphertext or zeros. */
    var slot: ByteArray?
    /** The table that opens a slot while the app is locked (spec/23 AG-30); it holds keys and is kept encrypted. */
    var hints: ByteArray?
}

/**
 * What a distributor reported instead of an endpoint (spec/17 NT-22). The reasons of REGISTRATION_FAILED in AND_3:
 * INTERNAL_ERROR and NETWORK (and a missing or unknown reason) are retried with a backoff, ACTION_REQUIRED (the
 * distributor needs the user, for example a sign-in at its server) is retried when the user unlocks the app,
 * VAPID_REQUIRED is not retried (no VAPID in this version, OI-181). UNREGISTERED: the distributor ended the
 * registration; the app never moves to another distributor by itself (NT-6a), the user chooses again.
 */
enum class PushProblem {
    RETRY, ACTION_REQUIRED, VAPID_REQUIRED, UNREGISTERED;

    companion object {
        /** The problem of a REGISTRATION_FAILED reason (AND_3: the extra is optional, unknown values are generic). */
        fun ofReason(reason: String?): PushProblem = when (reason) {
            "ACTION_REQUIRED" -> ACTION_REQUIRED
            "VAPID_REQUIRED" -> VAPID_REQUIRED
            else -> RETRY
        }
    }
}

/** A fresh UnifiedPush connection token: 128 random bits as hex (AND_3 allows up to 100 bytes). */
internal fun newToken(random: SecureRandom): String =
    ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }

/** The distributor side of UnifiedPush (AND_3), as the Android implementation sends it. */
interface Distributor {
    /** Packages of installed distributors, in a stable order. */
    fun available(): List<String>
    /** The name the system shows for a distributor app (any app can choose it: shown with the package). */
    fun label(distributor: String): String
    fun register(distributor: String, token: String)
    fun unregister(distributor: String, token: String)
    fun acknowledge(distributor: String, token: String, id: String)
}

/**
 * What arrives from the distributor. Every broadcast is untrusted: any app can send one to the exported receiver,
 * so everything is checked against the stored token and, for messages, the subscription's keys (NT-12). A message
 * that passes only schedules the normal sync and leaves its slot for that job; nothing else of it is kept or shown.
 */
class PushHandler(
    private val store: PushStore,
    private val schedule: () -> Unit,
    private val retry: (delayMs: Long) -> Unit = {},
    private val now: () -> Long = System::currentTimeMillis,
    private val random: SecureRandom = SecureRandom(),
) {
    private fun ours(token: String?): Boolean {
        val mine = store.token ?: return false
        return store.enabled && token == mine
    }

    /** A message; true if it scheduled a sync. */
    fun onMessage(token: String?, message: ByteArray?): Boolean {
        if (!ours(token) || message == null) return false
        val keys = store.keys ?: return false
        val plain = WebPush.open(keys, message) ?: return false
        store.slot = WebPush.slot(plain) ?: return false
        schedule()
        return true
    }

    /** A new endpoint for our token: registered at the server with the next sync job or unlock. */
    fun onNewEndpoint(token: String?, endpoint: String?): Boolean {
        if (!ours(token) || endpoint.isNullOrEmpty() || endpoint.length > MAX_ENDPOINT) return false
        store.endpoint = endpoint
        store.problem = null
        store.attempts = 0
        store.retryAt = 0
        schedule()
        return true
    }

    /**
     * The distributor could not register our token (NT-22). After an endpoint for this token arrived, AND_3 says to
     * ignore it: the registration works. Otherwise the token is spent (the next attempt uses a new one) and the
     * reason decides: a generic or network failure is retried after a backoff (at most [MAX_AUTO_RETRIES] times by
     * itself, then at each unlock), the others wait for the user. True if it changed the state.
     */
    fun onRegistrationFailed(token: String?, reason: String?): Boolean {
        if (!ours(token) || store.endpoint != null) return false
        val problem = PushProblem.ofReason(reason)
        store.token = newToken(random)
        store.problem = problem
        if (problem == PushProblem.RETRY) {
            val attempts = store.attempts + 1
            val delay = backoff(attempts)
            store.attempts = attempts
            store.retryAt = now() + delay
            if (attempts <= MAX_AUTO_RETRIES) retry(delay)
        }
        return true
    }

    /**
     * The distributor ended our registration (NT-22): the endpoint and the token are gone, and the settings ask the
     * user to choose again. A `useDistributor` extra (another distributor named by this one) is ignored: only the
     * user picks the distributor (NT-6a).
     */
    fun onUnregistered(token: String?): Boolean {
        if (!ours(token)) return false
        store.endpoint = null
        store.token = null
        store.problem = PushProblem.UNREGISTERED
        store.attempts = 0
        store.retryAt = 0
        return true
    }

    companion object {
        const val MAX_ENDPOINT = 1000

        /** Automatic retries of a failed registration before only an unlock tries again. */
        const val MAX_AUTO_RETRIES = 8
        private const val FIRST_RETRY_MS = 30_000L
        private const val MAX_RETRY_MS = 60L * 60 * 1000

        /** 30 s, 1 min, 2 min, … doubled per failure, at most one hour. */
        fun backoff(attempts: Int): Long =
            if (attempts >= 8) MAX_RETRY_MS else minOf(MAX_RETRY_MS, FIRST_RETRY_MS shl (attempts - 1).coerceAtLeast(0))
    }
}

/**
 * What the settings show. CHOOSE: several distributors are installed and the user has not picked one (NT-6a).
 * RETRYING, ACTION_REQUIRED, VAPID_REQUIRED and UNREGISTERED: what the distributor reported (NT-22).
 */
enum class PushStatus {
    OFF, NO_DISTRIBUTOR, CHOOSE, WAITING, ACTIVE, SERVER_OFF, REFUSED, ERROR,
    RETRYING, ACTION_REQUIRED, VAPID_REQUIRED, UNREGISTERED,
}

/** A distributor app: its package and the name the system shows for it. */
data class DistributorApp(val pkg: String, val label: String)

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
    fun status(): PushStatus {
        if (!store.enabled) return PushStatus.OFF
        store.problem?.let { return statusOf(it) }
        return if (store.endpoint == null) PushStatus.WAITING else PushStatus.ACTIVE
    }

    /**
     * Switches notifications on: a fresh token and keys, registered at the distributor the user chose. The
     * distributor learns when this device gets pings and can drop them (spec/17 §7), and any app can declare itself
     * one: with several installed the user picks ([chosen], one of [distributors]); without a valid choice nothing
     * is registered (CHOOSE). A single installed distributor is used and shown by name ([current]).
     */
    fun enable(chosen: String? = null): PushStatus {
        val installed = distributor.available()
        if (installed.isEmpty()) return PushStatus.NO_DISTRIBUTOR
        val d = chosen ?: installed.singleOrNull() ?: return PushStatus.CHOOSE
        if (d !in installed) return PushStatus.CHOOSE
        store.enabled = true
        renew(d)
        return PushStatus.WAITING
    }

    /** The installed distributors to choose from, with their names. */
    fun distributors(): List<DistributorApp> = distributor.available().map { DistributorApp(it, distributor.label(it)) }

    /** The distributor this device's notifications go through, null while they are off. */
    fun current(): DistributorApp? {
        val d = store.distributor ?: return null
        return if (store.enabled) DistributorApp(d, distributor.label(d)) else null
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
        store.problem = null
        store.attempts = 0
        store.retryAt = 0
        store.slot = null
        store.hints = null
        return try {
            backend.unregisterPush()
            PushStatus.OFF
        } catch (e: BackendException) {
            if (e.code == ErrorCode.LOCKED) PushStatus.OFF else PushStatus.ERROR
        }
    }

    /**
     * Brings the server's copy up to date (after an unlock and in the sync job): rotates when due, else registers
     * the current endpoint and renews the table for the hints of agent requests (spec/23 AG-30). Needs the unlocked
     * core; a locked one leaves it for the next unlock.
     */
    fun refresh(): PushStatus {
        if (!store.enabled) return PushStatus.OFF
        val d = store.distributor ?: return PushStatus.NO_DISTRIBUTOR
        store.problem?.let { return handle(it, d, unlocked = true) }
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
            store.hints = backend.agentHints()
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

    /**
     * The retry job of a failed registration (NT-22): registers the new token again once the backoff is over. Needs
     * no unlocked core (only the distributor is asked).
     */
    fun retry(): PushStatus {
        if (!store.enabled) return PushStatus.OFF
        val d = store.distributor ?: return PushStatus.NO_DISTRIBUTOR
        val p = store.problem ?: return status()
        return handle(p, d, unlocked = false)
    }

    /**
     * A reported problem (NT-22): a generic failure registers the new token again when its backoff is over, an
     * action the distributor needs is retried at each unlock (the user came back), VAPID is not retried, and after an
     * unregistration nothing is registered: the server's copy is removed (its endpoint is gone) and the user chooses
     * again by switching off and on. No rotation while a problem is open.
     */
    private fun handle(p: PushProblem, d: String, unlocked: Boolean): PushStatus {
        val token = store.token
        when (p) {
            PushProblem.RETRY -> if (token != null && now() >= store.retryAt) distributor.register(d, token)
            PushProblem.ACTION_REQUIRED -> if (token != null && unlocked) distributor.register(d, token)
            PushProblem.VAPID_REQUIRED -> Unit
            PushProblem.UNREGISTERED -> if (unlocked) {
                try {
                    backend.unregisterPush()
                } catch (_: BackendException) {
                    // Locked or unreachable: again at the next unlock; the server also drops it on 404/410 (NT-15).
                }
            }
        }
        return statusOf(p)
    }

    private fun renew(d: String) {
        val token = newToken(random)
        store.token = token
        store.problem = null
        store.attempts = 0
        store.retryAt = 0
        store.keys = WebPush.generate(random)
        store.endpoint = null
        store.distributor = d
        store.rotatedAt = now()
        distributor.register(d, token)
    }

    companion object {
        const val ROTATE_AFTER_MS = 30L * 24 * 60 * 60 * 1000

        fun statusOf(p: PushProblem): PushStatus = when (p) {
            PushProblem.RETRY -> PushStatus.RETRYING
            PushProblem.ACTION_REQUIRED -> PushStatus.ACTION_REQUIRED
            PushProblem.VAPID_REQUIRED -> PushStatus.VAPID_REQUIRED
            PushProblem.UNREGISTERED -> PushStatus.UNREGISTERED
        }
    }
}
