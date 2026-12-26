package space.symbolon.android.push

import android.app.BroadcastOptions
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.edit
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import space.symbolon.android.SymbolonApp
import space.symbolon.android.platform.AndroidKeyStore

/**
 * The UnifiedPush connector protocol (AND_3.1) implemented directly with broadcasts, without the connector library
 * and without Google services (docs/android.md). The app is the connector; a distributor app such as ntfy holds
 * the connection to the push server the operator allows (spec/17 NT-19). Deliberate deviations (spec/17 NT-23): no
 * service for RAISE_TO_FOREGROUND (a ping only schedules a JobScheduler job, no foreground service; it would be one
 * more exported component), no link activity (the user picks from the list, NT-6a), no AND_2 extras.
 */
object UnifiedPushActions {
    const val REGISTER = "org.unifiedpush.android.distributor.REGISTER"
    const val UNREGISTER = "org.unifiedpush.android.distributor.UNREGISTER"
    const val MESSAGE_ACK = "org.unifiedpush.android.distributor.MESSAGE_ACK"
    const val NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT"
    const val REGISTRATION_FAILED = "org.unifiedpush.android.connector.REGISTRATION_FAILED"
    const val UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED"
    const val MESSAGE = "org.unifiedpush.android.connector.MESSAGE"
    const val TEMP_UNAVAILABLE = "org.unifiedpush.android.connector.TEMP_UNAVAILABLE"
}

/** [Distributor] over Android broadcasts. */
class AndroidDistributor(private val context: Context) : Distributor {
    override fun available(): List<String> =
        context.packageManager.queryBroadcastReceivers(Intent(UnifiedPushActions.REGISTER), 0)
            .map { it.activityInfo.packageName }
            .filter { it != context.packageName }
            .distinct()
            .sorted()

    override fun label(distributor: String): String = try {
        val pm = context.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(distributor, 0)).toString()
    } catch (_: PackageManager.NameNotFoundException) {
        distributor
    }

    override fun register(distributor: String, token: String) = send(distributor, UnifiedPushActions.REGISTER, token)

    override fun unregister(distributor: String, token: String) = send(distributor, UnifiedPushActions.UNREGISTER, token)

    override fun acknowledge(distributor: String, token: String, id: String) {
        context.sendBroadcast(Intent(UnifiedPushActions.MESSAGE_ACK).setPackage(distributor)
            .putExtra("token", token).putExtra("id", id))
    }

    /**
     * REGISTER and UNREGISTER carry the token and, so that the distributor learns which app asks, the app's
     * identity: on Android 14 and newer as a shared broadcast identity, before that as an immutable PendingIntent
     * whose creator the distributor reads. No `message` (it would describe the app to the distributor, NT-9) and no
     * VAPID key (OI-181).
     */
    private fun send(distributor: String, action: String, token: String) {
        val intent = Intent(action).setPackage(distributor).putExtra("token", token)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val options = BroadcastOptions.makeBasic().setShareIdentityEnabled(true)
            context.sendBroadcast(intent, null, options.toBundle())
            return
        }
        val pi = PendingIntent.getBroadcast(context, 0, Intent("org.unifiedpush.dummy_app").setPackage(context.packageName),
            PendingIntent.FLAG_IMMUTABLE)
        context.sendBroadcast(intent.putExtra("pi", pi))
    }
}

/** [PushStore] in the app's private preferences (excluded from backups by data_extraction_rules). */
class PrefsPushStore(private val prefs: SharedPreferences) : PushStore {
    override var enabled: Boolean
        get() = prefs.getBoolean("enabled", false)
        set(v) = prefs.edit { putBoolean("enabled", v) }
    override var token: String?
        get() = prefs.getString("token", null)
        set(v) = prefs.edit { putString("token", v) }
    override var distributor: String?
        get() = prefs.getString("distributor", null)
        set(v) = prefs.edit { putString("distributor", v) }
    override var endpoint: String?
        get() = prefs.getString("endpoint", null)
        set(v) = prefs.edit { putString("endpoint", v) }
    override var rotatedAt: Long
        get() = prefs.getLong("rotated", 0)
        set(v) = prefs.edit { putLong("rotated", v) }
    override var problem: PushProblem?
        get() = prefs.getString("problem", null)?.let { n -> PushProblem.entries.firstOrNull { it.name == n } }
        set(v) = prefs.edit { putString("problem", v?.name) }
    override var attempts: Int
        get() = prefs.getInt("attempts", 0)
        set(v) = prefs.edit { putInt("attempts", v) }
    override var retryAt: Long
        get() = prefs.getLong("retry", 0)
        set(v) = prefs.edit { putLong("retry", v) }
    override var keys: WebPush.Keys?
        get() {
            val priv = bytes("private") ?: return null
            val pub = bytes("public") ?: return null
            val auth = bytes("auth") ?: return null
            return WebPush.Keys(priv, pub, auth)
        }
        set(v) {
            prefs.edit {
                putString("private", v?.private?.let(::b64))
                putString("public", v?.public?.let(::b64))
                putString("auth", v?.auth?.let(::b64))
            }
        }

    override var slot: ByteArray?
        get() = bytes("slot")
        set(v) = prefs.edit { putString("slot", v?.let(::b64)) }
    override var hints: ByteArray?
        get() = bytes("hints")?.let(HintCipher::open)
        set(v) = prefs.edit { putString("hints", v?.let(HintCipher::seal)?.let(::b64)) }

    private fun bytes(k: String): ByteArray? = prefs.getString(k, null)?.let { Base64.decode(it, Base64.NO_WRAP) }
    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP)
}

/**
 * AES-GCM under a Keystore key for the hint table (spec/23 AG-30). The key needs no user authentication, as the locked
 * app must use it; it only keeps the table unreadable outside this device. Without a working Keystore there is no
 * table, and the notification of the locked app says less.
 */
private object HintCipher {
    private const val ALIAS = "symbolon-agent-hints"
    private const val IV_SIZE = 12

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance(AndroidKeyStore.PROVIDER).apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, AndroidKeyStore.PROVIDER)
        gen.init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build())
        return gen.generateKey()
    }

    private fun cipher() = Cipher.getInstance("AES/GCM/NoPadding")

    fun seal(b: ByteArray): ByteArray? = runCatching {
        cipher().run {
            init(Cipher.ENCRYPT_MODE, key())
            iv + doFinal(b)
        }
    }.getOrNull()

    fun open(b: ByteArray): ByteArray? = runCatching {
        cipher().run {
            init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, IV_SIZE))
            doFinal(b, IV_SIZE, b.size - IV_SIZE)
        }
    }.getOrNull()
}

/**
 * The connector's receiver. It must be exported (the distributor is another app) and therefore receives
 * broadcasts from any app: [PushHandler] drops everything that does not carry our token, and messages that do not
 * decrypt to a ping. A message with an id is acknowledged to our distributor only.
 */
class PushReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext as? SymbolonApp ?: return
        val token = intent.getStringExtra("token")
        when (intent.action) {
            UnifiedPushActions.MESSAGE -> {
                val accepted = app.pushHandler.onMessage(token, intent.getByteArrayExtra("bytesMessage"))
                val id = intent.getStringExtra("id")
                val d = app.pushStore.distributor
                if (accepted && id != null && d != null && token != null) {
                    app.distributor.acknowledge(d, token, id)
                }
            }
            UnifiedPushActions.NEW_ENDPOINT -> {
                val accepted = app.pushHandler.onNewEndpoint(token, intent.getStringExtra("endpoint"))
                val id = intent.getStringExtra("id")
                val d = app.pushStore.distributor
                if (accepted && id != null && d != null && token != null) {
                    app.distributor.acknowledge(d, token, id)
                }
            }
            UnifiedPushActions.REGISTRATION_FAILED ->
                app.pushHandler.onRegistrationFailed(token, intent.getStringExtra("reason"))
            // A `useDistributor` extra is ignored: only the user picks the distributor (spec/17 NT-6a, NT-22).
            UnifiedPushActions.UNREGISTERED -> app.pushHandler.onUnregistered(token)
            // TEMP_UNAVAILABLE (its fallback distributor is optional in AND_3 and ignored, NT-22) and anything else.
            else -> Unit
        }
    }
}
