package tools.symbolon.android.platform

import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore as JavaKeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import tools.symbolon.mobile.KeyStore
import tools.symbolon.mobile.Mobile

/**
 * The platform secret of the device (spec/07 §2.5, KA-1…KA-3): an HMAC-SHA-256 key in the Android Keystore
 * (StrongBox if the device has one), usable only after user authentication for each use and only while the device
 * is unlocked. The platform secret is HMAC(key, LABEL ‖ store id), computed through [Authenticator] (a
 * BiometricPrompt with the Mac as CryptoObject). Nothing else is stored.
 *
 * Called by the core on its own thread; [create] and [load] block until the user answered the prompt.
 */
class AndroidKeyStore(
    private val authenticator: Authenticator,
    private val strongBox: Boolean,
) : KeyStore {
    private val ks: JavaKeyStore = JavaKeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun kind(): String = KIND

    override fun hardware(): Boolean = hardwareBacked

    @Volatile
    private var hardwareBacked: Boolean = true

    override fun create(id: String): ByteArray {
        val key = try {
            generate(id, strongBox)
        } catch (e: StrongBoxUnavailableException) {
            generate(id, false)
        }
        hardwareBacked = insideSecureHardware(key)
        return derive(key, id)
    }

    override fun load(id: String): ByteArray {
        val key = ks.getKey(alias(id), null) as? SecretKey ?: throw Exception(Mobile.KeyStoreNotFound)
        hardwareBacked = insideSecureHardware(key)
        return derive(key, id)
    }

    override fun delete(id: String) {
        if (ks.containsAlias(alias(id))) ks.deleteEntry(alias(id))
    }

    private fun derive(key: SecretKey, id: String): ByteArray {
        val mac = Mac.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256)
        try {
            mac.init(key)
        } catch (e: android.security.keystore.KeyPermanentlyInvalidatedException) {
            throw Exception(Mobile.KeyStoreNotFound)
        }
        val authed = authenticator.authenticate(mac)
        return authed.doFinal((LABEL + id).toByteArray(Charsets.UTF_8))
    }

    private fun generate(id: String, inStrongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias(id), KeyProperties.PURPOSE_SIGN)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
            )
            .setUnlockedDeviceRequired(true)
            .setInvalidatedByBiometricEnrollment(false)
            .setIsStrongBoxBacked(inStrongBox)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, PROVIDER)
        gen.init(spec)
        return gen.generateKey()
    }

    private fun insideSecureHardware(key: SecretKey): Boolean {
        val info = SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
            as KeyInfo
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            @Suppress("DEPRECATION")
            return info.isInsideSecureHardware
        }
        return info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
            info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
    }

    companion object {
        const val KIND = "android-keystore"
        const val PROVIDER = "AndroidKeyStore"
        const val LABEL = "symbolon/android/platform-secret/v1"

        fun alias(id: String) = "symbolon-platform-$id"

        fun strongBoxAvailable(pm: PackageManager) = pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    }
}
