package tools.symbolon.android.platform

import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import android.os.Build
import java.security.MessageDigest
import tools.symbolon.android.autofill.BrowserAllowlist
import tools.symbolon.android.autofill.CallerSigners

/**
 * Reads how an installed app is signed (spec/04 AF-2, OI-88): the SHA-256 digests of its signing certificates
 * from [SigningInfo]. A single signer gives its proven rotation history (original first, APK signature scheme v3);
 * an app with several signers gives every current signer. The app sees only the packages its manifest queries
 * (the listed browsers); for any other package, and when Android reports no signing, the answer is null.
 */
object PackageSigners {
    fun of(pm: PackageManager, pkg: String): CallerSigners? = try {
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
        } else {
            @Suppress("DEPRECATION") // the flags-as-int overload: the API of Android 11 and 12
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
        }
        of(info.signingInfo)
    } catch (e: PackageManager.NameNotFoundException) {
        null
    }

    fun of(info: SigningInfo?): CallerSigners? {
        if (info == null) return null
        val multiple = info.hasMultipleSigners()
        val certs = (if (multiple) info.apkContentsSigners else info.signingCertificateHistory) ?: return null
        val sha = MessageDigest.getInstance("SHA-256")
        return CallerSigners(certs.map { BrowserAllowlist.fingerprint(sha.digest(it.toByteArray())) }, multiple)
    }
}
