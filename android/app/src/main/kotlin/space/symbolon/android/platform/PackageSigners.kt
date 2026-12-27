package space.symbolon.android.platform

import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import java.security.MessageDigest
import space.symbolon.android.autofill.BrowserAllowlist
import space.symbolon.android.autofill.CallerSigners

/**
 * Reads how an installed app is signed (spec/04 AF-2, OI-88): the SHA-256 digests of its signing certificates
 * from [SigningInfo]. A single signer gives its proven rotation history (original first, APK signature scheme v3);
 * an app with several signers gives every current signer. The app sees only the packages its manifest queries
 * (the listed browsers); for any other package, and when Android reports no signing, the answer is null.
 */
object PackageSigners {
    fun of(pm: PackageManager, pkg: String): CallerSigners? = try {
        of(pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo)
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
