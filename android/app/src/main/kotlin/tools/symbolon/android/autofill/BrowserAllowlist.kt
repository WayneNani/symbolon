package tools.symbolon.android.autofill

/**
 * The browsers whose reported web origin the app trusts (spec/04 AF-2), each with the SHA-256 digests of the
 * signing certificates it must be signed with.
 *
 * Source: the privileged-apps allowlist that Google Password Manager passes to `CallingAppInfo.getOrigin`,
 * [SOURCE], linked from developer.android.com/identity/sign-in/credential-provider ("Obtain an allowlist of
 * privileged apps"), fetched on [FETCHED] (Last-Modified of the file: 2026-09-16). Taken over: the entries of
 * type `android` for the browsers of the former package list, and of them only the signatures with
 * `"build": "release"` (the `userdebug` keys sign development builds). `org.mozilla.fennec_fdroid` was on the
 * former list but is not in Google's, so it is no longer trusted. Refresh: fetch [SOURCE], compare the release
 * digests of these packages, update [FETCHED]; a browser is added only when it is in Google's list.
 */
object BrowserAllowlist {
    const val SOURCE = "https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json"
    const val FETCHED = "2026-12-01"

    /** Package name → accepted signing-certificate digests (SHA-256, upper-case hex with colons). */
    val BROWSERS: Map<String, Set<String>> = mapOf(
        "com.android.chrome" to setOf(
            "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83",
        ),
        "com.brave.browser" to setOf(
            "9C:2D:B7:05:13:51:5F:DB:FB:BC:58:5B:3E:DF:3D:71:23:D4:DC:67:C9:4F:FD:30:63:61:C1:D7:9B:BF:18:AC",
        ),
        "com.chrome.beta" to setOf(
            "DA:63:3D:34:B6:9E:63:AE:21:03:B4:9D:53:CE:05:2F:C5:F7:F3:C5:3A:AB:94:FD:C2:A2:08:BD:FD:14:24:9C",
            "3D:7A:12:23:01:9A:A3:9D:9E:A0:E3:43:6A:B7:C0:89:6B:FB:4F:B6:79:F4:DE:5F:E7:C2:3F:32:6C:8F:99:4A",
        ),
        "com.duckduckgo.mobile.android" to setOf(
            "BB:7B:B3:1C:57:3C:46:A1:DA:7F:C5:C5:28:A6:AC:F4:32:10:84:56:FE:EC:50:81:0C:7F:33:69:4E:B3:D2:D4",
        ),
        "com.microsoft.emmx" to setOf(
            "01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9",
        ),
        "com.sec.android.app.sbrowser" to setOf(
            "34:DF:0E:7A:9F:1C:F1:89:2E:45:C0:56:B4:97:3C:D8:1C:CF:14:8A:40:50:D1:1A:EA:4A:C5:A6:5F:90:0A:42",
        ),
        "com.vivaldi.browser" to setOf(
            "E8:A7:85:44:65:5B:A8:C0:98:17:F7:32:76:8F:56:89:B1:66:2E:C4:B2:BC:5A:0B:C0:EC:13:8D:33:CA:3D:1E",
        ),
        "org.chromium.chrome" to setOf(
            "C6:AD:B8:B8:3C:6D:4C:17:D2:92:AF:DE:56:FD:48:8A:51:D3:16:FF:8F:2C:11:C5:41:02:23:BF:F8:A7:DB:B3",
        ),
        "org.mozilla.fenix" to setOf(
            "50:04:77:90:88:E7:F9:88:D5:BC:5C:C5:F8:79:8F:EB:F4:F8:CD:08:4A:1B:2A:46:EF:D4:C8:EE:4A:EA:F2:11",
        ),
        "org.mozilla.firefox" to setOf(
            "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04",
        ),
        "org.mozilla.firefox_beta" to setOf(
            "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04",
        ),
        "org.mozilla.focus" to setOf(
            "62:03:A4:73:BE:36:D6:4E:E3:7F:87:FA:50:0E:DB:C7:9E:AB:93:06:10:AB:9B:9F:A4:CA:7D:5C:1F:1B:4F:FC",
        ),
    )

    /** Whether [pkg] is the package name of a listed browser (whatever signs the installed app). */
    fun isBrowser(pkg: String): Boolean = pkg in BROWSERS

    /**
     * Whether the installed [pkg] is a listed browser signed as pinned. A single signer passes when one
     * certificate of its proven rotation history (original to current, APK signature scheme v3) is pinned, so a
     * browser that rotated its key after [FETCHED] keeps working while the pinned key is still in its lineage. An
     * app with several signers passes only when every signer is pinned. Unknown signing ([signers] null) fails.
     */
    fun trusts(pkg: String, signers: CallerSigners?): Boolean {
        val pinned = BROWSERS[pkg] ?: return false
        if (signers == null || signers.digests.isEmpty()) return false
        return if (signers.multiple) {
            signers.digests.all { normalise(it) in pinned }
        } else {
            signers.digests.any { normalise(it) in pinned }
        }
    }

    /**
     * The allowlist in the JSON format of `CallingAppInfo.getOrigin` (the format of [SOURCE]), for the Credential
     * Manager provider. Package names and digests are plain ASCII without quotes, so no escaping is needed.
     */
    fun json(): String = BROWSERS.entries.joinToString(",", "{\"apps\":[", "]}") { (pkg, digests) ->
        val sigs = digests.joinToString(",") { "{\"build\":\"release\",\"cert_fingerprint_sha256\":\"$it\"}" }
        "{\"type\":\"android\",\"info\":{\"package_name\":\"$pkg\",\"signatures\":[$sigs]}}"
    }

    /** SHA-256 digest bytes → upper-case hex with colons, the form of [BROWSERS]. */
    fun fingerprint(digest: ByteArray): String = digest.joinToString(":") {
        val b = it.toInt() and 0xff
        "${HEX[b shr 4]}${HEX[b and 0xf]}"
    }

    private const val HEX = "0123456789ABCDEF"

    private fun normalise(d: String) = d.uppercase(java.util.Locale.ROOT)
}

/**
 * How the calling app is signed: the SHA-256 digests of its signing certificates, as [BrowserAllowlist.fingerprint]
 * writes them. For a single signer ([multiple] false) the proven rotation history, original first; for an app
 * with several signers ([multiple] true) every current signer.
 */
data class CallerSigners(val digests: List<String>, val multiple: Boolean)
