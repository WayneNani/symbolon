package tools.symbolon.android.ui

/**
 * The claimed redirect of the IdP login (spec/24 IP-8b): an https URL on the app-link host of this build, whose
 * assetlinks.json names the app (the intent filter of MainActivity with autoVerify; a unit test checks that both
 * agree). An own build with its own package name changes the host to its RP-ID host (docs/android.md).
 */
object IdpRedirect {
    const val HOST = "symbolon.tools"
    const val PATH = "/idp-callback"
    const val URI = "https://$HOST$PATH"

    /** Whether the data of a VIEW intent is to be handed to the core as a callback (the core checks the rest). */
    fun isCallback(data: String?): Boolean = data != null && data.startsWith("$URI?")
}
