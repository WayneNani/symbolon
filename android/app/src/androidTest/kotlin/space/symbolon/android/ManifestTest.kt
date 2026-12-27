package space.symbolon.android

import android.Manifest
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith

/**
 * What the installed package declares, as the system sees it (docs/android.md "Sicherheitsmodell"): the autofill
 * service and the credential provider can only be bound by the system, nothing else is exported, no backup, only
 * the five permissions.
 */
@RunWith(AndroidJUnit4::class)
@Suppress("DEPRECATION") // the int-flag PackageManager calls: the tests also run on Android 11 and 12
class ManifestTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext
    private val pm = ctx.packageManager
    private val pkg = ctx.packageName

    @Test
    fun autofillServiceIsDeclared() {
        val services = pm.queryIntentServices(
            Intent("android.service.autofill.AutofillService").setPackage(pkg),
            PackageManager.GET_META_DATA,
        )
        assertEquals(1, services.size)
        val s = services[0].serviceInfo
        assertEquals("space.symbolon.android.autofill.SymbolonAutofillService", s.name)
        assertEquals(Manifest.permission.BIND_AUTOFILL_SERVICE, s.permission)
        assertNotNull("android.autofill meta-data", s.metaData?.getInt("android.autofill"))
    }

    @Test
    fun credentialProviderIsDeclared() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        val services = pm.queryIntentServices(
            Intent("android.service.credentials.CredentialProviderService").setPackage(pkg),
            PackageManager.GET_META_DATA,
        )
        assertEquals(1, services.size)
        assertEquals(Manifest.permission.BIND_CREDENTIAL_PROVIDER_SERVICE, services[0].serviceInfo.permission)
    }

    @Test
    fun onlyTheExpectedComponentsAreExported() {
        val flags = PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or PackageManager.MATCH_DISABLED_COMPONENTS
        val info = pm.getPackageInfo(pkg, flags)
        val exported = (info.activities.orEmpty().filter { it.exported }.map { it.name } +
            info.services.orEmpty().filter { it.exported }.map { it.name } +
            info.receivers.orEmpty().filter { it.exported }.map { it.name } +
            info.providers.orEmpty().filter { it.exported }.map { it.name }).toSortedSet()
        assertEquals(
            sortedSetOf(
                "space.symbolon.android.ui.MainActivity",
                "space.symbolon.android.autofill.SymbolonAutofillService",
                "space.symbolon.android.credentials.SymbolonCredentialService",
                "space.symbolon.android.push.PushReceiver",
            ),
            exported,
        )
    }

    /** A security key that is a keyboard as well must not start the activity anew (docs/android.md, "Security Keys"). */
    @Test
    fun aKeyboardLeavesTheActivityAlone() {
        val a = pm.getActivityInfo(ComponentName(pkg, "space.symbolon.android.ui.MainActivity"), 0)
        val keyboard = ActivityInfo.CONFIG_KEYBOARD or ActivityInfo.CONFIG_KEYBOARD_HIDDEN or ActivityInfo.CONFIG_NAVIGATION
        assertEquals(keyboard, a.configChanges and keyboard)
    }

    @Test
    fun noBackupAndOnlyFivePermissions() {
        val info = pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
        assertEquals(0, info.applicationInfo!!.flags and ApplicationInfo.FLAG_ALLOW_BACKUP)
        val requested = info.requestedPermissions.orEmpty().toSortedSet()
        assertEquals(
            sortedSetOf(Manifest.permission.INTERNET, Manifest.permission.USE_BIOMETRIC,
                Manifest.permission.POST_NOTIFICATIONS, Manifest.permission.ACCESS_NETWORK_STATE,
                Manifest.permission.CAMERA),
            requested,
        )
    }
}
