package space.symbolon.android

import android.app.Application
import android.content.BroadcastReceiver
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.os.StrictMode
import android.os.SystemClock
import java.io.File
import space.symbolon.android.core.GoBackend
import space.symbolon.android.core.UsbKeys
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.platform.AndroidKeyStore
import space.symbolon.android.platform.AndroidUsb
import space.symbolon.android.platform.BiometricAuthenticator
import space.symbolon.android.platform.BrowserOpener
import space.symbolon.android.platform.SensitiveClipboard
import space.symbolon.android.push.AndroidDistributor
import space.symbolon.android.push.Distributor
import space.symbolon.android.push.PrefsPushStore
import space.symbolon.android.push.PushController
import space.symbolon.android.push.PushHandler
import space.symbolon.android.push.PushStore
import space.symbolon.android.push.PushSyncService

/**
 * The process-wide core: one device per installation (spec/07 §2.5), shared by the screens, the autofill service
 * and the credential provider. The data directory lies in no-backup storage. The app locks when the screen turns
 * off (KA-4); the core locks itself after five minutes without a call. Notifications without content (spec/17):
 * the UnifiedPush state, the receiver's handler and the controller of the settings. Debug builds log every
 * StrictMode violation (disk or network on the main thread, leaked closables); the emulator smoke test checks the
 * log (make android-emulator-test).
 */
class SymbolonApp : Application() {
    lateinit var backend: VaultBackend
        private set
    lateinit var pushStore: PushStore
        private set
    lateinit var distributor: Distributor
        private set
    lateinit var pushHandler: PushHandler
        private set
    lateinit var pushController: PushController
        private set

    override fun onCreate() {
        super.onCreate()
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            StrictMode.setThreadPolicy(StrictMode.ThreadPolicy.Builder().detectAll().penaltyLog().build())
            StrictMode.setVmPolicy(StrictMode.VmPolicy.Builder().detectAll().penaltyLog().build())
        }
        // The core must be loaded before any component runs: the native library (System.loadLibrary), the
        // no-backup directory and the preferences, about 50 ms of disk access once per process on the main thread.
        // Allowed here so that StrictMode reports every other violation (the emulator smoke test fails on them).
        val policy = StrictMode.allowThreadDiskWrites()
        try {
            val auth = BiometricAuthenticator(this)
            val keys = AndroidKeyStore(auth, AndroidKeyStore.strongBoxAvailable(packageManager))
            val clipboard = SensitiveClipboard(getSystemService(ClipboardManager::class.java))
            val dir = File(noBackupFilesDir, "symbolon").absolutePath
            val usb = UsbKeys(AndroidUsb(this), SystemClock::elapsedRealtime)
            backend = GoBackend(dir, keys, clipboard, BrowserOpener(this), usb)
            pushStore = PrefsPushStore(getSharedPreferences("push", MODE_PRIVATE))
            distributor = AndroidDistributor(this)
            pushHandler = PushHandler(pushStore, schedule = { PushSyncService.schedule(this) },
                retry = { PushSyncService.scheduleRetry(this, it) })
            pushController = PushController(pushStore, backend, distributor)
        } finally {
            StrictMode.setThreadPolicy(policy)
        }
        registerReceiver(
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    if (intent.action == Intent.ACTION_SCREEN_OFF) backend.lock()
                }
            },
            IntentFilter(Intent.ACTION_SCREEN_OFF), // a protected system broadcast: no export flag needed
        )
    }
}
