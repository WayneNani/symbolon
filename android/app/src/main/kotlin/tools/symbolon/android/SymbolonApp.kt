package tools.symbolon.android

import android.app.Application
import android.content.BroadcastReceiver
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import java.io.File
import tools.symbolon.android.core.GoBackend
import tools.symbolon.android.core.VaultBackend
import tools.symbolon.android.platform.AndroidKeyStore
import tools.symbolon.android.platform.BiometricAuthenticator
import tools.symbolon.android.platform.BrowserOpener
import tools.symbolon.android.platform.SensitiveClipboard
import tools.symbolon.android.push.AndroidDistributor
import tools.symbolon.android.push.Distributor
import tools.symbolon.android.push.PrefsPushStore
import tools.symbolon.android.push.PushController
import tools.symbolon.android.push.PushHandler
import tools.symbolon.android.push.PushStore
import tools.symbolon.android.push.PushSyncService

/**
 * The process-wide core: one device per installation (spec/07 §2.5), shared by the screens, the autofill service
 * and the credential provider. The data directory lies in no-backup storage. The app locks when the screen turns
 * off (KA-4); the core locks itself after five minutes without a call. Notifications without content (spec/17):
 * the UnifiedPush state, the receiver's handler and the controller of the settings.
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
        val auth = BiometricAuthenticator(this)
        val keys = AndroidKeyStore(auth, AndroidKeyStore.strongBoxAvailable(packageManager))
        val clipboard = SensitiveClipboard(getSystemService(ClipboardManager::class.java))
        val dir = File(noBackupFilesDir, "symbolon").absolutePath
        backend = GoBackend(dir, keys, clipboard, BrowserOpener(this))
        pushStore = PrefsPushStore(getSharedPreferences("push", MODE_PRIVATE))
        distributor = AndroidDistributor(this)
        pushHandler = PushHandler(pushStore) { PushSyncService.schedule(this) }
        pushController = PushController(pushStore, backend, distributor)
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
