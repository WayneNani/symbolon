package space.symbolon.android.ui

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.SurfaceTexture
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.TextureView
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import kotlinx.coroutines.Dispatchers
import space.symbolon.android.SymbolonApp
import space.symbolon.android.core.AttachmentInfo
import space.symbolon.android.platform.Documents
import space.symbolon.android.platform.LoginBrowser
import space.symbolon.android.push.AgentNotification
import space.symbolon.android.push.LockedNotification
import space.symbolon.android.qr.QrScanner

/**
 * The app's only window. FLAG_SECURE for every screen: no screenshots, no recording, a blank thumbnail in the
 * recent apps (they all show vault data, the pairing code, the approval of an agent's request or the camera preview
 * of the scanner). The screens are Compose; no WebView. Besides the launcher it takes the IdP's redirect (a verified
 * app link, spec/24 IP-8b) and hands it to the core, which checks it, and the tap on the agent notification
 * ([ACTION_AGENTS]), which only opens the approval screen; any app can send such intents, so this one carries nothing:
 * which request shows first comes from the app's own notification.
 */
class MainActivity : ComponentActivity() {
    private val vm: AppViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                (application as SymbolonApp).let { app ->
                    AppViewModel(app.backend, Dispatchers.IO, push = app.pushController,
                        onUnlocked = { LockedNotification.cancel(app) },
                        agentNotified = { AgentNotification.confirm(app) },
                        onAgentShown = { AgentNotification.cancel(app, it) })
                } as T
        }
    }

    private val docs by lazy { Documents(contentResolver) }

    /** The attachment a created document is for (set while the system's "save as" dialog is open). */
    private var saving: String? = null

    private val pickDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.addAttachment { docs.open(uri, "r") to docs.name(uri) }
    }

    private val createDocument = registerForActivityResult(CreateDocument()) { uri ->
        val id = saving
        saving = null
        if (uri != null && id != null) vm.saveAttachment(id, { docs.open(uri, "wt") }, { docs.delete(uri) })
    }

    private val createBackup = registerForActivityResult(CreateDocument()) { uri ->
        if (uri != null) vm.saveBackup({ docs.open(uri, "wt") }, { docs.delete(uri) })
    }

    private val cameraPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        vm.openScan(granted)
    }

    private val platform by lazy {
        PlatformActions(
            pickAttachment = { pickDocument.launch(arrayOf("*/*")) },
            saveAttachment = ::save,
            saveBackup = { createBackup.launch(Texts.BACKUP_FILE to "application/octet-stream") },
            scan = ::scan,
            browse = { url -> LoginBrowser.open(this, url) },
            scanner = { found, failed -> Scanner(found, failed) },
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge() // also dark icons in the status bar on a light screen
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setRecentsScreenshotEnabled(false)
        setContent { SymbolonScreens(vm, Build.MODEL ?: "Android", ::enablePush, platform) }
        if (savedInstanceState == null) redirect(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        redirect(intent)
    }

    override fun onResume() {
        super.onResume()
        vm.resumed()
    }

    /** Also when the notification shade closes over the lock screen, which is no resume. */
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) vm.focused()
    }

    /**
     * Hands the IdP's redirect to the core (spec/24 IP-8b) and opens the approval screen for the agent notification
     * (spec/23 §5); everything else in an intent is ignored.
     */
    private fun redirect(intent: Intent?) {
        if (intent?.action == ACTION_AGENTS) {
            vm.agentsRequested()
            return
        }
        if (intent?.action != Intent.ACTION_VIEW) return
        val data = intent.dataString ?: return
        if (IdpRedirect.isCallback(data)) vm.idpRedirect(data)
    }

    /** Switching notifications on asks for the notification permission first (NT-13). */
    private fun enablePush() {
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFICATIONS)
        }
        vm.setPush(true)
    }

    /** Saving an attachment: the system's "save as" dialog creates the document the core writes into. */
    private fun save(a: AttachmentInfo) {
        saving = a.id
        createDocument.launch(a.name to a.mediaType)
    }

    /** The scanner needs the camera; the permission is asked only now (spec/05 PR-9). */
    private fun scan() {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            vm.openScan(true)
        } else {
            cameraPermission.launch(Manifest.permission.CAMERA)
        }
    }

    /** The camera preview of the scanner; the camera closes when the screen leaves. */
    @Composable
    private fun Scanner(found: (String) -> Unit, failed: () -> Unit) {
        val scanner = remember { QrScanner(this, found, failed) }
        DisposableEffect(scanner) { onDispose { scanner.stop() } }
        AndroidView(
            factory = { context -> preview(context, scanner) },
            modifier = Modifier.fillMaxWidth().aspectRatio(3f / 4f)
                .semantics { contentDescription = "Kamerabild für den QR-Code" },
        )
    }

    private fun preview(context: Context, scanner: QrScanner) = TextureView(context).apply {
        surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(surface: SurfaceTexture, width: Int, height: Int) =
                scanner.start(surface)

            override fun onSurfaceTextureSizeChanged(surface: SurfaceTexture, width: Int, height: Int) = Unit

            override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean {
                scanner.stop()
                return true
            }

            override fun onSurfaceTextureUpdated(surface: SurfaceTexture) = Unit
        }
    }

    /** ACTION_CREATE_DOCUMENT with a name and a media type. */
    private class CreateDocument : ActivityResultContract<Pair<String, String>, Uri?>() {
        override fun createIntent(context: Context, input: Pair<String, String>): Intent =
            Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType(input.second)
                .putExtra(Intent.EXTRA_TITLE, input.first)

        override fun parseResult(resultCode: Int, intent: Intent?): Uri? =
            if (resultCode == android.app.Activity.RESULT_OK) intent?.data else null
    }

    companion object {
        private const val NOTIFICATIONS = 1

        /** The action of the agent notification's intent: open the approval screen (nothing else). */
        const val ACTION_AGENTS = "space.symbolon.android.action.AGENT_REQUESTS"
    }
}
