package tools.symbolon.android.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import kotlinx.coroutines.Dispatchers
import tools.symbolon.android.SymbolonApp
import tools.symbolon.android.push.LockedNotification

/**
 * The app's only window. FLAG_SECURE for every screen: no screenshots, no recording, a blank thumbnail in the
 * recent apps (they all show vault data or the pairing code). The screens are Compose; no WebView.
 */
class MainActivity : ComponentActivity() {
    private val vm: AppViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                (application as SymbolonApp).let { app ->
                    AppViewModel(app.backend, Dispatchers.IO, push = app.pushController,
                        onUnlocked = { LockedNotification.cancel(app) })
                } as T
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(false)
        setContent { SymbolonScreens(vm, Build.MODEL ?: "Android", ::enablePush) }
    }

    /** Switching notifications on asks for the notification permission first (Android 13+, NT-13). */
    private fun enablePush() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFICATIONS)
        }
        vm.setPush(true)
    }

    private companion object {
        const val NOTIFICATIONS = 1
    }
}
