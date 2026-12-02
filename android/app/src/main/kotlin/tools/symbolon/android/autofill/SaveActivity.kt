package tools.symbolon.android.autofill

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import kotlinx.coroutines.Dispatchers
import tools.symbolon.android.SymbolonApp

/**
 * Saving a login after an autofill save request (OI-89): unlock if needed, then a new login for the request's
 * target or the new password for a login of the same target and user name. Started only through the service's
 * immutable PendingIntent, which carries a token of [PendingSaves]; not exported, FLAG_SECURE.
 */
class SaveActivity : ComponentActivity() {
    private val vm: SaveViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                // Only the first creation takes the request; a recreated activity keeps its view model.
                val save = intent.getStringExtra(EXTRA_TOKEN)?.let { PendingSaves.take(it) }
                return SaveViewModel((application as SymbolonApp).backend, Dispatchers.IO, save) as T
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContent { SaveScreen(vm, ::finish) }
    }

    override fun onDestroy() {
        if (isFinishing) vm.cancel()
        super.onDestroy()
    }

    companion object {
        private const val EXTRA_TOKEN = "token"

        fun intent(ctx: Context, token: String): Intent =
            Intent(ctx, SaveActivity::class.java).putExtra(EXTRA_TOKEN, token)
    }
}

@Composable
fun SaveScreen(vm: SaveViewModel, finish: () -> Unit) {
    val s by vm.state.collectAsState()
    LaunchedEffect(s.phase) {
        if (s.phase == SaveState.Phase.GONE || s.phase == SaveState.Phase.DONE) finish()
    }
    MaterialTheme {
        Surface(Modifier.fillMaxSize()) {
            Column(
                Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("Login speichern?", style = MaterialTheme.typography.headlineSmall,
                    modifier = Modifier.semantics { heading() })
                Text("Für ${vm.targetText}" + if (vm.username.isEmpty()) "" else ", Benutzername ${vm.username}")
                s.message?.let {
                    Text(it, color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                }
                when (s.phase) {
                    SaveState.Phase.LOCKED -> Button(onClick = vm::unlock, enabled = !s.busy) { Text("Entsperren") }
                    SaveState.Phase.READY -> Ready(s, vm)
                    else -> Unit
                }
                OutlinedButton(onClick = vm::cancel) { Text("Abbrechen") }
            }
        }
    }
}

@Composable
private fun Ready(s: SaveState, vm: SaveViewModel) {
    for (m in s.matches) {
        val title = m.title.ifEmpty { "(ohne Titel)" }
        Button(onClick = { vm.update(m.itemId) }, enabled = !s.busy) { Text("Passwort von „$title“ aktualisieren") }
    }
    if (s.vaults.isEmpty()) return
    OutlinedTextField(s.title, vm::setTitle, label = { Text("Titel") }, singleLine = true,
        modifier = Modifier.fillMaxWidth())
    if (s.vaults.size > 1) {
        Text("Tresor", style = MaterialTheme.typography.labelLarge)
        for (v in s.vaults) {
            Row(
                Modifier.fillMaxWidth()
                    .selectable(selected = v.id == s.vaultId, role = Role.RadioButton) { vm.setVault(v.id) }
                    .padding(vertical = 8.dp),
            ) {
                RadioButton(selected = v.id == s.vaultId, onClick = null)
                Text(v.name, Modifier.padding(start = 8.dp))
            }
        }
    }
    Button(onClick = vm::saveNew, enabled = !s.busy && s.vaultId.isNotEmpty()) {
        Text(if (s.matches.isEmpty()) "Speichern" else "Als neuen Login speichern")
    }
}
