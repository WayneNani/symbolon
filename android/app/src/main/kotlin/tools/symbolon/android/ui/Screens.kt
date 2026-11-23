package tools.symbolon.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import tools.symbolon.android.core.FieldView
import tools.symbolon.android.core.ItemDetail
import tools.symbolon.android.core.ItemSummary

/** The screens (German like the desktop UI). Accessibility: headings, a live region for messages, text buttons. */
@Composable
fun SymbolonScreens(vm: AppViewModel, deviceName: String) {
    val state by vm.state.collectAsState()
    MaterialTheme {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                state.message?.let { Message(it, vm::dismissMessage) }
                when (val s = state.screen) {
                    Screen.Loading -> Text("Symbolon wird geladen …")
                    Screen.Setup -> SetupScreen(state.busy, deviceName, vm::startPairing)
                    is Screen.Pairing -> PairingScreen(s.code, vm::cancelPairing)
                    Screen.Locked -> LockedScreen(state.busy, vm::unlock)
                    Screen.Vault -> VaultScreen(state, vm)
                    is Screen.Item -> state.item?.let { ItemScreen(it, state, vm) }
                }
            }
        }
    }
}

@Composable
private fun Heading(text: String) {
    Text(text, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() })
}

@Composable
private fun Message(text: String, dismiss: () -> Unit) {
    Row(Modifier.fillMaxWidth()) {
        Text(text, Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Polite })
        TextButton(onClick = dismiss) { Text("OK") }
    }
}

@Composable
private fun SetupScreen(busy: Boolean, deviceName: String, start: (String, String, String) -> Unit) {
    var server by remember { mutableStateOf("https://") }
    var handle by remember { mutableStateOf("") }
    var name by remember { mutableStateOf(deviceName) }
    Heading("Symbolon einrichten")
    Text("Dieses Handy wird ein neues Gerät deines Kontos. Ein Konto legst du mit der CLI an (symbolon init).")
    OutlinedTextField(server, { server = it }, label = { Text("Server") }, singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri), modifier = Modifier.fillMaxWidth())
    OutlinedTextField(handle, { handle = it }, label = { Text("Konto") }, singleLine = true,
        modifier = Modifier.fillMaxWidth())
    OutlinedTextField(name, { name = it }, label = { Text("Gerätename") }, singleLine = true,
        modifier = Modifier.fillMaxWidth())
    Button(onClick = { start(server, handle, name) }, enabled = !busy) { Text("Kopplung starten") }
}

@Composable
private fun PairingScreen(code: String, cancel: () -> Unit) {
    Heading("Kopplungscode")
    Text("Tippe diesen Code auf einem Gerät deines Kontos ein (symbolon pair --accept). " +
        "Gib ihn niemandem sonst.")
    Text(code, style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace)
    Text("Warte auf das andere Gerät …")
    OutlinedButton(onClick = cancel) { Text("Abbrechen") }
}

@Composable
private fun LockedScreen(busy: Boolean, unlock: () -> Unit) {
    Heading("Symbolon ist gesperrt")
    Button(onClick = unlock, enabled = !busy) { Text("Entsperren") }
}

@Composable
private fun VaultScreen(state: UiState, vm: AppViewModel) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Heading("Tresor")
        TextButton(onClick = vm::lock) { Text("Sperren") }
    }
    state.sync?.let { s ->
        val text = when (s.state) {
            "ok" -> "Synchronisiert" + if (s.lastSync.isNotEmpty()) " (${s.lastSync})" else ""
            "offline" -> "Server nicht erreichbar"
            else -> "Sync-Problem: ${s.problem}"
        } + if (s.device == "unconfirmed") " · unbestätigtes Gerät" else ""
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(text, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
            TextButton(onClick = vm::syncNow, enabled = !state.busy) { Text("Synchronisieren") }
        }
    }
    OutlinedTextField(state.query, vm::search, label = { Text("Suchen") }, singleLine = true,
        modifier = Modifier.fillMaxWidth())
    LazyColumn(Modifier.fillMaxSize()) {
        items(state.items, key = { it.id }) { ItemRow(it, vm) }
    }
}

@Composable
private fun ItemRow(item: ItemSummary, vm: AppViewModel) {
    Row(Modifier.fillMaxWidth().clickable(onClickLabel = "Öffnen") { vm.open(item.id) }.padding(vertical = 8.dp)) {
        Column(Modifier.weight(1f)) {
            Text(item.title.ifEmpty { "(ohne Titel)" }, style = MaterialTheme.typography.titleMedium)
            if (item.subtitle.isNotEmpty()) Text(item.subtitle, style = MaterialTheme.typography.bodySmall)
        }
        if (item.copyFieldId.isNotEmpty()) {
            TextButton(onClick = { vm.copy(item.id, item.copyFieldId) }) { Text("Passwort kopieren") }
        }
    }
    HorizontalDivider()
}

@Composable
private fun ItemScreen(item: ItemDetail, state: UiState, vm: AppViewModel) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        TextButton(onClick = vm::back) { Text("Zurück") }
        TextButton(onClick = vm::lock) { Text("Sperren") }
    }
    Heading(item.title.ifEmpty { "(ohne Titel)" })
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(item.fields, key = { it.id }) { FieldRow(item.id, it, state.revealed[it.id], vm) }
        if (item.hasTotp) {
            item {
                val code = state.totp
                Row(Modifier.fillMaxWidth()) {
                    Column(Modifier.weight(1f)) {
                        Text("Einmalcode", style = MaterialTheme.typography.labelMedium)
                        Text(code?.code ?: "…", fontFamily = FontFamily.Monospace)
                    }
                    TextButton(onClick = { vm.copyTotp(item.id) }) { Text("Code kopieren") }
                }
            }
        }
        items(item.urls.size) { i ->
            Row(Modifier.fillMaxWidth()) {
                Text(item.urls[i], Modifier.weight(1f))
                TextButton(onClick = { vm.openUrl(item.id, i) }) { Text("Öffnen") }
            }
        }
        if (item.passkeyRpId.isNotEmpty()) item { Text("Passkey für ${item.passkeyRpId}") }
        if (item.notes.isNotEmpty()) item { Text(item.notes) }
        if (item.tags.isNotEmpty()) item { Text(item.tags.joinToString(" · "), style = MaterialTheme.typography.bodySmall) }
    }
}

@Composable
private fun FieldRow(itemId: String, f: FieldView, revealed: String?, vm: AppViewModel) {
    Row(Modifier.fillMaxWidth()) {
        Column(Modifier.weight(1f)) {
            Text(f.label.ifEmpty { fieldName(f.kind) }, style = MaterialTheme.typography.labelMedium)
            val text = if (f.concealed) revealed ?: "••••••••" else f.value
            Text(text, fontFamily = if (f.concealed) FontFamily.Monospace else FontFamily.Default)
        }
        if (f.concealed) {
            TextButton(onClick = { vm.toggleReveal(f.id) }) { Text(if (revealed == null) "Anzeigen" else "Verbergen") }
        }
        TextButton(onClick = { vm.copy(itemId, f.id) }) { Text("Kopieren") }
    }
}

private fun fieldName(kind: String) = when (kind) {
    "username" -> "Benutzername"
    "password" -> "Passwort"
    "email" -> "E-Mail"
    "pin" -> "PIN"
    else -> kind
}
