package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.WaitingVault

/*
 * The vaults whose owner the user did not accept (spec/05 SH-11, OI-327) and the confirmation of this device
 * (spec/05 §3.1, spec/07 CS-23).
 */

@Composable
fun WaitingScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading("Wartende Tresore")
    Small(Texts.WAITING_HINT)
    LazyColumn(Modifier.fillMaxSize()) {
        if (state.waiting.isEmpty()) item { Text("Kein Tresor wartet.") }
        items(state.waiting, key = { it.id }) { WaitingRow(it, state.busy, vm) }
        if (state.waitingNext.isNotEmpty()) {
            item { OutlinedButton(onClick = vm::moreWaiting, enabled = !state.busy) { Text("Weitere anzeigen") } }
        }
    }
}

@Composable
private fun WaitingRow(v: WaitingVault, busy: Boolean, vm: AppViewModel) {
    val title = Texts.waitingTitle(v)
    Column(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.semantics { heading() })
        for (line in Texts.waitingBody(v) { AppViewModel.messageOf(ErrorCode.of(it)) }) Small(line)
        if (v.kind == "account") {
            Row {
                TextButton(onClick = { vm.askAcceptOwner(v.id) }, enabled = !busy,
                    modifier = Modifier.semantics { contentDescription = "$title, Tresor ${v.id.take(8)}, annehmen" }) { Text("Annehmen …") }
                if (v.inUse) {
                    TextButton(onClick = { vm.askDeclineVault(v.id) }, enabled = !busy,
                        modifier = Modifier.semantics { contentDescription = "$title abgeben" }) { Text("Abgeben …") }
                }
            }
        }
    }
    HorizontalDivider()
}

/** The acceptance: the safety number to compare over another channel, and a name for an account that is no contact. */
@Composable
fun AcceptOwnerScreen(vaultId: String, state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading("Besitzer dieses Tresors annehmen?")
    val v = state.waiting.firstOrNull { it.id == vaultId }
    if (v == null) {
        Text("Dieser Tresor wartet nicht mehr.")
        return
    }
    var name by remember { mutableStateOf("") }
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(Texts.waitingTitle(v), style = MaterialTheme.typography.titleMedium) }
        item {
            Text("Danach benutzt Symbolon alle Tresore dieses Kontos: Ihre Einträge erscheinen in Listen, Suche und " +
                "Ausfüllen. Frag die Person, von der du den Tresor erwartest, und vergleicht die Sicherheitsnummer " +
                "persönlich oder in einem Anruf.")
        }
        item { SubHeading("Eure Sicherheitsnummer") }
        item { Text(v.safetyNumber, style = MaterialTheme.typography.titleMedium, fontFamily = FontFamily.Monospace) }
        if (v.ownerName.isEmpty()) {
            item {
                OutlinedTextField(name, { name = it }, label = { Text("Name für diesen Kontakt") }, singleLine = true,
                    modifier = Modifier.fillMaxWidth())
            }
            item { Small("Ohne Leerzeichen, „/“ und „@“, höchstens 64 Zeichen. Nur du siehst ihn.") }
        }
        state.acceptProblem?.let { p ->
            item {
                Text(p, color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Assertive })
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = vm::back) { Text("Abbrechen") }
                Button(onClick = { vm.acceptOwner(name) },
                    enabled = !state.busy && (v.ownerName.isNotEmpty() || name.isNotBlank())) { Text("Annehmen") }
            }
        }
    }
}

@Composable
fun ConfirmDeviceScreen(state: UiState, vm: AppViewModel) {
    Heading("Dieses Gerät bestätigen")
    Text("Tippe diesen Code auf einem bestätigten Gerät deines Kontos ein: in der Desktop-App unter Einstellungen → " +
        "Gerätebestätigung oder mit „symbolon confirm --accept“.")
    state.confirmCode?.let {
        Text(it, style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace)
        Text("Warte auf das andere Gerät …", Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    }
    OutlinedButton(onClick = vm::back) { Text("Abbrechen") }
}
