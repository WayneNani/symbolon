package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.DeviceInfo
import space.symbolon.android.core.PastAuthority

/* The own account: its devices, recovery codes and deletion, and the confirmation without another device. */

@Composable
fun AccountScreens(screen: AccountScreen, state: UiState, vm: AppViewModel) {
    TopBar(vm)
    when (screen) {
        AccountScreen.Devices -> DevicesScreen(state, vm)
        AccountScreen.NewCodes -> state.account.codes?.let { CodeSheet(it, "Codes speichern", state.busy) { c -> vm.confirmCodes(c) } }
        is AccountScreen.AddKey -> AddKeyScreen(screen.step, vm)
        AccountScreen.Alone -> AloneScreen(state, vm)
    }
}

@Composable
private fun DevicesScreen(state: UiState, vm: AppViewModel) {
    val r = state.report ?: return
    val info = state.account.info ?: return
    // An unconfirmed device only reads: the core refuses every change below.
    val may = !state.busy && state.sync?.device != "unconfirmed"
    Heading(AccountTexts.DEVICES)
    LazyColumn(Modifier.fillMaxSize()) {
        if (state.sync?.device == "unconfirmed") item { Text(AccountTexts.READS_ONLY) }
        item { Section("Geräte") }
        items(r.devices, key = { it.id }) { DeviceRow(it, may, vm) }
        item { SideButton(onClick = vm::openAddDevice, enabled = may) { Text("Gerät hinzufügen …") } }
        item { SideButton(onClick = vm::openAddKey, enabled = may) { Text("${AccountTexts.KEY_ADD} …") } }
        item { Section("Wiederherstellungscodes") }
        item { if (r.recoveryCodes.remaining == 0) Problem(AccountTexts.CODES_NONE) else Text(AccountTexts.codes(r)) }
        item { SideButton(onClick = { vm.newCodes() }, enabled = may) { Text("Neue Codes …") } }
        item { Section("Konto") }
        item { Text(info.handle) }
        item { Small(info.server) }
        state.sharing.problem?.let { item { Problem(it) } }
        item { TextButton(onClick = vm::askDeleteAccount, enabled = may) { Text("Konto löschen …") } }
    }
}

@Composable
private fun DeviceRow(d: DeviceInfo, may: Boolean, vm: AppViewModel) {
    HolderRow(d.name) {
        Small(AccountTexts.device(d))
        if (d.registered.isNotEmpty()) Small(AccountTexts.registered(d.registered))
        TextButton(onClick = { vm.askRenameDevice(d) }, enabled = may,
            modifier = Modifier.semantics { contentDescription = "${d.name}: Umbenennen …" },
        ) { Text("Umbenennen …") }
        if (d.current) return@HolderRow
        TextButton(onClick = { vm.askRemoveDevice(d) }, enabled = may,
            modifier = Modifier.semantics { contentDescription = "${d.name}: Entfernen …" },
        ) { Text("Entfernen …") }
    }
}

@Composable
private fun AddKeyScreen(step: KeyStep, vm: AppViewModel) {
    var name by remember { mutableStateOf("Security Key") }
    Heading(AccountTexts.KEY_ADD)
    Column(Modifier.verticalScroll(rememberScrollState()), Arrangement.spacedBy(8.dp)) {
        Text(AccountTexts.KEY_ADD_BODY)
        OutlinedTextField(name, { name = it.take(60) }, label = { Text("Name") }, singleLine = true,
            enabled = step.phase == KeyPhase.PLUG, modifier = Modifier.fillMaxWidth())
        KeyView(step, AccountTexts.KEY_TOUCH_TWICE, ready = name.isNotBlank(), vm::back) { vm.addKey(name, it) }
    }
}

/** Everything that ever had access; only the user can tell whether something in it is wrong (spec/05 CF-5). */
@Composable
private fun AloneScreen(state: UiState, vm: AppViewModel) {
    val h = state.account.history ?: return
    Heading(AccountTexts.ALONE_TITLE)
    LazyColumn(Modifier.fillMaxSize()) {
        item { Text(AccountTexts.ALONE_BODY) }
        items(h.entries) { PastRow(it) }
        AccountTexts.verdict(h)?.let { item { if (h.confirmable) Small(it) else Problem(it) } }
        item { Text(AccountTexts.DOUBT) }
        state.sharing.problem?.let { item { Problem(it) } }
        item { CheckRow(AccountTexts.RECOGNISED, state.account.recognised, enabled = h.confirmable) { vm.setRecognised(it) } }
        item {
            Button(onClick = { vm.confirmAlone() }, enabled = !state.busy && h.confirmable && state.account.recognised) {
                Text("Dieses Gerät bestätigen")
            }
        }
    }
}

@Composable
private fun PastRow(a: PastAuthority) {
    HolderRow(AccountTexts.past(a)) {
        Small(AccountTexts.added(a))
        if (a.current) Small("Dieses Gerät")
        if (a.removedAt.isNotEmpty()) {
            Text("Entfernt am ${Texts.time(a.removedAt)}", color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.Bold)
        }
    }
}
