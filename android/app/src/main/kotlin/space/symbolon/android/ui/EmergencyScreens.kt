package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.Contact
import space.symbolon.android.core.EmergencyRequest
import space.symbolon.android.core.EmergencySetup
import space.symbolon.android.core.EmergencyView

/* Emergency access (spec/12), as EmergencyCard of the desktop app. */

@Composable
fun EmergencyScreens(screen: EmergencyScreen, state: UiState, vm: AppViewModel) {
    TopBar(vm)
    when (screen) {
        EmergencyScreen.Overview -> state.sharing.emergency?.let { EmergencyOverview(it, state.busy, vm) }
        EmergencyScreen.Setup -> EmergencySetupScreen(state.sharing.contacts.filter { it.pin == "verified" }, state.busy, vm)
    }
}

@Composable
private fun EmergencyOverview(v: EmergencyView, busy: Boolean, vm: AppViewModel) {
    Heading(EmergencyTexts.TITLE)
    LazyColumn(Modifier.fillMaxSize()) {
        item { Text(EmergencyTexts.HINT) }
        item { TextButton(onClick = { vm.openEmergency() }, enabled = !busy) { Text("Aktualisieren") } }
        if (v.incomplete) item { Problem(EmergencyTexts.INCOMPLETE) }
        item {
            if (v.setup == null) {
                Button(onClick = { vm.openEmergencySetup() }, enabled = !busy) { Text("Einrichten …") }
            } else {
                SetupRow(v.setup, busy, vm)
            }
        }
        // The server lists requests and owners: no keys, it could name one twice.
        if (v.requests.isNotEmpty()) item { Section(EmergencyTexts.REQUESTS) }
        items(v.requests) { RequestRow(it, busy, vm) }
        if (v.trusts.isNotEmpty()) item { Section(EmergencyTexts.TRUSTS) }
        items(v.trusts) { t ->
            HolderRow(t.name) {
                Small(EmergencyTexts.trust(t))
                if (v.mayRequest(t)) {
                    TextButton(onClick = { vm.askRequestEmergency(t) }, enabled = !busy,
                        modifier = Modifier.semantics { contentDescription = "${t.name}: ${EmergencyTexts.REQUEST}" },
                    ) { Text(EmergencyTexts.REQUEST) }
                }
            }
        }
    }
}

@Composable
private fun SetupRow(s: EmergencySetup, busy: Boolean, vm: AppViewModel) {
    HolderRow(s.trustees.joinToString(", ")) {
        Small(EmergencyTexts.terms(s))
        if (s.ready) Small("Bereit") else Problem(EmergencyTexts.UNFINISHED)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!s.ready) Button(onClick = { vm.finishEmergency() }, enabled = !busy) { Text(EmergencyTexts.FINISH) }
            TextButton(onClick = vm::askRevokeEmergency, enabled = !busy) { Text("Aufheben …") }
        }
    }
}

@Composable
private fun RequestRow(r: EmergencyRequest, busy: Boolean, vm: AppViewModel) {
    val title = EmergencyTexts.request(r)
    HolderRow(title) {
        EmergencyTexts.status(r).forEach { Small(it) }
        val (label, act) = when (r.state) {
            "own" -> "Ablehnen …" to vm::askRevokeEmergency
            "ready" -> "Freigeben …" to { vm.askApproveEmergency(r) }
            else -> return@HolderRow
        }
        Button(onClick = act, enabled = !busy, modifier = Modifier.semantics { contentDescription = "$title: $label" }) {
            Text(label)
        }
    }
}

@Composable
private fun EmergencySetupScreen(people: List<Contact>, busy: Boolean, vm: AppViewModel) {
    var chosen by remember { mutableStateOf(emptyList<String>()) }
    var wanted by remember { mutableIntStateOf(FEWEST_TRUSTEES) }
    var days by remember { mutableIntStateOf(14) }
    val total = maxOf(chosen.size, FEWEST_TRUSTEES)
    val threshold = minOf(wanted, total)
    Heading(EmergencyTexts.NEW_TITLE)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(EmergencyTexts.NEW_BODY) }
        if (people.size < FEWEST_TRUSTEES) {
            item { Problem(EmergencyTexts.TOO_FEW) }
            return@LazyColumn
        }
        people(EmergencyTexts.PEOPLE, people.map { it.id to it.name }, chosen) { chosen = it }
        item { Small(EmergencyTexts.MISSING) }
        item {
            Choice("So viele müssen zustimmen", EmergencyTexts.of(threshold, total),
                (FEWEST_TRUSTEES..total).map { it to EmergencyTexts.of(it, total) }) { wanted = it }
        }
        item { Choice("Wartezeit", EmergencyTexts.days(days), WAIT_DAYS.map { it to EmergencyTexts.days(it) }) { days = it } }
        item { Small(EmergencyTexts.WAIT_HINT) }
        item {
            Button(onClick = { vm.setupEmergency(chosen, threshold, days) },
                enabled = !busy && chosen.size >= FEWEST_TRUSTEES) { Text("Einrichten") }
        }
    }
}
