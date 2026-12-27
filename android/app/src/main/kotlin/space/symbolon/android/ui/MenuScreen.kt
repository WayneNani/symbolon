package space.symbolon.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp

/** The screens beside the vault list in three groups, with what waits there. */
@Composable
fun MenuScreen(state: UiState, vm: AppViewModel) {
    val o = state.overview
    TopBar(vm)
    Heading("Menü")
    LazyColumn(Modifier.fillMaxSize()) {
        item { Section("Teilen") }
        item { Entry(SharingTexts.CONTACTS) { vm.openContacts() } }
        item { Entry(FamilyTexts.TITLE) { vm.openOrgs() } }
        item { Entry(AccountTexts.LINKS, state.answers) { vm.openLinks() } }
        if (o != null && o.waiting > 0) item { Entry(Texts.waitingMenu(o)) { vm.openWaiting() } }
        item { Section("Sicherheit") }
        item { Entry("Meldungen", o?.alerts) { vm.openAlerts() } }
        item { Entry("Sicherheitsbericht", o?.securityAttention) { vm.openReport() } }
        item { Entry(Texts.AGENT_LIST_TITLE) { vm.openAgentList() } }
        item { Entry(AppViewModel.AGENTS_MENU, state.agents.size) { vm.openAgents() } }
        item { Entry(EmergencyTexts.TITLE) { vm.openEmergency() } }
        item { Entry("Transparenzprotokoll") { vm.openTransparency() } }
        item { Section("Konto") }
        item { Entry(AccountTexts.DEVICES) { vm.openDevices() } }
        item { Entry("Papierkorb", o?.trashCount) { vm.openTrash() } }
        item { Entry("Anmeldung bei Organisationen") { vm.openIdp() } }
        item { Entry("Einstellungen") { vm.openSettings() } }
    }
}

@Composable
private fun Entry(title: String, count: Int? = null, open: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = open).heightIn(min = 48.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) { Text(if (count == null || count == 0) title else "$title ($count)") }
    HorizontalDivider()
}
