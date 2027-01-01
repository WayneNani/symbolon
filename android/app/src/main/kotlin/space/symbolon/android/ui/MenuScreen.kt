package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

private fun title(group: Screen.Group) = when (group) {
    Screen.Group.SHARING -> "Teilen"
    Screen.Group.SECURITY -> "Sicherheit"
    Screen.Group.ACCOUNT -> "Konto"
}

/** The tabs at the bottom: the vault list and the groups of the other screens, with how much waits there. */
@Composable
internal fun TabBar(state: UiState, vm: AppViewModel) {
    val shown = (state.screen as? Screen.Menu)?.group
    NavigationBar {
        for (group in listOf(null) + Screen.Group.entries) {
            val (icon, waits) = when (group) {
                null -> Icons.key to 0
                Screen.Group.SHARING -> Icons.people to state.answers + (state.overview?.waiting ?: 0)
                Screen.Group.SECURITY -> Icons.shield to state.agents.size + (state.overview?.alerts ?: 0)
                Screen.Group.ACCOUNT -> Icons.user to 0
            }
            NavigationBarItem(
                selected = group == shown,
                onClick = { if (group != shown) group?.let(vm::openMenu) ?: vm.back() },
                icon = { BadgedBox({ if (waits > 0) Badge { Text("$waits") } }) { Icon(icon, null) } },
                label = { Text(group?.let(::title) ?: "Tresor") },
            )
        }
    }
}

/** The screens of a [group]. */
@Composable
fun MenuScreen(group: Screen.Group, state: UiState, vm: AppViewModel) {
    val o = state.overview
    Row(Modifier.fillMaxWidth().padding(top = 4.dp), Arrangement.SpaceBetween, Alignment.CenterVertically) {
        Heading(title(group))
        LockAction(vm)
    }
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        when (group) {
            Screen.Group.SHARING -> item {
                Rows {
                    Entry(Icons.people, SharingTexts.CONTACTS, "Personen und ihre Sicherheitsnummern") { vm.openContacts() }
                    Entry(Icons.home, FamilyTexts.TITLE, "Mitglieder, Gruppen und Vorschläge") { vm.openOrgs() }
                    Entry(Icons.link, AccountTexts.LINKS, "Einmal teilen oder etwas anfordern", state.answers) { vm.openLinks() }
                    if (o != null && o.waiting > 0) {
                        Entry(Icons.lock, "Wartende Tresore", "Von Konten, die du noch nicht angenommen hast", o.waiting, o.moreWaiting) {
                            vm.openWaiting()
                        }
                    }
                }
            }
            Screen.Group.SECURITY -> {
                item {
                    Rows {
                        Entry(Icons.bell, "Meldungen", "Was du wissen oder entscheiden solltest", o?.alerts ?: 0) { vm.openAlerts() }
                        Entry(Icons.shield, "Sicherheitsbericht", "Schwache und doppelte Passwörter", o?.securityAttention ?: 0) {
                            vm.openReport()
                        }
                    }
                }
                item {
                    Rows {
                        Entry(Icons.bot, AgentTexts.TITLE, "Festlegen, wonach sie fragen dürfen") { vm.openAgentList() }
                        Entry(Icons.done, AppViewModel.AGENTS_MENU, AgentTexts.requestsHint(state.agentsRefused.size), state.agents.size) { vm.openAgents() }
                    }
                }
                item {
                    Rows {
                        Entry(Icons.user, EmergencyTexts.TITLE, "Wer im Notfall an dein Konto darf") { vm.openEmergency() }
                        Entry(Icons.list, "Transparenzprotokoll", "Prüft, was der Server zeigt") { vm.openTransparency() }
                    }
                }
            }
            Screen.Group.ACCOUNT -> item {
                Rows {
                    Entry(Icons.phone, AccountTexts.DEVICES, "Geräte, Security Keys und Codes") { vm.openDevices() }
                    Entry(Icons.trash, "Papierkorb", "30 Tage lang wiederherstellen", o?.trashCount ?: 0) { vm.openTrash() }
                    Entry(Icons.key, "Anmeldung bei Organisationen", "Über ihren Identitätsanbieter") { vm.openIdp() }
                    Entry(Icons.sliders, "Einstellungen", "Sperre, Benachrichtigungen, Sicherung") { vm.openSettings() }
                }
            }
        }
    }
}
