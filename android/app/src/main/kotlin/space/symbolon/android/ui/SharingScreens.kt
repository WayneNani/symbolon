package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.Holder
import space.symbolon.android.core.VaultAccess
import space.symbolon.android.core.VaultGroup
import space.symbolon.android.core.VaultMember

/*
 * Creating a vault, who holds one, and giving and taking access (spec/05 §8, §9), as AccessView and NewVaultDialog of
 * the desktop app.
 */

/** One of several choices with its explanation, as one touch target. */
@Composable
internal fun OptionRow(o: SharingTexts.Option, selected: Boolean, pick: (String) -> Unit) {
    Row(Modifier.fillMaxWidth().selectable(selected, role = Role.RadioButton) { pick(o.value) }.padding(vertical = 8.dp)) {
        RadioButton(selected, onClick = null)
        Column(Modifier.padding(start = 8.dp)) {
            Text(o.title)
            Small(o.hint)
        }
    }
}

@Composable
fun NewVaultScreen(state: UiState, vm: AppViewModel) {
    var name by remember { mutableStateOf("") }
    var kind by remember { mutableStateOf("shared") }
    TopBar(vm)
    Heading("Neuer Tresor")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(SharingTexts.VAULT_BODY) }
        item {
            OutlinedTextField(name, { name = it.take(64) }, label = { Text("Name") }, singleLine = true,
                modifier = Modifier.fillMaxWidth())
        }
        state.sharing.problem?.let { item { Problem(it) } }
        item { SubHeading("Wofür?") }
        items(SharingTexts.VAULT_KINDS) { o -> OptionRow(o, o.value == kind) { kind = it } }
        item {
            Button(onClick = { vm.createVault(name, kind) }, enabled = !state.busy && name.isNotBlank()) { Text("Anlegen") }
        }
    }
}

@Composable
fun AccessScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    val a = state.sharing.access ?: return
    Heading(SharingTexts.accessTitle(a.name))
    LazyColumn(Modifier.fillMaxSize()) {
        item { Text(SharingTexts.accessSummary(a)) }
        if (a.machines > 0) item { Text(SharingTexts.machines(a.machines), Modifier.padding(top = 8.dp)) }
        if (a.manage) {
            item { Button(onClick = vm::openAddMember, enabled = a.canAdd && !state.busy) { Text(SharingTexts.ADD) } }
        }
        item {
            HolderRow("Du") { Small(SharingTexts.role(a.role)) }
        }
        items(a.members, key = { it.key.toString() }) { MemberRow(it, a, state.busy, vm) }
        items(a.groups.filter { it.holding.size > 1 }, key = { it.key.toString() }) { g ->
            HolderRow(SharingTexts.name(g)) {
                Small(SharingTexts.groupHolding(g))
                RemoveButton(g, state.busy, vm)
            }
        }
        item { Small(if (a.manage) SharingTexts.ROLE_CHANGE else SharingTexts.READONLY) }
        if (a.ofOrg) item { VaultId(a.id) }
        if (a.role == "admin") item { Reads(state, vm) }
    }
}

@Composable
internal fun HolderRow(title: String, content: @Composable () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.semantics { heading() })
        content()
    }
    HorizontalDivider()
}

@Composable
private fun MemberRow(m: VaultMember, a: VaultAccess, busy: Boolean, vm: AppViewModel) {
    HolderRow("${m.name} · ${SharingTexts.pin(m.pin)}") {
        Small(SharingTexts.memberRole(m))
        SharingTexts.via(m, a.groups)?.let { Small(it) }
        Row {
            CompareButton(m.id, m.name, m.pin, busy, vm)
            if (a.manage) RemoveButton(m, busy, vm)
        }
    }
}

/** Opens the safety number of an account that nobody compared yet. */
@Composable
internal fun CompareButton(id: String, name: String, pin: String, busy: Boolean, vm: AppViewModel) {
    if (pin == "verified") return
    TextButton(onClick = { vm.openContact(id) }, enabled = !busy,
        modifier = Modifier.semantics { contentDescription = "Sicherheitsnummer mit $name vergleichen" },
    ) { Text("Vergleichen") }
}

@Composable
private fun RemoveButton(who: Holder, busy: Boolean, vm: AppViewModel) {
    TextButton(onClick = { vm.askUnshare(who.key) }, enabled = !busy,
        modifier = Modifier.semantics { contentDescription = "${SharingTexts.name(who)} den Zugriff entziehen" },
    ) { Text("${SharingTexts.REMOVE} …") }
}

/** The id of a vault of an org, to copy for somebody who wants to ask for access. */
@Composable
private fun VaultId(id: String) {
    Column(Modifier.padding(top = 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        SubHeading(AccessTexts.ID)
        SelectionContainer { Text(id, fontFamily = FontFamily.Monospace) }
        Small(AccessTexts.ID_HINT)
    }
}

/** The server's access records, loaded when the user asks for them. */
@Composable
private fun Reads(state: UiState, vm: AppViewModel) {
    Column(Modifier.padding(top = 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        SubHeading(SharingTexts.READS)
        Small(SharingTexts.READS_HINT)
        val reads = state.sharing.reads
        when {
            reads == null -> OutlinedButton(onClick = vm::loadReads, enabled = !state.busy) { Text("Anzeigen") }
            reads.isEmpty() -> Text(SharingTexts.READS_EMPTY)
            else -> SharingTexts.readLines(reads).forEach { Text(it) }
        }
    }
}

/** Gives a person or a group access. An account whose safety number nobody compared is named before (spec/02 PN-1). */
@Composable
fun AddMemberScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    val sh = state.sharing
    val a = sh.access ?: return
    val who = a.addable.firstOrNull { it.key == sh.who }
    Heading("Zu „${a.name}“ hinzufügen")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (a.addable.isEmpty()) {
            item { Text(SharingTexts.ADD_NOBODY) }
        } else {
            item { Text(SharingTexts.ADD_BODY) }
            item {
                Choice("Person oder Gruppe", who?.let { SharingTexts.choice(it) } ?: "Bitte wählen",
                    a.addable.map { it.key to SharingTexts.choice(it) }) { vm.chooseMember(it, sh.role) }
            }
            if (who is VaultGroup) {
                items(who.people) { m ->
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Text(SharingTexts.groupMember(m, who), Modifier.weight(1f))
                        CompareButton(m.id, m.name, m.pin, state.busy, vm)
                    }
                }
            }
            who?.let { SharingTexts.unverified(it) }?.let { item { Problem(it) } }
            if (who is VaultMember && who.pin != "verified") {
                item {
                    OutlinedButton(onClick = { vm.openContact(who.id) }, enabled = !state.busy) { Text("Jetzt vergleichen") }
                }
            }
            item { RoleField(SharingTexts.ROLES, sh.role) { vm.chooseMember(sh.who, it) } }
            // The end is gone with a group or an admin: that the access stays is said, not only left out.
            if (sh.timed) item { EndField(sh.end, pick = vm::chooseEnd) } else if (who != null) item { Small(AccessTexts.NO_END) }
        }
        sh.problem?.let { item { Problem(it) } }
        if (a.addable.isNotEmpty()) {
            item { Button(onClick = vm::share, enabled = !state.busy && who != null) { Text("Hinzufügen") } }
        }
        item {
            OutlinedButton(onClick = vm::openNewContact, enabled = !state.busy) { Text(SharingTexts.NEW_CONTACT) }
        }
    }
}

/** The items a removed account could read: what it saw stays known (spec/05 §9). */
@Composable
fun RemovedDialog(r: Removed, close: () -> Unit) {
    AlertDialog(
        onDismissRequest = close,
        title = { Text("${r.name} hat keinen Zugriff mehr") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(SharingTexts.removedBody(r))
                for (e in r.items) {
                    Text("• " + e.title.ifEmpty { "(ohne Titel)" })
                    SharingTexts.exposedKey(e)?.let { Small(it) }
                    if (e.line.isNotEmpty()) {
                        SelectionContainer {
                            Text(e.line, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = close) { Text("Fertig") } },
    )
}
