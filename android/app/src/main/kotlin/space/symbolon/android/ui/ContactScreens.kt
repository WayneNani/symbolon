package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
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
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.Contact

/* The pinned accounts and the comparison of their safety numbers (spec/02 PN-1, spec/13 AV-7), as the desktop's ContactsView. */

@Composable
fun ContactsScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading(SharingTexts.CONTACTS)
    LazyColumn(Modifier.fillMaxSize()) {
        item { Small(SharingTexts.CONTACTS_HINT) }
        item { Button(onClick = vm::openNewContact, enabled = !state.busy) { Text(SharingTexts.NEW_CONTACT) } }
        val contacts = state.sharing.contacts
        if (contacts.isEmpty()) item { Text(SharingTexts.CONTACTS_EMPTY) }
        items(contacts, key = { it.id }) { ContactRow(it, state.busy, vm) }
    }
}

@Composable
private fun ContactRow(c: Contact, busy: Boolean, vm: AppViewModel) {
    Column(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
        Text("${c.name} · ${SharingTexts.pin(c.pin)}", style = MaterialTheme.typography.titleSmall,
            modifier = Modifier.semantics { heading() })
        if (c.verifiedAt.isNotEmpty()) Small("Geprüft am ${Texts.time(c.verifiedAt)}")
        TextButton(onClick = { vm.openContact(c.id) }, enabled = !busy,
            modifier = Modifier.semantics { contentDescription = "${c.name}: ${SharingTexts.contactAction(c)}" },
        ) { Text(SharingTexts.contactAction(c)) }
    }
    HorizontalDivider()
}

@Composable
fun NewContactScreen(state: UiState, vm: AppViewModel) {
    var handle by remember { mutableStateOf("") }
    TopBar(vm)
    Heading(SharingTexts.NEW_CONTACT)
    Text(SharingTexts.NEW_CONTACT_BODY)
    OutlinedTextField(handle, { handle = it }, label = { Text("Kontoname auf deinem Server") }, singleLine = true,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false), modifier = Modifier.fillMaxWidth())
    state.sharing.problem?.let { Problem(it) }
    Button(onClick = { vm.addContact(handle) }, enabled = !state.busy && handle.isNotBlank()) { Text("Hinzufügen") }
}

/**
 * The safety number of a contact and the field for the number the contact reads out. Once the server shows another
 * key, the field is for that key's number instead: only one number can be entered at a time.
 */
@Composable
fun ContactScreen(id: String, state: UiState, vm: AppViewModel) {
    TopBar(vm)
    val c = state.sharing.contacts.firstOrNull { it.id == id } ?: return
    val check = state.sharing.check
    val served = check?.servedNumber.orEmpty()
    var typed by remember(served) { mutableStateOf("") }
    Heading("Sicherheitsnummer mit ${c.name}")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(SharingTexts.VERIFY_BODY) }
        number("Eure Sicherheitsnummer", c.safetyNumber)
        if (c.pin == "verified") {
            item { Text(SharingTexts.VERIFY_DONE) }
        } else if (served.isEmpty()) {
            numberForm(c.name, typed, { typed = it }, "Bestätigen", state) { vm.verifyContact(typed) }
        }
        item { HorizontalDivider() }
        if (check == null) {
            item { Text("Zeigt der Server noch dasselbe Konto?") }
            item { OutlinedButton(onClick = vm::checkContact, enabled = !state.busy) { Text("Beim Server prüfen") } }
            return@LazyColumn
        }
        val found = SharingTexts.check(check, c.name)
        item { if (check.status == "current") Text(found.first()) else Problem(found.first()) }
        items(found.drop(1)) { Text(it) }
        if (check.resolution.isNotEmpty()) {
            item { Button(onClick = vm::acceptResolution, enabled = !state.busy) { Text("Pin umsetzen") } }
        }
        if (served.isNotEmpty()) {
            number("Sicherheitsnummer des Servers", served)
            numberForm(c.name, typed, { typed = it }, "Neu anpinnen", state) { vm.acceptKeyChange(typed) }
        }
    }
}

private fun LazyListScope.number(title: String, number: String) {
    item { SubHeading(title) }
    item {
        Text(SharingTexts.numberRows(number), style = MaterialTheme.typography.headlineSmall,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.semantics { contentDescription = SharingTexts.spokenNumber(number) })
    }
}

private fun LazyListScope.numberForm(
    name: String,
    typed: String,
    onType: (String) -> Unit,
    action: String,
    state: UiState,
    send: () -> Unit,
) {
    item {
        OutlinedTextField(typed, onType, label = { Text("Nummer, die $name dir vorliest") },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
    }
    state.sharing.problem?.let { item { Problem(it) } }
    item { Button(onClick = send, enabled = !state.busy && typed.isNotBlank()) { Text(action) } }
}
