package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.RequestDraft
import space.symbolon.android.core.RequestLinkInfo
import space.symbolon.android.core.ShareLinkInfo
import space.symbolon.android.core.Submission

/* What others sent through a link, the requests for it, and the share links (spec/18, spec/08). */

@Composable
fun LinksScreen(state: UiState, vm: AppViewModel) {
    val a = state.account
    TopBar(vm)
    Heading(AccountTexts.LINKS)
    LazyColumn(Modifier.fillMaxSize()) {
        item { Section("Eingegangen") }
        item { if (a.inbox.isEmpty()) Text("Nichts eingegangen.") else Small(AccountTexts.UNCONFIRMED) }
        items(a.inbox) { AnswerRow(it, a.revealed, state.busy, vm) }
        item { Section("Anfragen") }
        if (a.requests.isEmpty()) item { Text("Keine Anfragen.") }
        items(a.requests) { RequestRow(it, state.busy, vm) }
        item { OutlinedButton(onClick = vm::openNewRequest, enabled = !state.busy) { Text("Neue Anfrage …") } }
        item { Section("Geteilte Links") }
        if (state.links.isEmpty()) item { Text("Keine Links. Einen Eintrag teilst du auf seiner Seite.") }
        items(state.links) { ShareRow(it, state.busy, vm) }
    }
}

@Composable
private fun AnswerRow(s: Submission, revealed: Map<AnswerField, String>, busy: Boolean, vm: AppViewModel) {
    // Several answers can belong to one request: what is spoken says which one.
    val spoken = "${s.purpose}, Nr. ${s.seq}"
    HolderRow(s.purpose) {
        Small("Nr. ${s.seq} · ${AccountTexts.received(s)}")
        Small(AccountTexts.target(s.vaultName))
        if (s.repeated) Problem(AccountTexts.REPEATED)
        if (s.damaged) Problem(AccountTexts.DAMAGED)
        s.fields.forEachIndexed { i, f ->
            val value = if (f.concealed) revealed[AnswerField(s.requestId, s.seq, i)] else f.value
            Row(Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f)) {
                    Small(f.name)
                    Text(value ?: "••••••••", fontFamily = if (f.concealed) FontFamily.Monospace else FontFamily.Default)
                }
                if (f.concealed) {
                    val action = if (value == null) "Anzeigen" else "Verbergen"
                    TextButton(onClick = { vm.toggleAnswer(s, i) },
                        modifier = Modifier.semantics { contentDescription = "$spoken: ${f.name} ${action.lowercase()}" },
                    ) { Text(action) }
                }
            }
        }
        if (!s.writable && s.vaultName.isNotEmpty()) Small(AccountTexts.READ_ONLY)
        Row {
            if (s.writable && !s.damaged) {
                TextButton(onClick = { vm.askAccept(s) }, enabled = !busy,
                    modifier = Modifier.semantics { contentDescription = "$spoken: Übernehmen …" },
                ) { Text("Übernehmen …") }
            }
            TextButton(onClick = { vm.askDiscard(s) }, enabled = !busy,
                modifier = Modifier.semantics { contentDescription = "$spoken: Verwerfen …" },
            ) { Text("Verwerfen …") }
        }
    }
}

@Composable
private fun RequestRow(r: RequestLinkInfo, busy: Boolean, vm: AppViewModel) {
    HolderRow(AccountTexts.purpose(r)) {
        Small(AccountTexts.request(r))
        if (r.state == "active") {
            TextButton(onClick = { vm.askEndRequest(r) }, enabled = !busy,
                modifier = Modifier.semantics {
                    contentDescription = "${AccountTexts.purpose(r)}, gültig bis ${Texts.time(r.expiresAt)}: Beenden …"
                },
            ) { Text("Beenden …") }
        }
    }
}

@Composable
private fun ShareRow(l: ShareLinkInfo, busy: Boolean, vm: AppViewModel) {
    val created = Texts.time(l.createdAt)
    HolderRow("Erstellt $created") {
        Small(Texts.link(l))
        if (l.state == "active") {
            TextButton(onClick = { vm.askRevokeLink(l.id) }, enabled = !busy,
                modifier = Modifier.semantics { contentDescription = "Link vom $created widerrufen" },
            ) { Text("Widerrufen") }
        }
    }
}

/** A new request: what for, the fields the sender fills in, and the limits. */
@Composable
fun NewRequestScreen(state: UiState, vm: AppViewModel) {
    val vaults = state.writableVaults
    var purpose by remember { mutableStateOf("") }
    var fields by remember { mutableStateOf(listOf("Passwort" to true)) }
    var vault by remember { mutableStateOf(vaults.firstOrNull()) }
    var hours by remember { mutableIntStateOf(168) }
    var max by remember { mutableIntStateOf(1) }
    var password by remember { mutableStateOf("") }
    TopBar(vm)
    Heading(AccountTexts.REQUEST_NEW)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(AccountTexts.REQUEST_BODY) }
        item {
            OutlinedTextField(purpose, { purpose = it.take(200) }, label = { Text("Wofür? Das sieht der Absender") },
                modifier = Modifier.fillMaxWidth())
        }
        item { SubHeading("Felder") }
        items(fields.size) { i ->
            val (name, concealed) = fields[i]
            Column {
                OutlinedTextField(name, { fields = fields.with(i, it.take(60) to concealed) }, label = { Text("Feld ${i + 1}") },
                    singleLine = true, modifier = Modifier.fillMaxWidth())
                Row {
                    Column(Modifier.weight(1f)) {
                        CheckRow("Geheim", concealed, spoken = "Feld ${i + 1} ist geheim") { fields = fields.with(i, name to it) }
                    }
                    if (fields.size > 1) {
                        TextButton(onClick = { fields = fields.filterIndexed { n, _ -> n != i } },
                            modifier = Modifier.semantics { contentDescription = "Feld ${i + 1} entfernen" },
                        ) { Text("Entfernen") }
                    }
                }
            }
        }
        if (fields.size < MOST_FIELDS) {
            item { OutlinedButton(onClick = { fields = fields + ("" to false) }) { Text("Feld hinzufügen") } }
        }
        item { Choice("Tresor", vault?.name.orEmpty(), vaults.map { it to it.name }) { vault = it } }
        item { Choice("Gültig", shareHours.first { it.first == hours }.second, shareHours) { hours = it } }
        item { Choice("Antworten", max.toString(), shareViews.map { it to it.toString() }) { max = it } }
        item {
            OutlinedTextField(password, { password = it }, label = { Text("Passwort (optional)") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
        }
        item { Small("Gib das Passwort auf einem anderen Weg weiter als den Link.") }
        state.sharing.problem?.let { item { Problem(it) } }
        item {
            val named = fields.map { it.first.trim() to it.second }
            Button(
                onClick = { vm.createRequest(RequestDraft(vault!!.id, purpose.trim(), named, hours, max, password)) },
                enabled = !state.busy && vault != null && purpose.isNotBlank() && named.all { it.first.isNotEmpty() },
            ) { Text("Link erstellen") }
        }
    }
}

/** The most fields a request takes (core/requestlink MaxFields). */
private const val MOST_FIELDS = 16

private fun <T> List<T>.with(i: Int, value: T): List<T> = mapIndexed { n, old -> if (n == i) value else old }
