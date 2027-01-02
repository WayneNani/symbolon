package space.symbolon.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.Alert
import space.symbolon.android.core.Backup
import space.symbolon.android.core.DiffEntry
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.Settings
import space.symbolon.android.core.SignInWay
import space.symbolon.android.push.PushStatus

/*
 * The screens of OI-89 and OI-203 (German like the desktop UI). Every button that repeats on a screen says what it
 * acts on (content description), and every list entry has a heading or a text that names it.
 */

/** A check box with its label as one touch target (TalkBack reads label and state together). */
@Composable
internal fun CheckRow(text: String, checked: Boolean, enabled: Boolean = true, spoken: String = text, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth()
            .toggleable(value = checked, enabled = enabled, role = Role.Checkbox, onValueChange = onChange)
            .heightIn(min = 48.dp).padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Checkbox(checked = checked, onCheckedChange = null, enabled = enabled)
        Text(text, Modifier.padding(start = 8.dp).semantics { contentDescription = spoken })
    }
}

/** Shows or hides the concealed value [name]. */
@Composable
internal fun ShowAction(name: String, shown: Boolean, toggle: () -> Unit) =
    if (shown) IconAction(Icons.hide, "$name verbergen", act = toggle) else IconAction(Icons.show, "$name anzeigen", act = toggle)

/** A button that opens a menu of choices; [label] names what is chosen, [current] the choice. */
@Composable
internal fun <T> Choice(label: String, current: String, options: List<Pair<T, String>>, pick: (T) -> Unit) =
    Menu("$label: $current", "$label: $current, ändern", options, pick)

@Composable
private fun <T> Menu(name: String, description: String, options: List<Pair<T, String>>, pick: (T) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Column {
        SideButton(onClick = { open = true }, Modifier.semantics { contentDescription = description }) {
            Text(name, Modifier.weight(1f, fill = false))
            Icon(Icons.down, null, Modifier.padding(start = 6.dp).size(18.dp))
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            for ((value, text) in options) {
                DropdownMenuItem(text = { Text(text) }, onClick = {
                    open = false
                    pick(value)
                })
            }
        }
    }
}

// The editor.

@Composable
fun EditorScreen(e: EditorState, state: UiState, vm: AppViewModel) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        TextButton(onClick = vm::back) { Text("Abbrechen") }
        Button(onClick = vm::saveEditor, enabled = !state.busy) { Text("Speichern") }
    }
    Heading(if (e.itemId == null) "Neuer Eintrag" else "„${e.title}“ bearbeiten")
    var shown by remember { mutableStateOf(setOf<Int>()) }
    val s = e.schema
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Small("Alles wird auf diesem Gerät verschlüsselt, bevor es gespeichert wird.") }
        e.problem?.let { item { Problem(it) } }
        if (e.lost) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(Texts.editorLost(e))
                    Button(onClick = vm::saveToPersonal, enabled = !state.busy) {
                        Text("Als neuen Eintrag im persönlichen Tresor speichern")
                    }
                }
            }
        }
        if (e.itemId == null) {
            item {
                Choice("Typ", Texts.type(e.type), Schemas.types.keys.map { it to Texts.type(it) }) { t ->
                    vm.edit { it.withType(t) }
                }
            }
            // A chosen vault that became read-only stays in the list: the input never goes silently into another one.
            val writable = state.overview?.vaults.orEmpty().filter { it.writable || it.id == e.vaultId }
            if (writable.size > 1) {
                item {
                    Choice("Tresor", writable.firstOrNull { it.id == e.vaultId }?.name ?: "",
                        writable.map { it.id to it.name }) { v -> vm.edit { it.copy(vaultId = v) } }
                }
            }
        }
        item {
            OutlinedTextField(e.title, { t -> vm.edit { it.copy(title = t) } }, label = { Text("Titel") },
                singleLine = true, modifier = Modifier.fillMaxWidth())
        }
        if (e.itemId == null && e.type == "ssh-key") {
            items(Texts.SSH_MODES) { o ->
                OptionRow(o, o.value == if (e.newKey == null) "paste" else "generate") { mode ->
                    vm.edit { it.copy(newKey = if (mode == "generate") NewSshKey() else null, lost = false) }
                }
            }
        }
        if (e.newKey != null) {
            item {
                Choice("Schlüsseltyp", Texts.SSH_KINDS.first { it.first == e.newKey.kind }.second, Texts.SSH_KINDS) { k ->
                    vm.edit { it.copy(newKey = it.newKey?.copy(kind = k)) }
                }
            }
            item {
                OutlinedTextField(e.newKey.comment, { c -> vm.edit { it.copy(newKey = it.newKey?.copy(comment = c)) } },
                    label = { Text("Kommentar (freiwillig)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            }
            return@LazyColumn // the core makes everything else
        }
        if (s.urls) {
            item {
                OutlinedTextField(e.urls, { u -> vm.edit { it.copy(urls = u) } },
                    label = { Text("Webseiten (eine pro Zeile)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth())
            }
        }
        items(e.fields, key = { it.key }) { f -> EditFieldRow(f, f.key in shown, state.busy, vm) { key ->
            shown = if (key in shown) shown - key else shown + key
        } }
        if (s.kinds.isNotEmpty()) {
            item {
                Choice("Feld hinzufügen", "Feldart wählen", s.kinds.map { it to Texts.kind(it) }) { k ->
                    vm.edit { it.addField(k) }
                }
            }
        }
        if (s.totp != ItemSchema.Totp.NONE) {
            item {
                OutlinedTextField(e.totp, { t -> vm.edit { it.copy(totp = t) } },
                    label = { Text("Einmalcode-Schlüssel (Base32)") },
                    placeholder = if (e.totpStored) ({ Text("Unverändert – zum Ändern neu eingeben") }) else null,
                    singleLine = true, visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth())
            }
            if (e.totpStored && s.totp == ItemSchema.Totp.OPTIONAL) {
                item {
                    CheckRow("Einmalcode entfernen", e.removeTotp) { r -> vm.edit { it.copy(removeTotp = r) } }
                }
            }
        }
        if (e.type == "login") {
            item { SubHeading("Anmeldewege") }
            item { Small(Texts.SIGN_IN_HINT) }
            itemsIndexed(e.signIn) { i, way ->
                // A new place of another row can be chosen here.
                val others = e.signIn.filterIndexed { j, w -> j != i && w.where.isNotEmpty() }.map { it.where }
                WayRow(i, way, (state.overview?.places.orEmpty() + others).distinct(), vm)
            }
            item { SideButton(onClick = { vm.edit { it.addWay() } }) { Text("Anmeldeweg hinzufügen") } }
        }
        item {
            OutlinedTextField(e.notes, { n -> vm.edit { it.copy(notes = n) } }, label = { Text("Notizen") },
                minLines = 2, modifier = Modifier.fillMaxWidth())
        }
        item {
            OutlinedTextField(e.tags, { t -> vm.edit { it.copy(tags = t) } },
                label = { Text("Tags (durch Komma getrennt)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            val unused = e.unusedTags(state.overview?.tags.orEmpty().map { it.name })
            if (unused.isNotEmpty()) {
                Menu("Vorhandene Tags", "Vorhandenen Tag hinzufügen", unused.map { it to it }) { t -> vm.edit { it.addTag(t) } }
            }
        }
    }
}

/** A way to sign in: what it is and where it is, one of [places] or a new one. */
@Composable
private fun WayRow(i: Int, way: SignInWay, places: List<String>, vm: AppViewModel) {
    val n = i + 1
    val setPlace = { w: String -> vm.edit { it.setWay(i, way.copy(where = w)) } }
    Column(Modifier.fillMaxWidth()) {
        Choice("Anmeldeweg $n", Texts.signIn(way.kind), Texts.SIGN_IN) { k -> vm.edit { it.setWay(i, way.copy(kind = k)) } }
        OutlinedTextField(way.where, setPlace,
            label = { Text("Wo liegt Anmeldeweg $n?") }, placeholder = { Text("Zum Beispiel YubiKey A") }, singleLine = true,
            modifier = Modifier.fillMaxWidth())
        Row {
            if (places.isNotEmpty()) {
                Menu("Vorhandene Orte", "Vorhandenen Ort für Anmeldeweg $n wählen", places.map { it to it }, setPlace)
            }
            TextButton(onClick = { vm.edit { it.removeWay(i) } },
                modifier = Modifier.semantics { contentDescription = "Anmeldeweg $n entfernen" }) { Text("Entfernen") }
        }
    }
}

@Composable
private fun EditFieldRow(f: EditField, shown: Boolean, busy: Boolean, vm: AppViewModel, toggle: (Int) -> Unit) {
    val name = f.label.ifEmpty { Texts.kind(f.kind) }
    Column(Modifier.fillMaxWidth()) {
        if (f.kind in CUSTOM_LABEL) {
            OutlinedTextField(f.label, { l -> vm.edit { it.setLabel(f.key, l) } },
                label = { Text("Bezeichnung (${Texts.kind(f.kind)})") }, singleLine = true,
                modifier = Modifier.fillMaxWidth())
        }
        OutlinedTextField(
            f.value, { v -> vm.edit { it.setField(f.key, v) } }, label = { Text(name) },
            placeholder = if (f.existing && f.concealed) ({ Text("Unverändert – zum Ändern neu eingeben") }) else null,
            singleLine = !Schemas.multiline(f.kind),
            visualTransformation = if (f.concealed && !shown) PasswordVisualTransformation() else VisualTransformation.None,
            keyboardOptions = KeyboardOptions(keyboardType = if (f.concealed) KeyboardType.Password else KeyboardType.Text),
            trailingIcon = if (f.concealed) ({ ShowAction(name, shown) { toggle(f.key) } }) else null,
            modifier = Modifier.fillMaxWidth(),
        )
        Row {
            if (f.kind == "password" || f.kind == "passphrase") {
                TextButton(onClick = { vm.generate(f.key) }, enabled = !busy,
                    modifier = Modifier.semantics { contentDescription = "$name generieren" }) { Text("Generieren") }
            }
            TextButton(onClick = { vm.edit { it.removeField(f.key) } },
                modifier = Modifier.semantics { contentDescription = "$name entfernen" }) { Text("Entfernen") }
        }
    }
}

/** Field kinds with a label of the user's choice. */
private val CUSTOM_LABEL = setOf("text", "hidden", "email", "phone", "date")

// History.

@Composable
fun HistoryScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading("Verlauf")
    val h = state.history ?: return
    val current = h.versions.firstOrNull { it.current }?.rev
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Small("Die Versionen werden auf diesem Gerät geprüft und verglichen. Geheime Werte bleiben verborgen, " +
                "bis du sie zeigst.")
        }
        if (h.withheld) {
            item {
                Text("Der Server hat ältere Versionen zurückgehalten. Angezeigt werden nur die Versionen, die " +
                    "geprüft werden konnten.")
            }
        }
        items(h.versions, key = { it.rev }) { v ->
            HolderRow("Version ${v.rev}" + if (v.current) " (aktuell)" else "") {
                Small("${Texts.versionChange(v.change)} von ${v.by}" +
                    if (v.changedPaths.isEmpty()) "" else ": " + v.changedPaths.joinToString(", ") { Texts.diffPath(it) })
                if (!v.current) {
                    Row {
                        TextButton(onClick = { vm.compare(v.rev) }, enabled = !state.busy,
                            modifier = Modifier.semantics {
                                contentDescription = "Version ${v.rev} mit der aktuellen Version vergleichen"
                            }) { Text("Vergleichen") }
                        TextButton(onClick = { vm.askRestoreVersion(v.rev) }, enabled = !state.busy,
                            modifier = Modifier.semantics { contentDescription = "Version ${v.rev} wiederherstellen" },
                        ) { Text("Wiederherstellen") }
                    }
                }
            }
        }
        val diff = state.diff
        if (diff != null) {
            item { SubHeading("Von Version ${state.diffFrom} zur aktuellen Version $current") }
            if (diff.isEmpty()) item { Text("Keine Unterschiede.") }
            items(diff, key = { "diff-" + it.id }) { d -> DiffRow(d, state.diffRevealed[d.id], vm) }
        }
    }
}

@Composable
private fun DiffRow(d: DiffEntry, revealed: Pair<String, String>?, vm: AppViewModel) {
    val name = Texts.diffName(d)
    HolderRow(name) {
        if (!d.secret) {
            if (d.old.isNotEmpty()) Text("vorher: ${d.old}")
            if (d.new.isNotEmpty()) Text("nachher: ${d.new}")
            return@HolderRow
        }
        if (revealed != null) {
            if (revealed.first.isNotEmpty()) Text("vorher: ${revealed.first}", fontFamily = FontFamily.Monospace)
            if (revealed.second.isNotEmpty()) Text("nachher: ${revealed.second}", fontFamily = FontFamily.Monospace)
        } else {
            Small("geändert (geheim)")
        }
        if (d.path !in Texts.OPAQUE_PATHS) {
            val action = if (revealed == null) "Anzeigen" else "Verbergen"
            TextButton(onClick = { vm.toggleDiffValue(d.id) },
                modifier = Modifier.semantics { contentDescription = "$name: Werte ${action.lowercase()}" }) {
                Text(action)
            }
        }
    }
}

// Trash.

@Composable
fun TrashScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading("Papierkorb")
    Small("Einträge im Papierkorb werden 30 Tage nach dem Löschen endgültig gelöscht.")
    if (state.trash.isEmpty()) {
        Text("Der Papierkorb ist leer.")
        return
    }
    LazyColumn(Modifier.fillMaxSize()) {
        items(state.trash, key = { it.id }) { t ->
            val title = t.title.ifEmpty { "(ohne Titel)" }
            HolderRow(title) {
                val purge = if (t.purgeAt.isEmpty()) "" else " · endgültig gelöscht am ${Texts.time(t.purgeAt)}"
                Small("gelöscht am ${Texts.time(t.trashedAt)}$purge")
                if (!t.writable) {
                    Small("nur lesen")
                } else {
                    Row {
                        if (t.type != "agent") { // set up again instead (spec/23 AG-5)
                            TextButton(onClick = { vm.restoreItem(t.id) }, enabled = !state.busy,
                                modifier = Modifier.semantics { contentDescription = "„$title“ wiederherstellen" },
                            ) { Text("Wiederherstellen") }
                        }
                        TextButton(onClick = { vm.askPurge(t.id) }, enabled = !state.busy,
                            modifier = Modifier.semantics { contentDescription = "„$title“ endgültig löschen" },
                        ) { Text("Endgültig löschen") }
                    }
                }
            }
        }
    }
}

// The notification area (OI-203).

@Composable
fun AlertsScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading("Meldungen")
    Small("Warnungen bleiben stehen, bis ihre Ursache behoben ist. Änderungen und Ereignisse verschwinden erst, " +
        "wenn du sie zur Kenntnis nimmst.")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (state.alerts.isEmpty()) item { Text("Keine Meldungen.") }
        items(state.alerts, key = { it.id }) { a -> AlertCard(a, state.busy, vm) }
        item {
            TextButton(onClick = vm::openTransparency, enabled = !state.busy) { Text("Transparenzprotokoll") }
        }
    }
}

@Composable
private fun AlertCard(a: Alert, busy: Boolean, vm: AppViewModel) {
    val title = Texts.alertTitle(a)
    val alarm = a.severity == "alarm"
    Panel(color = if (alarm) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.surfaceContainerLowest) {
        Small(Texts.severity(a.severity) + (if (a.at.isEmpty()) "" else " · " + Texts.time(a.at)) +
            if (a.kind == "access-request") ", laut Server" else "")
        Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.semantics { heading() })
        for (line in Texts.alertBody(a) { AppViewModel.messageOf(it) }) Text(line)
        if (a.request != null) return@Panel RequestButtons(a, title, busy, vm)
        when (a.decision) {
            "acknowledge" -> Button(onClick = { vm.acknowledge(a.id) }, enabled = !busy,
                modifier = Modifier.semantics { contentDescription = "„$title“ zur Kenntnis nehmen" },
            ) { Text("Zur Kenntnis genommen") }
            "accept" -> Button(onClick = { vm.review(a.id) }, enabled = !busy,
                modifier = Modifier.semantics { contentDescription = "„$title“ prüfen und bestätigen" },
            ) { Text("Prüfen und bestätigen …") }
            "end", "veto" -> Button(onClick = { vm.askDecide(a.id) }, enabled = !busy,
                modifier = Modifier.semantics { contentDescription = "$title: ${Texts.decide(a)}" },
            ) { Text(Texts.decide(a)) }
            "complete" -> Button(onClick = { vm.complete(a.id) }, enabled = !busy,
                modifier = Modifier.semantics { contentDescription = "$title: Schlüssel erneuern …" },
            ) { Text("Schlüssel erneuern …") }
            else -> {
                val (label, act) = when (a.kind) {
                    "vault-waits" -> "Freigeben …" to { vm.openRelease(a) }
                    "account-fork", "log-fork" -> ForkTexts.COMPARE to { vm.openFork(a) }
                    "server-behind" -> "${ForkTexts.UPLOAD_LOST} …" to { vm.askReupload(a) }
                    else -> return@Panel Small("Verschwindet, sobald die Ursache behoben ist.")
                }
                Button(onClick = { act() }, enabled = !busy, modifier = Modifier.semantics { contentDescription = "$title: $label" }) {
                    Text(label)
                }
            }
        }
    }
}

/**
 * The acceptance of a transparency alarm or of conflicts (spec/20 TL-7): the evidence first, then an explicit check
 * box; "Alarm bestätigen" stays disabled until both. A new scan that finds a contradiction again keeps the alarm.
 */
@Composable
fun AcceptAlarmScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading("Transparenz-Alarm bestätigen?")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Text("Bestätige erst, wenn du die Ursache kennst: ein Server, der aus einer Sicherung zurückgespielt " +
                "wurde, eine Abspaltung, die du aufgelöst hast, oder Sicherheitsnummern, die du neu verglichen hast. " +
                "Das Gerät verwirft dann seine Sicht und prüft den Baum von vorn. Findet es wieder einen " +
                "Widerspruch, bleibt der Alarm.")
        }
        item { SubHeading("Befund") }
        val t = state.transparency
        if (t == null) {
            item { Text("Befund wird geladen …") }
        } else {
            items(Texts.evidence(t)) { Text(it) }
        }
        if (state.acceptAgain) item { Problem("Die neue Prüfung fand wieder einen Widerspruch. Der Alarm bleibt.") }
        item {
            CheckRow("Ich kenne die Ursache und habe sie geprüft.", state.acceptChecked, enabled = t != null,
                onChange = vm::setAcceptChecked)
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SideButton(onClick = vm::back) { Text("Abbrechen") }
                Button(onClick = vm::accept, enabled = state.acceptChecked && t != null && !state.busy) {
                    Text("Alarm bestätigen")
                }
            }
        }
    }
}

// The transparency status and the witnesses (OI-203, spec/20 §5).

@Composable
fun TransparencyScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading("Transparenzprotokoll")
    val t = state.transparency ?: return
    var keys by remember(t) { mutableStateOf(t.witnesses.flatMap { it.keys }.joinToString("\n")) }
    var threshold by remember(t) { mutableStateOf(t.threshold.toString()) }
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Small("Der Server protokolliert jeden Konto-Eintrag in einem öffentlichen Baum. Dieses Gerät prüft, " +
                "dass alle dasselbe Log sehen.")
        }
        if (!t.on) {
            item {
                Text("Dieses Gerät liest seine eigene Kopie: Der Baum wird erst wieder geprüft, wenn der Server " +
                    "erreichbar ist.")
            }
        }
        item { Text("Baumgröße ${t.size}") }
        item {
            Text(if (t.witnesses.isEmpty()) {
                "Keine Zeugen eingerichtet: verglichen wird nur mit dem Baum des Servers."
            } else {
                "Bezeugt bis ${t.witnessed}, ${t.threshold} von ${t.witnesses.size} Zeugen nötig"
            })
        }
        items(Texts.evidence(t)) { Text(it) }
        if (t.problem.isNotEmpty()) {
            item { Text("Letzte Prüfung fehlgeschlagen: " + AppViewModel.messageOf(t.problem)) }
        }
        if (t.on && t.problem == ErrorCode.TREE_GENERATION.code) item { GenerationForm(t.generation, state.busy, vm) }
        if (t.pqLow) item { Text("Es werden weniger Post-Quanten-Zeugen verlangt als empfohlen.") }
        if (t.witnesses.isNotEmpty()) item { SubHeading("Zeugen") }
        items(t.witnesses, key = { it.name }) { w ->
            val status = when {
                w.at.isEmpty() -> "noch keine Gegenzeichnung"
                w.stale -> "veraltet, zuletzt ${Texts.time(w.at)}"
                else -> Texts.time(w.at)
            }
            val kind = if (w.postQuantum) "post-quantum" else "nur klassisch"
            val bad = if (w.invalid) " · Gegenzeichnung ungültig" else ""
            Small("${w.name} ($kind) bezeugt bis ${w.size} · $status$bad")
        }
        item { SubHeading("Zeugen festlegen") }
        item {
            OutlinedTextField(keys, { keys = it },
                label = { Text("Prüfschlüssel der Zeugen (einer pro Zeile, höchstens 8 Zeugen)") },
                minLines = 2, modifier = Modifier.fillMaxWidth(), enabled = t.on)
        }
        item {
            OutlinedTextField(threshold, { threshold = it }, label = { Text("Nötige Gegenzeichnungen") },
                singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(), enabled = t.on)
        }
        item {
            Button(onClick = { vm.saveWitnesses(keys, threshold) }, enabled = t.on && !state.busy) {
                Text("Zeugen speichern")
            }
        }
    }
}

/** The new generation of the tree, which the user knows from the operator on another channel (spec/20 CL-1). */
@Composable
private fun GenerationForm(current: Long, busy: Boolean, vm: AppViewModel) {
    var generation by remember { mutableStateOf("") }
    Column {
        OutlinedTextField(generation, { generation = it },
            label = { Text("Angekündigte Generation (jetzt $current)") }, singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
        Button(onClick = { vm.confirmGeneration(generation) }, enabled = !busy) { Text("Generation bestätigen") }
    }
}

// Security report (spec/10).

@Composable
fun ReportScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading("Sicherheitsbericht")
    val r = state.report ?: return
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        item {
            Panel {
                Text("${r.reused} mehrfach verwendet · ${r.weak} schwache Passwörter · ${r.old} alte Passwörter")
                Text("${r.totpCapable} Seiten können 2FA · ${r.passkeyCapable} Seiten können Passkeys")
                Text("${r.oneWay} mit nur einem Anmeldeweg · ${r.weakWay} mit SMS oder E-Mail")
                Small("Leak-Prüfung: in der Android-App nicht verfügbar.")
            }
        }
        item { SubHeading("Zu erledigen") }
        if (r.findings.isEmpty()) {
            item { Text("Keine mehrfach verwendeten, schwachen oder alten Passwörter.") }
        }
        items(r.findings) { f ->
            LoginRow(f.itemId, f.title, Texts.finding(f), vm)
        }
        if (r.places.isNotEmpty()) item { SubHeading("Wo deine Anmeldewege liegen") }
        for (p in r.places) {
            item {
                Text(p.name, style = MaterialTheme.typography.titleMedium)
                Small(Texts.place(p))
            }
            items(p.logins) { l -> LoginRow(l.itemId, l.title, Texts.placed(l), vm) }
        }
    }
}

/** A login with what is to say about it; a tap opens it. */
@Composable
private fun LoginRow(itemId: String, name: String, text: String, vm: AppViewModel) {
    val title = name.ifEmpty { "(ohne Titel)" }
    Row(Modifier.fillMaxWidth().clickable(onClickLabel = "„$title“ öffnen") { vm.open(itemId) }.padding(vertical = 8.dp),
        Arrangement.spacedBy(13.dp), Alignment.CenterVertically,
    ) {
        Initial(name)
        Column {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Small(text)
        }
    }
}

// Settings (device-local, sealed under K_state).

@Composable
fun SettingsScreen(state: UiState, vm: AppViewModel, enablePush: () -> Unit, platform: PlatformActions) {
    TopBar(vm)
    Heading("Einstellungen")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        state.settings?.let { item { Panel { DeviceSettings(it, state.busy, vm) } } }
        item { Panel { PushSettings(state, vm, enablePush) } }
        item {
            Panel {
                SubHeading(Texts.BACKUP)
                Text(Texts.BACKUP_HINT)
                SideButton(onClick = platform.saveBackup, enabled = !state.busy) { Text("Sicherung speichern …") }
            }
        }
    }
}

/** Nothing is registered: also while the app that is to deliver still has to be chosen. */
internal fun pushIsOff(s: PushStatus): Boolean = s in setOf(PushStatus.OFF, PushStatus.NO_DISTRIBUTOR, PushStatus.CHOOSE)

/** The notifications of this device (spec/17): on or off, how they stand, and the app that delivers them. */
@Composable
private fun PushSettings(state: UiState, vm: AppViewModel, enable: () -> Unit) {
    val off = pushIsOff(state.push)
    Row(
        Modifier.fillMaxWidth().toggleable(!off, enabled = !state.busy, role = Role.Switch) { if (it) enable() else vm.setPush(false) }
            .heightIn(min = 48.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            SubHeading("Benachrichtigungen")
            Small(pushText(state.push) + (state.pushApp?.let { " · über " + appName(it) } ?: ""))
        }
        Switch(!off, onCheckedChange = null, enabled = !state.busy)
    }
    if (state.push == PushStatus.UNREGISTERED || state.push == PushStatus.VAPID_REQUIRED) {
        TextButton(onClick = vm::reselectPush, enabled = !state.busy) { Text("UnifiedPush-App neu wählen") }
    }
    if (state.push != PushStatus.CHOOSE) return
    Text("Welche UnifiedPush-App soll die Benachrichtigungen zustellen? Sie erfährt, wann dieses Gerät eine " +
        "bekommt, und kann sie zurückhalten.")
    for (app in state.pushChoices) {
        SideButton(onClick = { vm.setPush(true, app.pkg) }, enabled = !state.busy) { Text(appName(app)) }
    }
    TextButton(onClick = vm::cancelPushChoice, enabled = !state.busy) { Text("Abbrechen") }
}

/** The code of a new backup (spec/05 EX-3). It cannot be copied, and only the user who has it goes on. */
@Composable
fun BackupDialog(b: Backup, close: () -> Unit) {
    var noted by remember(b) { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (noted) close() },
        title = { Text("Sicherung gespeichert") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(Texts.BACKUP_BODY)
                Text(b.code, style = MaterialTheme.typography.titleMedium, fontFamily = FontFamily.Monospace)
                if (b.left.isNotEmpty()) Problem(Texts.backupLeft(b.left))
                CheckRow("Ich habe den Code aufgeschrieben", noted) { noted = it }
            }
        },
        confirmButton = { TextButton(onClick = close, enabled = noted) { Text("Fertig") } },
    )
}

@Composable
private fun DeviceSettings(s: Settings, busy: Boolean, vm: AppViewModel) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        var idle by remember(s) { mutableStateOf(s.idleLockMinutes.toString()) }
        var clip by remember(s) { mutableStateOf(s.clipboardSeconds.toString()) }
        val idleN = idle.trim().toIntOrNull()?.takeIf { it in AppViewModel.IDLE_MINUTES }
        val clipN = clip.trim().toIntOrNull()?.takeIf { it in AppViewModel.CLIPBOARD_SECONDS }
        Small("Diese Einstellungen gelten nur für dieses Gerät.")
        OutlinedTextField(idle, { idle = it }, label = { Text("Sperren nach Leerlauf (Minuten, 1 bis 60)") },
            singleLine = true, isError = idleN == null,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
        OutlinedTextField(clip, { clip = it }, label = { Text("Zwischenablage leeren (Sekunden, 10 bis 120)") },
            singleLine = true, isError = clipN == null,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
        Small("Die App sperrt außerdem, sobald der Bildschirm ausgeht.")
        Button(onClick = { vm.saveSettings(idleN ?: return@Button, clipN ?: return@Button) },
            enabled = idleN != null && clipN != null && !busy) { Text("Speichern") }
    }
}
