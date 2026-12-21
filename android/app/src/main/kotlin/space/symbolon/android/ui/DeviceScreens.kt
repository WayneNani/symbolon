package space.symbolon.android.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.AttachmentInfo
import space.symbolon.android.core.ItemDetail
import space.symbolon.android.qr.QrCodes

/*
 * The screens of attachments, share links, adding a device (with the QR code) and the IdP login (OI-89, OI-250).
 */

/** What the screens need from the activity: documents, the camera and the browser. Defaults do nothing (tests). */
class PlatformActions(
    val pickAttachment: () -> Unit = {},
    val saveAttachment: (AttachmentInfo) -> Unit = {},
    val scan: () -> Unit = {},
    val browse: (String) -> Boolean = { false },
    val scanner: @Composable (found: (String) -> Unit, failed: () -> Unit) -> Unit = { _, _ -> },
)

/** A QR code drawn dark on light (also in a dark theme: scanners need the contrast). */
@Composable
fun QrImage(text: String, description: String) {
    val m = remember(text) { QrCodes.encode(text) }
    Canvas(Modifier.size(240.dp).background(Color.White).semantics { contentDescription = description }) {
        val cell = size.minDimension / m.size
        for (y in 0 until m.size) {
            for (x in 0 until m.size) {
                if (m.get(x, y)) drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell, cell))
            }
        }
    }
}

/** The size of an attachment for people. */
fun sizeText(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> "${bytes / 1024} KiB"
    else -> "${bytes / (1024 * 1024)} MiB"
}

/** The attachments of an item: save each, remove and add in writable vaults (TOTP items take none). */
@Composable
fun AttachmentRows(item: ItemDetail, writable: Boolean, busy: Boolean, vm: AppViewModel, platform: PlatformActions) {
    if (item.attachments.isEmpty() && (!writable || item.type == "totp")) return
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        SubHeading("Anhänge")
        for (a in item.attachments) {
            Row(Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f)) {
                    Text(a.name)
                    Small("${a.mediaType} · ${sizeText(a.size)}")
                }
                TextButton(
                    onClick = { platform.saveAttachment(a) }, enabled = !busy,
                    modifier = Modifier.semantics { contentDescription = "„${a.name}“ speichern" },
                ) { Text("Speichern") }
                if (writable) {
                    TextButton(
                        onClick = { vm.askRemoveAttachment(a.id) }, enabled = !busy,
                        modifier = Modifier.semantics { contentDescription = "„${a.name}“ entfernen" },
                    ) { Text("Entfernen") }
                }
            }
        }
        if (writable && item.type != "totp") {
            OutlinedButton(onClick = platform.pickAttachment, enabled = !busy) { Text("Anhang hinzufügen") }
        }
    }
}

private val shareHours = listOf(1 to "1 Stunde", 24 to "1 Tag", 168 to "7 Tage", 720 to "30 Tage")
private val shareViews = listOf(1, 2, 5, 10)

@Composable
fun ShareScreen(state: UiState, vm: AppViewModel) {
    val item = state.item ?: return
    val sh = state.share ?: return
    var password by remember { mutableStateOf("") }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        TextButton(onClick = vm::back) { Text("Abbrechen") }
        Button(onClick = { vm.createShareLink(password) }, enabled = !state.busy) { Text("Link erstellen") }
    }
    Heading("„${item.title.ifEmpty { "(ohne Titel)" }}“ per Link teilen")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        item {
            Small("Der Link enthält den Schlüssel der Kopie. Er wird in die Zwischenablage kopiert und nirgends " +
                "gespeichert. Einmalcodes und Passkeys werden nie geteilt.")
        }
        if (item.urls.isNotEmpty()) {
            item { CheckRow("Webseiten", sh.urls) { c -> vm.editShare { it.copy(urls = c) } } }
        }
        items(item.fields, key = { it.id }) { f ->
            CheckRow(f.label.ifEmpty { Texts.kind(f.kind) }, f.id in sh.fields) { c ->
                vm.editShare { it.copy(fields = if (c) it.fields + f.id else it.fields - f.id) }
            }
        }
        if (item.notes.isNotEmpty()) {
            item { CheckRow("Notizen", sh.notes) { c -> vm.editShare { it.copy(notes = c) } } }
        }
        if (item.fields.any { it.kind == "ssh-private-key" && it.id in sh.fields }) {
            item {
                CheckRow("Den privaten Schlüssel teilen (wer den Link öffnet, kann sich damit anmelden)",
                    sh.allowKey) { c -> vm.editShare { it.copy(allowKey = c) } }
            }
        }
        item {
            Choice("Gültig", shareHours.firstOrNull { it.first == sh.hours }?.second ?: "${sh.hours} h",
                shareHours.map { it.first.toString() to it.second }) { h -> vm.editShare { it.copy(hours = h.toInt()) } }
        }
        item {
            Choice("Aufrufe", sh.views.toString(), shareViews.map { it.toString() to it.toString() }) { v ->
                vm.editShare { it.copy(views = v.toInt()) }
            }
        }
        item {
            OutlinedTextField(password, { password = it }, label = { Text("Passwort (optional)") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
        }
    }
}

@Composable
fun LinksScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading("Geteilte Links")
    if (state.links.isEmpty()) Text("Keine Links.")
    LazyColumn(Modifier.fillMaxSize()) {
        items(state.links, key = { it.id }) { l ->
            Row(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
                Column(Modifier.weight(1f)) {
                    Text("Erstellt ${l.createdAt}")
                    Small("${Texts.linkState(l.state)} · ${l.views} von ${l.maxViews} Aufrufen · gültig bis ${l.expiresAt}" +
                        if (l.lastViewAt.isNotEmpty()) " · zuletzt ${l.lastViewAt}" else "")
                }
                if (l.state == "active") {
                    TextButton(
                        onClick = { vm.askRevokeLink(l.id) }, enabled = !state.busy,
                        modifier = Modifier.semantics { contentDescription = "Link vom ${l.createdAt} widerrufen" },
                    ) { Text("Widerrufen") }
                }
            }
            HorizontalDivider()
        }
    }
}

@Composable
fun AddDeviceScreen(state: UiState, vm: AppViewModel, platform: PlatformActions) {
    TopBar(vm)
    Heading("Gerät hinzufügen")
    val r = state.pairRequest
    if (r != null) {
        Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.medium) {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Gerät „${r.name}“ zu deinem Konto hinzufügen?")
                Small("Schlüsselspeicher: ${if (r.storage == "hardware") "Hardware" else "Software"}. Bestätige nur, " +
                    "wenn du gerade selbst ein Gerät mit diesem Namen einrichtest. Es bekommt Zugriff auf alle deine " +
                    "Tresore.")
                Row {
                    Button(onClick = vm::approvePairing, enabled = !state.busy) { Text("Hinzufügen") }
                    TextButton(onClick = vm::declinePairing, enabled = !state.busy) { Text("Ablehnen") }
                }
            }
        }
        return
    }
    Text("Starte jetzt die Kopplung auf dem neuen Gerät (innerhalb von 10 Minuten; so lange nimmt der Server sie " +
        "für dein Konto an). Gib dann den Code ein, den das neue Gerät zeigt, oder scanne seinen QR-Code. Nur Codes " +
        "von deinem eigenen Gerät: Wer den Code kennt und den Server kontrolliert, kann ein Gerät hinzufügen.")
    var code by remember { mutableStateOf("") }
    OutlinedTextField(code, { code = it }, label = { Text("Kopplungscode") }, singleLine = true,
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters),
        modifier = Modifier.fillMaxWidth())
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(onClick = { vm.receivePairing(code) }, enabled = !state.busy && code.isNotBlank()) { Text("Weiter") }
        OutlinedButton(onClick = platform.scan, enabled = !state.busy) { Text("QR-Code scannen") }
    }
}

@Composable
fun ScanScreen(vm: AppViewModel, platform: PlatformActions) {
    TopBar(vm)
    Heading("QR-Code scannen")
    Text("Halte die Kamera auf den QR-Code, den das neue Gerät zeigt.")
    platform.scanner(vm::scanned, vm::scanFailed)
}

@Composable
fun IdpScreen(state: UiState, vm: AppViewModel, platform: PlatformActions) {
    TopBar(vm)
    Heading("Anmeldung bei Organisationen")
    Small("Die Anmeldung öffnet den IdP der Organisation im Browser; danach kehrt Symbolon zurück. Ohne gültige " +
        "Anmeldung bleiben die Tresore der Organisation gesperrt.")
    if (state.idpOrgs.isEmpty()) Text("Keine Organisation verlangt eine Anmeldung.")
    LazyColumn(Modifier.fillMaxSize()) {
        items(state.idpOrgs, key = { it.orgId }) { o ->
            Row(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
                Column(Modifier.weight(1f)) {
                    Text(o.name)
                    Small(o.issuer)
                    Small(when {
                        o.valid -> "Angemeldet bis ${o.validUntil}"
                        o.validUntil.isNotEmpty() -> "Anmeldung abgelaufen (${o.validUntil})"
                        else -> "Nicht angemeldet"
                    })
                }
                TextButton(
                    onClick = { vm.startIdp(o.orgId, platform.browse) }, enabled = !state.busy,
                    modifier = Modifier.semantics { contentDescription = "Für ${o.name} anmelden" },
                ) { Text("Anmelden") }
            }
            HorizontalDivider()
        }
        item { TextButton(onClick = vm::cancelIdp, enabled = !state.busy) { Text("Wartende Anmeldung abbrechen") } }
    }
}
