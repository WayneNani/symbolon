package space.symbolon.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import space.symbolon.android.core.BrokenChain
import space.symbolon.android.core.FieldView
import space.symbolon.android.core.ItemDetail
import space.symbolon.android.core.ItemSummary
import space.symbolon.android.push.DistributorApp
import space.symbolon.android.push.PushStatus

/**
 * The screens (German like the desktop UI). Accessibility: headings, a live region for messages, text buttons, and
 * buttons that repeat on a screen ("Kopieren", "Öffnen") say what they act on. The content keeps clear of the
 * system bars, the display cutout and the keyboard (edge-to-edge is enforced from targetSdk 35).
 */
@Composable
fun SymbolonScreens(
    vm: AppViewModel,
    deviceName: String,
    enablePush: () -> Unit = { vm.setPush(true) },
    platform: PlatformActions = PlatformActions(),
) {
    val state by vm.state.collectAsState()
    val screen = state.screen
    // The system back gesture goes up one level in the setup and the unlocked app; on the vault list it leaves the app.
    BackHandler(enabled = screen is SetupStep || (screen.unlocked && screen != Screen.Vault)) { vm.back() }
    MaterialTheme {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                // The alarm banner stands on every screen while an alarm stands (spec/20 TL-7, like the desktop app).
                if (screen.unlocked && state.overview?.alarm == true) AlarmBanner(screen, vm::openAlerts)
                state.message?.let { Message(it, vm::dismissMessage) }
                when (screen) {
                    Screen.Loading -> Text("Symbolon wird geladen …")
                    Screen.Setup -> SetupScreen(vm)
                    is SetupStep -> SetupSteps(screen, deviceName, state.busy, vm)
                    is Screen.Pairing -> PairingScreen(screen.code, screen.qr, vm::cancelPairing)
                    Screen.Locked -> LockedScreen(state, vm)
                    Screen.Vault -> VaultScreen(state, vm, enablePush)
                    Screen.Menu -> MenuScreen(state, vm)
                    is Screen.Item -> state.item?.let { ItemScreen(it, state, vm, platform) }
                    is Screen.Edit -> state.editor?.let { EditorScreen(it, state, vm) }
                    is Screen.History -> HistoryScreen(state, vm)
                    Screen.Trash -> TrashScreen(state, vm)
                    Screen.Alerts -> AlertsScreen(state, vm)
                    is Screen.AcceptAlarm -> AcceptAlarmScreen(state, vm)
                    Screen.Transparency -> TransparencyScreen(state, vm)
                    Screen.Report -> ReportScreen(state, vm)
                    Screen.Settings -> SettingsScreen(state, vm, platform)
                    is Screen.Share -> ShareScreen(state, vm)
                    Screen.Links -> LinksScreen(state, vm)
                    Screen.NewRequest -> NewRequestScreen(state, vm)
                    Screen.AddDevice -> AddDeviceScreen(state, vm, platform)
                    Screen.Scan -> ScanScreen(vm, platform)
                    Screen.IdP -> IdpScreen(state, vm, platform)
                    Screen.Agents -> AgentsScreen(state, vm)
                    Screen.AgentList -> AgentListScreen(state, vm)
                    Screen.Waiting -> WaitingScreen(state, vm)
                    is Screen.AcceptOwner -> AcceptOwnerScreen(screen.vaultId, state, vm)
                    Screen.ConfirmDevice -> ConfirmDeviceScreen(state, vm)
                    Screen.NewVault -> NewVaultScreen(state, vm)
                    is Screen.Access -> AccessScreen(state, vm)
                    is Screen.AddMember -> AddMemberScreen(state, vm)
                    Screen.Contacts -> ContactsScreen(state, vm)
                    is Screen.NewContact -> NewContactScreen(state, vm)
                    is Screen.Contact -> ContactScreen(screen.id, state, vm)
                    is OrgScreen -> OrgScreens(screen, state, vm)
                    is EmergencyScreen -> EmergencyScreens(screen, state, vm)
                    is AccountScreen -> AccountScreens(screen, state, vm)
                    is AlertScreen -> AlertScreens(screen, state, vm)
                }
            }
            state.removed?.let { RemovedDialog(it, vm::closeRemoved) }
            state.backup?.let { BackupDialog(it, vm::closeBackup) }
            state.confirm?.let { ConfirmDialog(it, vm::confirm, vm::dismissConfirm) }
            state.broken?.let { BrokenChainDialog(it, state.brokenArmed, vm::answerBroken) }
        }
    }
}

@Composable
internal fun Heading(text: String) {
    Text(text, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() })
}

/** "Zurück" and "Sperren" at the top of every screen below the vault list. */
@Composable
internal fun TopBar(vm: AppViewModel) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        TextButton(onClick = vm::back) { Text("Zurück") }
        TextButton(onClick = vm::lock) { Text("Sperren") }
    }
}

@Composable
private fun AlarmBanner(screen: Screen, open: () -> Unit) {
    Surface(color = MaterialTheme.colorScheme.errorContainer, shape = MaterialTheme.shapes.medium) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Text(
                "Sicherheitsalarm: Bitte prüfe jetzt die Meldungen.",
                color = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Assertive },
            )
            if (screen != Screen.Alerts && screen !is Screen.AcceptAlarm) {
                TextButton(onClick = open) { Text("Meldungen öffnen") }
            }
        }
    }
}

@Composable
private fun ConfirmDialog(c: Confirm, confirm: (String) -> Unit, dismiss: () -> Unit) {
    val (title, body, action) = when (c) {
        is Confirm.Purge -> Triple(
            "„${c.title}“ endgültig löschen?",
            "Der Eintrag und alle seine Versionen und Anhänge werden vom Server gelöscht. Das kann nicht " +
                "rückgängig gemacht werden.",
            "Endgültig löschen",
        )
        is Confirm.RestoreVersion -> Triple(
            "Version ${c.rev} wiederherstellen?",
            "Ihr Inhalt wird als neue Version gespeichert. Die heutige Version bleibt im Verlauf und lässt sich " +
                "ebenso zurückholen.",
            "Wiederherstellen",
        )
        is Confirm.RemoveAttachment -> Triple(
            "„${c.name}“ entfernen?",
            "Der Eintrag bekommt eine neue Version ohne den Anhang. Ältere Versionen im Verlauf behalten ihn.",
            "Entfernen",
        )
        is Confirm.RevokeLink -> Triple(
            "Link widerrufen?",
            "Der Server löscht die geteilte Kopie; der Link öffnet danach nichts mehr. Was schon angesehen wurde, " +
                "bleibt beim Empfänger.",
            "Widerrufen",
        )
        is Confirm.RevokeAgent -> Texts.revokeAgentQuestion(c.agent)
        is Confirm.Unshare -> SharingTexts.unshareQuestion(c)
        is OrgConfirm -> FamilyTexts.question(c)
        is EmergencyConfirm -> EmergencyTexts.question(c)
        is AccountConfirm -> AccountTexts.question(c)
        is RequestConfirm -> AccountTexts.question(c)
        is RefuseRequest -> AccessTexts.refuseQuestion(c)
        ReuploadLost -> Triple(ForkTexts.UPLOAD_TITLE, ForkTexts.UPLOAD_BODY, ForkTexts.UPLOAD)
        is Confirm.Decide -> Texts.decideQuestion(c.alert)
        Confirm.NewState -> Triple(
            "Mit dem Stand des Servers neu beginnen?",
            "Dieses Gerät übernimmt, was der Server jetzt zeigt; was es bisher selbst geprüft hat, ist verloren. Es kann " +
                "danach nur lesen, bis du es bestätigst.",
            "Neu beginnen",
        )
    }
    var checked by remember(c) { mutableStateOf(false) }
    var typed by remember(c) { mutableStateOf(c.input?.text.orEmpty()) }
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(body)
                c.check?.let { CheckRow(it, checked) { on -> checked = on } }
                c.input?.let {
                    OutlinedTextField(typed, { t -> typed = t }, label = { Text(it.label) }, singleLine = true,
                        modifier = Modifier.fillMaxWidth())
                }
            }
        },
        confirmButton = {
            val ready = (checked || c.check == null) && typed == (c.input?.expected ?: typed)
            TextButton(onClick = { confirm(typed) }, enabled = ready) { Text(action) }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text("Abbrechen") } },
    )
}

/** The question of a running operation (spec/04 HD-12): a touch beside it answers nothing, back is a no. */
@Composable
private fun BrokenChainDialog(q: BrokenChain, armed: Boolean, answer: (Boolean) -> Unit) {
    AlertDialog(
        onDismissRequest = { answer(false) },
        properties = DialogProperties(dismissOnClickOutside = false),
        title = { Text(Texts.brokenTitle(q)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (line in Texts.brokenBody(q)) Text(line)
            }
        },
        confirmButton = {
            TextButton(onClick = { answer(true) }, enabled = armed) { Text("Endgültig bestätigen") }
        },
        dismissButton = { TextButton(onClick = { answer(false) }) { Text("Nicht bestätigen") } },
    )
}

@Composable
internal fun Message(text: String, dismiss: () -> Unit) {
    Row(Modifier.fillMaxWidth()) {
        Text(text, Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Polite })
        TextButton(onClick = dismiss) { Text("OK") }
    }
}

@Composable
private fun PairingScreen(code: String, qr: String, cancel: () -> Unit) {
    Heading("Kopplungscode")
    Text("Tippe diesen Code auf einem Gerät deines Kontos ein (symbolon pair --accept) oder scanne den QR-Code mit " +
        "Symbolon auf deinem Handy („Gerät hinzufügen“). Zeige ihn niemandem sonst.")
    Text(code, style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace)
    if (qr.isNotEmpty()) QrImage(qr, "QR-Code des Kopplungscodes")
    Text("Warte auf das andere Gerät …")
    OutlinedButton(onClick = cancel) { Text("Abbrechen") }
}

@Composable
private fun LockedScreen(state: UiState, vm: AppViewModel) {
    Heading("Symbolon ist gesperrt")
    if (state.newState) {
        Text("Entsperre jetzt. Danach bestätigst du dieses Gerät.",
            Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    }
    Button(onClick = vm::unlock, enabled = !state.busy) { Text("Entsperren") }
    if (state.stateMissing) {
        OutlinedButton(onClick = vm::askNewState, enabled = !state.busy) { Text("Neu beginnen …") }
    }
}

@Composable
private fun VaultScreen(state: UiState, vm: AppViewModel, enablePush: () -> Unit) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Heading("Tresor")
        Row {
            TextButton(onClick = vm::openMenu, enabled = !state.busy) { Text("Menü") }
            TextButton(onClick = vm::lock) { Text("Sperren") }
        }
    }
    state.sync?.let { s ->
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Column(Modifier.weight(1f)) { Texts.syncLines(s).forEach { Small(it) } }
            TextButton(onClick = vm::syncNow, enabled = !state.busy) { Text("Synchronisieren") }
        }
        if (s.device == "unconfirmed" && !s.localCopy) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(AccountTexts.READS_ONLY, Modifier.weight(1f),
                    style = MaterialTheme.typography.bodySmall)
                TextButton(onClick = vm::confirmDevice, enabled = !state.busy) { Text("Gerät bestätigen") }
            }
        }
    }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text("Benachrichtigungen: " + pushText(state.push) + (state.pushApp?.let { " · über " + appName(it) } ?: ""),
            style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
        when (state.push) {
            PushStatus.OFF, PushStatus.NO_DISTRIBUTOR ->
                TextButton(onClick = enablePush, enabled = !state.busy) { Text("Einschalten") }
            PushStatus.CHOOSE -> TextButton(onClick = vm::cancelPushChoice, enabled = !state.busy) { Text("Abbrechen") }
            else -> TextButton(onClick = { vm.setPush(false) }, enabled = !state.busy) { Text("Ausschalten") }
        }
    }
    if (state.push == PushStatus.UNREGISTERED || state.push == PushStatus.VAPID_REQUIRED) {
        TextButton(onClick = vm::reselectPush, enabled = !state.busy) { Text("UnifiedPush-App neu wählen") }
    }
    if (state.push == PushStatus.CHOOSE) {
        Text("Welche UnifiedPush-App soll die Benachrichtigungen zustellen? Sie erfährt, wann dieses Gerät eine " +
            "bekommt, und kann sie zurückhalten.", style = MaterialTheme.typography.bodySmall)
        state.pushChoices.forEach { app ->
            TextButton(onClick = { vm.setPush(true, app.pkg) }, enabled = !state.busy) { Text(appName(app)) }
        }
    }
    VaultChoice(state, vm)
    Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(8.dp), Alignment.CenterVertically) {
        OutlinedTextField(state.query, vm::search, label = { Text("Suchen") }, singleLine = true, modifier = Modifier.weight(1f))
        Button(onClick = { vm.newItem() }, enabled = !state.busy,
            modifier = Modifier.semantics { contentDescription = "Neuer Eintrag" },
        ) { Text("Neu") }
    }
    LazyColumn(Modifier.fillMaxSize()) {
        items(state.items, key = { it.id }) { ItemRow(it, vm) }
    }
}

/** The vault whose items are listed or a new one, and for one that others can hold the way to its access. */
@Composable
private fun VaultChoice(state: UiState, vm: AppViewModel) {
    val vaults = state.overview?.vaults.orEmpty()
    val vault = vaults.firstOrNull { it.id == state.vaultId }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Box(Modifier.weight(1f)) {
            val lists = listOf<Pair<() -> Unit, String>>({ vm.showVault("") } to SharingTexts.ALL_ITEMS) +
                vaults.map { v -> { vm.showVault(v.id) } to v.name } +
                state.overview?.tags.orEmpty().map { (tag, count) -> { vm.showTag(tag); Unit } to "# $tag ($count)" } +
                ({ vm.openNewVault(); Unit } to "Neuer Tresor …")
            val tag = state.tag.ifEmpty { null }?.let { "# $it" }
            Choice("Tresor", tag ?: vault?.name ?: SharingTexts.ALL_ITEMS, lists) { it() }
        }
        if (vault != null && vault.section != "personal") {
            TextButton(onClick = vm::openAccess, enabled = !state.busy,
                modifier = Modifier.semantics { contentDescription = SharingTexts.accessTitle(vault.name) },
            ) { Text("Zugriff") }
        }
    }
}

/** A distributor app as the user sees it: its name and, since any app can pick any name, its package. */
fun appName(app: DistributorApp): String = if (app.label == app.pkg) app.pkg else "${app.label} (${app.pkg})"

/** The status of notifications (spec/17): they say only "there is something new", never what. */
fun pushText(s: PushStatus): String = when (s) {
    PushStatus.OFF -> "aus"
    PushStatus.NO_DISTRIBUTOR -> "keine UnifiedPush-App (z. B. ntfy) installiert"
    PushStatus.CHOOSE -> "UnifiedPush-App wählen"
    PushStatus.WAITING -> "warte auf die UnifiedPush-App"
    PushStatus.ACTIVE -> "an (Server und Push-Dienst sehen keinen Inhalt)"
    PushStatus.SERVER_OFF -> "der Server sendet keine"
    PushStatus.REFUSED -> "der Server lehnt den Push-Dienst dieser UnifiedPush-App ab"
    PushStatus.ERROR -> "Fehler"
    PushStatus.RETRYING -> "die UnifiedPush-App konnte nicht anmelden, neuer Versuch folgt"
    PushStatus.ACTION_REQUIRED -> "die UnifiedPush-App braucht eine Einstellung (z. B. Anmeldung bei ihrem Server)"
    PushStatus.VAPID_REQUIRED -> "diese UnifiedPush-App verlangt VAPID, das Symbolon noch nicht kann"
    PushStatus.UNREGISTERED -> "die UnifiedPush-App hat abgemeldet"
}

@Composable
private fun ItemRow(item: ItemSummary, vm: AppViewModel) {
    Row(Modifier.fillMaxWidth().clickable(onClickLabel = "Öffnen") { vm.open(item.id) }.padding(vertical = 8.dp)) {
        Column(Modifier.weight(1f)) {
            Text(item.title.ifEmpty { "(ohne Titel)" }, style = MaterialTheme.typography.titleMedium)
            if (item.subtitle.isNotEmpty()) Text(item.subtitle, style = MaterialTheme.typography.bodySmall)
        }
        if (item.copyFieldId.isNotEmpty()) {
            val title = item.title.ifEmpty { "(ohne Titel)" }
            TextButton(
                onClick = { vm.copy(item.id, item.copyFieldId) },
                modifier = Modifier.semantics { contentDescription = "Passwort von $title kopieren" },
            ) { Text("Passwort kopieren") }
        }
    }
    HorizontalDivider()
}

@Composable
private fun ItemScreen(item: ItemDetail, state: UiState, vm: AppViewModel, platform: PlatformActions) {
    TopBar(vm)
    Heading(item.title.ifEmpty { "(ohne Titel)" })
    // Writing needs a writable vault and a type this app edits; the core checks both again.
    val writable = state.overview?.vaults?.firstOrNull { it.id == item.vaultId }?.writable ?: true
    Row(Modifier.fillMaxWidth()) {
        if (writable && item.type in Schemas.types) {
            TextButton(onClick = vm::editItem, enabled = !state.busy) { Text("Bearbeiten") }
        }
        TextButton(onClick = vm::openHistory, enabled = !state.busy) { Text("Verlauf") }
        if (writable) TextButton(onClick = vm::trashItem, enabled = !state.busy) { Text("In den Papierkorb") }
    }
    if (item.type in Schemas.types || item.urls.isNotEmpty()) {
        TextButton(onClick = vm::openShare, enabled = !state.busy) { Text("Per Link teilen") }
    }
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(item.fields, key = { it.id }) { FieldRow(item.id, it, state.revealed[it.id], vm) }
        if (item.hasTotp) {
            item {
                val code = state.totp
                Row(Modifier.fillMaxWidth()) {
                    Column(Modifier.weight(1f)) {
                        Text("Einmalcode", style = MaterialTheme.typography.labelMedium)
                        Text(code?.code ?: "…", fontFamily = FontFamily.Monospace)
                    }
                    TextButton(onClick = { vm.copyTotp(item.id) }) { Text("Code kopieren") }
                }
            }
        }
        items(item.urls.size) { i ->
            Row(Modifier.fillMaxWidth()) {
                Text(item.urls[i], Modifier.weight(1f))
                TextButton(
                    onClick = { vm.openUrl(item.id, i) },
                    modifier = Modifier.semantics { contentDescription = "${item.urls[i]} öffnen" },
                ) { Text("Öffnen") }
            }
        }
        if (item.passkeyRpId.isNotEmpty()) item { Text("Passkey für ${item.passkeyRpId}") }
        if (item.notes.isNotEmpty()) item { Text(item.notes) }
        if (item.signIn.isNotEmpty()) {
            item {
                Column {
                    Text("Anmeldewege", style = MaterialTheme.typography.labelMedium)
                    for (w in item.signIn) Text(listOf(Texts.signIn(w.kind), w.where).filter { it.isNotEmpty() }.joinToString(" · "))
                }
            }
        }
        items(item.tags) { tag ->
            TextButton(onClick = { vm.showTag(tag) }, enabled = !state.busy,
                modifier = Modifier.semantics { contentDescription = "Einträge mit dem Tag „$tag“ zeigen" },
            ) { Text("# $tag") }
        }
        item { AttachmentRows(item, writable, state.busy, vm, platform) }
    }
}

@Composable
private fun FieldRow(itemId: String, f: FieldView, revealed: String?, vm: AppViewModel) {
    val name = f.label.ifEmpty { fieldName(f.kind) }
    Row(Modifier.fillMaxWidth()) {
        Column(Modifier.weight(1f)) {
            Text(name, style = MaterialTheme.typography.labelMedium)
            val text = if (f.concealed) revealed ?: "••••••••" else f.value
            Text(text, fontFamily = if (f.concealed) FontFamily.Monospace else FontFamily.Default)
        }
        if (f.concealed) {
            val action = if (revealed == null) "Anzeigen" else "Verbergen"
            TextButton(
                onClick = { vm.toggleReveal(f.id) },
                modifier = Modifier.semantics { contentDescription = "$name ${action.lowercase()}" },
            ) { Text(action) }
        }
        TextButton(
            onClick = { vm.copy(itemId, f.id) },
            modifier = Modifier.semantics { contentDescription = "$name kopieren" },
        ) { Text("Kopieren") }
    }
}

private fun fieldName(kind: String) = Texts.kind(kind)
