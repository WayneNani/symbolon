package space.symbolon.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsBottomHeight
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.delay
import space.symbolon.android.core.BrokenChain
import space.symbolon.android.core.FieldView
import space.symbolon.android.core.ItemDetail
import space.symbolon.android.core.ItemSummary
import space.symbolon.android.core.TotpCode
import space.symbolon.android.push.DistributorApp
import space.symbolon.android.push.PushStatus

/**
 * The screens (German like the desktop UI). Accessibility: headings, a live region for messages, and buttons that are
 * icons or repeat on a screen say what they act on. The content keeps clear of the system bars, the display cutout and
 * the keyboard (edge-to-edge is enforced from targetSdk 35).
 */
@OptIn(ExperimentalLayoutApi::class)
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
    BackHandler(enabled = screen is SetupStep || (screen.unlocked && (screen != Screen.Vault || state.selection != null))) { vm.back() }
    SymbolonTheme {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Column(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))) {
                // The alarm banner stands on every screen while an alarm stands (spec/20 TL-7, like the desktop app).
                if (screen.unlocked && state.overview?.alarm == true) AlarmBanner(screen, vm::openAlerts)
                BusyLine(state.busy && (screen.unlocked || screen is SetupStep))
                Column(Modifier.weight(1f).fillMaxWidth().padding(horizontal = 16.dp), Arrangement.spacedBy(12.dp)) {
                    Page(screen, state, vm, deviceName, enablePush, platform)
                }
                // On the lock screen a message waits until somebody looks.
                NoticeArea(state.notice, leaves = screen.unlocked, vm::dismissMessage)
                if ((screen == Screen.Vault || screen is Screen.Menu) && !WindowInsets.isImeVisible) {
                    TabBar(state, vm)
                } else {
                    Spacer(Modifier.windowInsetsBottomHeight(WindowInsets.safeDrawing))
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
private fun ColumnScope.Page(
    screen: Screen,
    state: UiState,
    vm: AppViewModel,
    deviceName: String,
    enablePush: () -> Unit,
    platform: PlatformActions,
) {
    when (screen) {
        Screen.Loading -> LogoPage("Symbolon wird geladen …", "", waits = true, Modifier.weight(1f))
        Screen.Setup -> SetupScreen(vm)
        is SetupStep -> SetupSteps(screen, deviceName, state.busy, vm)
        is Screen.Pairing -> PairingScreen(screen.code, screen.qr, vm::cancelPairing)
        Screen.Locked -> LockedScreen(state, vm)
        Screen.Vault -> VaultScreen(state, vm)
        is Screen.Menu -> MenuScreen(screen.group, state, vm)
        is Screen.Item -> state.item?.let { ItemScreen(it, state, vm, platform) }
        is Screen.Edit -> state.editor?.let { EditorScreen(it, state, vm) }
        is Screen.History -> HistoryScreen(state, vm)
        Screen.Trash -> TrashScreen(state, vm)
        Screen.Transfer -> state.transfer?.let { TransferScreen(it, state, vm) }
        Screen.Alerts -> AlertsScreen(state, vm)
        is Screen.AcceptAlarm -> AcceptAlarmScreen(state, vm)
        Screen.Transparency -> TransparencyScreen(state, vm)
        Screen.Report -> ReportScreen(state, vm)
        Screen.Settings -> SettingsScreen(state, vm, enablePush, platform)
        is Screen.Share -> ShareScreen(state, vm)
        Screen.Links -> LinksScreen(state, vm)
        Screen.NewRequest -> NewRequestScreen(state, vm)
        is Screen.LinkSent -> LinkSentScreen(screen, vm)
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
        is AgentScreen -> AgentScreens(screen, state, vm)
        is OrgScreen -> OrgScreens(screen, state, vm)
        is EmergencyScreen -> EmergencyScreens(screen, state, vm)
        is AccountScreen -> AccountScreens(screen, state, vm)
        is AlertScreen -> AlertScreens(screen, state, vm)
    }
}

@Composable
private fun AlarmBanner(screen: Screen, open: () -> Unit) {
    val ink = MaterialTheme.colorScheme.onError
    Surface(Modifier.padding(horizontal = 12.dp, vertical = 8.dp), MaterialTheme.shapes.medium, MaterialTheme.colorScheme.error, ink) {
        Row(Modifier.fillMaxWidth().padding(start = 14.dp, end = 6.dp, top = 8.dp, bottom = 8.dp), Arrangement.spacedBy(12.dp),
            Alignment.CenterVertically,
        ) {
            Icon(Icons.shield, null)
            Text("Sicherheitsalarm: Bitte prüfe jetzt die Meldungen.", Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Assertive },
                style = MaterialTheme.typography.titleSmall)
            if (screen != Screen.Alerts && screen !is Screen.AcceptAlarm) {
                TextButton(onClick = open, Modifier.semantics { contentDescription = "Meldungen öffnen" },
                    colors = ButtonDefaults.textButtonColors(contentColor = ink)) { Text("Öffnen") }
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
        is Confirm.RemovePasskey -> Triple(
            "Passkey entfernen?",
            "Danach kannst du dich damit bei ${c.rpId} nicht mehr anmelden. Prüfe vorher, ob du noch anders hineinkommst. " +
                "Entferne den Passkey auch auf der Webseite.\n\nZurückholen geht nur über den Verlauf. Dann kommt der ganze " +
                "Eintrag von damals zurück, auch das alte Passwort.",
            "Entfernen",
        )
        is Confirm.RevokeLink -> Triple(
            "Link widerrufen?",
            "Der Server löscht die geteilte Kopie; der Link öffnet danach nichts mehr. Was schon angesehen wurde, " +
                "bleibt beim Empfänger.",
            "Widerrufen",
        )
        is Confirm.RevokeAgent -> AgentTexts.revokeQuestion(c.agent)
        is AgentConfirm -> AgentTexts.question(c)
        is Confirm.Unshare -> SharingTexts.unshareQuestion(c)
        is OrgConfirm -> FamilyTexts.question(c)
        is EmergencyConfirm -> EmergencyTexts.question(c)
        is AccountConfirm -> AccountTexts.question(c)
        is RequestConfirm -> AccountTexts.question(c)
        is RefuseRequest -> AccessTexts.refuseQuestion(c)
        is TrashConfirm -> TransferTexts.question(c)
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
            val ready = (checked || c.check == null) && typed == (c.input?.expected ?: typed) &&
                (c.input?.optional != false || typed.isNotBlank())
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
private fun PairingScreen(code: String, qr: String, cancel: () -> Unit) = Column(
    Modifier.verticalScroll(rememberScrollState()).padding(vertical = 16.dp), Arrangement.spacedBy(12.dp),
) {
    Heading("Kopplungscode")
    Text("Tippe diesen Code auf einem Gerät deines Kontos ein (symbolon pair --accept) oder scanne den QR-Code mit " +
        "Symbolon auf deinem Handy („Gerät hinzufügen“). Zeige ihn niemandem sonst.")
    Panel { Text(code, style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace) }
    if (qr.isNotEmpty()) QrImage(qr, "QR-Code des Kopplungscodes")
    WaitsForDevice()
    SideButton(onClick = cancel) { Text("Abbrechen") }
}

@Composable
internal fun WaitsForDevice() = Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
    CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.5.dp)
    Text("Warte auf das andere Gerät …", Modifier.semantics { liveRegion = LiveRegionMode.Polite })
}

@Composable
private fun ColumnScope.LockedScreen(state: UiState, vm: AppViewModel) {
    val unlocks = state.busy
    LogoPage(
        if (unlocks) "Wird entsperrt …" else "Symbolon ist gesperrt",
        when {
            unlocks -> "Dein Tresor wird geöffnet und geprüft."
            state.newState -> "Entsperre jetzt. Danach bestätigst du dieses Gerät."
            else -> "Mit Fingerabdruck oder der Sperre deines Handys öffnen"
        },
        unlocks, Modifier.weight(1f),
    ) {
        if (state.stateMissing) SideButton(onClick = vm::askNewState, enabled = !unlocks) { Text("Neu beginnen …") }
    }
    MainButton(if (unlocks) "Bitte warten" else "Entsperren", !unlocks) { vm.unlock() }
    Spacer(Modifier.height(16.dp))
}

/** The states of the sync that need no attention: a small line under the heading. */
private val CALM_SYNC = setOf("ok", "syncing")

@Composable
private fun ColumnScope.VaultScreen(state: UiState, vm: AppViewModel) {
    val sync = state.sync?.let { it to Texts.syncLines(it) }
    val selection = state.selection
    if (selection != null) SelectionBar(selection, state, vm)
    else Row(Modifier.fillMaxWidth().padding(top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Heading("Tresor")
            if (sync != null && sync.first.state in CALM_SYNC) Small(sync.second.first())
        }
        IconAction(Icons.sync, "Synchronisieren", !state.busy) { vm.syncNow() }
        LockAction(vm)
        if (state.items.isNotEmpty()) MoreActions(listOf("Auswählen" to vm::startSelection), !state.busy)
    }
    if (sync != null) {
        val (s, lines) = sync
        val open = lines.drop(if (s.state in CALM_SYNC) 1 else 0)
        if (open.isNotEmpty()) {
            Attention(open) {
                if (s.device == "unconfirmed" && !s.localCopy) {
                    TextButton(onClick = vm::confirmDevice, enabled = !state.busy) { Text("Gerät bestätigen") }
                }
            }
        }
    }
    if (state.push in PUSH_TROUBLE) {
        Attention(listOf("Benachrichtigungen: " + pushText(state.push))) {
            TextButton(onClick = vm::openSettings, enabled = !state.busy) { Text("Einstellungen öffnen") }
        }
    }
    SearchField(state.query, vm::search)
    VaultChoice(state, vm)
    Box(Modifier.weight(1f).fillMaxWidth()) {
        when {
            state.items.isNotEmpty() -> LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 88.dp)) {
                items(state.items, key = { it.id }) { ItemRow(it, selection?.picked?.contains(it.id), vm) }
            }
            state.listed && state.favorites && state.query.isEmpty() -> Text(Texts.NO_FAVORITES, Modifier.padding(top = 32.dp),
                MaterialTheme.colorScheme.onSurfaceVariant)
            state.listed -> NoItems(state.query.isNotEmpty() || state.tag.isNotEmpty())
            state.busy -> Skeleton()
        }
        if (selection == null) ExtendedFloatingActionButton(onClick = { vm.newItem() },
            Modifier.align(Alignment.BottomEnd).padding(bottom = 16.dp).semantics { contentDescription = "Neuer Eintrag" },
            containerColor = MaterialTheme.colorScheme.primary,
        ) {
            Icon(Icons.plus, null)
            Text("Neu", Modifier.padding(start = 8.dp))
        }
    }
}

@Composable
private fun SearchField(query: String, search: (String) -> Unit) = TextField(
    query, search, Modifier.fillMaxWidth(), placeholder = { Text("Suchen") }, leadingIcon = { Icon(Icons.search, null) },
    trailingIcon = if (query.isEmpty()) null else ({ IconAction(Icons.close, "Suche leeren") { search("") } }),
    singleLine = true, shape = CircleShape,
    colors = TextFieldDefaults.colors(focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent),
)

@Composable
private fun NoItems(filtered: Boolean) = Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(top = 32.dp, bottom = 88.dp),
    Arrangement.spacedBy(8.dp), Alignment.CenterHorizontally,
) {
    Icon(if (filtered) Icons.search else Icons.key, null, Modifier.size(48.dp), MaterialTheme.colorScheme.primary)
    SubHeading(if (filtered) "Nichts gefunden" else "Noch keine Einträge")
    if (!filtered) Text("Lege mit „Neu“ dein erstes Passwort an.", color = MaterialTheme.colorScheme.onSurfaceVariant)
}

/** What the list shows: all items, the favourites, a vault or a tag. A vault that others can hold has the way to its access. */
@Composable
private fun VaultChoice(state: UiState, vm: AppViewModel) {
    val vaults = state.overview?.vaults.orEmpty()
    val vault = vaults.firstOrNull { it.id == state.vaultId }
    Row(Modifier.horizontalScroll(rememberScrollState()), Arrangement.spacedBy(8.dp)) {
        Chip(SharingTexts.ALL_ITEMS, vault == null && state.tag.isEmpty() && !state.favorites) { vm.showVault("") }
        FilterChip(state.favorites, vm::showFavorites, { Text("Favoriten") }, leadingIcon = { Icon(Icons.starred, null, Modifier.size(18.dp)) })
        if (state.tag.isNotEmpty()) Chip("# ${state.tag}", true) { vm.showVault("") } // first, so that it is in sight; a tap lifts the filter
        for (v in vaults) Chip(v.name, v == vault) { vm.showVault(v.id) }
        AssistChip(onClick = { vm.openNewVault() }, label = { Text("Neuer Tresor …") }, leadingIcon = { Icon(Icons.plus, null, Modifier.size(18.dp)) })
        for ((tag, count) in state.overview?.tags.orEmpty()) {
            if (tag != state.tag) Chip("# $tag ($count)", false) { vm.showTag(tag) }
        }
    }
    if (vault != null && vault.section != "personal") {
        SideButton(onClick = vm::openAccess, enabled = !state.busy,
            modifier = Modifier.semantics { contentDescription = SharingTexts.accessTitle(vault.name) },
        ) {
            Icon(Icons.people, null, Modifier.size(18.dp))
            Text("Zugriff", Modifier.padding(start = 8.dp))
        }
    }
}

@Composable
internal fun Chip(text: String, selected: Boolean, choose: () -> Unit) = FilterChip(selected, choose, { Text(text) })

/** What the user can do something about. */
private val PUSH_TROUBLE = setOf(PushStatus.REFUSED, PushStatus.ERROR, PushStatus.ACTION_REQUIRED, PushStatus.VAPID_REQUIRED, PushStatus.UNREGISTERED)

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

/** An item of the list; while items are selected, [picked] says whether this one is, and a tap changes it. */
@Composable
private fun ItemRow(item: ItemSummary, picked: Boolean?, vm: AppViewModel) {
    val title = item.title.ifEmpty { "(ohne Titel)" }
    val tap = if (picked != null) {
        Modifier.toggleable(picked, role = Role.Checkbox) { vm.togglePicked(item.id) }
    } else {
        Modifier.combinedClickable(onClickLabel = "Öffnen", onLongClickLabel = "Auswählen", onLongClick = { vm.togglePicked(item.id) }) {
            vm.open(item.id)
        }
    }
    Row(Modifier.fillMaxWidth().then(tap).heightIn(min = 62.dp).padding(vertical = 7.dp),
        Arrangement.spacedBy(13.dp), Alignment.CenterVertically,
    ) {
        if (picked != null) Checkbox(picked, onCheckedChange = null)
        Initial(item.title)
        Column(Modifier.weight(1f)) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(title, Modifier.weight(1f, fill = false), style = MaterialTheme.typography.titleMedium, maxLines = 1,
                    overflow = TextOverflow.Ellipsis)
                if (item.favorite) Icon(Icons.starred, "Favorit", Modifier.size(16.dp), MaterialTheme.colorScheme.primary)
            }
            if (item.subtitle.isNotEmpty()) Small(item.subtitle)
        }
        if (item.copyFieldId.isNotEmpty() && picked == null) IconAction(Icons.copy, "Passwort von $title kopieren") { vm.copy(item.id, item.copyFieldId) }
    }
}

@Composable
private fun ItemScreen(item: ItemDetail, state: UiState, vm: AppViewModel, platform: PlatformActions) {
    // Writing needs a writable vault and a type this app edits; the core checks both again.
    val vault = state.overview?.vaults?.firstOrNull { it.id == item.vaultId }
    val writable = vault?.writable ?: true
    TopBar(vm) {
        // Blocked it is grey and still says why at a tap.
        IconButton(vm::toggleFavorite, enabled = !state.busy) {
            val tint = LocalContentColor.current
            Icon(if (item.favorite) Icons.starred else Icons.star, Texts.favorite(item.favorite),
                tint = if (state.favoritesWritable) tint else tint.copy(alpha = 0.38f))
        }
        if (writable && item.type in Schemas.types) IconAction(Icons.edit, "Bearbeiten", !state.busy, vm::editItem)
        MoreActions(listOfNotNull(
            "Verlauf" to { vm.openHistory() },
            ("Per Link teilen" to vm::openShare).takeIf { item.type in Schemas.types || item.urls.isNotEmpty() },
            (TransferTexts.OPEN to { vm.openTransfer(); Unit }).takeIf { item.type.isNotEmpty() },
            ("In den Papierkorb" to { vm.trashItem(); Unit }).takeIf { writable },
        ), !state.busy)
    }
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(12.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
                Initial(item.title, 54.dp)
                Column {
                    Heading(item.title.ifEmpty { "(ohne Titel)" })
                    vault?.let { Small(it.name) }
                }
            }
        }
        if (item.fields.isNotEmpty() || item.totp != null) {
            item {
                Rows {
                    for (f in item.fields) FieldRow(item.id, f, state.revealed[f.id], vm)
                    if (item.totp != null) TotpRow(state.totp, vm.now) { vm.copyTotp(item.id) }
                }
            }
        }
        if (item.urls.isNotEmpty() || item.passkey != null || item.signIn.isNotEmpty()) {
            item {
                Rows {
                    item.urls.forEachIndexed { i, url ->
                        ValueRow("Website", url) { IconAction(Icons.open, "$url öffnen") { vm.openUrl(item.id, i) } }
                    }
                    item.passkey?.let {
                        val account = listOf(it.userName, "gespeichert in Symbolon").filter(String::isNotEmpty)
                        ValueRow("Passkey", it.rpId, hint = account.joinToString(" · ")) {
                            if (writable) IconAction(Icons.trash, "Passkey entfernen", !state.busy, vm::askRemovePasskey)
                        }
                    }
                    for (w in item.signIn) {
                        ValueRow("Anmeldeweg", listOf(Texts.signIn(w.kind), w.where).filter { it.isNotEmpty() }.joinToString(" · "))
                    }
                }
            }
        }
        if (item.notes.isNotEmpty()) item { Rows { ValueRow("Notizen", item.notes) } }
        if (item.tags.isNotEmpty()) {
            item {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (tag in item.tags) {
                        AssistChip(onClick = { vm.showTag(tag) }, enabled = !state.busy, label = { Text("# $tag") },
                            modifier = Modifier.semantics { contentDescription = "Einträge mit dem Tag „$tag“ zeigen" })
                    }
                }
            }
        }
        item { AttachmentRows(item, writable, state.busy, vm, platform) }
    }
}

/** What is done less often with what the screen shows. */
@Composable
internal fun MoreActions(actions: List<Pair<String, () -> Unit>>, enabled: Boolean) {
    var open by remember { mutableStateOf(false) }
    Box {
        IconAction(Icons.more, "Weitere Aktionen", enabled) { open = true }
        DropdownMenu(open, { open = false }) {
            for ((name, act) in actions) {
                DropdownMenuItem({ Text(name) }, onClick = {
                    open = false
                    act()
                })
            }
        }
    }
}

@Composable
private fun FieldRow(itemId: String, f: FieldView, revealed: String?, vm: AppViewModel) {
    val name = f.label.ifEmpty { Texts.kind(f.kind) }
    ValueRow(name, if (f.concealed) revealed ?: "••••••••" else f.value, mono = f.concealed) {
        if (f.concealed) ShowAction(name, revealed != null) { vm.toggleReveal(f.id) }
        IconAction(Icons.copy, "$name kopieren") { vm.copy(itemId, f.id) }
    }
}

/** The current code and how long it holds. */
@Composable
private fun TotpRow(code: TotpCode?, now: () -> Long, copy: () -> Unit) {
    val left by produceState(0L, code) {
        while (code != null) {
            value = ((code.validUntilMillis - now() + 999) / 1000).coerceAtLeast(0)
            delay(1000)
        }
    }
    ValueRow(if (left > 0) "Einmalcode, noch $left s" else "Einmalcode", code?.let { Texts.totp(it.code) } ?: "…", mono = true, large = true) {
        IconAction(Icons.copy, "Code kopieren", act = copy)
    }
}
