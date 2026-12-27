package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.DatePicker
import androidx.compose.material3.DatePickerDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SelectableDates
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberDatePickerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import space.symbolon.android.core.Alert

/* Access for a time, the answers to requests, and the release of a waiting vault (spec/15, spec/03 AN-4). */

/** How long an access lasts; [asked] is the end that somebody asked for. */
@Composable
internal fun EndField(end: End, asked: End? = null, pick: (End) -> Unit) {
    var dating by remember { mutableStateOf(false) }
    val ends = (listOf(asked, End.Never, End.Days(1), End.Days(7), End.Days(30))).filterNotNull().distinct()
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Choice<End?>(AccessTexts.END, AccessTexts.end(end), ends.map { it to AccessTexts.end(it) } + (null to "bis Datum …")) {
            if (it == null) dating = true else pick(it)
        }
        if (end != End.Never) Small(AccessTexts.END_HINT)
    }
    if (dating) DayDialog({ dating = false }, pick)
}

/** Picks the last day of an access. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DayDialog(close: () -> Unit, pick: (End) -> Unit) {
    val today = remember { LocalDate.now() }
    val last = today.plusDays(End.MAX_DAYS - 1)
    val picker = rememberDatePickerState(yearRange = today.year..last.year, selectableDates = object : SelectableDates {
        override fun isSelectableDate(utcTimeMillis: Long) = dayOf(utcTimeMillis) in today..last
    })
    DatePickerDialog(
        onDismissRequest = close,
        confirmButton = {
            TextButton(enabled = picker.selectedDateMillis != null, onClick = {
                picker.selectedDateMillis?.let { pick(End.of(dayOf(it))) }
                close()
            }) { Text("Übernehmen") }
        },
        dismissButton = { TextButton(onClick = close) { Text("Abbrechen") } },
    ) { DatePicker(picker, title = null, headline = null, showModeToggle = false) }
}

/** The picker names a day by its start in UTC. */
private fun dayOf(utcMillis: Long): LocalDate = Instant.ofEpochMilli(utcMillis).atZone(ZoneOffset.UTC).toLocalDate()

/** What somebody may do in the vault. */
@Composable
internal fun RoleField(roles: List<SharingTexts.Option>, role: String, pick: (String) -> Unit) = Column {
    SubHeading("Recht")
    for (o in roles) OptionRow(o, o.value == role, pick)
}

/** The answers to the request of [a]; one that nobody gets in by can only be refused. */
@Composable
internal fun RequestButtons(a: Alert, title: String, busy: Boolean, vm: AppViewModel) {
    val no = if (a.comesBySelf) "Widersprechen …" else "Ablehnen …"
    val yes = if (a.comesBySelf) "Sofort zulassen …" else "Zulassen …"
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { vm.askRefuse(a) }, enabled = !busy,
            modifier = Modifier.semantics { contentDescription = "$title: $no" }) { Text(no) }
        if (a.request?.unmatched == false) {
            Button(onClick = { vm.openGrant(a) }, enabled = !busy,
                modifier = Modifier.semantics { contentDescription = "$title: $yes" }) { Text(yes) }
        }
    }
}

@Composable
fun AlertScreens(screen: AlertScreen, state: UiState, vm: AppViewModel) {
    TopBar(vm)
    when (screen) {
        is AlertScreen.Grant -> GrantForm(screen, state, vm)
        is AlertScreen.Release -> ReleaseForm(screen, state.busy, vm)
        is ForkScreen -> ForkScreens(screen, state, vm)
    }
}

@Composable
private fun GrantForm(s: AlertScreen.Grant, state: UiState, vm: AppViewModel) {
    val a = s.alert
    var role by remember { mutableStateOf(a.request?.role.orEmpty()) }
    var end by remember { mutableStateOf(s.end) }
    Heading(AccessTexts.grantTitle(a.name))
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(AccessTexts.grantBody(a.name, a.vault)) }
        item { RoleField(SharingTexts.TIMED_ROLES, role) { role = it } }
        item { EndField(end, s.end) { end = it } }
        if (s.end is End.Days) item { Small(AccessTexts.ASKED_OVER) }
        state.sharing.problem?.let { item { Problem(it) } }
        item { Button(onClick = { vm.grant(role, end) }, enabled = !state.busy) { Text("Zulassen") } }
    }
}

@Composable
private fun ReleaseForm(s: AlertScreen.Release, busy: Boolean, vm: AppViewModel) {
    val r = s.shown
    Heading(AccessTexts.releaseTitle(s.alert.vault))
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(AccessTexts.RELEASE_BODY) }
        items(r.entries) { Text("• " + AccessTexts.entry(it)) }
        items(r.changes) { Text("• " + AccessTexts.change(it)) }
        if (r.new > 0) item { Text(AccessTexts.unseen(r.new)) }
        item { Text(if (r.allowed) AccessTexts.releaseAsk(r.accounts) else AccessTexts.releaseAdmin(r.accounts)) }
        if (r.allowed) item { Button(onClick = { vm.release() }, enabled = !busy) { Text("Freigeben") } }
    }
}

/** Asks for access to a vault that the account knows only by its id (spec/15 AR-2, BG-3). */
@Composable
internal fun RequestAccessForm(state: UiState, vm: AppViewModel) {
    var vault by remember { mutableStateOf("") }
    var way by remember { mutableStateOf("") }
    var role by remember { mutableStateOf("read") }
    var end by remember { mutableStateOf<End>(End.Days(7)) }
    var reason by remember { mutableStateOf("") }
    val emergency = way == AccessTexts.EMERGENCY
    val long = reasonTooLong(reason)
    Heading(AccessTexts.REQUEST)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(AccessTexts.REQUEST_BODY) }
        item {
            OutlinedTextField(vault, { vault = it }, label = { Text(AccessTexts.ID) }, modifier = Modifier.fillMaxWidth(),
                textStyle = TextStyle(fontFamily = FontFamily.Monospace))
        }
        item { SubHeading("Wer entscheidet?") }
        items(AccessTexts.WAYS) { o -> OptionRow(o, o.value == way) { way = it } }
        item { RoleField(SharingTexts.TIMED_ROLES, role) { role = it } }
        if (!emergency) item { EndField(end) { end = it } }
        item {
            OutlinedTextField(reason, { reason = it }, label = { Text(AccessTexts.REASON) }, modifier = Modifier.fillMaxWidth())
        }
        if (long) item { Problem(AccessTexts.REASON_LONG) }
        state.sharing.problem?.let { item { Problem(it) } }
        item {
            Button(onClick = { vm.requestAccess(vault, role, end, reason, emergency) },
                enabled = !state.busy && vault.isNotBlank() && !long) { Text("Anfragen") }
        }
        if (state.sharing.requests.isNotEmpty()) item { Section(AccessTexts.OWN) }
        items(state.sharing.requests) { r ->
            HolderRow("Kennung ${r.vaultId.take(8)} …") { AccessTexts.own(r).forEach { Small(it) } }
        }
    }
}
