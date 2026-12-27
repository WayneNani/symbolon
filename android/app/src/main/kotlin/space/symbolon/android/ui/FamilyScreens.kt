package space.symbolon.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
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
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.Contact
import space.symbolon.android.core.Org
import space.symbolon.android.core.OrgMember
import space.symbolon.android.core.OrgView
import space.symbolon.android.core.Proposal

/* Families and organisations (spec/05 §8, spec/13 §4), as AdminView of the desktop app. */

@Composable
fun OrgScreens(screen: OrgScreen, state: UiState, vm: AppViewModel) {
    TopBar(vm)
    val org = state.sharing.org
    when (screen) {
        OrgScreen.All -> AllOrgs(state.sharing.orgs, state.busy, vm)
        is OrgScreen.Page -> state.sharing.orgs.firstOrNull { it.id == screen.orgId }?.let { OrgPage(it, org, state.busy, vm) }
        is OrgScreen.Create -> CreateOrg(state, vm)
        is OrgScreen.Join -> JoinOrg(state, vm)
        is OrgScreen.Request -> RequestAccessForm(state, vm)
        is OrgScreen.Invitation -> Invitation(screen.code, state.busy, vm)
        is OrgScreen.Admit -> Admit(screen.contact, state, vm)
        is OrgScreen.Group -> org?.let { GroupEditor(screen.groupId, it, state, vm) }
    }
}

@Composable
private fun AllOrgs(orgs: List<Org>, busy: Boolean, vm: AppViewModel) {
    Heading(FamilyTexts.TITLE)
    LazyColumn(Modifier.fillMaxSize()) {
        if (orgs.isEmpty()) {
            item { SubHeading(FamilyTexts.NONE) }
            item { Text(FamilyTexts.NONE_BODY) }
        }
        items(orgs, key = { it.id }) { o ->
            Column(Modifier.fillMaxWidth().clickable(onClickLabel = "Öffnen") { vm.openOrg(o.id) }.padding(vertical = 8.dp)) {
                Text(o.name, style = MaterialTheme.typography.titleMedium)
                Small(FamilyTexts.me(o.role))
            }
            HorizontalDivider()
        }
        item { StartButtons(orgs.any { it.role != WAITING }, busy, vm) }
    }
}

@Composable
private fun StartButtons(member: Boolean, busy: Boolean, vm: AppViewModel) {
    Column(Modifier.padding(top = 16.dp)) {
        if (member) OutlinedButton(onClick = { vm.openRequestAccess() }, enabled = !busy) { Text("${AccessTexts.REQUEST} …") }
        OutlinedButton(onClick = vm::openCreateOrg, enabled = !busy) { Text(FamilyTexts.CREATE) }
        OutlinedButton(onClick = vm::openJoinOrg, enabled = !busy) { Text(FamilyTexts.JOIN) }
    }
}

/** What waits for the user first, then the members and groups; without the right to change them only what they are. */
@Composable
private fun OrgPage(org: Org, view: OrgView?, busy: Boolean, vm: AppViewModel) {
    Heading(org.name)
    LazyColumn(Modifier.fillMaxSize()) {
        item { Text(view?.let(FamilyTexts::summary) ?: FamilyTexts.me(org.role)) }
        item { TextButton(onClick = { vm.openOrg(org.id) }, enabled = !busy) { Text("Aktualisieren") } }
        if (view == null) item { Text(FamilyTexts.PENDING) } else orgParts(view, busy, vm)
        item { StartButtons(view != null, busy, vm) }
    }
}

private fun LazyListScope.orgParts(v: OrgView, busy: Boolean, vm: AppViewModel) {
    if (v.stuck.isNotEmpty()) {
        item { Section(FamilyTexts.STUCK) }
        item { Problem(FamilyTexts.STUCK_BODY) }
        item { Button(onClick = vm::askRelease, enabled = !busy) { Text("Freigeben …") } }
    }
    // The server lists applicants and proposals: no keys, it could name one twice.
    if (v.manage && v.applicants.isNotEmpty()) {
        item { Section(FamilyTexts.APPLICANTS) }
        items(v.applicants.distinct()) { a ->
            HolderRow(FamilyTexts.applicant(a)) {
                Button(onClick = { vm.meetApplicant(a.id) }, enabled = !busy,
                    modifier = Modifier.semantics { contentDescription = "${a.name}: ${FamilyTexts.ADMIT}" },
                ) { Text(FamilyTexts.ADMIT) }
            }
        }
    }
    if (v.proposals.isNotEmpty()) {
        item { Section("Vorschläge") }
        items(v.proposals) { ProposalRow(it, v.manage, busy, vm) }
    }
    item { Section("Mitglieder") }
    if (v.manage) item { Button(onClick = { vm.invite() }, enabled = !busy) { Text("Einladen") } }
    if (v.invited > 0) item { Small(FamilyTexts.invited(v.invited)) }
    items(v.members, key = { it.id }) { MemberRow(it, v.manage, busy, vm) }
    item { Section("Gruppen") }
    if (v.groups.isEmpty()) item { Text(FamilyTexts.GROUPS_NONE) }
    items(v.groups) { g ->
        HolderRow(g.name) {
            Small(FamilyTexts.names(g.members, v))
            if (v.mayEdit(g)) {
                TextButton(onClick = { vm.openGroup(g.id) }, enabled = !busy,
                    modifier = Modifier.semantics { contentDescription = "Gruppe ${g.name}: Bearbeiten" },
                ) { Text("Bearbeiten") }
            }
        }
    }
    if (v.manage) item { OutlinedButton(onClick = { vm.openGroup("") }, enabled = !busy) { Text(FamilyTexts.GROUP_NEW) } }
}

@Composable
internal fun Section(title: String) = Column(Modifier.padding(top = 16.dp)) { SubHeading(title) }

@Composable
private fun MemberRow(m: OrgMember, manage: Boolean, busy: Boolean, vm: AppViewModel) {
    HolderRow(FamilyTexts.member(m)) {
        Small(FamilyTexts.memberDetails(m))
        if (m.pin == "me") return@HolderRow
        CompareButton(m.id, m.name, m.pin, busy, vm)
        if (!manage) return@HolderRow
        Choice("Rolle von ${m.name}", FamilyTexts.role(m.role), FamilyTexts.ROLES) { vm.askRole(m.id, it) }
        TextButton(onClick = { vm.askRemoveMember(m.id) }, enabled = !busy,
            modifier = Modifier.semantics { contentDescription = "${m.name}: Entfernen …" },
        ) { Text("Entfernen …") }
    }
}

/** A proposal with all it changes; only one that is shown in full can be approved (spec/03 QU-4). */
@Composable
private fun ProposalRow(p: Proposal, manage: Boolean, busy: Boolean, vm: AppViewModel) {
    val change = FamilyTexts.change(p)
    HolderRow(change) {
        FamilyTexts.details(p).forEach { Text(it) }
        FamilyTexts.warning(p)?.let { Problem(it) }
        Small("${FamilyTexts.status(p.status)} · ${FamilyTexts.approvals(p)}")
        if (p.forged > 0) Problem(FamilyTexts.forged(p.forged))
        if (p.approvedByMe) Small("Du hast zugestimmt.")
        if (!manage) return@HolderRow
        if (p.approvable) {
            Button(onClick = { vm.askApprove(p) }, enabled = !busy,
                modifier = Modifier.semantics { contentDescription = "Zustimmen: $change" },
            ) { Text("Zustimmen …") }
        }
        Row {
            WithdrawButton(FamilyTexts.WITHDRAW, change, busy) { vm.askWithdraw(p, false) }
            if (p.status == "open") WithdrawButton(FamilyTexts.CANCEL, change, busy) { vm.askWithdraw(p, true) }
        }
    }
}

@Composable
private fun WithdrawButton(label: String, change: String, busy: Boolean, ask: () -> Unit) {
    TextButton(onClick = ask, enabled = !busy, modifier = Modifier.semantics { contentDescription = "$label: $change" }) {
        Text("$label …")
    }
}

@Composable
private fun CreateOrg(state: UiState, vm: AppViewModel) {
    var name by remember { mutableStateOf("") }
    Heading(FamilyTexts.CREATE)
    Text(FamilyTexts.CREATE_BODY)
    Name("Name", name) { name = it }
    state.sharing.problem?.let { Problem(it) }
    Button(onClick = { vm.createOrg(name) }, enabled = !state.busy && name.isNotBlank()) { Text("Gründen") }
}

@Composable
private fun JoinOrg(state: UiState, vm: AppViewModel) {
    var code by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    Heading(FamilyTexts.JOIN)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(FamilyTexts.JOIN_BODY) }
        item {
            OutlinedTextField(code, { code = it }, label = { Text("Einladungscode") }, maxLines = 4,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false), modifier = Modifier.fillMaxWidth())
        }
        item { Name("Name, unter dem du sie hier siehst", name) { name = it } }
        state.sharing.problem?.let { item { Problem(it) } }
        item {
            Button(onClick = { vm.joinOrg(code, name) }, enabled = !state.busy && code.isNotBlank() && name.isNotBlank()) {
                Text("Annehmen")
            }
        }
    }
}

@Composable
private fun Name(label: String, name: String, change: (String) -> Unit) =
    OutlinedTextField(name, { change(it.take(64)) }, label = { Text(label) }, singleLine = true, modifier = Modifier.fillMaxWidth())

@Composable
private fun Invitation(code: String, busy: Boolean, vm: AppViewModel) {
    Heading("Jemanden einladen")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(FamilyTexts.INVITE_BODY) }
        item { Text(code, fontFamily = FontFamily.Monospace) }
        item { Button(onClick = { vm.copyInvitation() }, enabled = !busy) { Text("Kopieren") } }
        item { SubHeading("Danach") }
        items(FamilyTexts.INVITE_STEPS) { Text(it) }
        item { OutlinedButton(onClick = vm::back) { Text("Fertig") } }
    }
}

/** The admission: the field for the number that is read out, never the number itself, so that nobody copies it from here. */
@Composable
private fun Admit(c: Contact, state: UiState, vm: AppViewModel) {
    val known = c.pin == "verified"
    // A contact without a name is shown by the start of its account id.
    val unnamed = c.id.startsWith(c.name)
    var number by remember(c) { mutableStateOf("") }
    var name by remember(c) { mutableStateOf(if (unnamed) "" else c.name) }
    Heading("${c.name} aufnehmen")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(if (known) FamilyTexts.known(c.name) else FamilyTexts.ADMIT_BODY) }
        if (!known) {
            item {
                OutlinedTextField(number, { number = it }, label = { Text("Nummer, die dir vorgelesen wird") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
            }
        }
        if (unnamed) item { Name("Name für deine Kontakte", name) { name = it } }
        state.sharing.problem?.let { item { Problem(it) } }
        item {
            Button(onClick = { vm.admit(name, number) },
                enabled = !state.busy && name.isNotBlank() && (known || number.isNotBlank()),
            ) { Text(if (known) "Aufnehmen" else "Vergleichen und aufnehmen") }
        }
    }
}

/** Creates or changes a group (spec/03 OL-3): who belongs to it, and for owners and admins who else may change that. */
@Composable
private fun GroupEditor(id: String, org: OrgView, state: UiState, vm: AppViewModel) {
    val group = org.groups.firstOrNull { it.id == id }
    var name by remember(id) { mutableStateOf(group?.takeIf { it.named }?.name.orEmpty()) }
    // Anew when the group was changed meanwhile, so that saving does not undo what somebody else did.
    var members by remember(group) { mutableStateOf(group?.members.orEmpty()) }
    var managers by remember(group) { mutableStateOf(group?.managers.orEmpty()) }
    Heading(if (group == null) FamilyTexts.GROUP_NEW else "Gruppe ${group.name}")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(FamilyTexts.GROUP_BODY) }
        if (group?.named != true) item { Name("Name", name) { name = it } }
        val all = org.members.map { it.id to it.name }
        people(FamilyTexts.GROUP_MEMBERS, all, members) { members = it }
        // Owners and admins always may.
        val others = org.members.filter { it.role == "member" || it.id in managers }.map { it.id to it.name }
        if (org.manage && others.isNotEmpty()) people(FamilyTexts.GROUP_MANAGERS, others, managers) { managers = it }
        state.sharing.problem?.let { item { Problem(it) } }
        item {
            Button(onClick = { vm.saveGroup(name, members, managers) }, enabled = !state.busy && name.isNotBlank()) {
                Text("Speichern")
            }
        }
    }
}

/** The choice of some of the accounts [from] (id and name) under a heading. */
internal fun LazyListScope.people(
    title: String,
    from: List<Pair<String, String>>,
    chosen: List<String>,
    change: (List<String>) -> Unit,
) {
    item { SubHeading(title) }
    items(from) { (id, name) ->
        // The same person can be in two lists of a screen: the spoken name says which one.
        CheckRow(name, id in chosen, spoken = "$name: $title") { change(if (it) chosen + id else chosen - id) }
    }
}
