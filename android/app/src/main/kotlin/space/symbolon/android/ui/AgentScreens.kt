package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.AgentChoice
import space.symbolon.android.core.AgentInfo
import space.symbolon.android.core.AgentRefusal
import space.symbolon.android.core.AgentRequest

/*
 * The approval of an agent's request (spec/23 §5, AG-10, OI-243): the authenticated facts first (the agent with the
 * fingerprint of its pinned bundle, the confirmation code of AG-27, secret, destination, use, allowed requests,
 * window, time), then the agent's purpose, quoted and marked as unverified. "Ablehnen" and "Freigeben" are explicit
 * buttons; nothing is preselected, "Freigeben" works only a moment after the request appeared, back decides nothing.
 * The window carries FLAG_SECURE like every screen of the app (MainActivity).
 */

/** The account's agents (spec/23 AG-5). */
@Composable
fun AgentListScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading(AgentTexts.TITLE)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Small(AgentTexts.HINT) }
        if (state.agentList.isEmpty()) {
            item { Text(AgentTexts.EMPTY) }
        } else {
            item { Rows { for (a in state.agentList) Entry(Icons.bot, a.name, AgentTexts.row(a)) { vm.openAgent(a.id) } } }
        }
        item { Small(AgentTexts.NEW_ON_PC) }
    }
}

@Composable
fun AgentScreens(screen: AgentScreen, state: UiState, vm: AppViewModel) {
    TopBar(vm)
    val a = state.agentOnScreen ?: return
    when (screen) {
        is AgentScreen.Page -> AgentPage(a, state.busy, vm)
        is AgentScreen.Pick -> PickAccess(a, state.agentChoices, vm)
        is AgentScreen.Access -> state.agentForm?.let { AccessForm(a, it, state.busy, vm) }
    }
}

/** What one agent may ask for. The server refuses a revoked one, so there is nothing to change any more. */
@Composable
private fun AgentPage(a: AgentInfo, busy: Boolean, vm: AppViewModel) {
    Heading(a.name)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Small("Tresor „${a.vault}“ · ${AgentTexts.state(a)}") }
        if (a.state != "revoked") {
            item {
                SubHeading(AgentTexts.MAY_ASK)
                Small(AgentTexts.EACH)
            }
            item {
                Rows {
                    for (s in a.secrets) {
                        Entry(Icons.key, AgentTexts.name(s), AgentTexts.access(s), caution = if (s.plain) AgentTexts.SEES else "") {
                            vm.openAccess(s)
                        }
                    }
                    Entry(Icons.plus, AgentTexts.ADD) { vm.pickAccess() }
                }
            }
            item {
                Choice(AgentTexts.EXPIRES, AgentTexts.expires(a), listOf(30, 90, 365, 0).map { it to AgentTexts.after(it) }, vm::askExpireAgent)
            }
        }
        item {
            Small(Texts.agentFingerprint(a.fingerprint))
            TextButton(onClick = vm::askRevokeAgent, enabled = !busy) {
                Text("${AgentTexts.revoke(a)} …", color = MaterialTheme.colorScheme.error)
            }
        }
    }
}

@Composable
private fun PickAccess(a: AgentInfo, choices: List<AgentChoice>, vm: AppViewModel) {
    var query by rememberSaveable { mutableStateOf("") }
    Heading(AgentTexts.PICK)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Small(if (choices.isEmpty()) AgentTexts.PICK_EMPTY else AgentTexts.pickHint(a)) }
        if (choices.isNotEmpty()) {
            item { OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), label = { Text("Suchen") }, singleLine = true) }
        }
        items(choices.filter { it.title.contains(query.trim(), ignoreCase = true) }, key = { it.itemId }) { c ->
            if (c.foreign) {
                Panel {
                    Text(c.title, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Small(AgentTexts.FOREIGN)
                }
            } else {
                Rows { Entry(Icons.key, c.title) { vm.newAccess(c) } }
            }
        }
    }
}

/** One access. "Weiter" asks with everything that changes; only its answer saves. */
@Composable
private fun AccessForm(a: AgentInfo, f: AgentForm, busy: Boolean, vm: AppViewModel) {
    Heading(AgentTexts.name(f.now))
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (f.choice == null) {
            item { Attention(listOf(if (f.now.broker) AgentTexts.BROKER else AgentTexts.STUCK)) }
            item { Text(AgentTexts.access(f.now)) }
        } else {
            item { Hosts(f, vm) }
            item {
                SubHeading(AgentTexts.WINDOW)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (w in f.windows) Chip(Texts.window(w), w == f.now.windowSeconds) { vm.changeAccess { it.withWindow(w) } }
                }
            }
            item {
                SubHeading(AgentTexts.MODE)
                if (f.onlyPlain) Text(AgentTexts.ONLY_PLAIN) else for (o in AgentTexts.MODES) {
                    OptionRow(o, f.now.plain == (o.value == "plain")) { v -> vm.changeAccess { it.withMode(v == "plain") } }
                }
            }
            item { MoreSettings(f, f.choice, vm) }
        }
        if (f.was != null) {
            item {
                if (a.secrets.size == 1) Small(AgentTexts.LAST) else TextButton(onClick = vm::askRemoveAccess, enabled = !busy) {
                    Text("${AgentTexts.REMOVE} …", color = MaterialTheme.colorScheme.error)
                }
            }
        }
        if (f.choice != null) {
            item { Button(onClick = vm::askSaveAccess, Modifier.fillMaxWidth(), enabled = f.ready && !busy) { Text("Weiter") } }
        }
    }
}

@Composable
private fun Hosts(f: AgentForm, vm: AppViewModel) = Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
    SubHeading(AgentTexts.HOSTS)
    val listed = f.copy(host = "").now.hosts
    if (listed.isNotEmpty()) {
        Rows {
            for (h in listed) {
                ValueRow("", h, mono = true) { IconAction(Icons.close, "$h entfernen") { vm.changeAccess { it.removeHost(h) } } }
            }
        }
    }
    OutlinedTextField(f.host, { text -> vm.changeAccess { it.copy(host = text) } }, Modifier.fillMaxWidth(),
        label = { Text(AgentTexts.ADD_HOST) }, supportingText = { Text(AgentTexts.HOST_HINT) }, singleLine = true,
        trailingIcon = { IconAction(Icons.plus, "Adresse übernehmen", f.host.isNotBlank()) { vm.changeAccess { it.addHost() } } },
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
        keyboardActions = KeyboardActions(onDone = { vm.changeAccess { it.addHost() } }))
}

@Composable
private fun MoreSettings(f: AgentForm, c: AgentChoice, vm: AppViewModel) {
    var open by rememberSaveable { mutableStateOf(false) }
    if (!open) return TextButton(onClick = { open = true }) { Text(AgentTexts.MORE) }
    val plain = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii)
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        SubHeading(AgentTexts.MORE)
        val fields = c.fields.map { it.name to AgentTexts.field(it.name) } + listOfNotNull((null to AgentTexts.field(null)).takeIf { c.totp })
        if (fields.size > 1) {
            Choice("Feld", AgentTexts.field(f.now.field.takeIf { !f.now.totp }), fields) { n -> vm.changeAccess { it.withField(n) } }
        }
        if (!f.now.totp) {
            OutlinedTextField(f.rules, { text -> vm.changeAccess { it.copy(rules = text) } }, Modifier.fillMaxWidth(),
                label = { Text(AgentTexts.RULES) }, supportingText = { Text(AgentTexts.RULES_HINT) }, keyboardOptions = plain)
        }
        OutlinedTextField(f.now.handle, { text -> vm.changeAccess { it.withHandle(text) } }, Modifier.fillMaxWidth(),
            label = { Text(AgentTexts.HANDLE) }, singleLine = true, keyboardOptions = plain)
    }
}

@Composable
fun AgentsScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    val r = state.agentShown
    Heading(if (r == null) AppViewModel.AGENTS_MENU else Texts.AGENT_TITLE)
    if (r == null) {
        // Not beside a request to decide: what a refused one says comes from the agent alone.
        LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item {
                Text(when {
                    state.agentMissed -> Texts.AGENT_GONE
                    state.agents.isEmpty() -> Texts.AGENT_NONE
                    else -> "Wird geprüft …"
                })
            }
            if (state.agentMissed && state.agents.isNotEmpty()) {
                item { SideButton(onClick = vm::showOtherAgents, enabled = !state.busy) { Text(Texts.AGENT_OTHERS) } }
            }
            if (state.agents.isEmpty()) items(state.agentsRefused) { Refused(it, state.busy, vm) }
        }
        return
    }
    // Keyed by the request's hash: every other request is a new screen (AG-10).
    key(r.hash) { AgentRequestView(r, state, vm) }
}

/** A request the agent's record does not allow (AG-31). The button only opens the rights: it takes nothing over from it. */
@Composable
private fun Refused(r: AgentRefusal, busy: Boolean, vm: AppViewModel) = HolderRow(AgentTexts.REFUSED) {
    Small("Agent")
    Text(r.agent, fontWeight = FontWeight.SemiBold)
    Small("Wollte")
    Text(AgentTexts.wanted(r))
    Small("Für")
    Text(r.destination, fontFamily = FontFamily.Monospace)
    Small("Begründung · ${Texts.AGENT_PURPOSE_NOTE}")
    Text(Texts.agentPurpose(r.purpose), fontStyle = FontStyle.Italic)
    Text(AgentTexts.why(r))
    SideButton(onClick = { vm.openAgent(r.agentId) }, enabled = !busy,
        modifier = Modifier.semantics { contentDescription = "${r.agent}: ${AgentTexts.RIGHTS}" }) { Text(AgentTexts.RIGHTS) }
}

@Composable
private fun AgentRequestView(r: AgentRequest, state: UiState, vm: AppViewModel) {
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(Texts.AGENT_BODY) }
        Texts.agentMore(state.agents.count { it.hash != r.hash })?.let { item { Small(it) } }
        item {
            Fact("Agent") {
                Text(r.agent, fontWeight = FontWeight.SemiBold)
                Text(Texts.agentFingerprint(r.agentFingerprint), fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall)
            }
        }
        item {
            Fact("Bestätigungscode") {
                Text(r.confirm, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold,
                    style = MaterialTheme.typography.headlineMedium)
                Small(Texts.AGENT_CONFIRM_NOTE)
            }
        }
        item { Fact("Secret") { Text(Texts.agentSecret(r)) } }
        item { Fact("Ziel") { Text(r.destination, fontFamily = FontFamily.Monospace) } }
        if (r.sshKey.isNotEmpty()) {
            item {
                Fact("SSH-Schlüssel") {
                    Text(r.sshKey, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    Small(Texts.AGENT_SSH_KEY_NOTE)
                }
            }
        }
        item {
            Fact("Verwendung") {
                if (Texts.agentPlain(r)) {
                    Text(Texts.agentMode(r), color = MaterialTheme.colorScheme.error)
                } else {
                    Text(Texts.agentMode(r))
                }
            }
        }
        item {
            Fact("Erlaubt") {
                Texts.agentAllowed(r).forEach { Text(it, fontFamily = FontFamily.Monospace) }
                Texts.agentAllowedNote(r)?.let { Small(it) }
            }
        }
        item { Fact("Gültig für") { Text(Texts.agentWindow(r)) } }
        item { Fact("Angefragt") { Text(Texts.time(r.requestedAt)) } }
        item {
            Fact("Begründung · ${Texts.AGENT_PURPOSE_NOTE}") {
                Text(Texts.agentPurpose(r.purpose), fontStyle = FontStyle.Italic)
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SideButton(
                    onClick = { vm.decideAgent(false) }, enabled = !state.busy,
                    modifier = Modifier.semantics { contentDescription = "Anfrage von ${r.agent} ablehnen" },
                ) { Text("Ablehnen") }
                Button(
                    onClick = { vm.decideAgent(true) }, enabled = state.agentArmed && !state.busy,
                    modifier = Modifier.semantics { contentDescription = "Anfrage von ${r.agent} freigeben" },
                ) { Text("Freigeben") }
            }
        }
        item { TextButton(onClick = vm::back) { Text("Später entscheiden") } }
    }
}

/** A labelled fact of the request. */
@Composable
private fun Fact(label: String, content: @Composable () -> Unit) {
    Panel {
        Small(label)
        content()
    }
}
