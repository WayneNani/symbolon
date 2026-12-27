package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.AgentInfo
import space.symbolon.android.core.AgentRequest

/*
 * The approval of an agent's request (spec/23 §5, AG-10, OI-243): the authenticated facts first (the agent with the
 * fingerprint of its pinned bundle, the confirmation code of AG-27, secret, destination, use, allowed requests,
 * window, time), then the agent's purpose, quoted and marked as unverified. "Ablehnen" and "Freigeben" are explicit
 * buttons; nothing is preselected, "Freigeben" works only a moment after the request appeared, back decides nothing.
 * The window carries FLAG_SECURE like every screen of the app (MainActivity).
 */

/** The account's agents, what each may ask for, and their revocation (spec/23 AG-5). */
@Composable
fun AgentListScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading(Texts.AGENT_LIST_TITLE)
    Small(Texts.AGENT_LIST_HINT)
    LazyColumn(Modifier.fillMaxSize()) {
        if (state.agentList.isEmpty()) item { Text(Texts.AGENT_LIST_EMPTY) }
        items(state.agentList, key = { it.id }) { AgentRow(it, state.busy, vm) }
    }
}

@Composable
private fun AgentRow(a: AgentInfo, busy: Boolean, vm: AppViewModel) {
    Column(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text("${a.name} · ${Texts.agentState(a)}", style = MaterialTheme.typography.titleSmall,
            modifier = Modifier.semantics { heading() })
        Small(Texts.agentPlace(a))
        for (s in a.secrets) {
            Text(Texts.agentMayAsk(s))
            if (s.plain) Text(Texts.AGENT_SEES, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        Text(Texts.agentFingerprint(a.fingerprint), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        TextButton(onClick = { vm.askRevokeAgent(a.id) }, enabled = !busy,
            modifier = Modifier.semantics { contentDescription = "${a.name}: ${Texts.agentRevoke(a)}" }) {
            Text("${Texts.agentRevoke(a)} …")
        }
    }
    HorizontalDivider()
}

@Composable
fun AgentsScreen(state: UiState, vm: AppViewModel) {
    TopBar(vm)
    Heading(Texts.AGENT_TITLE)
    val r = state.agentShown
    if (r == null) {
        Text(if (state.agents.isEmpty()) Texts.AGENT_NONE else "Wird geprüft …")
        return
    }
    // Keyed by the request's hash: a request swapped under the same id is a new screen (AG-10).
    key(r.hash) { AgentRequestView(r, state, vm) }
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
                Text(Texts.agentPurpose(r), fontStyle = FontStyle.Italic)
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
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
    Column(Modifier.fillMaxWidth()) {
        Text(label, style = MaterialTheme.typography.labelMedium)
        content()
    }
}
