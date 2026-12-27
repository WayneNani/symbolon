package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect

/* Two versions of the account, a vault or an org, and a server on an older backup (spec/03 FR-4…FR-8, spec/28 W-B). */

@Composable
internal fun ForkScreens(screen: ForkScreen, state: UiState, vm: AppViewModel) = when (screen) {
    is ForkScreen.Account -> AccountForkPage(screen, state.busy, vm)
    is ForkScreen.Resolve -> ResolveForm(screen, state, vm)
    is ForkScreen.Log -> LogForkPage(screen, state.busy, vm)
    is ForkScreen.Uploaded -> UploadedPage(screen, vm)
}

/** One side of a comparison; without [lines] nothing. */
private fun LazyListScope.side(title: String, lines: List<String>) {
    if (lines.isEmpty()) return
    item { Section(title) }
    items(lines) { Text("• $it") }
}

/** The way back without a decision, and the decision. */
@Composable
private fun Decide(no: String, yes: String?, busy: Boolean, vm: AppViewModel, act: () -> Unit) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = vm::back, enabled = !busy) { Text(no) }
        if (yes != null) Button(onClick = act, enabled = !busy) { Text(yes) }
    }
}

@Composable
private fun AccountForkPage(s: ForkScreen.Account, busy: Boolean, vm: AppViewModel) {
    val f = s.fork
    Heading(ForkTexts.ACCOUNT)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (f.since.isNotEmpty()) item { Text(ForkTexts.since(f.since)) }
        side(ForkTexts.ACCOUNT_OWN, ForkTexts.changes(f.own))
        side(ForkTexts.SERVED, ForkTexts.changes(f.served))
        item {
            Text(if (f.resolved) ForkTexts.ACCEPT_BODY else if (f.resolvable) ForkTexts.RESOLVE_HINT else ForkTexts.ACCOUNT_WAITS)
        }
        item {
            if (f.resolved) {
                Decide(ForkTexts.DECLINE, ForkTexts.ACCEPT, busy, vm) { vm.acceptFork() }
            } else {
                Decide(ForkTexts.LATER, ForkTexts.RESOLVE_MORE.takeIf { f.resolvable }, busy, vm, vm::openResolve)
            }
        }
    }
}

@Composable
private fun ResolveForm(s: ForkScreen.Resolve, state: UiState, vm: AppViewModel) {
    val signers = s.from.fork.signers
    var remove by remember { mutableStateOf(signers.map { it.id }.toSet()) }
    var code by remember { mutableStateOf("") }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { code = "" }
    Heading(ForkTexts.RESOLVE)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(ForkTexts.RESOLVE_BODY) }
        if (signers.isNotEmpty()) item { Text(ForkTexts.REMOVE_HINT) }
        items(signers) { w ->
            CheckRow(ForkTexts.remove(w), w.id in remove) { on -> remove = if (on) remove + w.id else remove - w.id }
        }
        item { SecretField(ForkTexts.CODE, code) { code = it } }
        state.sharing.problem?.let { item { Problem(it) } }
        item {
            Button(onClick = { vm.resolveAccount(code, remove) }, enabled = !state.busy && code.isNotBlank()) {
                Text(ForkTexts.RESOLVE_NOW)
            }
        }
    }
}

@Composable
private fun LogForkPage(s: ForkScreen.Log, busy: Boolean, vm: AppViewModel) {
    val f = s.fork
    Heading(ForkTexts.logTitle(s.alert.vault.ifEmpty { s.alert.name }))
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(ForkTexts.LOG_BODY) }
        item { Text(ForkTexts.heads(f)) }
        for ((title, lines) in ForkTexts.sides(f)) side(title, lines)
        items(ForkTexts.warnings(f)) { Text(it, color = MaterialTheme.colorScheme.error) }
        if (f.suspect > 0) item { Text(ForkTexts.suspect(f.suspect)) }
        if (!f.open) item { Text(if (f.resolved) ForkTexts.resolvedBy(f.resolvedBy) else ForkTexts.LOG_WAITS) }
        item {
            when {
                f.resolved -> Decide(ForkTexts.LATER, ForkTexts.LOG_ACCEPT, busy, vm) { vm.acceptFork() }
                f.open -> Decide(ForkTexts.LATER, if (f.proposes) ForkTexts.LOG_PROPOSE else ForkTexts.LOG_RESOLVE, busy, vm) { vm.resolveLog() }
                else -> Decide(ForkTexts.LATER, null, busy, vm) {}
            }
        }
    }
}

@Composable
private fun UploadedPage(s: ForkScreen.Uploaded, vm: AppViewModel) {
    val r = s.result
    Heading(ForkTexts.UPLOADED)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(ForkTexts.uploaded(r.uploaded)) }
        items(r.failed) { Text(ForkTexts.failed(it), color = MaterialTheme.colorScheme.error) }
        item { Text(ForkTexts.after(r.problem)) }
        item { Button(onClick = vm::back) { Text("Schließen") } }
    }
}
