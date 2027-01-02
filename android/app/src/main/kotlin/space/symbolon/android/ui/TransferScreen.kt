package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.TransferTarget

/** The bar over the list while items are selected (the texts and states are those of the desktop app). */
@Composable
internal fun SelectionBar(s: Selection, state: UiState, vm: AppViewModel) {
    val ready = s.picked.isNotEmpty() && !state.busy
    Row(Modifier.fillMaxWidth().padding(top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        IconAction(Icons.close, "Auswahl beenden", act = vm::endSelection)
        Column(Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Polite }) { Heading("${s.picked.size} ausgewählt") }
        IconAction(Icons.move, TransferTexts.OPEN, ready) { vm.openTransfer() }
        IconAction(Icons.trash, "In den Papierkorb", ready) { vm.askTrash() }
        MoreActions(listOfNotNull(
            "Alle auswählen" to vm::pickAll,
            ("Zu Favoriten hinzufügen" to { vm.addFavorites(); Unit }).takeIf { s.picked.isNotEmpty() && state.favoritesWritable },
        ), !state.busy)
    }
    if (s.dropped > 0) {
        Text(TransferTexts.dropped(s.dropped), Modifier.semantics { liveRegion = LiveRegionMode.Polite }, warn,
            style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
internal fun ColumnScope.TransferScreen(t: TransferState, state: UiState, vm: AppViewModel) {
    val (run, result) = t.run to t.result
    when {
        run != null -> RunningScreen(t, run, vm)
        result != null -> ResultScreen(t, result, state.busy, vm)
        t.plan?.targets?.isEmpty() == true -> {
            TopBar(vm)
            Heading(TransferTexts.NO_VAULT)
            Text(TransferTexts.NO_VAULT_BODY)
            MainButton("Neuer Tresor", !state.busy, vm::newTarget)
        }
        else -> ChooseScreen(t, state.busy, vm)
    }
}

/** What would happen. Who reads the items then stands right above the button and never scrolls away. */
@Composable
private fun ColumnScope.ChooseScreen(t: TransferState, busy: Boolean, vm: AppViewModel) {
    TopBar(vm)
    val target = t.target
    Column(Modifier.weight(1f).verticalScroll(rememberScrollState()), Arrangement.spacedBy(12.dp)) {
        Heading(TransferTexts.title(t.open.size))
        if (t.before != null && t.plan != null) {
            val now = t.plan.targets.find { it.vaultId == t.before.vaultId }
            Attention(listOf(TransferTexts.changed(t.before, now), TransferTexts.waiting(t, t.before.name)))
        }
        val readOnly = t.plan?.readOnly == true
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
            SegmentedButton(t.moves, { vm.setMoves(true) }, SegmentedButtonDefaults.itemShape(0, 2), enabled = !readOnly) {
                Text("Verschieben")
            }
            SegmentedButton(!t.moves, { vm.setMoves(false) }, SegmentedButtonDefaults.itemShape(1, 2)) { Text("Kopieren") }
        }
        if (readOnly) Text(TransferTexts.READ_ONLY)
        SubHeading("Nach")
        if (t.plan != null) {
            Column(Modifier.selectableGroup()) { for (v in t.plan.targets) TargetRow(v, v == target) { vm.chooseTarget(v.vaultId) } }
        } else if (!busy) {
            SideButton(onClick = { vm.reloadPlan() }) { Text("Erneut versuchen") }
        }
        if (target != null) Consequences(target, t.moves)
    }
    if (target != null) Readers(target, t.moves)
    MainButton(TransferTexts.go(t.moves, target), target != null && !busy) { vm.startTransfer() }
    Spacer(Modifier.height(8.dp))
}

/** A vault to choose, with its owner if that is somebody else; one that takes nothing says why. */
@Composable
private fun TargetRow(t: TransferTarget, chosen: Boolean, pick: () -> Unit) {
    val enabled = t.steps.isNotEmpty()
    Row(Modifier.fillMaxWidth().selectable(chosen, enabled, Role.RadioButton, onClick = pick).heightIn(min = 52.dp).padding(vertical = 6.dp),
        Arrangement.spacedBy(8.dp), Alignment.CenterVertically,
    ) {
        RadioButton(chosen, onClick = null, enabled = enabled)
        Column(Modifier.weight(1f)) {
            Text(t.name, color = if (enabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant)
            if (t.owner.isNotEmpty()) Small("von ${t.owner}")
        }
        Small(TransferTexts.audience(t))
    }
}

@Composable
private fun Consequences(t: TransferTarget, move: Boolean) {
    if (t.losers.isNotEmpty()) Attention(listOf(TransferTexts.losers(t.losers), TransferTexts.LOSERS_BODY))
    if (t.stays.isNotEmpty()) Text(TransferTexts.stays(t.stays))
    Panel {
        if (!move) Text(TransferTexts.COPY_NOTE)
        if (t.setup.isNotEmpty()) Text(TransferTexts.setup(t.setup))
        if (move) Text(TransferTexts.versions(t))
    }
}

@Composable
private fun Readers(t: TransferTarget, move: Boolean) {
    val readers = TransferTexts.readers(t)
    val lines = listOf(readers, if (readers.isEmpty()) "" else TransferTexts.READERS_BODY, TransferTexts.emergency(t)).filter { it.isNotEmpty() } +
        if (move) TransferTexts.limits(t) else emptyList()
    if (lines.isEmpty()) return
    Column(Modifier.heightIn(max = 200.dp).verticalScroll(rememberScrollState())) { Attention(lines) }
}

/** The screen stays on: the system locks the app with it, which would break the transfer off. */
@Composable
private fun ColumnScope.RunningScreen(t: TransferState, run: TransferState.Run, vm: AppViewModel) {
    val view = LocalView.current
    DisposableEffect(view) {
        view.keepScreenOn = true
        onDispose { view.keepScreenOn = false }
    }
    Spacer(Modifier.height(24.dp))
    Heading(TransferTexts.running(t.moves, run.vault))
    LinearProgressIndicator({ run.done.toFloat() / run.total }, Modifier.fillMaxWidth())
    Text("${run.done} von ${run.total} Einträgen", Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    Spacer(Modifier.weight(1f))
    SideButton(vm::stopTransfer, Modifier.fillMaxWidth().padding(bottom = 16.dp), !run.stopping) {
        Text(if (run.stopping) "Hört nach diesem Schritt auf …" else "Anhalten")
    }
}

/** What became of the items, with the next step; trying again is only offered where it helps and makes no second copy. */
@Composable
private fun ColumnScope.ResultScreen(t: TransferState, r: TransferState.Result, busy: Boolean, vm: AppViewModel) {
    TopBar(vm)
    Column(Modifier.weight(1f).verticalScroll(rememberScrollState()), Arrangement.spacedBy(12.dp)) {
        Heading(if (t.open.isNotEmpty() || r.code != null) "Nicht alles ging" else "Fertig")
        TransferTexts.broke(r.code).ifEmpty { null }?.let { Problem(it) }
        for (n in TransferTexts.outcome(t)) {
            val lines = listOf(n.title, n.text).filter { it.isNotEmpty() }
            if (n.good) Panel { lines.forEach { Text(it) } } else Attention(lines)
        }
    }
    if (r.code == ErrorCode.STORAGE_FULL) SideButton({ vm.openTrash() }, Modifier.fillMaxWidth(), !busy) { Text("Papierkorb öffnen") }
    if (r.retry) SideButton({ vm.retryTransfer() }, Modifier.fillMaxWidth(), !busy) { Text("Erneut versuchen") }
    MainButton("Schließen", !busy, vm::back)
    Spacer(Modifier.height(8.dp))
}
