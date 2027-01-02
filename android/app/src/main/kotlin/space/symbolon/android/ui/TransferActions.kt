package space.symbolon.android.ui

import kotlinx.coroutines.Job
import kotlinx.coroutines.withContext
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.TransferPlan
import space.symbolon.android.core.TransferResult
import space.symbolon.android.core.TransferTarget
import space.symbolon.android.core.TrashPlan

/*
 * Selecting several items, and moving, copying and deleting them (spec/04 §5.1), as SelectionPanel and TransferDialog of the
 * desktop app.
 */

/** The items picked in the list; [dropped] more were, until the list stopped showing them. */
data class Selection(val picked: Set<String> = emptySet(), val dropped: Int = 0)

/** Moving the items on its screen: what would happen, then step after step, then what did not work. */
data class TransferState(
    val items: List<Item>,
    /** The item whose screen led here, null for the list. */
    val from: String?,
    val move: Boolean = true,
    /** For [open] and [move], null while it loads. */
    val plan: TransferPlan? = null,
    /** The vault chosen, "" for none: nothing is chosen beforehand. */
    val vaultId: String = "",
    /** What the user agreed to when something changed: asked again. */
    val before: TransferTarget? = null,
    /** The items that are still to go, and where the others are. */
    val open: List<String> = items.map { it.id },
    val places: Map<String, Placed> = emptyMap(),
    val run: Run? = null,
    val result: Result? = null,
) {
    data class Item(val id: String, val title: String, val vault: String)
    /** Where an item is after the last step that did something with it; [vault] has its copy, or was to have it. */
    data class Placed(val place: String, val open: Boolean, val vault: String) {
        /** The copy is in the target, or may be, and the item still at the old place. */
        val copied get() = place == "both" || place == "unknown"
    }
    data class Run(val vault: String, val done: Int, val total: Int, val stopping: Boolean = false)
    data class Result(val target: TransferTarget, val code: ErrorCode?, val retry: Boolean)

    /** What is done: only copying, if the items may only be read. */
    val moves: Boolean get() = move && plan?.readOnly != true
    val target: TransferTarget? get() = plan?.targets?.firstOrNull { it.vaultId == vaultId && it.steps.isNotEmpty() }
    /** Something is not as it was before. */
    val moved: Boolean get() = places.values.any { it.place != "source" }
}

/** Moving several items to the trash waits for the user's yes. */
data class TrashConfirm(val plan: TrashPlan) : Confirm

// The selection. It only ever holds items the list shows.

fun AppViewModel.startSelection() {
    action().show { it.copy(selection = Selection()) }
}

fun AppViewModel.endSelection() {
    action().show { it.copy(selection = null) }
}

/** Picks an item or not any more; outside a selection this starts one. */
fun AppViewModel.togglePicked(id: String) {
    action().show {
        val picked = it.selection?.picked.orEmpty()
        it.copy(selection = Selection(if (id in picked) picked - id else picked + id))
    }
}

fun AppViewModel.pickAll() {
    action().show { s -> s.copy(selection = Selection(s.items.map { it.id }.toSet())) }
}

/** After the list changed: what it does not show any more is not picked any more. */
internal fun UiState.pruned(): UiState {
    val s = selection ?: return this
    val picked = items.map { it.id }.filter { it in s.picked }.toSet()
    return copy(selection = Selection(picked, s.dropped + s.picked.size - picked.size))
}

fun AppViewModel.addFavorites(): Job = launch {
    val ids = state.value.selection?.picked.orEmpty()
    if (ids.isEmpty()) return@launch
    call({ if (it.code == ErrorCode.INVALID) Texts.FAVORITES_FULL else AppViewModel.messageOf(it) }) {
        backend.setFavorites(ids.toList(), true)
    } ?: return@launch
    tell(TransferTexts.FAVORITES)
    toVault()
}

// The trash.

/** One item goes without a question, as from its screen; several wait for a yes that knows the vaults and who loses them. */
fun AppViewModel.askTrash(): Job = launch {
    val ids = state.value.selection?.picked.orEmpty().toList()
    if (ids.size < 2) return@launch trash(this, ids)
    val plan = call { backend.planTrash(ids) } ?: return@launch
    if (plan.items.isEmpty()) {
        tell(TransferTexts.nothingToTrash(plan.stays), Notice.Kind.ERROR)
    } else {
        show { it.copy(confirm = TrashConfirm(plan)) }
    }
}

/** Moves the items to the trash and says what had to stay. */
internal suspend fun AppViewModel.trash(a: AppViewModel.Action, ids: List<String>): Unit = with(a) {
    if (ids.isEmpty()) return
    val r = call { backend.trashItems(ids) } ?: return
    if (r.kept.isEmpty()) tell(TransferTexts.trashed(ids.size)) else tell(TransferTexts.kept(r.kept), Notice.Kind.ERROR)
    toVault()
}

// Moving and copying.

/** Opens the screen that moves the picked items, or the item shown. */
fun AppViewModel.openTransfer(): Job = launch {
    val s = state.value
    val item = s.item
    val items = if (item != null) {
        listOf(TransferState.Item(item.id, item.title, vaultName(item.vaultId)))
    } else {
        val picked = s.selection?.picked.orEmpty()
        s.items.filter { it.id in picked }.map { TransferState.Item(it.id, it.title, vaultName(it.id.substringBefore(':'))) }
    }
    if (items.isEmpty()) return@launch
    goTo(Screen.Transfer) { it.copy(transfer = TransferState(items, item?.id), selection = s.selection) }
    loadPlan(this)
}

private fun AppViewModel.vaultName(id: String) = state.value.overview?.vaults?.firstOrNull { it.id == id }?.name.orEmpty()

private fun AppViewModel.Action.transfer(change: (TransferState) -> TransferState) =
    show { it.copy(transfer = it.transfer?.let(change)) }

private suspend fun AppViewModel.loadPlan(a: AppViewModel.Action): Unit = with(a) {
    val t = state.value.transfer ?: return
    val plan = call { backend.planTransfer(t.open, t.move) } ?: return
    transfer { if (it.open == t.open && it.move == t.move) it.copy(plan = plan) else it }
}

fun AppViewModel.reloadPlan(): Job = launch { loadPlan(this) }

/** Moving or copying. */
fun AppViewModel.setMoves(move: Boolean): Job = launch {
    if (state.value.transfer?.move == move) return@launch
    transfer { it.copy(move = move, plan = null) }
    loadPlan(this)
}

fun AppViewModel.chooseTarget(vaultId: String) {
    action().transfer { it.copy(vaultId = vaultId) }
}

/** Opens the form of a new vault, which comes back here. */
fun AppViewModel.newTarget() {
    val s = state.value
    action().goTo(Screen.NewVault) { it.copy(transfer = s.transfer, selection = s.selection) }
}

/** Back from the form; a vault created there is a target now. */
internal fun AppViewModel.backToTransfer() {
    val s = state.value
    val t = s.transfer ?: return
    if (action().goTo(Screen.Transfer) { it.copy(transfer = t.copy(plan = null), selection = s.selection) }) reloadPlan()
}

fun AppViewModel.startTransfer(): Job = launch {
    val target = state.value.transfer?.target ?: return@launch
    runSteps(this, target, target.steps)
}

/** Once more with what is still to go; the readers that were shown are still the only ones the user agreed to. */
fun AppViewModel.retryTransfer(): Job = launch {
    val t = state.value.transfer ?: return@launch
    val r = t.result ?: return@launch
    runSteps(this, r.target, r.target.steps.map { step -> step.filter { it in t.open } }.filter { it.isNotEmpty() })
}

fun AppViewModel.stopTransfer() {
    action().transfer { it.copy(run = it.run?.copy(stopping = true)) }
}

/**
 * Runs the [steps] one after the other until one breaks off, the user stops it or leaves the screen (the alarm), or the app is
 * locked; then the lock screen says so ([UiState.locked]).
 */
private suspend fun AppViewModel.runSteps(a: AppViewModel.Action, target: TransferTarget, steps: List<List<String>>): Unit = with(a) {
    val t = state.value.transfer ?: return
    if (t.run != null) return
    val places = t.places.toMutableMap()
    val total = steps.sumOf { it.size }
    var last = TransferResult(code = "", retry = true)
    var done = 0
    val shown = { state.value.transfer?.items === t.items }
    for (step in steps) {
        if (!shown() || state.value.transfer?.run?.stopping == true) break
        transfer { it.copy(run = TransferState.Run(target.name, done, total), result = null) }
        last = try {
            withContext(io) { backend.transferItems(step, target.vaultId, t.moves, target.shown) }
        } catch (e: BackendException) {
            TransferResult(code = e.code.code, retry = true) // nothing was tried
        }
        if (!live) return
        for (i in last.items) {
            // A step that broke off says "source" also for an item it did not get to; the copy of an earlier one is there all the same.
            if (last.code.isEmpty() || i.place != "source" || places[i.id]?.copied != true) {
                places[i.id] = TransferState.Placed(i.place, i.open, target.name)
            }
        }
        if (last.code.isNotEmpty()) break
        done += step.size
    }
    val rest = steps.flatten().filter { places[it]?.open != false }
    if (rest.isEmpty() && places.values.all { it.place == "target" && it.vault == target.name }) {
        tell(TransferTexts.done(places.size, target.name))
        if (shown()) leaveTransfer(this, t.copy(places = places))
        return
    }
    if (!shown()) return say(TransferTexts.interrupted(t.moves), Notice.Kind.ERROR)
    val now = t.copy(open = rest, places = places, run = null, result = null)
    if (last.code == ErrorCode.CHANGED.code && rest.isNotEmpty()) {
        transfer { now.copy(plan = null, before = target) }
        loadPlan(this)
        return
    }
    val code = last.code.ifEmpty { null }?.let(ErrorCode::of)
    transfer { now.copy(result = TransferState.Result(target, code, last.retry && rest.isNotEmpty())) }
}

/** Back: a running transfer stops after its step; else the screen closes, with the selection if nothing was done. */
internal fun AppViewModel.backFromTransfer(a: AppViewModel.Action): Unit = with(a) {
    val t = state.value.transfer ?: return toVault()
    if (t.run != null) stopTransfer() else leaveTransfer(this, t)
}

private fun AppViewModel.leaveTransfer(a: AppViewModel.Action, t: TransferState): Unit = with(a) {
    when {
        t.from != null && !(t.moves && t.moved) -> open(t.from)
        !t.moved -> show { it.copy(screen = Screen.Vault, transfer = null) }
        else -> toVault()
    }
}
