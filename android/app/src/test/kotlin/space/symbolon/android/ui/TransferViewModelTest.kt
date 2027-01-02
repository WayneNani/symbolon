package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.ItemSummary
import space.symbolon.android.core.KeptItem
import space.symbolon.android.core.SetupAgain
import space.symbolon.android.core.SourceVault
import space.symbolon.android.core.StayingItem
import space.symbolon.android.core.TransferResult
import space.symbolon.android.core.TransferTarget
import space.symbolon.android.core.TransferredItem
import space.symbolon.android.core.TrashPlan
import space.symbolon.android.core.VaultReader
import space.symbolon.android.ui.FakeBackend.Companion.householdVault

/** Selecting, moving, copying and deleting several items (spec/04 §5.1): what was shown counts, and the rest is named. */
@OptIn(ExperimentalCoroutinesApi::class)
class TransferViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private val bob = VaultReader("bob", "Bob")
    private val b = FakeBackend(withTotp = false).apply {
        vaults = vaults + householdVault
        more = listOf("Bank", "Forum").mapIndexed { i, t -> ItemSummary("v:${i + 2}", t, "", "login", emptyList(), "", false) }
        // Two steps, and Bob reads the target.
        target = { it.copy(steps = it.steps.flatMap { s -> s.chunked(2) }, shown = listOf("bob"), readers = listOf(bob)) }
    }
    private val vm by lazy { AppViewModel(b, dispatcher, now = { 0 }) }
    private val state get() = vm.state.value
    private val transfer get() = state.transfer!!

    /** What was written. */
    private val writes get() = b.calls.filter { it.substringBefore(' ') in setOf("move", "copy", "trash", "favorite") }

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            advanceUntilIdle()
            go { unlock() }
            assertEquals(3, state.items.size)
            body()
        } finally {
            vm.viewModelScope.cancel()
        }
    }

    private fun TestScope.go(f: AppViewModel.() -> Unit) {
        vm.f()
        advanceUntilIdle()
    }

    /** All three items, with the household chosen. */
    private fun TestScope.chosen() {
        vm.pickAll()
        go { openTransfer() }
        vm.chooseTarget("h")
    }

    private fun item(id: String, place: String, open: Boolean = false) = TransferredItem(id, place, open)

    private fun notes() = TransferTexts.outcome(transfer).map { it.title }

    @Test
    fun theSelectionHoldsOnlyWhatTheListShows() = test {
        vm.togglePicked("v:1")
        vm.togglePicked("v:2")
        vm.togglePicked("v:1")
        assertEquals(Selection(setOf("v:2")), state.selection)
        vm.pickAll()
        assertEquals(setOf("v:1", "v:2", "v:3"), state.selection!!.picked)
        go { search("Bank") }
        assertEquals(Selection(setOf("v:2"), dropped = 2), state.selection)
        vm.togglePicked("v:2")
        assertEquals(Selection(), state.selection)
        vm.back()
        assertNull(state.selection)
        assertEquals(Screen.Vault, state.screen)
        vm.startSelection()
        go { addFavorites() }
        go { askTrash() }
        go { openTransfer() }
        assertEquals(Selection(), state.selection)
        assertTrue(writes.isEmpty())
    }

    @Test
    fun theSelectionBecomesFavourites() = test {
        vm.pickAll()
        b.favoritesFail = ErrorCode.INVALID
        go { addFavorites() }
        assertEquals(Texts.FAVORITES_FULL, state.message)
        b.favoritesFail = ErrorCode.UNAVAILABLE
        go { addFavorites() }
        assertEquals(AppViewModel.messageOf(ErrorCode.UNAVAILABLE), state.message)
        assertEquals(3, state.selection!!.picked.size)
        b.favoritesFail = null
        go { addFavorites() }
        assertEquals(listOf("favorite [v:1, v:2, v:3] true"), writes)
        assertEquals(TransferTexts.FAVORITES, state.message)
        assertNull(state.selection)
    }

    /** An agent request that is waiting does not take the selection away. */
    @Test
    fun noRequestInterruptsASelection() = test {
        vm.startSelection()
        b.agents = listOf(FakeBackend.proxyRequest)
        go { syncNow() }
        assertEquals(Screen.Vault, state.screen)
        assertEquals(Selection(), state.selection)
    }

    @Test
    fun oneItemGoesToTheTrashWithoutAQuestionAndSeveralAfterOne() = test {
        vm.togglePicked("v:2")
        go { askTrash() }
        assertNull(state.confirm)
        assertEquals("1 Eintrag liegt im Papierkorb.", state.message)
        vm.pickAll()
        go { askTrash() }
        assertEquals(TrashConfirm(TrashPlan(listOf("v:1", "v:3"), sources = listOf(SourceVault("v", "Persönlich", 2)))), state.confirm)
        assertEquals(listOf("trash [v:2]"), writes)
        vm.dismissConfirm()
        assertEquals(2, state.selection!!.picked.size)
        go { askTrash() }
        b.kept = listOf(KeptItem("v:3", "Forum", "write-lost"))
        go { confirm() }
        assertEquals(listOf("trash [v:2]", "trash [v:1, v:3]"), writes)
        assertEquals("Nicht alles kam in den Papierkorb. „Forum“: ${AppViewModel.messageOf(ErrorCode.WRITE_LOST)}", state.message)
        assertEquals(Notice.Kind.ERROR, state.notice!!.kind)
        assertNull(state.selection)
    }

    /** Only what the question named goes. */
    @Test
    fun theQuestionNamesWhoLosesTheItems() = test {
        val plan = TrashPlan(listOf("v:1", "v:2"), listOf(StayingItem("h:1", "Strom", "read-only")),
            listOf(SourceVault("v", "Persönlich", 1), SourceVault("h", "Haushalt", 1)), listOf("Bob"))
        b.trashPlan = plan
        vm.pickAll()
        go { askTrash() }
        val (title, body, action) = TransferTexts.question(state.confirm as TrashConfirm)
        assertEquals("2 Einträge in den Papierkorb?", title)
        assertEquals("2 in den Papierkorb", action)
        assertEquals("Gelöscht werden 1 aus „Persönlich“ und 1 aus „Haushalt“. Zurückholen geht 30 Tage lang, einzeln.\n\n" +
            "Bob hat die geteilten Einträge danach auch nicht mehr.\n\nBleibt, wo es ist: „Strom“ (nur lesen)", body)
        go { confirm() }
        assertEquals(listOf("trash [v:1, v:2]"), writes)
    }

    @Test
    fun nothingThatMayGoToTheTrashIsSaid() = test {
        b.trashPlan = TrashPlan(stays = listOf(StayingItem("v:1", "Mail", "read-only")))
        vm.pickAll()
        go { askTrash() }
        assertNull(state.confirm)
        assertEquals("Nichts davon kann in den Papierkorb. Bleibt, wo es ist: „Mail“ (nur lesen)", state.message)
    }

    /** No target is chosen beforehand, and every step says who was shown. */
    @Test
    fun movesStepByStepWhatWasShown() = test {
        vm.pickAll()
        go { openTransfer() }
        assertEquals(Screen.Transfer, state.screen)
        assertEquals("", transfer.vaultId)
        assertEquals("Verschieben", TransferTexts.go(transfer.moves, transfer.target))
        go { startTransfer() }
        assertTrue(writes.isEmpty())
        vm.chooseTarget("h")
        assertEquals("3 nach „Haushalt“ verschieben", TransferTexts.go(transfer.moves, transfer.target))
        go { startTransfer() }
        assertEquals(listOf("move [v:1, v:2] h [bob]", "move [v:3] h [bob]"), writes)
        assertEquals("3 Einträge sind jetzt in „Haushalt“", state.message)
        assertEquals(Screen.Vault, state.screen)
        assertNull(state.selection)
        assertTrue(state.items.isEmpty())
    }

    @Test
    fun copiesOneItemAndComesBackToIt() = test {
        go { open("v:1") }
        go { openTransfer() }
        assertEquals(listOf(TransferState.Item("v:1", "Mail", "Persönlich")), transfer.items)
        go { setMoves(false) }
        go { setMoves(false) }
        assertEquals(listOf("plan [v:1] true", "plan [v:1] false"), b.calls.filter { it.startsWith("plan") })
        vm.chooseTarget("h")
        assertEquals("Nach „Haushalt“ kopieren", TransferTexts.go(transfer.moves, transfer.target))
        go { back() }
        assertEquals(Screen.Item("v:1"), state.screen)
        go { openTransfer() }
        go { setMoves(false) }
        vm.chooseTarget("h")
        go { startTransfer() }
        assertEquals(listOf("copy [v:1] h [bob]"), writes)
        assertEquals(Screen.Item("v:1"), state.screen)
    }

    @Test
    fun whatMayOnlyBeReadIsCopied() = test {
        b.vaults = b.vaults.map { it.copy(writable = it.id == "h") }
        chosen()
        assertTrue(transfer.move)
        assertFalse(transfer.moves)
        go { startTransfer() }
        assertEquals(listOf("copy [v:1, v:2] h [bob]", "copy [v:3] h [bob]"), writes)
    }

    /** Back keeps the selection as long as nothing was done; a new vault comes back as a target that is not chosen. */
    @Test
    fun comesBackWithTheSelection() = test {
        b.vaults = b.vaults.take(1)
        vm.pickAll()
        go { openTransfer() }
        assertTrue(transfer.plan!!.targets.isEmpty())
        vm.newTarget()
        assertEquals(Screen.NewVault, state.screen)
        go { back() }
        assertEquals(Screen.Transfer, state.screen)
        vm.newTarget()
        go { createVault("Haushalt", "shared") }
        assertEquals(Screen.Transfer, state.screen)
        assertEquals(listOf("Haushalt"), transfer.plan!!.targets.map { it.name })
        assertNull(transfer.target)
        go { back() }
        assertEquals(Screen.Vault, state.screen)
        assertEquals(3, state.selection!!.picked.size)
    }

    /** Somebody else reads the vault by now: nothing of the step was written, and only a new yes goes on. */
    @Test
    fun asksAgainWhenSomebodyElseReadsTheVault() = test {
        chosen()
        b.answers += { TransferResult(listOf(item("v:1", "target"), item("v:2", "target")), "", true) }
        b.answers += {
            val old = b.target
            b.target = { old(it).copy(shown = listOf("bob", "dave"), readers = listOf(bob, VaultReader("dave", "Dave"))) }
            TransferResult(listOf(item("v:3", "source", open = true)), "changed", false)
        }
        go { startTransfer() }
        assertEquals(2, writes.size)
        assertNull(transfer.result)
        assertEquals(listOf("v:3"), transfer.open)
        assertEquals("Seit eben liest auch Dave mit.", TransferTexts.changed(transfer.before!!, transfer.target))
        assertEquals("2 von 3 sind schon in „Haushalt“, der Rest wartet.", TransferTexts.waiting(transfer, "Haushalt"))
        assertEquals("Nach „Haushalt“ verschieben", TransferTexts.go(transfer.moves, transfer.target))
        go { startTransfer() }
        assertEquals("move [v:3] h [bob, dave]", writes.last())
        assertEquals("3 Einträge sind jetzt in „Haushalt“", state.message)
    }

    /** A break-off names what is where; the retry takes only the rest and the readers that were shown. */
    @Test
    fun goesOnWithTheRest() = test {
        chosen()
        b.answers += { TransferResult(listOf(item("v:1", "target"), item("v:2", "both", open = true)), "unavailable", true) }
        go { startTransfer() }
        assertEquals(listOf("v:2", "v:3"), transfer.open)
        assertEquals(ErrorCode.UNAVAILABLE, transfer.result!!.code)
        assertEquals(listOf("1 Eintrag ist jetzt in „Haushalt“", "1 Eintrag liegt jetzt in beiden Tresoren",
            "1 Eintrag liegt noch am alten Ort"), notes())
        go { retryTransfer() }
        assertEquals(listOf("move [v:1, v:2] h [bob]", "move [v:2] h [bob]", "move [v:3] h [bob]"), writes)
        assertEquals("3 Einträge sind jetzt in „Haushalt“", state.message)
    }

    /** Items that left their vault between the break-off and the retry end it: nothing stays to be tried for ever. */
    @Test
    fun theRetryEndsWithoutTheItems() = test {
        chosen()
        b.answers += { TransferResult(listOf(item("v:1", "both", open = true), item("v:2", "source", open = true)), "write-lost", true) }
        b.answers += { TransferResult(listOf(item("v:1", "gone"), item("v:2", "gone")), "", true) }
        go { startTransfer() }
        // The copy is saved, so the reason does not say that nothing was.
        assertEquals("Dieser Tresor nimmt keine Änderungen von dir mehr an.", TransferTexts.broke(transfer.result!!.code))
        go { retryTransfer() }
        assertEquals(emptyList<String>(), transfer.open)
        assertFalse(transfer.result!!.retry)
        assertEquals(listOf("1 Eintrag ist jetzt in „Haushalt“", "2 Einträge liegen nicht mehr am alten Ort"), notes())
        assertTrue(TransferTexts.outcome(transfer).last().text.endsWith("\nSieh auch im Papierkorb nach."))
    }

    /** A retry that fails before it writes, or has to ask again, does not make the app forget the copy of the first try. */
    @Test
    fun aFailedRetryForgetsNoCopy() = test {
        go { open("v:1") }
        for ((place, note) in listOf("both" to "1 Eintrag liegt jetzt in beiden Tresoren", "unknown" to "1 Eintrag liegt wahrscheinlich schon in „Haushalt“")) {
            go { openTransfer() }
            vm.chooseTarget("h")
            b.answers += { TransferResult(listOf(item("v:1", place, open = true)), "unavailable", true) }
            for (code in listOf("unavailable", "changed")) b.answers += { TransferResult(listOf(item("v:1", "source", open = true)), code, true) }
            go { startTransfer() }
            assertEquals(listOf(note), notes())
            go { retryTransfer() }
            assertEquals(listOf(note), notes())
            go { retryTransfer() }
            assertEquals("Kopien können schon in „Haushalt“ liegen.", TransferTexts.waiting(transfer, transfer.before!!.name))
            go { back() }
            if (state.item == null) go { open("v:1") }
        }
    }

    /** A retry that went through is believed: here the copy is gone, and the original is the last one. */
    @Test
    fun aRetryThatWentThroughIsBelieved() = test {
        go { open("v:1") }
        go { openTransfer() }
        vm.chooseTarget("h")
        b.answers += { TransferResult(listOf(item("v:1", "both", open = true)), "unavailable", true) }
        b.answers += { TransferResult(listOf(item("v:1", "source", open = true)), "", true) }
        go { startTransfer() }
        go { retryTransfer() }
        assertEquals(listOf("1 Eintrag liegt noch am alten Ort"), notes())
    }

    @Test
    fun theReasonNeverSaysThatNothingWasSaved() {
        for (c in ErrorCode.entries) assertFalse(c.code, "nichts gespeichert" in TransferTexts.broke(c))
    }

    /** The chosen vault is gone: the app asks for another one and still says what is in the first. */
    @Test
    fun asksForAnotherVaultWhenTheChosenOneIsGone() = test {
        chosen()
        b.answers += { TransferResult(listOf(item("v:1", "target"), item("v:2", "target")), "", true) }
        b.answers += {
            b.vaults = b.vaults.map { if (it.id == "h") it.copy(id = "n", name = "Neu") else it }
            throw BackendException(ErrorCode.CHANGED)
        }
        go { startTransfer() }
        assertNull(transfer.target)
        assertEquals("Eben hat sich etwas geändert. Sieh es dir noch einmal an.", TransferTexts.changed(transfer.before!!, null))
        assertEquals("2 von 3 sind schon in „Haushalt“, der Rest wartet.", TransferTexts.waiting(transfer, transfer.before!!.name))
        vm.chooseTarget("n")
        b.answers += { TransferResult(listOf(item("v:3", "target")), "", true) }
        go { startTransfer() }
        assertEquals(listOf("2 Einträge sind jetzt in „Haushalt“", "1 Eintrag ist jetzt in „Neu“"), notes())
    }

    /** The places that need a look keep the screen open, and nothing is offered again that would make a second copy. */
    @Test
    fun namesWhatNeedsALook() = test {
        chosen()
        b.answers += { TransferResult(listOf(item("v:1", "target"), item("v:2", "newer")), "", true) }
        b.answers += { TransferResult(listOf(item("v:3", "unknown")), "saved-unread", false) }
        go { startTransfer() }
        assertFalse(transfer.result!!.retry)
        assertEquals("", TransferTexts.broke(transfer.result!!.code))
        assertEquals(listOf("1 Eintrag ist jetzt in „Haushalt“", "1 Eintrag liegt jetzt in beiden Tresoren",
            "1 Eintrag liegt wahrscheinlich schon in „Haushalt“"), notes())
        go { back() }
        assertEquals(Screen.Vault, state.screen)
        assertNull(state.selection)
    }

    @Test
    fun aFullServerLeavesTheRest() = test {
        chosen()
        b.answers += { throw BackendException(ErrorCode.STORAGE_FULL) }
        go { startTransfer() }
        assertEquals(TransferTexts.FULL, TransferTexts.broke(transfer.result!!.code))
        assertEquals(listOf("3 Einträge liegen noch am alten Ort"), notes())
        go { back() }
        assertEquals(3, state.selection!!.picked.size) // as before: everything is still at the old place
        chosen()
        b.answers += { throw BackendException(ErrorCode.STORAGE_FULL) }
        go { startTransfer() }
        go { openTrash() }
        assertEquals(Screen.Trash, state.screen)
        assertNull(state.transfer)
    }

    /** "Anhalten" and back end the transfer after the step that runs. */
    @Test
    fun stopsAfterTheStep() = test {
        chosen()
        b.duringCall = {
            b.duringCall = {}
            assertEquals(TransferState.Run("Haushalt", 0, 3), transfer.run)
            vm.back()
            assertTrue(transfer.run!!.stopping)
        }
        go { startTransfer() }
        assertEquals(listOf("move [v:1, v:2] h [bob]"), writes)
        assertEquals(listOf("2 Einträge sind jetzt in „Haushalt“", "1 Eintrag liegt noch am alten Ort"), notes())
        assertTrue(transfer.result!!.retry)
    }

    /** Whoever goes to the alarm in the middle stays there and reads that the rest did not go. */
    @Test
    fun leavingTheScreenStopsToo() = test {
        chosen()
        b.duringCall = {
            b.duringCall = {}
            vm.openNewVault()
        }
        go { startTransfer() }
        assertEquals(1, writes.size)
        assertEquals(Screen.NewVault, state.screen)
        assertEquals(TransferTexts.interrupted(true), state.message)
    }

    /** After a lock a fixed message stands on the lock screen: no name, no number, and nothing to try again. */
    @Test
    fun aLockLeavesAFixedMessage() = test {
        for (move in listOf(true, false)) {
            if (state.screen == Screen.Locked) go { unlock() }
            chosen()
            go { setMoves(move) }
            b.duringCall = {
                b.duringCall = {}
                b.lock()
            }
            go { startTransfer() }
            assertEquals(Screen.Locked, state.screen)
            assertEquals(TransferTexts.interrupted(move), state.message)
            assertEquals(Notice.Kind.ERROR, state.notice!!.kind)
            assertNull(state.transfer)
        }
        assertEquals(2, writes.size)
    }

    @Test
    fun textsOfATarget() {
        val alone = TransferTarget("h", "Haushalt", "", false, "", listOf(listOf("v:1")), machines = 0, noReturn = false)
        assertEquals("nur du", TransferTexts.audience(alone))
        assertEquals("", TransferTexts.readers(alone))
        assertEquals(emptyList<String>(), TransferTexts.limits(alone))
        assertEquals("nur lesen", TransferTexts.audience(alone.copy(blocked = "read-only")))
        assertEquals("2 Dienste", TransferTexts.audience(alone.copy(machines = 2)))
        assertEquals("1 Dienst kann danach alles in diesen Einträgen lesen", TransferTexts.readers(alone.copy(machines = 1)))
        val family = alone.copy(owner = "Bob", readers = listOf(bob, VaultReader("c", "Carol")), machines = 1,
            until = "2027-03-01T12:00:00Z", noReturn = true)
        assertEquals("3 Personen · 1 Dienst", TransferTexts.audience(family))
        assertEquals("Bob, Carol und 1 Dienst können danach alles in diesen Einträgen lesen", TransferTexts.readers(family))
        assertEquals(listOf("Der Tresor gehört Bob. Nimmt Bob dir den Zugriff, hast du sie nicht mehr.", "Dein Zugriff endet am 01.03.2027.",
            "Aus diesem Tresor bekommst du sie nicht wieder heraus."), TransferTexts.limits(family))
        assertEquals("Der Tresor gehört der Organisation „Verein“. Nimmt sie dir den Zugriff, hast du sie nicht mehr.",
            TransferTexts.limits(alone.copy(owner = "Verein", ofOrg = true)).single())
        assertEquals("Bob hat diese Einträge danach nicht mehr", TransferTexts.losers(listOf("Bob")))
        assertEquals("Danach neu einrichten: KI-Agent „A“, SSH-Schlüssel „S“, eigene Ausfüll-Reihenfolge von „T“ und Dienste, die „M“ lesen.",
            TransferTexts.setup(listOf("agent" to "A", "ssh-key" to "S", "auto-type" to "T", "machines" to "M").map { (k, n) -> SetupAgain(k, n) }))
        assertEquals("Ältere Versionen bleiben 30 Tage im Papierkorb von „Persönlich“.",
            TransferTexts.versions(alone.copy(sources = listOf(SourceVault("v", "Persönlich", 1)))))
        assertEquals("Eben hat sich etwas geändert. Sieh es dir noch einmal an.", TransferTexts.changed(alone, alone))
        assertEquals("Seit eben lesen auch Bob und Carol mit.", TransferTexts.changed(alone, family))
        assertEquals("Es wurde noch nichts übertragen.", TransferTexts.waiting(TransferState(emptyList(), null), "Haushalt"))
        assertEquals("Zugriff im Notfall: Bob und Carol.", TransferTexts.emergency(alone.copy(emergency = listOf("Bob", "Carol"))))
        assertEquals("1 Eintrag abgewählt, weil die Liste ihn nicht mehr zeigt", TransferTexts.dropped(1))
        for (r in listOf("there", "read-only", "no-copies", "stopped", "unsupported")) assertFalse(r, TransferTexts.reason(r) == r)
    }
}
