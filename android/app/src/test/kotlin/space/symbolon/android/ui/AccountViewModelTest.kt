package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
import java.time.ZoneOffset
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
import space.symbolon.android.core.Blocker
import space.symbolon.android.core.Deletion
import space.symbolon.android.core.DeviceInfo
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.RequestDraft
import space.symbolon.android.core.RequestField
import space.symbolon.android.ui.FakeBackend.Companion.answer
import space.symbolon.android.ui.FakeBackend.Companion.pastAccess
import space.symbolon.android.ui.FakeBackend.Companion.sheet

/** The own account, its devices and its requests: only what the screen shows is confirmed, removed, taken or ended. */
@OptIn(ExperimentalCoroutinesApi::class)
class AccountViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private val b = FakeBackend(withTotp = false)
    private val vm by lazy { AppViewModel(b, dispatcher, now = { 0 }) }
    private val state get() = vm.state.value
    private val laptop = DeviceInfo("d2", "Laptop", "device", "software", false)

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            b.unlock()
            go {}
            body()
        } finally {
            vm.viewModelScope.cancel()
        }
    }

    private fun TestScope.go(f: AppViewModel.() -> Unit) {
        vm.f()
        advanceUntilIdle()
    }

    /** Runs [f] while the next call of the core runs. */
    private fun meanwhile(f: () -> Unit) {
        b.duringCall = {
            b.duringCall = {}
            f()
        }
    }

    private fun called(prefix: String) = b.calls.any { it.startsWith(prefix) }

    // The menu.

    @Test
    fun backLeadsToTheTabWhereItCameFrom() = test {
        go { openMenu(Screen.Group.SHARING) }
        assertEquals(1, state.answers)
        val tabs = mapOf<Screen.Group, List<AppViewModel.() -> Unit>>(
            Screen.Group.SHARING to listOf({ openContacts() }, { openOrgs() }, { openLinks() }),
            Screen.Group.SECURITY to listOf({ openEmergency() }, { openAlerts() }, { openAgents() }),
            Screen.Group.ACCOUNT to listOf({ openDevices() }, { openTrash() }),
        )
        for ((group, pages) in tabs) {
            go { openMenu(group) }
            for (open in pages) {
                vm.open()
                testScheduler.runCurrent() // the agents' page asks again and again: it never gets idle
                assertTrue(state.screen !is Screen.Menu)
                go { back() }
                assertEquals(Screen.Menu(group), state.screen)
            }
        }
        assertEquals(AccountState(), state.account)
        b.requestError = ErrorCode.UNKNOWN // a server without requests
        go { back() }
        assertEquals(Screen.Vault, state.screen)
        go { openMenu(Screen.Group.ACCOUNT) }
        assertNull(state.message)
        go { back() }
        go { openTrash() }
        go { back() }
        assertEquals(Screen.Vault, state.screen)
    }

    // The confirmation without another device (spec/05 CF-5).

    private fun TestScope.alone(own: String = "exact") {
        b.confirmed = false
        b.past = pastAccess.copy(own = own)
        go { openAlone() }
        assertEquals(AccountScreen.Alone, state.screen)
        assertEquals(b.past, state.account.history)
    }

    @Test
    fun confirmsByTheHistoryOnlyWithTheTick() = test {
        alone("unwitnessed")
        go { confirmAlone() }
        assertFalse(called("alone"))
        go { setRecognised(true) }
        go { confirmAlone() }
        assertTrue("alone h1 unwitnessed" in b.calls)
        assertEquals(AccountTexts.CONFIRMED, state.message)
        assertEquals(Screen.Vault, state.screen)
        assertEquals("confirmed", state.sync?.device)
        assertEquals(AccountState(), state.account)
    }

    @Test
    fun aHistoryTheLogDoesNotSupportConfirmsNothing() {
        for (own in listOf("contradicted", "unknown", "new-verdict")) {
            assertFalse(own, pastAccess.copy(own = own).confirmable)
            assertTrue(own, AccountTexts.verdict(pastAccess.copy(own = own)) != null)
        }
        test {
            alone("contradicted")
            go { setRecognised(true) }
            go { confirmAlone() }
            assertFalse(called("alone"))
        }
    }

    @Test
    fun aNewStateIsReadAnew() = test {
        alone()
        go { setRecognised(true) }
        b.past = pastAccess.copy(head = "h2")
        go { confirmAlone() }
        assertFalse(b.confirmed)
        assertEquals("h2", state.account.history?.head)
        assertFalse(state.account.recognised)
        assertEquals(AccountTexts.HISTORY_CHANGED, state.sharing.problem)
        go { confirmAlone() }
        assertEquals(1, b.calls.count { it.startsWith("alone") })
    }

    // Devices and recovery codes.

    @Test
    fun removesADeviceAfterThePreview() = test {
        go { openDevices() }
        assertEquals(AccountScreen.Devices, state.screen)
        go { askRemoveDevice(state.value.report!!.devices[0]) } // this one
        assertNull(state.confirm)
        go { askRemoveDevice(laptop.copy(id = "d9")) }
        assertNull(state.confirm)
        go { askRemoveDevice(laptop) }
        val (title, body, action) = AccountTexts.question(state.confirm as AccountConfirm)
        assertEquals("„Laptop“ entfernen?", title)
        assertTrue(body, body.contains("Persönlich, Haushalt") && body.contains("212 Einträge"))
        assertEquals("Entfernen", action)
        assertFalse(called("remove-device"))
        go { confirm() }
        assertTrue("remove-device d2" in b.calls)
        assertEquals(listOf("Emulator"), state.report!!.devices.map { it.name })
        assertEquals(AccountTexts.REMOVED, state.message)
    }

    @Test
    fun renamesADeviceAndKeepsItsNameInTheLog() = test {
        go { openDevices() }
        vm.askRenameDevice(laptop)
        val c = state.confirm as AccountConfirm
        assertEquals("Laptop", c.input?.text)
        assertEquals("Umbenennen", AccountTexts.question(c).first)
        go { confirm("Altes Notebook") }
        assertTrue("rename-device d2 Altes Notebook" in b.calls)
        val renamed = state.report!!.devices[1]
        assertEquals(laptop.copy(name = "Altes Notebook", registered = "Laptop"), renamed)
        go { askRemoveDevice(renamed) }
        assertTrue(AccountTexts.question(state.confirm as AccountConfirm).second.startsWith("Eingetragen als „Laptop“.\n\n"))
        vm.dismissConfirm()
        vm.back()
        vm.askRenameDevice(renamed)
        assertNull(state.confirm)
    }

    @Test
    fun aQuestionDoesNotFollowToAnotherScreen() = test {
        go { openDevices() }
        meanwhile { vm.back() }
        go { askRemoveDevice(laptop) }
        assertEquals(Screen.Vault, state.screen)
        assertNull(state.confirm)
    }

    private fun TestScope.newCodes() {
        go { openDevices() }
        go { newCodes() }
        assertEquals(AccountScreen.NewCodes, state.screen)
        assertEquals(sheet, state.account.codes)
    }

    @Test
    fun newCodesHoldAfterOneWasTypedBack() = test {
        newCodes()
        go { confirmCodes("falsch") }
        assertEquals(AccountTexts.wrongCode(2), state.message)
        assertEquals(sheet, state.account.codes)
        go { confirmCodes(sheet.codes[9]) }
        assertEquals(AccountScreen.Devices, state.screen)
        assertNull(state.account.codes)
        assertEquals(AccountTexts.CODES_STORED, state.message)
        assertEquals(10, state.report?.recoveryCodes?.remaining)
    }

    /** Whoever wrote the codes down has to know whether they count: three wrong ones, leaving, a failure, a lock. */
    @Test
    fun theFateOfTheCodesIsSaid() = test {
        newCodes()
        repeat(3) { go { confirmCodes("falsch") } }
        assertEquals(AccountTexts.CODES_KEPT, state.message)
        assertNull(state.account.codes)
        newCodes()
        go { back() }
        assertEquals(AccountScreen.Devices, state.screen)
        assertEquals(AccountTexts.CODES_KEPT, state.message)
        assertTrue("discard-codes" in b.calls)
        newCodes()
        b.codesError = ErrorCode.UNAVAILABLE
        go { confirmCodes(sheet.codes[0]) }
        assertTrue(state.message, state.message!!.endsWith(AccountTexts.CODES_OPEN))
        assertNull(state.account.codes)
        b.codesError = ErrorCode.NOT_STORED
        newCodes()
        go { confirmCodes(sheet.codes[0]) }
        assertEquals(AppViewModel.messageOf(ErrorCode.NOT_STORED), state.message)
        newCodes()
        b.lock()
        go {}
        assertEquals(AccountTexts.CODES_LOCKED, state.message)
    }

    /** The core locked before the answer was read: the codes hold all the same. */
    @Test
    fun aLockDoesNotCallStoredCodesDropped() = test {
        newCodes()
        meanwhile { b.lock() }
        go { confirmCodes(sheet.codes[0]) }
        assertTrue("codes" in b.calls)
        assertEquals(Screen.Locked, state.screen)
        assertEquals(AccountTexts.CODES_STORED, state.message)
    }

    @Test
    fun codesThatCameTooLateAreDropped() = test {
        go { openDevices() }
        meanwhile { vm.back() }
        go { newCodes() }
        assertEquals(Screen.Vault, state.screen)
        assertNull(state.account.codes)
        assertTrue("discard-codes" in b.calls)
    }

    // The deletion.

    @Test
    fun deletesOnlyWithTheTypedName() = test {
        go { openDevices() }
        go { askDeleteAccount() }
        assertEquals("alice", state.confirm?.input?.expected)
        for (typed in listOf("", "Alice", "alice ")) go { confirm(typed) }
        assertFalse(called("delete"))
        go { confirm("alice") }
        assertTrue("delete alice" in b.calls)
        assertEquals(LOCKED_NEW, state.says(null))
        assertEquals(AccountTexts.DELETED, state.message)
    }

    @Test
    fun whatStopsTheDeletionIsNamed() = test {
        b.refusal = Deletion(false, listOf(Blocker("Haushalt"), Blocker("Familie")), "", false)
        go { openDevices() }
        go { askDeleteAccount() }
        go { confirm("alice") }
        assertEquals(AccountScreen.Devices, state.screen)
        assertTrue(state.sharing.problem, state.sharing.problem!!.contains("Haushalt, Familie"))
        val early = AccountTexts.notDeleted(Deletion(false, emptyList(), "2026-11-30T10:00:00Z", false), ZoneOffset.UTC)
        assertTrue(early, early.contains("ab 30.11.2026 10:00"))
    }

    // Requests (spec/18).

    @Test
    fun revealsAndTakesAnAnswer() = test {
        go { openLinks() }
        assertEquals(listOf(answer), state.account.inbox)
        go { toggleAnswer(answer, 1) }
        assertEquals(FakeBackend.ANSWER_SECRET, state.account.revealed[AnswerField("r1", 1, 1)])
        go { toggleAnswer(answer, 1) }
        assertTrue(state.account.revealed.isEmpty())
        go { toggleAnswer(answer.copy(seq = 2), 1) } // not on screen
        assertTrue(state.account.revealed.isEmpty())
        go { toggleAnswer(answer, 1) }
        go { askAccept(answer) }
        assertEquals("WLAN der Werkstatt", state.confirm?.input?.text)
        go { confirm(" Gast-WLAN ") }
        assertTrue(b.calls.toString(), "accept-answer r1 1 'Gast-WLAN'" in b.calls)
        assertTrue(state.account.inbox.isEmpty())
        assertTrue(state.account.revealed.isEmpty())
        go { back() }
        assertEquals(AccountState(), state.account)
    }

    @Test
    fun onlyAReadableAnswerForAWritableVaultIsTaken() = test {
        b.inbox = listOf(answer.copy(writable = false), answer.copy(seq = 2, damaged = true))
        go { openLinks() }
        for (s in b.inbox) {
            go { askAccept(s) }
            assertNull(state.confirm)
        }
        go { askDiscard(b.inbox[1]) }
        assertEquals(RequestConfirm.Discard(b.inbox[1]), state.confirm)
    }

    /** The core names an answer that is not the one shown: nothing of it shows, and the inbox loads anew. */
    @Test
    fun anotherAnswerThanShownIsNeitherRevealedNorTaken() = test {
        go { openLinks() }
        b.answerChanged = true
        for (act in listOf<AppViewModel.() -> Unit>({ toggleAnswer(state.value.account.inbox[0], 1) },
            { askAccept(state.value.account.inbox[0]); confirm("WLAN") })) {
            val now = answer.copy(receivedAt = "2026-11-24T1${b.calls.size}:00:00Z")
            b.inbox = listOf(now)
            go(act)
            assertEquals(AccountTexts.ANSWER_CHANGED, state.message)
            assertEquals(listOf(now), state.account.inbox)
            assertTrue(state.account.revealed.isEmpty())
        }
        assertFalse(called("accept-answer"))
    }

    @Test
    fun discardsAndEndsAfterAQuestion() = test {
        go { openLinks() }
        go { askDiscard(answer) }
        assertFalse(called("discard-answer"))
        go { confirm() }
        assertTrue("discard-answer r1 1" in b.calls)
        go { askEndRequest(FakeBackend.request) }
        go { confirm() }
        assertEquals("revoked", state.account.requests.single().state)
        go { askEndRequest(state.value.account.requests.single()) }
        assertNull(state.confirm)
        assertEquals("Anfrage beendet.", state.message)
    }

    @Test
    fun createsARequest() = test {
        val draft = RequestDraft("v", "WLAN", listOf(RequestField("Passwort", true)), 168, 1, "geheim")
        assertFalse(draft.toString().contains("geheim"))
        go { openLinks() }
        go { openNewRequest() }
        assertEquals(Screen.NewRequest, state.screen)
        b.requestError = ErrorCode.INVALID
        go { createRequest(draft) }
        assertEquals(AccountTexts.REQUEST_INVALID, state.sharing.problem)
        b.requestError = null
        go { createRequest(draft) }
        assertEquals(Screen.Links, state.screen)
        assertEquals(draft, b.requestDrafts.single())
        assertEquals(2, state.account.requests.size)
        assertTrue(state.message!!.startsWith("Link kopiert."))
        // With an address the steps stay until the user goes on.
        val mailed = RequestDraft("v", "WLAN", listOf(RequestField("Passwort", true)), 168, 1, "", "jo@example.net")
        go { openNewRequest() }
        b.requestError = ErrorCode.NO_MAIL
        go { createRequest(mailed) }
        assertEquals(AppViewModel.messageOf(ErrorCode.NO_MAIL), state.sharing.problem)
        b.requestError = null
        go { createRequest(mailed) }
        assertEquals("jo@example.net", (state.screen as Screen.LinkSent).email)
        go { back() }
        assertEquals(Screen.Links, state.screen)
        assertEquals(3, state.account.requests.size)
        b.vaults = b.vaults.map { it.copy(writable = false) }
        go { back() }
        go { openLinks() }
        go { openNewRequest() }
        assertEquals(Screen.Links, state.screen)
        assertEquals(AppViewModel.NO_VAULT, state.message)
    }

    /** A server without request links still shows the shared ones. */
    @Test
    fun sharedLinksShowWithoutRequests() = test {
        b.requestError = ErrorCode.UNKNOWN
        go { openLinks() }
        assertEquals(Screen.Links, state.screen)
        assertEquals(1, state.links.size)
    }

    @Test
    fun texts() {
        assertEquals("Wiederherstellungscode (9 Stück)", AccountTexts.past(pastAccess.entries[1]))
        assertEquals("Gerät · seit 03.05.2026 10:00", AccountTexts.added(pastAccess.entries[0], ZoneOffset.UTC))
        assertEquals("Wiederherstellungscode · seit 03.05.2026 10:00, hinzugefügt von „Laptop“",
            AccountTexts.added(pastAccess.entries[1], ZoneOffset.UTC))
        assertEquals("aktiv · 1 von 2 eingegangen · gültig bis 30.11.2026 10:00",
            AccountTexts.request(FakeBackend.request, ZoneOffset.UTC))
        assertEquals("23.11.2026 10:00 · nicht bestätigt, wer das geschickt hat", AccountTexts.received(answer, ZoneOffset.UTC))
        assertEquals("Das ist keiner der Codes. Noch 1 Versuch.", AccountTexts.wrongCode(1))
        assertEquals("Danach gelten die 7 bisherigen Codes nicht mehr.", AccountTexts.replaces(7))
        assertTrue(AccountTexts.purpose(FakeBackend.request.copy(purpose = "")).isNotEmpty())
    }

    private companion object {
        val LOCKED_NEW = UiState(screen = Screen.Setup)
    }
}
