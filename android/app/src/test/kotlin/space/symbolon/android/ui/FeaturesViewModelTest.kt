package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import kotlin.time.Duration.Companion.seconds
import space.symbolon.android.core.ErrorCode

/**
 * The screens of OI-203 (notification area, transparency) and OI-89 (editor, trash, history, report, settings). The
 * login has no TOTP here, so that the tests can run until idle while it is shown (the TOTP refresh never ends).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class FeaturesViewModelTest {
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private val models = mutableListOf<AppViewModel>()

    /** An unlocked app on the vault list. */
    private fun TestScope.unlocked(b: FakeBackend): AppViewModel {
        val vm = AppViewModel(b, dispatcher, now = { testScheduler.currentTime }).also { models += it }
        advanceUntilIdle()
        vm.unlock()
        advanceUntilIdle()
        return vm
    }

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            body()
        } finally {
            models.forEach { it.viewModelScope.cancel() }
        }
    }

    /** The banner follows the overview's alarm; it is part of every unlocked screen's state. */
    @Test
    fun alarmBannerFollowsTheOverview() = test {
        val b = FakeBackend(withTotp = false).apply { alarm = true }
        val vm = unlocked(b)
        assertTrue(vm.state.value.overview!!.alarm)
        vm.open("v:1")
        advanceUntilIdle()
        assertTrue(vm.state.value.overview!!.alarm)
        b.alarm = false
        vm.syncNow()
        advanceUntilIdle()
        assertFalse(vm.state.value.overview!!.alarm)
    }

    /** Conditions cannot be dismissed; an event is acknowledged; the alarm needs review and accept. */
    @Test
    fun conditionsStayEventsAreAcknowledged() = test {
        val b = FakeBackend(withTotp = false).apply { alarm = true }
        val vm = unlocked(b)
        vm.openAlerts()
        advanceUntilIdle()
        assertEquals(Screen.Alerts, vm.state.value.screen)
        assertEquals(listOf("tl", "stale", "chg"), vm.state.value.alerts.map { it.id })
        // Neither acknowledging a condition nor the alarm does anything.
        vm.acknowledge("stale")
        vm.acknowledge("tl")
        advanceUntilIdle()
        assertTrue(b.calls.none { it.startsWith("resolve") })
        vm.acknowledge("chg")
        advanceUntilIdle()
        assertTrue("resolve chg acknowledge" in b.calls)
        assertEquals(listOf("tl", "stale"), vm.state.value.alerts.map { it.id })
        assertEquals(2, vm.state.value.overview!!.alerts)
        // Reviewing an event or a condition does nothing either.
        vm.review("stale")
        advanceUntilIdle()
        assertEquals(Screen.Alerts, vm.state.value.screen)
    }

    /** Accept only after the evidence was loaded and the check was ticked (spec/20 TL-7). */
    @Test
    fun acceptNeedsEvidenceAndCheck() = test {
        val b = FakeBackend(withTotp = false).apply { alarm = true }
        val vm = unlocked(b)
        // Accept outside the acceptance screen is ignored.
        vm.setAcceptChecked(true)
        vm.accept()
        advanceUntilIdle()
        assertTrue(b.calls.none { it.startsWith("resolve") })

        vm.openAlerts()
        advanceUntilIdle()
        val scans = b.transparencyScans
        vm.review("tl")
        advanceUntilIdle()
        val s = vm.state.value
        assertEquals(Screen.AcceptAlarm("tl"), s.screen)
        assertEquals(scans + 1, b.transparencyScans)
        assertEquals("rollback", s.transparency!!.alarm?.kind)
        assertFalse(s.acceptChecked)
        // Without the check nothing is sent.
        vm.accept()
        advanceUntilIdle()
        assertTrue(b.calls.none { it.startsWith("resolve") })

        vm.setAcceptChecked(true)
        vm.accept()
        advanceUntilIdle()
        assertTrue("resolve tl accept" in b.calls)
        assertEquals(Screen.Alerts, vm.state.value.screen)
        assertFalse(vm.state.value.overview!!.alarm)
        assertEquals(listOf("stale", "chg"), vm.state.value.alerts.map { it.id })
    }

    /** A new contradiction keeps the alarm; the screen says so and the check must be ticked again. */
    @Test
    fun acceptAgainKeepsTheAlarm() = test {
        val b = FakeBackend(withTotp = false).apply {
            alarm = true
            acceptError = ErrorCode.INTEGRITY
        }
        val vm = unlocked(b)
        vm.openAlerts()
        advanceUntilIdle()
        vm.review("tl")
        advanceUntilIdle()
        vm.setAcceptChecked(true)
        vm.accept()
        advanceUntilIdle()
        val s = vm.state.value
        assertEquals(Screen.AcceptAlarm("tl"), s.screen)
        assertTrue(s.acceptAgain)
        assertFalse(s.acceptChecked)
        assertTrue(s.overview!!.alarm)
        // Another failure is a message; back returns to the list.
        b.acceptError = ErrorCode.UNAVAILABLE
        vm.setAcceptChecked(true)
        vm.accept()
        advanceUntilIdle()
        assertEquals(AppViewModel.messageOf(ErrorCode.UNAVAILABLE), vm.state.value.message)
        vm.back()
        assertEquals(Screen.Alerts, vm.state.value.screen)
        assertNull(vm.state.value.transparency)
    }

    @Test
    fun transparencyAndWitnesses() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.openTransparency()
        advanceUntilIdle()
        assertEquals(Screen.Transparency, vm.state.value.screen)
        assertEquals(42L, vm.state.value.transparency!!.size)
        val key = "w1.example+0a1b2c3d+AQ=="
        vm.saveWitnesses(key, "x")
        advanceUntilIdle()
        assertEquals(AppViewModel.messageOf(ErrorCode.INVALID), vm.state.value.message)
        vm.saveWitnesses(key, "-1")
        advanceUntilIdle()
        assertEquals(AppViewModel.messageOf(ErrorCode.INVALID), vm.state.value.message)
        vm.saveWitnesses("$key\n", " 1 ")
        advanceUntilIdle()
        assertEquals(key to 1, b.witnesses?.let { it.first.trim() to it.second })
        assertEquals(listOf("w1.example" to listOf(key)), vm.state.value.transparency!!.witnesses.map { it.name to it.keys })
        vm.confirmGeneration("3")
        advanceUntilIdle()
        assertEquals(AppViewModel.messageOf(ErrorCode.TREE_GENERATION), vm.state.value.message)
        vm.confirmGeneration(" 2 ")
        advanceUntilIdle()
        assertEquals(2L, vm.state.value.transparency!!.generation)
        vm.back()
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertNull(vm.state.value.transparency)
    }

    /** A new login: the defaults of the type, a generated password, validation, then the item opens. */
    @Test
    fun createItem() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.newItem()
        advanceUntilIdle()
        assertEquals(Screen.Edit(null), vm.state.value.screen)
        val e = vm.state.value.editor!!
        assertEquals(listOf("username", "password"), e.fields.map { it.kind })
        assertEquals("v", e.vaultId)
        vm.saveEditor()
        advanceUntilIdle()
        assertEquals("Bitte einen Titel eingeben.", vm.state.value.editor!!.problem)
        val pw = e.fields[1].key
        vm.generate(pw)
        advanceUntilIdle()
        vm.edit { it.copy(title = " Bank ", urls = "https://bank.example.org\n\n").setField(e.fields[0].key, "bob") }
        assertNull(vm.state.value.editor!!.problem)
        vm.saveEditor()
        advanceUntilIdle()
        val d = b.drafts.single()
        assertEquals("Bank", d.title)
        assertEquals(listOf("https://bank.example.org"), d.urls)
        assertEquals(listOf("bob", "generated-password-20"), d.fields.map { it.value })
        assertNull(d.totpSecret)
        // The fake has no item v:2: the error is a message, the app returns to the list.
        assertEquals(AppViewModel.messageOf(ErrorCode.NOT_FOUND), vm.state.value.message)
        assertNull(vm.state.value.editor)
        assertEquals(Screen.Vault, vm.state.value.screen)
    }

    /** A new ssh-key item gets a key of the core, unless the user pastes one (spec/09 SA-17). */
    @Test
    fun makesAnSshKey() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.newItem()
        advanceUntilIdle()
        assertNull(vm.state.value.editor!!.newKey)
        vm.edit { it.withType("ssh-key") }
        assertEquals(NewSshKey("ed25519", ""), vm.state.value.editor!!.newKey)
        vm.saveEditor()
        advanceUntilIdle()
        assertEquals("Bitte einen Titel eingeben.", vm.state.value.editor!!.problem)
        vm.edit { it.copy(title = " Server ", newKey = NewSshKey("rsa", "ä")) }
        b.writeError = ErrorCode.INVALID
        vm.saveEditor()
        advanceUntilIdle()
        assertEquals(Texts.SSH_COMMENT_INVALID, vm.state.value.message)
        b.writeError = ErrorCode.WRITE_LOST // there is no input to save in the personal vault instead
        vm.saveEditor()
        advanceUntilIdle()
        assertFalse(vm.state.value.editor!!.lost)
        b.writeError = null
        vm.saveEditor()
        advanceUntilIdle()
        assertEquals("ssh-key v Server 'ä' rsa", b.calls.last { it.startsWith("ssh-key") })
        assertTrue(b.drafts.isEmpty())
        assertNull(vm.state.value.editor)
        vm.newItem()
        advanceUntilIdle()
        vm.edit { it.withType("ssh-key").copy(title = "Alt", newKey = null) }
        vm.saveEditor()
        advanceUntilIdle()
        assertEquals("create ssh-key Alt", b.calls.last { it.startsWith("create") })
    }

    /** A vault that takes no changes any more: the input stays, and only an explicit choice puts it elsewhere. */
    @Test
    fun aLostVaultKeepsTheInput() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.open("v:1")
        advanceUntilIdle()
        vm.editItem()
        vm.saveToPersonal() // not offered yet
        vm.edit { it.copy(title = "Mail 2") }
        b.writeError = ErrorCode.UNAVAILABLE
        vm.saveEditor()
        advanceUntilIdle()
        assertFalse(vm.state.value.editor!!.lost)
        b.writeError = ErrorCode.WRITE_LOST
        vm.saveEditor()
        advanceUntilIdle()
        assertTrue(vm.state.value.editor!!.lost)
        assertEquals("Mail 2", vm.state.value.editor!!.title)
        assertEquals(AppViewModel.messageOf(ErrorCode.WRITE_LOST), vm.state.value.message)
        assertTrue(b.drafts.isEmpty())
        b.copyError = ErrorCode.UNAVAILABLE
        vm.saveToPersonal()
        advanceUntilIdle()
        assertTrue(vm.state.value.editor!!.lost)
        b.copyError = ErrorCode.NO_COPIES
        vm.saveToPersonal()
        advanceUntilIdle()
        assertFalse(vm.state.value.editor!!.lost)
        vm.saveEditor()
        advanceUntilIdle()
        b.copyError = null
        vm.saveToPersonal()
        advanceUntilIdle()
        assertEquals("personal v:1 Mail 2", b.calls.last { it.startsWith("personal") })
        assertEquals(1, b.drafts.size)
        assertNull(vm.state.value.editor)
        assertEquals(Screen.Item("v:1"), vm.state.value.screen)
    }

    /** A save that the server did not serve back is a save: the editor closes, and nothing offers to save again. */
    @Test
    fun savedButNotReadBack() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.open("v:1")
        advanceUntilIdle()
        vm.editItem()
        advanceUntilIdle()
        vm.edit { it.copy(title = "Mail 2") }
        b.writeError = ErrorCode.SAVED_UNREAD
        vm.saveEditor()
        advanceUntilIdle()
        assertNull(vm.state.value.editor)
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertEquals(AppViewModel.messageOf(ErrorCode.SAVED_UNREAD), vm.state.value.message)
    }

    /** Editing keeps an untouched concealed value by id: it never reaches the app. */
    @Test
    fun editItemKeepsConcealedValues() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.open("v:1")
        advanceUntilIdle()
        vm.editItem()
        assertEquals(Screen.Edit("v:1"), vm.state.value.screen)
        val e = vm.state.value.editor!!
        assertEquals("", e.fields[1].value)
        assertTrue(e.fields[1].keeps)
        vm.edit { it.copy(title = "Mail 2") }
        vm.saveEditor()
        advanceUntilIdle()
        val f = b.drafts.single().fields
        assertEquals("0.1", f[1].id)
        assertNull(f[1].value)
        assertEquals("alice", f[0].value)
        assertEquals(Screen.Item("v:1"), vm.state.value.screen)
        assertEquals("Mail 2", vm.state.value.item!!.title)
        // Back from the editor without saving returns to the item.
        vm.editItem()
        vm.back()
        advanceUntilIdle()
        assertEquals(Screen.Item("v:1"), vm.state.value.screen)
        assertNull(vm.state.value.editor)
    }

    @Test
    fun trashRestorePurge() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.open("v:1")
        advanceUntilIdle()
        vm.trashItem()
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertTrue(vm.state.value.items.isEmpty())
        assertEquals(1, vm.state.value.overview!!.trashCount)
        vm.openTrash()
        advanceUntilIdle()
        assertEquals(listOf("v:1"), vm.state.value.trash.map { it.id })
        vm.restoreItem("v:1")
        advanceUntilIdle()
        assertTrue(vm.state.value.trash.isEmpty())
        assertTrue("restore v:1" in b.calls)

        b.trashItems(listOf("v:1"))
        vm.openTrash()
        advanceUntilIdle()
        vm.askPurge("nope")
        assertNull(vm.state.value.confirm)
        vm.askPurge("v:1")
        assertEquals(Confirm.Purge("v:1", "Mail"), vm.state.value.confirm)
        vm.dismissConfirm()
        assertNull(vm.state.value.confirm)
        assertFalse("purge v:1" in b.calls)
        vm.askPurge("v:1")
        vm.confirm()
        advanceUntilIdle()
        assertTrue("purge v:1" in b.calls)
        assertTrue(vm.state.value.trash.isEmpty())
    }

    /** History: compare, one secret change revealed with two calls of one value each, restore after a confirmation. */
    @Test
    fun historyDiffAndRestore() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.open("v:1")
        advanceUntilIdle()
        vm.openHistory()
        advanceUntilIdle()
        assertEquals(Screen.History("v:1"), vm.state.value.screen)
        assertEquals(2, vm.state.value.history!!.versions.size)
        vm.toggleDiffValue("0")
        advanceUntilIdle()
        assertTrue(vm.state.value.diffRevealed.isEmpty())
        vm.compare(0)
        advanceUntilIdle()
        assertTrue("diff 0 1" in b.calls)
        assertEquals(2, vm.state.value.diff!!.size)
        vm.toggleDiffValue("0")
        advanceUntilIdle()
        assertEquals("old-secret" to "new-secret", vm.state.value.diffRevealed["0"])
        assertTrue("reveal-diff 0 false" in b.calls && "reveal-diff 0 true" in b.calls)
        vm.toggleDiffValue("0")
        advanceUntilIdle()
        assertTrue(vm.state.value.diffRevealed.isEmpty())
        vm.askRestoreVersion(0)
        assertEquals(Confirm.RestoreVersion("v:1", 0), vm.state.value.confirm)
        vm.confirm()
        advanceUntilIdle()
        assertTrue("restore-version 0" in b.calls)
        assertEquals(Screen.Item("v:1"), vm.state.value.screen)
        assertNull(vm.state.value.history)
    }

    @Test
    fun reportAndSettings() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.openReport()
        advanceUntilIdle()
        assertEquals(Screen.Report, vm.state.value.screen)
        assertEquals(2, vm.state.value.report!!.findings.size)
        vm.open("v:1")
        advanceUntilIdle()
        assertEquals(Screen.Item("v:1"), vm.state.value.screen)
        vm.openSettings()
        advanceUntilIdle()
        assertEquals(5, vm.state.value.settings!!.idleLockMinutes)
        vm.saveSettings(0, 30)
        advanceUntilIdle()
        assertEquals(AppViewModel.messageOf(ErrorCode.INVALID), vm.state.value.message)
        vm.saveSettings(15, 60)
        advanceUntilIdle()
        assertEquals(15, vm.state.value.settings!!.idleLockMinutes)
        assertEquals(60, vm.state.value.settings!!.clipboardSeconds)
    }

    /** The lock drops everything of every screen. */
    @Test
    fun lockDropsEverything() = test {
        val b = FakeBackend(withTotp = false).apply { alarm = true }
        val vm = unlocked(b)
        vm.open("v:1")
        advanceUntilIdle()
        vm.editItem()
        vm.edit { it.setField(it.fields[1].key, "typed-secret") }
        assertNotNull(vm.state.value.editor)
        b.lock()
        advanceUntilIdle()
        val s = vm.state.value
        assertEquals(Screen.Locked, s.screen)
        assertNull(s.editor)
        assertNull(s.overview)
        assertNull(s.item)
        assertTrue(s.alerts.isEmpty())
        assertFalse(s.toString().contains("typed-secret"))
    }
}
