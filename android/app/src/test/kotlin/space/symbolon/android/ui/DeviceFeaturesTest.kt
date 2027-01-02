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

/** Attachments, share links, adding a device (typed and scanned) and the IdP login (OI-89, OI-250). */
@OptIn(ExperimentalCoroutinesApi::class)
class DeviceFeaturesTest {
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private val models = mutableListOf<AppViewModel>()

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

    /** A descriptor is opened only for a call that happens; a failed save removes the created document. */
    @Test
    fun attachments() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        var opened = 0
        vm.addAttachment { opened++; 7 to "x" } // no item shown: nothing is opened
        advanceUntilIdle()
        assertEquals(0, opened)
        vm.open("v:1")
        advanceUntilIdle()
        vm.addAttachment { 7 to "Rechnung.pdf" }
        advanceUntilIdle()
        assertTrue("attach 7 Rechnung.pdf" in b.calls)
        assertEquals(listOf("Rechnung.pdf"), vm.state.value.item!!.attachments.map { it.name })
        assertEquals("Anhang „Rechnung.pdf“ hinzugefügt.", vm.state.value.message)
        // A document that does not open: the core is not called.
        vm.addAttachment { -1 to "y" }
        advanceUntilIdle()
        assertFalse(b.calls.any { it.startsWith("attach -1") })
        assertEquals(AppViewModel.messageOf(ErrorCode.UNAVAILABLE), vm.state.value.message)
        // Saving: success keeps the document, a failure discards it.
        var discarded = 0
        vm.saveAttachment("a1", { 9 }, { discarded++ })
        advanceUntilIdle()
        assertTrue("save-attachment a1 9" in b.calls)
        assertEquals(0, discarded)
        assertEquals("„Rechnung.pdf“ gespeichert.", vm.state.value.message)
        b.saveAttachmentError = ErrorCode.WITHHELD
        vm.saveAttachment("a1", { 10 }, { discarded++ })
        advanceUntilIdle()
        assertEquals(1, discarded)
        assertEquals(AppViewModel.messageOf(ErrorCode.WITHHELD), vm.state.value.message)
        vm.saveAttachment("a1", { -1 }, { discarded++ })
        advanceUntilIdle()
        assertEquals(2, discarded)
        vm.saveAttachment("unknown", { opened++; 11 }, { discarded++ })
        advanceUntilIdle()
        assertEquals(0, opened)
        // Removing asks first.
        vm.askRemoveAttachment("unknown")
        assertNull(vm.state.value.confirm)
        vm.askRemoveAttachment("a1")
        assertEquals(Confirm.RemoveAttachment("v:1", "a1", "Rechnung.pdf"), vm.state.value.confirm)
        vm.confirm()
        advanceUntilIdle()
        assertTrue("remove-attachment a1" in b.calls)
        assertTrue(vm.state.value.item!!.attachments.isEmpty())
    }

    /** Removing the passkey for the website asks first and names the website; without one there is no question. */
    @Test
    fun removesPasskey() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.askRemovePasskey()
        assertNull(vm.state.value.confirm)
        vm.open("v:1")
        advanceUntilIdle()
        vm.askRemovePasskey()
        assertEquals(Confirm.RemovePasskey("v:1", "mail.example.org"), vm.state.value.confirm)
        assertFalse("remove-passkey v:1" in b.calls)
        vm.confirm()
        advanceUntilIdle()
        assertTrue("remove-passkey v:1" in b.calls)
        assertEquals("Passkey für mail.example.org entfernt.", vm.state.value.message)
        assertNull(vm.state.value.item!!.passkey)
        vm.askRemovePasskey()
        assertNull(vm.state.value.confirm)
    }

    /** The code of a backup is shown until it is written down; a file without a code the user saw is deleted (05 EX-3). */
    @Test
    fun backup() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        var discarded = 0
        fun save(fd: Int = 9) {
            vm.saveBackup({ fd }, { discarded++ })
            advanceUntilIdle()
        }
        save(-1)
        assertFalse(b.calls.any { it.startsWith("backup") })
        b.backupError = ErrorCode.CANCELLED
        save()
        assertEquals(2, discarded)
        assertNull(vm.state.value.backup)
        assertEquals(AppViewModel.messageOf(ErrorCode.CANCELLED), vm.state.value.message)
        b.backupError = null
        save()
        assertEquals(2, discarded)
        assertEquals(FakeBackend.BACKUP_CODE, vm.state.value.backup!!.code)
        assertFalse(FakeBackend.BACKUP_CODE in vm.state.value.toString() + vm.state.value.backup)
        vm.closeBackup()
        assertNull(vm.state.value.backup)
        // Locked while the code stands: it goes, and the lock screen says what to do with the file.
        save()
        b.lock()
        advanceUntilIdle()
        assertNull(vm.state.value.backup)
        assertEquals(Texts.BACKUP_LOCKED, vm.state.value.message)
        assertEquals(2, discarded)
        // Locked before the code could be shown, and before the backup began.
        vm.unlock()
        advanceUntilIdle()
        b.duringCall = {
            b.duringCall = {}
            b.lock()
        }
        save()
        assertEquals(3, discarded)
        assertEquals(Texts.BACKUP_CUT_OFF, vm.state.value.message)
        save()
        assertEquals(4, discarded)
        assertEquals(Texts.BACKUP_CUT_OFF, vm.state.value.message)
    }

    /** With an address the steps stay on screen; a refused one stands on the form, which keeps the input (spec/18 §10). */
    @Test
    fun shareLinkWithCode() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.open("v:1")
        advanceUntilIdle()
        vm.openShare()
        for (code in listOf(ErrorCode.MAIL_ADDRESS, ErrorCode.NO_MAIL)) {
            b.shareError = code
            vm.createShareLink("", "jo@example.net")
            advanceUntilIdle()
            assertEquals(Screen.Share("v:1"), vm.state.value.screen)
            assertEquals(AppViewModel.messageOf(code), vm.state.value.sharing.problem)
        }
        b.shareError = ErrorCode.QUOTA // no problem of the address: a message
        vm.createShareLink("", "jo@example.net")
        advanceUntilIdle()
        assertNull(vm.state.value.sharing.problem)
        assertEquals(AppViewModel.messageOf(ErrorCode.QUOTA), vm.state.value.message)
        b.shareError = null
        vm.createShareLink("", " jo@example.net ")
        advanceUntilIdle()
        assertEquals("jo@example.net", b.shareDrafts.single().email)
        val sent = vm.state.value.screen as Screen.LinkSent
        assertEquals("jo@example.net", sent.email)
        assertFalse(vm.state.value.toString().contains("jo@example.net"))
        assertNull(vm.state.value.share)
        assertNull("the old failure is gone", vm.state.value.message)
        vm.back()
        advanceUntilIdle()
        assertEquals(Screen.Item("v:1"), vm.state.value.screen)
        // Whoever goes on meanwhile stays there and still reads where the link must not go.
        for ((email, said) in listOf("jo@example.net" to "Schick den Link nicht an jo@example.net.", "" to "Link kopiert.")) {
            vm.openShare()
            b.duringCall = { b.duringCall = {}; vm.openAddDevice() }
            vm.createShareLink("", email)
            advanceUntilIdle()
            assertEquals(Screen.AddDevice, vm.state.value.screen)
            assertTrue(vm.state.value.message!!.contains(said))
            vm.open("v:1")
            advanceUntilIdle()
        }
    }

    /** The share dialog starts like the desktop's, refuses an empty selection and passes the choices on. */
    @Test
    fun shareLinks() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.openShare() // no item: nothing
        assertNull(vm.state.value.share)
        vm.open("v:1")
        advanceUntilIdle()
        vm.openShare()
        val sh = vm.state.value.share!!
        assertEquals(Screen.Share("v:1"), vm.state.value.screen)
        assertEquals(setOf("0.0", "0.1"), sh.fields)
        assertTrue(sh.urls)
        assertEquals(168, sh.hours)
        assertEquals(1, sh.views)
        vm.editShare { it.copy(fields = emptySet(), urls = false) }
        vm.createShareLink("", "")
        advanceUntilIdle()
        assertTrue(b.shareDrafts.isEmpty())
        assertEquals("Wähle mindestens ein Feld, die Webseiten oder die Notizen.", vm.state.value.message)
        vm.editShare { it.copy(fields = setOf("0.1"), hours = 24, views = 2, notes = true) }
        vm.createShareLink("pw", " ")
        advanceUntilIdle()
        val d = b.shareDrafts.single()
        assertEquals(listOf("0.1"), d.fieldIds)
        assertEquals(24, d.expiresHours)
        assertEquals(2, d.maxViews)
        assertFalse("the item has no notes", d.notes)
        assertEquals("pw", d.password)
        assertNull(d.email)
        assertFalse(d.toString().contains("pw"))
        assertEquals(Screen.Item("v:1"), vm.state.value.screen)
        assertNull(vm.state.value.share)
        assertEquals("Link kopiert. Die Zwischenablage wird nach 30 s geleert. Gültig bis ${Texts.time("2026-11-30T10:00:00Z")}.",
            vm.state.value.message)
        // The list and revoking after a confirmation.
        vm.openLinks()
        advanceUntilIdle()
        assertEquals(Screen.Links, vm.state.value.screen)
        vm.askRevokeLink("nope")
        assertNull(vm.state.value.confirm)
        vm.askRevokeLink("l1")
        vm.confirm()
        advanceUntilIdle()
        assertTrue("revoke l1" in b.calls)
        assertEquals("revoked", vm.state.value.links.single().state)
        vm.back()
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
    }

    /** This device adds another: the request shown is the one approved; errors say what went wrong. */
    @Test
    fun addDevice() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.openAddDevice()
        assertEquals(Screen.AddDevice, vm.state.value.screen)
        advanceUntilIdle()
        assertTrue("expect pairing" in b.calls) // the pairing window opens with the screen (spec/05 PR-11)
        vm.receivePairing(" BAD ")
        advanceUntilIdle()
        assertTrue("receive BAD" in b.calls)
        assertNull(vm.state.value.pairRequest)
        assertTrue(vm.state.value.message!!.startsWith("Kein gültiger Kopplungscode"))
        vm.receivePairing("GOOD-CODE")
        advanceUntilIdle()
        assertEquals("Tablet", vm.state.value.pairRequest!!.name)
        vm.approvePairing()
        advanceUntilIdle()
        assertTrue("approve auth-1" in b.calls)
        assertEquals(AccountScreen.Devices, vm.state.value.screen)
        assertEquals("„Tablet“ ist jetzt ein Gerät deines Kontos.", vm.state.value.message)
        // Scanned; leaving declines the kept request.
        vm.openAddDevice()
        vm.openScan(false)
        assertEquals(Screen.AddDevice, vm.state.value.screen)
        assertEquals("Ohne Kamera-Berechtigung bitte den Code eintippen.", vm.state.value.message)
        vm.openScan(true)
        assertEquals(Screen.Scan, vm.state.value.screen)
        vm.scanned("SYMBOLON:PAIR:GOOD-CODE")
        advanceUntilIdle()
        assertEquals(Screen.AddDevice, vm.state.value.screen)
        assertNotNull(vm.state.value.pairRequest)
        vm.back()
        advanceUntilIdle()
        assertTrue("decline" in b.calls)
        assertEquals(AccountScreen.Devices, vm.state.value.screen)
        // The camera fails: back to typing.
        vm.openAddDevice()
        vm.openScan(true)
        vm.scanFailed()
        assertEquals(Screen.AddDevice, vm.state.value.screen)
        vm.openScan(true)
        vm.back()
        assertEquals(Screen.AddDevice, vm.state.value.screen)
        // A lock drops the request shown.
        vm.receivePairing("GOOD-CODE")
        advanceUntilIdle()
        vm.lock()
        advanceUntilIdle()
        assertNull(vm.state.value.pairRequest)
        assertEquals(Screen.Locked, vm.state.value.screen)
        vm.approvePairing() // nothing kept: no call
        advanceUntilIdle()
        assertEquals(1, b.calls.count { it.startsWith("approve") })
    }

    /** The new device shows its code as a QR code too. */
    @Test
    fun pairingScreenShowsTheQrCode() = test {
        val b = FakeBackend("new")
        val vm = AppViewModel(b, dispatcher).also { models += it }
        advanceUntilIdle()
        vm.startPairing("https://vault.example.org", "alice", "Pixel")
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
        val waiting = FakeBackend("pairing")
        val vm2 = AppViewModel(waiting, dispatcher).also { models += it }
        advanceUntilIdle()
        assertEquals(Screen.Pairing("CODE", "SYMBOLON:PAIR:CODE"), vm2.state.value.screen)
    }

    /** The IdP login: the browser opens the core's URL, the redirect goes back to the core; errors keep it closed. */
    @Test
    fun idpLogin() = test {
        val b = FakeBackend(withTotp = false)
        val vm = unlocked(b)
        vm.openIdp()
        advanceUntilIdle()
        assertEquals(Screen.IdP, vm.state.value.screen)
        assertFalse(vm.state.value.idpOrgs.single().valid)
        val opened = mutableListOf<String>()
        vm.startIdp("o1") { opened += it; true }
        advanceUntilIdle()
        assertTrue("idp-start o1 ${IdpRedirect.URI}" in b.calls)
        assertEquals(listOf("https://idp.example.org/authorize?state=ok"), opened)
        // A callback of another app.
        vm.idpRedirect("${IdpRedirect.URI}?state=forged&code=c")
        advanceUntilIdle()
        assertTrue(vm.state.value.message!!.startsWith("Die Antwort gehört nicht zu dieser Anmeldung"))
        vm.idpRedirect("${IdpRedirect.URI}?state=ok&code=c")
        advanceUntilIdle()
        assertEquals("Angemeldet bis ${Texts.time("2026-11-23T22:00:00Z")}.", vm.state.value.message)
        assertTrue(vm.state.value.idpOrgs.single().valid)
        // No browser: the waiting login is cancelled.
        vm.startIdp("o1") { false }
        advanceUntilIdle()
        assertTrue("idp-cancel" in b.calls)
        assertEquals("Es gibt keinen Browser für die Anmeldung.", vm.state.value.message)
        vm.startIdp("other") { true }
        advanceUntilIdle()
        assertTrue(vm.state.value.message!!.startsWith("Diese Organisation verlangt keine Anmeldung"))
        vm.cancelIdp()
        advanceUntilIdle()
        assertEquals("Anmeldung abgebrochen.", vm.state.value.message)
        vm.back()
        advanceUntilIdle()
        assertEquals(Screen.Vault, vm.state.value.screen)
        assertTrue(vm.state.value.idpOrgs.isEmpty())
        // Locked: the redirect reaches the core, which refuses.
        vm.lock()
        advanceUntilIdle()
        vm.idpRedirect("${IdpRedirect.URI}?state=ok&code=c")
        advanceUntilIdle()
        assertEquals(AppViewModel.messageOf(ErrorCode.LOCKED), vm.state.value.message)
    }
}
