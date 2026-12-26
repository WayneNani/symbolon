package space.symbolon.android.ui

import android.graphics.Bitmap
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isEnabled
import androidx.compose.ui.test.junit4.accessibility.enableAccessibilityChecks
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.tryPerformAccessibilityChecks
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.lifecycle.viewModelScope
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import space.symbolon.android.core.ErrorCode

/**
 * The screens on a device with the in-memory backend (no core, no Keystore): setup, pairing code, unlock, the
 * vault list, an item with reveal, lock, the alarm banner and its acceptance, the editor, trash and settings. Every screen also runs the Accessibility Test Framework checks (touch
 * targets, labels, duplicate labels, contrast; warnings fail, [strictAccessibility]), and every interaction does
 * through [enableAccessibilityChecks].
 *
 * With the instrumentation argument `screenshots true` each screen is saved as a PNG into the app's external files
 * (`Android/data/space.symbolon.android/files/screens`); the test host is an activity without FLAG_SECURE.
 */
@OptIn(ExperimentalTestApi::class)
@RunWith(AndroidJUnit4::class)
class ScreensTest {
    @get:Rule
    val compose = createComposeRule()

    private val models = mutableListOf<AppViewModel>()

    @Before
    fun checks() = compose.enableAccessibilityChecks(strictAccessibility())

    @After
    fun tearDown() = models.forEach { it.viewModelScope.cancel() }

    private fun show(b: FakeBackend): AppViewModel {
        val vm = AppViewModel(b, Dispatchers.IO).also { models += it }
        compose.setContent { SymbolonScreens(vm, "Emulator") }
        return vm
    }

    private fun waitFor(text: String) = compose.waitUntilExactlyOneExists(hasText(text), TIMEOUT)

    /** Runs the accessibility checks on the whole screen and saves it when asked to. */
    private fun screen(name: String) {
        compose.waitForIdle()
        compose.onRoot().tryPerformAccessibilityChecks()
        if (InstrumentationRegistry.getArguments().getString("screenshots") != "true") return
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val dir = File(ctx.getExternalFilesDir(null), "screens").apply { mkdirs() }
        File(dir, "$name.png").outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun setupStartsPairing() {
        val b = FakeBackend(setupKind = "new")
        show(b)
        waitFor("Symbolon einrichten")
        screen("01-setup")
        compose.onNode(hasSetTextAction() and hasText("Server")).performTextReplacement("https://symbolon.example")
        compose.onNode(hasSetTextAction() and hasText("Konto")).performTextReplacement("alice")
        compose.onNodeWithText("Kopplung starten").performClick()
        waitFor("Tresor")
        assertTrue(b.calls.toString(), "pair https://symbolon.example alice Emulator" in b.calls)
    }

    @Test
    fun pairingCodeIsShown() {
        show(FakeBackend(setupKind = "pairing"))
        waitFor("Kopplungscode")
        compose.onNodeWithText("CODE").assertIsDisplayed()
        screen("02-pairing")
        compose.onNodeWithText("Abbrechen").performClick()
        waitFor("Symbolon einrichten")
    }

    @Test
    fun unlockListRevealLock() {
        val b = FakeBackend()
        show(b)
        waitFor("Symbolon ist gesperrt")
        screen("03-locked")
        compose.onNodeWithText("Entsperren").performClick()
        waitFor("Tresor")
        waitFor("Mail")
        compose.onNodeWithText("alice").assertIsDisplayed()
        screen("04-vault")

        compose.onNodeWithText("Mail").performClick()
        waitFor("Zurück")
        compose.onNodeWithText("••••••••").assertIsDisplayed()
        compose.onNodeWithText("Anzeigen").performClick()
        waitFor("s3cret")
        compose.onNodeWithContentDescription("Passwort kopieren").assertIsDisplayed()
        compose.onNodeWithContentDescription("Benutzername kopieren").assertIsDisplayed()
        screen("05-item")

        compose.onNodeWithText("Sperren").performClick()
        waitFor("Symbolon ist gesperrt")
        compose.onNodeWithText("s3cret").assertDoesNotExist()
        compose.onNodeWithText("Mail").assertDoesNotExist()
    }

    /** What the last sync left open stands above the list, like on the desktop. */
    @Test
    fun incompleteSyncIsShown() {
        show(FakeBackend().apply { failedVaults = 2; maintenancePending = true; unlock() })
        waitFor("2 Tresore konnten nicht synchronisiert werden")
        compose.onNodeWithText("Eine offene Rotation braucht ein Gerät, das schreiben darf (symbolon status).")
            .assertIsDisplayed()
        compose.onNodeWithText("Synchronisiert: ${Texts.time("2026-11-23T10:00:00Z")}").assertIsDisplayed()
        screen("18-incomplete-sync")
    }

    @Test
    fun failedUnlockIsAnnounced() {
        val b = FakeBackend().apply { unlockError = ErrorCode.UNLOCK_FAILED }
        show(b)
        waitFor("Symbolon ist gesperrt")
        compose.onNodeWithText("Entsperren").performClick()
        waitFor(AppViewModel.messageOf(ErrorCode.UNLOCK_FAILED))
        // The message is a live region, so that TalkBack reads it without moving the focus.
        compose.onNode(hasText(AppViewModel.messageOf(ErrorCode.UNLOCK_FAILED)) and
            SemanticsMatcher.keyIsDefined(SemanticsProperties.LiveRegion)).assertIsDisplayed()
        screen("06-unlock-failed")
    }

    @Test
    fun headingsForTalkBack() {
        show(FakeBackend())
        waitFor("Symbolon ist gesperrt")
        compose.onNode(hasText("Symbolon ist gesperrt") and SemanticsMatcher.keyIsDefined(SemanticsProperties.Heading))
            .assertIsDisplayed()
    }

    /** The alarm banner on every screen; the acceptance only after the evidence and the check (spec/20 TL-7). */
    @Test
    fun alarmBannerAndAcceptance() {
        val b = FakeBackend().apply { alarm = true }
        show(b)
        waitFor("Symbolon ist gesperrt")
        compose.onNodeWithText("Entsperren").performClick()
        waitFor("Meldungen öffnen")
        screen("07-alarm-banner")
        compose.onNodeWithText("Mail").performClick()
        waitFor("Bearbeiten")
        compose.onNodeWithText("Meldungen öffnen").assertIsDisplayed()
        compose.onNodeWithText("Meldungen öffnen").performClick()
        waitFor("Transparenz-Alarm")
        // A condition has no button; the account change is acknowledged. The list is longer than the emulator's
        // screen (720 × 1280 px at 320 dpi), so each card is scrolled into view first.
        val list = compose.onNode(hasScrollToNodeAction())
        list.performScrollToNode(hasText("Verschwindet, sobald die Ursache behoben ist."))
        compose.onNodeWithText("Verschwindet, sobald die Ursache behoben ist.").assertIsDisplayed()
        screen("08-alerts")
        val review = "„Transparenz-Alarm“ prüfen und bestätigen"
        list.performScrollToNode(hasContentDescription(review))
        compose.onNodeWithContentDescription(review).performClick()
        waitFor("Befund")
        // This screen is longer than the emulator's 360 × 640 dp as well: the check and the button lie below the fold.
        val accept = compose.onNode(hasScrollToNodeAction())
        val check = "Ich kenne die Ursache und habe sie geprüft."
        accept.performScrollToNode(hasText(check))
        compose.waitUntilExactlyOneExists(hasText(check) and isEnabled(), TIMEOUT) // with the loaded evidence
        accept.performScrollToNode(hasText("Alarm bestätigen"))
        compose.onNodeWithText("Alarm bestätigen").assertIsNotEnabled()
        screen("09-accept")
        accept.performScrollToNode(hasText(check))
        compose.onNodeWithText(check).performClick()
        accept.performScrollToNode(hasText("Alarm bestätigen"))
        compose.onNodeWithText("Alarm bestätigen").assertIsEnabled().performClick()
        waitFor("Bestätigt; die neue Prüfung fand keinen Widerspruch.")
        compose.onNodeWithText("Meldungen öffnen").assertDoesNotExist()
        assertTrue(b.calls.toString(), "resolve tl accept" in b.calls)
    }

    /** A new login from the menu: type, title, generated password, save. */
    @Test
    fun createLogin() {
        val b = FakeBackend().apply { unlock() }
        show(b)
        waitFor("Tresor")
        compose.onNodeWithText("Menü").performClick()
        compose.onNodeWithText("Neuer Eintrag").performClick()
        waitFor("Neuer Eintrag")
        compose.onNode(hasSetTextAction() and hasText("Titel")).performTextReplacement("Bank")
        compose.onNodeWithContentDescription("Passwort generieren").performClick()
        screen("10-editor")
        compose.onNodeWithText("Speichern").performClick()
        compose.waitUntil(TIMEOUT) { b.drafts.isNotEmpty() }
        assertTrue(b.drafts.single().fields.any { it.value == "generated-password-20" })
    }

    /** Trash and settings from the menu. */
    @Test
    fun trashAndSettings() {
        val b = FakeBackend().apply { unlock() }
        show(b)
        waitFor("Mail")
        compose.onNodeWithText("Mail").performClick()
        waitFor("In den Papierkorb")
        compose.onNodeWithText("In den Papierkorb").performClick()
        waitFor("Tresor")
        compose.onNodeWithText("Menü").performClick()
        compose.onNodeWithText("Papierkorb (1)").performClick()
        waitFor("Wiederherstellen")
        screen("11-trash")
        compose.onNodeWithContentDescription("„Mail“ endgültig löschen").performClick()
        waitFor("„Mail“ endgültig löschen?")
        compose.onNodeWithText("Abbrechen").performClick()
        compose.onNodeWithContentDescription("„Mail“ wiederherstellen").performClick()
        waitFor("Der Papierkorb ist leer.")
        compose.onNodeWithText("Zurück").performClick()
        waitFor("Tresor")
        compose.onNodeWithText("Menü").performClick()
        compose.onNodeWithText("Einstellungen").performClick()
        waitFor("Diese Einstellungen gelten nur für dieses Gerät.")
        screen("12-settings")
    }

    /** A waiting vault: who shares it, the safety number, a name, then the acceptance (spec/05 SH-11). */
    @Test
    fun waitingVaultAndAcceptance() {
        val b = FakeBackend().apply { waiting = listOf(FakeBackend.strangersVault); unlock() }
        show(b)
        waitFor("Tresor")
        compose.onNodeWithText("Menü").performClick()
        compose.onNodeWithText("Wartende Tresore (1)").performClick()
        waitFor(Texts.WAITING_HINT)
        screen("14-waiting")
        compose.onNodeWithText("Annehmen …").performClick()
        waitFor("Eure Sicherheitsnummer")
        compose.onNodeWithText("12345 67890").assertIsDisplayed()
        compose.onNode(hasSetTextAction() and hasText("Name für diesen Kontakt")).performTextReplacement("mara")
        screen("15-accept-owner")
        compose.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("Annehmen"))
        compose.onNodeWithText("Annehmen").performClick()
        waitFor("Kein Tresor wartet.")
        assertTrue(b.calls.toString(), "accept aaaaaaaa01 mara" in b.calls)
    }

    /** The account's agents: what each may ask for, and the revocation after a question (spec/23 AG-5). */
    @Test
    fun agentListAndRevocation() {
        val b = FakeBackend().apply { agentList = listOf(FakeBackend.agentInfo); unlock() }
        show(b)
        waitFor("Tresor")
        compose.onNodeWithText("Menü").performClick()
        compose.onNodeWithText(Texts.AGENT_LIST_TITLE).performClick()
        waitFor(Texts.AGENT_LIST_HINT)
        compose.onNodeWithText(Texts.AGENT_SEES).assertIsDisplayed()
        screen("18-agents")
        compose.onNodeWithText("Widerrufen …").performClick()
        waitFor("„claude-ci“ widerrufen?")
        compose.onNodeWithText("Widerrufen").performClick()
        waitFor(Texts.AGENT_LIST_EMPTY)
        assertTrue(b.calls.toString(), "revoke v:agent" in b.calls)
    }

    /** Without its client state the locked device offers to start anew, after a question (spec/07 CS-23). */
    @Test
    fun missingStateStartsAnewAfterAQuestion() {
        val b = FakeBackend().apply { unlockError = ErrorCode.STATE_MISSING }
        show(b)
        waitFor("Symbolon ist gesperrt")
        compose.onNodeWithText("Entsperren").performClick()
        waitFor("Neu beginnen …")
        screen("16-state-missing")
        compose.onNodeWithText("Neu beginnen …").performClick()
        waitFor("Neu beginnen")
        compose.onNodeWithText("Neu beginnen").performClick()
        compose.waitUntil(TIMEOUT) { "new-state" in b.calls }
        compose.onNodeWithText("Entsperren").performClick()
        waitFor("Gerät bestätigen")
        screen("17-unconfirmed")
    }

    /**
     * The approval of an agent's request after unlock (spec/23 AG-10): agent with fingerprint, the confirmation code
     * with the note to compare it, the purpose marked as unverified; "Freigeben" only after the arming, then exactly
     * the request shown is decided; the TOTP request after it says that the key stays on the device.
     */
    @Test
    fun agentApproval() {
        val b = FakeBackend().apply { agents = listOf(FakeBackend.proxyRequest, FakeBackend.totpRequest) }
        show(b)
        waitFor("Symbolon ist gesperrt")
        compose.onNodeWithText("Entsperren").performClick()
        waitFor(Texts.AGENT_TITLE)
        compose.onNodeWithText("claude-ci").assertIsDisplayed()
        compose.onNodeWithText("Fingerabdruck B4NK-7Q2M-XW3C-9TJD-5ZPF-6HRA-8EGV").assertIsDisplayed()
        compose.onNodeWithText("K7F3-QX9M").assertIsDisplayed()
        compose.onNodeWithText(Texts.AGENT_CONFIRM_NOTE).assertIsDisplayed()
        val list = compose.onNode(hasScrollToNodeAction())
        list.performScrollToNode(hasText("„Release-Tag v1.4.0 pushen“"))
        compose.onNodeWithText("Begründung · ${Texts.AGENT_PURPOSE_NOTE}").assertIsDisplayed()
        list.performScrollToNode(hasContentDescription("Anfrage von claude-ci freigeben"))
        screen("13-agent")
        compose.waitUntilExactlyOneExists(hasContentDescription("Anfrage von claude-ci freigeben") and isEnabled(),
            TIMEOUT)
        compose.onNodeWithContentDescription("Anfrage von claude-ci freigeben").performClick()
        waitFor("Freigegeben für claude-ci.")
        assertTrue(b.calls.toString(), "agent approve a1 h1" in b.calls)
        waitFor(Texts.agentSecret(FakeBackend.totpRequest))
        compose.onNodeWithText("R2D2-C3P0").assertIsDisplayed()
        screen("14-agent-totp")
        compose.onNodeWithText("Zurück").performClick()
        waitFor("Tresor")
        assertTrue(b.calls.toString(), b.calls.none { it.startsWith("agent deny") || it.endsWith("h2") })
    }

    private companion object {
        const val TIMEOUT = 10_000L
    }
}
