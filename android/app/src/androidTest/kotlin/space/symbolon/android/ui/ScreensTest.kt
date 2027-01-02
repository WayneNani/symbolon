package space.symbolon.android.ui

import android.graphics.Bitmap
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.DarkMode
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isEnabled
import androidx.compose.ui.test.isSelected
import androidx.compose.ui.test.junit4.accessibility.enableAccessibilityChecks
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.tryPerformAccessibilityChecks
import androidx.lifecycle.viewModelScope
import androidx.test.espresso.Espresso
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.time.LocalDate
import java.util.concurrent.CountDownLatch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import space.symbolon.android.core.Alert
import space.symbolon.android.core.Approval
import space.symbolon.android.core.ContactCheck
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.ForkFact
import space.symbolon.android.core.ItemSummary
import space.symbolon.android.core.KeyAccess
import space.symbolon.android.core.OrgGroup
import space.symbolon.android.core.OwnAccessRequest
import space.symbolon.android.core.PasskeyRequest
import space.symbolon.android.core.RequestField
import space.symbolon.android.core.ReuploadFailure
import space.symbolon.android.core.Reuploaded
import space.symbolon.android.core.SignInWay
import space.symbolon.android.core.SourceVault
import space.symbolon.android.core.TransferResult
import space.symbolon.android.core.TransferredItem
import space.symbolon.android.core.TrashPlan
import space.symbolon.android.core.VaultReader
import space.symbolon.android.core.WaitingChange
import space.symbolon.android.credentials.PasskeyScreen
import space.symbolon.android.credentials.PasskeyViewModel
import space.symbolon.android.credentials.SignInScreen
import space.symbolon.android.credentials.SignInViewModel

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

    private fun show(b: FakeBackend, dark: Boolean = false, agentNotified: () -> String? = { null }): AppViewModel {
        val vm = AppViewModel(b, Dispatchers.IO, agentNotified = agentNotified).also { models += it }
        compose.setContent { DeviceConfigurationOverride(DeviceConfigurationOverride.DarkMode(dark)) { SymbolonScreens(vm, "Emulator") } }
        return vm
    }

    private fun waitFor(text: String) = compose.waitUntilExactlyOneExists(hasText(text), TIMEOUT)

    /** The name of a tab stands in the bar as well. */
    private fun waitForHeading(text: String) =
        compose.waitUntilExactlyOneExists(hasText(text) and SemanticsMatcher.keyIsDefined(SemanticsProperties.Heading), TIMEOUT)

    private fun waitForAction(description: String) = compose.waitUntilExactlyOneExists(hasContentDescription(description), TIMEOUT)

    private fun waitForChoice(chip: String) = compose.waitUntilExactlyOneExists(hasText(chip) and isSelected() and hasClickAction(), TIMEOUT)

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

    /** Saving a passkey of a website: locked, the choice, a failed attempt (spec/29 PA-9, PA-11). */
    @Test
    fun savingAPasskey() {
        val b = FakeBackend()
        b.creation = b.creation!!.copy(existing = b.passkeys!!.choices[0])
        val vm = PasskeyViewModel(b, Dispatchers.IO, PasskeyRequest("{}", "https://www.example.org", ByteArray(32)))
        var answer = ""
        compose.setContent { PasskeyScreen(vm, done = { answer = it }, known = {}, cancel = { answer = "cancelled" }) }
        waitFor("Entsperre, um den Passkey für www.example.org zu speichern.")
        screen("passkey-locked")
        compose.onNodeWithText("Entsperren").performClick()
        waitFor("Die Anfrage kommt von www.example.org.")
        waitFor("In „Mail · Persönlich“ ist schon ein Passkey für dieses Konto. Er bleibt. Klappt der neue, kannst du den alten entfernen.")
        compose.onNodeWithText("Tresor: Familie").performScrollTo().performClick()
        waitFor("„Familie“ ist geteilt. Alle, die den Eintrag sehen, können sich damit anmelden.")
        screen("passkey-save")
        b.savePasskeyError = ErrorCode.UNAVAILABLE
        compose.onNodeWithText("Speichern").performScrollTo().performClick()
        waitFor("Nicht gespeichert")
        screen("passkey-unsaved")
        b.savePasskeyError = null
        compose.onNodeWithText("Erneut versuchen").performClick()
        compose.waitUntil(TIMEOUT) { answer == """{"id":"new"}""" }
        assertEquals("passkey-save f", b.calls.last())
    }

    /** What to mind before a sign-in: nothing is signed before "Anmelden", which a lasting tap does not reach (spec/29 PA-11). */
    @Test
    fun aSignInWithAWarning() {
        val b = FakeBackend().apply { unlock() }
        val vm = SignInViewModel(b, Dispatchers.IO, PasskeyRequest("{}", "https://www.example.org", ByteArray(32)), "f:2", "k2")
        var answer = ""
        compose.setContent { SignInScreen(vm, done = { answer = it }, failed = { answer = it.name }) }
        waitFor("Bei www.example.org anmelden")
        waitFor("Andere können oder konnten in „Familie“ schreiben. Prüfe, ob das dein Konto ist.")
        compose.waitUntilExactlyOneExists(hasText("Anmelden") and isEnabled(), TIMEOUT)
        screen("passkey-sign-in")
        assertEquals(listOf("unlock"), b.calls)
        compose.onNodeWithText("Abbrechen").performClick()
        compose.waitUntil(TIMEOUT) { answer == "CANCELLED" }
        assertEquals(listOf("unlock"), b.calls)
        compose.onNodeWithText("Anmelden").performClick()
        compose.waitUntil(TIMEOUT) { answer == """{"id":"k2"}""" }
    }

    /** The page knows the passkey already; it learns that only when the user has seen it (PA-10). */
    @Test
    fun aPasskeyThatThePageKnows() {
        val b = FakeBackend().apply { unlock() }
        b.creation = b.creation!!.copy(excluded = true, existing = b.passkeys!!.choices[0])
        var told = false
        val vm = PasskeyViewModel(b, Dispatchers.IO, PasskeyRequest("{}", "https://example.org", ByteArray(32)))
        compose.setContent { PasskeyScreen(vm, done = {}, known = { told = true }, cancel = {}) }
        waitFor("Für dieses Konto ist schon einer gespeichert: „Mail · Persönlich“. Du kannst dich damit anmelden.")
        screen("passkey-known")
        assertEquals(false, told)
        compose.onNodeWithText("Verstanden").performClick()
        compose.waitForIdle()
        assertTrue(told)
    }

    @Test
    fun setupStartsPairing() {
        val b = FakeBackend(setupKind = "new")
        show(b)
        waitFor("Willkommen bei Symbolon")
        screen("01-setup")
        compose.onNodeWithText(AccountTexts.PAIR).performClick()
        waitFor("Dieses Handy dazunehmen")
        fillAccount()
        screen("48-setup-pair")
        scrollTo(hasText("Kopplung starten")).performClick()
        waitForHeading("Tresor")
        assertTrue(b.calls.toString(), "pair https://symbolon.example alice Emulator" in b.calls)
    }

    private fun fillAccount() {
        scrollTo(hasSetTextAction() and hasText("Server")).performTextReplacement("https://symbolon.example")
        scrollTo(hasSetTextAction() and hasText("Kontoname")).performTextReplacement("alice")
    }

    /** A new account: the form, the sheet with the codes, one of them typed back (spec/05 §1). */
    @Test
    fun newAccount() {
        val b = FakeBackend(setupKind = "new")
        val vm = show(b)
        waitFor("Willkommen bei Symbolon")
        compose.onNodeWithText(AccountTexts.CREATE).performClick()
        waitFor("Neues Konto")
        fillAccount()
        scrollTo(hasText("Weiter")).assertIsNotEnabled()
        scrollTo(hasSetTextAction() and hasText("Einladung des Servers")).performTextReplacement("token")
        scrollTo(hasText("Erweitert: ${AccountTexts.RPID}")).performClick()
        scrollTo(hasSetTextAction() and hasText(AccountTexts.RPID))
        screen("49-new-account")
        scrollTo(hasText("Weiter")).performClick()
        waitFor(AccountTexts.CODES)
        screen("50-codes")
        vm.back()
        waitFor("Willkommen bei Symbolon")
        compose.onNodeWithText(AccountTexts.CREATE).performClick()
        waitFor("Neues Konto")
        fillAccount()
        scrollTo(hasSetTextAction() and hasText("Einladung des Servers")).performTextReplacement("token")
        scrollTo(hasText("Weiter")).performClick()
        waitFor(AccountTexts.CODES)
        val field = hasSetTextAction() and hasText(AccountTexts.CODES_TRY)
        scrollTo(field).performTextReplacement("falsch")
        scrollTo(hasText("Konto anlegen")).performClick()
        waitFor(AccountTexts.wrongCode(2))
        scrollTo(field).performTextReplacement(FakeBackend.sheet.codes[4])
        scrollTo(hasText("Konto anlegen"))
        screen("51-code-back")
        compose.onNodeWithText("Konto anlegen").performClick()
        waitFor(AccountTexts.CREATED)
        waitFor("Mail")
    }

    /** A recovery: the fingerprint first, then the code, then the confirmation without another device (spec/05 §4, CF-5). */
    @Test
    fun recoverAndConfirmAlone() {
        val b = FakeBackend(setupKind = "new").apply { alone = true }
        show(b)
        waitFor("Willkommen bei Symbolon")
        compose.onNodeWithText(AccountTexts.RECOVER).performClick()
        waitFor("Konto wiederherstellen")
        fillAccount()
        scrollTo(hasText("Weiter")).performClick()
        waitFor(FakeBackend.FINGERPRINT)
        scrollTo(hasSetTextAction() and hasText("Ein Wiederherstellungscode")).performTextReplacement(FakeBackend.sheet.codes[0])
        scrollTo(hasText("Wiederherstellen")).assertIsNotEnabled()
        scrollTo(hasText(AccountTexts.MATCHES)).performClick()
        screen("52-recover")
        scrollTo(hasText("Wiederherstellen")).performClick()
        waitFor("Dieses Gerät bestätigen")
        waitFor("WXYZ-1234")
        screen("53-confirm")
        compose.onNodeWithText(AccountTexts.ALONE).performClick()
        waitFor(AccountTexts.ALONE_TITLE)
        compose.waitUntil(TIMEOUT) { "cancel-confirm" in b.calls }
        scrollTo(hasText("Entfernt am", substring = true)).assertIsDisplayed()
        screen("54-history")
        val confirm = hasText("Dieses Gerät bestätigen") and hasClickAction()
        scrollTo(confirm).assertIsNotEnabled()
        b.past = b.past.copy(head = "h2", own = "contradicted")
        scrollTo(hasText(AccountTexts.RECOGNISED)).performClick()
        scrollTo(confirm).performClick()
        waitForNode(AccountTexts.verdict(b.past)!!)
        waitForNode(AccountTexts.HISTORY_CHANGED)
        scrollTo(hasText(AccountTexts.RECOGNISED)).assertIsOff().assertIsNotEnabled()
        scrollTo(confirm).assertIsNotEnabled()
        screen("55-contradicted")
        assertTrue("one call, with what was shown: ${b.calls}", b.calls.filter { it.startsWith("alone") } == listOf("alone h1 exact"))
    }

    /** The devices: a removal with its preview, new codes, and the deletion with the typed name. */
    @Test
    fun devicesCodesAndDeletion() {
        val b = FakeBackend().apply { unlock() }
        openMenu(b, "Konto", AccountTexts.DEVICES, "Emulator")
        screen("56-devices")
        scrollTo(hasContentDescription("Laptop: Umbenennen …")).performClick()
        waitFor("Alle deine Geräte zeigen den neuen Namen. Der Server sieht ihn nicht.")
        compose.onNode(hasSetTextAction()).performTextReplacement(" ")
        compose.onNodeWithText("Speichern").assertIsNotEnabled()
        compose.onNode(hasSetTextAction()).performTextReplacement("Altes Notebook")
        screen("56-rename-device")
        compose.onNodeWithText("Speichern").performClick()
        waitFor(AccountTexts.registered("Laptop"))
        scrollTo(hasContentDescription("Altes Notebook: Entfernen …")).performClick()
        waitFor("„Altes Notebook“ entfernen?")
        screen("57-remove-device")
        compose.onNodeWithText("Entfernen").performClick()
        waitFor(AccountTexts.REMOVED)
        compose.waitUntilDoesNotExist(hasText("Altes Notebook"), TIMEOUT)
        scrollTo(hasText("Neue Codes …")).performClick()
        waitFor(AccountTexts.replaces(7))
        scrollTo(hasSetTextAction() and hasText(AccountTexts.CODES_TRY)).performTextReplacement(FakeBackend.sheet.codes[0])
        scrollTo(hasText("Codes speichern")).performClick()
        waitFor(AccountTexts.CODES_STORED)
        scrollTo(hasText("10 von 10 Codes gelten")).assertIsDisplayed()
        scrollTo(hasText("Konto löschen …")).performClick()
        waitFor("Konto „alice“ endgültig löschen?")
        compose.onNodeWithText("Endgültig löschen").assertIsNotEnabled()
        compose.onNode(hasSetTextAction() and hasText("Zur Bestätigung", substring = true)).performTextReplacement("alice")
        screen("58-delete-account")
        compose.onNodeWithText("Endgültig löschen").performClick()
        waitFor(AccountTexts.DELETED)
        waitFor("Willkommen bei Symbolon")
    }

    /** A sign-in with a security key: none there, no permission, then the touch, which is cancelled. */
    @Test
    fun signInWithSecurityKey() {
        val b = FakeBackend(setupKind = "new").apply { keyAccess = KeyAccess.MISSING }
        show(b)
        waitFor("Willkommen bei Symbolon")
        scrollTo(hasText(AccountTexts.KEY)).performClick()
        waitFor(AccountTexts.KEY_SIGN_IN)
        fillAccount()
        scrollTo(hasText("Weiter")).performClick()
        waitFor(AccountTexts.KEY_PLUG)
        compose.onNodeWithText("Weiter").performClick()
        waitFor(AccountTexts.KEY_MISSING)
        screen("64-key-missing")
        b.keyAccess = KeyAccess.DENIED
        compose.onNodeWithText("Weiter").performClick()
        waitFor(AccountTexts.KEY_DENIED)
        b.keyAccess = KeyAccess.READY
        b.keyWait = CountDownLatch(1)
        compose.onNodeWithText("Weiter").performClick()
        waitFor(AccountTexts.KEY_TOUCH)
        screen("65-key-touch")
        compose.onNodeWithText("Abbrechen").performClick()
        waitFor("Willkommen bei Symbolon")
    }

    /** A new key of the account; the PIN field shows only when the key asks, and is empty after each try. */
    @Test
    fun addSecurityKey() {
        val b = FakeBackend().apply { unlock() }
        b.keyUnconfirmed = true
        openMenu(b, "Konto", AccountTexts.DEVICES, "Emulator")
        scrollTo(hasText("${AccountTexts.KEY_ADD} …")).performClick()
        waitFor(AccountTexts.KEY_PLUG)
        val pin = hasSetTextAction() and hasText(AccountTexts.KEY_PIN)
        compose.onNode(pin).assertDoesNotExist()
        compose.onNode(hasSetTextAction() and hasText("Name")).performTextReplacement("YubiKey blau")
        screen("66-add-key")
        compose.onNodeWithText("Weiter").performClick()
        compose.waitUntil(TIMEOUT) { compose.onAllNodes(pin).fetchSemanticsNodes().size == 1 }
        compose.onNode(pin).performTextReplacement("1111")
        compose.onNodeWithText("Weiter").performClick()
        waitFor(AppViewModel.messageOf(ErrorCode.PIN_INVALID))
        compose.onNodeWithText("Weiter").assertIsNotEnabled() // the field is empty again
        compose.onNode(pin).performTextReplacement(FakeBackend.KEY_PIN)
        screen("67-key-pin")
        compose.onNodeWithText("Weiter").performClick()
        waitFor("Diesem Security Key vertrauen?")
        screen("69-key-unconfirmed")
        compose.onNodeWithText("Trotzdem hinzufügen").performClick()
        compose.waitUntil(TIMEOUT) { compose.onAllNodes(pin).fetchSemanticsNodes().size == 1 }
        compose.onNode(pin).performTextReplacement(FakeBackend.KEY_PIN)
        compose.onNodeWithText("Weiter").performClick()
        waitFor(AccountTexts.KEY_ADDED)
        waitForNode("YubiKey blau")
        screen("68-key-added")
    }

    /** What came in for a request, taken with a title; a new request; the shared links below (spec/18). */
    @Test
    fun linksAndRequests() {
        val b = FakeBackend().apply { unlock() }
        openMenu(b, "Teilen", AccountTexts.LINKS, AccountTexts.UNCONFIRMED)
        screen("59-links")
        scrollTo(hasContentDescription("WLAN der Werkstatt, Nr. 1: Passwort anzeigen")).performClick()
        waitForNode(FakeBackend.ANSWER_SECRET)
        scrollTo(hasContentDescription("WLAN der Werkstatt, Nr. 1: Übernehmen …")).performClick()
        waitFor("Als neuen Eintrag übernehmen?")
        screen("60-accept-answer")
        compose.onNode(hasSetTextAction() and hasText("Titel des neuen Eintrags")).performTextReplacement("Gast-WLAN")
        compose.onNodeWithText("Übernehmen").performClick()
        waitFor("Nichts eingegangen.")
        assertTrue(b.calls.toString(), "accept-answer r1 1 'Gast-WLAN'" in b.calls)
        scrollTo(hasText("Neue Anfrage …")).performClick()
        waitFor(AccountTexts.REQUEST_BODY)
        scrollTo(hasSetTextAction() and hasText("Wofür? Das sieht der Absender")).performTextReplacement("Zugang zur Kamera")
        scrollTo(hasText("Feld hinzufügen")).performClick()
        scrollTo(hasSetTextAction() and hasText("Feld 2")).performTextReplacement("Benutzername")
        screen("61-new-request")
        scrollTo(hasText("Link erstellen")).performClick()
        waitForNode("Zugang zur Kamera")
        val d = b.requestDrafts.single()
        assertTrue(d.fields.toString(), d.fields == listOf(RequestField("Passwort", true), RequestField("Benutzername", false)))
        scrollTo(hasText("Geteilte Links"))
        screen("62-requests")
    }

    /** Sharing an item with somebody who confirms an address (spec/18 §10): the warning, a refusal, the steps. */
    @Test
    fun shareWithMailedCode() {
        val b = FakeBackend(withTotp = false).apply { unlock(); shareError = ErrorCode.NO_MAIL }
        show(b)
        waitFor("Mail")
        compose.onNodeWithText("Mail").performClick()
        waitForAction("Weitere Aktionen")
        compose.onNodeWithContentDescription("Weitere Aktionen").performClick()
        waitFor("Per Link teilen")
        compose.onNodeWithText("Per Link teilen").performClick()
        waitFor("Link erstellen")
        scrollTo(hasSetTextAction() and hasText("E-Mail-Adresse des Empfängers")).performTextReplacement("jo@example.net")
        scrollTo(hasText(AccountTexts.MAIL_CHANNEL))
        screen("100-share-mail")
        compose.onNodeWithText("Link erstellen").performClick()
        waitFor(AppViewModel.messageOf(ErrorCode.NO_MAIL))
        screen("101-share-no-mail")
        b.shareError = null
        compose.onNodeWithText("Link erstellen").performClick()
        waitFor("Link kopiert")
        screen("102-share-sent")
        compose.onNodeWithText("Fertig").performClick()
        waitForAction("Weitere Aktionen")
        assertTrue(b.shareDrafts.single().email == "jo@example.net")
    }

    /** Waits until a list has [text], also below the fold. */
    private fun waitForNode(text: String) = compose.waitUntil(TIMEOUT) {
        runCatching { compose.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(text)) }.isSuccess
    }

    @Test
    fun pairingCodeIsShown() {
        show(FakeBackend(setupKind = "pairing"))
        waitFor("Kopplungscode")
        compose.onNodeWithText("CODE").assertIsDisplayed()
        screen("02-pairing")
        compose.onNodeWithText("Abbrechen").performClick()
        waitFor("Willkommen bei Symbolon")
    }

    @Test
    fun unlockListRevealLock() {
        val b = FakeBackend()
        show(b)
        waitFor("Symbolon ist gesperrt")
        screen("03-locked")
        compose.onNodeWithText("Entsperren").performClick()
        waitForHeading("Tresor")
        waitFor("Mail")
        compose.onNodeWithText("alice").assertIsDisplayed()
        screen("04-vault")

        compose.onNodeWithText("Mail").performClick()
        waitForAction("Bearbeiten")
        compose.onNodeWithText("••••••••").assertIsDisplayed()
        compose.onNodeWithContentDescription("Passwort anzeigen").performClick()
        waitFor("s3cret")
        compose.onNodeWithContentDescription("Passwort kopieren").assertIsDisplayed()
        compose.onNodeWithContentDescription("Benutzername kopieren").assertIsDisplayed()
        screen("05-item")

        compose.onNodeWithContentDescription("Sperren").performClick()
        waitFor("Symbolon ist gesperrt")
        compose.onNodeWithText("s3cret").assertDoesNotExist()
        compose.onNodeWithText("Mail").assertDoesNotExist()
    }

    /** The star of an item, and the list of the favourites. */
    @Test
    fun favorites() {
        show(FakeBackend().apply { unlock() })
        waitFor("Mail")
        compose.onNodeWithText("Favoriten").performClick()
        waitFor(Texts.NO_FAVORITES)
        compose.onNodeWithText(SharingTexts.ALL_ITEMS).performClick()
        waitFor("Mail")
        compose.onNodeWithText("Mail").performClick()
        waitForAction("Zu Favoriten hinzufügen")
        compose.onNodeWithContentDescription("Zu Favoriten hinzufügen").performClick()
        waitForAction("Aus Favoriten entfernen")
        screen("05a-favorite")
        compose.onNodeWithContentDescription("Zurück").performClick()
        waitForAction("Favorit")
        compose.onNodeWithText("Favoriten").performClick()
        waitFor("Mail")
        screen("04a-favorites")
    }

    /** Two items picked with a long press and a tap: the question before the trash, then the move with its readers and its end. */
    @Test
    fun selectAndMove() {
        val b = FakeBackend().apply {
            vaults = vaults + FakeBackend.householdVault
            more = listOf(ItemSummary("v:9", "Bank", "", "login", emptyList(), "", false))
            target = { it.copy(readers = listOf(VaultReader("bob", "Bob")), shown = listOf("bob"), losers = listOf("Carol")) }
            trashPlan = TrashPlan(listOf("v:1", "v:9"), sources = listOf(SourceVault("v", "Persönlich", 2)))
            unlock()
        }
        show(b)
        waitFor("Bank")
        compose.onNodeWithText("Mail").performTouchInput { longClick() }
        waitFor("1 ausgewählt")
        compose.onNodeWithText("Bank").performClick()
        waitFor("2 ausgewählt")
        screen("04b-selection")
        compose.onNodeWithContentDescription("In den Papierkorb").performClick()
        waitFor("2 Einträge in den Papierkorb?")
        screen("04c-trash-question")
        compose.onNodeWithText("Abbrechen").performClick()
        compose.onNodeWithContentDescription(TransferTexts.OPEN).performClick()
        waitFor("Nach")
        compose.onNode(hasText("Verschieben") and hasClickAction() and !isSelected()).assertIsNotEnabled()
        compose.onNodeWithText("Haushalt").performScrollTo().performClick()
        waitFor("2 nach „Haushalt“ verschieben")
        compose.onNodeWithText("Bob kann danach alles in diesen Einträgen lesen").assertIsDisplayed()
        screen("04d-transfer")
        b.answers += { TransferResult(listOf(TransferredItem("v:1", "target")), "unavailable", true) }
        compose.onNodeWithText("2 nach „Haushalt“ verschieben").performClick()
        waitFor("1 Eintrag liegt noch am alten Ort")
        screen("04e-transfer-result")
        compose.onNodeWithText("Erneut versuchen").performClick()
        waitFor("2 Einträge sind jetzt in „Haushalt“")
        waitForHeading("Tresor")
    }

    /** What the user waits for is seen: the unlock, the list and a new account; a success goes by itself, an error stays. */
    @Test
    fun waitsAndMessages() {
        val b = FakeBackend().apply { gate = CountDownLatch(1) }
        val vm = show(b)
        waitFor("Symbolon ist gesperrt")
        compose.onNodeWithText("Entsperren").performClick()
        waitFor("Wird entsperrt …")
        compose.onNodeWithText("Bitte warten").assertIsNotEnabled()
        screen("91-unlocks")
        val list = CountDownLatch(1)
        b.gate!!.also { b.gate = list }.countDown()
        waitForAction("Einträge werden geladen")
        screen("92-loads")
        list.countDown()
        waitFor("Mail")
        compose.onNodeWithContentDescription("Passwort von Mail kopieren").performClick()
        waitForAction("Hinweis")
        screen("93-hint")
        compose.mainClock.advanceTimeBy(60_000)
        compose.waitUntilDoesNotExist(hasContentDescription("Hinweis"), TIMEOUT)
        vm.openScan(false)
        waitForAction("Fehler")
        compose.mainClock.advanceTimeBy(60_000)
        screen("94-error")
        compose.onNodeWithContentDescription("Meldung schließen").performClick()
        compose.waitUntilDoesNotExist(hasContentDescription("Fehler"), TIMEOUT)
    }

    /** The dark colours: the checks of the contrast run on the kinds of cards, buttons and messages. */
    @Test
    fun dark() {
        val b = FakeBackend().apply {
            alarm = true
            unlock()
        }
        val vm = show(b, dark = true)
        waitForHeading("Tresor")
        screen("97-dark-vault")
        compose.onNodeWithText("Mail").performClick()
        waitForAction("Bearbeiten")
        screen("98-dark-item")
        vm.openAlerts()
        waitForHeading("Meldungen")
        vm.openScan(false)
        waitForAction("Fehler")
        screen("99-dark-alerts")
    }

    /** While the account arises, nothing of the page below can be touched, and back does not leave it. */
    @Test
    fun accountArises() {
        val b = FakeBackend(setupKind = "new").apply { gate = CountDownLatch(1) }
        val vm = show(b)
        waitFor("Willkommen bei Symbolon")
        vm.chooseSetup(SetupStep.Create)
        vm.startAccount("https://symbolon.example", "alice", "Emulator", "", "token")
        waitFor(AccountTexts.CODES)
        scrollTo(hasSetTextAction() and hasText(AccountTexts.CODES_TRY)).performTextReplacement(FakeBackend.sheet.codes[4])
        scrollTo(hasText("Konto anlegen")).performClick()
        waitFor("Konto wird angelegt …")
        compose.onNodeWithText("Konto anlegen").assertDoesNotExist()
        screen("95-account-arises")
        Espresso.pressBack()
        compose.onNodeWithText("Konto wird angelegt …").assertIsDisplayed()
        b.gate!!.countDown()
        waitFor(AccountTexts.CREATED)
        screen("96-created")
    }

    /** What the last sync left open stands above the list, like on the desktop. */
    @Test
    fun incompleteSyncIsShown() {
        show(FakeBackend().apply { failedVaults = listOf("a", "b"); maintenancePending = true; unlock() })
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
        waitForAction("Meldungen öffnen")
        screen("07-alarm-banner")
        compose.onNodeWithText("Mail").performClick()
        waitForAction("Bearbeiten")
        compose.onNodeWithContentDescription("Meldungen öffnen").assertIsDisplayed()
        compose.onNodeWithContentDescription("Meldungen öffnen").performClick()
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
        compose.onNodeWithContentDescription("Meldungen öffnen").assertDoesNotExist()
        assertTrue(b.calls.toString(), "resolve tl accept" in b.calls)
    }

    /** A new login from the vault list: type, title, generated password, save. */
    @Test
    fun createLogin() {
        val b = FakeBackend().apply { unlock() }
        show(b)
        waitForHeading("Tresor")
        compose.onNodeWithContentDescription("Neuer Eintrag").performClick()
        waitFor("Neuer Eintrag")
        compose.onNode(hasSetTextAction() and hasText("Titel")).performTextReplacement("Bank")
        compose.onNodeWithContentDescription("Passwort generieren").performClick()
        screen("10-editor")
        compose.onNodeWithText("Speichern").performClick()
        compose.waitUntil(TIMEOUT) { b.drafts.isNotEmpty() }
        assertTrue(b.drafts.single().fields.any { it.value == "generated-password-20" })
    }

    /** The ways to sign in and the tags of an item, their editor, and the places in the report. */
    @Test
    fun waysAndTags() {
        val b = FakeBackend()
        val vm = show(b)
        waitFor("Symbolon ist gesperrt")
        compose.onNodeWithText("Entsperren").performClick()
        waitFor("Mail")
        compose.onNodeWithText("Mail").performClick()
        waitForAction("Bearbeiten")
        scrollTo(hasText("Passkey, ohne Passwort · YubiKey A"))
        scrollTo(hasText("# Arbeit"))
        screen("60-ways")
        scrollTo(hasContentDescription("Passkey entfernen")).performClick()
        waitFor("Passkey entfernen?")
        screen("60-passkey")
        compose.onNodeWithText("Entfernen").performClick()
        compose.waitUntil(TIMEOUT) { "remove-passkey v:1" in b.calls }
        compose.onNodeWithContentDescription("Bearbeiten").performClick()
        waitFor("Speichern")
        scrollTo(hasText("Anmeldeweg hinzufügen")).performClick()
        scrollTo(hasSetTextAction() and hasText("Wo liegt Anmeldeweg 3?")).performTextReplacement("Handy")
        scrollTo(hasText("Anmeldeweg hinzufügen")).performClick()
        scrollTo(hasContentDescription("Vorhandenen Ort für Anmeldeweg 4 wählen")).performClick()
        screen("61-ways-edit")
        compose.onNode(hasText("YubiKey A") and hasClickAction() and !hasSetTextAction()).performClick()
        scrollTo(hasContentDescription("Vorhandenen Tag hinzufügen")).performClick()
        compose.onNodeWithText("leer").performClick()
        scrollTo(hasContentDescription("Anmeldeweg 1 entfernen")).performClick()
        compose.onNodeWithText("Speichern").performClick()
        compose.waitUntil(TIMEOUT) { b.drafts.isNotEmpty() }
        assertEquals(listOf(SignInWay("codes", ""), SignInWay("security-key", "Handy"),
            SignInWay("security-key", "YubiKey A")), b.drafts.single().signIn)
        assertEquals(listOf("Arbeit", "leer"), b.drafts.single().tags)
        waitForAction("Bearbeiten")
        scrollTo(hasText("# Arbeit")).performClick()
        waitForChoice("# Arbeit")
        screen("62-tag")
        vm.openReport()
        waitFor("Sicherheitsbericht")
        scrollTo(hasText("Passkey, ohne Passwort · einziger Weg"))
        screen("63-places")
    }

    /** Trash and settings from the tab of the account. */
    @Test
    fun trashAndSettings() {
        val b = FakeBackend().apply { unlock() }
        show(b)
        waitFor("Mail")
        compose.onNodeWithText("Mail").performClick()
        waitForAction("Weitere Aktionen")
        screen("64-item")
        compose.onNodeWithContentDescription("Weitere Aktionen").performClick()
        compose.onNodeWithText("In den Papierkorb").performClick()
        waitFor("Noch keine Einträge")
        screen("90-empty")
        fromMenu("Konto", "Papierkorb")
        waitFor("Wiederherstellen")
        screen("11-trash")
        compose.onNodeWithContentDescription("„Mail“ endgültig löschen").performClick()
        waitFor("„Mail“ endgültig löschen?")
        compose.onNodeWithText("Abbrechen").performClick()
        compose.onNodeWithContentDescription("„Mail“ wiederherstellen").performClick()
        waitFor("Der Papierkorb ist leer.")
        compose.onNodeWithContentDescription("Zurück").performClick()
        waitForHeading("Konto")
        screen("63-menu")
        scrollTo(hasText("Einstellungen")).performClick()
        waitFor("Diese Einstellungen gelten nur für dieses Gerät.")
        screen("12-settings")
    }

    /** The code of a new backup stands until the user wrote it down (spec/05 EX-3). */
    @Test
    fun backup() {
        val vm = show(FakeBackend().apply { unlock() })
        waitFor("Mail")
        vm.openSettings()
        waitFor(Texts.BACKUP)
        scrollTo(hasText("Sicherung speichern …")).assertIsDisplayed()
        vm.saveBackup({ 9 }, {})
        waitFor(FakeBackend.BACKUP_CODE)
        compose.onNodeWithText(Texts.backupLeft(listOf("Verein"))).assertIsDisplayed()
        compose.onNodeWithText("Fertig").assertIsNotEnabled()
        screen("42-backup")
        compose.onNodeWithText("Ich habe den Code aufgeschrieben").performClick()
        compose.onNodeWithText("Fertig").performClick()
        compose.waitUntilDoesNotExist(hasText(FakeBackend.BACKUP_CODE), TIMEOUT)
    }

    /** A new SSH key needs a title only; a pasted one has the fields of the type (spec/09 SA-17). */
    @Test
    fun newSshKey() {
        val b = FakeBackend().apply { unlock() }
        val vm = show(b)
        waitFor("Mail")
        vm.newItem()
        waitFor("Neuer Eintrag")
        compose.onNodeWithText("Typ: Login").performClick()
        compose.onNodeWithText("SSH-Schlüssel").performClick()
        waitFor("Neuen Schlüssel erzeugen")
        compose.onNodeWithText("Notizen").assertDoesNotExist()
        compose.onNodeWithText("Vorhandenen einfügen").performClick()
        scrollTo(hasSetTextAction() and hasText("Notizen"))
        scrollTo(hasText("Neuen Schlüssel erzeugen")).performClick()
        compose.onNodeWithText("Schlüsseltyp: Ed25519 (empfohlen)").performClick()
        compose.onNodeWithText("ECDSA P-256").performClick()
        compose.onNode(hasSetTextAction() and hasText("Titel")).performTextReplacement("Server")
        scrollTo(hasSetTextAction() and hasText("Kommentar (freiwillig)")).performTextReplacement("handy")
        screen("43-ssh-key")
        compose.onNodeWithText("Speichern").performClick()
        waitFor("Gespeichert.")
        assertTrue(b.calls.toString(), "ssh-key v Server 'handy' ecdsa" in b.calls)
    }

    /** The requests, an approval that needs a tick, a request of the own account and the end of the own access (spec/12). */
    @Test
    fun emergencyAccess() {
        val b = FakeBackend().apply { emergency = FakeBackend.emergencyAccess; unlock() }
        openMenu(b, "Sicherheit", EmergencyTexts.TITLE, EmergencyTexts.UNFINISHED)
        screen("44-emergency")
        compose.onNodeWithText(EmergencyTexts.FINISH).performClick()
        waitFor("Bereit")
        scrollTo(hasContentDescription("ida möchte an das Konto von tom: Freigeben …")).performClick()
        waitFor("Anteil für ida freigeben?")
        compose.onNodeWithText("Freigeben").assertIsNotEnabled()
        screen("45-approve")
        compose.onNodeWithText("Ich habe versucht, tom zu erreichen").performScrollTo().performClick()
        compose.onNodeWithText("Freigeben").performClick()
        waitFor(EmergencyTexts.APPROVED)
        assertTrue(b.calls.toString(), "emergency-approve r2" in b.calls)
        scrollTo(hasContentDescription("tom: ${EmergencyTexts.REQUEST}")).performClick()
        waitFor("Zugang zum Konto von tom anfragen?")
        compose.onNode(hasText("Anfragen") and hasClickAction()).performClick() // the heading has the same text
        waitFor(EmergencyTexts.REQUESTED)
        scrollTo(hasText("1 von 2 Anteilen da"))
        screen("46-requests")
        scrollTo(hasContentDescription("mara möchte an dein Konto: Ablehnen …")).performClick()
        waitFor("Notfallzugang aufheben?")
        compose.onNodeWithText("Aufheben").performClick()
        waitFor(EmergencyTexts.REVOKED)
        scrollTo(hasText("Einrichten …")).assertIsDisplayed()
    }

    /** Only compared contacts can become trustees, at least two of them (spec/12 EA-2). */
    @Test
    fun emergencySetup() {
        val b = FakeBackend().apply { unlock() }
        val vm = openMenu(b, "Sicherheit", EmergencyTexts.TITLE, "Einrichten …")
        compose.onNodeWithText("Einrichten …").performClick()
        waitFor(EmergencyTexts.TOO_FEW)
        vm.back()
        waitFor("Einrichten …")
        b.contacts = b.contacts.map { it.copy(pin = "verified") }
        compose.onNodeWithText("Einrichten …").performClick()
        waitFor(EmergencyTexts.PEOPLE)
        scrollTo(hasText("mara")).performClick()
        scrollTo(hasText("Einrichten")).assertIsNotEnabled()
        scrollTo(hasText("tom")).performClick()
        scrollTo(hasText("Wartezeit: 14 Tage")).performClick()
        compose.onNodeWithText("30 Tage").performClick()
        screen("47-emergency-setup")
        scrollTo(hasText("Einrichten")).performClick()
        waitFor("2 von 2 müssen zustimmen · 30 Tage Wartezeit")
        assertTrue(b.calls.toString(), b.calls.any { it.startsWith("emergency-setup c1,c2 2 30") })
    }

    /** A waiting vault: who shares it, the safety number, a name, then the acceptance (spec/05 SH-11). */
    @Test
    fun waitingVaultAndAcceptance() {
        val b = FakeBackend().apply { waiting = listOf(FakeBackend.strangersVault); unlock() }
        show(b)
        waitForHeading("Tresor")
        fromMenu("Teilen", "Wartende Tresore")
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

    /** The account's agents (spec/23 AG-5): a new access after its question, and the revocation. */
    @Test
    fun agentRightsAndRevocation() {
        val b = FakeBackend().apply {
            agentList = listOf(FakeBackend.agentInfo)
            agentChoices = FakeBackend.agentChoices
            unlock()
        }
        show(b)
        waitForHeading("Tresor")
        fromMenu("Sicherheit", AgentTexts.TITLE)
        waitFor(AgentTexts.HINT)
        screen("18-agents")
        compose.onNodeWithText("claude-ci").performClick()
        waitFor(AgentTexts.EACH)
        compose.onNodeWithText(AgentTexts.SEES).assertIsDisplayed()
        screen("18-agent-rights")
        compose.onNodeWithText(AgentTexts.ADD).performClick()
        waitFor(AgentTexts.FOREIGN)
        screen("18-agent-pick")
        compose.onNodeWithText("Bau-Token").performClick()
        waitForHeading("Bau-Token")
        scrollTo(hasText("Weiter")).assertIsNotEnabled()
        scrollTo(hasText(AgentTexts.ADD_HOST)).performTextInput("ci.example.org")
        compose.onNodeWithContentDescription("Adresse übernehmen").performClick()
        waitFor("ci.example.org")
        screen("18-agent-access")
        scrollTo(hasText("Weiter")).performClick()
        waitFor("Zugriff erlauben?")
        screen("18-agent-question")
        compose.onNodeWithText("Erlauben").performClick()
        waitFor(AgentTexts.EACH)
        assertTrue(b.calls.toString(), "agent-set  bau-token [ci.example.org]" in b.calls)

        scrollTo(hasText("${AgentTexts.revoke(FakeBackend.agentInfo)} …")).performClick()
        waitFor("„claude-ci“ widerrufen?")
        compose.onNodeWithText("Widerrufen").performClick()
        waitFor(AgentTexts.EMPTY)
        assertTrue(b.calls.toString(), "revoke v:agent" in b.calls)
    }

    /** A request the agent's record does not allow (spec/23 AG-31) is shown without a decision and leads to the rights. */
    @Test
    fun refusedAgentRequest() {
        val b = FakeBackend().apply {
            agentsRefused = listOf(FakeBackend.agentRefusal)
            agentList = listOf(FakeBackend.agentInfo)
            unlock()
        }
        show(b)
        waitForHeading("Tresor")
        fromMenu("Sicherheit", AppViewModel.AGENTS_MENU)
        waitFor(AgentTexts.why(FakeBackend.agentRefusal))
        compose.onNodeWithText("Freigeben").assertDoesNotExist()
        screen("18-agent-refused")
        scrollTo(hasText(AgentTexts.RIGHTS)).performClick()
        waitFor(AgentTexts.EACH)
        assertTrue(b.calls.toString(), b.calls.none { it.startsWith("agent") })
    }

    /** The request of the notification is gone: the screen says so and shows another one only after a tap. */
    @Test
    fun missedAgentRequest() {
        val b = FakeBackend().apply { agents = listOf(FakeBackend.proxyRequest) }
        show(b, agentNotified = { FakeBackend.totpRequest.confirm })
        waitFor("Symbolon ist gesperrt")
        compose.onNodeWithText("Entsperren").performClick()
        waitFor(Texts.AGENT_GONE)
        compose.onNodeWithText("Freigeben").assertDoesNotExist()
        screen("18-agent-missed")
        compose.onNodeWithText(Texts.AGENT_OTHERS).performClick()
        waitFor(Texts.AGENT_TITLE)
        compose.onNodeWithText("K7F3-QX9M").assertIsDisplayed()
    }

    /** A new vault from the list of vaults; its name is explained when it does not work. */
    @Test
    fun newVault() {
        val b = FakeBackend().apply { sharingError = ErrorCode.NAME_TAKEN; unlock() }
        show(b)
        waitForHeading("Tresor")
        compose.onNodeWithText("Neuer Tresor …").performScrollTo().performClick()
        waitFor(SharingTexts.VAULT_BODY)
        compose.onNode(hasSetTextAction() and hasText("Name")).performTextReplacement("ops/1")
        compose.onNodeWithText("Für Programme").performClick()
        scrollTo(hasText("Anlegen")).performClick()
        waitFor(SharingTexts.VAULT_NAME)
        screen("19-new-vault")
        b.sharingError = null
        compose.onNode(hasSetTextAction() and hasText("Name")).performTextReplacement("ops")
        scrollTo(hasText("Anlegen")).performClick()
        waitForChoice("ops")
        compose.onNodeWithContentDescription(SharingTexts.accessTitle("ops")).assertIsDisplayed()
        assertTrue(b.calls.toString(), "vault secrets ops" in b.calls)
    }

    /** Who holds a vault: adding a contact after the comparison of the number, and removing a member (spec/05 §8, §9). */
    @Test
    fun accessAddAndRemove() {
        val b = FakeBackend().apply { vaults = vaults + FakeBackend.householdVault; unlock() }
        b.access = b.access.copy(ofOrg = true)
        show(b)
        waitForHeading("Tresor")
        waitForChoice(SharingTexts.ALL_ITEMS)
        waitFor("Haushalt")
        compose.onNodeWithText("Haushalt").performScrollTo().performClick()
        waitForChoice("Haushalt")
        screen("20-one-vault")
        compose.onNodeWithText("Zugriff").performClick()
        waitFor("mara · nicht geprüft")
        screen("21-access")

        compose.onNodeWithText(SharingTexts.ADD).performClick()
        waitFor("Person oder Gruppe: Bitte wählen")
        compose.onNodeWithText("Person oder Gruppe: Bitte wählen").performClick()
        compose.onNodeWithText("Gruppe Eltern (Familie, 3)").performClick()
        waitFor("mara · nicht geprüft · hat schon Zugriff")
        screen("22-add-group")
        compose.onNodeWithText("Person oder Gruppe: Gruppe Eltern (Familie, 3)").performClick()
        compose.onNodeWithText("luca").performClick()
        waitFor(SharingTexts.unverified(FakeBackend.household.candidates[1])!!)
        scrollTo(hasText("Lesen und schreiben")).performClick()
        screen("22-add-member")
        scrollTo(hasText("${AccessTexts.END}: unbefristet")).performClick()
        compose.onNodeWithText("7 Tage").performClick()
        scrollTo(hasText("${AccessTexts.END}: 7 Tage"))
        screen("70-add-for-a-time")
        scrollTo(hasText("Hinzufügen")).performClick()
        waitFor("luca hat jetzt Zugriff auf „Haushalt“.")
        assertTrue(b.calls.toString(), b.calls.any { it.startsWith("share h c4 write 20") })
        scrollTo(hasText("Lesen und schreiben bis", substring = true)).assertIsDisplayed()
        scrollTo(hasText(AccessTexts.ID_HINT))
        screen("71-vault-id")

        scrollTo(hasContentDescription("mara den Zugriff entziehen")).performClick()
        waitFor("mara den Zugriff entziehen?")
        screen("23-remove")
        compose.onNodeWithText(SharingTexts.REMOVE).performClick()
        waitFor("mara hat keinen Zugriff mehr")
        compose.onNodeWithText("• Router").assertIsDisplayed()
        compose.onNodeWithText("ssh-ed25519 AAAA server").assertIsDisplayed()
        screen("24-removed")
        compose.onNodeWithText("Fertig").performClick()
        compose.waitUntilDoesNotExist(hasText("mara · nicht geprüft"), TIMEOUT)
    }

    /** The answers to requests for access: less than asked, an objection after the access began, and a release (spec/15). */
    @Test
    fun requestsAndRelease() {
        val b = FakeBackend().apply {
            extraAlerts = listOf(FakeBackend.urgent, FakeBackend.vain, FakeBackend.wish, FakeBackend.waits)
            seenInEmergency = exposed
            unlock()
        }
        val vm = show(b)
        waitForHeading("Tresor")
        vm.openAlerts()
        waitFor(Texts.alertTitle(FakeBackend.urgent))
        screen("72-emergency-request")
        fun button(a: Alert, text: String) = hasContentDescription("${Texts.alertTitle(a)}: $text")
        scrollTo(button(FakeBackend.vain, "Ablehnen …")).assertIsDisplayed()
        compose.onNode(button(FakeBackend.vain, "Zulassen …")).assertDoesNotExist()
        scrollTo(button(FakeBackend.wish, "Zulassen …"))
        screen("73-requests")
        scrollTo(button(FakeBackend.wish, "Zulassen …")).performClick()
        waitFor(AccessTexts.grantTitle("tom"))
        scrollTo(hasText("Nur lesen")).performClick()
        scrollTo(hasText("${AccessTexts.END}: bis", substring = true)).assertIsDisplayed()
        screen("74-grant")
        scrollTo(hasText("${AccessTexts.END}: bis", substring = true)).performClick()
        compose.onNodeWithText("bis Datum …").performClick()
        waitFor("Übernehmen")
        compose.onNodeWithText("Übernehmen").assertIsNotEnabled()
        screen("75-day")
        compose.onNodeWithText("Today", substring = true).performClick() // the emulator speaks English
        compose.onNodeWithText("Übernehmen").performClick()
        scrollTo(hasText("${AccessTexts.END}: ${AccessTexts.end(End.of(LocalDate.now()))}")).performClick()
        compose.onNodeWithText(AccessTexts.end(End.At("2099-01-03T14:00:00Z"))).performClick()
        scrollTo(hasText("Zulassen")).performClick()
        waitFor(SharingTexts.added("tom", "Projekt"))
        assertTrue(b.calls.toString(), "grant p r1 hash1 read 2099-01-03T14:00:00Z" in b.calls)

        scrollTo(button(FakeBackend.urgent, "Widersprechen …")).performClick()
        waitFor("kim widersprechen?")
        screen("76-object")
        compose.onNodeWithText("Widersprechen").performClick()
        waitFor("kim hat keinen Zugriff mehr")
        compose.onNodeWithText("Fertig").performClick()

        scrollTo(button(FakeBackend.waits, "Freigeben …")).performClick()
        waitFor(AccessTexts.releaseTitle("Haushalt"))
        screen("77-release")
        scrollTo(hasText("Freigeben")).performClick()
        waitFor(AccessTexts.RELEASED)
        assertTrue(b.calls.toString(), "release waits:h" in b.calls)
    }

    /** The server shows another version of the account and of a vault, then an older backup (spec/03 FR-4…FR-8, spec/28 W-B). */
    @Test
    fun forksAndReupload() {
        val b = FakeBackend().apply {
            extraAlerts = listOf(FakeBackend.parted, FakeBackend.partedVault, FakeBackend.lost)
            log = log.copy(suspect = List(2) { WaitingChange(1, "robin") }, incomplete = true)
            reuploaded = Reuploaded(8, listOf(ReuploadFailure("Haushalt", "write-lost")), "integrity")
            unlock()
        }
        val vm = show(b)
        waitForHeading("Tresor")
        vm.openAlerts()
        fun button(a: Alert, text: String) = hasContentDescription("${Texts.alertTitle(a)}: $text")
        waitFor(Texts.alertTitle(FakeBackend.parted))
        screen("80-fork-alerts")
        scrollTo(button(FakeBackend.parted, ForkTexts.COMPARE)).performClick()
        waitFor(ForkTexts.ACCOUNT)
        screen("81-account-fork")
        scrollTo(hasText(ForkTexts.RESOLVE_MORE)).performClick()
        waitFor(ForkTexts.RESOLVE)
        scrollTo(hasText(ForkTexts.RESOLVE_NOW)).assertIsNotEnabled()
        scrollTo(hasText(ForkTexts.remove(b.account.signers[1]))).assertIsOn().performClick().assertIsOff()
        b.requestAnswerError = ErrorCode.INVALID
        scrollTo(hasSetTextAction() and hasText(ForkTexts.CODE)).assert(SemanticsMatcher.keyIsDefined(SemanticsProperties.Password))
            .performTextReplacement(" abcd ")
        scrollTo(hasText(ForkTexts.RESOLVE_NOW)).performClick()
        waitForNode(ForkTexts.WRONG_CODE)
        scrollTo(hasText(ForkTexts.RESOLVE_NOW))
        screen("82-resolve")
        b.requestAnswerError = null
        scrollTo(hasText(ForkTexts.RESOLVE_NOW)).performClick()
        waitFor(ForkTexts.RESOLVED)
        assertEquals("resolve-fork abcd [d1]", b.calls.last { it.startsWith("resolve-fork") })

        scrollTo(button(FakeBackend.partedVault, ForkTexts.COMPARE)).performClick()
        waitFor(ForkTexts.logTitle("Haushalt"))
        screen("83-vault-fork")
        scrollTo(hasText(ForkTexts.LOG_RESOLVE))
        screen("84-vault-fork-end")
        compose.onNodeWithText(ForkTexts.LOG_RESOLVE).performClick()
        waitFor(ForkTexts.LOG_RESOLVED)

        scrollTo(button(FakeBackend.lost, "${ForkTexts.UPLOAD_LOST} …")).performClick()
        waitFor(ForkTexts.UPLOAD_TITLE)
        screen("85-reupload")
        compose.onNodeWithText(ForkTexts.UPLOAD).performClick()
        waitFor(ForkTexts.UPLOADED)
        screen("86-reuploaded")
        compose.onNodeWithText("Schließen").performClick()
        waitFor("Meldungen")
    }

    /** What somebody else resolved is only followed. */
    @Test
    fun followsAResolution() {
        val b = FakeBackend().apply {
            extraAlerts = listOf(FakeBackend.parted, FakeBackend.partedVault)
            account = account.copy(resolved = true, resolvable = false)
            log = log.copy(resolved = true, resolvedBy = "kim")
            unlock()
        }
        val vm = show(b)
        waitForHeading("Tresor")
        vm.openAlerts()
        for ((a, yes, shot) in listOf(Triple(FakeBackend.parted, ForkTexts.ACCEPT, "87-account-accept"),
            Triple(FakeBackend.partedVault, ForkTexts.LOG_ACCEPT, "88-vault-accept"))) {
            waitFor(Texts.alertTitle(a))
            scrollTo(hasContentDescription("${Texts.alertTitle(a)}: ${ForkTexts.COMPARE}")).performClick()
            waitForNode(if (a == FakeBackend.parted) ForkTexts.SERVED else ForkTexts.KEPT)
            screen("$shot-top")
            scrollTo(hasText(yes))
            screen(shot)
            compose.onNodeWithText(yes).performClick()
            waitFor(ForkTexts.ACCEPTED)
        }
        assertTrue(b.calls.toString(), b.calls.containsAll(listOf("accept-fork", "accept-log fork:vault:h")))
    }

    /** An org that needs more approvals gets a proposal: nothing is taken over yet. */
    @Test
    fun proposesAResolution() {
        val b = FakeBackend().apply {
            extraAlerts = listOf(FakeBackend.partedVault.copy(name = "Familie", vault = ""))
            log = log.copy(kind = "org", threshold = 2, served = null, forged = emptyList(), readmitted = emptyList(), carried = listOf(
                ForkFact("group", "ida, tom", "Eltern"), ForkFact("manager", "", "Eltern"), ForkFact("policy", "false", "export")))
            approval = Approval(false, 1, 2)
            unlock()
        }
        val vm = show(b)
        waitForHeading("Tresor")
        vm.openAlerts()
        waitFor(Texts.alertTitle(b.extraAlerts[0]))
        scrollTo(hasContentDescription("${Texts.alertTitle(b.extraAlerts[0])}: ${ForkTexts.COMPARE}")).performClick()
        waitForNode(ForkTexts.REPEAT)
        scrollTo(hasText(ForkTexts.LOG_PROPOSE))
        screen("89-org-propose")
        compose.onNodeWithText(ForkTexts.LOG_PROPOSE).performClick()
        waitFor(ForkTexts.proposed(b.approval))
    }

    /** Asking for access with the id of the vault; the own open requests stand below (spec/15 AR-2). */
    @Test
    fun requestAccess() {
        val b = FakeBackend().apply {
            orgs = listOf(FakeBackend.familyOrg)
            ownRequests = listOf(OwnAccessRequest("0c8bbe4c30345815", false, "read", "2099-01-03T14:00:00Z", "Umzug"))
            unlock()
        }
        openFamily(b, "Aktualisieren")
        scrollTo(hasText("${AccessTexts.REQUEST} …")).performClick()
        waitFor(AccessTexts.REQUEST_BODY)
        screen("78-request")
        scrollTo(hasText("Anfragen")).assertIsNotEnabled()
        scrollTo(hasSetTextAction() and hasText(AccessTexts.ID)).performTextReplacement(" 0c8bbe4c ")
        scrollTo(hasSetTextAction() and hasText(AccessTexts.REASON)).performTextReplacement("ü".repeat(129))
        scrollTo(hasText(AccessTexts.REASON_LONG)).assertIsDisplayed()
        scrollTo(hasText("Anfragen")).assertIsNotEnabled()
        scrollTo(hasSetTextAction() and hasText(AccessTexts.REASON)).performTextReplacement("Server steht")
        scrollTo(hasText(AccessTexts.EMERGENCY)).performClick()
        compose.onNodeWithText("${AccessTexts.END}: 7 Tage").assertDoesNotExist()
        scrollTo(hasText("Kennung 0c8bbe4c …"))
        screen("79-request-emergency")
        scrollTo(hasText("Anfragen")).performClick()
        waitFor(AccessTexts.EMERGENCY_REQUESTED)
        assertTrue(b.calls.toString(), "request 0c8bbe4c read '' 'Server steht' true" in b.calls)
    }

    /** The contacts: comparing the number that was read out, then the check at the server with another key. */
    @Test
    fun contactsAndSafetyNumber() {
        val b = FakeBackend().apply { check = ContactCheck("key-changed", FakeBackend.tom.safetyNumber); unlock() }
        show(b)
        waitForHeading("Tresor")
        fromMenu("Teilen", SharingTexts.CONTACTS)
        waitFor(SharingTexts.CONTACTS_HINT)
        screen("25-contacts")
        compose.onNodeWithContentDescription("mara: Prüfen").performClick()
        waitFor("Sicherheitsnummer mit mara")
        compose.onNodeWithText(SharingTexts.numberRows(FakeBackend.mara.safetyNumber)).assertIsDisplayed()
        screen("26-safety-number")
        val field = hasSetTextAction() and hasText("Nummer, die mara dir vorliest")
        scrollTo(field).performTextReplacement("1")
        scrollTo(hasText("Bestätigen")).performClick()
        waitFor(SharingTexts.mismatch("mara"))
        scrollTo(hasText("Beim Server prüfen")).performClick()
        waitFor(SharingTexts.check(b.check, "mara").first())
        scrollTo(field).performTextReplacement(FakeBackend.tom.safetyNumber)
        scrollTo(hasText("Neu anpinnen"))
        screen("27-key-changed")
        compose.onNodeWithText("Neu anpinnen").performClick()
        waitFor("mara ist neu angepinnt und geprüft.")
        waitFor("mara · geprüft")
    }

    /** A family: the admission without the number on screen, a proposal, a role, a group and an invitation (spec/05 §8). */
    @Test
    fun familyAdmitApproveInvite() {
        val b = FakeBackend().apply { orgs = listOf(FakeBackend.familyOrg); unlock() }
        openFamily(b, "Du bist Besitzer · 3 Mitglieder")
        screen("28-family")
        compose.onNodeWithText(FamilyTexts.ADMIT).performClick()
        waitFor("a1b2c3d4 aufnehmen")
        val number = FakeBackend.mara.safetyNumber
        for (shown in listOf(number, SharingTexts.numberRows(number))) compose.onNodeWithText(shown).assertDoesNotExist()
        compose.onNodeWithContentDescription(SharingTexts.spokenNumber(number)).assertDoesNotExist()
        val field = hasSetTextAction() and hasText("Nummer, die dir vorgelesen wird")
        scrollTo(field).performTextReplacement("1")
        scrollTo(hasSetTextAction() and hasText("Name für deine Kontakte")).performTextReplacement("nora")
        scrollTo(hasText("Vergleichen und aufnehmen")).performClick()
        waitFor(FamilyTexts.MISMATCH)
        screen("29-admit")
        scrollTo(field).performTextReplacement(number)
        scrollTo(hasText("Vergleichen und aufnehmen")).performClick()
        waitFor("nora gehört jetzt zu „Familie“.")

        scrollTo(hasText("Export erlaubt: ja → nein"))
        screen("30-proposal")
        scrollTo(hasContentDescription("Zustimmen: ${FamilyTexts.change(FakeBackend.keyProposal.change)}")).performClick()
        waitFor("Diesem Vorschlag zustimmen?")
        screen("31-approve")
        compose.onNodeWithText("Zustimmen").performClick()
        waitFor("Genug Unterschriften: Die Änderung gilt jetzt.")
        assertTrue(b.calls.toString(), "sign o1 p2" in b.calls)

        scrollTo(hasText("Rolle von mara: Mitglied")).performClick()
        compose.onNodeWithText("Admin").performClick()
        waitFor("mara: Rolle „Admin“ geben?")
        compose.onNodeWithText("Rolle geben").performClick()
        waitFor("mara hat jetzt die Rolle „Admin“.")
        scrollTo(hasContentDescription("mara: Entfernen …"))
        screen("32-members")
        compose.onNodeWithContentDescription("mara: Entfernen …").performClick()
        waitFor("mara entfernen?")
        screen("33-remove-member")
        compose.onNodeWithText("Abbrechen").performClick()

        scrollTo(hasContentDescription("Gruppe Eltern: Bearbeiten")).performClick()
        waitFor(FamilyTexts.GROUP_MEMBERS)
        screen("34-group")
        // Somebody else took kim out meanwhile: saving again must not bring kim back.
        val kim = hasText("kim") and SemanticsMatcher.keyIsDefined(SemanticsProperties.ToggleableState)
        compose.onNode(kim).assertIsOn()
        b.org = b.org.copy(groups = b.org.groups.map { it.copy(members = listOf("me")) })
        scrollTo(hasText("Speichern")).performClick()
        waitFor(AppViewModel.messageOf(ErrorCode.CHANGED))
        scrollTo(kim).assertIsOff()
        compose.onNodeWithContentDescription("Zurück").performClick()
        waitFor("Familie")
        scrollTo(hasText("Einladen")).performClick()
        waitFor(FakeBackend.INVITATION)
        screen("35-invitation")
        compose.onNodeWithText("Kopieren").performClick()
        waitFor("Einladungscode kopiert. Die Zwischenablage wird nach 30 s geleert.")
    }

    /** Without an org: the empty state, an invitation, the owner's number, then the wait for the admission. */
    @Test
    fun familyJoin() {
        openFamily(FakeBackend().apply { unlock() }, FamilyTexts.NONE)
        screen("36-no-family")
        compose.onNodeWithText(FamilyTexts.JOIN).performClick()
        waitFor(FamilyTexts.JOIN_BODY)
        compose.onNode(hasSetTextAction() and hasText("Einladungscode")).performTextReplacement(FakeBackend.INVITATION)
        compose.onNode(hasSetTextAction() and hasText("Name, unter dem du sie hier siehst")).performTextReplacement("Verein")
        screen("37-join")
        scrollTo(hasText("Annehmen")).performClick()
        waitFor("Sicherheitsnummer mit tom")
        compose.onNodeWithContentDescription("Zurück").performClick()
        waitFor(FamilyTexts.PENDING)
        screen("38-pending")
    }

    /** A verified applicant and a group of another admin have no name here: both screens ask for one. */
    @Test
    fun familyAsksForMissingNames() {
        val b = FakeBackend().apply {
            orgs = listOf(FakeBackend.familyOrg)
            applicant = applicant.copy(pin = "verified")
            org = org.copy(proposals = emptyList(), groups = listOf(OrgGroup("77aa88bb99", "77aa88bb", listOf("me"), emptyList())))
            unlock()
        }
        openFamily(b, FamilyTexts.APPLICANTS)
        compose.onNodeWithText(FamilyTexts.ADMIT).performClick()
        waitFor("Aufnehmen")
        compose.onNodeWithText("Aufnehmen").assertIsNotEnabled()
        compose.onNode(hasSetTextAction() and hasText("Nummer, die dir vorgelesen wird")).assertDoesNotExist()
        compose.onNode(hasSetTextAction() and hasText("Name für deine Kontakte")).performTextReplacement("nora meier")
        screen("40-admit-verified")
        compose.onNodeWithText("Aufnehmen").performClick()
        waitFor("nora meier gehört jetzt zu „Familie“.")
        assertTrue(b.calls.toString(), "admit o1 a1b2c3d4e5 nora meier " in b.calls)

        scrollTo(hasContentDescription("Gruppe 77aa88bb: Bearbeiten")).performClick()
        waitFor(FamilyTexts.GROUP_MEMBERS)
        scrollTo(hasText("Speichern")).assertIsNotEnabled()
        scrollTo(hasSetTextAction() and hasText("Name")).performTextReplacement("Kinder")
        screen("41-group-without-name")
        scrollTo(hasText("Speichern")).performClick()
        waitFor("Gruppe „Kinder“ gespeichert.")
        assertTrue(b.calls.toString(), "group o1 '77aa88bb99' Kinder me " in b.calls)
    }

    /** A stuck org offers its release and nothing else. */
    @Test
    fun familyRelease() {
        val b = FakeBackend().apply {
            orgs = listOf(FakeBackend.familyOrg)
            org = org.copy(waiting = listOf(WaitingChange(1, "mara")), invitations = emptyList(), proposals = emptyList())
            unlock()
        }
        openFamily(b, FamilyTexts.STUCK)
        compose.onNodeWithText("Einladen").assertDoesNotExist()
        screen("39-stuck")
        compose.onNodeWithText("Freigeben …").performClick()
        waitFor("mara freigeben?")
        compose.onNodeWithText("Freigeben").performClick()
        waitFor("mara freigegeben.")
        compose.waitUntilDoesNotExist(hasText(FamilyTexts.STUCK), TIMEOUT)
    }

    private fun openFamily(b: FakeBackend, first: String) = openMenu(b, "Teilen", FamilyTexts.TITLE, first)

    /** Opens [entry] of [tab] and waits for [first] on its screen. */
    private fun openMenu(b: FakeBackend, tab: String, entry: String, first: String): AppViewModel {
        val vm = show(b)
        waitForHeading("Tresor")
        fromMenu(tab, entry)
        waitFor(first)
        return vm
    }

    private fun fromMenu(tab: String, entry: String) {
        compose.onNodeWithText(tab).performClick()
        waitForHeading(tab)
        waitForNode(entry) // what waits can follow later
        compose.onNodeWithText(entry).performClick()
    }

    private fun scrollTo(m: SemanticsMatcher): SemanticsNodeInteraction {
        compose.onNode(hasScrollToNodeAction()).performScrollToNode(m)
        return compose.onNode(m)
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
        compose.onNodeWithContentDescription("Zurück").performClick()
        waitForHeading("Tresor")
        assertTrue(b.calls.toString(), b.calls.none { it.startsWith("agent deny") || it.endsWith("h2") })
    }

    private companion object {
        const val TIMEOUT = 10_000L
    }
}
