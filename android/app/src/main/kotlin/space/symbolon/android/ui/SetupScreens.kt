package space.symbolon.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import space.symbolon.android.core.RecoverySheet

/* The way of this phone to an account, and the sheet of recovery codes, which "Geräte und Konto" shows too. */

/** Asks what the user has. */
@Composable
fun SetupScreen(vm: AppViewModel) {
    LazyColumn(Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally, contentPadding = PaddingValues(vertical = 24.dp)) {
        item { Logo() }
        item { Column(Modifier.padding(top = 18.dp)) { Heading("Willkommen bei Symbolon") } }
        item { Text(AccountTexts.WELCOME, Modifier.padding(top = 8.dp, bottom = 24.dp), MaterialTheme.colorScheme.onSurfaceVariant) }
        item {
            Rows {
                Entry(Icons.plus, AccountTexts.CREATE, "Ein neues Konto auf einem Server anlegen") { vm.chooseSetup(SetupStep.Create) }
                Entry(Icons.phone, AccountTexts.PAIR, "Dieses Handy mit einem Code dazunehmen") { vm.chooseSetup(SetupStep.Pair) }
                Entry(Icons.key, AccountTexts.KEY, "Per USB anmelden, wenn er schon im Konto steht") { vm.chooseSetup(SetupStep.KeyForm) }
                Entry(Icons.paper, AccountTexts.RECOVER, "Zugang ohne ein anderes Gerät") { vm.chooseSetup(SetupStep.Recover) }
            }
        }
    }
}

@Composable
fun SetupSteps(step: SetupStep, deviceName: String, busy: Boolean, vm: AppViewModel) {
    val covers = busy && (step is SetupStep.Codes || step is SetupStep.Compare)
    Covered(covers, if (step is SetupStep.Codes) "Konto wird angelegt …" else "Konto wird wiederhergestellt …", AccountTexts.KEYS_ARISE) {
        if (step !is SetupStep.Key) BackBar(vm::back, !busy) // KeyView has its own way back
        SetupPage(step, deviceName, busy, vm)
    }
}

@Composable
private fun SetupPage(step: SetupStep, deviceName: String, busy: Boolean, vm: AppViewModel) = when (step) {
    SetupStep.Pair -> AccountForm("Dieses Handy dazunehmen", AccountTexts.PAIR_BODY, "Kopplung starten", null, deviceName, busy) {
        vm.startPairing(it.server, it.handle, it.device)
    }
    SetupStep.Create -> AccountForm("Neues Konto", AccountTexts.CREATE_BODY, "Weiter", AccountTexts.RPID_CREATE, deviceName, busy,
        invited = true) { vm.startAccount(it.server, it.handle, it.device, it.rpId, it.invite) }
    SetupStep.Recover -> AccountForm("Konto wiederherstellen", AccountTexts.RECOVER_BODY, "Weiter", AccountTexts.RPID_RECOVER,
        deviceName, busy) { vm.startRecovery(it.server, it.handle, it.device, it.rpId) }
    SetupStep.KeyForm -> AccountForm(AccountTexts.KEY_SIGN_IN, AccountTexts.KEY_BODY, "Weiter", AccountTexts.RPID_KEY,
        deviceName, busy) { vm.startKeySignIn(it.server, it.handle, it.device, it.rpId) }
    is SetupStep.Key -> {
        Heading(AccountTexts.KEY_SIGN_IN)
        KeyView(step.step, AccountTexts.KEY_TOUCH, ready = true, vm::back) { vm.signInWithKey(it) }
    }
    is SetupStep.Codes -> CodeSheet(step.sheet, "Konto anlegen", busy) { vm.confirmAccount(it) }
    is SetupStep.Compare -> CompareScreen(step.fingerprint, busy, vm)
}

/** The one thing the screen is for. */
@Composable
internal fun MainButton(text: String, enabled: Boolean, act: () -> Unit) =
    Button(act, Modifier.fillMaxWidth().heightIn(min = 50.dp), enabled) { Text(text) }

private data class AccountInput(
    val server: String = "https://",
    val handle: String = "",
    val device: String,
    val rpId: String = "",
    val invite: String = "",
)

/** Server, account and the name of this phone; [rpHint] explains the domain of the passkeys, null where it is not asked. */
@Composable
private fun AccountForm(
    title: String,
    body: String,
    submit: String,
    rpHint: String?,
    deviceName: String,
    busy: Boolean,
    invited: Boolean = false,
    go: (AccountInput) -> Unit,
) {
    var form by remember { mutableStateOf(AccountInput(device = deviceName)) }
    var more by remember { mutableStateOf(false) }
    Heading(title)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(body) }
        item { Line("Server", form.server, KeyboardType.Uri) { form = form.copy(server = it) } }
        item { Line("Kontoname", form.handle) { form = form.copy(handle = it) } }
        item { Line("Name dieses Handys", form.device) { form = form.copy(device = it) } }
        if (invited) item { Line("Einladung des Servers", form.invite) { form = form.copy(invite = it) } }
        if (rpHint != null) {
            item { TextButton(onClick = { more = !more }) { Text(if (more) "Weniger" else "Erweitert: ${AccountTexts.RPID}") } }
            if (more) item { Line(AccountTexts.RPID, form.rpId, KeyboardType.Uri) { form = form.copy(rpId = it) } }
            if (more) item { Small(rpHint) }
        }
        item {
            val filled = form.handle.isNotBlank() && form.device.isNotBlank() && (!invited || form.invite.isNotBlank())
            MainButton(submit, !busy && filled) { go(form) }
        }
    }
}

@Composable
private fun Line(label: String, text: String, keyboard: KeyboardType = KeyboardType.Text, change: (String) -> Unit) =
    OutlinedTextField(text, change, label = { Text(label) }, singleLine = true, modifier = Modifier.fillMaxWidth(),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = keyboard))

/** The field for a recovery code; as a password the keyboard does not learn it. */
@Composable
private fun CodeField(label: String, code: String, change: (String) -> Unit) = Line(label, code, KeyboardType.Password, change)

/** A field whose text never shows. */
@Composable
internal fun SecretField(label: String, text: String, change: (String) -> Unit) =
    OutlinedTextField(text, change, label = { Text(label) }, singleLine = true,
        visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth(),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password))

/** The account to recover: first the comparison with the sheet, then the code. */
@Composable
private fun CompareScreen(fingerprint: String, busy: Boolean, vm: AppViewModel) {
    var matches by remember { mutableStateOf(false) }
    var code by remember { mutableStateOf("") }
    Heading("Konto wiederherstellen")
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text("Vergleiche mit deinem Blatt:") }
        item { Text(fingerprint, style = MaterialTheme.typography.titleMedium, fontFamily = FontFamily.Monospace) }
        item { Small(AccountTexts.DIFFERS) }
        item { CheckRow(AccountTexts.MATCHES, matches) { matches = it } }
        item { CodeField("Ein Wiederherstellungscode", code) { code = it } }
        item {
            MainButton("Wiederherstellen", !busy && matches && code.isNotBlank()) { vm.finishRecovery(code) }
        }
        item { Small(AccountTexts.AFTERWARDS) }
    }
}

/** The recovery codes and what belongs beside them on paper (spec/05 §7), until one of them is typed back. */
@Composable
fun CodeSheet(s: RecoverySheet, submit: String, busy: Boolean, confirm: (String) -> Unit) {
    var code by remember(s) { mutableStateOf("") }
    Heading(AccountTexts.CODES)
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(AccountTexts.CODES_BODY) }
        if (s.replaces > 0) item { Text(AccountTexts.replaces(s.replaces)) }
        item {
            Panel { s.codes.forEachIndexed { i, c -> Text("${i + 1}".padStart(2) + "  $c", fontFamily = FontFamily.Monospace) } }
        }
        item { Section(AccountTexts.CODES_SHEET) }
        item {
            Rows {
                for ((name, value) in listOf("Server" to s.server, "Konto" to s.handle, "Fingerabdruck" to s.fingerprint,
                    AccountTexts.RPID to s.rpId)) ValueRow(name, value, mono = true)
            }
        }
        item { Small(AccountTexts.CODES_WARNING) }
        item { CodeField(AccountTexts.CODES_TRY, code) { code = it } }
        item { MainButton(submit, !busy && code.isNotBlank()) { confirm(code) } }
    }
}

/**
 * The work with a security key: plug in, allow, touch, and the PIN if the key wants one. [touch] says how often to touch it,
 * [ready] that nothing else is missing. The PIN goes with each try and when the app leaves the screen.
 */
@Composable
fun KeyView(step: KeyStep, touch: String, ready: Boolean, cancel: () -> Unit, go: (pin: String) -> Unit) {
    val waiting = when (step.phase) {
        KeyPhase.ASK -> AccountTexts.KEY_ALLOW
        KeyPhase.TOUCH -> touch
        KeyPhase.ENDING -> AccountTexts.KEY_ENDING
        else -> null
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (waiting != null) {
            CircularProgressIndicator()
            Text(waiting, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        }
        if (step.phase == KeyPhase.PLUG) {
            Text(AccountTexts.KEY_PLUG)
            step.problem?.let { Problem(it) }
            Button(onClick = { go("") }, enabled = ready) { Text("Weiter") }
        }
        if (step.phase == KeyPhase.PIN) {
            var pin by remember { mutableStateOf("") }
            LifecycleEventEffect(Lifecycle.Event.ON_STOP) { pin = "" }
            step.problem?.let { Problem(it) }
            SecretField(AccountTexts.KEY_PIN, pin) { pin = it }
            Small(AccountTexts.KEY_KEYBOARD)
            // Emptied here: a key that answers at once leads back to this field before it ever left the screen.
            Button(onClick = { go(pin.also { pin = "" }) }, enabled = ready && pin.isNotEmpty()) { Text("Weiter") }
        }
        SideButton(onClick = cancel) { Text("Abbrechen") }
    }
}
