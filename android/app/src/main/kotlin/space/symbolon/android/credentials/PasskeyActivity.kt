package space.symbolon.android.credentials

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import kotlinx.coroutines.Dispatchers
import space.symbolon.android.SymbolonApp
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.PasskeyCreationOffer
import space.symbolon.android.core.PasskeyRequest
import space.symbolon.android.platform.AsksFor
import space.symbolon.android.platform.Purpose
import space.symbolon.android.ui.Attention
import space.symbolon.android.ui.BusyLine
import space.symbolon.android.ui.Heading
import space.symbolon.android.ui.MainButton
import space.symbolon.android.ui.Problem
import space.symbolon.android.ui.SideButton
import space.symbolon.android.ui.Small
import space.symbolon.android.ui.SubHeading
import space.symbolon.android.ui.SymbolonTheme

/**
 * Saving a passkey for a page of a browser (spec/29): unlock if needed, choose the place, and answer once the server has it. The
 * caller is checked again (PA-8); without a request of a listed browser the activity shows nothing. Started only through the
 * provider's PendingIntent; not exported, FLAG_SECURE.
 */
class PasskeyActivity : ComponentActivity(), AsksFor {
    private var vm: PasskeyViewModel? = null

    override val purpose: Purpose? get() = vm?.purpose

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val request = requestOf(intent) ?: return finish()
        val factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                PasskeyViewModel((application as SymbolonApp).backend, Dispatchers.IO, request) as T
        }
        val model = ViewModelProvider(this, factory)[PasskeyViewModel::class.java].also { vm = it }
        setContent {
            PasskeyScreen(
                model,
                done = { json ->
                    answer { PendingIntentHandler.setCreateCredentialResponse(it, CreatePublicKeyCredentialResponse(json)) }
                },
                known = { refuse(CreatePublicKeyCredentialDomException(InvalidStateError())) },
                cancel = { refuse(CreateCredentialCancellationException()) },
            )
        }
    }

    private fun requestOf(i: Intent): PasskeyRequest? {
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(i) ?: return null
        val options = request.callingRequest as? CreatePublicKeyCredentialRequest ?: return null
        val target = SymbolonCredentialService.callerTarget(request.callingAppInfo, packageName)
        return passkeyRequest(target, options.requestJson, options.clientDataHash)
    }

    private fun refuse(reason: CreateCredentialException) =
        answer { PendingIntentHandler.setCreateCredentialException(it, reason) }

    private fun answer(f: (Intent) -> Unit) {
        setResult(RESULT_OK, Intent().also(f))
        finish()
    }
}

/** The question of [vm]; each of the other parameters ends it. While something runs there is no way out: the page would miss it. */
@Composable
fun PasskeyScreen(vm: PasskeyViewModel, done: (String) -> Unit, known: () -> Unit, cancel: () -> Unit) {
    val s by vm.state.collectAsState()
    LaunchedEffect(s.phase) { if (s.phase == PasskeyState.Phase.DONE) done(s.response) }
    PasskeyPage(s.busy, cancel) {
        val offer = s.offer
        when (s.phase) {
            PasskeyState.Phase.LOADING, PasskeyState.Phase.DONE -> Unit
            PasskeyState.Phase.LOCKED -> {
                Heading("Symbolon ist gesperrt")
                Text("Entsperre, um den Passkey für ${vm.host} zu speichern.")
                s.message?.let { Problem(it) }
                MainButton("Entsperren", !s.busy, vm::unlock)
            }
            PasskeyState.Phase.NOTHING -> {
                Heading("Hier geht das nicht")
                Text("Symbolon kann für ${vm.host} keinen Passkey speichern. Nimm dafür einen anderen Anbieter.")
            }
            PasskeyState.Phase.READY -> if (offer != null) Ready(s, offer, vm)
            PasskeyState.Phase.KNOWN -> {
                Heading("Hier ist schon ein Passkey")
                offer?.let { Site(it) }
                val place = offer?.existing?.let { ": „${placeOf(it)}“" }.orEmpty()
                Text("Für dieses Konto ist schon einer gespeichert$place. Du kannst dich damit anmelden.")
                MainButton("Verstanden", !s.busy, known)
            }
            PasskeyState.Phase.UNSAVED -> {
                Heading("Nicht gespeichert")
                offer?.let { Site(it) }
                s.message?.let { Problem(it) }
                Text("„Erneut versuchen“ prüft zuerst, ob der Passkey doch schon da ist.")
                Attention(listOf("Brichst du ab, kann im Tresor ein Passkey liegen, den die Webseite nicht kennt. Entferne ihn dann."))
                MainButton("Erneut versuchen", !s.busy, vm::save)
            }
        }
        if (s.phase != PasskeyState.Phase.KNOWN && s.phase != PasskeyState.Phase.DONE) {
            SideButton(onClick = cancel, enabled = !s.busy) { Text("Abbrechen") }
        }
    }
}

/**
 * What to mind before a sign-in, or nothing at all: then the system's prompt is the only question. Without a tap on "Anmelden"
 * nothing is signed.
 */
@Composable
fun SignInScreen(vm: SignInViewModel, done: (String) -> Unit, failed: (ErrorCode) -> Unit) {
    val s by vm.state.collectAsState()
    LaunchedEffect(s.response, s.failure) {
        s.response?.let(done)
        s.failure?.let(failed)
    }
    val q = s.question ?: return
    val cancel = { failed(ErrorCode.CANCELLED) }
    PasskeyPage(s.busy, cancel) {
        Heading("Bei ${q.offer.host} anmelden")
        Attention(q.notes) // before the texts that others may have written
        Text("Konto: ${accountOf(q.choice)}")
        Small(placeOf(q.choice))
        key(s.armed) { MainButton("Anmelden", s.armed && !s.busy, vm::confirm) } // a new button: a finger held since before does not count
        SideButton(onClick = cancel, enabled = !s.busy) { Text("Abbrechen") }
    }
}

@Composable
private fun PasskeyPage(busy: Boolean, cancel: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    BackHandler { if (!busy) cancel() }
    SymbolonTheme {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Column(
                Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                BusyLine(busy)
                content()
            }
        }
    }
}

/** What the passkey is for; the page is named as well if it is another host. */
@Composable
private fun Site(o: PasskeyCreationOffer) {
    SubHeading(o.rpId)
    if (o.host != o.rpId) Small("Die Anfrage kommt von ${o.host}.")
}

@Composable
private fun Ready(s: PasskeyState, offer: PasskeyCreationOffer, vm: PasskeyViewModel) {
    Heading("Passkey speichern")
    Site(offer)
    if (offer.account.isNotEmpty()) Text("Konto: ${offer.account}")
    s.message?.let { Problem(it) }
    offer.existing?.let {
        Attention(listOf("In „${placeOf(it)}“ ist schon ein Passkey für dieses Konto. Er bleibt. Klappt der neue, kannst du den alten entfernen."))
    }
    Text("Wohin?", style = MaterialTheme.typography.labelLarge)
    Column {
        for (p in s.places) {
            val (name, hint) = textsOf(p, isVault = p in offer.vaults)
            Row(
                Modifier.fillMaxWidth()
                    .selectable(selected = p.id == s.target, enabled = !s.busy, role = Role.RadioButton) { vm.choose(p.id) }
                    .heightIn(min = 56.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = p.id == s.target, onClick = null)
                Column(Modifier.padding(start = 12.dp)) {
                    Text(name)
                    Small(hint)
                }
            }
        }
    }
    s.places.find { it.id == s.target }?.takeIf { it.shared }?.let {
        Attention(listOf("„${it.vault}“ ist geteilt. Alle, die den Eintrag sehen, können sich damit anmelden."))
    }
    MainButton("Speichern", !s.busy && s.target.isNotEmpty(), vm::save)
}
