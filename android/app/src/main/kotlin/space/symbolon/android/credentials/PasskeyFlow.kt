package space.symbolon.android.credentials

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.LockState
import space.symbolon.android.core.PasskeyChoice
import space.symbolon.android.core.PasskeyCreationOffer
import space.symbolon.android.core.PasskeyOffer
import space.symbolon.android.core.PasskeyQuestion
import space.symbolon.android.core.PasskeyRequest
import space.symbolon.android.core.PasskeyTarget
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.platform.Purpose
import space.symbolon.android.ui.AppViewModel

/**
 * The passkey request of a caller, or null (spec/29 PA-8). Any app can put a hash into its request, and a signature over it would
 * be a sign-in at any website: only a [target] of the web counts, which TargetResolver gives to no one but a listed browser with
 * the pinned signature and an origin from the system.
 */
fun passkeyRequest(target: AutofillTarget?, options: String, clientDataHash: ByteArray?): PasskeyRequest? {
    if (target !is AutofillTarget.Web || clientDataHash == null) return null
    return PasskeyRequest(options, target.origin, clientDataHash)
}

private fun titleOf(title: String) = title.ifEmpty { "(ohne Titel)" }

fun accountOf(c: PasskeyChoice): String = c.account.ifEmpty { titleOf(c.title) }

/** The item with its vault. */
fun placeOf(c: PasskeyChoice): String = "${titleOf(c.title)} · ${c.vault}"

fun signInPurpose(o: PasskeyOffer, c: PasskeyChoice) = Purpose("Bei ${o.host} anmelden", "${accountOf(c)} · ${c.vault}")

/** What the user has to mind before a sign-in: a passkey of another domain (PA-8), or one that others may have put there (PA-11). */
fun signInNotes(o: PasskeyOffer, c: PasskeyChoice): List<String> = listOfNotNull(
    if (".${o.host}".endsWith(".${o.rpId}")) null else "Der Passkey gehört zu ${o.rpId}, einer anderen Adresse.",
    if (c.foreign) "Andere können oder konnten in „${c.vault}“ schreiben. Prüfe, ob das dein Konto ist." else null,
)

fun savePurpose(o: PasskeyCreationOffer) = Purpose("Passkey für ${o.rpId} speichern", o.account)

/** The name of a place for a new passkey, and what it is. */
fun textsOf(t: PasskeyTarget, isVault: Boolean): Pair<String, String> =
    if (isVault) {
        "Neuer Eintrag" to "Tresor: ${t.vault}"
    } else {
        titleOf(t.title) to listOf("Vorhandener Eintrag", t.username, t.vault).filter(String::isNotEmpty).joinToString(" · ")
    }

/** The sign-in with the passkey that the user picked in the system's list. */
data class SignInState(
    /** What the page of the app asks; null: there is nothing to mind, and no page. */
    val question: Question? = null,
    /** "Anmelden" takes a tap only a moment after the page came up: the one before was for the system's list. */
    val armed: Boolean = false,
    val busy: Boolean = true,
    /** The answer for the page of the browser, or why there is none. */
    val response: String? = null,
    val failure: ErrorCode? = null,
) {
    data class Question(val offer: PasskeyOffer, val choice: PasskeyChoice, val notes: List<String>)
}

/**
 * Signs in with a passkey: unlocks if needed, looks for the picked one again, asks on a page if there is something to mind
 * (PA-8, PA-11), and only then has the core ask for the user and sign. A lock ends it.
 */
class SignInViewModel(
    private val backend: VaultBackend,
    private val io: CoroutineDispatcher,
    private val request: PasskeyRequest,
    private val itemId: String?,
    private val credentialId: String?,
) : ViewModel() {
    private val _state = MutableStateFlow(SignInState())
    val state: StateFlow<SignInState> = _state.asStateFlow()

    /** What the prompt asks for while the core signs; the unlock asks for itself and is no answer to the page (PA-5). */
    @Volatile
    var purpose: Purpose? = null
        private set

    init {
        attempt {
            withContext(io) { if (backend.lockState.value == LockState.LOCKED) backend.unlock() }
            val session = backend.locks.value
            viewModelScope.launch { backend.locks.collect { if (it != session) end(SignInState(failure = ErrorCode.LOCKED)) } }
            val offer = withContext(io) { backend.passkeys(request) }
            val choice = offer?.choices?.find { it.credentialId == credentialId && it.itemId == itemId }
                ?: throw BackendException(ErrorCode.NOT_FOUND)
            val notes = signInNotes(offer, choice)
            if (notes.isEmpty()) return@attempt sign(offer, choice)
            unlessOver { it.copy(question = SignInState.Question(offer, choice, notes), busy = false) }
            delay(AppViewModel.AGENT_ARM_MS)
            unlessOver { it.copy(armed = true) }
        }
    }

    /** The yes of the page. */
    fun confirm() {
        val s = _state.value
        val q = s.question ?: return
        if (!s.armed || s.busy) return
        _state.update { it.copy(busy = true) }
        attempt { sign(q.offer, q.choice) }
    }

    private suspend fun sign(offer: PasskeyOffer, choice: PasskeyChoice) {
        if (over(_state.value)) return
        purpose = signInPurpose(offer, choice)
        try {
            end(SignInState(response = withContext(io) { backend.signInWithPasskey(request, choice) }))
        } finally {
            purpose = null
        }
    }

    private fun over(s: SignInState) = s.response != null || s.failure != null

    private fun unlessOver(f: (SignInState) -> SignInState) = _state.update { if (over(it)) it else f(it) }

    private fun end(s: SignInState) = unlessOver { s }

    private fun attempt(f: suspend () -> Unit) {
        viewModelScope.launch {
            try {
                f()
            } catch (e: BackendException) {
                end(SignInState(failure = e.code))
            }
        }
    }
}

/** The steps of saving a passkey. */
data class PasskeyState(
    val phase: Phase,
    val offer: PasskeyCreationOffer? = null,
    /** The chosen item or vault. */
    val target: String = "",
    val busy: Boolean = false,
    val message: String? = null,
    /** The answer for the page, in [Phase.DONE]. */
    val response: String = "",
) {
    enum class Phase {
        LOADING,
        LOCKED,

        /** After the unlock the app turned out to have no place for the passkey. */
        NOTHING,
        READY,

        /** The page wants no second passkey (PA-10). */
        KNOWN,

        /** The server did not take the passkey, or did not say so; the page knows nothing yet (PA-9). */
        UNSAVED,
        DONE,
    }

    val places: List<PasskeyTarget> get() = offer?.run { items + vaults }.orEmpty()
}

/** Saving a passkey that a page of the browser behind [request] asks for (spec/29 PA-9…PA-11). */
class PasskeyViewModel(
    private val backend: VaultBackend,
    private val io: CoroutineDispatcher,
    private val request: PasskeyRequest,
) : ViewModel() {
    private val _state = MutableStateFlow(PasskeyState(PasskeyState.Phase.LOADING))
    val state: StateFlow<PasskeyState> = _state.asStateFlow()

    /** The page's host, known before the unlock. */
    val host: String = request.origin.substringAfter("://")

    private var question: PasskeyQuestion? = null

    /** What the prompt asks for while [save] runs; the unlock asks for itself. */
    @Volatile
    var purpose: Purpose? = null
        private set

    init {
        viewModelScope.launch {
            val before = backend.locks.value
            backend.locks.collect { if (it != before) onLocked() }
        }
        if (backend.lockState.value == LockState.UNLOCKED) step { load() } else onLocked()
    }

    /** What came from the vault goes, and the unlock is offered. */
    private fun onLocked() {
        if (_state.value.phase == PasskeyState.Phase.DONE) return
        drop()
        _state.update { it.copy(phase = PasskeyState.Phase.LOCKED, offer = null, target = "") }
    }

    fun unlock() = step {
        if (backend.lockState.value == LockState.LOCKED) withContext(io) { backend.unlock() }
        load()
    }

    /** Asks the core anew; the choice stays if it is still there. */
    private suspend fun load() {
        drop()
        val session = backend.locks.value
        val q = withContext(io) { backend.beginPasskey(request) }
        question = q
        if (backend.locks.value != session) return onLocked()
        val offer = q?.offer
        _state.update { old ->
            val s = PasskeyState(PasskeyState.Phase.READY, offer, busy = true, message = old.message)
            val target = s.places.find { it.id == old.target } ?: s.places.find { it.suggested }
                ?: offer?.vaults?.find { !it.shared } // what others read is for the user to choose (PA-11)
            s.copy(
                phase = when {
                    offer == null -> PasskeyState.Phase.NOTHING
                    offer.excluded -> PasskeyState.Phase.KNOWN
                    else -> PasskeyState.Phase.READY
                },
                target = target?.id ?: "",
            )
        }
    }

    fun choose(id: String) = _state.update { s -> if (s.places.any { it.id == id }) s.copy(target = id) else s }

    /** Saves into the chosen place, also once more after [PasskeyState.Phase.UNSAVED]. */
    fun save() = step {
        val s = _state.value
        val q = question ?: return@step
        purpose = savePurpose(q.offer)
        try {
            val response = withContext(io) { q.save(s.target) }
            question = null
            _state.update { it.copy(phase = PasskeyState.Phase.DONE, response = response) }
        } catch (e: BackendException) {
            when (e.code) {
                ErrorCode.LOCKED ->
                    _state.update { it.copy(message = "Symbolon wurde gesperrt. Der Passkey kann trotzdem gespeichert sein.") }
                // Nothing was made, or the question is over: it is asked anew.
                ErrorCode.CANCELLED, ErrorCode.NOT_FOUND, ErrorCode.WRITE_LOST -> {
                    _state.update { it.copy(message = AppViewModel.messageOf(e)) }
                    load()
                }
                else -> _state.update { it.copy(phase = PasskeyState.Phase.UNSAVED, message = AppViewModel.messageOf(e)) }
            }
        } finally {
            purpose = null
        }
    }

    /** Ends the question, which wipes an unsaved key. The core may be busy, so not on the main thread. */
    private fun drop() {
        question?.let { io.asExecutor().execute(it::close) }
        question = null
    }

    public override fun onCleared() = drop()

    private fun step(f: suspend () -> Unit) {
        if (_state.value.busy) return
        _state.update { it.copy(busy = true, message = null) }
        viewModelScope.launch {
            try {
                f()
            } catch (e: BackendException) {
                _state.update { s ->
                    val failed = s.phase == PasskeyState.Phase.LOADING
                    s.copy(phase = if (failed) PasskeyState.Phase.LOCKED else s.phase, message = AppViewModel.messageOf(e))
                }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }
}
