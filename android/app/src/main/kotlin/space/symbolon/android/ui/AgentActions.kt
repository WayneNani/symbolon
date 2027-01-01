package space.symbolon.android.ui

import kotlinx.coroutines.Job
import space.symbolon.android.core.AgentChoice
import space.symbolon.android.core.AgentInfo
import space.symbolon.android.core.AgentRule
import space.symbolon.android.core.AgentSecretInfo
import space.symbolon.android.core.ErrorCode

/*
 * What the account's agents may ask for (spec/23 AG-2, AG-5), as AgentsView and AgentEditor of the desktop app: the part of
 * [AppViewModel] that changes one access at a time, each after a question that says what it changes. A new agent is set
 * up on a computer.
 */

/** The screens of one agent. */
sealed interface AgentScreen : Screen {
    val page: Page

    /** What the agent may ask for; back goes to [from]. */
    data class Page(val agentId: String, val from: Screen) : AgentScreen {
        override val page get() = this
    }

    /** Choosing the item for a new access, and one access ([UiState.agentForm]). */
    data class Pick(override val page: Page) : AgentScreen
    data class Access(override val page: Page) : AgentScreen
}

/** A change of an agent that waits for the user's yes. */
sealed interface AgentConfirm : Confirm {
    val agent: AgentInfo

    /** [now] in place of [was], null for a new access. */
    data class Save(override val agent: AgentInfo, val was: AgentSecretInfo?, val now: AgentSecretInfo) : AgentConfirm
    data class Remove(override val agent: AgentInfo, val secret: AgentSecretInfo) : AgentConfirm
    data class Expire(override val agent: AgentInfo, val days: Int) : AgentConfirm
}

/**
 * An access while the user changes it. Without [choice] its item is gone, was changed by somebody else or it is one of a
 * broker: then it can only be removed. [host] and [rules] are as typed.
 */
data class AgentForm(
    val was: AgentSecretInfo?,
    private val draft: AgentSecretInfo,
    val choice: AgentChoice?,
    val host: String = "",
    val rules: String = draft.allow.joinToString("\n") { "${it.methods.joinToString(", ")} ${it.path}" },
) {
    /** Whether only the agent itself can get the chosen field: what is short or a one-time code (spec/23 PX-12, AG-23). */
    val onlyPlain: Boolean = draft.totp || choice?.fields?.any { it.name == draft.field && it.short } == true

    /** What would be saved: the value for the agent itself only for a short time. */
    val now: AgentSecretInfo = (draft.plain || onlyPlain).let { plain ->
        draft.copy(hosts = (draft.hosts + words(host).map(::hostOf)).distinct().sorted(), plain = plain,
            windowSeconds = if (plain) minOf(draft.windowSeconds, LONGEST_PLAIN) else draft.windowSeconds,
            allow = if (draft.totp) emptyList() else rulesOf(rules))
    }

    val ready: Boolean get() = choice != null && now.hosts.isNotEmpty() && now != was

    /** The longest times of an approval to choose from; also the one there is. */
    val windows: List<Int>
        get() = (WINDOWS.filter { !now.plain || it <= LONGEST_PLAIN } + now.windowSeconds).distinct().sorted()

    fun addHost() = copy(draft = draft.copy(hosts = now.hosts), host = "")
    fun removeHost(h: String) = copy(draft = draft.copy(hosts = draft.hosts - h))
    fun withWindow(seconds: Int) = copy(draft = draft.copy(windowSeconds = seconds))
    fun withHandle(handle: String) = copy(draft = draft.copy(handle = handle))

    fun withMode(plain: Boolean) = copy(draft = draft.copy(plain = plain))

    /** Another field, null for the one-time code, with the safest mode that works for it. */
    fun withField(name: String?) = copy(draft = draft.copy(field = name.orEmpty(), totp = name == null, plain = false))

    companion object {
        val WINDOWS = listOf(300, 900, 3_600, 14_400, 43_200)
        const val LONGEST_PLAIN = 3_600

        /** A new access to an item with the safest settings that work for it. */
        fun of(c: AgentChoice, taken: List<AgentSecretInfo>): AgentForm {
            val field = c.fields.firstOrNull { !it.short } ?: c.fields.firstOrNull()
            val new = AgentSecretInfo(freeHandle(c.title, taken.map { it.handle }), c.title, emptyList(), plain = false,
                windowSeconds = 3_600, itemId = c.itemId)
            return AgentForm(null, new, c).withField(field?.name)
        }

        private fun words(text: String) = text.split(Regex("[\\s,]+")).filter { it.isNotEmpty() }

        /** A pasted address as its host: "https://api.github.com/repos" is api.github.com. */
        private fun hostOf(text: String) = text.substringAfter("://").substringBefore('/').lowercase()

        /** One rule per line: methods, then the path, which may hold a comma. */
        private fun rulesOf(text: String) = text.lines().map(String::trim).filter { it.isNotEmpty() }.map { line ->
            val path = line.takeLastWhile { !it.isWhitespace() }
            AgentRule(words(line.dropLast(path.length)).map(String::uppercase).distinct().sorted(), path)
        }.sortedBy { it.path }

        /** The title as a handle (a-z 0-9 -) that no other secret of the agent has. */
        private fun freeHandle(title: String, taken: List<String>): String {
            val base = title.lowercase().replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("ß", "ss")
                .replace(Regex("[^a-z0-9]+"), "-").trimStart('-').take(40).trimEnd('-').ifEmpty { "secret" }
            return (sequenceOf(base) + generateSequence(2) { it + 1 }.map { "$base-$it" }).first { it !in taken }
        }
    }
}

internal val UiState.agentOnScreen: AgentInfo?
    get() = (screen as? AgentScreen)?.let { s -> agentList.firstOrNull { it.id == s.page.agentId } }

fun AppViewModel.openAgentList(): Job = launch {
    val l = call { backend.agents() } ?: return@launch
    goTo(Screen.AgentList) { it.copy(agentList = l) }
}

/** Opens the rights of an agent, from the list or from a request they do not allow. */
fun AppViewModel.openAgent(id: String): Job = launch {
    val from = state.value.screen
    val l = call { backend.agents() } ?: return@launch
    if (state.value.screen != from || state.value.agentShown != null) return@launch // a request to decide came first
    if (l.none { it.id == id }) say(AgentTexts.GONE, Notice.Kind.ERROR) else goTo(AgentScreen.Page(id, from)) { it.copy(agentList = l) }
}

/** Shows an agent as it is now, or the list if it is gone; a user who went on to another screen stays there. */
internal suspend fun AppViewModel.showAgent(a: AppViewModel.Action, id: String): Unit = with(a) {
    val before = state.value.screen
    val l = call { backend.agents() } ?: return
    if (state.value.screen != before) return
    val page = (before as? AgentScreen)?.page
    if (page?.agentId != id) return Unit.also { show { it.copy(agentList = l) } }
    show { it.copy(screen = if (l.any { x -> x.id == id }) page else Screen.AgentList, agentList = l, agentForm = null) }
}

internal fun AppViewModel.backFromAgent(a: AppViewModel.Action, s: AgentScreen): Unit = with(a) {
    when {
        s is AgentScreen.Page -> {
            show { it.copy(screen = s.from) }
            if (s.from == Screen.Agents) openAgents()
        }
        s is AgentScreen.Access && state.value.agentForm?.was == null -> show { it.copy(screen = AgentScreen.Pick(s.page), agentForm = null) }
        else -> show { it.copy(screen = s.page, agentForm = null) }
    }
}

/** Loads what the agent could be allowed to ask for and shows [screen] with it. */
private fun AppViewModel.withChoices(screen: AgentScreen, form: (List<AgentChoice>) -> AgentForm?): Job = launch {
    val from = state.value.screen
    val a = state.value.agentOnScreen ?: return@launch
    val l = call { backend.agentChoices(a.vaultId) } ?: return@launch
    if (state.value.screen == from) show { it.copy(screen = screen, agentChoices = l, agentForm = form(l)) }
}

fun AppViewModel.pickAccess() {
    val s = state.value.screen as? AgentScreen.Page ?: return
    withChoices(AgentScreen.Pick(s)) { null }
}

fun AppViewModel.newAccess(c: AgentChoice) {
    val s = state.value.screen as? AgentScreen.Pick ?: return
    val a = state.value.agentOnScreen ?: return
    if (!c.foreign) action().show { it.copy(screen = AgentScreen.Access(s.page), agentForm = AgentForm.of(c, a.secrets)) }
}

fun AppViewModel.openAccess(secret: AgentSecretInfo) {
    val s = state.value.screen as? AgentScreen.Page ?: return
    withChoices(AgentScreen.Access(s)) { l -> AgentForm(secret, secret, l.firstOrNull { it.itemId == secret.itemId && !it.foreign }) }
}

fun AppViewModel.changeAccess(change: (AgentForm) -> AgentForm) {
    action().show { s -> s.agentForm?.let { s.copy(agentForm = change(it)) } ?: s }
}

/** Asks before a change of the agent on screen. */
private fun AppViewModel.askAgent(change: (AgentInfo) -> Confirm?) {
    val c = state.value.agentOnScreen?.let(change) ?: return
    action().show { it.copy(confirm = c) }
}

fun AppViewModel.askSaveAccess() = askAgent { a -> state.value.agentForm?.takeIf { it.ready }?.let { AgentConfirm.Save(a, it.was, it.now) } }

fun AppViewModel.askRemoveAccess() = askAgent { a -> state.value.agentForm?.was?.let { AgentConfirm.Remove(a, it) } }

fun AppViewModel.askExpireAgent(days: Int) = askAgent { AgentConfirm.Expire(it, days) }

fun AppViewModel.askRevokeAgent() = askAgent { Confirm.RevokeAgent(it) }

internal suspend fun AppViewModel.changeAgent(a: AppViewModel.Action, c: AgentConfirm): Unit = with(a) {
    val (id, revision) = c.agent.id to c.agent.revision
    var failed: ErrorCode? = null
    val done = call({ e ->
        failed = e.code
        when (e.code) {
            ErrorCode.CHANGED -> AgentTexts.CHANGED
            ErrorCode.INVALID -> if (c is AgentConfirm.Save) AgentTexts.INVALID else AgentTexts.NOT_POSSIBLE
            ErrorCode.LOCKED -> AppViewModel.SAVE_CUT_OFF
            else -> AppViewModel.messageOf(e)
        }
    }) {
        when (c) {
            is AgentConfirm.Save -> backend.setAgentSecret(id, revision, c.was?.handle.orEmpty(), c.now)
            is AgentConfirm.Remove -> backend.removeAgentSecret(id, revision, c.secret.handle)
            is AgentConfirm.Expire -> backend.setAgentExpiry(id, revision, c.days)
        }
    }
    if (done != null) tell(AgentTexts.done(c))
    // What was typed stays after any other failure, for another try.
    if (done != null || failed == ErrorCode.CHANGED || failed == ErrorCode.SAVED_UNREAD) showAgent(this, id)
}
