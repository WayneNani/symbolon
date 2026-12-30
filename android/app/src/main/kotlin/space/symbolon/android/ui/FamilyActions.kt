package space.symbolon.android.ui

import kotlinx.coroutines.Job
import space.symbolon.android.core.Approval
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.Contact
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.Org
import space.symbolon.android.core.OrgMember
import space.symbolon.android.core.OrgView
import space.symbolon.android.core.Proposal

/*
 * Families and organisations (spec/05 §8, spec/13 §4), as AdminView of the desktop app: the part of [AppViewModel] for
 * founding and joining an org, its members, groups and proposals. What it shows is in [SharingState].
 */

/** The screens of the orgs. */
sealed interface OrgScreen : Screen {
    /** All orgs of the account, or that there is none yet. */
    data object All : OrgScreen
    data class Page(val orgId: String) : OrgScreen

    /** Founding an org and redeeming an invitation go back to [from]. */
    data class Create(val from: Screen) : OrgScreen
    data class Join(val from: Screen) : OrgScreen

    /** Asking for access to a vault of an org. */
    data class Request(val from: Screen) : OrgScreen

    /** A new invitation, shown this once: only the invited person should have it. */
    data class Invitation(val orgId: String, val code: String) : OrgScreen {
        override fun toString(): String = "Invitation($orgId)"
    }

    /** The admission of an applicant; [contact] comes without its safety number, which this screen never shows. */
    data class Admit(val orgId: String, val contact: Contact) : OrgScreen {
        override fun toString(): String = "Admit($orgId)"
    }

    /** Editing a group, a new one without [groupId]. */
    data class Group(val orgId: String, val groupId: String) : OrgScreen
}

/** A change of an org that waits for the user's yes. */
sealed interface OrgConfirm : Confirm {
    val orgId: String

    data class Role(override val orgId: String, val member: OrgMember, val role: String) : OrgConfirm
    data class Remove(override val orgId: String, val org: String, val member: OrgMember) : OrgConfirm
    data class Approve(override val orgId: String, val proposal: Proposal) : OrgConfirm
    data class Withdraw(override val orgId: String, val proposal: Proposal, val cancel: Boolean) : OrgConfirm
    data class Release(override val orgId: String, val stuck: List<String>) : OrgConfirm
}

internal const val WAITING = "waiting"

/** The org on its page if this account may change it now. */
private fun AppViewModel.managed(): OrgView? =
    state.value.sharing.org?.takeIf { it.manage && state.value.screen == OrgScreen.Page(it.id) }

/** Opens the only org, or the list of all. */
fun AppViewModel.openOrgs(): Job = launch { showOrgs(this, state.value.screen, null) }

/** Opens one org, or loads the one shown again. */
fun AppViewModel.openOrg(id: String): Job = launch { showOrgs(this, state.value.screen, id) }

/** Goes from [from] to the page of org [id], or of the only one without [id]; to the list if there is none to show. */
private suspend fun AppViewModel.showOrgs(a: AppViewModel.Action, from: Screen, id: String?): Unit = with(a) {
    val orgs = call { backend.orgs() } ?: return
    val org = if (id == null) orgs.singleOrNull() else orgs.firstOrNull { it.id == id }
    val view = org?.takeIf { it.role != WAITING }?.let { call { backend.org(it.id) } }
    if (state.value.screen != from) return
    val page = org != null && (view != null || org.role == WAITING)
    goTo(if (page) OrgScreen.Page(org.id) else OrgScreen.All) { it.copy(sharing = SharingState(orgs = orgs, org = view)) }
}

/** Back one level. */
internal fun AppViewModel.backFromOrg(a: AppViewModel.Action, s: OrgScreen): Unit = with(a) {
    val to = when (s) {
        is OrgScreen.Create -> s.from
        is OrgScreen.Join -> s.from
        is OrgScreen.Request -> s.from
        is OrgScreen.Invitation -> OrgScreen.Page(s.orgId)
        is OrgScreen.Admit -> OrgScreen.Page(s.orgId)
        is OrgScreen.Group -> OrgScreen.Page(s.orgId)
        is OrgScreen.Page -> OrgScreen.All.takeIf { state.value.sharing.orgs.size > 1 }
        OrgScreen.All -> null
    }
    if (to == null) return leave()
    leaveTo(to)
    if (to == OrgScreen.All) sharing { SharingState(orgs = it.orgs) }
}

fun AppViewModel.openCreateOrg() {
    action().show { it.copy(screen = OrgScreen.Create(it.screen), sharing = it.sharing.copy(problem = null)) }
}

fun AppViewModel.openJoinOrg() {
    action().show { it.copy(screen = OrgScreen.Join(it.screen), sharing = it.sharing.copy(problem = null)) }
}

fun AppViewModel.createOrg(name: String): Job = launch {
    val s = state.value.screen as? OrgScreen.Create ?: return@launch
    val id = callOn(s, { if (it == ErrorCode.NAME_TAKEN) FamilyTexts.NAME_TAKEN else null }) {
        backend.createOrg(name.trim())
    } ?: return@launch
    tell(FamilyTexts.created(name.trim()))
    showOrgs(this, s, id)
}

/** Redeems an invitation, then shows the safety number of the owner (spec/05 IN-3). */
fun AppViewModel.joinOrg(invitation: String, name: String): Job = launch {
    val s = state.value.screen as? OrgScreen.Join ?: return@launch
    val j = callOn(s, {
        when (it) {
            ErrorCode.NAME_TAKEN -> FamilyTexts.NAME_TAKEN
            ErrorCode.INVALID, ErrorCode.NOT_FOUND -> FamilyTexts.JOIN_INVALID
            else -> null
        }
    }) { backend.joinOrg(invitation.trim(), name.trim()) } ?: return@launch
    tell(FamilyTexts.joined(j.name))
    val owner = j.owner ?: return@launch showOrgs(this, s, j.orgId)
    show {
        if (it.screen != s) return@show it
        val orgs = it.sharing.orgs.filter { o -> o.id != j.orgId } + Org(j.orgId, j.name, WAITING)
        it.copy(screen = Screen.Contact(owner.id, OrgScreen.Page(j.orgId)),
            sharing = SharingState(contacts = listOf(owner), orgs = orgs))
    }
}

fun AppViewModel.invite(): Job = launch {
    val v = managed() ?: return@launch
    val code = call { backend.inviteMember(v.id) } ?: return@launch
    show { if (it.screen == OrgScreen.Page(v.id)) it.copy(screen = OrgScreen.Invitation(v.id, code)) else it }
    reloadSharing()
}

fun AppViewModel.copyInvitation(): Job = launch {
    val s = state.value.screen as? OrgScreen.Invitation ?: return@launch
    val secs = call { backend.copyInvitation(s.code) } ?: return@launch
    tell("Einladungscode kopiert. Die Zwischenablage wird nach $secs s geleert.")
}

/** Opens the admission of an applicant. */
fun AppViewModel.meetApplicant(accountId: String): Job = launch {
    val v = managed() ?: return@launch
    if (v.applicants.none { it.id == accountId }) return@launch
    val c = call { backend.meetApplicant(v.id, accountId) } ?: return@launch
    show { if (it.screen == OrgScreen.Page(v.id)) it.copy(screen = OrgScreen.Admit(v.id, c.copy(safetyNumber = ""))) else it }
}

/** Admits the applicant on screen if [typed] is the number this person read out (spec/02 PN-1, spec/05 IN-4). */
fun AppViewModel.admit(name: String, typed: String): Job = launch {
    val s = state.value.screen as? OrgScreen.Admit ?: return@launch
    val org = state.value.sharing.org?.name ?: return@launch
    val known = s.contact.pin == "verified"
    if (!known && typed.isBlank()) return@launch
    val done = callOn(s, {
        when (it) {
            ErrorCode.INVALID -> if (known) null else FamilyTexts.MISMATCH
            ErrorCode.NAME_TAKEN -> AppViewModel.messageOf(it)
            else -> null
        }
    }) { backend.admitMember(s.orgId, s.contact.id, name.trim(), if (known) "" else typed) }
    if (done != null) {
        finished(this, FamilyTexts.admitted(name.trim(), org))
        if (state.value.screen == s) leaveTo(OrgScreen.Page(s.orgId))
    }
    reloadSharing()
}

/** Asks before member [id] gets [role]. */
fun AppViewModel.askRole(id: String, role: String) {
    val v = managed() ?: return
    val m = v.members.firstOrNull { it.id == id && it.pin != "me" && it.role != role } ?: return
    action().show { it.copy(confirm = OrgConfirm.Role(v.id, m, role)) }
}

fun AppViewModel.askRemoveMember(id: String) {
    val v = managed() ?: return
    val m = v.members.firstOrNull { it.id == id && it.pin != "me" } ?: return
    action().show { it.copy(confirm = OrgConfirm.Remove(v.id, v.name, m)) }
}

/** Shows the whole change of [p] and asks before it is signed (spec/03 QU-4). */
fun AppViewModel.askApprove(p: Proposal) {
    val v = managed()?.takeIf { p in it.proposals && p.approvable } ?: return
    action().show { it.copy(confirm = OrgConfirm.Approve(v.id, p)) }
}

/** Asks before [p] is withdrawn; with [cancel] its signatures are made useless in the log (spec/13 QR-7). */
fun AppViewModel.askWithdraw(p: Proposal, cancel: Boolean) {
    val v = managed()?.takeIf { p in it.proposals } ?: return
    action().show { it.copy(confirm = OrgConfirm.Withdraw(v.id, p, cancel)) }
}

fun AppViewModel.askRelease() {
    val v = state.value.sharing.org?.takeIf { it.stuck.isNotEmpty() && state.value.screen == OrgScreen.Page(it.id) } ?: return
    action().show { it.copy(confirm = OrgConfirm.Release(v.id, v.stuck)) }
}

/** The change the user confirmed. */
internal suspend fun AppViewModel.changeOrg(a: AppViewModel.Action, c: OrgConfirm): Unit = with(a) {
    when (c) {
        is OrgConfirm.Role -> {
            // The core compares with the org loaded last, which can be newer than the question with the role before.
            val now = state.value.sharing.org?.members?.firstOrNull { it.id == c.member.id }?.role
            call {
                if (now != c.member.role) throw BackendException(ErrorCode.CHANGED)
                backend.setMemberRole(c.orgId, c.member.id, c.role)
            }?.let { outcome(a, it, FamilyTexts.roleGiven(c.member, c.role)) }
        }
        is OrgConfirm.Remove -> call { backend.removeMember(c.orgId, c.member.id) }
            ?.let { outcome(a, it, FamilyTexts.removed(c.member, c.org)) }
        is OrgConfirm.Approve -> signShown(a, c.orgId, { v ->
            // Signatures that arrived meanwhile change nothing of what the user saw.
            v.proposals.any { it.copy(approvers = c.proposal.approvers, forged = c.proposal.forged) == c.proposal }
        }) { backend.approveProposal(c.orgId, c.proposal.id) }?.let { say(FamilyTexts.approved(it)) }
        is OrgConfirm.Withdraw -> call { backend.withdrawProposal(c.orgId, c.proposal.id, c.cancel) }
            ?.let { say(if (c.cancel) "Vorschlag abgebrochen." else "Vorschlag zurückgezogen.") }
        is OrgConfirm.Release -> signShown(a, c.orgId, { it.stuck == c.stuck }) { backend.releaseOrg(c.orgId) }
            ?.let { finished(a, FamilyTexts.released(c.stuck)) }
    }
    reloadSharing() // also after a failure: the core changes only the org that was loaded last
}

/**
 * Signs with [sign] if the org still has what the question showed. The core signs what its last [OrgView] held, which can
 * be a newer one than the user's: whoever proposes a change picks its id, so the same id can come with another change.
 */
private suspend fun <T> AppViewModel.signShown(
    a: AppViewModel.Action,
    orgId: String,
    shown: (OrgView) -> Boolean,
    sign: () -> T,
): T? = with(a) {
    call({ if (it.code == ErrorCode.CHANGED) FamilyTexts.CHANGED else AppViewModel.messageOf(it) }) {
        if (!shown(backend.org(orgId))) throw BackendException(ErrorCode.CHANGED)
        sign()
    }
}

/** Says whether a change is in effect or waits for more signatures (spec/13 QR-6). */
private fun AppViewModel.outcome(a: AppViewModel.Action, r: Approval, done: String) {
    if (r.done) finished(a, done) else a.say(FamilyTexts.proposed(r), Notice.Kind.HINT)
}

/** Says that a change is done; if the core locked meanwhile, in words that name nothing. */
internal fun finished(a: AppViewModel.Action, text: String) {
    if (!a.tell(text)) a.say(FamilyTexts.DONE)
}

/** Opens the editor of group [id], of a new one for "". */
fun AppViewModel.openGroup(id: String) {
    val v = state.value.sharing.org?.takeIf { state.value.screen == OrgScreen.Page(it.id) } ?: return
    if (if (id.isEmpty()) !v.manage else v.groups.none { it.id == id && v.mayEdit(it) }) return
    action().show { it.copy(screen = OrgScreen.Group(v.id, id), sharing = it.sharing.copy(problem = null)) }
}

/** Saves the group on screen; [name] counts for one without a name here. If somebody else was faster, the editor shows the group of now. */
fun AppViewModel.saveGroup(name: String, members: List<String>, managers: List<String>): Job = launch {
    val s = state.value.screen as? OrgScreen.Group ?: return@launch
    val done = callOn(s, { if (it == ErrorCode.NAME_TAKEN || it == ErrorCode.CHANGED) AppViewModel.messageOf(it) else null }) {
        backend.setOrgGroup(s.orgId, s.groupId, name.trim(), members, managers)
    }
    if (done != null) {
        finished(this, "Gruppe „${name.trim()}“ gespeichert.")
        if (state.value.screen == s) leaveTo(OrgScreen.Page(s.orgId))
    }
    reloadSharing()
}
