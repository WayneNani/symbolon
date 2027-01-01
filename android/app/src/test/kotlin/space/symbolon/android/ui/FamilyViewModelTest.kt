package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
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
import space.symbolon.android.core.Approval
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.Org
import space.symbolon.android.core.ProposalChange
import space.symbolon.android.core.WaitingChange
import space.symbolon.android.ui.FakeBackend.Companion.INVITATION
import space.symbolon.android.ui.FakeBackend.Companion.family
import space.symbolon.android.ui.FakeBackend.Companion.familyOrg
import space.symbolon.android.ui.FakeBackend.Companion.keyProposal
import space.symbolon.android.ui.FakeBackend.Companion.mara
import space.symbolon.android.ui.FakeBackend.Companion.policyProposal
import space.symbolon.android.ui.FakeBackend.Companion.tom

/** Families and organisations (spec/05 §8, spec/13 §4): what is signed is what was shown, for the org on screen. */
@OptIn(ExperimentalCoroutinesApi::class)
class FamilyViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private val b = FakeBackend(withTotp = false).apply { orgs = listOf(familyOrg) }
    private val vm by lazy { AppViewModel(b, dispatcher, now = { 0 }) }
    private val state get() = vm.state.value
    private val sharing get() = state.sharing
    private val page = OrgScreen.Page("o1")

    @Before
    fun setUp() = Dispatchers.setMain(dispatcher)

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun test(body: suspend TestScope.() -> Unit) = runTest(dispatcher, timeout = 30.seconds) {
        try {
            b.unlock()
            go { dismissMessage() }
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

    private fun TestScope.open() {
        go { openOrgs() }
        assertScreen(page)
    }

    private fun assertScreen(s: Screen) = assertEquals(s, state.screen)

    private fun called(prefix: String) = b.calls.any { it.startsWith(prefix) }

    @Test
    fun opensTheOnlyOrgOrTheList() = test {
        open()
        assertEquals(family, sharing.org)
        go { back() }
        assertScreen(Screen.Vault)
        assertEquals(SharingState(), sharing)

        b.orgs = listOf(familyOrg, Org("o2", "Verein", "waiting"))
        go { openOrgs() }
        assertScreen(OrgScreen.All)
        go { openOrg("o2") }
        assertScreen(OrgScreen.Page("o2"))
        assertNull(sharing.org) // not admitted: nothing to load
        go { back() }
        assertScreen(OrgScreen.All)
        go { openOrg("o1") }
        go { back() }
        assertNull(sharing.org)
        go { back() }
        assertScreen(Screen.Vault)

        b.orgs = emptyList()
        go { openOrgs() }
        assertScreen(OrgScreen.All)
    }

    /** An org that does not load leaves the way to found or join another. */
    @Test
    fun anUnreadableOrgShowsTheList() = test {
        b.orgError = ErrorCode.INTEGRITY
        go { openOrgs() }
        assertScreen(OrgScreen.All)
        assertEquals(AppViewModel.messageOf(ErrorCode.INTEGRITY), state.message)
    }

    @Test
    fun founds() = test {
        open()
        go { openCreateOrg() }
        b.sharingError = ErrorCode.NAME_TAKEN
        go { createOrg("Familie") }
        assertScreen(OrgScreen.Create(page))
        assertEquals(FamilyTexts.NAME_TAKEN, sharing.problem)
        go { back() }
        assertScreen(page)
        assertNull(sharing.problem)
        b.sharingError = null
        go { openCreateOrg() }
        go { createOrg(" Verein ") }
        assertTrue("org Verein" in b.calls)
        assertScreen(OrgScreen.Page("new"))
        assertEquals("Verein", sharing.org?.name)
        assertEquals(FamilyTexts.created("Verein"), state.message)
    }

    /** After the invitation the owner's number is compared, then the page says that somebody has to admit the account. */
    @Test
    fun joinsAndComparesTheOwner() = test {
        b.orgs = emptyList()
        go { openOrgs() }
        go { openJoinOrg() }
        for ((code, text) in mapOf(ErrorCode.INVALID to FamilyTexts.JOIN_INVALID, ErrorCode.NOT_FOUND to FamilyTexts.JOIN_INVALID,
            ErrorCode.NAME_TAKEN to FamilyTexts.NAME_TAKEN, ErrorCode.UNAVAILABLE to null)) {
            b.sharingError = code
            go { joinOrg("x", "Verein") }
            assertEquals(text, sharing.problem)
        }
        b.sharingError = null
        go { joinOrg(" $INVITATION ", " Verein ") }
        assertTrue("join $INVITATION Verein" in b.calls)
        assertScreen(Screen.Contact("c2", OrgScreen.Page("o2")))
        assertEquals(listOf(tom), sharing.contacts)
        go { back() }
        assertScreen(OrgScreen.Page("o2"))
        assertEquals("waiting", sharing.orgs.single().role)
        assertNull(sharing.org)

        b.joined = b.joined.copy(owner = null) // known from before
        go { openJoinOrg() }
        go { joinOrg(INVITATION, "Verein") }
        assertScreen(OrgScreen.Page("o2"))
    }

    @Test
    fun invites() = test {
        open()
        go { invite() }
        assertScreen(OrgScreen.Invitation("o1", INVITATION))
        assertFalse(INVITATION in state.toString() || INVITATION in state.screen.toString())
        go { copyInvitation() }
        assertTrue("copy $INVITATION" in b.calls)
        assertEquals("Einladungscode kopiert. Die Zwischenablage wird nach 30 s geleert.", state.message)
        go { back() }
        assertScreen(page)
        assertEquals(1, sharing.org?.invited)
        meanwhile { vm.back() } // left before the code came
        go { invite() }
        assertScreen(Screen.Vault)
    }

    /** The number the applicant reads out decides; the state never has the number the core computed (spec/02 PN-1). */
    @Test
    fun admitsAnApplicant() = test {
        open()
        go { meetApplicant("c9") }
        assertScreen(page)
        go { meetApplicant("a1b2c3d4e5") }
        val s = OrgScreen.Admit("o1", b.applicant.copy(safetyNumber = ""))
        assertScreen(s)
        go { admit("nora", " ") }
        assertFalse(called("admit"))
        go { admit("nora", "1") }
        assertEquals(FamilyTexts.MISMATCH, sharing.problem)
        assertScreen(s)
        b.sharingError = ErrorCode.NAME_TAKEN
        go { admit("nora", mara.safetyNumber) }
        assertEquals(AppViewModel.messageOf(ErrorCode.NAME_TAKEN), sharing.problem)
        b.sharingError = null
        go { admit(" nora ", mara.safetyNumber) }
        assertEquals("admit o1 a1b2c3d4e5 nora ${mara.safetyNumber}", b.calls.last())
        assertScreen(page)
        assertEquals("nora", sharing.org!!.members.last().name)
        assertEquals("nora gehört jetzt zu „Familie“.", state.message)
    }

    @Test
    fun aVerifiedApplicantNeedsNoNumber() = test {
        b.applicant = mara.copy(pin = "verified")
        open()
        go { meetApplicant("a1b2c3d4e5") }
        b.sharingError = ErrorCode.INVALID // not about a number
        go { admit("mara", "7") }
        assertNull(sharing.problem)
        b.sharingError = null
        go { admit("mara", "7") }
        assertEquals("admit o1 c1 mara ", b.calls.last())
    }

    @Test
    fun changesARoleAndRemovesAMember() = test {
        open()
        go { askRole("me", "member") }
        go { askRole("c1", "member") } // has it
        go { askRole("c9", "admin") }
        go { askRemoveMember("me") }
        assertNull(state.confirm)
        go { askRole("c1", "admin") }
        assertFalse(called("role"))
        go { confirm() }
        assertTrue("role o1 c1 admin" in b.calls)
        assertEquals("mara hat jetzt die Rolle „Admin“.", state.message)
        assertEquals("admin", sharing.org!!.members[1].role)

        b.approval = Approval(false, 1, 2)
        go { askRemoveMember("c1") }
        go { confirm() }
        assertEquals("remove o1 c1", b.calls.last())
        assertEquals(FamilyTexts.proposed(b.approval), state.message)
        b.sharingError = ErrorCode.TOO_FEW_ADMINS
        go { askRemoveMember("c3") }
        go { confirm() }
        assertEquals(AppViewModel.messageOf(ErrorCode.TOO_FEW_ADMINS), state.message)
    }

    /** That a change is done is said on the lock screen too, without a name. */
    @Test
    fun aRemovalCutOffByTheLockSaysSo() = test {
        open()
        go { askRemoveMember("c1") }
        meanwhile { b.lock() }
        go { confirm() }
        assertScreen(Screen.Locked)
        assertEquals(FamilyTexts.DONE, state.message)
    }

    @Test
    fun approvesWhatWasShown() = test {
        open()
        go { askApprove(policyProposal) }
        assertEquals(OrgConfirm.Approve("o1", policyProposal), state.confirm)
        // Another signature arrived: nothing of the change is different.
        b.org = family.copy(proposals = listOf(policyProposal.copy(approvers = listOf("kim", "mara"), forged = 1)))
        b.approval = Approval(false, 2, 3)
        go { confirm() }
        assertEquals("sign o1 p1", b.calls.last())
        assertEquals("Zugestimmt: 2 von 3.", state.message)
        assertEquals(b.org, sharing.org)
    }

    /** The proposer picks the id: another change under it, or one that is over, is not signed (spec/03 QU-4). */
    @Test
    fun aSwappedProposalIsNotSigned() = test {
        for (other in listOf(policyProposal.copy(change = policyProposal.change.copy(settings = policyProposal.change.settings.take(1))), keyProposal.copy(id = "p1"),
            policyProposal.copy(status = "stale"), policyProposal.copy(id = "p3"))) {
            b.org = family
            go { openOrgs() }
            go { askApprove(policyProposal) }
            b.org = family.copy(proposals = listOf(other))
            go { confirm() }
            assertFalse(called("sign"))
            assertEquals(FamilyTexts.CHANGED, state.message)
            assertEquals(listOf(other), sharing.org!!.proposals) // to look at again
        }
    }

    @Test
    fun onlyAProposalShownInFullCanBeApproved() = test {
        val refused = listOf(policyProposal.copy(status = "expired"), policyProposal.copy(approvedByMe = true),
            policyProposal.copy(change = ProposalChange()), policyProposal.copy(change = policyProposal.change.copy(kind = "other")),
            policyProposal.copy(change = policyProposal.change.copy(kind = "new-kind")))
        b.org = family.copy(proposals = refused)
        open()
        for (p in refused + policyProposal) { // the last one is not listed
            go { askApprove(p) }
            assertNull(state.confirm)
        }
    }

    @Test
    fun withdrawsAProposal() = test {
        open()
        go { askWithdraw(policyProposal, true) }
        go { confirm() }
        go { askWithdraw(keyProposal, false) }
        go { confirm() }
        assertEquals(listOf("withdraw o1 p1 true", "withdraw o1 p2 false"), b.calls.filter { it.startsWith("withdraw") })
        assertTrue(sharing.org!!.proposals.isEmpty())
    }

    /** A stuck org takes no other change, and only what the question named is released (spec/03 AN-4). */
    @Test
    fun releasesAStuckOrg() = test {
        b.org = family.copy(waiting = listOf(WaitingChange(1, "mara"), WaitingChange(2, "mara")))
        open()
        for (f in listOf<AppViewModel.() -> Unit>({ invite() }, { meetApplicant("a1b2c3d4e5") }, { askRole("c1", "admin") },
            { askRemoveMember("c1") }, { openGroup("g1") }, { openGroup("") }, { askApprove(policyProposal) })) go(f)
        assertScreen(page)
        assertNull(state.confirm)
        go { askRelease() }
        b.org = b.org.copy(waiting = listOf(WaitingChange(1, "mara"), WaitingChange(1, "kim")))
        go { confirm() }
        assertFalse(called("release"))
        assertEquals(FamilyTexts.CHANGED, state.message)
        go { askRelease() }
        go { confirm() }
        assertTrue("release o1" in b.calls)
        assertEquals("mara, kim freigegeben.", state.message)
        assertTrue(sharing.org!!.manage)
    }

    @Test
    fun editsGroups() = test {
        open()
        go { openGroup("g9") }
        assertScreen(page)
        go { openGroup("") }
        b.sharingError = ErrorCode.NAME_TAKEN
        go { saveGroup("Eltern", emptyList(), emptyList()) }
        assertEquals(AppViewModel.messageOf(ErrorCode.NAME_TAKEN), sharing.problem)
        b.sharingError = null
        go { saveGroup(" Kinder ", listOf("c1"), listOf("c3")) }
        assertEquals("group o1 '' Kinder c1 c3", b.calls.last())
        assertScreen(page)
        go { openGroup("g1") }
        // Somebody else was faster: the editor stays, with the org of now.
        b.org = family.copy(groups = listOf(family.groups[0].copy(members = emptyList())))
        go { saveGroup("Eltern", listOf("me"), listOf("c1")) }
        assertScreen(OrgScreen.Group("o1", "g1"))
        assertEquals(AppViewModel.messageOf(ErrorCode.CHANGED), sharing.problem)
        assertEquals(b.org, sharing.org)
        go { saveGroup("Eltern", listOf("me", "c1"), listOf("c1")) }
        assertEquals("group o1 'g1' Eltern me,c1 c1", b.calls.last())
        assertScreen(page)
    }

    /** The org changed since it was loaded: nothing is done, the org is loaded again and the next try works (03 QU-4a). */
    @Test
    fun aChangedOrgIsLoadedAgainBeforeTheNextTry() = test {
        open()
        b.org = family.copy(groups = emptyList())
        go { askRole("c1", "admin") }
        go { confirm() }
        assertEquals(AppViewModel.messageOf(ErrorCode.CHANGED), state.message)
        assertEquals(b.org, sharing.org)
        assertEquals("member", b.org.members[1].role)
        for (role in listOf("admin", "member")) { // the second one: also loaded again after a change that worked
            go { askRole("c1", role) }
            go { confirm() }
            assertEquals(role, sharing.org!!.members[1].role)
        }
    }

    /** The question names the role before: if the org on the page has another one by now, the yes was not for that. */
    @Test
    fun aRoleOtherThanInTheQuestionIsNotChanged() = test {
        open()
        go { askRole("c1", "owner") }
        b.org = family.copy(members = family.members.map { if (it.id == "c1") it.copy(role = "admin") else it })
        go { openOrg("o1") }
        go { confirm() }
        assertFalse(called("role"))
        assertEquals(AppViewModel.messageOf(ErrorCode.CHANGED), state.message)
    }

    /** A plain member changes nothing but the groups this account manages. */
    @Test
    fun aMemberEditsOnlyManagedGroups() = test {
        val g = family.groups[0]
        b.org = family.copy(org = family.org.copy(role = "member"), groups = listOf(g, g.copy(id = "g2", managers = listOf("me"))))
        open()
        for (f in listOf<AppViewModel.() -> Unit>({ invite() }, { askRole("c1", "admin") }, { askRemoveMember("c1") },
            { askWithdraw(policyProposal, false) }, { openGroup("") }, { openGroup("g1") })) go(f)
        assertScreen(page)
        assertNull(state.confirm)
        assertFalse(called("invite"))
        go { openGroup("g2") }
        assertScreen(OrgScreen.Group("o1", "g2"))
    }

    /** The comparison of a member's number goes back to the page, which then shows the new state. */
    @Test
    fun comparesAMember() = test {
        open()
        go { openContact("c1") }
        assertScreen(Screen.Contact("c1", page))
        b.org = family.copy(members = family.members.map { it.copy(pin = "verified") })
        go { verifyContact(mara.safetyNumber) }
        assertScreen(page)
        assertEquals("verified", sharing.org!!.members[1].pin)
    }

    /** The user opened another org while a call ran: its result does not show there. */
    @Test
    fun lateResultsStayWithTheirOrg() = test {
        b.orgs = listOf(familyOrg, Org("o3", "Verein", "owner"))
        for (late in listOf<AppViewModel.() -> Unit>({ invite() }, { meetApplicant("a1b2c3d4e5") }, { openOrg("o1") })) {
            go { openOrgs() }
            go { openOrg("o1") }
            meanwhile { vm.back(); vm.openOrg("o3") }
            go(late)
            assertScreen(OrgScreen.Page("o3"))
            assertEquals("Verein", sharing.org?.name)
        }
    }
}
