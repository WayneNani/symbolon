package space.symbolon.android.ui

import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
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
import kotlin.time.Duration.Companion.seconds
import space.symbolon.android.core.ContactCheck
import space.symbolon.android.core.ContactFork
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.HolderKey.Group
import space.symbolon.android.core.HolderKey.Person
import space.symbolon.android.core.LogPosition
import space.symbolon.android.core.VaultMember
import space.symbolon.android.core.VaultRead
import space.symbolon.android.ui.FakeBackend.Companion.householdVault
import space.symbolon.android.ui.FakeBackend.Companion.mara
import space.symbolon.android.ui.FakeBackend.Companion.tom

/** Vaults, contacts and sharing (spec/05 §8, §9): each action acts on the vault or the contact on screen, and nothing else. */
@OptIn(ExperimentalCoroutinesApi::class)
class SharingViewModelTest {
    private val dispatcher = StandardTestDispatcher()
    private val b = FakeBackend(withTotp = false).apply { vaults = vaults + householdVault }
    private val vm by lazy { AppViewModel(b, dispatcher, now = { 0 }) }
    private val sharing get() = vm.state.value.sharing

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
    private fun meanwhile(f: AppViewModel.() -> Unit) {
        b.duringCall = {
            b.duringCall = {}
            vm.f()
        }
    }

    private fun TestScope.access() {
        go { showVault("h") }
        go { openAccess() }
        assertEquals(Screen.Access("h"), vm.state.value.screen)
    }

    private fun assertScreen(s: Screen) = assertEquals(s, vm.state.value.screen)

    @Test
    fun theListOfOneVault() = test {
        assertEquals(1, vm.state.value.items.size)
        go { showVault("h") }
        assertTrue(vm.state.value.items.isEmpty())
        go { newItem() }
        assertEquals("h", vm.state.value.editor?.vaultId)
        go { back() }
        // The account lost the vault: the list shows all again, without an error.
        b.vaults = b.vaults - householdVault
        go { syncNow() }
        assertEquals("", vm.state.value.vaultId)
        assertEquals(1, vm.state.value.items.size)
        assertNull(vm.state.value.message)
    }

    @Test
    fun theItemsWithATag() = test {
        go { showVault("h") }
        go { showTag("Arbeit") }
        assertEquals("" to "Arbeit", vm.state.value.vaultId to vm.state.value.tag)
        assertEquals(1, vm.state.value.items.size)
        go { showTag("leer") }
        assertTrue(vm.state.value.items.isEmpty())
        // From an item to the others with its tag, and back to a vault.
        go { showVault("v") }
        assertEquals("", vm.state.value.tag)
        go { search("Mai") }
        go { open("v:1") }
        go { showTag("Arbeit") }
        assertScreen(Screen.Vault)
        assertEquals("", vm.state.value.query)
        assertEquals(1, vm.state.value.items.size)
        meanwhile { showTag("leer") } // the late list of the first choice is dropped
        go { showTag("Arbeit") }
        assertEquals("leer", vm.state.value.tag)
        assertTrue(vm.state.value.items.isEmpty())
    }

    @Test
    fun theFavorites() = test {
        go { showFavorites() }
        assertTrue(vm.state.value.favorites && vm.state.value.listed && vm.state.value.items.isEmpty())
        b.setFavorites(listOf("v:1"), true)
        go { syncNow() }
        assertTrue(vm.state.value.items.single().favorite)
        go { showTag("leer") }
        assertFalse(vm.state.value.favorites)
        meanwhile { showFavorites() } // the late list of all is dropped
        go { showVault("h") }
        assertTrue(vm.state.value.favorites)
        assertEquals("", vm.state.value.vaultId)
        assertEquals(1, vm.state.value.items.size)
    }

    /** The star turns before the core answers, and back when that fails. */
    @Test
    fun theStarOfAnItem() = test {
        fun star() = vm.state.value.item!!.favorite
        go { toggleFavorite() } // no item is shown
        go { open("v:1") }
        b.duringCall = {
            b.duringCall = {}
            assertTrue(star() && vm.state.value.busy)
        }
        go { toggleFavorite() }
        assertTrue(star())
        assertNull(vm.state.value.message)
        for ((code, text) in listOf(ErrorCode.INVALID to Texts.FAVORITES_FULL, ErrorCode.UNAVAILABLE to AppViewModel.messageOf(ErrorCode.UNAVAILABLE))) {
            b.favoritesFail = code
            go { toggleFavorite() }
            assertTrue(star())
            assertEquals(text, vm.state.value.message)
        }
        b.favoritesFail = null
        go { toggleFavorite() }
        assertFalse(star())
        // Without a personal vault that can be written it only says why.
        b.vaults = b.vaults.map { it.copy(writable = it.section != "personal") }
        go { syncNow() }
        go { toggleFavorite() }
        assertFalse(star())
        assertEquals(Texts.FAVORITES_BLOCKED, vm.state.value.message)
        assertEquals(listOf("favorite [v:1] true", "favorite [v:1] false"), b.calls.filter { it.startsWith("favorite") })
    }

    /** Two choices in a row: the items of the first never stand under the second. */
    @Test
    fun aLateListOfAnotherVaultIsDropped() = test {
        val seen = mutableListOf<UiState>()
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) { vm.state.collect { seen += it } }
        meanwhile { showVault("h") }
        go { showVault("v") }
        assertTrue(seen.none { it.vaultId == "h" && it.items.isNotEmpty() })
        assertEquals("h", vm.state.value.vaultId)
        assertTrue(vm.state.value.items.isEmpty())
    }

    @Test
    fun createsAVault() = test {
        go { openNewVault() }
        b.sharingError = ErrorCode.NAME_TAKEN
        go { createVault("a/b", "shared") }
        assertScreen(Screen.NewVault)
        assertEquals(SharingTexts.VAULT_NAME, sharing.problem)
        for (code in listOf(ErrorCode.INVALID, ErrorCode.UNAVAILABLE)) { // says nothing about the name
            b.sharingError = code
            go { createVault("ops", "secrets") }
            assertNull(sharing.problem)
            assertEquals(AppViewModel.messageOf(code), vm.state.value.message)
        }
        b.sharingError = null
        go { createVault(" ops ", "secrets") }
        assertTrue("vault secrets ops" in b.calls)
        assertScreen(Screen.Vault)
        assertEquals("new", vm.state.value.vaultId)
        assertEquals("ops", vm.state.value.overview?.vaults?.last()?.name)
        assertEquals("Tresor „ops“ ist angelegt.", vm.state.value.message)
    }

    @Test
    fun sharesWithAPersonAndAGroup() = test {
        access()
        go { openAddMember() }
        go { share() } // nobody chosen
        assertTrue(b.calls.none { it.startsWith("share") })
        go { chooseMember(Person("c2"), "write") }
        for ((code, text) in mapOf(ErrorCode.INVALID to SharingTexts.ADD_REFUSED,
            ErrorCode.KEY_CHANGED to SharingTexts.KEY_CHANGED, ErrorCode.INTEGRITY to null)) {
            b.sharingError = code
            go { share() }
            assertEquals(text, sharing.problem)
            assertScreen(Screen.AddMember("h"))
        }
        go { chooseMember(Person("c2"), "write") }
        assertNull(sharing.problem)
        b.sharingError = null
        go { share() }
        assertEquals("share h c2 write", b.calls.last())
        assertScreen(Screen.Access("h"))
        assertEquals("tom hat jetzt Zugriff auf „Haushalt“.", vm.state.value.message)
        assertTrue(sharing.access!!.members.any { it.id == "c2" && it.role == "write" })
        go { openAddMember() }
        assertEquals(null to "read", sharing.who to sharing.role) // nothing is kept from the last time
        go { chooseMember(Group("o1", "g1"), "read") }
        go { share() }
        assertEquals("share-group h o1 g1 c1,c3,c4 read", b.calls.last())
        go { back() }
        assertEquals(SharingState(), sharing)
    }

    /** An end counts only for one person who reads or writes; for anybody else the access stays (spec/15 TG-1). */
    @Test
    fun sharesForATime() = test {
        fun shares() = b.calls.filter { it.startsWith("share") }
        access()
        go { openAddMember() }
        go { chooseMember(Person("c2"), "write") }
        go { chooseEnd(End.At("1969-12-31T23:59:59Z")) }
        go { share() }
        assertEquals(AccessTexts.END_OVER, sharing.problem)
        assertTrue(shares().isEmpty())
        go { chooseEnd(End.Days(7)) }
        assertNull(sharing.problem)
        go { share() }
        assertEquals(listOf("share h c2 write 1970-01-08T00:00:00Z"), shares())
        assertEquals("1970-01-08T00:00:00Z", sharing.access!!.members.last().until)
        go { openAddMember() }
        assertEquals(End.Never, sharing.end)
        go { chooseEnd(End.Days(7)) }
        go { chooseMember(Group("o1", "g1"), "read") }
        go { share() }
        go { openAddMember() }
        go { chooseEnd(End.Days(7)) }
        go { chooseMember(Person("c4"), "admin") }
        go { share() }
        assertEquals(listOf("share-group h o1 g1 c1,c3,c4 read", "share h c4 admin"), shares().drop(1))
    }

    /** An org's admins choose the id of a group: it stands for neither an account nor a group of another org. */
    @Test
    fun aGroupIsNeverTakenForSomebodyElse() = test {
        val g = b.access.groups[0].copy(holding = listOf("c1"))
        b.access = b.access.copy(groups = listOf(g.copy(id = "c2"), g.copy(id = "c1", name = "Falle"),
            g.copy(orgId = "o2", id = "c1", name = "Andere", people = listOf(VaultMember("c1", "mara", "tofu"), VaultMember("c5", "ida", "tofu")))))
        access()
        val keys = listOf(Person("c2"), Group("o1", "c2"), Group("o1", "c1"), Group("o2", "c1"))
        assertTrue(sharing.access!!.addable.map { it.key }.containsAll(keys))
        for (key in keys) {
            go { openAddMember() }
            go { chooseMember(key, "read") }
            go { share() }
        }
        assertEquals(listOf("share h c2 read", "share-group h o1 c2 c1,c3,c4 read", "share-group h o1 c1 c1,c3,c4 read",
            "share-group h o2 c1 c1,c5 read"), b.calls.filter { it.startsWith("share") })
        assertEquals("Gruppe Andere hat jetzt Zugriff auf „Haushalt“.", vm.state.value.message)

        go { askUnshare(Person("c1")) }
        assertEquals("mara", SharingTexts.name((vm.state.value.confirm as Confirm.Unshare).who))
        go { askUnshare(Group("o2", "c1")) }
        assertEquals("Gruppe Andere", SharingTexts.name((vm.state.value.confirm as Confirm.Unshare).who))
        go { askUnshare(Group("o3", "c1")) } // no such group: the question stays the one before
        assertEquals("Gruppe Andere", SharingTexts.name((vm.state.value.confirm as Confirm.Unshare).who))
    }

    /** Somebody else changed who holds the vault: nothing is shared, and the screen shows what is there now. */
    @Test
    fun aChangedAccessIsLoadedAgain() = test {
        access()
        go { openAddMember() }
        go { chooseMember(Group("o1", "g1"), "read") }
        val ida = VaultMember("c5", "ida", "tofu")
        b.access = b.access.copy(groups = b.access.groups.map { it.copy(people = it.people + ida) })
        b.sharingError = ErrorCode.CHANGED
        go { share() }
        assertScreen(Screen.AddMember("h"))
        assertEquals(SharingTexts.ACCESS_CHANGED, sharing.problem)
        assertTrue(ida in sharing.access!!.groups[0].people)
        b.sharingError = null
        go { share() }
        assertEquals("share-group h o1 g1 c1,c3,c4,c5 read", b.calls.last())
    }

    /** What the person could read stays on screen even if the access cannot be loaded after the removal. */
    @Test
    fun theExposedItemsOutliveAFailedReload() = test {
        access()
        go { askUnshare(Person("c1")) }
        b.accessError = ErrorCode.UNAVAILABLE
        go { confirm() }
        assertEquals(Removed("mara", b.exposed), vm.state.value.removed)
        assertEquals(AppViewModel.messageOf(ErrorCode.UNAVAILABLE), vm.state.value.message)
    }

    @Test
    fun nobodyIsAddedWhileMachinesRead() = test {
        b.access = b.access.copy(machines = 2)
        access()
        go { openAddMember() }
        assertScreen(Screen.Access("h"))
    }

    /** The user left while a call ran: its result reaches neither another vault nor the list. */
    @Test
    fun lateResultsStayWithTheirVault() = test {
        b.vaults = b.vaults + householdVault.copy(id = "x", name = "Verein")
        access()
        go { openAddMember() }
        go { chooseMember(Person("c2"), "read") }
        b.sharingError = ErrorCode.INVALID
        meanwhile { back(); back() }
        go { share() }
        assertEquals(SharingState(), sharing)
        assertEquals(SharingTexts.ADD_REFUSED, vm.state.value.message)
        b.sharingError = null

        b.reads = listOf(VaultRead("2026-11-23T10:00:00Z", "mara", false, "item", "Router"))
        for (late in listOf<AppViewModel.() -> Unit>({ loadReads() }, { askUnshare(Person("c1")) })) {
            access()
            meanwhile { back(); showVault("x"); openAccess() }
            go(late)
            assertScreen(Screen.Access("x"))
            assertEquals("x", sharing.access?.id)
            assertNull(sharing.reads)
            assertNull(vm.state.value.confirm)
            go { back() }
        }
    }

    @Test
    fun removesAMemberAndAGroup() = test {
        access()
        go { askUnshare(Person("c9")) }
        assertNull(vm.state.value.confirm)
        go { askUnshare(Group("o1", "g1")) }
        val c = vm.state.value.confirm as Confirm.Unshare
        assertEquals("Gruppe Eltern", SharingTexts.name(c.who))
        assertEquals(listOf("c1", "c3"), c.people.map { it.id })
        go { dismissConfirm() }
        assertTrue(b.calls.none { it.startsWith("unshare") })

        go { askUnshare(Person("c1")) }
        go { confirm() }
        assertEquals("unshare h c1", b.calls.last())
        assertEquals(Removed("mara", b.exposed), vm.state.value.removed)
        assertEquals(listOf("c3"), sharing.access!!.members.map { it.id })
        go { back() }
        assertEquals("mara", vm.state.value.removed?.name) // until the user closes it
        go { closeRemoved() }
        assertNull(vm.state.value.removed)
    }

    @Test
    fun aMemberWithoutTheRightRemovesNobody() = test {
        b.access = b.access.copy(manage = false)
        access()
        go { askUnshare(Person("c1")) }
        assertNull(vm.state.value.confirm)
    }

    /** That the access is gone is said on the lock screen too, without a name. */
    @Test
    fun aRemovalCutOffByTheLockSaysSo() = test {
        access()
        go { askUnshare(Person("c1")) }
        b.duringCall = { b.lock() }
        go { confirm() }
        assertScreen(Screen.Locked)
        assertNull(vm.state.value.removed)
        assertEquals(SharingTexts.REMOVED, vm.state.value.message)
    }

    @Test
    fun loadsTheAccessRecordsOnDemand() = test {
        access()
        meanwhile { back() }
        go { loadReads() }
        assertEquals(SharingState(), sharing) // left meanwhile
        b.reads = listOf(VaultRead("2026-11-23T10:00:00Z", "mara", false, "item", "Router"))
        access()
        assertNull(sharing.reads)
        go { loadReads() }
        assertEquals(b.reads, sharing.reads)
    }

    /** From the add screen: a new contact, its comparison, and back with the contact chosen. */
    @Test
    fun addsAndComparesAContactWhileSharing() = test {
        access()
        go { openAddMember() }
        go { openNewContact() }
        for ((code, text) in mapOf(ErrorCode.NOT_FOUND to SharingTexts.contactFailed("nora"),
            ErrorCode.INVALID to SharingTexts.contactFailed("nora"), ErrorCode.KEY_CHANGED to SharingTexts.KEY_CHANGED,
            ErrorCode.NAME_TAKEN to SharingTexts.otherAccount("nora"), ErrorCode.INTEGRITY to null)) {
            b.sharingError = code
            go { addContact(" nora ") }
            assertEquals(text, sharing.problem)
        }
        b.sharingError = null
        go { addContact(" nora ") }
        assertScreen(Screen.Contact("c-nora", Screen.AddMember("h")))
        go { verifyContact("1") }
        assertEquals(SharingTexts.mismatch("nora"), sharing.problem)
        go { verifyContact(mara.safetyNumber) }
        assertScreen(Screen.AddMember("h"))
        assertEquals(Person("c-nora"), sharing.who)
        assertEquals("verified", sharing.access!!.candidates.last().pin)
        assertEquals("nora ist geprüft.", vm.state.value.message)
    }

    @Test
    fun checksAContactAtTheServer() = test {
        go { openContacts() }
        assertEquals(listOf(mara, tom), sharing.contacts)
        go { openContact("c9") }
        assertScreen(Screen.Contacts)
        go { openContact("c1") }
        go { acceptResolution() } // nothing was shown
        go { checkContact() }
        assertEquals("current", sharing.check?.status)
        go { back() }
        assertNull(sharing.check)

        b.check = ContactCheck("key-changed", "9 9")
        go { openContact("c1") }
        go { checkContact() }
        go { acceptKeyChange("1") }
        assertEquals(SharingTexts.mismatch("mara"), sharing.problem)
        go { acceptKeyChange("9 9") }
        assertScreen(Screen.Contacts)
        assertEquals("mara ist neu angepinnt und geprüft.", vm.state.value.message)
        assertEquals("verified", sharing.contacts.first().pin)

        b.check = ContactCheck("forked", fork = ContactFork(3, LogPosition(5, "ab")))
        go { openContact("c2") }
        go { checkContact() }
        b.sharingError = ErrorCode.INVALID // the server shows another resolution now
        go { acceptResolution() }
        assertNull(sharing.check)
        assertNull(sharing.problem)
        assertEquals(AppViewModel.messageOf(ErrorCode.INVALID), vm.state.value.message)
        b.sharingError = null
        go { checkContact() }
        go { acceptResolution() }
        assertEquals("resolution c2 ab", b.calls.last())
        assertScreen(Screen.Contacts)
        go { back() }
        assertEquals(SharingState(), sharing)
    }

    /** A check that ends after another contact was opened does not stand there. */
    @Test
    fun aLateCheckStaysWithItsContact() = test {
        b.check = ContactCheck("key-changed", "9 9")
        go { openContacts() }
        go { openContact("c1") }
        meanwhile { back(); openContact("c2") }
        go { checkContact() }
        assertScreen(Screen.Contact("c2", Screen.Contacts))
        assertNull(sharing.check)
    }
}
