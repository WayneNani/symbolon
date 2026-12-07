package space.symbolon.android.autofill

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import space.symbolon.android.core.AutofillTarget
import space.symbolon.android.core.Candidate
import space.symbolon.android.ui.FakeBackend

/** The entries of a fill response, in the dropdown and inline in the keyboard (spec/04 AF-6, AF-7, AF-9). */
class FillPlanTest {
    private val mail = Candidate("v:1", "Mail", "alice")
    private val bank = Candidate("v:2", "Bank", "")
    private val shop = Candidate("v:3", "Shop", "bob")
    private val three = listOf(mail, bank, shop)

    private fun offer(max: Int, vararg usable: Boolean) = InlineOffer(max, usable.toList())

    @Test
    fun withoutAnInlineRequestEverythingStaysInTheDropdown() {
        val entries = FillPlan.candidates(three, null)
        assertEquals(listOf("Mail · alice", "Bank", "Shop · bob"), entries.map { it.label })
        assertTrue(entries.all { it.inlineSpec == null })
        assertNull(FillPlan.unlock("Symbolon entsperren", null).inlineSpec)
    }

    @Test
    fun oneEntryPerCandidateEachBehindItsOwnPick() {
        val entries = FillPlan.candidates(three, offer(10, true))
        // Every entry is one login: the pick activity gets exactly that item id, once, in the core's order.
        assertEquals(three.map { it.itemId }, entries.map { it.itemId })
        assertEquals(listOf("Mail", "Bank", "Shop"), entries.map { it.title })
        assertEquals(listOf("alice", null, "bob"), entries.map { it.subtitle })
        assertEquals(listOf(0, 0, 0), entries.map { it.inlineSpec })
        assertEquals(emptyList<FillEntry>(), FillPlan.candidates(emptyList(), offer(10, true)))
    }

    @Test
    fun inlineShowsExactlyTheDropdownText() {
        // AF-9: the inline presentation has the dropdown's text, nothing more: title, then the user name if any.
        for (e in FillPlan.candidates(three, offer(3, true))) {
            assertEquals(if (e.subtitle == null) e.title else "${e.title} · ${e.subtitle}", e.label)
        }
    }

    @Test
    fun theLockedResponseShowsNoItem() {
        // AF-7: before the unlock one entry, inline as well, without a title or user name of any login.
        val e = FillPlan.unlock("Symbolon entsperren", offer(1, true))
        assertEquals(FillEntry("Symbolon entsperren", null, null, 0), e)
        assertEquals("Symbolon entsperren", e.label)
        assertNull(FillPlan.unlock("Symbolon entsperren", offer(0, true)).inlineSpec)
        assertNull(FillPlan.unlock("Symbolon entsperren", offer(1, false)).inlineSpec)
    }

    @Test
    fun theKeyboardsLimitIsKept() {
        // More matches than the keyboard shows: none inline, the dropdown lists them all (the platform shows no
        // dropdown once a response has an inline entry, so a cut list would hide matches).
        assertNull(FillPlan.inlineSlots(3, offer(2, true)))
        assertTrue(FillPlan.candidates(three, offer(2, true)).all { it.inlineSpec == null })
        assertEquals(listOf(0, 0, 0), FillPlan.inlineSlots(3, offer(3, true)))
        assertNull(FillPlan.inlineSlots(1, offer(0, true)))
        assertNull(FillPlan.inlineSlots(1, offer(-1, true)))
    }

    @Test
    fun eachEntryTakesItsSpecAndTheLastOneRepeats() {
        assertEquals(listOf(0, 1, 2), FillPlan.inlineSlots(3, offer(5, true, true, true, true)))
        assertEquals(listOf(0, 1, 1, 1), FillPlan.inlineSlots(4, offer(5, true, true)))
        assertEquals(listOf(0), FillPlan.inlineSlots(1, offer(5, true, false)))
    }

    @Test
    fun aSpecWithoutTheInlineUiKeepsAllInTheDropdown() {
        assertNull(FillPlan.inlineSlots(2, offer(5, true, false)))
        assertNull(FillPlan.inlineSlots(3, offer(5, true, true, false)))
        assertNull(FillPlan.inlineSlots(1, offer(5, false)))
        assertNull(FillPlan.inlineSlots(1, offer(5)))
        assertTrue(FillPlan.candidates(three, offer(5, true, false)).all { it.inlineSpec == null })
    }

    @Test
    fun noSecretInTheResponse() {
        // AF-6: a response is built from the candidates only; the secret is fetched after the pick.
        val b = FakeBackend()
        val target = AutofillTarget.Web("https://mail.example.org")
        val secret = b.autofillLogin("v:1", target).password
        val entries = FillPlan.candidates(b.autofillCandidates(target), offer(5, true)) +
            FillPlan.unlock("Symbolon entsperren", offer(5, true))
        for (e in entries) {
            assertFalse(e.toString().contains(secret))
            assertFalse(e.label.contains(secret))
        }
        // An entry has no room for more: its fields are the text, the item id and the spec index.
        assertEquals(
            setOf("title", "subtitle", "itemId", "inlineSpec"),
            FillEntry::class.java.declaredFields.filterNot { java.lang.reflect.Modifier.isStatic(it.modifiers) }
                .map { it.name }.toSet(),
        )
    }

    @Test
    fun inlineNeedsNoOlderAndroidPath() {
        // Inline suggestions came with Android 11 (API 30), the app's minimum: there is no path without the API,
        // only the one without a keyboard request (the dropdown, above). The service declares the support.
        assertTrue(Regex("minSdk = (\\d+)").find(File("build.gradle.kts").readText())!!.groupValues[1].toInt() >= 30)
        val service = File("src/main/res/xml/autofill_service.xml").readText()
        assertTrue(service.contains("android:supportsInlineSuggestions=\"true\""))
    }
}
