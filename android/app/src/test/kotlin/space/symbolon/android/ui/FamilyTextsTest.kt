package space.symbolon.android.ui

import java.io.File
import java.time.ZoneOffset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import space.symbolon.android.core.PolicyChange
import space.symbolon.android.core.ProposalChange
import space.symbolon.android.ui.FakeBackend.Companion.family
import space.symbolon.android.ui.FakeBackend.Companion.keyProposal
import space.symbolon.android.ui.FakeBackend.Companion.policyProposal

/** The texts of families and organisations; a proposal shows everything it changes (spec/03 QU-4a). */
class FamilyTextsTest {
    @Test
    fun theOrgAndItsMembers() {
        assertEquals("Du bist Besitzer · 3 Mitglieder", FamilyTexts.summary(family))
        assertEquals("Du bist Mitglied · 1 Mitglied",
            FamilyTexts.summary(family.copy(org = family.org.copy(role = "member"), members = family.members.take(1))))
        assertEquals(listOf("alice · du", "mara · nicht geprüft", "kim · geprüft"), family.members.map(FamilyTexts::member))
        assertEquals("Mitglied · 1 Gerät", FamilyTexts.memberDetails(family.members[1]))
        assertEquals("alice, kim", FamilyTexts.names(listOf("me", "c3", "gone"), family))
        assertEquals("niemand", FamilyTexts.names(emptyList(), family))
    }

    @Test
    fun everyKindOfProposal() {
        val p = ProposalChange("set-role", member = "mara", accountId = "ab12", oldRole = "member", role = "admin")
        fun lines(c: ProposalChange) = listOf(FamilyTexts.change(c)) + FamilyTexts.details(c) + listOfNotNull(FamilyTexts.warning(c))
        assertEquals(listOf("mara wird Admin (bisher Mitglied)", "Konto-ID: ab12"), lines(p))
        assertEquals(listOf("mara (Mitglied) aus der Organisation entfernen", "Konto-ID: ab12"), lines(p.copy(kind = "remove-member")))
        assertEquals(listOf("Schwellwert von 2 auf 1 setzen"), lines(ProposalChange("set-threshold", oldThreshold = 2u, threshold = 1u)))
        assertEquals(listOf("Abspaltung des Org-Logs auflösen: Zweig mit Eintrag 12 verwerfen", "Hash des verworfenen Eintrags: c0"),
            lines(ProposalChange("resolve-fork", seq = 12u, hash = "c0")))
        assertEquals(listOf("Richtlinie ändern: 2 Einstellungen", "Export erlaubt: ja → nein", "new_rule (dieser Version unbekannt): keine → 7"),
            lines(policyProposal.change))
        for (other in listOf(ProposalChange(), ProposalChange("other", type = "x"), ProposalChange("new-kind"))) {
            assertFalse(policyProposal.copy(change = other).approvable)
            assertTrue(FamilyTexts.warning(other)!!.contains("vollständig"))
        }
        assertTrue("new-kind" in FamilyTexts.change(ProposalChange("new-kind")))
    }

    /** The key of a new member: anything but the pinned one is a warning. */
    @Test
    fun theKeyOfANewMember() {
        val key = keyProposal.change
        assertTrue(FamilyTexts.details(key).containsAll(listOf("Konto-ID: ffee0011", "Erster Schlüssel: 5f5f")))
        assertNull(FamilyTexts.warning(key.copy(keyState = "pinned")))
        assertEquals("Dieses Gerät kennt das Konto nicht.", FamilyTexts.warning(key.copy(keyState = "unpinned")))
        for (state in listOf("differs", "")) assertTrue("NICHT" in FamilyTexts.warning(key.copy(keyState = state))!!)
    }

    /** The question before a signature has all of it, not only the row behind the dialog. */
    @Test
    fun theQuestionShowsTheWholeChange() {
        for (p in family.proposals) {
            val body = FamilyTexts.question(OrgConfirm.Approve("o1", p)).second
            for (line in listOf(FamilyTexts.change(p.change), FamilyTexts.approvals(p)) + FamilyTexts.details(p.change) +
                listOfNotNull(FamilyTexts.warning(p.change), "1 Zustimmung ließ".takeIf { p.forged == 1 })) assertTrue(line, line in body)
        }
    }

    /** Every setting of the core has a name here. */
    @Test
    fun everySettingHasAName() {
        val keys = Regex("\"(.*?)\"").findAll(File("../../ui/src/backend/policy-keys.json").readText()).map { it.groupValues[1] }.toList()
        assertTrue(keys.size > 10)
        for (k in keys) assertFalse(k, "unbekannt" in FamilyTexts.setting(PolicyChange(k, "", "1")))
    }

    @Test
    fun approvalsAndQuestions() {
        assertEquals("1 von 2 Zustimmungen · zugestimmt: kim · läuft ab am 30.11.2026 10:00",
            FamilyTexts.approvals(policyProposal, ZoneOffset.UTC))
        assertTrue(FamilyTexts.forged(1).startsWith("1 Zustimmung ließ"))
        assertTrue(FamilyTexts.forged(2).startsWith("2 Zustimmungen ließen"))
        val removal = FamilyTexts.question(OrgConfirm.Remove("o1", "Familie", family.members[1])).second
        assertTrue("Zugriff auf Tresore bleibt" in removal && "Desktop-App" in removal)
        assertTrue(FamilyTexts.question(OrgConfirm.Role("o1", family.members[1], "admin")).second.startsWith("Bisher: Mitglied. mara darf"))
        assertTrue("dir die Rolle nehmen" in FamilyTexts.question(OrgConfirm.Role("o1", family.members[1], "owner")).second)
        assertEquals("mara, kim freigeben?", FamilyTexts.question(OrgConfirm.Release("o1", listOf("mara", "kim", "mara"))).first)
        assertEquals("Im Log abbrechen", FamilyTexts.question(OrgConfirm.Withdraw("o1", policyProposal, true)).third)
        assertEquals("Zurückziehen", FamilyTexts.question(OrgConfirm.Withdraw("o1", policyProposal, false)).third)
    }
}
