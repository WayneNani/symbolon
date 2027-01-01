package space.symbolon.android.ui

import java.time.ZoneOffset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import space.symbolon.android.core.ContactCheck
import space.symbolon.android.core.ContactFork
import space.symbolon.android.core.LogPosition
import space.symbolon.android.core.ExposedItem
import space.symbolon.android.core.RemovalPreview
import space.symbolon.android.core.VaultMember
import space.symbolon.android.core.VaultRead
import space.symbolon.android.core.WaitingChange
import space.symbolon.android.ui.FakeBackend.Companion.household
import space.symbolon.android.ui.FakeBackend.Companion.mara
import space.symbolon.android.ui.FakeBackend.Companion.tom

/** The texts of vaults, contacts and sharing, worded like the desktop app (ui/src/i18n/de-sharing.ts, de-contacts.ts). */
class SharingTextsTest {
    @Test
    fun whoHoldsAVault() {
        val a = household
        assertEquals("Der Tresor gehört dir. Außer dir haben 2 Personen Zugriff.", SharingTexts.accessSummary(a))
        assertEquals("Der Tresor gehört Team. Außer dir hat 1 Person Zugriff.",
            SharingTexts.accessSummary(a.copy(owner = "Team", members = a.members.take(1))))
        assertTrue(SharingTexts.accessSummary(a.copy(members = emptyList())).endsWith("Außer dir hat niemand Zugriff."))
        assertTrue(SharingTexts.machines(1).startsWith("1 Maschine liest"))
        assertTrue(SharingTexts.machines(2).startsWith("2 Maschinen lesen"))
        assertEquals(listOf("geprüft", "nicht geprüft", "nur gesehen"), listOf("verified", "tofu", "seen").map(SharingTexts::pin))
        val m = a.members[0]
        assertEquals("Lesen und schreiben", SharingTexts.memberRole(m))
        assertEquals("Verwalten bis 23.11.2026 10:00",
            SharingTexts.memberRole(m.copy(role = "admin", until = "2026-11-23T10:00:00Z"), ZoneOffset.UTC))
        assertEquals("in der Gruppe Eltern", SharingTexts.via(m, a.groups))
        assertNull(SharingTexts.via(m.copy(id = "c9"), a.groups))
        assertEquals("Gruppe Eltern (Familie, 3)", SharingTexts.choice(a.groups[0]))
        assertEquals("2 Personen mit Zugriff", SharingTexts.groupHolding(a.groups[0]))
    }

    /** Machines stop adding; a group whose members all hold the vault has nobody to add. */
    @Test
    fun whoCanBeAdded() {
        assertTrue(household.canAdd)
        assertFalse(household.copy(machines = 1).canAdd)
        assertFalse(household.copy(manage = false).canAdd)
        assertEquals(household.candidates + household.groups, household.addable)
        assertEquals(household.candidates,
            household.copy(groups = household.groups.map { it.copy(people = it.people.take(2)) }).addable)
    }

    /** The warning names those who would get access and whose number nobody compared. */
    @Test
    fun whoWasNotCompared() {
        val (tom, luca) = household.candidates
        assertNull(SharingTexts.unverified(tom))
        assertTrue(SharingTexts.unverified(luca)!!.contains("von luca noch"))
        val g = household.groups[0]
        assertTrue(SharingTexts.unverified(g)!!.contains("von luca noch")) // mara holds the vault already
        assertTrue(SharingTexts.unverified(g.copy(holding = emptyList()))!!.contains("von mara, luca noch"))
        assertNull(SharingTexts.unverified(g.copy(people = g.people.take(2))))
        assertEquals(listOf("mara · nicht geprüft · hat schon Zugriff", "kim · geprüft · hat schon Zugriff",
            "luca · nur gesehen"), g.people.map { SharingTexts.groupMember(it, g) })
    }

    @Test
    fun theQuestionBeforeARemoval() {
        fun body(preview: RemovalPreview, vararg people: VaultMember) =
            SharingTexts.unshareQuestion(Confirm.Unshare("h", people[0], people.toList(), preview)).second
        val (mara, kim) = household.members
        assertFalse(body(RemovalPreview(emptyList(), false), mara).contains("\n"))
        assertTrue(body(RemovalPreview(emptyList(), false), mara, kim).endsWith("kim kann diesen Tresor verwalten."))
        assertTrue(body(RemovalPreview(emptyList(), true), mara).contains("ließ sich nicht prüfen"))
        val changes = listOf(WaitingChange(7, "mara"), WaitingChange(9, "mara"))
        assertTrue(body(RemovalPreview(changes, false), mara).endsWith("• Änderung 7 von mara\n• Änderung 9 von mara\n\n" +
            "Frag mara vorher, ob diese Änderungen wirklich von mara sind."))
        val (title, text) = SharingTexts.unshareQuestion(
            Confirm.Unshare("h", household.groups[0], household.members, RemovalPreview(emptyList(), false)))
        assertEquals("Gruppe Eltern den Zugriff entziehen?", title)
        assertTrue(text.startsWith("Den Zugriff verlieren: mara, kim."))
    }

    @Test
    fun whatWasReadable() {
        assertTrue(SharingTexts.removedBody(Removed("mara", emptyList())).contains("kein Eintrag"))
        val login = ExposedItem("Router", "login")
        assertTrue(SharingTexts.removedBody(Removed("mara", listOf(login))).startsWith("1 Eintrag war"))
        assertTrue(SharingTexts.removedBody(Removed("mara", listOf(login, login))).startsWith("2 Einträge waren"))
        assertNull(SharingTexts.exposedKey(login))
        val key = ExposedItem("Server", "ssh-key", "ssh-ed25519", "SHA256:abc", "ssh-ed25519 AAAA server")
        assertTrue(SharingTexts.exposedKey(key)!!.startsWith("SSH-Schlüssel (ssh-ed25519, SHA256:abc)"))
        assertTrue(SharingTexts.exposedKey(ExposedItem("Server", "ssh-key"))!!.contains("nicht lesen ließ"))
    }

    /** One line per reader and minute, equal things once, at most five named. */
    @Test
    fun accessRecords() {
        fun read(at: String, kind: String, title: String = "", who: String = "mara", machine: Boolean = false) =
            VaultRead("2026-11-23T$at:00Z", who, machine, kind, title)
        val lines = SharingTexts.readLines(listOf(
            read("10:01", "item", "Router"), read("10:01", "item", "Router"), read("10:01", "attachment-chunk"),
            read("10:00", "vault-envelope"),
            read("10:00", "machine-envelope", who = "ab12", machine = true), read("10:00", "new", who = "ab12", machine = true),
        ) + (1..6).map { read("09:00", "item", "E$it") } + (1..7).map { read("08:00", "item", "E$it") }, ZoneOffset.UTC)
        assertEquals(listOf(
            "23.11.2026 10:01 mara: Router, Teil einer Datei",
            "23.11.2026 10:00 mara: Schlüssel des Tresors",
            "23.11.2026 10:00 Maschine ab12: Schlüssel des Tresors, etwas, das diese Version nicht kennt",
            "23.11.2026 09:00 mara: E1, E2, E3, E4, E5 und 1 weiterer",
            "23.11.2026 08:00 mara: E1, E2, E3, E4, E5 und 2 weitere",
        ), lines)
    }

    @Test
    fun contactsAndNumbers() {
        assertEquals("Prüfen", SharingTexts.contactAction(mara))
        assertEquals("Nummer zeigen", SharingTexts.contactAction(tom))
        val rows = SharingTexts.numberRows(mara.safetyNumber).lines()
        assertEquals(4, rows.size)
        assertEquals("12345  67890  11111", rows[0])
        assertEquals("1 2 3, 4 5", SharingTexts.spokenNumber("123 45"))
        assertEquals(1, SharingTexts.check(ContactCheck("current"), "mara").size)
        assertTrue(SharingTexts.check(ContactCheck("key-changed", "1"), "mara")[0].contains("anderen Schlüssel"))
        assertTrue(SharingTexts.check(ContactCheck("uncomparable", "1"), "mara")[0].contains("nicht vergleichen"))
        val fork = ContactCheck("forked", fork = ContactFork(4))
        assertTrue(SharingTexts.check(fork, "mara")[0].contains("ab Eintrag 4"))
        assertTrue(SharingTexts.check(fork, "mara")[1].contains("keine gültige Auflösung"))
        assertTrue(SharingTexts.check(fork.copy(fork = ContactFork(4, LogPosition(6, "0123456789abcdef99"))), "mara")[1]
            .contains("(Eintrag 6, 0123456789abcdef)"))
    }
}
