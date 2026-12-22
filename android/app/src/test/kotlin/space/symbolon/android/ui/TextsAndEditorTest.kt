package space.symbolon.android.ui

import java.time.ZoneOffset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import space.symbolon.android.core.AccountChange
import space.symbolon.android.core.Alert
import space.symbolon.android.core.DiffEntry
import space.symbolon.android.core.FieldView
import space.symbolon.android.core.Finding
import space.symbolon.android.core.ItemDetail
import space.symbolon.android.core.Transparency

class TextsAndEditorTest {
    private fun alert(kind: String, name: String = "", detail: String = "", until: String = "",
        changes: List<AccountChange> = emptyList()) =
        Alert("id", kind, "info", name, "Team", detail, changes, "", until, "")

    @Test
    fun alertTexts() {
        val kinds = listOf("transparency-alarm", "transparency-conflicts", "witness-stale", "own-unwitnessed",
            "account-change", "device-unseen", "breakglass-request", "access-request", "access-check-failed",
            "breakglass-released", "grant-expired", "rotation-pending", "key-conflict")
        for (k in kinds) {
            assertFalse(k, Texts.alertTitle(alert(k)).startsWith("Meldung"))
            assertTrue(k, Texts.alertBody(alert(k)) { "E" }.isNotEmpty())
        }
        assertEquals("Meldung „new-kind“", Texts.alertTitle(alert("new-kind")))
        assertTrue(Texts.alertBody(alert("new-kind")) { "E" }.isEmpty())
        val alarm = Texts.alertBody(alert("transparency-alarm", name = "bob", detail = "split")) { "E" }
        assertEquals(3, alarm.size)
        assertEquals("Betrifft das Konto bob.", alarm[1])
        assertEquals(2, Texts.alertBody(alert("transparency-alarm", detail = "rollback")) { "E" }.size)
        assertTrue(Texts.alertBody(alert("transparency-conflicts", detail = "1")) { "E" }[0].contains("1 Mal"))
        assertTrue(Texts.alertBody(alert("transparency-conflicts", detail = "3")) { "E" }[0].contains("3 Mal"))
        assertTrue(Texts.alertBody(alert("breakglass-request", detail = "Urlaub")) { "E" }[0].contains("beendet"))
        assertTrue(Texts.alertBody(alert("breakglass-request", until = "2026-11-23T10:00:00Z")) { "E" }[0]
            .contains("frühestens"))
        assertTrue(Texts.alertBody(alert("access-check-failed", detail = "unavailable")) { "<$it>" }[0]
            .contains("<unavailable>"))
    }

    @Test
    fun accountChangesAreCounted() {
        val changes = List(8) { AccountChange("add-authority", "recovery", "") } +
            AccountChange("add-authority", "device", "Pixel") + AccountChange("remove-authority", "device", "Alt") +
            AccountChange("rotate", "", "") + AccountChange("add-authority", "passkey", "Key") +
            AccountChange("add-authority", "emergency", "") + AccountChange("add-authority", "x", "Y") +
            AccountChange("add-credential", "", "") + AccountChange("set-min-version", "", "") +
            AccountChange("resolve-fork", "", "") + AccountChange("future", "", "")
        assertEquals(
            listOf("8× Wiederherstellungscode hinzugefügt", "Gerät „Pixel“ hinzugefügt", "„Alt“ entfernt",
                "Kontoschlüssel erneuert", "Passkey „Key“ hinzugefügt", "Notfallzugang eingerichtet",
                "„Y“ hinzugefügt", "Anmeldedaten hinzugefügt", "Mindestversion festgelegt",
                "Abspaltung des Konto-Logs aufgelöst", "Eintrag „future“"),
            Texts.changeLines(changes),
        )
    }

    @Test
    fun evidence() {
        val t = Transparency(true, 42, 40, 1, emptyList(), 0, "split", "bob", 42, 50, 1, 2, false, "contradicted", "")
        assertEquals(
            listOf("Alarm „split“ bei Baumgröße 42 (andere Größe 50).", Texts.alarmKind("split"),
                "Betrifft das Konto bob.", "2 Konflikte, davon 1 nicht bestätigt",
                "Das Transparenzprotokoll widerspricht dem Log dieses Kontos."),
            Texts.evidence(t),
        )
        val one = t.copy(alarm = "", allConflicts = 1, own = "exact")
        assertEquals(listOf("1 Konflikt, davon 1 nicht bestätigt", Texts.own("exact")), Texts.evidence(one))
        assertEquals(listOf(Texts.own("unknown")), Texts.evidence(t.copy(alarm = "", allConflicts = 0, own = "x")))
        for (k in listOf("rollback", "split", "conflict", "unlogged", "mismatch")) {
            assertFalse(Texts.alarmKind(k).startsWith("Unbekannt"))
        }
        assertTrue(Texts.alarmKind("other").startsWith("Unbekannt"))
        assertTrue(Texts.own("unwitnessed").contains("Zeugen"))
    }

    @Test
    fun smallTexts() {
        assertEquals("23.11.2026 10:00", Texts.time("2026-11-23T10:00:00Z", ZoneOffset.UTC))
        assertEquals("", Texts.time(""))
        assertEquals("gestern", Texts.time("gestern"))
        assertEquals(listOf("Alarm", "Warnung", "Hinweis"), listOf("alarm", "warning", "info").map(Texts::severity))
        assertEquals("Passwort geändert",
            Texts.diffName(DiffEntry("0", "field", "password", "", "changed", true, "", "")))
        assertEquals("PIN Bank hinzugefügt",
            Texts.diffName(DiffEntry("0", "field", "text", "PIN Bank", "added", false, "", "1")))
        assertEquals("Webseite entfernt", Texts.diffName(DiffEntry("0", "url", "", "", "removed", false, "x", "")))
        for (p in listOf("type", "title", "url", "field", "notes", "totp", "passkey", "tag", "attachment", "trashed")) {
            assertTrue(p, Texts.diffPath(p) != p)
        }
        for (c in listOf("created", "changed", "trashed", "restored")) assertTrue(Texts.versionChange(c).isNotEmpty())
        for (t in Schemas.types.keys + "file") assertTrue(t, Texts.type(t) != t)
        for (s in Schemas.types.values) for (k in s.kinds + s.defaults) assertTrue(k, Texts.kind(k) != k)
        for (c in listOf("exposed", "reused", "weak", "old", "totp-available", "passkey-available")) {
            assertTrue(c, Texts.finding(Finding("i", "T", c, 1)) != c)
        }
        assertTrue(Texts.finding(Finding("i", "T", "reused", 3)).contains("3 Einträgen"))
        assertTrue(Texts.finding(Finding("i", "T", "old", 400)).contains("400 Tagen"))
    }

    @Test
    fun editorDraft() {
        var e = EditorState.create("v")
        assertEquals(listOf("username", "password"), e.fields.map { it.kind })
        assertTrue(e.fields[1].concealed)
        assertEquals(EditorState.Result.Problem("Bitte einen Titel eingeben."), e.draft())
        e = e.copy(title = " Bank ", urls = " https://a.example.org \n\nhttps://b.example.org", tags = "x, ,y")
            .setField(e.fields[0].key, "alice").setField(e.fields[1].key, "pw")
            .addField("text").let { it.setLabel(it.fields.last().key, "Kunde") }
        e = e.setField(e.fields.last().key, "4711")
        val d = (e.draft() as EditorState.Result.Ok).draft
        assertEquals("Bank", d.title)
        assertEquals(listOf("https://a.example.org", "https://b.example.org"), d.urls)
        assertEquals(listOf("x", "y"), d.tags)
        assertEquals(listOf("alice", "pw", "4711"), d.fields.map { it.value })
        assertEquals("Kunde", d.fields[2].label)
        assertTrue(d.fields.all { it.id == null })
        assertNull(d.totpSecret)
        assertFalse(d.toString().contains("pw"))
        assertFalse(e.toString().contains("alice"))
        // A TOTP secret is passed trimmed; removing fields works by key.
        val t = e.copy(totp = " JBSWY3DP ").removeField(e.fields.last().key)
        val td = (t.draft() as EditorState.Result.Ok).draft
        assertEquals("JBSWY3DP", td.totpSecret)
        assertEquals(2, td.fields.size)

        // Another type replaces the fields; a note has no URLs or TOTP; totp requires a secret.
        val note = e.withType("note").copy(totp = "JBSWY3DP")
        assertTrue(note.fields.isEmpty())
        val nd = (note.draft() as EditorState.Result.Ok).draft
        assertTrue(nd.urls.isEmpty())
        assertNull(nd.totpSecret)
        assertEquals(EditorState.Result.Problem("Bitte den Einmalcode-Schlüssel eingeben."),
            e.withType("totp").draft())
        assertEquals(e, e.withType("nope"))
        assertEquals(e.withType("card").fields.map { it.kind }, Schemas.types.getValue("card").defaults)
    }

    @Test
    fun editorOfAnExistingItem() {
        val item = ItemDetail("v:1", "Mail", "login", listOf("https://mail.example.org"),
            listOf(FieldView("0.0", "username", "", false, "alice"), FieldView("0.1", "password", "", true, "")),
            "n", listOf("a", "b"), hasTotp = true, passkeyRpId = "", vaultId = "v")
        val e = EditorState.edit(item)
        assertEquals("a, b", e.tags)
        assertTrue(e.totpStored)
        // The type of an existing item does not change.
        assertEquals(e, e.withType("note"))
        var d = (e.draft() as EditorState.Result.Ok).draft
        assertEquals("0.1", d.fields[1].id)
        assertNull(d.fields[1].value)
        assertEquals("alice", d.fields[0].value)
        assertNull(d.fields[0].id)
        assertNull(d.totpSecret)
        // A typed value replaces the stored one; removing the TOTP sends "".
        d = (e.setField(1, "new").copy(removeTotp = true).draft() as EditorState.Result.Ok).draft
        assertEquals("new", d.fields[1].value)
        assertNull(d.fields[1].id)
        assertEquals("", d.totpSecret)
        // An unknown type keeps its fields as text fields but is never offered for editing.
        assertEquals(ItemSchema.Totp.NONE, e.copy(type = "file").schema.totp)
        assertTrue(Schemas.multiline("address"))
        assertFalse(Schemas.multiline("text"))
    }
}
