package space.symbolon.android.ui

import java.time.ZoneOffset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import space.symbolon.android.core.AccountChange
import space.symbolon.android.core.Alert
import space.symbolon.android.core.AttachmentInfo
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.BrokenChain
import space.symbolon.android.core.DiffEntry
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.FieldView
import space.symbolon.android.core.Finding
import space.symbolon.android.core.IdpOrg
import space.symbolon.android.core.ItemDetail
import space.symbolon.android.core.Place
import space.symbolon.android.core.PlacedLogin
import space.symbolon.android.core.ShareLinkInfo
import space.symbolon.android.core.SignInWay
import space.symbolon.android.core.SyncStatus
import space.symbolon.android.core.TotpInfo
import space.symbolon.android.core.Transparency
import space.symbolon.android.core.TransparencyAlarm
import space.symbolon.android.core.TransparencyConflict
import space.symbolon.android.core.goValues

class TextsAndEditorTest {
    private fun alert(kind: String, name: String = "", detail: String = "", until: String = "",
        changes: List<AccountChange> = emptyList()) =
        Alert("id", kind, "info", name, "Team", detail, changes, "", until, "")

    @Test
    fun alertTexts() {
        for (k in goValues("alertKinds")) {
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
        val urgent = Texts.alertBody(FakeBackend.urgent) { "E" }
        assertTrue(urgent[0], urgent[0].startsWith("Nur lesen, bis ") && urgent[0].endsWith(" Grund: „Server steht“"))
        assertTrue(urgent[1], urgent[1].contains("frühestens"))
        val vain = Texts.alertBody(FakeBackend.vain) { "E" }
        assertEquals("Lesen und schreiben. Ohne Angabe eines Grundes.", vain[0])
        assertTrue(vain[1], vain[1].contains("ida kommt so nicht hinein"))
        assertTrue(Texts.alertBody(alert("access-check-failed", detail = "unavailable")) { "<$it>" }[0]
            .contains("<unavailable>"))
    }

    @Test
    fun contradictingVault() {
        val a = alert("vault-contradiction", name = "Bob", detail = "some")
            .copy(own = "7 (0a1b2c3d)", named = "5 (99887766)", entries = listOf("Router", "VPN"))
        fun body(x: Alert) = Texts.alertBody(x) { "E" }
        assertEquals("Tresor „Team“ angehalten: Seine Änderungen widersprechen seinem Protokoll", Texts.alertTitle(a))
        assertTrue(body(a)[1].endsWith("„Router“, „VPN“."))
        assertTrue(body(a)[2].contains("nennt als letzte Änderung: 5 (99887766). Dieses Gerät hat bisher angenommen: 7 (0a1b2c3d)."))
        assertTrue(body(a)[3].contains("verwirft nichts von selbst"))
        assertTrue(body(a)[4].contains("geben nichts aus diesem Tresor heraus"))
        assertTrue(body(a.copy(detail = "none"))[1].startsWith("Kein Eintrag"))
        assertTrue(body(a.copy(detail = "unknown"))[1].contains("nicht bekannt"))
        assertEquals(3, body(a.copy(detail = "short", own = "")).size)
        assertTrue(body(a.copy(detail = "short", own = ""))[1].endsWith("angenommen: keine."))
        assertTrue(Texts.alertTitle(alert("contested")).contains("„Team“"))
        assertTrue(body(alert("contested", name = "Bob, 1a2b3c4d"))[0].contains("Bob, 1a2b3c4d."))
    }

    @Test
    fun brokenChain() {
        val a = alert("broken-chain", detail = "malformed")
        assertTrue(Texts.alertTitle(a).contains("nicht benutzbar"))
        assertEquals(2, Texts.alertBody(a) { "E" }.size)
        assertTrue(Texts.alertBody(a) { "E" }[0].contains("keine gültige Änderung"))
        assertTrue(Texts.alertBody(a.copy(decision = "complete")) { "E" }[2].contains("alten Schlüssel"))
        val q = BrokenChain("1", "Ops", 12u, "bb0c", "invalid")
        val body = Texts.brokenBody(q).joinToString(" ")
        for (part in listOf("Unterschrift", "Nummer 12: bb0c", "endgültig", "nie wieder", "nur dir", "neuer Tresor")) {
            assertTrue(part, body.contains(part))
        }
    }

    @Test
    fun lostVault() {
        val item = ItemDetail("i", "T", "note")
        assertFalse(Texts.editorLost(EditorState.edit(item)).contains("Anhänge"))
        assertFalse(Texts.editorLost(EditorState.create("v")).contains("Anhänge"))
        val files = listOf(AttachmentInfo("a", "x.pdf", "application/pdf", 1))
        assertTrue(Texts.editorLost(EditorState.edit(item.copy(attachments = files))).contains("nicht kopiert"))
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
        val t = Transparency(true, 42, 40, 1, emptyList(), TransparencyAlarm("split", "bob", 42, 50),
            listOf(TransparencyConflict(false), TransparencyConflict(true)), false, "contradicted")
        assertEquals(
            listOf("Alarm „split“ bei Baumgröße 42 (andere Größe 50).", Texts.alarmKind("split"),
                "Betrifft das Konto bob.", "2 Konflikte, davon 1 nicht bestätigt",
                "Das Transparenzprotokoll widerspricht dem Log dieses Kontos."),
            Texts.evidence(t),
        )
        val one = t.copy(alarm = null, conflicts = t.conflicts.take(1), own = "exact")
        assertEquals(listOf("1 Konflikt, davon 1 nicht bestätigt", Texts.own("exact")), Texts.evidence(one))
        assertEquals(listOf(Texts.own("unknown")), Texts.evidence(t.copy(alarm = null, conflicts = emptyList(), own = "x")))
        for (k in listOf("rollback", "split", "conflict", "unlogged", "mismatch")) {
            assertFalse(Texts.alarmKind(k).startsWith("Unbekannt"))
        }
        assertTrue(Texts.alarmKind("other").startsWith("Unbekannt"))
        assertTrue(Texts.own("unwitnessed").contains("Zeugen"))
    }

    @Test
    fun smallTexts() {
        assertEquals("23.11.2026 10:00", Texts.time("2026-11-23T10:00:00Z", ZoneOffset.UTC))
        assertEquals("23.11.2026 10:00", Texts.time("2026-11-23T11:00:00+01:00", ZoneOffset.UTC))
        assertEquals("", Texts.time(""))
        assertEquals("gestern", Texts.time("gestern"))
        assertEquals(listOf("Alarm", "Warnung", "Hinweis"), listOf("alarm", "warning", "info").map(Texts::severity))
        assertEquals("Passwort geändert",
            Texts.diffName(DiffEntry("0", "field", "password", "", "changed", true, "", "")))
        assertEquals("PIN Bank hinzugefügt",
            Texts.diffName(DiffEntry("0", "field", "text", "PIN Bank", "added", false, "", "1")))
        assertEquals("Webseite entfernt", Texts.diffName(DiffEntry("0", "url", "", "", "removed", false, "x", "")))
        assertEquals("Push-App hinzugefügt", Texts.diffName(DiffEntry("0", "signin", "push", "", "added", false, "", "Handy")))
        for (p in listOf("type", "title", "url", "field", "notes", "totp", "passkey", "signin", "tag", "attachment", "trashed")) {
            assertTrue(p, Texts.diffPath(p) != p)
        }
        for (c in listOf("created", "changed", "trashed", "restored")) assertTrue(Texts.versionChange(c).isNotEmpty())
        for (t in Schemas.types.keys + "file") assertTrue(t, Texts.type(t) != t)
        val kinds = goValues("fieldKinds")
        for (k in kinds) assertTrue(k, Texts.kind(k) != k)
        for (s in Schemas.types.values) assertTrue(kinds.containsAll(s.kinds + s.defaults))
        assertEquals(goValues("signInKinds").toSet(), Texts.SIGN_IN.map { it.first }.toSet())
        assertEquals("neu", Texts.signIn("neu"))
        for (c in listOf("exposed", "reused", "weak", "old", "totp-available", "passkey-available", "one-way", "weak-way")) {
            assertTrue(c, Texts.finding(Finding("i", "T", c, 1)) != c)
        }
        assertTrue(Texts.finding(Finding("i", "T", "reused", 3)).contains("3 Einträgen"))
        assertTrue(Texts.finding(Finding("i", "T", "old", 400)).contains("400 Tagen"))
    }

    @Test
    fun places() {
        val only = PlacedLogin("a", "A", listOf("passkey", "security-key"), true)
        assertEquals("Passkey, ohne Passwort · Security Key, zweiter Faktor · einziger Weg", Texts.placed(only))
        assertEquals("Push-App", Texts.placed(PlacedLogin("b", "B", listOf("push"), false)))
        assertEquals("1 Konto, bei 1 der einzige Weg", Texts.place(Place("YubiKey A", listOf(only))))
        assertEquals("2 Konten", Texts.place(Place("Handy", listOf(only.copy(only = false), only.copy(only = false)))))
    }

    /** The sync state as on the desktop: skipped vaults and an open rotation are named, a problem has a text. */
    @Test
    fun syncLines() {
        val ok = SyncStatus("ok", "2026-11-23T10:00:00Z", "", "confirmed", emptyList(), false)
        fun lines(s: SyncStatus) = Texts.syncLines(s, ZoneOffset.UTC)
        assertEquals(listOf("Synchronisiert: 23.11.2026 10:00"), lines(ok))
        assertEquals(listOf("Noch nicht synchronisiert"), lines(ok.copy(lastSync = "")))
        assertEquals(listOf("Synchronisiert: 23.11.2026 10:00", "1 Tresor konnte nicht synchronisiert werden"),
            lines(ok.copy(failedVaults = listOf("a"))))
        assertEquals(
            listOf("Server nicht erreichbar", "Lokale Kopie: nur Lesen, bis der Server wieder erreichbar ist",
                "Unbestätigtes Gerät: nur Lesen", "3 Tresore konnten nicht synchronisiert werden",
                "Eine offene Rotation braucht ein Gerät, das schreiben darf (symbolon status)."),
            lines(ok.copy(state = "offline", localCopy = true, device = "unconfirmed", failedVaults = listOf("a", "b", "c"),
                maintenancePending = true)),
        )
        assertEquals(listOf("Synchronisieren fehlgeschlagen: Der Server hält Daten zurück."),
            lines(ok.copy(state = "error", problem = "withheld")))
        assertEquals(listOf("Synchronisieren fehlgeschlagen: Etwas ist schiefgegangen (Code „new-code“)."),
            lines(ok.copy(state = "error", problem = "new-code")))
    }

    @Test
    fun totpCodesInHalves() {
        assertEquals("123 456", Texts.totp("123456"))
        assertEquals("1234 5678", Texts.totp("12345678"))
        assertEquals("ABCDE", Texts.totp("ABCDE"))
    }

    @Test
    fun timesOfLinksAndLogins() {
        val l = ShareLinkInfo("l", "active", "2026-11-20T10:00:00Z", "2026-11-27T10:00:00Z", 2, 1, "")
        assertEquals("aktiv · 1 von 2 Aufrufen · gültig bis 27.11.2026 10:00", Texts.link(l, ZoneOffset.UTC))
        assertEquals("aktiv · 1 von 2 Aufrufen · gültig bis 27.11.2026 10:00 · zuletzt 21.11.2026 08:30",
            Texts.link(l.copy(lastViewAt = "2026-11-21T08:30:00Z"), ZoneOffset.UTC))
        assertEquals("Mit E-Mail-Bestätigung · 1 Code verschickt, 0 falsch", Texts.linkMail(1, 0))
        assertEquals("Mit E-Mail-Bestätigung · 2 Codes verschickt, 5 falsch", Texts.linkMail(2, 5))
        val o = IdpOrg("o", "Team", "https://idp.example.org", "2026-11-23T22:00:00Z", true)
        assertEquals("Angemeldet bis 23.11.2026 22:00", Texts.idpLogin(o, ZoneOffset.UTC))
        assertEquals("Anmeldung abgelaufen (23.11.2026 22:00)", Texts.idpLogin(o.copy(valid = false), ZoneOffset.UTC))
        assertEquals("Nicht angemeldet", Texts.idpLogin(o.copy(valid = false, validUntil = "")))
    }

    /** A code this app does not know has a general text that names it; nothing but a code is ever named. */
    @Test
    fun unknownCodes() {
        fun text(message: String?) =
            AppViewModel.messageOf(BackendException(ErrorCode.of(message), ErrorCode.raw(message)))
        assertEquals("Symbolon ist gesperrt.", text("go.Universe\$proxyerror: locked"))
        assertEquals("Etwas ist schiefgegangen (Code „setup-refused“).", text("setup-refused"))
        assertEquals("Etwas ist schiefgegangen (Code „setup-refused“).", text("go.Universe\$proxyerror: setup-refused"))
        for (m in listOf(null, "", "unknown", "open /data/x: No such file", "Mail von Alice", "a".repeat(41), "x: ")) {
            assertEquals(m, "Etwas ist schiefgegangen.", text(m))
        }
        assertEquals("Etwas ist schiefgegangen.", AppViewModel.messageOf(""))
        assertEquals("Etwas ist schiefgegangen.", AppViewModel.messageOf(BackendException(ErrorCode.UNKNOWN)))
        assertEquals(AppViewModel.messageOf(ErrorCode.QUOTA), AppViewModel.messageOf("quota"))
    }

    /** What the user did not touch is written back as it is stored; a tag with a comma stays one tag. */
    @Test
    fun savingKeepsWhatWasNotEdited() {
        val item = ItemDetail("v:1", " Mail ", "note", listOf(" https://a.example.org"), emptyList(), "  n",
            listOf("Müller, GmbH", "b", " c "), vaultId = "v")
        val e = EditorState.edit(item)
        fun draft(s: EditorState) = (s.draft() as EditorState.Result.Ok).draft
        val same = draft(e)
        assertEquals(item.title, same.title)
        assertEquals(item.urls, same.urls) // a note offers no URLs, but keeps those it has
        assertEquals(item.notes, same.notes)
        assertEquals(item.tags, same.tags)
        assertEquals(item.tags, draft(e.copy(title = "Post")).tags)
        assertEquals(listOf("Müller, GmbH", "b", "c", "neu"), draft(e.copy(tags = e.tags + ", neu")).tags)
        assertEquals(listOf("neu", "Müller, GmbH"), draft(e.copy(tags = "neu,Müller,GmbH")).tags)
        assertEquals(listOf("Müller", "b"), draft(e.copy(tags = "Müller, b")).tags)
        assertEquals(listOf("GmbH", "Müller"), draft(e.copy(tags = "GmbH, Müller")).tags)
        assertFalse(e.toString().contains("Müller"))

        // The longest stored tag wins, and each one stands for itself once.
        val stored = listOf("a, b", "a, b, c", "a")
        assertEquals(listOf("a, b, c", "a, b", "a", "x"), EditorState.parseTags("a, b, c, a, b, a, x", stored))
        assertEquals(listOf("a, b", "a", "b"), EditorState.parseTags("a,b,a,b", listOf("a, b")))
        assertEquals(listOf("x", "y"), EditorState.parseTags(" x ,, y,", emptyList()))
        assertEquals(emptyList<String>(), EditorState.parseTags("", stored))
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
            "n", listOf("a", "b"), totp = TotpInfo(), vaultId = "v", versions = 3)
        val e = EditorState.edit(item)
        assertEquals("a, b", e.tags)
        assertTrue(e.totpStored)
        // The type of an existing item does not change.
        assertEquals(e, e.withType("note"))
        var d = (e.draft() as EditorState.Result.Ok).draft
        assertEquals(3L, d.versions)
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
        // The ways to sign in go back as they are, and only a login has any.
        val phone = SignInWay("phone", "Handy")
        val ways = EditorState.edit(item.copy(signIn = listOf(phone)))
        fun signIn(s: EditorState) = (s.draft() as EditorState.Result.Ok).draft.signIn
        assertEquals(listOf(phone), signIn(ways))
        val key = SignInWay("passkey", "YubiKey A")
        assertEquals(listOf(phone, key), signIn(ways.addWay().setWay(1, key)))
        assertEquals(listOf(SignInWay("security-key", "")), signIn(ways.addWay().removeWay(0)))
        assertEquals(emptyList<SignInWay>(), signIn(ways.copy(type = "note")))
        val tagged = ways.copy(tags = "Arbeit, ")
        assertEquals(listOf("Server"), tagged.unusedTags(listOf("Arbeit", "a, b", "Server")))
        assertEquals("Arbeit, Server", tagged.addTag("Server").tags)
        assertEquals("Server", ways.copy(tags = "").addTag("Server").tags)
        // An unknown type keeps its fields as text fields but is never offered for editing.
        assertEquals(ItemSchema.Totp.NONE, e.copy(type = "file").schema.totp)
        assertTrue(Schemas.multiline("address"))
        assertFalse(Schemas.multiline("text"))
    }

    @Test
    fun everyOpaqueDiffPathHasAName() {
        for (p in Texts.OPAQUE_PATHS) assertNotEquals(p, Texts.diffPath(p))
        assertEquals("Regeln für den SSH-Agenten", Texts.diffPath("ssh"))
        assertEquals("Rechte des Agenten", Texts.diffPath("agent"))
    }
}
