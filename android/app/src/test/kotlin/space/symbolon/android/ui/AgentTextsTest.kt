package space.symbolon.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import space.symbolon.android.core.AgentHint
import space.symbolon.android.core.AgentRule
import space.symbolon.android.ui.FakeBackend.Companion.agentInfo
import space.symbolon.android.ui.FakeBackend.Companion.proxyRequest
import space.symbolon.android.ui.FakeBackend.Companion.agentRefusal
import space.symbolon.android.ui.FakeBackend.Companion.sshRequest
import space.symbolon.android.ui.FakeBackend.Companion.totpRequest

/** The texts of the approval screen (spec/23 AG-10), worded like the desktop dialog (ui/src/i18n/de-agents.ts). */
class AgentTextsTest {
    @Test
    fun tokenThroughTheProxy() {
        val r = proxyRequest
        assertEquals("Forgejo token", Texts.agentSecret(r))
        assertEquals("wird vom Symbolon-Proxy eingesetzt; der Agent sieht den Wert nicht", Texts.agentMode(r))
        assertFalse(Texts.agentPlain(r))
        assertEquals(listOf("GET, HEAD /api/v1/repos/*/issues/**", "POST /api/v1/repos/me/x/issues/*/comments"),
            Texts.agentAllowed(r))
        assertNull(Texts.agentAllowedNote(r))
        assertEquals("5 min", Texts.agentWindow(r))
        assertEquals("90 min", Texts.agentWindow(r.copy(windowSeconds = 5400)))
        assertEquals("12 h", Texts.agentWindow(r.copy(windowSeconds = 43200)))
        assertEquals("„Release-Tag v1.4.0 pushen“", Texts.agentPurpose(r.purpose))
        assertEquals("Fingerabdruck B4NK-7Q2M-XW3C-9TJD-5ZPF-6HRA-8EGV", Texts.agentFingerprint(r.agentFingerprint))
        assertEquals("Forgejo token (Feld token)", Texts.agentSecret(r.copy(field = "token")))
        assertEquals("alle Anfragen an jedes genannte Ziel", Texts.agentAllowed(r.copy(allow = emptyList())).single())
    }

    @Test
    fun plainModeMarksRulesAsAdvisory() {
        val r = proxyRequest.copy(mode = "plain", purpose = "", windowSeconds = 20)
        assertTrue(Texts.agentPlain(r))
        assertEquals("Klartext an den Agenten: er kann den Wert auch anderswo verwenden", Texts.agentMode(r))
        assertTrue(Texts.agentAllowedNote(r)!!.startsWith("nur ein Hinweis"))
        assertNull(Texts.agentAllowedNote(r.copy(allow = emptyList())))
        assertEquals("keine", Texts.agentPurpose(r.purpose))
        assertEquals("1 min", Texts.agentWindow(r))
    }

    @Test
    fun brokerToken() {
        val r = proxyRequest.copy(secret = "forgejo-ci", broker = "b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5")
        assertEquals("kurzlebiges Token der Rolle forgejo-ci von Broker b0c1d2e3", Texts.agentSecret(r))
    }

    @Test
    fun totpCodeKeepsTheKeyOnTheDevice() {
        val r = totpRequest
        assertEquals("Einmalcode (TOTP) aus PyPI – der TOTP-Schlüssel bleibt auf dem Gerät", Texts.agentSecret(r))
        assertTrue(Texts.agentPlain(r))
        assertTrue(Texts.agentMode(r).startsWith("Klartext an den Agenten: er kann den Code"))
        assertEquals(listOf("den Code für das Ziel (nur ein Hinweis)"), Texts.agentAllowed(r))
        assertNull(Texts.agentAllowedNote(r))
        assertEquals("bis zum Ende der Code-Periode, höchstens 2 min", Texts.agentWindow(r))
    }

    @Test
    fun sshCertificateNamesRoleHostBrokerAndKey() {
        val r = sshRequest
        assertEquals("SSH-Zertifikat über Broker-Rolle deploy-ssh für Host web-01.example.org (Broker b0c1d2e3)",
            Texts.agentSecret(r))
        assertFalse(Texts.agentPlain(r))
        assertTrue(Texts.agentMode(r).startsWith("Schlüssel bleibt im SSH-Agenten"))
        assertEquals(listOf("SSH-Anmeldungen als Principals der Broker-Rolle"), Texts.agentAllowed(r))
        assertEquals("nur an Hosts mit den Host-Schlüsseln der Rolle", Texts.agentAllowedNote(r))
        val plain = r.copy(mode = "plain")
        assertTrue(Texts.agentPlain(plain))
        assertTrue(Texts.agentMode(plain).startsWith("Schlüssel und Zertifikat an den Agenten"))
        assertTrue(Texts.agentAllowedNote(plain)!!.startsWith("nur ein Hinweis"))
    }

    @Test
    fun confirmationCodeAndNotification() {
        assertTrue(Texts.AGENT_CONFIRM_NOTE.startsWith("Vergleiche ihn mit der Ausgabe des Agenten"))
        val hint = AgentHint("claude-ci", "forgejo", "api.example.org", "Tag pushen", "SDDS-PB63")
        assertEquals("claude-ci möchte „forgejo“", Texts.agentNotificationTitle(hint))
        assertEquals("Code SDDS-PB63 · für api.example.org. Begründung des Agenten (ungeprüft): „Tag pushen“. " +
            "Zum Entscheiden entsperren.", Texts.agentNotificationText(hint))
        assertEquals("Code SDDS-PB63 · für api.example.org. Zum Entscheiden entsperren.",
            Texts.agentNotificationText(hint.copy(purpose = "")))
        // Where the lock screen hides sensitive content: a fixed text without agent, secret, host or code.
        assertEquals("Ein Agent fragt nach einem Geheimnis. Entsperren, um zu entscheiden.", Texts.AGENT_NOTIFICATION)
        for (r in listOf(proxyRequest, totpRequest, sshRequest)) {
            for (secret in listOf(r.agent, r.secret, r.destination, r.confirm)) {
                assertFalse(Texts.AGENT_NOTIFICATION.contains(secret))
            }
        }
        assertNull(Texts.agentMore(0))
        assertEquals("Danach wartet noch 1 weitere Anfrage.", Texts.agentMore(1))
        assertEquals("Danach warten noch 3 weitere Anfragen.", Texts.agentMore(3))
    }

    @Test
    fun listOfAgents() {
        val a = agentInfo
        assertEquals("2 Zugriffe · ohne Ablauf", AgentTexts.row(a))
        assertEquals("1 Zugriff · bis bald", AgentTexts.row(a.copy(secrets = a.secrets.take(1), expiresAt = "bald")))
        assertEquals("Abgelaufen am bald", AgentTexts.row(a.copy(state = "expired", expiresAt = "bald")))
        assertEquals("Widerrufen", AgentTexts.row(a.copy(state = "revoked")))
        assertEquals("nie", AgentTexts.expires(a))
        assertEquals("api.forgejo.example.org\nhöchstens 12 h", AgentTexts.access(a.secrets[0]))
        assertEquals("Eintrag für „db“ fehlt", AgentTexts.name(a.secrets[1].copy(secret = "")))
        assertEquals("Datenbank (Einmalcode)", AgentTexts.name(a.secrets[1].copy(totp = true)))
        assertEquals("Datenbank (Feld PIN)", AgentTexts.name(a.secrets[1].copy(field = "PIN")))
        val (title, body, action) = AgentTexts.revokeQuestion(a)
        assertEquals("„claude-ci“ widerrufen?", title)
        assertTrue(body.endsWith("Ändere sie dort, wo sie gelten: Datenbank"))
        assertEquals("Widerrufen", action)
        assertTrue(AgentTexts.revokeQuestion(a.copy(secrets = listOf(a.secrets[1].copy(secret = "")))).second.endsWith(": db"))
        assertFalse(AgentTexts.revokeQuestion(a.copy(secrets = a.secrets.take(1))).second.contains("kennt er weiter"))
        assertEquals("Eintrag entfernen", AgentTexts.revoke(a.copy(state = "revoked")))
        assertEquals("„claude-ci“ ist widerrufen.", AgentTexts.revoked(a))
        assertEquals("Eintrag von „claude-ci“ ist im Papierkorb.", AgentTexts.revoked(a.copy(state = "revoked")))
    }

    /** A question says what the agent gets and what it loses, and nothing that stays the same. */
    @Test
    fun changesOfAnAccess() {
        val (tok, db) = agentInfo.secrets
        assertEquals(emptyList<String>(), AgentTexts.changes(tok, tok))
        assertEquals(listOf("+ Neue Adresse: a.example.org", "− Adresse entfällt: api.forgejo.example.org",
            "− Kürzer: höchstens 15 min statt 12 h", "+ Der Agent bekommt den Wert selbst und kann ihn auch anderswo benutzen."),
            AgentTexts.changes(tok, tok.copy(destination = "a.example.org", windowSeconds = 900, plain = true)))
        val get = listOf(AgentRule(listOf("GET"), "/a"))
        assertEquals(listOf("+ Länger: höchstens 1 h statt 5 min", "− Erlaubt sind nur noch: GET /a"),
            AgentTexts.changes(db, db.copy(windowSeconds = 3_600, allow = get)))
        assertEquals(listOf("+ Jeder Aufruf ist erlaubt. Bisher nur: GET /a"), AgentTexts.changes(db.copy(allow = get), db))
        assertEquals(listOf("• Erlaubt sind jetzt: GET, POST /b. Bisher: GET /a"),
            AgentTexts.changes(db.copy(allow = get), db.copy(allow = listOf(AgentRule(listOf("GET", "POST"), "/b")))))
        assertEquals(listOf("• Fragt jetzt nach: Datenbank (Einmalcode)", "• Der Agent fragt danach unter „neu“ statt „db“."),
            AgentTexts.changes(db, db.copy(totp = true, handle = "neu")))
        assertTrue(AgentTexts.changes(db, db.copy(plain = false)).single().startsWith("− Der Agent bekommt den Wert nicht mehr selbst."))

        val (title, body, yes) = AgentTexts.question(AgentConfirm.Save(agentInfo, null, tok.copy(allow = get)))
        assertEquals("Zugriff erlauben?" to "Erlauben", title to yes)
        assertTrue(body, body.contains("+ Darf neu fragen nach: Forgejo token für api.forgejo.example.org, höchstens 12 h. " +
            "Den Wert sieht er nicht. Erlaubt sind nur: GET /a."))
        assertTrue(AgentTexts.question(AgentConfirm.Save(agentInfo, null, db)).second.contains("Den Wert bekommt er selbst."))
        assertTrue(AgentTexts.question(AgentConfirm.Remove(agentInfo, db)).second.contains("kennt er weiter"))
        assertFalse(AgentTexts.question(AgentConfirm.Remove(agentInfo, tok)).second.contains("kennt er weiter"))
        assertEquals("„claude-ci“ läuft dann in 30 Tagen ab. Bisher: nie.", AgentTexts.question(AgentConfirm.Expire(agentInfo, 30)).second)
        val gone = agentInfo.copy(state = "expired", expiresAt = "bald") // a later end gives everything back
        assertEquals("„claude-ci“ läuft dann in 30 Tagen ab. Bisher: am bald.\n\n+ Er ist dann wieder aktiv und darf wieder fragen nach: " +
            "Forgejo token; Datenbank.", AgentTexts.question(AgentConfirm.Expire(gone, 30)).second)
        assertFalse(AgentTexts.done(AgentConfirm.Save(gone, null, tok)).contains("darf jetzt"))
        assertEquals("„claude-ci“ läuft dann nie ab. Bisher: nie.", AgentTexts.question(AgentConfirm.Expire(agentInfo, 0)).second)
    }

    @Test
    fun refusedRequests() {
        assertEquals("Forgejo token", AgentTexts.wanted(agentRefusal))
        assertEquals("„x“", AgentTexts.wanted(agentRefusal.copy(handle = "x", secret = "")))
        val whys = listOf("host", "plain", "secret").map { AgentTexts.why(agentRefusal.copy(reason = it)) }
        assertEquals(3, whys.toSet().size)
        assertTrue(whys.all { it.endsWith("Es wurde nichts herausgegeben.") })
        assertEquals(3, (0..2).map(AgentTexts::requestsHint).toSet().size)
    }
}
