package space.symbolon.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import space.symbolon.android.core.AgentHint
import space.symbolon.android.ui.FakeBackend.Companion.agentInfo
import space.symbolon.android.ui.FakeBackend.Companion.proxyRequest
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
        assertEquals("„Release-Tag v1.4.0 pushen“", Texts.agentPurpose(r))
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
        assertEquals("keine", Texts.agentPurpose(r))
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
        val hint = AgentHint("claude-ci", "forgejo", "api.example.org", "Tag pushen")
        assertEquals("claude-ci möchte „forgejo“", Texts.agentNotificationTitle(hint))
        assertEquals("Für api.example.org. Begründung des Agenten (ungeprüft): „Tag pushen“. Zum Entscheiden entsperren.",
            Texts.agentNotificationText(hint))
        assertEquals("Für api.example.org. Zum Entscheiden entsperren.",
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
        assertEquals("Aktiv", Texts.agentState(a))
        assertEquals("Abgelaufen", Texts.agentState(a.copy(state = "expired")))
        assertEquals("Widerrufen", Texts.agentState(a.copy(state = "revoked")))
        assertEquals("Tresor Privat", Texts.agentPlace(a))
        assertEquals("Tresor Privat · gültig bis bald", Texts.agentPlace(a.copy(expiresAt = "bald")))
        assertEquals("Forgejo token → api.forgejo.example.org, höchstens 12 h je Freigabe", Texts.agentMayAsk(a.secrets[0]))
        assertEquals("Eintrag für „db“ fehlt → db.example.org, höchstens 5 min je Freigabe",
            Texts.agentMayAsk(a.secrets[1].copy(secret = "")))
        val (title, body, action) = Texts.revokeAgentQuestion(a)
        assertEquals("„claude-ci“ widerrufen?", title)
        assertTrue(body.endsWith("Ändere sie dort, wo sie gelten: Datenbank"))
        assertEquals("Widerrufen", action)
        assertTrue(Texts.revokeAgentQuestion(a.copy(secrets = listOf(a.secrets[1].copy(secret = "")))).second.endsWith(": db"))
        assertFalse(Texts.revokeAgentQuestion(a.copy(secrets = a.secrets.take(1))).second.contains("kennt er weiter"))
        assertEquals("Eintrag entfernen", Texts.revokeAgentQuestion(a.copy(state = "revoked")).third)
        assertEquals("„claude-ci“ ist widerrufen.", Texts.agentRevoked(a))
        assertEquals("Eintrag von „claude-ci“ ist im Papierkorb.", Texts.agentRevoked(a.copy(state = "revoked")))
    }
}
