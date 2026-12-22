package space.symbolon.android.ui

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import space.symbolon.android.core.AccountChange
import space.symbolon.android.core.AgentRequest
import space.symbolon.android.core.Alert
import space.symbolon.android.core.DiffEntry
import space.symbolon.android.core.Finding
import space.symbolon.android.core.Transparency

/**
 * The German texts of the screens that carry logic (the same wording as the desktop app, ui/src/i18n): the
 * notification area, the transparency status, the history, the security report and the approval of an agent's
 * request. Pure functions, so that the JVM tests check them.
 */
object Texts {
    private val dateFormat = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm")

    /** An RFC 3339 time as local date and time; "" stays "", anything unparsable is shown as it is. */
    fun time(iso: String, zone: ZoneId = ZoneId.systemDefault()): String {
        if (iso.isEmpty()) return ""
        return try {
            dateFormat.format(Instant.parse(iso).atZone(zone))
        } catch (e: DateTimeParseException) {
            iso
        }
    }

    fun severity(s: String): String = when (s) {
        "alarm" -> "Alarm"
        "warning" -> "Warnung"
        else -> "Hinweis"
    }

    /** What an alarm of the transparency log means (kind of TL-7). */
    fun alarmKind(kind: String): String = when (kind) {
        "rollback" -> "Der Server zeigt einen kleineren Baum oder ein kürzeres Log als zuvor."
        "split" -> "Der Server zeigt einen Baum, der nicht zu dem passt, den dieses Gerät kennt."
        "conflict" -> "Für ein Konto stehen zwei verschiedene Einträge an derselben Stelle."
        "unlogged" -> "Ein Konto-Log enthält Einträge, die das Protokoll nicht kennt."
        "mismatch" -> "Ein Konto-Log weicht von den protokollierten Einträgen ab."
        else -> "Unbekannte Art „$kind“."
    }

    /** The title of an alert. */
    fun alertTitle(a: Alert): String = when (a.kind) {
        "transparency-alarm" -> "Transparenz-Alarm"
        "transparency-conflicts" -> "Konflikte im Transparenzprotokoll"
        "witness-stale" -> "Zeuge ${a.name}… ohne aktuelle Gegenzeichnung"
        "own-unwitnessed" -> "Neuester Konto-Eintrag nicht bezeugt"
        "account-change" -> "Änderung am Konto durch „${a.name}“"
        "device-unseen" -> "„${a.name}“ seit 7 Tagen nicht gesehen"
        "breakglass-request" -> "Notfallzugriff angefragt: ${a.name} für „${a.vault}“"
        "access-request" -> "Zugriffsanfrage von ${a.name} für „${a.vault}“"
        "access-check-failed" -> "Zugriffe in „${a.vault}“ nicht geprüft"
        "breakglass-released" -> "Notfallzugriff freigegeben: ${a.name} in „${a.vault}“"
        "grant-expired" -> "Befristeter Zugriff von ${a.name} auf „${a.vault}“ beendet"
        "rotation-pending" -> "Schlüssel von „${a.vault}“ noch nicht erneuert"
        "key-conflict" -> "Anderer Schlüssel für ${a.name}"
        else -> "Meldung „${a.kind}“"
    }

    /** The text of an alert, one paragraph per entry. */
    fun alertBody(a: Alert, errorText: (String) -> String): List<String> = when (a.kind) {
        "transparency-alarm" -> listOfNotNull(
            alarmKind(a.detail),
            a.name.takeIf { it.isNotEmpty() }?.let { "Betrifft das Konto $it." },
            "Bis zur Bestätigung gibt dieses Gerät keine Schlüssel an andere Konten weiter.",
        )
        "transparency-conflicts" -> {
            val n = a.detail.toIntOrNull() ?: 0
            listOf(
                if (n == 1) {
                    "Der Server hat für ein Konto 1 Mal zwei verschiedene Einträge an derselben Stelle protokolliert."
                } else {
                    "Der Server hat für Konten $n Mal zwei verschiedene Einträge an derselben Stelle protokolliert."
                },
            )
        }
        "witness-stale" -> listOf(
            "Seit über 24 Stunden keine Gegenzeichnung: Der Zeuge ist ausgefallen oder der Server hält seine " +
                "Gegenzeichnungen zurück.",
        )
        "own-unwitnessed" ->
            listOf("Seit über 24 Stunden hat kein Zeuge den neuesten Eintrag dieses Kontos gegengezeichnet.")
        "account-change" -> changeLines(a.changes) + "Warst du das nicht, entferne das fremde Gerät auf einem " +
            "Gerät mit der Desktop-App oder der CLI und erneuere die Wiederherstellungscodes."
        "device-unseen" -> listOf(
            "Der Server hält die Meldungen dieses Geräts vielleicht zurück. Öffne Symbolon dort einmal oder " +
                "entferne das Gerät.",
        )
        "breakglass-request" -> listOf(
            if (a.until.isEmpty()) {
                "Grund: ${a.detail}. Die Einrichtung wurde inzwischen beendet; es wird nichts freigegeben."
            } else {
                "Grund: ${a.detail}. Die Freigabe erfolgt automatisch nach der Wartezeit, frühestens " +
                    "${time(a.until)}. Widersprechen: symbolon breakglass veto."
            },
        )
        "access-request" ->
            listOf("Grund: ${a.detail}. Entscheiden: symbolon vault approve oder symbolon vault deny.")
        "access-check-failed" -> listOf(
            "Abgelaufene Freigaben oder Notfallanfragen konnten nicht bearbeitet werden: ${errorText(a.detail)} " +
                "Der nächste Abgleich versucht es erneut.",
        )
        "breakglass-released" -> listOf(
            "Dieses Gerät hat die vorab erlaubte Freigabe erteilt, gültig bis ${time(a.until)}. Alle Admins des " +
                "Tresors sehen sie.",
        )
        "grant-expired" -> listOf("Dieses Gerät hat den Zugriff widerrufen und den Tresorschlüssel erneuert.")
        "rotation-pending" -> listOf(
            "Jemand wurde aus dem Tresor entfernt, aber der Schlüssel ist noch der alte: Neue Einträge könnten für " +
                "ihn lesbar sein. Das Gerät eines Tresor-Admins erneuert ihn beim nächsten Abgleich.",
        )
        "key-conflict" -> listOf(
            "Dein anderes Gerät kennt für dieses Konto, diese Organisation oder diese Maschine einen anderen " +
                "Schlüssel als dieses Gerät. Es wurde nichts übernommen. Vergleiche die Sicherheitsnummer, bevor du " +
                "etwas teilst.",
        )
        else -> emptyList()
    }

    /** The entries of an account change, equal neighbours counted ("8× Wiederherstellungscode hinzugefügt"). */
    fun changeLines(changes: List<AccountChange>): List<String> {
        val lines = mutableListOf<Pair<String, Int>>()
        for (c in changes) {
            val text = change(c)
            val last = lines.lastOrNull()
            if (last?.first == text) {
                lines[lines.size - 1] = text to last.second + 1
            } else {
                lines += text to 1
            }
        }
        return lines.map { (text, n) -> if (n == 1) text else "$n× $text" }
    }

    private fun change(c: AccountChange): String = when (c.type) {
        "add-authority" -> when (c.kind) {
            "device" -> "Gerät „${c.subject}“ hinzugefügt"
            "passkey" -> "Passkey „${c.subject}“ hinzugefügt"
            "recovery" -> "Wiederherstellungscode hinzugefügt"
            "emergency" -> "Notfallzugang eingerichtet"
            else -> "„${c.subject}“ hinzugefügt"
        }
        "remove-authority" -> "„${c.subject}“ entfernt"
        "rotate" -> "Kontoschlüssel erneuert"
        "add-credential" -> "Anmeldedaten hinzugefügt"
        "set-min-version" -> "Mindestversion festgelegt"
        "resolve-fork" -> "Abspaltung des Konto-Logs aufgelöst"
        else -> "Eintrag „${c.type}“"
    }

    /** The evidence of an alarm and the verdict on the own log (TransparencyFacts of the desktop app). */
    fun evidence(t: Transparency): List<String> {
        val out = mutableListOf<String>()
        if (t.alarm.isNotEmpty()) {
            out += "Alarm „${t.alarm}“ bei Baumgröße ${t.alarmSize} (andere Größe ${t.alarmOther})."
            out += alarmKind(t.alarm)
            if (t.alarmAccount.isNotEmpty()) out += "Betrifft das Konto ${t.alarmAccount}."
        }
        if (t.allConflicts > 0) {
            val noun = if (t.allConflicts == 1) "Konflikt" else "Konflikte"
            out += "${t.allConflicts} $noun, davon ${t.conflicts} nicht bestätigt"
        }
        out += own(t.own)
        return out
    }

    fun own(verdict: String): String = when (verdict) {
        "exact" -> "Das Log dieses Kontos ist genau das protokollierte."
        "unwitnessed" -> "Das Log dieses Kontos ist protokolliert, aber noch nicht von genug Zeugen gegengezeichnet."
        "contradicted" -> "Das Transparenzprotokoll widerspricht dem Log dieses Kontos."
        else -> "Noch nicht geprüft."
    }

    /** The state of a share link as the server reports it (like the desktop app). */
    fun linkState(s: String): String = when (s) {
        "active" -> "aktiv"
        "used", "consumed" -> "aufgebraucht"
        "expired" -> "abgelaufen"
        "revoked" -> "widerrufen"
        "locked" -> "gesperrt"
        else -> "unbekannt"
    }

    /** The name of an item type. */
    fun type(t: String): String = when (t) {
        "login" -> "Login"
        "note" -> "Notiz"
        "totp" -> "Einmalcode"
        "card" -> "Karte"
        "identity" -> "Identität"
        "ssh-key" -> "SSH-Schlüssel"
        "api-key" -> "API-Schlüssel"
        "file" -> "Datei"
        else -> t
    }

    /** The name of a field kind. */
    fun kind(k: String): String = when (k) {
        "text" -> "Text"
        "hidden" -> "Verborgen"
        "email" -> "E-Mail"
        "phone" -> "Telefon"
        "date" -> "Datum"
        "username" -> "Benutzername"
        "password" -> "Passwort"
        "pin" -> "PIN"
        "card-holder" -> "Karteninhaber"
        "card-number" -> "Kartennummer"
        "card-expiry" -> "Gültig bis"
        "card-cvv" -> "Prüfnummer"
        "given-name" -> "Vorname"
        "family-name" -> "Nachname"
        "address" -> "Adresse"
        "company" -> "Firma"
        "ssh-private-key" -> "Privater Schlüssel"
        "ssh-public-key" -> "Öffentlicher Schlüssel"
        "passphrase" -> "Passphrase"
        "api-key" -> "API-Schlüssel"
        "api-secret" -> "API-Secret"
        else -> k
    }

    /** What a version did. */
    fun versionChange(c: String): String = when (c) {
        "created" -> "angelegt"
        "trashed" -> "in den Papierkorb verschoben"
        "restored" -> "wiederhergestellt"
        else -> "geändert"
    }

    /** The part of an item a change concerns. */
    fun diffPath(p: String): String = when (p) {
        "type" -> "Typ"
        "title" -> "Titel"
        "url" -> "Webseite"
        "field" -> "Feld"
        "notes" -> "Notizen"
        "totp" -> "Einmalcode"
        "passkey" -> "Passkey"
        "tag" -> "Tag"
        "attachment" -> "Anhang"
        "trashed" -> "Papierkorb"
        else -> p
    }

    /** The name of a change: its path, for a field its label or kind, and what happened. */
    fun diffName(d: DiffEntry): String {
        val what = if (d.path == "field") d.label.ifEmpty { kind(d.fieldKind) } else diffPath(d.path)
        val how = when (d.kind) {
            "added" -> "hinzugefügt"
            "removed" -> "entfernt"
            else -> "geändert"
        }
        return "$what $how"
    }

    /** The category of a finding and what its number means. */
    fun finding(f: Finding): String = when (f.category) {
        "exposed" -> "In Leaks gefunden: ${f.detail}-mal gesehen"
        "reused" -> "Mehrfach verwendet: in ${f.detail} ${if (f.detail == 1L) "Eintrag" else "Einträgen"}"
        "weak" -> "Schwach: geschätzt ${f.detail} Bit"
        "old" -> "Lange nicht geändert: seit ${f.detail} ${if (f.detail == 1L) "Tag" else "Tagen"}"
        "totp-available" -> "2FA mit TOTP möglich: Die Seite bietet TOTP, der Eintrag hat keins."
        "passkey-available" -> "Passkey möglich: Die Seite bietet Passkeys, der Eintrag hat keinen."
        else -> f.category
    }

    // The approval of an agent's request (spec/23 AG-10; ui/src/i18n/de-agents.ts).

    const val AGENT_TITLE = "Zugangsdaten für einen KI-Agenten freigeben?"
    const val AGENT_BODY = "Ein Agent bittet um ein Secret. Prüfe vor allem Agent, Secret und Ziel."
    const val AGENT_NONE = "Keine offenen Anfragen von Agenten."
    const val AGENT_CONFIRM_NOTE = "Vergleiche ihn mit der Ausgabe des Agenten: Stimmt er nicht überein, hat eine " +
        "andere Sitzung angefragt – dann ablehnen."
    const val AGENT_SSH_KEY_NOTE = "für diese Anfrage auf der Agentenseite erzeugt"
    const val AGENT_PURPOSE_NOTE = "Vom Agenten angegeben, nicht geprüft."

    /** The text of the notification after a sync found an open request: nothing about agent or secret (lock screen). */
    const val AGENT_NOTIFICATION = "Ein Agent fragt nach einem Geheimnis. Entsperren, um zu entscheiden."

    /** After a decision was refused because another request was listed under the id (AG-10). */
    const val AGENT_CHANGED = "Die Anfrage hat sich geändert; es wurde nichts entschieden. Sie wird neu angezeigt – " +
        "prüfe sie noch einmal."
    const val AGENT_GONE = "Die Anfrage ist nicht mehr offen: abgelaufen oder auf einem anderen Gerät entschieden."

    fun agentFingerprint(r: AgentRequest): String = "Fingerabdruck ${r.agentFingerprint}"

    /**
     * The secret as shown: the item (and field); for a broker the role and the broker's short id (AG-17), for an SSH
     * certificate also the host (AG-20), for a TOTP code that the key stays on the device (AG-23).
     */
    fun agentSecret(r: AgentRequest): String = when {
        r.totp -> "Einmalcode (TOTP) aus ${r.secret} – der TOTP-Schlüssel bleibt auf dem Gerät"
        r.sshKey.isNotEmpty() ->
            "SSH-Zertifikat über Broker-Rolle ${r.secret} für Host ${r.destination} (Broker ${r.broker.take(8)})"
        r.broker.isNotEmpty() -> "kurzlebiges Token der Rolle ${r.secret} von Broker ${r.broker.take(8)}"
        r.field.isEmpty() -> r.secret
        else -> "${r.secret} (Feld ${r.field})"
    }

    /** How the secret is used: by the proxy or in plain; for an SSH certificate where the key stays (AG-20). */
    fun agentMode(r: AgentRequest): String = when {
        r.totp -> "Klartext an den Agenten: er kann den Code bis zum Ende seiner Periode auch anderswo verwenden"
        r.sshKey.isNotEmpty() && r.mode == "plain" ->
            "Schlüssel und Zertifikat an den Agenten: er kann sich damit auch an anderen Hosts der Rolle anmelden"
        r.sshKey.isNotEmpty() -> "Schlüssel bleibt im SSH-Agenten des Symbolon-Proxy; der Agent sieht ihn nicht"
        r.mode == "plain" -> "Klartext an den Agenten: er kann den Wert auch anderswo verwenden"
        else -> "wird vom Symbolon-Proxy eingesetzt; der Agent sieht den Wert nicht"
    }

    /** Plain mode: the agent process holds what is released (AG-15); the screen marks it. */
    fun agentPlain(r: AgentRequest): Boolean = r.totp || r.mode == "plain"

    /**
     * What an approval allows, one line each: the allow rules or every request to the destination (AG-16); for an SSH
     * certificate logins as the role's principals, for a TOTP code the code for the destination.
     */
    fun agentAllowed(r: AgentRequest): List<String> = when {
        r.totp -> listOf("den Code für das Ziel (nur ein Hinweis)")
        r.sshKey.isNotEmpty() -> listOf("SSH-Anmeldungen als Principals der Broker-Rolle")
        r.allow.isEmpty() -> listOf("alle Anfragen an das Ziel")
        else -> r.allow.map { "${it.methods.joinToString(", ")} ${it.path}" }
    }

    /**
     * The note under the allowed requests: in plain mode they are only advisory (AG-15, AG-16); through the proxy an
     * SSH certificate works only at hosts with the role's host keys (PX-16). null: no note.
     */
    fun agentAllowedNote(r: AgentRequest): String? = when {
        r.totp -> null
        r.sshKey.isNotEmpty() && r.mode != "plain" -> "nur an Hosts mit den Host-Schlüsseln der Rolle"
        r.mode == "plain" && (r.sshKey.isNotEmpty() || r.allow.isNotEmpty()) -> AGENT_ADVISORY
        else -> null
    }

    private const val AGENT_ADVISORY = "nur ein Hinweis: im Klartext-Modus kann der Agent den Wert beliebig verwenden"

    /** The window in whole minutes (at least 1); for a TOTP code it ends with the code's period at the latest. */
    fun agentWindow(r: AgentRequest): String {
        val minutes = maxOf(1, Math.round(r.windowSeconds / 60.0).toInt())
        return if (r.totp) "bis zum Ende der Code-Periode, höchstens $minutes min" else "$minutes min"
    }

    /** The purpose, quoted: it is the agent's claim (shown with [AGENT_PURPOSE_NOTE]). */
    fun agentPurpose(r: AgentRequest): String = if (r.purpose.isEmpty()) "keine" else "„${r.purpose}“"

    /** How many more requests wait after the one shown. */
    fun agentMore(n: Int): String? = when {
        n <= 0 -> null
        n == 1 -> "Danach wartet noch 1 weitere Anfrage."
        else -> "Danach warten noch $n weitere Anfragen."
    }
}
