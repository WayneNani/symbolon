package tools.symbolon.android.ui

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import tools.symbolon.android.core.AccountChange
import tools.symbolon.android.core.Alert
import tools.symbolon.android.core.DiffEntry
import tools.symbolon.android.core.Finding
import tools.symbolon.android.core.Transparency

/**
 * The German texts of the screens that carry logic (the same wording as the desktop app, ui/src/i18n): the
 * notification area, the transparency status, the history and the security report. Pure functions, so that the
 * JVM tests check them.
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
}
