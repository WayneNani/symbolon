package space.symbolon.android.ui

import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import space.symbolon.android.core.AccountChange
import space.symbolon.android.core.AgentHint
import space.symbolon.android.core.AgentInfo
import space.symbolon.android.core.AgentRequest
import space.symbolon.android.core.AgentSecretInfo
import space.symbolon.android.core.Alert
import space.symbolon.android.core.BrokenChain
import space.symbolon.android.core.CreatedLink
import space.symbolon.android.core.DiffEntry
import space.symbolon.android.core.Finding
import space.symbolon.android.core.IdpOrg
import space.symbolon.android.core.Overview
import space.symbolon.android.core.Place
import space.symbolon.android.core.PlacedLogin
import space.symbolon.android.core.ShareLinkInfo
import space.symbolon.android.core.SyncStatus
import space.symbolon.android.core.Transparency
import space.symbolon.android.core.WaitingVault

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
            dateFormat.format(OffsetDateTime.parse(iso).atZoneSameInstant(zone))
        } catch (e: DateTimeParseException) {
            iso
        }
    }

    /**
     * The state of the last sync, one line per entry (SyncStatus of the desktop app): what the user sees may be old or
     * incomplete, and why.
     */
    fun syncLines(s: SyncStatus, zone: ZoneId = ZoneId.systemDefault()): List<String> = listOfNotNull(
        when (s.state) {
            "ok" -> if (s.lastSync.isEmpty()) "Noch nicht synchronisiert" else "Synchronisiert: ${time(s.lastSync, zone)}"
            "offline" -> "Server nicht erreichbar"
            else -> "Synchronisieren fehlgeschlagen: ${AppViewModel.messageOf(s.problem)}"
        },
        "Lokale Kopie: nur Lesen, bis der Server wieder erreichbar ist".takeIf { s.localCopy },
        "Unbestätigtes Gerät: nur Lesen".takeIf { s.device == "unconfirmed" },
        when (s.failedVaults) {
            0 -> null
            1 -> "1 Tresor konnte nicht synchronisiert werden"
            else -> "${s.failedVaults} Tresore konnten nicht synchronisiert werden"
        },
        "Eine offene Rotation braucht ein Gerät, das schreiben darf (symbolon status).".takeIf { s.maintenancePending },
    )

    /** The login of an org at its IdP. */
    fun idpLogin(o: IdpOrg, zone: ZoneId = ZoneId.systemDefault()): String = when {
        o.valid -> "Angemeldet bis ${time(o.validUntil, zone)}"
        o.validUntil.isNotEmpty() -> "Anmeldung abgelaufen (${time(o.validUntil, zone)})"
        else -> "Nicht angemeldet"
    }

    /** A share link: its state, views and times. */
    fun link(l: ShareLinkInfo, zone: ZoneId = ZoneId.systemDefault()): String =
        "${linkState(l.state)} · ${l.views} von ${l.maxViews} Aufrufen · gültig bis ${time(l.expiresAt, zone)}" +
            if (l.lastViewAt.isEmpty()) "" else " · zuletzt ${time(l.lastViewAt, zone)}"

    /** A new link: it is on the clipboard and nowhere else. */
    fun linkCopied(c: CreatedLink, zone: ZoneId = ZoneId.systemDefault()): String =
        "Link kopiert. Die Zwischenablage wird nach ${c.clearsAfterSeconds} s geleert. Gültig bis ${time(c.expiresAt, zone)}."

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

    /** What contradicts what in a stopped vault, which items are in doubt and the way out (spec/04 HD-11). */
    private fun contradiction(a: Alert): List<String> {
        fun head(label: String) = label.ifEmpty { "keine" }
        val release = "Das Ausfüllen in anderen Apps, Agenten-Anfragen und Teilen-Links geben nichts aus diesem Tresor heraus."
        val heads = "Ein Protokolleintrag von ${a.name} nennt als letzte Änderung: ${head(a.named)}. Dieses Gerät hat " +
            "bisher angenommen: ${head(a.own)}."
        if (a.detail == "short") {
            return listOf(
                "Der Server hält neuere Änderungen dieses Tresors zurück. Was dieses Gerät schon angenommen hat, ist nicht " +
                    "in Zweifel. Bleibt die Meldung stehen, vertraue diesem Server nicht.",
                heads,
                release,
            )
        }
        return listOf(
            "Der Server oder ein früheres Mitglied mit seiner Hilfe hat Änderungen eingeschoben, ersetzt oder zurückgehalten.",
            when (a.detail) {
                "some" -> "In Zweifel, weil das Protokoll sie so nicht kennt: " +
                    a.entries.joinToString(", ") { "„$it“" } + "."
                "none" -> "Kein Eintrag, den dieses Gerät angenommen hat, ist in Zweifel."
                else -> "Welche Einträge betroffen sind, ist nicht bekannt: Der Server belegt nicht, was das Protokoll " +
                    "nennt. Prüfe alle, die sich zuletzt geändert haben."
            },
            heads,
            "Die Einträge bleiben hier lesbar, ändern kannst du sie nicht. Symbolon verwirft nichts von selbst. Der Ausweg " +
                "ist ein neuer Tresor, in den du übernimmst, was du geprüft hast.",
            release,
        )
    }

    /** The offer after a vault took no changes from this account any more. */
    fun editorLost(e: EditorState): String {
        val offer = "Deine Eingaben stehen noch hier. Du kannst sie als neuen Eintrag in deinem persönlichen Tresor " +
            "speichern; dort siehst nur du sie."
        return if (e.stored?.attachments.isNullOrEmpty()) offer else "$offer Anhänge des Eintrags werden dabei nicht kopiert."
    }

    /** The title of an alert. */
    fun alertTitle(a: Alert): String = when (a.kind) {
        "transparency-alarm" -> "Transparenz-Alarm"
        "transparency-conflicts" -> "Konflikte im Transparenzprotokoll"
        "witness-stale" -> "Zeuge ${a.name} ohne aktuelle Gegenzeichnung"
        "own-unwitnessed" -> "Neuester Konto-Eintrag nicht bezeugt"
        "account-change" -> "Änderung am Konto durch „${a.name}“"
        "device-unseen" -> "„${a.name}“ seit 7 Tagen nicht gesehen"
        "breakglass-request" -> "Notfallzugriff angefragt: ${a.name} für „${a.vault}“"
        "access-request" -> "Zugriffsanfrage von ${a.name} für „${a.vault}“"
        "vault-waits" -> "„${a.vault}“ wartet auf eine Freigabe"
        "account-fork" -> "Der Server zeigt eine andere Fassung deines Kontos"
        "log-fork" -> "Der Server zeigt eine andere Fassung von „${a.vault.ifEmpty { a.name }}“"
        "server-behind" -> "Dem Server fehlt etwas, das dieses Gerät kennt"
        "access-check-failed" -> "Zugriffe in „${a.vault}“ nicht geprüft"
        "breakglass-released" -> "Notfallzugriff freigegeben: ${a.name} in „${a.vault}“"
        "grant-expired" -> "Befristeter Zugriff von ${a.name} auf „${a.vault}“ beendet"
        "rotation-pending" -> "Schlüssel von „${a.vault}“ noch nicht erneuert"
        "key-conflict" -> "Anderer Schlüssel für ${a.name}"
        "contested" -> "Vorgang in „${a.vault}“ nicht fertig geworden"
        "org-invited" -> "Organisation „${a.name}“: wartet auf deine Aufnahme"
        "vault-contradiction" -> "Tresor „${a.vault}“ angehalten: Seine Änderungen widersprechen seinem Protokoll"
        "broken-chain" -> "Tresor „${a.vault}“ nicht benutzbar: Seine Änderungen sind beschädigt"
        "registration-recent" -> "Neue Anmeldung beim Server: ${signIn(a)}"
        "registration-unknown" -> "Unbekannte Anmeldung beim Server: ${signIn(a)}"
        "registration-removed" -> "Entfernt, aber noch angemeldet: ${signIn(a)}"
        "registration-changed" -> "Anderer Schlüssel beim Server: ${signIn(a)}"
        "registration-truncated" -> "Liste der Anmeldungen ist unvollständig"
        "registration-check-failed" -> "Anmeldungen beim Server nicht geprüft"
        "emergency-request" -> "Notfallzugriff auf dein Konto angefragt: ${a.name}"
        "emergency-used" -> "Notfallzugriff wurde benutzt: „${a.name}“"
        "emergency-trustee" -> "Notfallanfrage von ${a.name} für ${a.detail}"
        "emergency-more" -> {
            val what = if (a.detail == "1") "1 weitere Notfallanfrage" else "${a.detail} weitere Notfallanfragen"
            if (a.name == "own") "$what gegen dein Konto" else "$what deiner Kontakte"
        }
        "emergency-unverified" -> if (a.detail == "1") {
            "1 Notfallanfrage für ein anderes Konto nicht prüfbar"
        } else {
            "${a.detail} Notfallanfragen für andere Konten nicht prüfbar"
        }
        "emergency-truncated-own" -> "Notfallanfragen gegen dein Konto unvollständig"
        "emergency-truncated" -> "Notfallanfragen für andere Konten unvollständig"
        "emergency-check-failed" -> "Notfallanfragen nicht geprüft"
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
            AccessTexts.wish(a.request, a.detail),
            if (a.request?.unmatched == true) {
                AccessTexts.unmatched(a.name)
            } else {
                "Widerspricht niemand, kommt der Zugriff nach der Wartezeit, frühestens ${time(a.until)}, sobald danach das " +
                    "Gerät eines Verwalters synchronisiert."
            },
        )
        "access-request" -> listOf(AccessTexts.wish(a.request, a.detail))
        "vault-waits" -> listOf(
            "Jemand hat hier etwas geändert und verwaltet den Tresor nicht mehr. Bis ein Verwalter das freigibt, bleibt der " +
                "Tresor für alle stehen.",
        )
        "account-fork" -> listOf("Dieses Gerät ändert nichts mehr, bis du entscheidest.")
        "log-fork" -> listOf("Dieses Gerät übernimmt hier nichts mehr vom Server, bis du entscheidest.")
        "server-behind" -> listOf(
            "Hat dein Betreiber eine Sicherung zurückgespielt? Dann lade hoch, was dort fehlt. Wenn nicht, frag ihn zuerst: " +
                "Dann hält der Server etwas zurück.",
        )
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
        "contested" -> listOf(
            "Diese Konten ändern den Tresor gerade ständig: ${a.name}. Deshalb wurde der Tresorschlüssel nicht erneuert " +
                "oder ein Zugriff nicht beendet. Der nächste Abgleich versucht es erneut. Bleibt es dabei, sprich mit " +
                "ihnen oder entziehe ihnen den Schreibzugriff.",
        )
        "org-invited" -> listOf(
            "Der Server meldet, dass du nur eingeladen bist. Bis ein Admin dich aufnimmt, nutzt dieses Gerät die " +
                "Organisation nicht und behält, was es von ihr kennt. Hat dich schon ein Admin aufgenommen und die " +
                "Meldung bleibt, vertraue diesem Server nicht.",
        )
        "vault-contradiction" -> contradiction(a)
        "broken-chain" -> listOf(
            brokenReason(a.detail),
            "Dieses Gerät benutzt den Tresor deshalb nicht. Frag ein anderes Mitglied, ob er dort noch geht: Dann zeigt " +
                "der Server den Schaden nur dir, und du solltest ihm nicht vertrauen. Sonst ist der Ausweg ein neuer Tresor.",
        ) + if (a.decision.isEmpty()) emptyList() else listOf(
            "Der Tresor hat noch seinen alten Schlüssel. Ein Gerät oder Mitglied, das du entfernt hast, kennt ihn. Du " +
                "kannst ihn erneuern; vorher wirst du gefragt.",
        )
        "registration-recent" -> listOf(
            "Dein Konto-Log kennt diese Anmeldung noch nicht. Fügst du gerade ein Gerät oder einen Passkey hinzu, ist " +
                "das normal. Sonst beende sie.",
        )
        "registration-unknown" -> listOf(
            "Der Server lässt diese Anmeldung für dein Konto zu, aber dein Konto-Log kennt sie nicht. Deine Daten kann " +
                "sie nicht lesen, doch jemand hat eine Sitzung von dir benutzt. Beende sie und prüfe deine Geräte.",
        )
        "registration-removed" -> listOf(
            "Diese Anmeldung wurde aus deinem Konto entfernt, gilt beim Server aber noch. Inhalte liest sie nicht. " +
                "Läuft das Entfernen nicht gerade auf einem anderen Gerät, beende sie.",
        )
        "registration-changed" -> listOf(
            "Der Server führt hier einen anderen Schlüssel als dein Konto-Log. Entferne das Gerät oder den Passkey in " +
                "der Desktop-App oder der CLI und füge ihn neu hinzu.",
        )
        "registration-truncated" -> listOf(
            "Der Server meldet mehr Anmeldungen, als Symbolon liest, und weit mehr, als ein Konto hat. Frag den " +
                "Betreiber des Servers.",
        )
        "registration-check-failed" -> listOf(
            "Ob beim Server nur deine Geräte angemeldet sind, konnte nicht geprüft werden: ${errorText(a.detail)} " +
                "Der nächste Abgleich versucht es erneut.",
        )
        "emergency-request" -> listOfNotNull(
            if (a.detail == "unverified") {
                "Diese Anfrage ließ sich nicht prüfen; vielleicht ist sie gefälscht. Sie nennt dein Konto. Im Zweifel " +
                    "widersprich."
            } else {
                "Geben genug Vertrauenspersonen nach der Wartezeit ihren Teil frei, bekommt ${a.name} Zugang zu deinem " +
                    "Konto. Willst du das nicht, widersprich jetzt."
            },
            if (a.decision.isEmpty()) {
                "Dieses Gerät kann nicht widersprechen: Es gibt keinen Notfallzugang mehr, oder das Gerät darf gerade " +
                    "nur lesen. Nutze sonst ein anderes Gerät."
            } else {
                null
            },
        )
        "emergency-used" -> listOf(
            "Dieses Gerät kam über den Notfallzugang in dein Konto. Entferne es in der Desktop-App oder der CLI, wenn " +
                "der Notfall vorbei ist oder du nichts davon weißt.",
        )
        "emergency-trustee" -> listOf(
            "Du bist Vertrauensperson. Frag nach, was passiert ist, bevor du etwas freigibst. Freigeben kannst du ab " +
                "${time(a.until)} im Menü unter „Notfallzugang“.",
        )
        "emergency-more" -> listOf("Alle Anfragen stehen im Menü unter „Notfallzugang“.")
        "emergency-unverified" -> listOf(
            "Der Besitzer ist kein Kontakt von dir, oder die Anfrage ist nicht echt. Gib nichts frei.",
        )
        "emergency-truncated-own" -> listOf(
            "Der Server meldet mehr Anfragen, als Symbolon liest; hier können welche fehlen. Hebe den Notfallzugang " +
                "im Zweifel im Menü unter „Notfallzugang“ auf und frag den Betreiber des Servers.",
        )
        "emergency-truncated" -> listOf("Der Server meldet mehr Anfragen, als Symbolon liest.")
        "emergency-check-failed" -> listOf(
            "Ob jemand Notfallzugriff auf dein Konto will, konnte nicht geprüft werden: ${errorText(a.detail)} Der " +
                "nächste Abgleich versucht es erneut.",
        )
        else -> emptyList()
    }

    /** A sign-in at the server (spec/05 RV-8): what it is and the start of its id. */
    private fun signIn(a: Alert): String = when (a.detail) {
        "device" -> "Gerät"
        "passkey" -> "Passkey"
        "recovery" -> "Wiederherstellungscode"
        "emergency" -> "Notfallzugang"
        "credential" -> "Passkey-Anmeldung"
        else -> "Schlüssel"
    } + " ${a.name}…"

    private fun brokenReason(reason: String): String = if (reason == "malformed") {
        "Der Server liefert für diesen Tresor etwas, das keine gültige Änderung ist."
    } else {
        "Der Server liefert für diesen Tresor eine Änderung, bei der Unterschrift, Berechtigung oder Reihenfolge nicht " +
            "stimmt."
    }

    fun brokenTitle(q: BrokenChain): String = "Beschädigte Änderungen in „${q.vault}“ bestätigen?"

    /** What a yes means (spec/04 HD-12; ui/src/i18n/de-alerts.ts "broken."). */
    fun brokenBody(q: BrokenChain): List<String> = listOf(
        brokenReason(q.reason),
        "Der neue Schlüssel muss die letzte Änderung des Tresors nennen. Laut Server ist das Nummer ${q.change}: ${q.hash}",
        "Wenn du bestätigst, ist das endgültig: Wer diese beschädigten Änderungen bekommt, kann den Tresor nie wieder " +
            "benutzen. Der Ausweg ist dann ein neuer Tresor.",
        "Vielleicht zeigt der Server den Schaden nur dir, und bei anderen Mitgliedern ist alles heil. Dann können ab jetzt " +
            "sie den Tresor nicht mehr benutzen. Frag vorher nach, ob er bei ihnen noch geht.",
        "Wenn du nicht bestätigst, behält der Tresor seinen alten Schlüssel. Was du gerade entfernst, kennt ihn noch. Du " +
            "kannst das später bei den Meldungen nachholen.",
    )

    /** The button of a decision that asks first. */
    fun decide(a: Alert): String = if (a.decision == "veto") "Widersprechen …" else "Anmeldung beenden …"

    /** The question before it: title, text and the button that does it. */
    fun decideQuestion(a: Alert): Triple<String, String, String> = if (a.decision == "veto") {
        Triple(
            "Notfallzugriff ablehnen?",
            "Symbolon entfernt den Notfallzugang und erneuert die Schlüssel deines Kontos. Alle offenen Anfragen enden " +
                "damit. Einen neuen Notfallzugang richtest du danach im Menü unter „Notfallzugang“ ein.",
            "Widersprechen",
        )
    } else {
        Triple(
            "${signIn(a)} beim Server abmelden?",
            "Der Server beendet diese Anmeldung und ihre Sitzungen. Gehört sie doch zu einem Gerät von dir, musst du es " +
                "neu hinzufügen.",
            "Anmeldung beenden",
        )
    }

    fun decided(a: Alert): String =
        if (a.decision == "veto") "Widersprochen: Der Notfallzugang ist entfernt." else "Anmeldung beendet."

    // The encrypted backup (spec/05 EX-3; ui/src/i18n/de-export.ts) and a new SSH key (de-ssh.ts).

    const val BACKUP_FILE = "symbolon-sicherung.symbolon"
    const val BACKUP = "Verschlüsselte Sicherung"
    const val BACKUP_HINT = "Alles samt Anhängen und Verlauf. Öffnen lässt sie sich nur mit einem Code, den du gleich " +
        "siehst. Symbolon fragt vor dem Speichern noch einmal nach deiner Entsperrung."
    const val BACKUP_BODY = "Schreib diesen Code auf. Ohne ihn lässt sich die Datei nie wieder öffnen. Symbolon zeigt ihn " +
        "nur jetzt."
    const val BACKUP_CUT_OFF = "Symbolon wurde beim Sichern gesperrt. Es gibt keine neue Sicherung; bitte noch einmal sichern."
    const val BACKUP_LOCKED = "Symbolon hat den Code der Sicherung beim Sperren verworfen. Hast du ihn nicht aufgeschrieben, " +
        "lösche die Datei und sichere noch einmal."

    fun backupLeft(vaults: List<String>): String = "Nicht in der Datei: ${vaults.joinToString(", ")}. Diese Tresore sind " +
        "gerade nicht lesbar, oder ihre Organisation verbietet Exporte."

    val SSH_MODES = listOf(
        SharingTexts.Option("generate", "Neuen Schlüssel erzeugen", "Der private Schlüssel entsteht im Tresor und bleibt dort."),
        SharingTexts.Option("paste", "Vorhandenen einfügen", "Den privaten Schlüssel und, wenn es eine gibt, die Passphrase."),
    )
    val SSH_KINDS = listOf("ed25519" to "Ed25519 (empfohlen)", "ecdsa" to "ECDSA P-256", "rsa" to "RSA 4096, für alte Server")
    const val SSH_COMMENT_INVALID = "Dieser Kommentar geht nicht. Nimm höchstens 128 Zeichen, ohne Umlaute und andere " +
        "Sonderzeichen."

    // Vaults whose owner the user did not accept (spec/05 SH-11; ui/src/i18n/de-consent.ts).

    const val WAITING_HINT = "Diese Tresore teilt jemand mit dir, den du noch nicht angenommen hast. Symbolon benutzt " +
        "nichts daraus: Sie fehlen in Listen, Suche, Ausfüllen und Prüfungen. Erwartest du einen Tresor nicht, musst du " +
        "nichts tun."
    const val OWNER_NAME_INVALID = "Dieser Name geht nicht: Er ist leer, enthält „/“ oder „@“ oder " +
        "gehört schon einem Kontakt."
    const val OWNER_CHANGED = "Der Server zeigt für dieses Konto jetzt einen anderen Schlüssel. Es wurde nichts " +
        "angenommen. Vergleiche die Nummer neu, bevor du es noch einmal versuchst."

    /** The menu entry with the number of vaults that wait. */
    fun waitingMenu(o: Overview?): String = when {
        o == null || o.waiting == 0 -> "Wartende Tresore"
        o.moreWaiting -> "Wartende Tresore (mindestens ${o.waiting})"
        else -> "Wartende Tresore (${o.waiting})"
    }

    fun waitingTitle(v: WaitingVault): String {
        val owner = "(${v.ownerId.take(8)}…)"
        return when {
            v.kind == "org" -> "Von einer Organisation $owner, der dieses Gerät nicht beigetreten ist"
            v.kind != "account" -> "Tresor ${v.id.take(8)}… lässt sich nicht prüfen"
            v.ownerName.isNotEmpty() -> "Von ${v.ownerName}"
            else -> "Von einem unbekannten Konto $owner"
        }
    }

    fun waitingBody(v: WaitingVault, errorText: (String) -> String): List<String> = when {
        v.kind == "org" -> listOf(
            "Das behauptet nur der Server. Lass dir von einem Admin der Organisation eine Einladung geben und tritt ihr " +
                "bei (symbolon org join); danach ist der Tresor da.",
        )
        v.kind != "account" -> listOf(errorText(v.problem))
        else -> listOf(
            "Tresor ${v.id.take(8)}… · " + when (v.role) {
                "admin" -> "verwalten"
                "write" -> "lesen und schreiben"
                else -> "nur lesen"
            },
        )
    }

    /** The entries of an account change, equal neighbours counted ("8× Wiederherstellungscode hinzugefügt"). */
    fun changeLines(changes: List<AccountChange>): List<String> = counted(changes.map(::change))

    fun counted(texts: List<String>): List<String> {
        val lines = mutableListOf<Pair<String, Int>>()
        for (text in texts) {
            val last = lines.lastOrNull()
            if (last?.first == text) {
                lines[lines.size - 1] = text to last.second + 1
            } else {
                lines += text to 1
            }
        }
        return lines.map { (text, n) -> if (n == 1) text else "$n× $text" }
    }

    fun change(c: AccountChange): String = when (c.type) {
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
        "remove-credential" -> "Anmeldedaten entfernt"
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

    /** Paths that are compared as a whole: the diff names the change, the core never gives values (spec/04 HI-6). */
    val OPAQUE_PATHS = setOf("totp", "passkey", "ssh", "agent")

    /** The part of an item a change concerns. */
    fun diffPath(p: String): String = when (p) {
        "type" -> "Typ"
        "title" -> "Titel"
        "url" -> "Webseite"
        "field" -> "Feld"
        "notes" -> "Notizen"
        "totp" -> "Einmalcode"
        "passkey" -> "Passkey"
        "ssh" -> "Regeln für den SSH-Agenten"
        "agent" -> "Rechte des Agenten"
        "signin" -> "Anmeldeweg"
        "tag" -> "Tag"
        "attachment" -> "Anhang"
        "trashed" -> "Papierkorb"
        else -> p
    }

    /** The name of a change: its path, for a field its label or kind, and what happened. */
    fun diffName(d: DiffEntry): String {
        val what = when (d.path) {
            "field" -> d.label.ifEmpty { kind(d.fieldKind) }
            "signin" -> signIn(d.fieldKind)
            else -> diffPath(d.path)
        }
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
        "one-way" -> "Nur ein Anmeldeweg: Geht er verloren, kommst du nicht mehr hinein."
        "weak-way" -> "SMS oder E-Mail möglich: Solche Codes lassen sich abfangen oder umleiten."
        else -> f.category
    }

    // Ways to sign in outside the item (spec/04 IT-16; ui/src/i18n/de-signin.ts).

    val SIGN_IN = listOf(
        "security-key" to "Security Key, zweiter Faktor",
        "passkey" to "Passkey, ohne Passwort",
        "totp" to "Einmalcode (TOTP)",
        "push" to "Push-App",
        "phone" to "SMS oder Anruf",
        "email" to "E-Mail",
        "codes" to "Wiederherstellungscodes",
        "other" to "Anderer Weg",
    )
    const val SIGN_IN_HINT = "Was außerhalb von Symbolon liegt. Trage nur ein, was und wo es ist, keine Codes und keine " +
        "ganzen Telefonnummern. In einem geteilten Tresor sehen es alle Mitglieder."

    fun signIn(kind: String): String = SIGN_IN.firstOrNull { it.first == kind }?.second ?: kind

    /** A place of ways with the number of its logins, and of those that have no way elsewhere. */
    fun place(p: Place): String {
        val only = p.logins.count { it.only }
        val count = "${p.logins.size} ${if (p.logins.size == 1) "Konto" else "Konten"}"
        return count + if (only > 0) ", bei $only der einzige Weg" else ""
    }

    fun placed(l: PlacedLogin): String =
        l.kinds.joinToString(" · ") { signIn(it) } + if (l.only) " · einziger Weg" else ""

    // The approval of an agent's request (spec/23 AG-10; ui/src/i18n/de-agents.ts).

    const val AGENT_TITLE = "Zugangsdaten für einen KI-Agenten freigeben?"
    const val AGENT_BODY = "Ein Agent bittet um ein Secret. Prüfe vor allem Agent, Secret und Ziel."
    const val AGENT_NONE = "Keine offenen Anfragen von Agenten."
    const val AGENT_CONFIRM_NOTE = "Vergleiche ihn mit der Ausgabe des Agenten: Stimmt er nicht überein, hat eine " +
        "andere Sitzung angefragt – dann ablehnen."
    const val AGENT_SSH_KEY_NOTE = "für diese Anfrage auf der Agentenseite erzeugt"
    const val AGENT_PURPOSE_NOTE = "Vom Agenten angegeben, nicht geprüft."

    /** The agent notification on a lock screen that hides sensitive content: nothing about agent or secret. */
    const val AGENT_NOTIFICATION = "Ein Agent fragt nach einem Geheimnis. Entsperren, um zu entscheiden."

    fun agentNotificationTitle(r: AgentHint): String = "${r.agent} möchte „${r.secret}“"

    /** The purpose is the agent's own claim and marked as such (AG-10). */
    fun agentNotificationText(r: AgentHint): String = "Für ${r.destination}." +
        (if (r.purpose.isEmpty()) "" else " Begründung des Agenten (ungeprüft): „${r.purpose}“.") +
        " Zum Entscheiden entsperren."

    /** After a decision was refused because another request was listed under the id (AG-10). */
    const val AGENT_CHANGED = "Die Anfrage hat sich geändert; es wurde nichts entschieden. Sie wird neu angezeigt – " +
        "prüfe sie noch einmal."
    const val AGENT_GONE = "Die Anfrage ist nicht mehr offen: abgelaufen oder auf einem anderen Gerät entschieden."

    fun agentFingerprint(fingerprint: String): String = "Fingerabdruck $fingerprint"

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
        r.allow.isEmpty() -> listOf("alle Anfragen an jedes genannte Ziel")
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

    /** The window: whole hours as such, else minutes (at least 1); for a TOTP code it ends with the code's period at the latest. */
    fun agentWindow(r: AgentRequest): String {
        return if (r.totp) {
            "bis zum Ende der Code-Periode, höchstens ${wholeMinutes(r.windowSeconds)} min"
        } else {
            window(r.windowSeconds)
        }
    }

    private fun wholeMinutes(seconds: Int): Int = maxOf(1, Math.round(seconds / 60.0).toInt())

    private fun window(seconds: Int): String {
        val minutes = wholeMinutes(seconds)
        return if (minutes % 60 == 0) "${minutes / 60} h" else "$minutes min"
    }

    // The account's agents (spec/23 AG-5; ui/src/i18n/de-agents.ts).

    const val AGENT_LIST_TITLE = "KI-Agenten"
    const val AGENT_LIST_HINT = "Agenten fragen dich, bevor sie ein Geheimnis benutzen. Hier siehst du, wonach sie fragen " +
        "dürfen, und nimmst ihnen den Zugang."
    const val AGENT_LIST_EMPTY = "Kein Agent eingerichtet."
    const val AGENT_SEES = "Agent sieht den Wert"

    fun agentState(a: AgentInfo): String = when (a.state) {
        "revoked" -> "Widerrufen"
        "expired" -> "Abgelaufen"
        else -> "Aktiv"
    }

    fun agentPlace(a: AgentInfo): String =
        "Tresor ${a.vault}" + (if (a.expiresAt.isEmpty()) "" else " · gültig bis ${time(a.expiresAt)}")

    fun agentMayAsk(s: AgentSecretInfo): String =
        s.secret.ifEmpty { "Eintrag für „${s.handle}“ fehlt" } + " → ${s.destination}, höchstens " +
            "${window(s.windowSeconds)} je Freigabe"

    fun agentRevoke(a: AgentInfo): String = if (a.state == "revoked") "Eintrag entfernen" else "Widerrufen"

    fun revokeAgentQuestion(a: AgentInfo): Triple<String, String, String> {
        if (a.state == "revoked") {
            return Triple("Eintrag von „${a.name}“ entfernen?", "Er kommt in den Papierkorb.", agentRevoke(a))
        }
        val seen = a.secrets.filter { it.plain }.joinToString(", ") { it.secret.ifEmpty { it.handle } }
        return Triple(
            "„${a.name}“ widerrufen?",
            "Der Agent kann nichts mehr anfragen. Eine Freigabe, die noch läuft, endet in der Regel innerhalb von 5 " +
                "Minuten, ohne Verbindung zum Server nach höchstens einer Stunde. " +
                "Der Eintrag des Agenten kommt in den Papierkorb." +
                (if (seen.isEmpty()) "" else "\n\nWerte, die der Agent selbst bekommen hat, kennt er weiter. Ändere sie " +
                    "dort, wo sie gelten: $seen"),
            agentRevoke(a),
        )
    }

    fun agentRevoked(a: AgentInfo): String =
        if (a.state == "revoked") "Eintrag von „${a.name}“ ist im Papierkorb." else "„${a.name}“ ist widerrufen."

    /** The purpose, quoted: it is the agent's claim (shown with [AGENT_PURPOSE_NOTE]). */
    fun agentPurpose(r: AgentRequest): String = if (r.purpose.isEmpty()) "keine" else "„${r.purpose}“"

    /** How many more requests wait after the one shown. */
    fun agentMore(n: Int): String? = when {
        n <= 0 -> null
        n == 1 -> "Danach wartet noch 1 weitere Anfrage."
        else -> "Danach warten noch $n weitere Anfragen."
    }
}
