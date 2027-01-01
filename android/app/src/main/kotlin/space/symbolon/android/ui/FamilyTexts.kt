package space.symbolon.android.ui

import java.time.ZoneId
import space.symbolon.android.core.Approval
import space.symbolon.android.core.OrgMember
import space.symbolon.android.core.OrgView
import space.symbolon.android.core.PolicyChange
import space.symbolon.android.core.Proposal
import space.symbolon.android.core.ProposalChange

/** The German texts of families and organisations, worded like the desktop app (ui/src/i18n/de-family.ts, admin.* of de.ts). */
object FamilyTexts {
    const val TITLE = "Familie & Organisation"
    const val NONE = "Noch keine Familie oder Organisation"
    const val NONE_BODY = "Gründe eine und lade andere ein, bilde Gruppen und teilt Tresore. Oder nimm eine Einladung an, " +
        "die du bekommen hast."
    const val PENDING = "Ein Besitzer oder Admin muss dich aufnehmen, am einfachsten der Besitzer: Ruf dort an und lies die " +
        "Sicherheitsnummer vor, die bei dir unter „Kontakte“ steht. Danach erscheint hier alles Weitere."

    /** A change went through while the core locked: without a name for the lock screen. */
    const val DONE = "Die Änderung ist gespeichert."

    const val CREATE = "Neu gründen"
    const val CREATE_BODY = "Du wirst Besitzer. Danach lädst du die anderen ein."
    const val JOIN = "Einladung annehmen"
    const val JOIN_BODY = "Füge den Code ein, den du bekommen hast. Er beginnt mit symbolon-org:."
    const val JOIN_INVALID = "Dieser Code gilt nicht. Vielleicht fehlt ein Teil, er wurde schon benutzt oder ist älter als " +
        "7 Tage."
    const val NAME_TAKEN = "Diesen Namen gibt es hier schon, oder er enthält Zeichen, die nicht gehen (/ und @)."

    const val INVITE_BODY = "Gib diesen Code nur der Person, die du einladen willst. Er gilt einmal und 7 Tage."
    val INVITE_STEPS = listOf(
        "1. Die Person wählt in ihrer App „Einladung annehmen“.",
        "2. Hier erscheint „möchte beitreten“.",
        "3. Ihr vergleicht die Sicherheitsnummer, dann ist sie dabei.",
    )

    const val APPLICANTS = "Wartet auf dich"
    const val ADMIT = "Prüfen und aufnehmen"
    const val ADMIT_BODY = "Lass dir die Sicherheitsnummer vorlesen, persönlich oder am Telefon. So weißt du, dass wirklich " +
        "die Person beitritt, die du eingeladen hast."
    const val MISMATCH = "Die Nummer stimmt nicht. Vergleicht sie noch einmal. Bleibt sie anders, nimm niemanden auf: Dann " +
        "ist es nicht das Konto dieser Person."

    const val GROUPS_NONE = "Noch keine Gruppen. Mit einer Gruppe teilst du einen Tresor mit mehreren auf einmal."
    const val GROUP_NEW = "Neue Gruppe"
    const val GROUP_BODY = "Tresore teilst du danach mit der ganzen Gruppe. Wer die Gruppe verlässt, behält seinen Zugriff, " +
        "bis du ihn im Tresor entziehst."
    const val GROUP_MEMBERS = "Wer gehört dazu?"
    const val GROUP_MANAGERS = "Wer darf das ändern, außer Besitzern und Admins?"

    const val STUCK = "Wartet auf Verankerung"
    const val STUCK_BODY = "Änderungen wurden mit einer Identität signiert, die ihr Konto inzwischen ersetzt hat, und dieses " +
        "Konto ist kein Besitzer oder Admin mehr. Bis zur Freigabe ist die Organisation für alle blockiert."

    const val CHANGED = "Währenddessen hat sich etwas geändert. Es wurde nichts unterschrieben. Prüfe es noch einmal."

    val ROLES = listOf("owner" to "Besitzer", "admin" to "Admin", "member" to "Mitglied")

    fun role(role: String): String = ROLES.firstOrNull { it.first == role }?.second ?: role

    fun me(role: String): String = if (role == "waiting") "noch nicht aufgenommen" else "Du bist ${role(role)}"

    fun summary(v: OrgView): String =
        "${me(v.role)} · " + if (v.members.size == 1) "1 Mitglied" else "${v.members.size} Mitglieder"

    fun created(org: String): String = "„$org“ ist gegründet. Lade jetzt die anderen ein."

    fun joined(org: String): String = "Einladung zu „$org“ angenommen. Jetzt muss dich dort jemand aufnehmen."

    fun invited(n: Int): String =
        if (n == 1) "1 Einladung ist noch nicht angenommen." else "$n Einladungen sind noch nicht angenommen."

    fun applicant(m: OrgMember): String = "${m.name} möchte beitreten"

    fun known(name: String): String = "Du hast die Sicherheitsnummer von $name schon verglichen."

    fun admitted(name: String, org: String): String = "$name gehört jetzt zu „$org“."

    fun member(m: OrgMember): String = "${m.name} · ${if (m.pin == "me") "du" else SharingTexts.pin(m.pin)}"

    fun memberDetails(m: OrgMember): String =
        "${role(m.role)} · " + if (m.devices == 1) "1 Gerät" else "${m.devices} Geräte"

    /** The names of accounts of the org; one that left it has none any more. */
    fun names(ids: List<String>, v: OrgView): String =
        ids.mapNotNull { id -> v.members.firstOrNull { it.id == id }?.name }.joinToString(", ").ifEmpty { "niemand" }

    fun roleGiven(m: OrgMember, role: String): String = "${m.name} hat jetzt die Rolle „${role(role)}“."

    fun removed(m: OrgMember, org: String): String = "${m.name} gehört nicht mehr zu „$org“."

    fun released(stuck: List<String>): String = "${accounts(stuck)} freigegeben."

    private fun accounts(stuck: List<String>) = stuck.distinct().joinToString(", ")

    fun proposed(r: Approval): String =
        "Vorgeschlagen: ${r.approvals} von ${r.needed} Unterschriften. Die anderen sehen es bei sich unter „Vorschläge“."

    fun approved(r: Approval): String = if (r.done) {
        "Genug Unterschriften: Die Änderung gilt jetzt."
    } else {
        "Zugestimmt: ${r.approvals} von ${r.needed}."
    }

    // The questions before a change.

    fun question(c: OrgConfirm): Triple<String, String, String> = when (c) {
        is OrgConfirm.Role -> Triple("${c.member.name}: Rolle „${role(c.role)}“ geben?", "Bisher: ${role(c.member.role)}. " + when (c.role) {
            "owner" -> "${c.member.name} darf dann alles, auch die Organisation leiten und dir die Rolle nehmen."
            "admin" -> "${c.member.name} darf dann Mitglieder aufnehmen und entfernen, Gruppen ändern und Regeln mitbestimmen."
            else -> "${c.member.name} benutzt dann nur noch die Tresore, die geteilt sind."
        }, "Rolle geben")
        is OrgConfirm.Remove -> Triple("${c.member.name} entfernen?",
            "${c.member.name} gehört danach nicht mehr zu „${c.org}“. Der Zugriff auf Tresore bleibt, bis du ihn dort " +
                "entziehst.\n\nGanz ausscheiden, also auch aus den Tresoren der Organisation, geht in der Desktop-App.",
            "Entfernen")
        is OrgConfirm.Approve -> Triple("Diesem Vorschlag zustimmen?",
            (listOf(change(c.proposal.change) + ".") + details(c.proposal.change) +
                listOfNotNull(warning(c.proposal.change), c.proposal.forged.takeIf { it > 0 }?.let(::forged)) +
                "Vergleiche die Änderung mit dem, was dir die vorschlagende Person gesagt hat." +
                approvals(c.proposal)).joinToString("\n\n"),
            "Zustimmen")
        is OrgConfirm.Withdraw -> if (c.cancel) {
            Triple("Vorschlag im Org-Log abbrechen?",
                "${change(c.proposal.change)}.\n\nEin neuer Eintrag im Org-Log macht alle Zustimmungen zu diesem Vorschlag wirkungslos.",
                CANCEL)
        } else {
            Triple("Vorschlag zurückziehen?",
                "${change(c.proposal.change)}.\n\nDer Vorschlag wird beim Server gelöscht. Ein Server könnte Zustimmungen behalten; " +
                    "„$CANCEL“ macht sie wirkungslos.",
                WITHDRAW)
        }
        is OrgConfirm.Release -> accounts(c.stuck).let {
            Triple("$it freigeben?", "Die Einträge werden übernommen und $it freigegeben. Frag vorher nach, ob diese " +
                "Änderungen wirklich von dort kommen.", "Freigeben")
        }
    }

    // Proposals.

    const val WITHDRAW = "Zurückziehen"
    const val CANCEL = "Im Log abbrechen"

    fun status(status: String): String = when (status) {
        "open" -> "offen"
        "stale" -> "veraltet"
        "expired" -> "abgelaufen"
        else -> "ungültig"
    }

    /** The change of a proposal in one line; [details] and [warning] have the rest (spec/03 QU-4). */
    fun change(c: ProposalChange): String = when (c.kind) {
        "set-role" -> "${c.member} wird ${role(c.role)} (bisher ${role(c.oldRole)})"
        "remove-member" -> "${c.member} (${role(c.oldRole)}) aus der Organisation entfernen"
        "add-member" -> "${c.member} als ${role(c.role)} aufnehmen"
        "set-threshold" -> "Schwellwert von ${c.oldThreshold} auf ${c.threshold} setzen"
        "set-policy" -> "Richtlinie ändern: ${c.changes.size} " + if (c.changes.size == 1) "Einstellung" else "Einstellungen"
        "resolve-fork" -> "Abspaltung des Org-Logs auflösen: Zweig mit Eintrag ${c.seq} verwerfen"
        "" -> "Nicht lesbarer Vorschlag"
        else -> "Änderung vom Typ ${c.type.ifEmpty { c.kind }}, die diese Version nicht anzeigen kann"
    }

    fun details(c: ProposalChange): List<String> = when (c.kind) {
        "set-role", "remove-member" -> listOf("Konto-ID: ${c.accountId}")
        "add-member" -> listOf("Konto-ID: ${c.accountId}", "Erster Schlüssel: ${c.key}") +
            listOfNotNull("Das ist der Schlüssel, den dieses Gerät für das Konto kennt.".takeIf { c.keyState == "pinned" })
        "set-policy" -> c.changes.map(::setting)
        "resolve-fork" -> listOf("Hash des verworfenen Eintrags: ${c.hash}")
        else -> emptyList()
    }

    /** What speaks against a signature; null without anything. */
    fun warning(c: ProposalChange): String? = when (c.kind) {
        "add-member" -> when (c.keyState) {
            "pinned" -> null
            "unpinned" -> "Dieses Gerät kennt das Konto nicht."
            else -> "Das ist NICHT der Schlüssel, den dieses Gerät für das Konto kennt."
        }
        "set-role", "remove-member", "set-threshold", "set-policy", "resolve-fork" -> null
        else -> "Symbolon stimmt nur Änderungen zu, die es vollständig anzeigt. Aktualisiere Symbolon."
    }

    fun approvals(p: Proposal, zone: ZoneId = ZoneId.systemDefault()): String = listOfNotNull(
        "${p.approvers.size} von ${p.needed} Zustimmungen",
        p.approvers.ifEmpty { null }?.joinToString(", ", "zugestimmt: "),
        p.expiresAt.ifEmpty { null }?.let { "läuft ab am ${Texts.time(it, zone)}" },
    ).joinToString(" · ")

    fun forged(n: Int): String = (if (n == 1) "1 Zustimmung ließ sich nicht prüfen und zählt nicht" else
        "$n Zustimmungen ließen sich nicht prüfen und zählen nicht") + " (vom Server gefälscht oder wiederholt)"

    private val SETTINGS = mapOf(
        "share_links" to "Freigabe-Links",
        "share_link_max_days" to "Freigabe-Links: höchstens Tage",
        "share_link_max_views" to "Freigabe-Links: höchstens Abrufe",
        "min_client" to "Mindestversion (Richtlinienstufe)",
        "device_storage" to "Geräteschlüssel",
        "ssh_confirm" to "SSH-Schlüssel nur mit Bestätigung",
        "breach_check" to "Leak-Prüfung für Einträge der Organisation",
        "export" to "Export erlaubt",
        "admin_access" to "Admins sehen alle Tresore",
        "icons" to "Website-Icons",
        "idp.issuer" to "IdP-Anmeldung: Aussteller",
        "idp.client_id" to "IdP-Anmeldung: Client-ID",
        "idp.max_age" to "IdP-Anmeldung: höchstens alt (Sekunden)",
        "idp.group" to "IdP-Anmeldung: Gruppe",
        "optional" to "Für ältere Versionen nicht bindend",
    )

    /** The fixed values of the settings that have some; any other value stands as the core gives it. */
    private val VALUES = mapOf(
        "share_links" to mapOf("allow" to "erlaubt", "password" to "nur mit Passwort", "forbid" to "verboten"),
        "device_storage" to mapOf("any" to "beliebig", "hardware" to "nur in Hardware"),
        "icons" to mapOf("allow" to "erlaubt", "forbid" to "verboten"),
    ) + listOf("ssh_confirm", "breach_check", "export", "admin_access").associateWith { mapOf("true" to "ja", "false" to "nein") }

    fun settingName(key: String): String = SETTINGS[key] ?: "$key (dieser Version unbekannt)"

    fun settingValue(key: String, v: String): String = if (v.isEmpty()) "keine" else VALUES[key]?.get(v) ?: v

    /** A changed setting with its value before and after; one this version does not know by its key. */
    fun setting(c: PolicyChange): String =
        "${settingName(c.key)}: ${settingValue(c.key, c.old)} → ${settingValue(c.key, c.new)}"
}
