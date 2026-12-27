package space.symbolon.android.ui

import java.time.ZoneId
import space.symbolon.android.core.Contact
import space.symbolon.android.core.ContactCheck
import space.symbolon.android.core.ExposedItem
import space.symbolon.android.core.Holder
import space.symbolon.android.core.VaultAccess
import space.symbolon.android.core.VaultGroup
import space.symbolon.android.core.VaultMember
import space.symbolon.android.core.VaultRead

/** The German texts of vaults, contacts and sharing, worded like the desktop app (ui/src/i18n/de-sharing.ts, de-contacts.ts). */
object SharingTexts {
    const val ALL_ITEMS = "Alle Einträge"

    const val VAULT_BODY = "Ein Tresor bündelt Einträge, die dieselben Personen oder Programme benutzen."
    const val VAULT_NAME = "Diesen Namen gibt es schon, oder er enthält Zeichen, die nicht gehen (/ und @; bei " +
        "Programmen auch Leerzeichen)."

    /** A choice with its explanation. */
    class Option(val value: String, val title: String, val hint: String)

    val VAULT_KINDS = listOf(
        Option("shared", "Für Einträge", "Passwörter, Notizen, Dateien. Nur du hast Zugriff, bis du ihn teilst."),
        Option("secrets", "Für Programme", "Secrets für die CLI, Maschinen und KI-Agenten. Der Name steht in Verweisen, " +
            "darum ohne Leerzeichen."),
    )

    val ROLES = listOf(
        Option("read", "Nur lesen", "Sieht alle Einträge des Tresors."),
        Option("write", "Lesen und schreiben", "Kann Einträge auch anlegen, ändern und löschen."),
        Option("admin", "Verwalten", "Kann außerdem anderen Zugriff geben und entziehen, auch dir."),
    )

    /** The rights that can end by themselves. */
    val TIMED_ROLES = ROLES.filter { it.value != "admin" }

    fun role(role: String): String = ROLES.firstOrNull { it.value == role }?.title ?: role

    // Who holds a vault.

    const val READONLY = "Nur wer den Tresor verwaltet, kann den Zugriff ändern."
    const val ROLE_CHANGE = "Ein anderes Recht geben: Zugriff entziehen und neu hinzufügen."
    const val ADD = "Person oder Gruppe hinzufügen"
    const val REMOVE = "Zugriff entziehen"
    const val REMOVED = "Der Zugriff ist entzogen."

    fun accessTitle(vault: String): String = "Zugriff auf „$vault“"

    fun accessSummary(a: VaultAccess): String =
        (if (a.owner.isEmpty()) "Der Tresor gehört dir. " else "Der Tresor gehört ${a.owner}. ") + when (a.members.size) {
            0 -> "Außer dir hat niemand Zugriff."
            1 -> "Außer dir hat 1 Person Zugriff."
            else -> "Außer dir haben ${a.members.size} Personen Zugriff."
        }

    fun machines(n: Int): String = (if (n == 1) "1 Maschine liest diesen Tresor. " else "$n Maschinen lesen diesen Tresor. ") +
        "Solange das so ist, lässt er sich nicht mit Personen teilen."

    fun pin(pin: String): String = when (pin) {
        "verified" -> "geprüft"
        "seen" -> "nur gesehen"
        else -> "nicht geprüft"
    }

    fun memberRole(m: VaultMember, zone: ZoneId = ZoneId.systemDefault()): String =
        role(m.role) + if (m.until.isEmpty()) "" else " bis ${Texts.time(m.until, zone)}"

    /** The groups through which an account may hold the vault; null without one. */
    fun via(m: VaultMember, groups: List<VaultGroup>): String? =
        groups.filter { m.id in it.holding }.ifEmpty { null }?.joinToString(", ", "in der Gruppe ") { it.name }

    fun name(h: Holder): String = when (h) {
        is VaultMember -> h.name
        is VaultGroup -> "Gruppe ${h.name}"
    }

    fun groupHolding(g: VaultGroup): String =
        if (g.holding.size == 1) "1 Person mit Zugriff" else "${g.holding.size} Personen mit Zugriff"

    // Adding a person or a group.

    const val ADD_BODY = "Der Zugriff gilt für alle Einträge des Tresors, auch für spätere."
    const val ADD_NOBODY = "Es gibt niemanden zum Hinzufügen. Lege zuerst einen Kontakt an."
    const val ADD_REFUSED = "Das geht noch nicht. Teilen kannst du nur mit Personen aus einer gemeinsamen Organisation. " +
        "Gehört der Tresor oder die Gruppe einer Organisation, vergleiche außerdem unter „Kontakte“ die Sicherheitsnummern " +
        "der Personen, die sie verwalten."
    const val KEY_CHANGED = "Der Server zeigt jetzt einen anderen Schlüssel. Es wurde nichts geteilt. Öffne „Kontakte“ und " +
        "wähle dort „Beim Server prüfen“."

    const val ACCESS_CHANGED = "Währenddessen hat sich etwas geändert. Es wurde nichts geteilt. Prüfe die Auswahl noch einmal."

    fun added(name: String, vault: String): String = "$name hat jetzt Zugriff auf „$vault“."

    /** The warning about those of [h] who would get access without a compared safety number; null if there are none. */
    fun unverified(h: Holder): String? {
        val people = when (h) {
            is VaultMember -> listOf(h)
            is VaultGroup -> h.people.filter { it.id !in h.holding }
        }.filter { it.pin != "verified" }
        if (people.isEmpty()) return null
        return "Du hast die Sicherheitsnummer von ${people.joinToString(", ") { it.name }} noch nicht verglichen. Ohne " +
            "Vergleich könnte der Server dir einen falschen Schlüssel geben."
    }

    fun choice(h: Holder): String = name(h) + if (h is VaultGroup) " (${h.org}, ${h.people.size})" else ""

    fun groupMember(m: VaultMember, g: VaultGroup): String =
        "${m.name} · ${pin(m.pin)}" + if (m.id in g.holding) " · hat schon Zugriff" else ""

    // Removing somebody.

    fun unshareQuestion(c: Confirm.Unshare): Triple<String, String, String> {
        val name = name(c.who)
        val changes = c.preview.changes
        val body = listOfNotNull(
            "Den Zugriff verlieren: ${c.people.joinToString(", ") { it.name }}.".takeIf { c.who is VaultGroup },
            "Der Schlüssel des Tresors wird erneuert: Was ab jetzt gespeichert wird, bleibt $name verborgen. Was schon " +
                "darin steht, kann $name bereits kennen.",
        ) +
            c.people.filter { it.role == "admin" }.map { "${it.name} kann diesen Tresor verwalten." } +
            listOfNotNull(
                "Ob noch Änderungen auf eine Bestätigung warten, ließ sich nicht prüfen.".takeIf { c.preview.unknown },
                changes.ifEmpty { null }?.joinToString("\n",
                    "Diese Änderungen warten noch auf eine Bestätigung und gelten danach als angenommen:\n") {
                    "• Änderung ${it.seq} von ${it.account}"
                },
            ) +
            changes.map { it.account }.distinct().map { "Frag $it vorher, ob diese Änderungen wirklich von $it sind." }
        return Triple("$name den Zugriff entziehen?", body.joinToString("\n\n"), REMOVE)
    }

    fun removedBody(r: Removed): String = when (r.items.size) {
        0 -> "Im Tresor war kein Eintrag."
        1 -> "1 Eintrag war lesbar. Ändere das Passwort, wenn ${r.name} es nicht mehr kennen soll:"
        else -> "${r.items.size} Einträge waren lesbar. Ändere die Passwörter, die ${r.name} nicht mehr kennen soll:"
    }

    /** What to do about an SSH key that was readable (spec/09 SA-17); null for any other item. */
    fun exposedKey(e: ExposedItem): String? = when {
        e.type != "ssh-key" -> null
        e.keyType.isEmpty() -> "SSH-Schlüssel, der sich nicht lesen ließ: durch einen neuen ersetzen und den alten aus " +
            "jeder authorized_keys entfernen."
        else -> "SSH-Schlüssel (${e.keyType}, ${e.fingerprint}): durch einen neuen ersetzen und diese Zeile aus jeder " +
            "authorized_keys entfernen:"
    }

    // The server's access records.

    const val READS = "Wer hat was abgerufen?"
    const val READS_HINT = "Die letzten Abrufe laut Server. Symbolon kann sie nicht nachprüfen."
    const val READS_EMPTY = "Der Server nennt keine Abrufe."

    /** Titles named per line; a sync reads every new item at once. */
    private const val TITLES = 5

    /** The records, one line per reader and minute. */
    fun readLines(reads: List<VaultRead>, zone: ZoneId = ZoneId.systemDefault()): List<String> {
        val lines = mutableListOf<Pair<String, MutableSet<String>>>()
        for (r in reads) {
            val head = "${Texts.time(r.at, zone)} ${if (r.machine) "Maschine ${r.who}" else r.who}"
            if (lines.lastOrNull()?.first != head) lines += head to mutableSetOf()
            lines.last().second += when (r.kind) {
                "item" -> r.title
                "attachment-chunk" -> "Teil einer Datei"
                "vault-envelope", "machine-envelope" -> "Schlüssel des Tresors"
                else -> "etwas, das diese Version nicht kennt"
            }
        }
        return lines.map { (head, what) ->
            val more = what.size - TITLES
            "$head: ${what.take(TITLES).joinToString(", ")}" + when {
                more <= 0 -> ""
                more == 1 -> " und 1 weiterer"
                else -> " und $more weitere"
            }
        }
    }

    // Contacts and their safety numbers.

    const val CONTACTS = "Kontakte"
    const val CONTACTS_HINT = "Konten, mit denen du Tresore oder eine Organisation teilst. Prüfe die Sicherheitsnummer, " +
        "bevor du etwas Wichtiges teilst: Nur so merkst du, wenn ein Server dir einen fremden Schlüssel unterschiebt."
    const val CONTACTS_EMPTY = "Noch keine Kontakte. Sie entstehen, wenn du jemanden hinzufügst, etwas teilst oder einer " +
        "Organisation beitrittst."
    const val NEW_CONTACT = "Neuer Kontakt"
    const val NEW_CONTACT_BODY = "Danach zeigt Symbolon die Sicherheitsnummer. Vergleicht sie persönlich oder in einem Anruf."
    const val VERIFY_BODY = "Vergleicht die Nummer persönlich oder in einem Anruf, bei dem ihr euch an der Stimme erkennt. " +
        "Eine Nachricht über einen anderen Weg reicht nicht."
    const val VERIFY_DONE = "Diese Nummer hast du schon mit dem Kontakt verglichen."

    fun contactFailed(name: String): String = "„$name“ lässt sich nicht hinzufügen. Stimmt der Kontoname? Der Server zeigt " +
        "dir ein Konto erst, wenn ihr in derselben Organisation seid oder einen Tresor teilt."

    fun contactAction(c: Contact): String = if (c.pin == "verified") "Nummer zeigen" else "Prüfen"

    /** Not a typo: the server resolves the name of a contact to another account. */
    fun otherAccount(name: String): String = "Du hast schon einen Kontakt mit dem Namen „$name“, aber der Server nennt dafür " +
        "jetzt ein anderes Konto. Das kann ein Angriff sein. Es wurde nichts hinzugefügt. Frag $name persönlich oder in " +
        "einem Anruf, ob es ein neues Konto gibt."

    fun mismatch(name: String): String =
        "Die Nummern stimmen nicht überein. Teile nichts mit $name, bis ihr den Grund kennt, und prüft noch einmal."

    /** What the check at the server found, one paragraph per entry; the first is a warning unless nothing changed. */
    fun check(c: ContactCheck, name: String): List<String> = when (c.status) {
        "current" -> listOf("Der Server zeigt das Konto von $name so, wie dieses Gerät es kennt.")
        "forked" -> listOf(
            "Das Konto-Log von $name hat sich ab Eintrag ${c.forkSeq} gegabelt. Bis du entscheidest, erkennt dieses Gerät " +
                "nichts von $name an und teilt nichts mit $name.",
            if (c.resolution.isEmpty()) {
                "Der Server zeigt keine gültige Auflösung. Teile nichts mit $name und frag nach, was passiert ist."
            } else {
                "Der Server zeigt eine Auflösung (Eintrag ${c.resolutionSeq}, ${c.resolution.take(16)}), die gegen deinen " +
                    "Pin standhält. Frag $name persönlich oder in einem Anruf, ob $name einen Fork des eigenen Kontos " +
                    "aufgelöst hat. Nur dann setz den Pin um."
            },
        )
        "key-changed" -> listOf("Der Server zeigt für $name einen anderen Schlüssel. Das ist ein Angriff oder ein neues " +
            "Konto. Teile nichts, bis $name dir die neue Nummer bestätigt.")
        else -> listOf("Das Konto-Log von $name hat sich gegabelt, und dieses Gerät kann den Fork nicht vergleichen. Neu " +
            "anpinnen geht nur, wenn $name dir die Nummer bestätigt.")
    }

    /** A safety number in rows of three groups, to read aloud. */
    fun numberRows(number: String): String = number.split(" ").chunked(3).joinToString("\n") { it.joinToString("  ") }

    /** The same for TalkBack: digit by digit, not as numbers of five digits. */
    fun spokenNumber(number: String): String = number.split(" ").joinToString(", ") { it.toList().joinToString(" ") }
}
