package space.symbolon.android.ui

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.KeptItem
import space.symbolon.android.core.SetupAgain
import space.symbolon.android.core.StayingItem
import space.symbolon.android.core.TransferTarget
import space.symbolon.android.core.TrashPlan

/** The texts of selecting several items, and of moving, copying and deleting them, as the desktop app says them. */
object TransferTexts {
    const val FAVORITES = "Zu den Favoriten hinzugefügt."
    const val OPEN = "Verschieben oder kopieren"
    const val READ_ONLY = "Diese Einträge darfst du nur lesen, deshalb geht nur Kopieren."
    const val READERS_BODY = "Auch Passkeys, Einmalcodes, Notizen und Anhänge."
    const val LOSERS_BODY = "Im Papierkorb dort bleiben sie noch 30 Tage lesbar. Wer sie gelesen hat, kennt die Passwörter " +
        "vielleicht: Ändere sie, wenn das nicht so bleiben soll."
    const val COPY_NOTE = "Eine Kopie ändert sich nicht mit, wenn das Original geändert wird."
    const val NO_VAULT = "Du hast noch keinen anderen Tresor"
    const val NO_VAULT_BODY = "Lege einen an, zum Beispiel für die Familie. Danach kannst du Einträge dorthin verschieben."
    const val FULL = "Der Speicher auf dem Server ist voll. Leere zuerst den Papierkorb."

    private val day = DateTimeFormatter.ofPattern("dd.MM.yyyy")

    private fun n(count: Int) = if (count == 1) "1 Eintrag" else "$count Einträge"

    /** "Bob, Carol und Dave". */
    fun list(names: List<String>): String =
        if (names.size < 2) names.joinToString() else names.dropLast(1).joinToString() + " und " + names.last()

    private fun quoted(names: List<String>) = list(names.map { "„$it“" })

    fun dropped(count: Int) = if (count == 1) "1 Eintrag abgewählt, weil die Liste ihn nicht mehr zeigt" else
        "$count Einträge abgewählt, weil die Liste sie nicht mehr zeigt"

    fun reason(r: String): String = when (r) {
        "there" -> "liegt schon dort"
        "read-only" -> "nur lesen"
        "no-copies" -> "die Organisation erlaubt es nicht"
        "stopped" -> "der Tresor ist angehalten"
        else -> "kennt diese Version nicht"
    }

    fun stays(list: List<StayingItem>) = "Bleibt, wo es ist: " + list.joinToString { "„${it.title}“ (${reason(it.reason)})" }

    // The trash.

    fun trashed(count: Int) = if (count == 1) "1 Eintrag liegt im Papierkorb." else "$count Einträge liegen im Papierkorb."

    fun kept(list: List<KeptItem>) =
        "Nicht alles kam in den Papierkorb. " + list.joinToString(" ") { "„${it.title}“: ${AppViewModel.messageOf(it.code)}" }

    fun nothingToTrash(list: List<StayingItem>) = "Nichts davon kann in den Papierkorb. " + stays(list)

    fun question(c: TrashConfirm): Triple<String, String, String> {
        val p: TrashPlan = c.plan
        val lines = listOfNotNull(
            "Gelöscht werden ${list(p.sources.map { "${it.count} aus „${it.name}“" })}. Zurückholen geht 30 Tage lang, einzeln.",
            p.losers.takeIf { it.isNotEmpty() }?.let {
                "${list(it)} ${if (it.size == 1) "hat" else "haben"} die geteilten Einträge danach auch nicht mehr."
            },
            p.stays.takeIf { it.isNotEmpty() }?.let(::stays),
        )
        return Triple("${n(p.items.size)} in den Papierkorb?", lines.joinToString("\n\n"), "${p.items.size} in den Papierkorb")
    }

    // Before.

    fun title(count: Int) = "${n(count)} verschieben oder kopieren"

    /** The button names how many and where; before the choice only what. */
    fun go(move: Boolean, t: TransferTarget?): String {
        val what = if (move) "verschieben" else "kopieren"
        val count = t?.steps?.sumOf { it.size } ?: return what.replaceFirstChar(Char::uppercase)
        return if (count == 1) "Nach „${t.name}“ $what" else "$count nach „${t.name}“ $what"
    }

    private fun machines(count: Int) = if (count == 1) "1 Dienst" else "$count Dienste"

    /** Who reads the vault now, or why nothing can go there. */
    fun audience(t: TransferTarget): String = if (t.blocked.isNotEmpty()) reason(t.blocked) else listOfNotNull(
        if (t.readers.isNotEmpty()) "${t.readers.size + 1} Personen" else "nur du".takeIf { t.machines == 0 },
        machines(t.machines).takeIf { t.machines > 0 },
    ).joinToString(" · ")

    /** Who reads the items then, "" for nobody else. */
    fun readers(t: TransferTarget): String {
        val names = t.readers.map { it.name } + listOfNotNull(machines(t.machines).takeIf { t.machines > 0 })
        if (names.isEmpty()) return ""
        return "${list(names)} ${if (t.readers.size + t.machines == 1) "kann" else "können"} danach alles in diesen Einträgen lesen"
    }

    /** How the items moved into the vault can be lost again. */
    fun limits(t: TransferTarget): List<String> = listOfNotNull(
        when {
            t.owner.isEmpty() -> null
            t.ofOrg -> "Der Tresor gehört der Organisation „${t.owner}“. Nimmt sie dir den Zugriff, hast du sie nicht mehr."
            else -> "Der Tresor gehört ${t.owner}. Nimmt ${t.owner} dir den Zugriff, hast du sie nicht mehr."
        },
        t.until.ifEmpty { null }?.let { "Dein Zugriff endet am ${day.format(Instant.parse(it).atZone(ZoneId.systemDefault()))}." },
        "Aus diesem Tresor bekommst du sie nicht wieder heraus.".takeIf { t.noReturn },
    )

    fun losers(names: List<String>) = "${list(names)} ${if (names.size == 1) "hat" else "haben"} diese Einträge danach nicht mehr"

    fun setup(s: List<SetupAgain>) = "Danach neu einrichten: " + list(s.map {
        when (it.kind) {
            "agent" -> "KI-Agent „${it.name}“"
            "ssh-key" -> "SSH-Schlüssel „${it.name}“"
            "auto-type" -> "eigene Ausfüll-Reihenfolge von „${it.name}“"
            else -> "Dienste, die „${it.name}“ lesen"
        }
    }) + "."

    fun versions(t: TransferTarget) = "Ältere Versionen bleiben 30 Tage im Papierkorb von ${quoted(t.sources.map { it.name })}."

    /** Who can let themselves into the vault, "" for nobody. */
    fun emergency(t: TransferTarget) = if (t.emergency.isEmpty()) "" else "Zugriff im Notfall: ${list(t.emergency)}."

    /** Why the user is asked again; [now] is the vault of [before], null if it is gone. */
    fun changed(before: TransferTarget, now: TransferTarget?): String {
        val added = now?.readers.orEmpty().filter { it.id !in before.shown }.map { it.name }
        return when (added.size) {
            0 -> "Eben hat sich etwas geändert. Sieh es dir noch einmal an."
            1 -> "Seit eben liest auch ${added[0]} mit."
            else -> "Seit eben lesen auch ${list(added)} mit."
        }
    }

    /** How far it got in the [vault] of before. */
    fun waiting(t: TransferState, vault: String): String {
        val there = t.places.values.filter { it.vault == vault }
        val done = there.count { it.place == "target" }
        val copied = there.any { it.copied }
        return listOfNotNull(
            "$done von ${done + t.open.size} sind schon in „$vault“, der Rest wartet.".takeIf { done > 0 },
            "Kopien können schon in „$vault“ liegen.".takeIf { copied },
            "Es wurde noch nichts übertragen.".takeIf { done == 0 && !copied },
        ).joinToString(" ")
    }

    // While it runs, and after.

    fun running(move: Boolean, vault: String) = "Wird nach „$vault“ ${if (move) "verschoben" else "kopiert"}"

    fun interrupted(move: Boolean) = if (move) {
        "Das Verschieben wurde unterbrochen. Was fehlt, liegt noch am alten Ort. Sieh bei Einträgen mit Anhang erst im neuen " +
            "Tresor nach."
    } else {
        "Das Kopieren wurde unterbrochen. Die Originale sind unverändert. Sieh im neuen Tresor nach, was schon da ist."
    }

    fun done(count: Int, vault: String) = if (count == 1) "1 Eintrag ist jetzt in „$vault“" else "$count Einträge sind jetzt in „$vault“"

    /** Why the transfer broke off, "" if the notes say it all. */
    fun broke(code: ErrorCode?): String = when (code) {
        null, ErrorCode.SAVED_UNREAD -> ""
        ErrorCode.STORAGE_FULL -> FULL
        else -> AppViewModel.messageOf(code).replace(" Es wurde nichts gespeichert.", "")
    }

    /** What became of some items: a [title] with their number, and their names with the next step. [good]: nothing to do. */
    data class Note(val title: String, val text: String, val good: Boolean = false)

    private fun names(l: List<TransferState.Item>) = quoted(l.map { it.title })

    private fun verb(c: Int, one: String, other: String) = n(c) + if (c == 1) " $one" else " $other"

    fun outcome(t: TransferState): List<Note> {
        val rest = t.items.filter { it.id in t.open && (t.places[it.id]?.place ?: "source") == "source" }
        return t.places.values.map { it.vault }.distinct().flatMap { outcome(t, it) } + listOfNotNull(rest.ifEmpty { null }?.let {
            Note(verb(it.size, "liegt noch am alten Ort", "liegen noch am alten Ort"), names(it))
        })
    }

    private fun outcome(t: TransferState, vault: String): List<Note> {
        fun note(place: String, f: (Int, List<TransferState.Item>) -> Note): Note? {
            val these = t.items.filter { i -> t.places[i.id]?.let { it.place == place && it.vault == vault } == true }
            return if (these.isEmpty()) null else f(these.size, these)
        }
        return listOfNotNull(
            note("target") { c, _ -> Note(done(c, vault), "", good = true) },
            note("newer") { c, l ->
                Note(verb(c, "liegt jetzt in beiden Tresoren", "liegen jetzt in beiden Tresoren"),
                    "${names(l)}\nSie wurden gerade auf einem anderen Gerät geändert. Die neuere Fassung liegt in " +
                        "${quoted(l.map { it.vault }.distinct())}, die ältere in „$vault“.")
            },
            note("both") { c, l ->
                Note(verb(c, "liegt jetzt in beiden Tresoren", "liegen jetzt in beiden Tresoren"),
                    "${names(l)}\nDie Kopie ist fertig, das Original ließ sich nicht entfernen.")
            },
            note("unknown") { c, l ->
                Note(verb(c, "liegt wahrscheinlich schon in „$vault“", "liegen wahrscheinlich schon in „$vault“"),
                    "${names(l)}\nDie Antwort des Servers kam nicht an. Sieh dort nach.")
            },
            note("gone") { c, l ->
                Note(verb(c, "liegt nicht mehr am alten Ort", "liegen nicht mehr am alten Ort"), "${names(l)}\nSieh auch im Papierkorb nach.")
            },
        )
    }
}
