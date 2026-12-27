package space.symbolon.android.ui

import java.time.ZoneId
import space.symbolon.android.core.AccessRequest
import space.symbolon.android.core.OwnAccessRequest
import space.symbolon.android.core.WaitingChange

/** The German texts of access for a time, requests and releases, worded like the desktop app (ui/src/i18n/de-access.ts). */
object AccessTexts {
    const val END = "Zugriff gilt"
    const val END_HINT = "Danach endet er von selbst. Den Schlüssel des Tresors erneuert dann das nächste Gerät eines " +
        "Verwalters, das synchronisiert."
    const val END_OVER = "Dieses Ende ist schon vorbei. Wähle ein anderes."
    const val NO_END = "Dieser Zugriff gilt unbefristet. Auf Zeit geht nur für eine einzelne Person, die liest oder schreibt."

    fun end(e: End, zone: ZoneId = ZoneId.systemDefault()): String = when (e) {
        End.Never -> "unbefristet"
        is End.Days -> if (e.days == 1L) "1 Tag" else "${e.days} Tage"
        is End.At -> "bis ${Texts.time(e.time, zone)}"
    }

    // The id of a vault of an org.

    const val ID = "Kennung des Tresors"
    const val ID_HINT = "Wer in der Organisation ist, fragt damit Zugriff an. Für den Notfall braucht die Person auch das " +
        "Recht, das für sie eingerichtet ist. Halte die Kennung gedrückt, um sie zu kopieren."

    // The answer to a request.

    /** What a request asks for, and why. */
    fun wish(r: AccessRequest?, reason: String, zone: ZoneId = ZoneId.systemDefault()): String {
        val why = if (reason.isEmpty()) "Ohne Angabe eines Grundes." else "Grund: „$reason“"
        if (r == null) return why
        val until = if (r.unmatched) "" else ", " + end(if (r.until.isEmpty()) End.Never else End.At(r.until), zone)
        return "${SharingTexts.role(r.role)}$until. $why"
    }

    fun unmatched(name: String): String = "Dafür ist kein Notfallzugriff eingerichtet, oder einer mit einem anderen Recht. " +
        "$name kommt so nicht hinein. Gib den Zugriff selbst, oder sag $name, welches Recht eingerichtet ist."

    fun grantTitle(name: String): String = "$name zulassen?"
    fun grantBody(name: String, vault: String): String =
        "So hat $name für „$vault“ gefragt. Du kannst Recht und Ende ändern."
    const val ASKED_OVER = "Das gewünschte Ende ist schon vorbei."
    const val GRANT_CHANGED = "Diese Anfrage gibt es so nicht mehr. Es wurde nichts zugelassen. Hier steht, was jetzt offen ist."

    fun refuseQuestion(c: RefuseRequest): Triple<String, String, String> {
        val name = c.alert.name
        return if (c.alert.comesBySelf) {
            Triple("$name widersprechen?", "$name kommt jetzt nicht hinein. Der Notfallzugriff von $name endet auch für " +
                "später; du kannst ihn am Computer neu einrichten.", "Widersprechen")
        } else {
            Triple("Anfrage von $name ablehnen?", "Die Anfrage wird gelöscht. $name kann neu fragen.", "Ablehnen")
        }
    }

    fun denied(name: String): String = "Die Anfrage von $name ist abgelehnt."
    fun objected(name: String): String = "$name kommt nicht hinein."

    // The release of a waiting vault.

    const val RELEASE_BODY = "Diese Änderungen kann niemand mehr bestätigen, denn wer sie gemacht hat, verwaltet den Tresor " +
        "nicht mehr."
    const val RELEASED = "Der Tresor ist freigegeben."
    const val RELEASE_CHANGED = "Inzwischen wartet etwas anderes. Es wurde nichts freigegeben. Öffne „Freigeben …“ noch einmal."

    fun releaseTitle(vault: String): String = "„$vault“ freigeben?"
    fun entry(c: WaitingChange): String = "Nr. ${c.seq}: ${c.account} hat den Zugriff geändert (${c.type})"
    fun change(c: WaitingChange): String = "Nr. ${c.seq}: ${c.account} hat Einträge geändert"
    fun unseen(n: Long): String =
        (if (n == 1L) "1 Änderung" else "$n Änderungen") + " davon sieht dieses Gerät zum ersten Mal."
    fun releaseAsk(names: List<String>): String = "Frag ${names.joinToString(", ")} persönlich oder in einem Anruf, ob das " +
        "wirklich von dort stammt. Mit der Freigabe gilt es als angenommen."
    fun releaseAdmin(names: List<String>): String =
        "Freigeben kann nur ein anderer Verwalter des Tresors. Betroffen: ${names.joinToString(", ")}."

    // Asking for access.

    const val REQUEST = "Zugriff anfragen"
    const val REQUEST_BODY = "Für einen Tresor deiner Organisation, den du noch nicht siehst. Die Kennung bekommst du von " +
        "jemandem, der Zugriff hat."
    const val EMERGENCY = "Notfall"
    val WAYS = listOf(
        SharingTexts.Option("", "Ein Verwalter entscheidet", "Er sieht deine Anfrage in seinen Meldungen."),
        SharingTexts.Option(EMERGENCY, EMERGENCY, "Nur wenn dich ein Verwalter dafür benannt hat. Widerspricht niemand, kommt " +
            "der Zugriff nach der Wartezeit, sobald das Gerät eines Verwalters synchronisiert. Wähle das Recht, das für " +
            "dich eingerichtet ist."),
    )
    const val REASON = "Grund (sehen die Verwalter)"
    const val REASON_LONG = "Der Grund ist zu lang. Kürze ihn auf etwa 250 Zeichen."
    const val REQUESTED = "Angefragt. Sobald ein Verwalter zustimmt, erscheint der Tresor in der Übersicht."
    const val EMERGENCY_REQUESTED = "Angefragt. Widerspricht niemand, erscheint der Tresor nach der Wartezeit in der Übersicht."
    const val REQUEST_REFUSED = "Das geht nicht. Prüfe die Kennung des Tresors."
    const val OWN = "Deine offenen Anfragen"

    /** A request of the own account, one line per entry. */
    fun own(r: OwnAccessRequest, zone: ZoneId = ZoneId.systemDefault()): List<String> = listOf(
        listOfNotNull(EMERGENCY.takeIf { r.emergency }, SharingTexts.role(r.role),
            r.until.ifEmpty { null }?.let { end(End.At(it), zone) }).joinToString(" · "),
        r.reason,
    ).filter { it.isNotEmpty() }
}
