package space.symbolon.android.ui

import java.time.ZoneId
import space.symbolon.android.core.EmergencyRequest
import space.symbolon.android.core.EmergencySetup
import space.symbolon.android.core.EmergencyTrust

/** The German texts of the emergency access, worded like the desktop app (ui/src/i18n/de-emergency.ts). */
object EmergencyTexts {
    const val TITLE = "Notfallzugang"
    const val HINT = "Menschen, denen du vertraust, können dein Konto gemeinsam öffnen, wenn dir etwas passiert. Du wirst " +
        "vorher gewarnt und kannst es stoppen."
    const val UNFINISHED = "Die Vertrauenspersonen haben ihre Anteile noch nicht. So hilft dir im Notfall niemand."
    const val FINISH = "Fertig einrichten"
    const val FINISHED = "Der Notfallzugang ist bereit."
    const val INCOMPLETE = "Der Server meldet mehr, als Symbolon liest. Hier kann etwas fehlen."
    const val REVOKED = "Der Notfallzugang ist aufgehoben."
    const val REQUESTED = "Angefragt. Sag den anderen Vertrauenspersonen Bescheid."
    const val APPROVED = "Dein Anteil ist freigegeben."
    const val CHANGED = "Der Server zeigt jetzt eine andere Anfrage. Es wurde nichts freigegeben."

    const val NEW_TITLE = "Notfallzugang einrichten"
    const val NEW_BODY = "Diese Personen können dein Konto gemeinsam öffnen, wenn du nicht rechtzeitig widersprichst. Allein " +
        "kann es keine."
    const val PEOPLE = "Vertrauenspersonen"
    const val MISSING = "Fehlt jemand? Vergleiche zuerst unter „Kontakte“ die Sicherheitsnummer."
    const val TOO_FEW = "Du brauchst mindestens zwei Kontakte mit geprüfter Sicherheitsnummer. Prüfe sie unter „Kontakte“."
    const val WAIT_HINT = "So lange kannst du eine Anfrage noch stoppen."

    const val TRUSTS = "Du bist Vertrauensperson"
    const val REQUEST = "Zugang anfragen …"
    const val REQUESTS = "Anfragen"
    private const val UNCHECKED = "Gerade nicht prüfbar"

    /** The phone does not open another account beside the own one. */
    private const val OPEN = "Genug Anteile sind da. Das Konto öffnest du in der Desktop-App oder mit der CLI."

    fun terms(s: EmergencySetup): String =
        "${of(s.threshold, s.trustees.size)} müssen zustimmen · ${days(s.waitDays)} Wartezeit"

    fun of(n: Int, total: Int): String = "$n von $total"

    fun days(n: Int): String = "$n Tage"

    fun trust(t: EmergencyTrust): String =
        if (t.threshold == 0) UNCHECKED else "${t.threshold} nötig · ${days(t.waitDays)} Wartezeit"

    fun request(r: EmergencyRequest): String = when (r.state) {
        "own" -> "${r.requester} möchte an dein Konto"
        "mine" -> "Deine Anfrage für das Konto von ${r.owner}"
        else -> "${r.requester} möchte an das Konto von ${r.owner}"
    }

    /** What the state of a request means for the user. */
    fun status(r: EmergencyRequest, zone: ZoneId = ZoneId.systemDefault()): List<String> = when (r.state) {
        "own" -> listOf("Bist du erreichbar, lehne ab.")
        "mine" -> listOfNotNull("${of(r.shares, r.needed)} Anteilen da", OPEN.takeIf { r.shares >= r.needed })
        "waiting" -> listOf("Freigeben kannst du ab ${Texts.time(r.releaseAt, zone)}")
        "ready" -> listOf("Die Wartezeit ist um.")
        "released" -> listOf("Du hast deinen Anteil freigegeben.")
        "unchecked" -> listOf("Die Anfrage lässt sich gerade nicht prüfen. Versuch es später noch einmal.")
        else -> listOf("Diese Anfrage ist nicht echt. Es gibt nichts freizugeben.")
    }

    fun tried(r: EmergencyRequest): String = "Ich habe versucht, ${r.owner} zu erreichen"

    /** The question before a step: title, text and the button that does it. */
    fun question(c: EmergencyConfirm, zone: ZoneId = ZoneId.systemDefault()): Triple<String, String, String> = when (c) {
        EmergencyConfirm.Revoke -> Triple("Notfallzugang aufheben?",
            "Danach kommt über deine Vertrauenspersonen niemand mehr in dein Konto. Offene Anfragen enden, und Symbolon " +
                "erneuert die Schlüssel deines Kontos.",
            "Aufheben")
        is EmergencyConfirm.Request -> c.trust.let {
            Triple("Zugang zum Konto von ${it.name} anfragen?",
                "${it.name} wird sofort gewarnt und kann ${days(it.waitDays)} lang widersprechen. Danach müssen die anderen " +
                    "Vertrauenspersonen zustimmen.",
                "Anfragen")
        }
        is EmergencyConfirm.Approve -> c.request.let {
            Triple("Anteil für ${it.requester} freigeben?",
                "${it.requester} möchte an das Konto von ${it.owner}. Du hast die Anfrage am ${Texts.time(it.seen, zone)} " +
                    "zuerst gesehen, die Wartezeit ist um.\n\nSprich vorher mit ${it.owner}, persönlich oder am Telefon. " +
                    "Geht es ${it.owner} gut, gib nichts frei.",
                "Freigeben")
        }
    }
}
