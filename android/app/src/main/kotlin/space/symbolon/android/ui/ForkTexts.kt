package space.symbolon.android.ui

import java.time.ZoneId
import space.symbolon.android.core.Approval
import space.symbolon.android.core.ForkChange
import space.symbolon.android.core.ForkFact
import space.symbolon.android.core.ForkSigner
import space.symbolon.android.core.LogChange
import space.symbolon.android.core.LogFork
import space.symbolon.android.core.ReuploadFailure

/** The German texts of a server that shows something else than this device knows, worded like the desktop app (ui/src/i18n/de-forks.ts). */
object ForkTexts {
    const val COMPARE = "Vergleichen …"
    const val LATER = "Später"
    const val GONE = "Der Server zeigt diese andere Fassung nicht mehr. Ob noch etwas offen ist, steht in den Meldungen."
    const val CHANGED = "Der Server zeigt inzwischen etwas anderes. Es wurde nichts entschieden. Vergleiche noch einmal, wenn die " +
        "Meldung noch da ist."
    const val ACCEPTED = "Dieses Gerät folgt jetzt der Fassung des Servers."
    const val SERVED = "Auf dem Server"

    // The account.

    const val ACCOUNT = "Zwei Fassungen deines Kontos"
    const val ACCOUNT_OWN = "Auf diesem Gerät"
    const val RESOLVE_HINT = "Weiter geht es nur mit der Fassung des Servers. Du klärst das mit einem Wiederherstellungscode. " +
        "Was du dort nicht kennst, entfernst du danach unter „Geräte und Konto“."
    const val RESOLVE_MORE = "Klären …"
    const val ACCOUNT_WAITS = "Dieses Gerät kann das nicht klären. Nimm ein Gerät, das du schon länger benutzt."
    const val ACCEPT_BODY = "Ein anderes Gerät hat die Fassung des Servers mit einem Wiederherstellungscode geklärt. Warst du das? " +
        "Dann fallen die Änderungen weg, die nur auf diesem Gerät stehen. Was du hier entfernt hast, bleibt auf diesem Gerät " +
        "trotzdem gesperrt."
    const val ACCEPT = "Ja, mitgehen"
    const val DECLINE = "Nein, so lassen"

    fun since(time: String): String =
        "Beide waren bis zum ${Texts.time(time)} gleich. Vergleiche mit deinen anderen Geräten: Welche Änderungen waren von dir?"

    fun changes(l: List<ForkChange>): List<String> =
        Texts.counted(l.map { signed(Texts.change(it.change), it.signers) }).ifEmpty { listOf("keine Änderung") }

    private fun signed(change: String, signers: String) = "$change · unterschrieben von $signers"

    const val RESOLVE = "Fassung des Servers bereinigen"
    const val RESOLVE_BODY = "Alle Schlüssel des Kontos werden erneuert. Deine anderen Geräte fragen danach einmal, ob sie mitgehen. " +
        "Steht dann noch ein Gerät in deinem Konto, das du nicht kennst oder schon einmal entfernt hattest, entferne es unter " +
        "„Geräte und Konto“."
    const val REMOVE_HINT = "Angehakt ist, was Änderungen unterschrieben hat, die wegfallen. Nimm den Haken weg, wo du das selbst warst."
    fun remove(s: ForkSigner): String = "${AccountTexts.kind(s.kind)} „${s.name}“ entfernen"
    const val CODE = "Wiederherstellungscode"
    const val WRONG_CODE = "Der Wiederherstellungscode stimmt nicht oder ist verbraucht."
    const val RESOLVE_NOW = "Bereinigen"
    const val RESOLVED = "Dein Konto ist bereinigt."

    // A vault or an org.

    fun logTitle(name: String): String = "Zwei Fassungen von „$name“"
    const val LOG_BODY = "Vergleiche mit den anderen Mitgliedern, bevor du entscheidest."
    const val LOG_OWN = "Nur auf diesem Gerät"
    const val CARRIED = "Das übernimmst du auf den Server"
    const val REPEAT = "Das müssen andere Verwalter nach der Zustimmung auf dem Server wiederholen"
    const val KEPT = "Diese Einschränkungen müssen weiter gelten (wird beim Mitgehen geprüft)"
    const val LOST = "Das gilt auf dem Server nicht"
    const val INCOMPLETE = "Die Änderungen an Einträgen auf dem Server sind beschädigt. Hier können welche fehlen."
    const val LOG_RESOLVE = "Fassung des Servers behalten"
    const val LOG_PROPOSE = "Fassung des Servers vorschlagen"
    const val LOG_RESOLVED = "Geklärt. Die anderen Mitglieder fragt ihr Gerät einmal, ob sie mitgehen."
    const val LOG_ACCEPT = "Mitgehen"
    const val LOG_WAITS = "Klären kann das nur jemand, der in beiden Fassungen Verwalter ist. Danach fragt dich dieses Gerät, ob du " +
        "mitgehst."

    fun heads(f: LogFork): String =
        "Stand auf diesem Gerät: ${f.ownHead}, auf dem Server: ${f.servedHead}. Welchen sehen die anderen?"

    fun resolvedBy(name: String): String = "Geklärt von $name. Frag dort auf einem anderen Weg nach, ob das stimmt."

    fun proposed(r: Approval): String =
        "Vorgeschlagen: ${r.approvals} von ${r.needed} haben zugestimmt. Danach vergleichst du hier noch einmal."

    /** An entry of the log; null for the server's version that has none of them. */
    fun entry(c: LogChange?, zone: ZoneId = ZoneId.systemDefault()): String =
        if (c == null) "Der Server kennt keine dieser Änderungen."
        else signed(type(c.type, c.subject), c.signers) + if (c.at.isEmpty()) "" else ", ${Texts.time(c.at, zone)}"

    private fun type(type: String, subject: String): String = when (type) {
        "grant" -> "$subject bekommt Zugriff"
        "set-role" -> "$subject bekommt eine andere Rolle"
        "revoke", "remove-member" -> "$subject entfernt"
        "rotate" -> "Schlüssel erneuert"
        "anchor" -> "Stand bestätigt"
        "breakglass" -> "Notfallzugriff eingerichtet"
        "end-breakglass" -> "Notfallzugriff beendet"
        "resolve-fork" -> "Fassungen geklärt"
        "add-member" -> "$subject aufgenommen"
        "set-group" -> "Gruppe geändert"
        "delete-group" -> "Gruppe gelöscht"
        "set-threshold" -> "Zahl der nötigen Zustimmungen geändert"
        "set-policy" -> "Regeln geändert"
        "set-ca" -> "SSH-Zertifizierungsstelle geändert"
        else -> "Änderung vom Typ $type"
    }

    /** What this device takes over: a role names what is left, a group who stays in it. */
    fun carried(f: ForkFact, org: Boolean): String = when {
        f.kind == "role" && f.detail.isEmpty() -> "${f.name} bekommt keinen Zugriff"
        f.kind == "group" -> "In der Gruppe „${f.detail}“ " + if (f.name.isEmpty()) "bleibt niemand" else "bleiben nur: ${f.name}"
        f.kind == "manager" -> "Die Gruppe „${f.detail}“ verwalten nur noch" + if (f.name.isEmpty()) " die Admins" else ": ${f.name}"
        f.kind == "policy" ->
            "Die Regel „${FamilyTexts.settingName(f.detail)}“ wird strenger: ${FamilyTexts.settingValue(f.detail, f.name)}"
        else -> fact(f, org)
    }

    /** What the server's version lacks: a role may be reduced only, a group names who was removed. */
    fun lost(f: ForkFact, org: Boolean): String = when {
        f.kind == "role" && f.detail.isEmpty() -> "${f.name} hat weniger Rechte"
        f.kind == "group" -> "${f.name} ist nicht mehr in der Gruppe „${f.detail}“"
        f.kind == "manager" -> "${f.name} verwaltet die Gruppe „${f.detail}“ nicht mehr"
        f.kind == "policy" -> "Die Regel „${FamilyTexts.settingName(f.detail)}“ ist strenger"
        else -> fact(f, org)
    }

    private fun fact(f: ForkFact, org: Boolean): String = when (f.kind) {
        "role" -> "${f.name} behält nur: ${if (org) FamilyTexts.role(f.detail) else SharingTexts.role(f.detail)}"
        "emergency" -> "Der Notfallzugriff von ${f.name} ist beendet"
        "only-own" -> "${f.name} hat Zugriff"
        "threshold" -> "${f.detail} Zustimmungen sind nötig"
        "underquorum" -> "Auf dem Server mit zu wenigen Zustimmungen: ${signed(type(f.detail, ""), f.name)}"
        else -> "Änderung vom Typ ${f.kind}"
    }

    /**
     * What there is to compare, by title. A resolution keeps what this device's version restricted (spec/03 FR-8): it is taken
     * over by this device, to be repeated by others, or the core checks it when the user follows. The rest of [LogFork.lost]
     * does not count there.
     */
    fun sides(f: LogFork): List<Pair<String, List<String>>> {
        val (gone, restricted) = f.lost.partition { it.kind == "only-own" || it.kind == "underquorum" }
        fun lines(l: List<ForkFact>) = l.map { lost(it, f.org) }
        return listOf(LOG_OWN to f.own.map { entry(it) }, SERVED to listOf(entry(f.served))) + when {
            f.resolved -> listOf(KEPT to lines(restricted), LOST to lines(gone))
            f.open -> listOf((if (f.proposes) REPEAT else CARRIED) to f.carried.map { carried(it, f.org) }, LOST to lines(gone))
            else -> listOf(LOST to lines(f.lost))
        }
    }

    /** What the server's version makes count although it may be wrong. */
    fun warnings(f: LogFork): List<String> = listOfNotNull(
        when (val n = f.forged.size) {
            0 -> null
            1 -> "Vorsicht: 1 Änderung am Zugriff trägt einen alten Schlüssel deines Kontos. $FORGER Sie gilt dann."
            else -> "Vorsicht: $n Änderungen am Zugriff tragen einen alten Schlüssel deines Kontos. $FORGER Sie gelten dann."
        },
    ) + f.readmitted.groupingBy { it.account }.eachCount().map { (name, n) ->
        if (n == 1) "1 Änderung von $name an Einträgen gilt dann wieder." else "$n Änderungen von $name an Einträgen gelten dann wieder."
    } + listOfNotNull(INCOMPLETE.takeIf { f.incomplete })

    /** Changes that this device does not use; "" without any. */
    fun suspect(n: Int): String = when (n) {
        0 -> ""
        1 -> "1 Änderung an Einträgen trägt einen alten Schlüssel deines Kontos. "
        else -> "$n Änderungen an Einträgen tragen einen alten Schlüssel deines Kontos. "
    }.let { if (it.isEmpty()) it else "$it$FORGER Dieses Gerät benutzt sie nicht. $STOPS" }

    private const val FORGER = "Ein Gerät, das du entfernt hast, kann sie gefälscht haben."
    private const val STOPS = "Der Tresor wartet dann, bis ein anderer Verwalter dich aus ihm entfernt."

    // An older backup.

    const val UPLOAD_LOST = "Fehlendes hochladen"
    const val UPLOAD_TITLE = "$UPLOAD_LOST?"
    const val UPLOAD = "Hochladen"
    const val UPLOAD_BODY = "Nur, wenn dein Betreiber dir gesagt hat, dass er eine Sicherung zurückgespielt hat.\n\n" +
        "Dieses Gerät lädt hoch, was der Server nicht mehr weiß: deine Geräte und wer Zugriff auf Tresore hat.\n\n" +
        "Einträge, die nach der Sicherung dazukamen oder sich änderten, kann es nicht wieder hochladen. Ihren Tresor " +
        "kannst du dann hier nur noch lesen."
    const val UPLOADED = "Hochgeladen"

    fun uploaded(n: Int): String =
        if (n == 1) "1 Änderung ist wieder auf dem Server." else "$n Änderungen sind wieder auf dem Server."

    fun failed(f: ReuploadFailure): String = "${f.name.ifEmpty { "Dein Konto" }}: ${AppViewModel.messageOf(f.code)}"

    /** Whether this device syncs again. */
    fun after(problem: String): String = when (problem) {
        "" -> "Dieses Gerät und der Server sind wieder auf demselben Stand."
        "integrity" -> "Dem Server fehlt noch etwas. Dieses Gerät zeigt dafür weiter seine eigene Kopie, nur zum Lesen. Sprich " +
            "mit deinem Betreiber."
        else -> AppViewModel.messageOf(problem)
    }
}
