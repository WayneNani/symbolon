package space.symbolon.android.ui

import java.time.ZoneId
import space.symbolon.android.core.AccountHistory
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.Deletion
import space.symbolon.android.core.DeviceInfo
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.PastAuthority
import space.symbolon.android.core.RequestLinkInfo
import space.symbolon.android.core.SecurityReport
import space.symbolon.android.core.Submission

/** The German texts of the setup, the own account and its requests, worded like the desktop app (de-account.ts, de-links.ts). */
object AccountTexts {
    // Setup.

    const val WELCOME = "Wie möchtest du dieses Handy einrichten?"
    const val KEYS_ARISE = "Deine Schlüssel entstehen auf diesem Handy. Bitte lass die App offen."
    const val PAIR = "Ich habe Symbolon schon auf einem Gerät"
    const val CREATE = "Ich bin neu hier"
    const val RECOVER = "Ich habe nur meine Wiederherstellungscodes"
    const val KEY = "Ich habe einen Security Key"
    const val PAIR_BODY = "Dieses Handy wird ein neues Gerät deines Kontos. Öffne zuerst auf dem anderen Gerät „Gerät " +
        "hinzufügen“."
    const val CREATE_BODY = "Dieses Handy wird das erste Gerät deines Kontos. Das Konto entsteht erst, wenn du deine " +
        "Wiederherstellungscodes aufgeschrieben hast."
    const val RECOVER_BODY = "Mit einem Code von deinem Blatt holst du dein Konto auf dieses Handy. Server und Konto stehen " +
        "auch darauf."
    const val RPID = "Domain der Passkeys"
    const val RPID_CREATE = "Leer lassen, außer der Betreiber nennt eine eigene. Sie gilt für das Konto auf Dauer."
    const val RPID_RECOVER = "Sie steht auf deinem Blatt. Bei symbolon.space kannst du das Feld leer lassen."

    const val RPID_KEY = "Bei symbolon.space kannst du das Feld leer lassen. Sonst nennt sie dir der Betreiber."

    const val CREATED = "Dein Konto ist angelegt."
    const val CREATE_DROPPED = "Kein Code stimmte. Es wurde kein Konto angelegt, und die Codes gelten nicht. Beginne neu."
    const val CREATE_INVALID = "Das geht so nicht. Der Server beginnt mit https://, und er braucht eine gültige Einladung."
    const val CREATE_REFUSED = "Der Server hat das Konto nicht angelegt, und die Codes gelten nicht. Prüfe die Einladung und " +
        "nimm sonst einen anderen Kontonamen."
    const val RECOVER_INVALID = "Das geht so nicht. Prüfe Server und Kontoname; der Server beginnt mit https://."
    const val CODE_INVALID = "Dieser Code passt nicht. Vertippt oder schon benutzt? Versuch es noch einmal oder nimm einen anderen."
    const val RECOVER_ENDED = "Die Wiederherstellung ist abgebrochen. Beginne neu."
    const val MATCHES = "Stimmt mit meinem Blatt überein"
    const val DIFFERS = "Stimmt er nicht, brich ab: Der Server zeigt dir dann ein anderes Konto."
    const val AFTERWARDS = "Danach fehlt dir kein Eintrag. Lege neue Codes an, der benutzte gilt nicht mehr."

    // Security keys.

    const val KEY_SIGN_IN = "Mit Security Key anmelden"
    const val KEY_BODY = "Der Security Key muss schon in deinem Konto eingetragen sein."
    const val KEY_ADD = "Security Key hinzufügen"
    const val KEY_ADD_BODY = "Mit dem Security Key kommst du auf jedem neuen Gerät wieder in dein Konto, auch ohne Codes. " +
        "Dieses Handy entsperrt er nicht."
    const val KEY_PLUG = "Steck den Security Key ein. Das geht nur per USB: mit USB-C, oder mit USB-A und Adapter."
    const val KEY_ALLOW = "Android fragt, ob Symbolon den Security Key nutzen darf. Erlaube es."
    const val KEY_TOUCH = "Berühre jetzt den Security Key."
    const val KEY_TOUCH_TWICE = "Berühre jetzt den Security Key. Er blinkt zweimal: einmal zum Eintragen, einmal zur Probe."
    const val KEY_PIN = "PIN des Security Keys"

    /** Android hides its keyboard while a key is plugged in that it takes for one. */
    const val KEY_KEYBOARD = "Keine Bildschirmtastatur? Zieh den Security Key ab, tippe die PIN und steck ihn wieder ein, bevor du " +
        "auf „Weiter“ tippst."
    const val KEY_ENDING = "Wird abgebrochen …"
    const val KEY_MISSING = "Kein Security Key gefunden. Steckt er richtig? Bei manchen Handys muss man " +
        "USB-Geräte erst in den Einstellungen unter „OTG“ einschalten."
    const val KEY_DENIED = "Ohne deine Erlaubnis kann Symbolon den Security Key nicht nutzen. Tippe auf „Weiter“, dann fragt " +
        "Android noch einmal."
    const val KEY_ENDED = "Die Anmeldung ist abgebrochen. Beginne neu."
    const val KEY_ADDED = "Der Security Key ist eingetragen."
    const val KEY_CUT_OFF = "Symbolon wurde beim Eintragen gesperrt. Sieh nach dem Entsperren nach, ob der Security Key in der " +
        "Liste steht."

    /** The core does not know why a key broke off, as when it was unplugged. */
    fun keyProblem(e: BackendException): String =
        AppViewModel.messageOf(if (e.code == ErrorCode.UNKNOWN) BackendException(ErrorCode.SECURITY_KEY) else e)

    // Recovery codes.

    const val CODES = "Deine Wiederherstellungscodes"
    const val CODES_BODY = "Schreib sie auf Papier. Sie sind der einzige Weg zurück, wenn das Handy weg ist. Sie stehen nur " +
        "jetzt hier."
    const val CODES_SHEET = "Das gehört mit aufs Blatt"
    const val CODES_WARNING = "Wer einen Code hat, kommt in dein Konto. Bewahre das Blatt sicher auf."
    const val CODES_TRY = "Tippe einen der Codes zur Probe ein"
    const val CODES_NONE = "Kein Code gilt mehr. Sind alle Geräte weg, kommst du nicht zurück."
    const val CODES_STORED = "Die neuen Codes gelten."
    const val CODES_KEPT = "Die gezeigten Codes gelten nicht. Es bleibt bei den bisherigen."
    const val CODES_LOCKED = "Symbolon hat die neuen Codes beim Sperren verworfen: Sie gelten nicht. Es bleibt bei den " +
        "bisherigen."

    /** The code was right, but the call broke off: the core may have replaced the codes or finish it later. */
    const val CODES_OPEN = "Ob die neuen Codes schon gelten, ist offen. Bewahre beide Blätter auf und lege später noch einmal " +
        "neue Codes an."

    fun replaces(n: Int): String = "Danach ${if (n == 1) "gilt der bisherige Code" else "gelten die $n bisherigen Codes"} nicht mehr."

    fun wrongCode(left: Int): String = "Das ist keiner der Codes. Noch $left ${if (left == 1) "Versuch" else "Versuche"}."

    fun codes(r: SecurityReport): String =
        r.recoveryCodes.let { "${it.remaining} von ${it.total} Codes ${if (it.total == 1) "gilt" else "gelten"}" }

    // The confirmation without another device (confirm.history.*).

    const val READS_ONLY = "Dieses Gerät kann nur lesen, bis du es bestätigst."
    const val CONFIRMED = "Dieses Gerät ist bestätigt."
    const val ALONE = "Kein anderes Gerät mehr …"
    const val ALONE_TITLE = "Ohne anderes Gerät bestätigen"
    const val ALONE_BODY = "Das alles hatte je Zugriff auf dein Konto, so wie der Server es zeigt. Geh es durch: Nur du merkst, " +
        "wenn etwas nicht stimmt."
    const val RECOGNISED = "Ich erkenne alles wieder, auch was entfernt wurde."
    const val DOUBT = "Kennst du etwas nicht, brich ab: Jemand anderes könnte Zugriff haben. Stell das Konto nur mit einem Code " +
        "oder Gerät wieder her, das du noch selbst hast."
    const val HISTORY_CHANGED = "Inzwischen gibt es einen neuen Stand. Geh die Liste noch einmal durch."

    /** What the transparency log says about the history, null if there is nothing to say. */
    fun verdict(h: AccountHistory): String? = when (h.own) {
        "exact" -> null
        "unwitnessed" -> "Das Transparenzprotokoll enthält diesen Stand, aber noch kein Zeuge hat ihn gegengezeichnet."
        "contradicted" -> "Das Transparenzprotokoll widerspricht dem Server. Bestätige nichts und frag den Betreiber des Servers."
        else -> "Das Transparenzprotokoll ist gerade nicht prüfbar. Ohne diese Prüfung geht es nicht, versuch es später noch " +
            "einmal."
    }

    fun past(a: PastAuthority): String = if (a.count > 1) "${a.name} (${a.count} Stück)" else a.name

    fun kind(kind: String): String = when (kind) {
        "device" -> "Gerät"
        "passkey" -> "Passkey"
        "recovery" -> "Wiederherstellungscode"
        "emergency" -> "Notfallzugang"
        else -> kind
    }

    fun added(a: PastAuthority, zone: ZoneId = ZoneId.systemDefault()): String =
        "${kind(a.kind)} · seit ${Texts.time(a.addedAt, zone)}" + if (a.addedBy.isEmpty()) "" else ", hinzugefügt von „${a.addedBy}“"

    // Devices and account.

    const val DEVICES = "Geräte und Konto"
    const val REMOVE_CUT_OFF = "Symbolon wurde beim Entfernen gesperrt. Sieh nach dem Entsperren nach, ob das Gerät noch in der " +
        "Liste steht."
    const val REMOVED = "Entfernt. Dein Konto hat neue Schlüssel."
    const val DELETED = "Dein Konto ist gelöscht."
    const val DELETED_NOT_HERE = "Dein Konto ist gelöscht. Auf dem Handy sind Reste geblieben: Lösche in den Android-Einstellungen " +
        "die Daten der App Symbolon."
    const val NOT_DELETED = "Symbolon wurde vorher gesperrt. Dein Konto gibt es noch."

    fun device(d: DeviceInfo): String = when {
        d.current -> "Dieses Gerät"
        d.kind == "security-key" -> "Security Key"
        d.kind == "synced-passkey" -> "Synchronisierter Passkey"
        else -> "Gerät"
    }

    /** The name in the account log: a name given later can come from any own device, also from a stolen one. */
    fun registered(name: String) = "Eingetragen als „$name“"

    /** Why the account was not deleted. */
    fun notDeleted(d: Deletion, zone: ZoneId = ZoneId.systemDefault()): String = if (d.allowedFrom.isNotEmpty()) {
        "Nichts wurde gelöscht. Dieses Gerät ist erst kurz in deinem Konto; so kann niemand mit einem frisch hinzugefügten " +
            "Gerät dein Konto löschen. Möglich ist es ab ${Texts.time(d.allowedFrom, zone)} oder sofort von einem älteren Gerät."
    } else {
        "Nichts wurde gelöscht. Andere brauchen dich noch als einzigen Admin oder Besitzer: ${d.blockers.joinToString(", ") { it.name }}. " +
            "Übergib das zuerst oder entferne die anderen Mitglieder."
    }

    // Links and requests.

    const val LINKS = "Links und Anfragen"
    const val UNCONFIRMED = "Jeder mit dem Link kann etwas schicken. Prüfe wichtige Werte auf einem anderen Weg."
    const val REPEATED = "Doppelt: Der Server hat eine frühere Antwort wiederholt."
    const val DAMAGED = "Beschädigt: Die Antwort lässt sich nicht öffnen. Verwirf sie."
    const val ANSWER_CHANGED = "Diese Antwort ist nicht mehr die, die hier stand. Sieh dir den Eingang noch einmal an."
    const val READ_ONLY = "In diesen Tresor kannst du gerade nicht schreiben."
    const val REQUEST_NEW = "Neue Anfrage"
    const val REQUEST_BODY = "Jemand ohne Konto schickt dir über einen Link Werte. Sie landen hier unter „Eingegangen“."
    const val MAIL_CODE = "Beim Öffnen kommt ein Code an diese Adresse. Das prüft nur der Server; stärker schützt ein Passwort."
    const val MAIL_CHANNEL = "Schick den Link deshalb nicht an dieselbe Adresse, sondern zum Beispiel per Messenger."
    const val MAIL_NO_PROOF = "Von wem eine Antwort stammt, beweist der Code nicht."
    const val REQUEST_INVALID = "Das geht so nicht. Kürze den Zweck oder die Namen der Felder; jeder Name geht nur einmal."

    fun received(s: Submission, zone: ZoneId = ZoneId.systemDefault()): String =
        "${Texts.time(s.receivedAt, zone)} · nicht bestätigt, wer das geschickt hat"

    fun target(vault: String): String = if (vault.isEmpty()) "Der Tresor ist auf diesem Gerät nicht da" else "Für den Tresor „$vault“"

    fun purpose(r: RequestLinkInfo): String = r.purpose.ifEmpty { "Anfrage, die sich hier nicht öffnen lässt" }

    fun request(r: RequestLinkInfo, zone: ZoneId = ZoneId.systemDefault()): String =
        "${Texts.linkState(r.state)} · ${r.submissions} von ${r.maxSubmissions} eingegangen · gültig bis ${Texts.time(r.expiresAt, zone)}"

    /** The question before a step: title, text and the button that does it. */
    fun question(c: AccountConfirm): Triple<String, String, String> = when (c) {
        is AccountConfirm.Remove -> Triple("„${c.device.name}“ entfernen?",
            (if (c.removal.registered.isEmpty()) "" else "${registered(c.removal.registered)}.\n\n") +
                "${if (c.device.kind == "device") "Das Gerät" else "Der Schlüssel"} kann nichts Neues mehr lesen. Was damit schon " +
                "gelesen wurde, bleibt bekannt.\n\n" +
                (if (c.removal.rotated.isEmpty()) "" else "Neue Schlüssel bekommen: ${c.removal.rotated.joinToString(", ")}.\n") +
                "Lesbar waren ${c.removal.items} ${if (c.removal.items == 1) "Eintrag" else "Einträge"}.\n\n" +
                "Ist „${c.device.name}“ gestohlen, ändere danach die wichtigsten Passwörter.",
            "Entfernen")
        is AccountConfirm.Rename -> Triple("Umbenennen", "Alle deine Geräte zeigen den neuen Namen. Der Server sieht ihn nicht.", "Speichern")
        is AccountConfirm.Delete -> Triple("Konto „${c.account.handle}“ endgültig löschen?",
            "Das löscht dein Konto bei ${c.account.server} sofort: alle Geräte, Wiederherstellungscodes und Links und jeden " +
                "Tresor, den nur du öffnen kannst. Geteilte Tresore behalten, was du für andere geschrieben hast.\n\nWillst du " +
                "deine Daten behalten, speichere vorher unter „Einstellungen“ eine Sicherung.",
            "Endgültig löschen")
        is AccountConfirm.Unconfirmed -> Triple("Diesem Security Key vertrauen?",
            "Seine Herkunft ist nicht bestätigt: Er ist ein unbekanntes Modell oder ein Programm, das sich als Security Key " +
                "ausgibt. Verwende ihn nur, wenn du ihm vertraust: Ein gefälschter Security Key könnte dein Konto öffnen.\n\n" +
                "Willst du ihn trotzdem hinzufügen, berühre ihn danach wieder zweimal. Braucht er eine PIN, gib sie noch einmal ein.",
            "Trotzdem hinzufügen")
    }

    fun question(c: RequestConfirm): Triple<String, String, String> = when (c) {
        is RequestConfirm.Accept -> Triple("Als neuen Eintrag übernehmen?",
            "Die Antwort wird ein Eintrag im Tresor „${c.answer.vaultName}“ und verschwindet hier. Wer sie geschickt hat, ist " +
                "nicht bestätigt.",
            "Übernehmen")
        is RequestConfirm.Discard -> Triple("Antwort verwerfen?",
            "Der Server löscht die Antwort auf „${c.answer.purpose}“. Das lässt sich nicht rückgängig machen.",
            "Verwerfen")
        is RequestConfirm.End -> Triple("Anfrage beenden?",
            "Über den Link kann danach niemand mehr etwas schicken. Was schon eingegangen ist, bleibt hier.",
            "Beenden")
    }
}
