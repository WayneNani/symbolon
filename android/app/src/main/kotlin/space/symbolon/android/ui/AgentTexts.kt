package space.symbolon.android.ui

import space.symbolon.android.core.AgentInfo
import space.symbolon.android.core.AgentRefusal
import space.symbolon.android.core.AgentRule
import space.symbolon.android.core.AgentSecretInfo

/** The German texts of the agents' rights (spec/23 AG-2, AG-5, AG-31; ui/src/i18n/de-agents.ts). */
object AgentTexts {
    const val TITLE = "KI-Agenten"
    const val HINT = "Agenten fragen dich, bevor sie etwas benutzen. Tippe auf einen, um seine Rechte zu ändern."
    const val EMPTY = "Kein Agent eingerichtet."
    const val NEW_ON_PC = "Einen neuen Agenten richtest du am PC ein. Danach kannst du ihn hier ändern."
    const val SEES = "Agent sieht den Wert"
    const val GONE = "Diesen Agenten gibt es nicht mehr."

    const val MAY_ASK = "Darf fragen nach"
    const val EACH = "Du gibst jede Anfrage einzeln frei."
    const val ADD = "Zugriff hinzufügen"
    const val EXPIRES = "Läuft ab"

    const val PICK = "Eintrag auswählen"
    const val PICK_EMPTY = "In diesem Tresor ist nichts, was ein Agent benutzen kann."
    const val FOREIGN = "Inhalt von jemand anderem. Sieh dir den Wert an, dann unter „Bearbeiten“ speichern."

    const val HOSTS = "Nur für diese Adressen"
    const val ADD_HOST = "Adresse hinzufügen"
    const val HOST_HINT = "Zum Beispiel api.github.com"
    const val WINDOW = "Eine Freigabe gilt höchstens"
    const val MODE = "Der Agent"
    val MODES = listOf(
        SharingTexts.Option("proxy", "sieht den Wert nicht", "Symbolon setzt ihn unterwegs ein. Empfohlen."),
        SharingTexts.Option("plain", "bekommt den Wert selbst",
            "Er kann ihn dann auch anderswo benutzen. Symbolon kann das nicht verhindern."),
    )
    const val ONLY_PLAIN = "Kurze Werte und Einmalcodes bekommt der Agent immer selbst. Er kann sie dann auch anderswo " +
        "benutzen. Symbolon kann das nicht verhindern."
    const val MORE = "Weitere Einstellungen"
    const val RULES = "Erlaubte Aufrufe, einer je Zeile"
    const val RULES_HINT = "Zum Beispiel „GET /repos/**“ oder „GET, POST /issues“. Ohne Zeile ist jeder erlaubt."
    const val HANDLE = "Kurzname, unter dem der Agent danach fragt"
    const val REMOVE = "Zugriff entfernen"
    const val LAST = "Das ist sein letzter Zugriff. Wenn der Agent nichts mehr dürfen soll, widerrufe ihn."

    const val STUCK = "Der Eintrag fehlt oder hat Inhalt von jemand anderem. Der Agent bekommt ihn gerade nicht. " +
        "Hast du den Eintrag noch: Sieh dir den Wert an, dann unter „Bearbeiten“ speichern."
    const val BROKER = "Der Zugang kommt von einem Broker und gilt nur auf Zeit. Was die Rolle darf, legst du im Broker fest."

    const val CHANGED = "Nicht gespeichert: Der Agent wurde inzwischen geändert. Hier siehst du den neuen Stand."
    const val INVALID = "Das passt noch nicht. Prüfe die Adressen, die erlaubten Aufrufe und den Kurznamen: nur " +
        "Kleinbuchstaben, Ziffern, „-“ und „_“, jeder nur einmal."

    const val NOT_POSSIBLE = "Nicht gespeichert. Vielleicht hat jemand anderes den Eintrag des Agenten zuletzt geändert."

    const val REFUSED = "Nicht erlaubt"
    const val RIGHTS = "Rechte ansehen"

    fun pickHint(a: AgentInfo): String =
        "Aus dem Tresor „${a.vault}“. Der Agent bekommt damit noch nichts, er darf nur danach fragen."

    fun requestsHint(refused: Int): String = when (refused) {
        0 -> "Freigeben oder ablehnen"
        1 -> "1 Anfrage war nicht erlaubt"
        else -> "$refused Anfragen waren nicht erlaubt"
    }

    fun state(a: AgentInfo): String = when (a.state) {
        "revoked" -> "Widerrufen"
        "expired" -> "Abgelaufen am ${Texts.time(a.expiresAt)}"
        else -> "Aktiv"
    }

    fun row(a: AgentInfo): String {
        if (a.state != "active") return state(a)
        val count = if (a.secrets.size == 1) "1 Zugriff" else "${a.secrets.size} Zugriffe"
        return "$count · " + if (a.expiresAt.isEmpty()) "ohne Ablauf" else "bis ${Texts.time(a.expiresAt)}"
    }

    fun expires(a: AgentInfo): String = if (a.expiresAt.isEmpty()) "nie" else "am ${Texts.time(a.expiresAt)}"

    fun after(days: Int): String = if (days == 0) "nie" else "in $days Tagen"

    /** What an access is about: the item and what of it, or the role of the broker. */
    fun name(s: AgentSecretInfo): String = when {
        s.secret.isEmpty() -> "Eintrag für „${s.handle}“ fehlt"
        s.totp -> "${s.secret} (Einmalcode)"
        s.field.isNotEmpty() -> "${s.secret} (Feld ${s.field})"
        else -> s.secret
    }

    fun atMost(s: AgentSecretInfo): String = "höchstens ${Texts.window(s.windowSeconds)}"

    fun access(s: AgentSecretInfo): String = (s.hosts + atMost(s)).joinToString("\n")

    fun field(name: String?): String = when (name) {
        null -> "Einmalcode"
        "" -> "Hauptwert"
        else -> name
    }

    // Changes: what the agent gets with a plus, what it loses with a minus.

    fun question(c: AgentConfirm): Triple<String, String, String> = when (c) {
        is AgentConfirm.Save -> if (c.was == null) {
            Triple("Zugriff erlauben?", "Für den Agenten „${c.agent.name}“\n\n${granted(c.now)}\n\n$STILL_EACH", "Erlauben")
        } else {
            Triple("Zugriff ändern?", "${name(c.was)} für „${c.agent.name}“\n\n" +
                changes(c.was, c.now).joinToString("\n\n") + "\n\n$RUNNING", "Speichern")
        }
        is AgentConfirm.Remove -> Triple("$REMOVE?", "„${c.agent.name}“ darf nicht mehr nach ${name(c.secret)} fragen.\n\n$RUNNING" +
            (if (c.secret.plain) "\n\n$KNOWS" else ""), "Entfernen")
        is AgentConfirm.Expire -> Triple("Ablauf ändern?", "„${c.agent.name}“ läuft dann ${after(c.days)} ab. " +
            "Bisher: ${expires(c.agent)}." + (if (expired(c.agent)) "\n\n+ Er ist dann wieder aktiv und darf wieder fragen nach: " +
                "${c.agent.secrets.joinToString("; ", transform = ::name)}." else ""), "Speichern")
    }

    private fun expired(a: AgentInfo) = a.state == "expired"

    private const val STILL_EACH = "Du gibst weiterhin jede Anfrage einzeln frei."
    private const val RUNNING = "Eine laufende Freigabe gilt noch bis zu ihrem Ende."
    private const val KNOWS = "Den Wert, den der Agent schon bekommen hat, kennt er weiter. Ändere ihn dort, wo er gilt."

    private fun granted(s: AgentSecretInfo): String =
        "+ Darf neu fragen nach: ${name(s)} für ${s.hosts.joinToString(", ")}, ${atMost(s)}. " +
            (if (s.plain) "Den Wert bekommt er selbst." else "Den Wert sieht er nicht.") +
            (if (s.allow.isEmpty()) "" else " Erlaubt sind nur: ${rules(s.allow)}.")

    fun changes(was: AgentSecretInfo, now: AgentSecretInfo): List<String> = listOfNotNull(
        "• Fragt jetzt nach: ${name(now)}".takeIf { was.field != now.field || was.totp != now.totp },
        (now.hosts - was.hosts.toSet()).takeIf { it.isNotEmpty() }?.let { "+ Neue Adresse: ${it.joinToString(", ")}" },
        (was.hosts - now.hosts.toSet()).takeIf { it.isNotEmpty() }?.let { "− Adresse entfällt: ${it.joinToString(", ")}" },
        when {
            now.windowSeconds > was.windowSeconds -> "+ Länger: ${atMost(now)} statt ${Texts.window(was.windowSeconds)}"
            now.windowSeconds < was.windowSeconds -> "− Kürzer: ${atMost(now)} statt ${Texts.window(was.windowSeconds)}"
            else -> null
        },
        when {
            now.plain && !was.plain -> "+ Der Agent bekommt den Wert selbst und kann ihn auch anderswo benutzen."
            was.plain && !now.plain -> "− Der Agent bekommt den Wert nicht mehr selbst. $KNOWS"
            else -> null
        },
        when {
            now.allow == was.allow -> null
            now.allow.isEmpty() -> "+ Jeder Aufruf ist erlaubt. Bisher nur: ${rules(was.allow)}"
            was.allow.isEmpty() -> "− Erlaubt sind nur noch: ${rules(now.allow)}"
            else -> "• Erlaubt sind jetzt: ${rules(now.allow)}. Bisher: ${rules(was.allow)}"
        },
        "• Der Agent fragt danach unter „${now.handle}“ statt „${was.handle}“.".takeIf { was.handle != now.handle },
    )

    private fun rules(l: List<AgentRule>) = l.joinToString("; ") { "${it.methods.joinToString(", ")} ${it.path}" }

    fun done(c: AgentConfirm): String = when (c) {
        is AgentConfirm.Save -> when {
            c.was != null -> "Zugriff geändert."
            expired(c.agent) -> "Zugriff gespeichert. „${c.agent.name}“ ist aber abgelaufen."
            else -> "„${c.agent.name}“ darf jetzt nach ${name(c.now)} fragen."
        }
        is AgentConfirm.Remove -> "Zugriff entfernt."
        is AgentConfirm.Expire -> "Ablauf geändert."
    }

    // The revocation.

    fun revoke(a: AgentInfo): String = if (a.state == "revoked") "Eintrag entfernen" else "Agent widerrufen"

    fun revokeQuestion(a: AgentInfo): Triple<String, String, String> {
        if (a.state == "revoked") return Triple("Eintrag von „${a.name}“ entfernen?", "Er kommt in den Papierkorb.", "Entfernen")
        val seen = a.secrets.filter { it.plain }.joinToString(", ") { it.secret.ifEmpty { it.handle } }
        return Triple(
            "„${a.name}“ widerrufen?",
            "Der Agent kann nichts mehr anfragen. Eine Freigabe, die noch läuft, endet in der Regel innerhalb von 5 " +
                "Minuten, ohne Verbindung zum Server nach höchstens einer Stunde. " +
                "Der Eintrag des Agenten kommt in den Papierkorb." +
                (if (seen.isEmpty()) "" else "\n\nWerte, die der Agent selbst bekommen hat, kennt er weiter. Ändere sie " +
                    "dort, wo sie gelten: $seen"),
            "Widerrufen",
        )
    }

    fun revoked(a: AgentInfo): String =
        if (a.state == "revoked") "Eintrag von „${a.name}“ ist im Papierkorb." else "„${a.name}“ ist widerrufen."

    // A request that the record does not allow (AG-31).

    fun wanted(r: AgentRefusal): String = r.secret.ifEmpty { "„${r.handle}“" }

    fun why(r: AgentRefusal): String = when (r.reason) {
        "host" -> "Diese Adresse ist für den Agenten nicht freigegeben."
        "plain" -> "Der Agent wollte den Wert selbst bekommen. Das ist nicht freigegeben."
        else -> "Unter diesem Namen darf der Agent nach nichts fragen."
    } + " Es wurde nichts herausgegeben."
}
