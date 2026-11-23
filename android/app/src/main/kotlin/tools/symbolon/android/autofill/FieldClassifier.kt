package tools.symbolon.android.autofill

/**
 * A view of a fill request, reduced to what the classification needs (from AssistStructure.ViewNode). [id] is the
 * node's AutofillId; tests use any value.
 */
data class FormNode<I>(
    val id: I,
    val autofillHints: List<String> = emptyList(),
    val inputType: Int = 0,
    val htmlTag: String? = null,
    val htmlType: String? = null,
    val htmlAutocomplete: String? = null,
    val idEntry: String? = null,
    val hint: String? = null,
    val webDomain: String? = null,
    val webScheme: String? = null,
    val isTextField: Boolean = true,
)

/** The login fields of a form and the web origin they belong to (null for native views). */
data class LoginForm<I>(val username: I?, val password: I, val webDomain: String?, val webScheme: String?)

/**
 * Finds the password field of a login form and the user-name field before it. Hints of the app or page win
 * (autofillHints, HTML autocomplete and type), then the input type, then the view id or hint text. A form whose
 * fields belong to different web domains (for example a login frame of another site) is not filled.
 */
object FieldClassifier {
    private const val TYPE_MASK_CLASS = 0x0000000f
    private const val TYPE_MASK_VARIATION = 0x00000ff0
    private const val TYPE_CLASS_TEXT = 0x00000001
    private const val TYPE_CLASS_NUMBER = 0x00000002
    private const val TEXT_PASSWORD = 0x00000080
    private const val TEXT_VISIBLE_PASSWORD = 0x00000090
    private const val TEXT_WEB_PASSWORD = 0x000000e0
    private const val TEXT_EMAIL = 0x00000020
    private const val TEXT_WEB_EMAIL = 0x000000d0
    private const val NUMBER_PASSWORD = 0x00000010

    private val USER_WORDS = listOf("user", "login", "email", "e-mail", "account", "benutzer", "anmelde")
    private val PASSWORD_WORDS = listOf("password", "passwort", "passwd", "kennwort", "pwd")

    fun <I> classify(nodes: List<FormNode<I>>): LoginForm<I>? {
        val fields = nodes.filter { it.isTextField }
        val pi = fields.indexOfFirst { isPassword(it) }
        if (pi < 0) return null
        val password = fields[pi]
        val username = fields.subList(0, pi).lastOrNull { isUsername(it) }
            ?: fields.subList(0, pi).lastOrNull { !isPassword(it) && plainText(it) }
        val domain = password.webDomain
        if (username != null && username.webDomain != domain) return null
        return LoginForm(username?.id, password.id, domain, password.webScheme)
    }

    fun <I> isPassword(n: FormNode<I>): Boolean {
        if (n.autofillHints.any { it.equals("password", ignoreCase = true) }) return true
        if (n.htmlAutocomplete?.lowercase() == "current-password") return true
        if (n.htmlType?.lowercase() == "password") return true
        val cls = n.inputType and TYPE_MASK_CLASS
        val variation = n.inputType and TYPE_MASK_VARIATION
        if (cls == TYPE_CLASS_TEXT &&
            (variation == TEXT_PASSWORD || variation == TEXT_VISIBLE_PASSWORD || variation == TEXT_WEB_PASSWORD)
        ) return true
        if (cls == TYPE_CLASS_NUMBER && variation == NUMBER_PASSWORD) return true
        return words(n, PASSWORD_WORDS) && n.autofillHints.isEmpty()
    }

    fun <I> isUsername(n: FormNode<I>): Boolean {
        val hints = n.autofillHints.map { it.lowercase() }
        if ("username" in hints || "emailaddress" in hints) return true
        val ac = n.htmlAutocomplete?.lowercase()
        if (ac == "username" || ac == "email") return true
        if (n.htmlType?.lowercase() == "email") return true
        val cls = n.inputType and TYPE_MASK_CLASS
        val variation = n.inputType and TYPE_MASK_VARIATION
        if (cls == TYPE_CLASS_TEXT && (variation == TEXT_EMAIL || variation == TEXT_WEB_EMAIL)) return true
        return words(n, USER_WORDS)
    }

    private fun <I> plainText(n: FormNode<I>): Boolean {
        if (n.htmlType != null) return n.htmlType.lowercase() == "text"
        return (n.inputType and TYPE_MASK_CLASS) == TYPE_CLASS_TEXT
    }

    private fun <I> words(n: FormNode<I>, list: List<String>): Boolean {
        val text = listOfNotNull(n.idEntry, n.hint).joinToString(" ").lowercase()
        return list.any { it in text }
    }
}
