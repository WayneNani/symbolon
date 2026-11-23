package tools.symbolon.android.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FieldClassifierTest {
    private val textPassword = 0x81
    private val textEmail = 0x21
    private val text = 0x01
    private val numberPassword = 0x12

    @Test
    fun nativeLoginByHints() {
        val form = FieldClassifier.classify(
            listOf(
                FormNode(1, autofillHints = listOf("username"), inputType = text),
                FormNode(2, autofillHints = listOf("password"), inputType = textPassword),
            ),
        )
        assertEquals(LoginForm(1, 2, null, null), form)
    }

    @Test
    fun nativeLoginByInputType() {
        val form = FieldClassifier.classify(
            listOf(
                FormNode(1, inputType = text, idEntry = "search"),
                FormNode(2, inputType = textEmail),
                FormNode(3, inputType = textPassword),
            ),
        )
        assertEquals(LoginForm(2, 3, null, null), form)
        assertEquals(3, FieldClassifier.classify(listOf(FormNode(3, inputType = numberPassword)))?.password)
    }

    @Test
    fun userNameFallsBackToThePlainTextFieldBeforeThePassword() {
        val form = FieldClassifier.classify(
            listOf(FormNode(1, inputType = text), FormNode(2, inputType = textPassword), FormNode(3, inputType = text)),
        )
        assertEquals(LoginForm(1, 2, null, null), form)
    }

    @Test
    fun webFormByHtmlAttributes() {
        val form = FieldClassifier.classify(
            listOf(
                FormNode(1, htmlType = "email", webDomain = "mail.example.org", webScheme = "https"),
                FormNode(2, htmlType = "password", webDomain = "mail.example.org", webScheme = "https"),
            ),
        )
        assertEquals(LoginForm(1, 2, "mail.example.org", "https"), form)
        val ac = FieldClassifier.classify(
            listOf(
                FormNode(1, htmlType = "text", htmlAutocomplete = "username"),
                FormNode(2, htmlType = "text", htmlAutocomplete = "current-password"),
            ),
        )
        assertEquals(LoginForm(1, 2, null, null), ac)
    }

    @Test
    fun wordsInIdOrHint() {
        val form = FieldClassifier.classify(
            listOf(FormNode(1, inputType = text, hint = "Benutzername"), FormNode(2, inputType = text, idEntry = "passwort")),
        )
        assertEquals(LoginForm(1, 2, null, null), form)
    }

    @Test
    fun noPasswordNoForm() {
        assertNull(FieldClassifier.classify(listOf(FormNode(1, inputType = textEmail), FormNode(2, inputType = text))))
        assertNull(FieldClassifier.classify(listOf(FormNode(1, inputType = textPassword, isTextField = false))))
        assertNull(FieldClassifier.classify(emptyList<FormNode<Int>>()))
    }

    @Test
    fun passwordWithoutUserName() {
        assertEquals(LoginForm(null, 1, null, null), FieldClassifier.classify(listOf(FormNode(1, inputType = textPassword))))
    }

    @Test
    fun fieldsOfTwoSitesAreNotFilled() {
        // A login frame of another site next to the page's user-name field.
        val form = FieldClassifier.classify(
            listOf(
                FormNode(1, htmlType = "email", webDomain = "shop.example"),
                FormNode(2, htmlType = "password", webDomain = "evil.example"),
            ),
        )
        assertNull(form)
    }
}
