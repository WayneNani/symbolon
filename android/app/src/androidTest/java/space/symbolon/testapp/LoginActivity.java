package space.symbolon.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.ViewStructure;
import android.view.autofill.AutofillManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * The login form of a foreign app (AutofillTest), opened with the focus in the password field. "Anmelden" shows what
 * the fields hold; the last line shows the autofill event of the focused field, so that a test can wait for "nothing
 * to offer". With the extra "domain" the form claims to belong to that web origin, as a browser would. Java: the test
 * APK's own process has no Kotlin runtime (it is in the app's APK).
 */
public class LoginActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String domain = getIntent().getStringExtra("domain");
        LinearLayout form = new LinearLayout(this) {
            @Override
            public void onProvideAutofillStructure(ViewStructure structure, int flags) {
                super.onProvideAutofillStructure(structure, flags);
                if (domain != null) structure.setWebDomain(domain);
            }
        };
        form.setOrientation(LinearLayout.VERTICAL);
        form.setFitsSystemWindows(true);
        // A container is part of the autofill structure only when it is important for autofill.
        form.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_YES);
        EditText user = field("Benutzername", 0, View.AUTOFILL_HINT_USERNAME);
        EditText password = field("Passwort", InputType.TYPE_TEXT_VARIATION_PASSWORD, View.AUTOFILL_HINT_PASSWORD);
        TextView event = new TextView(this);
        Button signIn = new Button(this);
        signIn.setAllCaps(false);
        signIn.setText("Anmelden");
        signIn.setOnClickListener(v -> signIn.setText(user.getText() + " / " + password.getText()));
        for (View v : new View[] {user, password, signIn, event}) form.addView(v);
        setContentView(form);
        password.requestFocus();
        getSystemService(AutofillManager.class).registerCallback(new AutofillManager.AutofillCallback() {
            @Override
            public void onAutofillEvent(View view, int e) {
                if (e == EVENT_INPUT_UNAVAILABLE) event.setText("kein Vorschlag");
            }
        });
    }

    private EditText field(String hint, int variation, String autofillHint) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setInputType(InputType.TYPE_CLASS_TEXT | variation);
        e.setAutofillHints(autofillHint);
        return e;
    }
}
