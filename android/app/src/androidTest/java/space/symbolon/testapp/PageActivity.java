package space.symbolon.testapp;

import android.app.Activity;
import android.credentials.CreateCredentialException;
import android.credentials.CreateCredentialRequest;
import android.credentials.CreateCredentialResponse;
import android.credentials.CredentialManager;
import android.credentials.CredentialOption;
import android.credentials.GetCredentialException;
import android.credentials.GetCredentialRequest;
import android.credentials.GetCredentialResponse;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;
import android.widget.TextView;

/**
 * An app that asks for a passkey as a browser does: with the origin of a page (setOrigin) and the hash of its client data, and for
 * a sign-in also for a password (PasskeyTest). It shows the answer, or the type of the error. The extra "create" makes a passkey.
 * The strings are those of androidx.credentials, which the process of the test APK does not have (see LoginActivity).
 */
public class PageActivity extends Activity {
    private static final String X = "androidx.credentials.";
    private static final String PASSKEY = X + "TYPE_PUBLIC_KEY_CREDENTIAL";
    private static final String ORIGIN = "https://www.example.org";

    private TextView answer;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        answer = new TextView(this);
        answer.setFitsSystemWindows(true);
        setContentView(answer);
        CredentialManager manager = getSystemService(CredentialManager.class);
        if (getIntent().hasExtra("create")) {
            Bundle request = request("CREATE_PUBLIC_KEY_CREDENTIAL_REQUEST", "{\"rp\":{\"id\":\"example.org\",\"name\":\"Example\"},"
                    + "\"user\":{\"id\":\"AQI\",\"name\":\"alice\",\"displayName\":\"Alice\"},\"challenge\":\"AAAA\","
                    + "\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-7}]}");
            Bundle shown = new Bundle();
            shown.putCharSequence(X + "BUNDLE_KEY_USER_ID", "alice");
            request.putBundle(X + "BUNDLE_KEY_REQUEST_DISPLAY_INFO", shown);
            manager.createCredential(this, new CreateCredentialRequest.Builder(PASSKEY, request, request)
                    .setOrigin(ORIGIN).setAlwaysSendAppInfoToProvider(true).build(), new CancellationSignal(), getMainExecutor(),
                    new OutcomeReceiver<CreateCredentialResponse, CreateCredentialException>() {
                        @Override
                        public void onResult(CreateCredentialResponse r) {
                            answer.setText(r.getData().getString(X + "BUNDLE_KEY_REGISTRATION_RESPONSE_JSON"));
                        }

                        @Override
                        public void onError(CreateCredentialException e) {
                            answer.setText(e.getType());
                        }
                    });
            return;
        }
        Bundle passkey = request("GET_PUBLIC_KEY_CREDENTIAL_OPTION", "{\"rpId\":\"example.org\",\"challenge\":\"AAAA\"}");
        manager.getCredential(this, new GetCredentialRequest.Builder(new Bundle())
                .addCredentialOption(new CredentialOption.Builder(PASSKEY, passkey, passkey).build())
                .addCredentialOption(new CredentialOption.Builder("android.credentials.TYPE_PASSWORD_CREDENTIAL", new Bundle(),
                        new Bundle()).build())
                .setOrigin(ORIGIN).setAlwaysSendAppInfoToProvider(true).build(), new CancellationSignal(), getMainExecutor(),
                new OutcomeReceiver<GetCredentialResponse, GetCredentialException>() {
                    @Override
                    public void onResult(GetCredentialResponse r) {
                        Bundle data = r.getCredential().getData();
                        String json = data.getString(X + "BUNDLE_KEY_AUTHENTICATION_RESPONSE_JSON");
                        answer.setText(json != null ? json : data.getString(X + "BUNDLE_KEY_PASSWORD"));
                    }

                    @Override
                    public void onError(GetCredentialException e) {
                        answer.setText(e.getType());
                    }
                });
    }

    private static Bundle request(String subtype, String json) {
        Bundle b = new Bundle();
        b.putString(X + "BUNDLE_KEY_SUBTYPE", X + "BUNDLE_VALUE_SUBTYPE_" + subtype);
        b.putString(X + "BUNDLE_KEY_REQUEST_JSON", json);
        b.putByteArray(X + "BUNDLE_KEY_CLIENT_DATA_HASH", new byte[32]);
        return b;
    }
}
