package space.symbolon.testapp;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * A UnifiedPush distributor under the control of PushTest: it reports every broadcast of the app back to the test
 * and sends the app what the test dictates (RELAY), with its own UID and from its own process.
 */
public class FakeDistributor extends BroadcastReceiver {
    static final String APP = "space.symbolon.android";

    @Override
    public void onReceive(Context context, Intent intent) {
        Intent out;
        if ("space.symbolon.testapp.RELAY".equals(intent.getAction())) {
            out = new Intent(intent.getStringExtra("relay"));
        } else {
            out = new Intent("space.symbolon.testapp.SEEN")
                .putExtra("action", intent.getAction()).putExtra("from", getSentFromPackage());
        }
        context.sendBroadcast(out.setPackage(APP).putExtras(intent));
    }
}
