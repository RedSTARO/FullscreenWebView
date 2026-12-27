package com.fullscreenwebview.viewer;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/** Static shortcut intents clear their task; use a separate task to preserve the live WebView. */
public final class ConnectionShortcutActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        startActivity(new Intent(this, MainActivity.class).setAction(MainActivity.CHANGE_URL)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
        finish();
    }
}
