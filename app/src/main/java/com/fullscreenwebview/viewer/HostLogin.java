package com.fullscreenwebview.viewer;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Build;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.concurrent.Executor;
import javax.net.ssl.SSLException;

/** Native credential UI for one verified device page. Passwords never go through WebView. */
final class HostLogin implements AutoCloseable {
    private final Activity activity;
    private final DevicePage page;
    private final HostPasswords vault;
    private final Executor worker;
    private final Runnable success, cancel;
    private final TrustedDevice device;
    private final String route;
    private AlertDialog dialog;
    private EditText input;
    private CheckBox remember;
    private boolean busy;
    private volatile boolean closed;

    HostLogin(Activity activity, DevicePage page, HostPasswords vault, Executor worker,
              Runnable success, Runnable cancel) {
        this.activity = activity;
        this.page = page;
        this.vault = vault;
        this.worker = worker;
        this.success = success;
        this.cancel = cancel;
        device = page.device;
        route = page.route;
    }

    void request(boolean manual) {
        if (closed || busy || dialog != null || activity.isFinishing() || activity.isDestroyed()) return;
        if (page.loggedOut()) vault.pause(device, route);
        if (!manual && vault.has(device, route) && !vault.paused(device, route)) {
            attempt(null, true);
        } else prompt(0);
    }

    private void prompt(int error) {
        if (dialog == null) {
            int unit = Math.round(8 * activity.getResources().getDisplayMetrics().density);
            ScrollView scroll = new ScrollView(activity);
            LinearLayout fields = new LinearLayout(activity);
            fields.setOrientation(LinearLayout.VERTICAL);
            fields.setPadding(3 * unit, unit, 3 * unit, unit);
            scroll.addView(fields);
            TextView host = new TextView(activity);
            host.setText(route + "\nCA · " + device.shortId());
            host.setTextColor(activity.getColor(R.color.device_body));
            fields.addView(host);
            TextView label = new TextView(activity);
            label.setText(R.string.password_label);
            label.setPadding(0, 2 * unit, 0, 0);
            fields.addView(label);
            input = new EditText(activity);
            input.setId(View.generateViewId());
            label.setLabelFor(input.getId());
            input.setSingleLine(true);
            input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            input.setSaveEnabled(false);
            input.setMinHeight(6 * unit);
            input.setImeOptions(EditorInfo.IME_ACTION_DONE | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
            if (Build.VERSION.SDK_INT >= 26) input.setAutofillHints(View.AUTOFILL_HINT_PASSWORD);
            fields.addView(input, new LinearLayout.LayoutParams(-1, -2));
            remember = new CheckBox(activity);
            remember.setMinHeight(6 * unit);
            remember.setText(R.string.password_remember);
            remember.setChecked(true);
            fields.addView(remember);
            TextView note = new TextView(activity);
            note.setText(R.string.password_note);
            note.setTextColor(activity.getColor(R.color.device_body));
            fields.addView(note);
            dialog = new AlertDialog.Builder(activity).setTitle(activity.getString(R.string.password_title, device.name))
                    .setView(scroll).setNegativeButton(android.R.string.cancel, (d, which) -> cancel.run())
                    .setOnCancelListener(d -> cancel.run())
                    .setPositiveButton(R.string.password_login, null).create();
            dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
            dialog.show();
            Button login = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            login.setOnClickListener(v -> {
                if (busy || closed) return;
                if (input.length() == 0) { input.setError(activity.getString(R.string.password_required)); return; }
                byte[] password = input.getText().toString().getBytes(StandardCharsets.UTF_8);
                input.getText().clear();
                input.setEnabled(false);
                remember.setEnabled(false);
                login.setEnabled(false);
                login.setText(R.string.password_busy);
                attempt(password, remember.isChecked());
            });
            input.setOnEditorActionListener((v, action, e) -> {
                if (action != EditorInfo.IME_ACTION_DONE || !login.isEnabled()) return false;
                return login.performClick();
            });
        }
        input.setEnabled(true);
        remember.setEnabled(true);
        Button login = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        login.setText(R.string.password_login);
        login.setEnabled(true);
        input.requestFocus();
        if (error != 0) input.setError(activity.getString(error));
    }

    private void attempt(byte[] entered, boolean save) {
        busy = true;
        worker.execute(() -> {
            boolean automatic = entered == null;
            byte[] password = entered;
            try {
                if (closed) return;
                if (automatic) {
                    try { password = vault.read(device, route); }
                    catch (GeneralSecurityException | IOException | RuntimeException e) {
                        finish(true, save, null, R.string.password_unavailable);
                        return;
                    }
                }
                if (closed) return;
                if (password == null || !page.login(password)) {
                    finish(automatic, save, null, R.string.password_invalid);
                    return;
                }
                String record = null;
                if (!automatic && save && !closed) {
                    try { record = vault.seal(device, route, password); }
                    catch (GeneralSecurityException | IOException | RuntimeException ignored) {
                        // A login can succeed even if Android Keystore is unavailable. Never store plaintext.
                    }
                }
                finish(automatic, save, record, 0);
            } catch (SSLException e) { finish(automatic, save, null, R.string.device_tls_error); }
            catch (IOException | RuntimeException e) { finish(automatic, save, null, R.string.password_failed); }
            finally { if (password != null) Arrays.fill(password, (byte) 0); }
        });
    }

    private void finish(boolean automatic, boolean save, String record, int error) {
        activity.runOnUiThread(() -> {
            if (closed || activity.isFinishing() || activity.isDestroyed()) return;
            busy = false;
            if (error != 0) {
                if (automatic && (error == R.string.password_invalid || error == R.string.password_unavailable)) {
                    vault.pause(device, route);
                }
                prompt(error);
                return;
            }
            if (!automatic) {
                if (record != null) vault.remember(device, route, record);
                else {
                    vault.forget(device, route);
                    if (save) Toast.makeText(activity, R.string.password_not_saved, Toast.LENGTH_LONG).show();
                }
            }
            dismiss();
            success.run();
        });
    }

    private void dismiss() {
        if (input != null) input.getText().clear();
        if (dialog != null) dialog.dismiss();
        dialog = null;
        input = null;
        remember = null;
    }

    @Override public void close() {
        closed = true;
        dismiss();
    }
}
