package com.fullscreenwebview.viewer;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Process;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.text.DateFormat;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/** Native, setup-only trust UI. The web file chooser never handles CA imports. */
final class DevicePanel {
    private static final int REQUEST = 102;
    private static final int READ = Intent.FLAG_GRANT_READ_URI_PERMISSION;
    private final Activity activity;
    private final DeviceStore store;
    private final Consumer<TrustedDevice> onConnect;
    private Consumer<String> forget = id -> {};
    private LinearLayout panel;
    private LinearLayout list;
    private AlertDialog dialog;
    private ExecutorService worker;
    private boolean picking;

    DevicePanel(Activity activity, SharedPreferences prefs, Consumer<TrustedDevice> onConnect) {
        this.activity = activity;
        this.store = new DeviceStore(prefs);
        this.onConnect = onConnect;
    }

    void onForget(Consumer<String> forget) {
        this.forget = forget;
    }

    boolean hasDevices() {
        return store.hasDevices();
    }

    void attach(LinearLayout parent) {
        close();
        worker = Executors.newSingleThreadExecutor();
        panel = column();
        parent.addView(panel, 0, new LinearLayout.LayoutParams(-1, -2));
        text(panel, activity.getString(R.string.device_title), 24, 0);
        text(panel, activity.getString(R.string.device_intro), 16, 10);
        Button add = new Button(activity);
        add.setText(R.string.device_import);
        add.setOnClickListener(view -> pick());
        append(panel, add, 12);
        list = column();
        append(panel, list, 0);
        refresh();
    }

    void close() {
        picking = false;
        if (worker != null) worker.shutdownNow();
        worker = null;
        if (dialog != null) dialog.dismiss();
        dialog = null;
        if (panel != null && panel.getParent() instanceof LinearLayout) {
            ((LinearLayout) panel.getParent()).removeView(panel);
        }
        panel = list = null;
    }

    private boolean active(LinearLayout owner) {
        return owner != null && owner == panel && !activity.isDestroyed() && !activity.isFinishing();
    }

    private void refresh() {
        list.removeAllViews();
        if (!hasDevices()) return;
        text(list, activity.getString(R.string.device_loading), 15, 12);
        LinearLayout owner = panel;
        worker.execute(() -> {
            List<TrustedDevice> devices = store.load();
            activity.runOnUiThread(() -> {
                if (!active(owner)) return;
                list.removeAllViews();
                for (TrustedDevice device : devices) row(device);
            });
        });
    }

    private void row(TrustedDevice device) {
        View divider = new View(activity);
        divider.setBackgroundColor(activity.getColor(R.color.device_divider));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, dp(1));
        params.topMargin = dp(12);
        list.addView(divider, params);
        text(list, device.name, 18, 12).setTypeface(Typeface.DEFAULT_BOLD);
        text(list, device.origin, 15, 4).setTextIsSelectable(true);
        text(list, activity.getString(R.string.device_short_id, device.shortId()), 14, 4);
        int problem = dateProblem(device);
        if (problem != 0) text(list, activity.getString(problem), 15, 8)
                .setTextColor(activity.getColor(R.color.device_warning));
        LinearLayout actions = new LinearLayout(activity);
        append(list, actions, 8);
        action(actions, device, R.string.device_connect, () -> {
            int issue = dateProblem(device);
            if (issue != 0) toast(issue);
            else onConnect.accept(device);
        }).setEnabled(problem == 0);
        action(actions, device, R.string.device_edit, () -> edit(device, false));
        action(actions, device, R.string.device_remove, () -> remove(device))
                .setTextColor(activity.getColor(R.color.device_warning));
    }

    private Button action(LinearLayout actions, TrustedDevice device, int label, Runnable run) {
        Button button = label == R.string.device_connect ? new Button(activity)
                : new Button(activity, null, android.R.attr.borderlessButtonStyle);
        button.setText(label);
        button.setContentDescription(activity.getString(R.string.device_action, activity.getString(label),
                device.name, device.shortId()));
        button.setMinHeight(dp(48));
        LinearLayout owner = panel;
        button.setOnClickListener(view -> {
            if (!active(owner)) return;
            if (store.current(device)) run.run();
            else changed();
        });
        actions.addView(button, new LinearLayout.LayoutParams(0, -2, 1));
        return button;
    }

    private void remove(TrustedDevice device) {
        LinearLayout owner = panel;
        dialog = new AlertDialog.Builder(activity)
                .setTitle(R.string.device_remove_title)
                .setMessage(activity.getString(R.string.device_remove_message, device.name,
                        device.origin, device.shortId()))
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.device_remove, (d, which) -> {
                    if (!active(owner)) return;
                    if (!store.remove(device)) {
                        changed();
                        return;
                    }
                    forget.accept(device.id);
                    refresh();
                }).show();
    }

    private void pick() {
        if (!active(panel) || picking) return;
        // Some file providers label .cer as an unknown type. Validate bytes, not the extension.
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .addFlags(READ).setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false);
        picking = true;
        try {
            activity.startActivityForResult(intent, REQUEST);
        } catch (ActivityNotFoundException | SecurityException e) {
            picking = false;
            toast(R.string.file_picker_unavailable);
        }
    }

    boolean onResult(int requestCode, int resultCode, Intent data) {
        if (requestCode != REQUEST) return false;
        if (!picking) return true;
        picking = false;
        if (!active(panel) || resultCode != Activity.RESULT_OK) return true;
        Uri uri = data == null ? null : data.getData();
        if (uri == null || !"content".equals(uri.getScheme()) || uri.getAuthority() == null
                || (data.getClipData() != null && data.getClipData().getItemCount() > 1)
                || activity.checkUriPermission(uri, Process.myPid(), Process.myUid(), READ)
                != PackageManager.PERMISSION_GRANTED) {
            toast(R.string.file_picker_unreadable);
            return true;
        }
        LinearLayout owner = panel;
        AlertDialog waiting = new AlertDialog.Builder(activity)
                .setMessage(R.string.device_reading)
                .setNegativeButton(android.R.string.cancel, null).show();
        dialog = waiting;
        worker.execute(() -> {
            TrustedDevice proposal;
            try (InputStream input = activity.getContentResolver().openInputStream(uri)) {
                if (input == null) throw new IOException("No document stream");
                proposal = TrustedDevice.read(input);
            } catch (IOException | SecurityException e) {
                activity.runOnUiThread(() -> finishImport(owner, waiting, null, R.string.file_picker_unreadable));
                return;
            } catch (GeneralSecurityException | RuntimeException e) {
                int message = e instanceof CertificateExpiredException ? R.string.device_expired
                        : e instanceof CertificateNotYetValidException ? R.string.device_too_early : R.string.device_invalid;
                activity.runOnUiThread(() -> finishImport(owner, waiting, null, message));
                return;
            }
            activity.runOnUiThread(() -> finishImport(owner, waiting, proposal, 0));
        });
        return true;
    }

    private void finishImport(LinearLayout owner, AlertDialog waiting, TrustedDevice device, int problem) {
        if (!active(owner) || dialog != waiting || !waiting.isShowing()) return;
        waiting.dismiss();
        if (problem != 0) toast(problem);
        else if (store.contains(device)) toast(R.string.device_duplicate);
        else edit(device, true);
    }

    private void edit(TrustedDevice device, boolean importing) {
        LinearLayout owner = panel;
        ScrollView scroll = new ScrollView(activity);
        LinearLayout fields = column();
        fields.setPadding(dp(20), 0, dp(20), dp(12));
        scroll.addView(fields);
        int problem = dateProblem(device);
        EditText name = field(fields, R.string.device_name, device.name, InputType.TYPE_CLASS_TEXT);
        EditText address = field(fields, R.string.device_address, device.origin, InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_URI | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        if (problem != 0) {
            name.setEnabled(false);
            address.setEnabled(false);
            text(fields, activity.getString(problem), 15, 8).setTextColor(activity.getColor(R.color.device_warning));
        } else {
            text(fields, activity.getString(R.string.device_address_help), 14, 4);
        }
        if (!importing && problem == 0) {
            if (!device.origin.equals(device.stableOrigin())) {
                Button reset = new Button(activity, null, android.R.attr.borderlessButtonStyle);
                reset.setText(R.string.device_address_reset);
                reset.setOnClickListener(view -> address.setText(device.stableOrigin()));
                append(fields, reset, 4);
            }
            text(fields, activity.getString(R.string.device_edit_help), 14, 8);
        }
        text(fields, activity.getString(R.string.device_fingerprint), 16, 16).setTypeface(Typeface.DEFAULT_BOLD);
        TextView fingerprint = text(fields, device.fingerprint(), 15, 4);
        fingerprint.setTypeface(Typeface.MONOSPACE);
        fingerprint.setTextDirection(View.TEXT_DIRECTION_LTR);
        fingerprint.setTextIsSelectable(true);
        String until = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(device.ca.getNotAfter());
        text(fields, activity.getString(R.string.device_valid_until, until), 14, 8);
        if (problem != 0) {
            dialog = new AlertDialog.Builder(activity).setTitle(R.string.device_edit_title)
                    .setView(scroll).setPositiveButton(android.R.string.ok, null).show();
            return;
        }
        CheckBox checked = new CheckBox(activity);
        if (importing) {
            text(fields, activity.getString(R.string.device_compare), 15, 12);
            checked.setText(R.string.device_verified);
            checked.setMinHeight(dp(48));
            append(fields, checked, 4);
        }
        AlertDialog editor = new AlertDialog.Builder(activity)
                .setTitle(importing ? R.string.device_import : R.string.device_edit_title)
                .setView(scroll)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(importing ? R.string.device_trust : R.string.device_save, null)
                .show();
        dialog = editor;
        Button save = editor.getButton(AlertDialog.BUTTON_POSITIVE);
        if (importing) {
            save.setEnabled(false);
            checked.setOnCheckedChangeListener((view, verified) -> save.setEnabled(verified));
        }
        save.setOnClickListener(view -> {
            if (!active(owner) || (importing && !checked.isChecked())) return;
            String nickname = name.getText().toString();
            String origin = address.getText().toString();
            if (!TrustedDevice.validName(nickname)) {
                name.setError(activity.getString(R.string.device_bad_name, TrustedDevice.MAX_NAME));
                name.requestFocus();
                return;
            }
            if (!device.validOrigin(origin)) {
                address.setError(activity.getString(R.string.device_bad_address));
                address.requestFocus();
                return;
            }
            try {
                TrustedDevice saved = device.edit(nickname, origin);
                editor.dismiss();
                if (!store.save(importing ? null : device, saved)) {
                    changed();
                    return;
                }
                if (!importing && !saved.id.equals(device.id)) forget.accept(device.id);
                refresh();
            } catch (CertificateException e) {
                editor.dismiss();
                toast(e instanceof CertificateExpiredException ? R.string.device_expired : R.string.device_too_early);
            }
        });
    }

    private static int dateProblem(TrustedDevice device) {
        try {
            device.ca.checkValidity();
            return 0;
        } catch (CertificateExpiredException e) {
            return R.string.device_expired;
        } catch (CertificateNotYetValidException e) {
            return R.string.device_too_early;
        }
    }

    private void changed() {
        toast(R.string.device_changed);
        refresh();
    }

    private void toast(int message) {
        Toast.makeText(activity, message, Toast.LENGTH_LONG).show();
    }

    private EditText field(LinearLayout fields, int label, String value, int type) {
        TextView title = text(fields, activity.getString(label), 15, 12);
        EditText input = new EditText(activity);
        input.setId(View.generateViewId());
        title.setLabelFor(input.getId());
        input.setInputType(type);
        input.setText(value);
        input.setSelectAllOnFocus(true);
        input.setMinHeight(dp(48));
        append(fields, input, 0);
        return input;
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(activity);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private TextView text(LinearLayout parent, String value, int size, int top) {
        TextView label = new TextView(activity);
        label.setText(value);
        label.setTextSize(size);
        label.setTextColor(activity.getColor(size >= 18 ? R.color.device_title : R.color.device_body));
        append(parent, label, top);
        return label;
    }

    private void append(LinearLayout parent, View child, int top) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(top);
        parent.addView(child, params);
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }
}
