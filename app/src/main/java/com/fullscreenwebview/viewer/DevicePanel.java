package com.fullscreenwebview.viewer;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;
import android.text.InputType;
import android.text.method.DigitsKeyListener;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/** The launcher owns enrollment; no URL editor or web page can grant a new identity. */
final class DevicePanel {
    private static final int REQUEST = 102;
    private static final int READ = Intent.FLAG_GRANT_READ_URI_PERMISSION;
    private static final String LAST = "last_connected_device";
    private static final String ROUTE = "last_route:";
    private static final String MIGRATED = "host_home_v1";
    private final Activity activity;
    private final DeviceStore store;
    private final HostPasswords passwords;
    private final SharedPreferences prefs;
    private final Consumer<TrustedDevice> onConnect;
    private final Consumer<TrustedDevice> updatePassword;
    private Consumer<TrustedDevice> forget = device -> {};
    private Consumer<TrustedDevice> clearSessions = device -> {};
    private AlertDialog confirmation;
    private LinearLayout panel;
    private LinearLayout list;
    private TextView count;
    private Button quickAdd;
    private AlertDialog dialog;
    private ExecutorService worker;
    private boolean picking;
    private int revision;

    DevicePanel(Activity activity, SharedPreferences prefs, HostPasswords passwords,
                Consumer<TrustedDevice> onConnect, Consumer<TrustedDevice> updatePassword) {
        this.activity = activity;
        this.prefs = prefs;
        this.passwords = passwords;
        this.store = new DeviceStore(prefs);
        this.onConnect = onConnect;
        this.updatePassword = updatePassword;
    }

    void onForget(Consumer<TrustedDevice> forget) { this.forget = forget; }
    void onClearSessions(Consumer<TrustedDevice> clear) { clearSessions = clear; }

    String lastRoute(TrustedDevice device) {
        String last = prefs.getString(ROUTE + device.id, null);
        return device.routes(null).contains(last) ? last : null;
    }

    void connected(TrustedDevice device, String route, boolean signedIn) {
        if (!store.current(device) || !device.routes(null).contains(route)) return;
        SharedPreferences.Editor editor = prefs.edit();
        if (!route.equals(lastRoute(device))) editor.putString(ROUTE + device.id, route);
        if (signedIn && !device.id.equals(prefs.getString(LAST, null))) editor.putString(LAST, device.id);
        editor.apply();
    }

    void attach(LinearLayout parent) {
        close();
        worker = Executors.newSingleThreadExecutor();
        panel = parent;
        LinearLayout bar = horizontal();
        append(panel, bar, 0);
        ImageView logo = image(R.drawable.ic_remotedsh);
        bar.addView(logo, new LinearLayout.LayoutParams(dp(36), dp(36)));
        TextView brand = label(activity.getString(R.string.app_name), 19, R.color.device_title);
        brand.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        brand.setPaddingRelative(dp(10), 0, 0, 0);
        bar.addView(brand, new LinearLayout.LayoutParams(0, -2, 1));
        ImageButton help = iconButton(R.drawable.ic_host_help, activity.getString(R.string.device_help));
        help.setOnClickListener(v -> dialog = new AlertDialog.Builder(activity)
                .setTitle(R.string.device_help).setMessage(R.string.device_help_body)
                .setPositiveButton(R.string.device_import, (d, w) -> pick())
                .setNegativeButton(android.R.string.cancel, null).show());
        bar.addView(help, new LinearLayout.LayoutParams(dp(48), dp(48)));

        LinearLayout heading = horizontal();
        TextView title = label(activity.getString(R.string.device_title), 30, R.color.device_title);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        if (Build.VERSION.SDK_INT >= 28) title.setAccessibilityHeading(true);
        heading.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
        count = label("", 14, R.color.home_accent);
        count.setBackground(shape(R.color.home_tint, 18));
        count.setPadding(dp(12), dp(5), dp(12), dp(5));
        count.setVisibility(View.GONE);
        heading.addView(count);
        append(panel, heading, 28);

        list = column();
        list.setGravity(Gravity.CENTER_VERTICAL);
        list.setPadding(0, dp(4), 0, dp(24));
        panel.addView(list, new LinearLayout.LayoutParams(-1, -2, 1));
        quickAdd = option(panel, R.string.device_add_ip);
        quickAdd.setEnabled(false);
        LinearLayout add = horizontal();
        add.setGravity(Gravity.CENTER);
        add.setMinimumHeight(dp(56));
        add.setPadding(dp(16), dp(12), dp(16), dp(12));
        add.setBackground(new RippleDrawable(ColorStateList.valueOf(color(R.color.home_track)),
                shape(R.color.home_accent, 18), null));
        add.addView(image(R.drawable.ic_host_add), new LinearLayout.LayoutParams(dp(22), dp(22)));
        TextView prompt = label(activity.getString(R.string.device_import), 17, R.color.home_accent_text);
        prompt.setPaddingRelative(dp(8), 0, 0, 0);
        prompt.setTypeface(Typeface.DEFAULT_BOLD);
        add.addView(prompt);
        makeButton(add, activity.getString(R.string.device_import), this::pick);
        append(panel, add, 8);
        TextView note = label(activity.getString(R.string.device_trust_local), 13, R.color.device_body);
        note.setCompoundDrawablesRelativeWithIntrinsicBounds(R.drawable.ic_host_secure, 0, 0, 0);
        note.setCompoundDrawablePadding(dp(6));
        LinearLayout.LayoutParams noteParams = new LinearLayout.LayoutParams(-2, -2);
        noteParams.topMargin = dp(12);
        noteParams.gravity = Gravity.CENTER_HORIZONTAL;
        panel.addView(note, noteParams);
        refresh();
    }

    void close() {
        revision++;
        picking = false;
        if (worker != null) worker.shutdownNow();
        worker = null;
        if (confirmation != null) confirmation.dismiss();
        confirmation = null;
        if (dialog != null) dialog.dismiss();
        dialog = null;
        panel = list = null;
        count = null;
        quickAdd = null;
    }

    private boolean active(LinearLayout owner) {
        return owner != null && owner == panel && !activity.isDestroyed() && !activity.isFinishing();
    }

    // Only migrate an already configured, exact built-in LAN root. No arbitrary bookmarks,
    // credentials or query parameters are converted into trusted devices.
    private TrustedDevice previousHost() {
        if (prefs.getBoolean(MIGRATED, false) || prefs.getBoolean("choose_device", false)) return null;
        String old = prefs.getString("addresses", prefs.getString("url", ""));
        for (String line : old.split("\n")) {
            String origin = WebAddress.rootOrigin(WebAddress.migrate(WebAddress.storedUrl(line)));
            if (!WebAddress.isLanOrigin(origin)) continue;
            try (InputStream in = activity.getResources().openRawResource(R.raw.remotedsh_lan_ca)) {
                TrustedDevice device = TrustedDevice.read(in);
                if (!device.validOrigin(origin)) return null;
                return device.edit(activity.getString(R.string.device_legacy), origin);
            } catch (IOException | GeneralSecurityException | IllegalArgumentException ignored) { return null; }
        }
        return null;
    }

    private void refresh() {
        LinearLayout owner = panel;
        quickAdd.setEnabled(false);
        int request = ++revision;
        if (list.getChildCount() == 0) {
            TextView progress = text(list, activity.getString(R.string.device_loading), 15, 16);
            progress.setGravity(Gravity.CENTER);
        }
        worker.execute(() -> {
            TrustedDevice previous = previousHost();
            List<TrustedDevice> devices = store.load();
            activity.runOnUiThread(() -> {
                if (!active(owner) || request != revision) return;
                if (!prefs.getBoolean(MIGRATED, false)) {
                    if (previous != null && store.save(null, previous)) devices.add(previous);
                    prefs.edit().putBoolean(MIGRATED, true).apply();
                }
                list.removeAllViews();
                quickAdd.setEnabled(true);
                quickAdd.setOnClickListener(v -> quickAddress(devices));
                count.setVisibility(devices.isEmpty() ? View.GONE : View.VISIBLE);
                count.setText(activity.getString(R.string.device_count, devices.size()));
                list.setGravity(devices.isEmpty() ? Gravity.CENTER_VERTICAL : Gravity.TOP);
                if (devices.isEmpty()) {
                    ImageView art = image(R.drawable.home_pairing);
                    art.setAdjustViewBounds(true);
                    art.setMaxHeight(dp(174));
                    append(list, art, 20);
                    TextView empty = text(list, activity.getString(R.string.device_empty), 21, 12);
                    empty.setGravity(Gravity.CENTER);
                    empty.setTypeface(Typeface.DEFAULT_BOLD);
                    TextView intro = text(list, activity.getString(R.string.device_intro), 15, 8);
                    intro.setGravity(Gravity.CENTER);
                    intro.setPadding(dp(12), 0, dp(12), dp(16));
                    intro.setLineSpacing(dp(3), 1);
                } else {
                    String recent = prefs.getString(LAST, null);
                    devices.sort((a, b) -> Boolean.compare(b.id.equals(recent), a.id.equals(recent)));
                    for (TrustedDevice device : devices) row(device, device.id.equals(recent));
                }
            });
        });
    }

    private String route(TrustedDevice device, String origin) {
        String note = device.notes.get(origin);
        String prefix = note == null ? "" : note + " · ";
        if (LanEndpoint.LOCAL_ORIGIN.equals(origin)) return prefix + activity.getString(R.string.device_local_route);
        if (device.stableOrigin().equals(origin)) return activity.getString(R.string.device_auto);
        Uri address = Uri.parse(origin);
        return prefix + ("https".equals(address.getScheme()) ? "HTTPS" : "HTTP") + " · " + address.getHost() + ":" + address.getPort();
    }

    // Cleartext is a deliberate, user-selected browser action. Never put it in the
    // certificate-backed WebView, give it a bridge, or fall back to it on TLS failure.
    private void openBrowser(String address) {
        if (!LanEndpoint.valid(address)) return;
        Intent browser = new Intent(Intent.ACTION_VIEW, Uri.parse(address + "/"));
        browser.addCategory(Intent.CATEGORY_BROWSABLE);
        Bundle extras = new Bundle();
        extras.putBinder("android.support.customtabs.extra.SESSION", null);
        browser.putExtras(extras);
        try { activity.startActivity(browser); }
        catch (ActivityNotFoundException | SecurityException unavailable) { toast(R.string.device_browser_missing); }
    }

    private void chooseRoute(TrustedDevice device) {
        List<String> plain = new ArrayList<>();
        for (String address : device.ipOrigins) if (address.startsWith("http://")) plain.add(address);
        if (plain.isEmpty()) { onConnect.accept(device); return; }
        boolean secure = !device.routes(null).isEmpty();
        if (!secure && plain.size() == 1) { openBrowser(plain.get(0)); return; }
        List<String> choices = new ArrayList<>();
        if (secure) choices.add(activity.getString(R.string.device_https_auto));
        for (String address : plain) choices.add(route(device, address));
        dialog = new AlertDialog.Builder(activity).setTitle(R.string.device_choose_route)
                .setItems(choices.toArray(new String[0]), (d, index) -> {
                    if (!store.current(device)) { changed(); return; }
                    if (secure && index == 0) onConnect.accept(device);
                    else openBrowser(plain.get(secure ? index - 1 : index));
                }).setNegativeButton(android.R.string.cancel, null).show();
    }

    private void row(TrustedDevice device, boolean recent) {
        LinearLayout owner = panel;
        int problem = dateProblem(device);
        FrameLayout card = new FrameLayout(activity);
        GradientDrawable background = shape(R.color.home_surface, 22);
        background.setStroke(dp(1), color(recent ? R.color.home_track : R.color.device_divider));
        card.setBackground(background);
        LinearLayout body = column();
        body.setBackground(ripple(22));
        body.setPadding(dp(18), dp(18), dp(18), dp(16));
        LinearLayout top = horizontal();
        top.setPaddingRelative(0, 0, dp(48), 0);
        ImageView icon = image(R.drawable.ic_host_screen);
        icon.setPadding(dp(10), dp(10), dp(10), dp(10));
        icon.setBackground(shape(R.color.home_tint, 14));
        top.addView(icon, new LinearLayout.LayoutParams(dp(46), dp(46)));
        LinearLayout identity = column();
        identity.setPaddingRelative(dp(12), 0, 0, 0);
        top.addView(identity, new LinearLayout.LayoutParams(0, -2, 1));
        TextView name = text(identity, device.name, 19, 0);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        name.setMaxLines(2);
        name.setEllipsize(android.text.TextUtils.TruncateAt.END);
        TextView id = text(identity, device.shortId(), 13, 3);
        id.setTypeface(Typeface.MONOSPACE);
        append(body, top, 0);
        LinearLayout row = horizontal();
        String last = lastRoute(device);
        String selected = last == null ? device.origin : last;
        String mode = route(device, selected);
        if (device.ipOrigins.size() > 1 && !LanEndpoint.LOCAL_ORIGIN.equals(last)) {
            mode = activity.getString(R.string.device_ip_count, device.ipOrigins.size());
            if (device.notes.containsKey(selected)) mode = device.notes.get(selected) + " · " + mode;
        }
        String info = recent ? activity.getString(R.string.device_short_status,
                activity.getString(R.string.device_recent), mode) : mode;
        TextView status = label(problem == 0 ? info : activity.getString(problem), 14,
                problem == 0 ? R.color.device_body : R.color.device_warning);
        row.addView(status, new LinearLayout.LayoutParams(0, -2, 1));
        TextView connect = label(activity.getString(problem == 0 ? R.string.device_connect : R.string.device_edit),
                15, R.color.home_accent);
        connect.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        connect.setCompoundDrawablesRelativeWithIntrinsicBounds(0, 0, R.drawable.ic_host_arrow, 0);
        connect.setCompoundDrawablePadding(dp(6));
        connect.setPaddingRelative(dp(8), 0, 0, 0);
        row.addView(connect);
        append(body, row, 18);
        makeButton(body, activity.getString(R.string.device_action, connect.getText(), device.name, device.shortId())
                + "，" + status.getText(), () -> {
            if (!active(owner)) return;
            if (!store.current(device)) changed();
            else if (dateProblem(device) != 0) edit(device, false);
            else chooseRoute(device);
        });
        card.addView(body, new FrameLayout.LayoutParams(-1, -2));
        ImageButton more = iconButton(R.drawable.ic_host_more, activity.getString(R.string.device_more, device.name));
        more.setOnClickListener(v -> {
            if (!active(owner)) return;
            if (store.current(device)) edit(device, false);
            else changed();
        });
        FrameLayout.LayoutParams corner = new FrameLayout.LayoutParams(dp(48), dp(48), Gravity.END | Gravity.TOP);
        corner.setMarginEnd(dp(8));
        corner.topMargin = dp(12);
        card.addView(more, corner);
        append(list, card, 14);
    }

    private void remove(TrustedDevice device) {
        LinearLayout owner = panel;
        dialog = new AlertDialog.Builder(activity).setTitle(R.string.device_remove_title)
                .setMessage(activity.getString(R.string.device_remove_message, device.name, device.shortId()))
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.device_remove, (d, which) -> {
                    if (!active(owner)) return;
                    if (!store.remove(device)) { changed(); return; }
                    passwords.forget(device);
                    forgetDevice(device);
                    refresh();
                }).show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(color(R.color.device_warning));
    }

    private void forgetDevice(TrustedDevice device) {
        SharedPreferences.Editor editor = prefs.edit().remove(ROUTE + device.id);
        if (device.id.equals(prefs.getString(LAST, null))) editor.remove(LAST);
        editor.apply();
        forget.accept(device);
    }

    private void pick() {
        if (!active(panel) || picking) return;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .addFlags(READ).setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false);
        picking = true;
        try { activity.startActivityForResult(intent, REQUEST); }
        catch (ActivityNotFoundException | SecurityException e) {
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
        AlertDialog waiting = new AlertDialog.Builder(activity).setMessage(R.string.device_reading)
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

    private void quickAddress(List<TrustedDevice> devices) {
        LinearLayout owner = panel;
        LinearLayout fields = column();
        fields.setPadding(dp(20), 0, dp(20), dp(12));
        ScrollView scroll = new ScrollView(activity);
        scroll.addView(fields);
        List<TrustedDevice> available = new ArrayList<>();
        List<String> labels = new ArrayList<>();
        for (TrustedDevice device : devices) if (dateProblem(device) == 0) {
            available.add(device);
            labels.add(device.name + (devices.size() > 1 ? " · " + device.shortId() : ""));
        }
        Spinner host = new Spinner(activity);
        if (!available.isEmpty()) {
            TextView caption = text(fields, activity.getString(R.string.device_for_host), 14, 12);
            host.setId(View.generateViewId());
            caption.setLabelFor(host.getId());
            ArrayAdapter<String> adapter = new ArrayAdapter<>(activity, android.R.layout.simple_spinner_item, labels);
            adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
            host.setAdapter(adapter);
            host.setMinimumHeight(dp(48));
            append(fields, host, 0);
        } else text(fields, activity.getString(R.string.device_no_ca), 14, 12);
        AddressForm form = new AddressForm(fields, !available.isEmpty());
        AlertDialog editor = new AlertDialog.Builder(activity).setTitle(R.string.device_add_ip)
                .setView(scroll).setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(available.isEmpty() ? R.string.device_open_browser : R.string.device_save, null).show();
        dialog = editor;
        Button save = editor.getButton(AlertDialog.BUTTON_POSITIVE);
        form.onDone(save);
        save.setOnClickListener(v -> {
            if (!active(owner)) return;
            String endpoint = form.endpoint();
            if (endpoint == null) return;
            if (available.isEmpty()) {
                editor.dismiss();
                openBrowser(endpoint);
                return;
            }
            TrustedDevice device = available.get(host.getSelectedItemPosition());
            AddressDraft draft = new AddressDraft(device);
            if (!form.add(draft, endpoint)) return;
            try {
                TrustedDevice updated = device.withIps(device.name, draft.addresses, draft.notes);
                editor.dismiss();
                if (!store.save(device, updated)) { changed(); return; }
                toast(R.string.device_ip_saved);
                refresh();
            } catch (CertificateException e) { toast(R.string.device_expired); }
        });
        form.ip.requestFocus();
        if (editor.getWindow() != null) editor.getWindow().setSoftInputMode(
                android.view.WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE
                        | android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
    }

    private EditText noteField(LinearLayout parent, String value) {
        TextView caption = text(parent, activity.getString(R.string.device_address_note), 14, 8);
        EditText input = new EditText(activity);
        input.setId(View.generateViewId());
        caption.setLabelFor(input.getId());
        input.setInputType(InputType.TYPE_CLASS_TEXT);
        input.setSingleLine(true);
        input.setMinHeight(dp(48));
        input.setTextSize(16);
        input.setTextColor(color(R.color.device_title));
        input.setHint(R.string.device_note_example);
        input.setText(value);
        append(parent, input, 0);
        return input;
    }

    private boolean validNote(EditText input) {
        if (TrustedDevice.validNote(input.getText().toString().trim())) return true;
        input.setError(activity.getString(R.string.device_bad_note, TrustedDevice.MAX_NOTE));
        input.requestFocus();
        return false;
    }

    private final class AddressDraft {
        final TrustedDevice device;
        final List<String> addresses;
        final Map<String, String> notes;
        final Map<String, EditText> edits = new LinkedHashMap<>();

        AddressDraft(TrustedDevice device) {
            this.device = device;
            addresses = new ArrayList<>(device.ipOrigins);
            notes = new LinkedHashMap<>(device.notes);
        }

        // Preserve in-progress notes when another row is added or removed.
        boolean collectNotes(boolean validate) {
            for (Map.Entry<String, EditText> edit : edits.entrySet()) {
                if (validate && !validNote(edit.getValue())) return false;
                String value = edit.getValue().getText().toString().trim();
                if (value.isEmpty()) notes.remove(edit.getKey());
                else notes.put(edit.getKey(), value);
            }
            return true;
        }
    }

    private final class AddressForm {
        final EditText ip;
        final EditText port;
        final EditText note;
        final RadioButton https;

        AddressForm(LinearLayout fields, boolean canSave) {
            RadioGroup protocols = new RadioGroup(activity);
            protocols.setOrientation(LinearLayout.HORIZONTAL);
            https = protocol(protocols, R.string.device_https);
            protocol(protocols, R.string.device_http);
            protocols.check(https.getId());
            append(fields, protocols, 8);
            TextView warning = text(fields, activity.getString(R.string.device_http_warning), 14, 4);
            warning.setTextColor(color(R.color.device_warning));
            warning.setVisibility(View.GONE);
            warning.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            protocols.setOnCheckedChangeListener((g, id) -> warning.setVisibility(id == https.getId() ? View.GONE : View.VISIBLE));
            LinearLayout inputs = horizontal();
            inputs.setGravity(Gravity.TOP);
            boolean narrow = activity.getResources().getConfiguration().screenWidthDp < 360
                    || activity.getResources().getConfiguration().fontScale > 1.15f;
            if (narrow) inputs.setOrientation(LinearLayout.VERTICAL);
            append(fields, inputs, 8);
            ip = field(inputs, true, narrow);
            port = field(inputs, false, narrow);
            ip.setHint(R.string.device_ip_example);
            port.setText(LanEndpoint.DEFAULT_PORT);
            port.setSelectAllOnFocus(true);
            note = canSave ? noteField(fields, "") : null;
            if (note != null) {
                ip.setImeOptions(EditorInfo.IME_ACTION_NEXT);
                ip.setNextFocusForwardId(port.getId());
                port.setImeOptions(EditorInfo.IME_ACTION_NEXT);
                port.setNextFocusForwardId(note.getId());
                note.setImeOptions(EditorInfo.IME_ACTION_DONE);
            }
            Button local = option(fields, R.string.device_use_local);
            local.setAllCaps(false);
            local.setOnClickListener(v -> {
                protocols.check(https.getId());
                ip.setText(LanEndpoint.LOCAL_IP);
                ip.setSelection(ip.length());
                port.setText(LanEndpoint.DEFAULT_PORT);
                ip.setError(null);
                port.setError(null);
            });
        }

        private RadioButton protocol(RadioGroup group, int title) {
            RadioButton choice = new RadioButton(activity);
            choice.setId(View.generateViewId());
            choice.setText(title);
            choice.setTextColor(color(R.color.device_title));
            choice.setMinHeight(dp(48));
            group.addView(choice, new RadioGroup.LayoutParams(0, -2, 1));
            return choice;
        }

        private EditText field(LinearLayout parent, boolean address, boolean narrow) {
            LinearLayout group = column();
            LinearLayout.LayoutParams params = narrow ? new LinearLayout.LayoutParams(-1, -2)
                    : new LinearLayout.LayoutParams(0, -2, address ? 2.3f : 1f);
            if (!address && !narrow) params.setMarginStart(dp(10));
            parent.addView(group, params);
            TextView caption = text(group, activity.getString(address ? R.string.device_options : R.string.device_port), 14, 4);
            EditText input = new EditText(activity);
            input.setId(View.generateViewId());
            caption.setLabelFor(input.getId());
            input.setSingleLine(true);
            input.setMinHeight(dp(48));
            input.setTextSize(16);
            input.setTextColor(color(R.color.device_title));
            input.setTextDirection(View.TEXT_DIRECTION_LTR);
            if (address) {
                input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI
                        | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
            } else {
                input.setKeyListener(DigitsKeyListener.getInstance("0123456789"));
                input.setRawInputType(InputType.TYPE_CLASS_NUMBER);
            }
            input.setImeOptions(EditorInfo.IME_ACTION_DONE);
            append(group, input, 0);
            return input;
        }

        void onDone(Button button) {
            TextView.OnEditorActionListener done = (v, action, event) -> {
                if (action != EditorInfo.IME_ACTION_DONE || !button.isEnabled()) return false;
                button.performClick();
                return true;
            };
            ip.setOnEditorActionListener(done);
            port.setOnEditorActionListener(done);
            if (note != null) note.setOnEditorActionListener(done);
        }

        String endpoint() {
            String value = ip.getText().toString().trim();
            String number = port.getText().toString().trim();
            if (!LanEndpoint.validHost(value)) {
                ip.setError(activity.getString(R.string.device_bad_ip));
                ip.requestFocus();
                return null;
            }
            if (!number.isEmpty() && !LanEndpoint.validPort(number)) {
                port.setError(activity.getString(R.string.device_bad_port));
                port.requestFocus();
                return null;
            }
            if (LanEndpoint.isLocal(value) && (!https.isChecked()
                    || (!number.isEmpty() && !LanEndpoint.DEFAULT_PORT.equals(number)))) {
                port.setError(activity.getString(R.string.device_local_https));
                port.requestFocus();
                return null;
            }
            return LanEndpoint.build(https.isChecked(), value, number);
        }

        boolean add(AddressDraft draft, String endpoint) {
            if (draft.addresses.contains(endpoint)) {
                ip.setError(activity.getString(R.string.device_ip_duplicate));
                ip.requestFocus();
                return false;
            }
            if (draft.addresses.size() >= TrustedDevice.MAX_IPS) {
                ip.setError(activity.getString(R.string.device_ip_limit, TrustedDevice.MAX_IPS));
                ip.requestFocus();
                return false;
            }
            if (!validNote(note)) return false;
            String value = note.getText().toString().trim();
            if (!value.isEmpty()) draft.notes.put(endpoint, value);
            draft.addresses.add(endpoint);
            ip.setText("");
            note.setText("");
            return true;
        }

        boolean appendPending(AddressDraft draft) {
            if (!draft.collectNotes(true)) return false;
            if (ip.length() == 0 && note.getText().toString().trim().isEmpty()) return true;
            String address = endpoint();
            return address != null && add(draft, address);
        }
    }

    private AddressForm addressEditor(LinearLayout fields, AddressDraft draft) {
        AddressForm form = new AddressForm(fields, true);
        Button add = option(fields, R.string.device_add_another);
        form.onDone(add);
        LinearLayout rows = column();
        append(fields, rows, 8);
        TextView feedback = text(fields, "", 14, 4);
        feedback.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        renderIps(draft, rows, feedback);
        add.setOnClickListener(v -> {
            String endpoint = form.endpoint();
            if (endpoint == null || !form.add(draft, endpoint)) return;
            renderIps(draft, rows, feedback);
            form.ip.requestFocus();
        });
        return form;
    }

    private void renderIps(AddressDraft draft, LinearLayout rows, TextView feedback) {
        TrustedDevice device = draft.device;
        draft.collectNotes(false);
        draft.edits.clear();
        rows.removeAllViews();
        String last = lastRoute(device);
        for (String address : draft.addresses) {
            LinearLayout row = horizontal();
            Uri endpoint = Uri.parse(address);
            String ip = endpoint.getHost();
            LinearLayout addressBlock = column();
            TextView value = text(addressBlock, ip, 15, 0);
            value.setTypeface(Typeface.MONOSPACE);
            value.setTextDirection(View.TEXT_DIRECTION_LTR);
            boolean secure = "https".equals(endpoint.getScheme());
            String protocol = activity.getString(secure ? R.string.device_https : R.string.device_http);
            String summary = protocol + " · " + endpoint.getPort();
            if (address.equals(last)) summary += " · " + activity.getString(R.string.device_recent);
            text(addressBlock, summary, 13, 2).setTextColor(color(secure ? R.color.home_accent : R.color.device_warning));
            row.addView(addressBlock, new LinearLayout.LayoutParams(0, -2, 1));
            Button remove = new Button(activity, null, android.R.attr.borderlessButtonStyle);
            remove.setText(R.string.device_remove);
            remove.setContentDescription(activity.getString(R.string.device_remove_ip, route(device, address)));
            remove.setMinHeight(dp(48));
            remove.setTextColor(color(R.color.device_warning));
            remove.setBackground(ripple(12));
            remove.setOnClickListener(v -> {
                draft.addresses.remove(address);
                draft.notes.remove(address);
                draft.edits.remove(address);
                renderIps(draft, rows, feedback);
            });
            row.addView(remove, new LinearLayout.LayoutParams(-2, -2));
            append(rows, row, 12);
            EditText note = noteField(rows, draft.notes.get(address));
            note.setContentDescription(activity.getString(R.string.device_note_for, address));
            draft.edits.put(address, note);
        }
        String count = draft.addresses.isEmpty() ? activity.getString(R.string.device_auto)
                : activity.getString(R.string.device_ip_count, draft.addresses.size());
        feedback.setText(draft.addresses.equals(device.ipOrigins) && draft.notes.equals(device.notes)
                ? count : activity.getString(R.string.device_ip_pending, count));
    }

    private void passwordControls(LinearLayout fields, TrustedDevice device, LinearLayout owner) {
        boolean saved = passwords.has(device);
        boolean canLogin = dateProblem(device) == 0 && !device.routes(null).isEmpty();
        if (!saved && !canLogin) return;
        TextView status = text(fields, activity.getString(saved ? R.string.password_saved : R.string.password_none), 15, 14);
        status.setTypeface(Typeface.DEFAULT_BOLD);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        LinearLayout actions = horizontal();
        append(fields, actions, 4);
        Button update = new Button(activity, null, android.R.attr.borderlessButtonStyle);
        update.setText(saved ? R.string.password_update : R.string.password_set);
        update.setMinHeight(dp(48));
        update.setVisibility(canLogin ? View.VISIBLE : View.GONE);
        update.setOnClickListener(v -> {
            if (!active(owner) || !store.current(device)) return;
            dialog.dismiss();
            updatePassword.accept(device);
        });
        actions.addView(update, new LinearLayout.LayoutParams(0, -2, 1));
        if (!saved) return;
        Button clear = new Button(activity, null, android.R.attr.borderlessButtonStyle);
        clear.setText(R.string.password_clear);
        clear.setTextColor(color(R.color.device_warning));
        clear.setMinHeight(dp(48));
        actions.addView(clear, new LinearLayout.LayoutParams(0, -2, 1));
        clear.setOnClickListener(v -> {
            if (!active(owner) || !store.current(device)) return;
            AlertDialog confirm = new AlertDialog.Builder(activity).setTitle(R.string.password_clear)
                    .setMessage(activity.getString(R.string.password_clear_confirm, device.name))
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(R.string.password_clear, (d, which) -> {
                        if (!active(owner) || !store.current(device)) return;
                        passwords.forget(device);
                        clearSessions.accept(device);
                        status.setText(R.string.password_none);
                        clear.setVisibility(View.GONE);
                        update.setText(R.string.password_set);
                        toast(R.string.password_cleared);
                    }).create();
            confirmation = confirm;
            confirm.setOnDismissListener(d -> { if (confirmation == confirm) confirmation = null; });
            confirm.show();
        });
    }

    private void edit(TrustedDevice device, boolean importing) {
        LinearLayout owner = panel;
        ScrollView scroll = new ScrollView(activity);
        LinearLayout fields = column();
        fields.setPadding(dp(22), 0, dp(22), dp(12));
        scroll.addView(fields);
        int problem = dateProblem(device);
        TextView nameLabel = text(fields, activity.getString(R.string.device_name), 14, 16);
        EditText name = new EditText(activity);
        name.setId(View.generateViewId());
        nameLabel.setLabelFor(name.getId());
        name.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_WORDS);
        name.setSingleLine(true);
        name.setMinHeight(dp(52));
        name.setTextColor(color(R.color.device_title));
        name.setText(importing ? activity.getString(R.string.device_fallback_name, device.shortId().substring(6)) : device.name);
        name.setSelectAllOnFocus(true);
        name.setEnabled(problem == 0);
        append(fields, name, 0);
        if (!importing) passwordControls(fields, device, owner);
        AddressDraft draft = new AddressDraft(device);
        if (problem != 0) text(fields, activity.getString(problem), 15, 8).setTextColor(color(R.color.device_warning));
        AddressForm form = problem == 0 ? addressEditor(fields, draft) : null;
        text(fields, activity.getString(R.string.device_fingerprint), 15, 16).setTypeface(Typeface.DEFAULT_BOLD);
        TextView fingerprint = text(fields, device.fingerprint(), 14, 8);
        fingerprint.setTypeface(Typeface.MONOSPACE);
        fingerprint.setTextDirection(View.TEXT_DIRECTION_LTR);
        fingerprint.setTextIsSelectable(true);
        fingerprint.setPadding(dp(12), dp(12), dp(12), dp(12));
        fingerprint.setBackground(shape(R.color.home_background, 12));
        fingerprint.setLineSpacing(dp(3), 1);
        String until = DateFormat.getDateInstance(DateFormat.MEDIUM).format(device.ca.getNotAfter());
        text(fields, activity.getString(R.string.device_valid_until, until), 13, 8);
        CheckBox checked = new CheckBox(activity);
        if (importing) {
            text(fields, activity.getString(R.string.device_compare), 15, 14);
            checked.setText(R.string.device_verified);
            checked.setMinHeight(dp(48));
            append(fields, checked, 4);
        } else {
            Button remove = option(fields, R.string.device_remove_host);
            remove.setTextColor(color(R.color.device_warning));
            remove.setOnClickListener(v -> { dialog.dismiss(); remove(device); });
        }
        AlertDialog editor = new AlertDialog.Builder(activity)
                .setTitle(importing ? R.string.device_new : R.string.device_edit_title)
                .setView(scroll).setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(importing ? R.string.device_trust : R.string.device_save, null).show();
        dialog = editor;
        Button save = editor.getButton(AlertDialog.BUTTON_POSITIVE);
        save.setEnabled(problem == 0 && !importing);
        if (importing) checked.setOnCheckedChangeListener((v, verified) -> save.setEnabled(verified));
        save.setOnClickListener(view -> {
            if (!active(owner) || (importing && !checked.isChecked())) return;
            String nickname = name.getText().toString().trim();
            if (!TrustedDevice.validName(nickname)) {
                name.setError(activity.getString(R.string.device_bad_name, TrustedDevice.MAX_NAME));
                name.requestFocus();
                return;
            }
            if (form != null && !form.appendPending(draft)) return;
            try {
                TrustedDevice saved = device.withIps(nickname, draft.addresses, draft.notes);
                editor.dismiss();
                if (!store.save(importing ? null : device, saved)) { changed(); return; }
                if (!importing && !saved.id.equals(device.id)) forgetDevice(device);
                if (importing) Toast.makeText(activity, activity.getString(R.string.device_added, saved.name), Toast.LENGTH_SHORT).show();
                else if (!draft.addresses.equals(device.ipOrigins) || !draft.notes.equals(device.notes)) toast(R.string.device_ip_saved);
                refresh();
            } catch (CertificateException e) {
                editor.dismiss();
                toast(e instanceof CertificateExpiredException ? R.string.device_expired : R.string.device_too_early);
            }
        });
    }

    private static int dateProblem(TrustedDevice device) {
        try { device.ca.checkValidity(); return 0; }
        catch (CertificateExpiredException e) { return R.string.device_expired; }
        catch (CertificateNotYetValidException e) { return R.string.device_too_early; }
    }

    private void changed() { toast(R.string.device_changed); refresh(); }
    private void toast(int message) { Toast.makeText(activity, message, Toast.LENGTH_LONG).show(); }
    private int dp(int value) { return Math.round(value * activity.getResources().getDisplayMetrics().density); }
    private int color(int id) { return activity.getColor(id); }

    private GradientDrawable shape(int fill, int radius) {
        GradientDrawable shape = new GradientDrawable();
        shape.setCornerRadius(dp(radius));
        shape.setColor(color(fill));
        return shape;
    }

    private RippleDrawable ripple(int radius) {
        return new RippleDrawable(ColorStateList.valueOf(color(R.color.home_press)), null, shape(R.color.home_surface, radius));
    }

    private ImageView image(int drawable) {
        ImageView image = new ImageView(activity);
        image.setImageResource(drawable);
        image.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return image;
    }

    private ImageButton iconButton(int icon, String label) {
        ImageButton button = new ImageButton(activity);
        button.setImageResource(icon);
        button.setBackground(ripple(24));
        button.setPadding(0, 0, 0, 0);
        button.setContentDescription(label);
        if (Build.VERSION.SDK_INT >= 26) button.setTooltipText(label);
        return button;
    }

    private void makeButton(LinearLayout button, String label, Runnable action) {
        button.setFocusable(true);
        button.setContentDescription(label);
        button.setOnClickListener(v -> action.run());
        button.setAccessibilityDelegate(new View.AccessibilityDelegate() {
            @Override public void onInitializeAccessibilityNodeInfo(View host, android.view.accessibility.AccessibilityNodeInfo info) {
                super.onInitializeAccessibilityNodeInfo(host, info);
                info.setClassName(Button.class.getName());
            }
        });
    }

    private Button option(LinearLayout fields, int title) {
        Button button = new Button(activity, null, android.R.attr.borderlessButtonStyle);
        button.setMinHeight(dp(48));
        button.setText(title);
        button.setTextColor(color(R.color.home_accent));
        button.setBackground(ripple(12));
        append(fields, button, 8);
        return button;
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(activity);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private LinearLayout horizontal() {
        LinearLayout layout = new LinearLayout(activity);
        layout.setGravity(Gravity.CENTER_VERTICAL);
        return layout;
    }

    private TextView label(String value, int size, int ink) {
        TextView label = new TextView(activity);
        label.setText(value);
        label.setTextSize(size);
        label.setTextColor(color(ink));
        return label;
    }

    private TextView text(LinearLayout parent, String value, int size, int top) {
        TextView label = label(value, size, size >= 18 ? R.color.device_title : R.color.device_body);
        append(parent, label, top);
        return label;
    }

    private void append(LinearLayout parent, View child, int top) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(top);
        parent.addView(child, params);
    }
}
