package com.fullscreenwebview.viewer;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.Intent;
import android.net.Uri;
import android.os.Process;
import android.webkit.MimeTypeMap;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient.FileChooserParams;
import android.widget.Toast;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

final class WebFileChooser {
    private static final int REQUEST = 100;
    private static final int READ_GRANT = Intent.FLAG_GRANT_READ_URI_PERMISSION;

    private final Activity activity;
    private ValueCallback<Uri[]> callback;
    private boolean pickerOpen;
    private boolean multiple;

    WebFileChooser(Activity activity) {
        this.activity = activity;
    }

    boolean show(ValueCallback<Uri[]> result, FileChooserParams params) {
        int mode = params.getMode();
        if (pickerOpen || (mode != FileChooserParams.MODE_OPEN && mode != FileChooserParams.MODE_OPEN_MULTIPLE)) {
            result.onReceiveValue(null);
            return true;
        }

        multiple = mode == FileChooserParams.MODE_OPEN_MULTIPLE;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .addFlags(READ_GRANT)
                .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, multiple);
        String[] types = mimeTypes(params.getAcceptTypes());
        intent.setType(types.length == 1 ? types[0] : "*/*");
        if (types.length > 1) intent.putExtra(Intent.EXTRA_MIME_TYPES, types);

        callback = result;
        pickerOpen = true;
        try {
            activity.startActivityForResult(intent, REQUEST);
        } catch (ActivityNotFoundException | SecurityException e) {
            pickerOpen = false;
            cancel();
            Toast.makeText(activity, R.string.file_picker_unavailable, Toast.LENGTH_SHORT).show();
        }
        return true;
    }

    boolean handleResult(int requestCode, int resultCode, Intent data) {
        if (requestCode != REQUEST) return false;
        pickerOpen = false;
        if (callback == null) return true;
        Uri[] result = null;
        if (resultCode == Activity.RESULT_OK && data != null) {
            Set<Uri> selected = new LinkedHashSet<>();
            addGranted(selected, data.getData());
            ClipData clip = data.getClipData();
            for (int i = 0; clip != null && i < clip.getItemCount() && (multiple || selected.isEmpty()); i++) {
                addGranted(selected, clip.getItemAt(i).getUri());
            }
            if (!selected.isEmpty()) {
                result = selected.toArray(new Uri[0]);
            } else {
                Toast.makeText(activity, R.string.file_picker_unreadable, Toast.LENGTH_SHORT).show();
            }
        }
        complete(result);
        return true;
    }

    void cancel() {
        complete(null);
    }

    private void complete(Uri[] result) {
        ValueCallback<Uri[]> current = callback;
        callback = null;
        if (current != null) current.onReceiveValue(result);
    }

    private void addGranted(Set<Uri> selected, Uri uri) {
        if (uri != null && "content".equals(uri.getScheme()) && uri.getAuthority() != null
                && activity.checkUriPermission(uri, Process.myPid(), Process.myUid(), READ_GRANT)
                == android.content.pm.PackageManager.PERMISSION_GRANTED) {
            selected.add(uri);
        }
    }

    private static String[] mimeTypes(String[] acceptTypes) {
        Set<String> types = new LinkedHashSet<>();
        for (String accept : acceptTypes) {
            for (String entry : accept.split(",")) {
                String type = entry.trim().toLowerCase(Locale.ROOT);
                if (type.startsWith(".")) {
                    type = MimeTypeMap.getSingleton().getMimeTypeFromExtension(type.substring(1));
                    if (type == null) return new String[0]; // Unknown extension: let the user find it.
                }
                if ("*/*".equals(type)) return new String[0];
                if (type.indexOf('/') > 0) types.add(type);
            }
        }
        return types.toArray(new String[0]);
    }
}
