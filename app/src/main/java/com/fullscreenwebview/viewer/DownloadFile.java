package com.fullscreenwebview.viewer;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.webkit.MimeTypeMap;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Publishes complete files only, without needing a storage permission. */
final class DownloadFile implements AutoCloseable {
    private static final int MAX_NAME_BYTES = 200;
    private final ContentResolver resolver;
    private final Uri pendingUri;
    private final File temporary;
    private final String name;
    private final OutputStream output;
    private boolean finished;

    private DownloadFile(ContentResolver resolver, Uri pendingUri, File temporary,
                         String name, OutputStream output) {
        this.resolver = resolver;
        this.pendingUri = pendingUri;
        this.temporary = temporary;
        this.name = name;
        this.output = output;
    }

    static DownloadFile open(Context context, String suggestedName, String mimeType) throws IOException {
        String name = safeName(suggestedName);
        if (Build.VERSION.SDK_INT >= 29) {
            ContentResolver resolver = context.getContentResolver();
            ContentValues values = new ContentValues();
            values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
            values.put(MediaStore.MediaColumns.MIME_TYPE, mediaType(name, mimeType));
            values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/");
            values.put(MediaStore.MediaColumns.IS_PENDING, 1);
            Uri collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY);
            Uri uri = resolver.insert(collection, values);
            if (uri == null) throw new IOException("Cannot create pending download");
            try {
                OutputStream output = resolver.openOutputStream(uri);
                if (output == null) throw new IOException("Cannot open pending download");
                return new DownloadFile(resolver, uri, null, name, output);
            } catch (IOException | RuntimeException e) {
                cleanUp(resolver, uri, null);
                throw e;
            }
        }

        File dir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
        if (dir == null) throw new IOException("Download directory unavailable");
        File temporary = File.createTempFile(".download-", ".partial", dir);
        try {
            return new DownloadFile(null, null, temporary, name, new FileOutputStream(temporary));
        } catch (IOException | RuntimeException e) {
            cleanUp(null, null, temporary);
            throw e;
        }
    }

    OutputStream stream() {
        return output;
    }

    void finish() throws IOException {
        output.close();
        if (pendingUri != null) {
            ContentValues values = new ContentValues();
            values.put(MediaStore.MediaColumns.IS_PENDING, 0);
            if (resolver.update(pendingUri, values, null, null) != 1) {
                throw new IOException("Cannot publish download");
            }
        } else {
            publishLegacy(temporary, name);
        }
        finished = true;
    }

    @Override
    public void close() {
        if (finished) return;
        try {
            output.close();
        } catch (IOException ignored) {
            // Still remove the partial file.
        } finally {
            cleanUp(resolver, pendingUri, temporary);
        }
    }

    private static void cleanUp(ContentResolver resolver, Uri uri, File temporary) {
        try {
            if (uri != null) resolver.delete(uri, null, null);
            if (temporary != null) temporary.delete();
        } catch (RuntimeException ignored) {
            // The storage provider may have become unavailable; pending rows also expire.
        }
    }

    private static synchronized void publishLegacy(File temporary, String name) throws IOException {
        File dir = temporary.getParentFile();
        File dest = new File(dir, name);
        int dot = name.lastIndexOf('.');
        String base = dot > 0 ? name.substring(0, dot) : name;
        String extension = dot > 0 ? name.substring(dot) : "";
        for (int i = 1; dest.exists(); i++) {
            dest = new File(dir, base + " (" + i + ")" + extension);
        }
        if (!temporary.renameTo(dest)) throw new IOException("Cannot publish download");
    }

    static String safeName(String candidate) {
        if (candidate == null) return "download";
        String name = candidate.replaceAll("[\\p{Cntrl}<>:\"/\\\\|?*\u202a-\u202e\u2066-\u2069]", "_").trim();
        if (name.isEmpty() || ".".equals(name) || "..".equals(name)) return "download";
        if (name.getBytes(StandardCharsets.UTF_8).length <= MAX_NAME_BYTES) return name;

        int dot = name.lastIndexOf('.');
        String extension = dot > 0 && name.length() - dot <= 20 ? name.substring(dot) : "";
        int remaining = MAX_NAME_BYTES - extension.getBytes(StandardCharsets.UTF_8).length;
        int end = 0;
        while (end < name.length() - extension.length()) {
            int next = end + Character.charCount(name.codePointAt(end));
            remaining -= name.substring(end, next).getBytes(StandardCharsets.UTF_8).length;
            if (remaining < 0) break;
            end = next;
        }
        return name.substring(0, end) + extension;
    }

    static String mediaType(String name, String mimeType) {
        String type = mimeType == null ? "" : mimeType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        if (!type.isEmpty() && !"application/octet-stream".equals(type)) return type;
        int dot = name.lastIndexOf('.');
        String inferred = dot < 0 ? null : MimeTypeMap.getSingleton()
                .getMimeTypeFromExtension(name.substring(dot + 1).toLowerCase(Locale.ROOT));
        return inferred != null ? inferred : "application/octet-stream";
    }
}
