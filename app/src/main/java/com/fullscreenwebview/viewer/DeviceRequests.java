package com.fullscreenwebview.viewer;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

import okhttp3.Call;
import okhttp3.MediaType;
import okhttp3.RequestBody;
import okio.Buffer;
import okio.BufferedSink;
import okio.ByteString;

/** A WebResourceRequest has no body. Stage one bounded, single-use body per fetch.
 * Only the WebView that owns this table can redeem an ID, and never by navigation. */
final class DeviceRequests implements Closeable {
    static final String RESPONSE = "/__device_response/";
    static final int CHUNK = 64 * 1024;
    static final int MAX_BYTES = 256 * 1024 * 1024;
    private static final int MAX_PENDING = 64;
    private static final int MEMORY_LIMIT = 256 * 1024;
    private final File cache;
    private final Map<String, Upload> uploads = new HashMap<>();
    private int staged;
    private boolean closed;

    DeviceRequests(File cache) { this.cache = cache; }

    static boolean validId(String id) {
        return id != null && id.matches("[0-9a-f]{32}");
    }

    synchronized void begin(String id, JSONObject message) throws JSONException, IOException {
        if (closed || !validId(id) || uploads.size() >= MAX_PENDING || uploads.containsKey(id)) {
            throw new IOException("Unavailable request ID");
        }
        Upload upload = new Upload(message);
        uploads.put(id, upload);
    }

    synchronized void chunk(String id, String encoded) throws IOException {
        Upload upload = writing(id);
        if (encoded.length() > (CHUNK + 2) / 3 * 4) throw new IOException("Oversized chunk");
        ByteString bytes = ByteString.decodeBase64(encoded);
        if (bytes == null || bytes.size() == 0 || bytes.size() > CHUNK
                || bytes.size() > upload.limit - upload.size || bytes.size() > MAX_BYTES - staged) {
            throw new IOException("Invalid upload");
        }
        upload.append(cache, bytes);
        staged += bytes.size();
    }

    synchronized void end(String id) throws IOException { writing(id).ready = true; }

    private Upload writing(String id) throws IOException {
        Upload upload = uploads.get(id);
        if (upload == null || upload.ready) throw new IOException("Request not writable");
        return upload;
    }

    synchronized Upload take(String id) throws IOException {
        Upload upload = uploads.get(id);
        if (upload == null || !upload.ready || upload.taken) throw new IOException("Unknown request");
        upload.taken = true;
        return upload;
    }

    synchronized void bind(String id, Upload upload, Call call) throws IOException {
        if (uploads.get(id) != upload || !upload.taken) throw new IOException("Cancelled");
        upload.call = call;
    }

    synchronized void release(String id, boolean cancel) {
        Upload upload = uploads.remove(id);
        if (upload == null) return;
        if (cancel && upload.call != null) upload.call.cancel();
        staged -= upload.size;
        upload.close();
    }

    synchronized void expire(String id) {
        Upload upload = uploads.get(id);
        if (upload != null && !upload.taken) release(id, true);
    }

    @Override public synchronized void close() {
        closed = true;
        for (String id : uploads.keySet().toArray(new String[0])) release(id, true);
    }

    static final class Upload extends RequestBody implements Closeable {
        final Map<String, String> headers = new HashMap<>();
        final String path, method;
        final int limit;
        private final Buffer memory = new Buffer();
        private RandomAccessFile file;
        private int size;
        private boolean ready, taken;
        private Call call;

        Upload(JSONObject message) throws JSONException, IOException {
            path = message.getString("path");
            method = message.getString("method");
            boolean post = "POST".equals(method);
            if (post && "/__login".equals(path)) limit = 4096;
            else if (post && "/remote-web-control/control".equals(path)) limit = 64 * 1024;
            else if (path.startsWith("/api/") && path.length() <= 16384 && (post || "PUT".equals(method)
                    || "PATCH".equals(method) || "DELETE".equals(method))) limit = MAX_BYTES;
            else throw new IOException("Unsupported endpoint");
            JSONObject raw = message.getJSONObject("headers");
            for (Iterator<String> keys = raw.keys(); keys.hasNext();) {
                String key = keys.next();
                if (key.equalsIgnoreCase("content-type") || key.equalsIgnoreCase("accept")
                        || key.equalsIgnoreCase("x-dsh-remote-control")) headers.put(key, raw.getString(key));
            }
        }

        private void append(File cache, ByteString bytes) throws IOException {
            // Login and ordinary RPCs stay in RAM. For large uploads use an app-private,
            // unlinked temporary file: process death also releases the file descriptor.
            if (file == null && size + bytes.size() > MEMORY_LIMIT) {
                File temp = File.createTempFile("device-upload-", ".tmp", cache);
                if (!cache.getCanonicalFile().equals(temp.getCanonicalFile().getParentFile())) {
                    throw new IOException("Bad temporary directory");
                }
                file = new RandomAccessFile(temp, "rw");
                if (!temp.delete()) throw new IOException("Temporary file could not be detached");
                file.write(memory.readByteArray());
            }
            if (file != null) file.write(bytes.toByteArray());
            else memory.write(bytes);
            size += bytes.size();
        }

        @Override public MediaType contentType() { return null; } // Preserve multipart boundary headers.
        @Override public long contentLength() { return size; }
        @Override public boolean isOneShot() { return true; }
        @Override public void writeTo(BufferedSink sink) throws IOException {
            if (file == null) {
                sink.write(memory, size);
            } else {
                file.seek(0);
                byte[] bytes = new byte[CHUNK];
                for (int n; (n = file.read(bytes)) != -1;) sink.write(bytes, 0, n);
            }
        }

        @Override public void close() {
            if (file != null) try { file.close(); } catch (IOException ignored) { }
        }
    }
}
