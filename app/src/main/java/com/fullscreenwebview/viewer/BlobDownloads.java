package com.fullscreenwebview.viewer;

import android.annotation.SuppressLint;
import android.content.Context;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.util.Log;
import android.webkit.WebView;
import android.widget.Toast;

import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.ScriptHandler;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/** Origin-scoped Blob downloads. Install and call lifecycle methods on the WebView's UI thread. */
final class BlobDownloads {
    private static final String TAG = "BlobDownloads";
    private static final String BRIDGE = "__fullscreenBlobDownloads";
    // Keep the protocol limits in sync with blob-downloads.js.
    private static final long MAX_BYTES = 256L * 1024 * 1024;
    private static final int CHUNK_BYTES = 64 * 1024;
    private static final int MAX_ENCODED = 4 * ((CHUNK_BYTES + 2) / 3);
    private static final int MAX_NAME = 4096;
    private static final int MAX_MIME = 255;
    private static final long IDLE_MS = 45_000;
    private static final Pattern ID = Pattern.compile("[0-9a-f]{16}");
    private static final Pattern MIME = Pattern.compile("[A-Za-z0-9!#$%&'+.^_`|~\\-]+/[A-Za-z0-9!#$%&'+.^_`|~\\-]+");
    private static final String FAILED = "failed";
    private static final String TOO_LARGE = "too_large";
    private static final String CANCELLED = "cancelled";

    private final WebView view;
    private final Context context;
    private final String origin;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private ScriptHandler script;
    private Transfer active;
    private boolean closed;

    private BlobDownloads(WebView view, String origin) {
        this.view = view;
        this.origin = origin;
        context = view.getContext().getApplicationContext();
    }

    // A bridge instance exists only after both runtime WebView feature checks pass.
    @SuppressLint("RequiresFeature")
    static BlobDownloads install(WebView view, String origin) {
        if (origin == null || !WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)
                || !WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
            return null;
        }
        String source;
        try (InputStream input = view.getContext().getAssets().open("blob-downloads.js")) {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            for (int read; (read = input.read(buffer)) != -1; ) output.write(buffer, 0, read);
            source = new String(output.toByteArray(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            Log.w(TAG, "Blob download script unavailable", e);
            return null;
        }
        BlobDownloads downloads = new BlobDownloads(view, origin);
        Set<String> rules = Collections.singleton(origin);
        boolean listenerAdded = false;
        try {
            WebViewCompat.addWebMessageListener(view, BRIDGE, rules, downloads::onMessage);
            listenerAdded = true;
            downloads.script = WebViewCompat.addDocumentStartJavaScript(view, source, rules);
            return downloads;
        } catch (IllegalArgumentException | UnsupportedOperationException e) {
            if (listenerAdded) WebViewCompat.removeWebMessageListener(view, BRIDGE);
            Log.w(TAG, "Cannot install Blob downloads", e);
            return null;
        }
    }

    void cancel() {
        if (active != null) abort(active, CANCELLED);
    }

    @SuppressLint("RequiresFeature") // Only installed bridges can be closed.
    void close() {
        if (closed) return;
        closed = true;
        cancel();
        try {
            script.remove();
        } finally {
            WebViewCompat.removeWebMessageListener(view, BRIDGE);
        }
    }

    private void onMessage(WebView sender, WebMessageCompat message, Uri sourceOrigin,
                           boolean isMainFrame, JavaScriptReplyProxy proxy) {
        if (closed || sender != view || !isMainFrame || !origin.equals(WebDownloads.origin(sourceOrigin))
                || message.getType() != WebMessageCompat.TYPE_STRING) return;
        String data = message.getData();
        if (data == null || data.length() > MAX_ENCODED + 64) return;
        // type\nid\npayload. Fixed separators avoid parsing arbitrary nested data from the page.
        int first = data.indexOf('\n');
        int second = first + 17;
        if (first < 1 || first > 5 || second >= data.length() || data.charAt(second) != '\n') return;
        String id = data.substring(first + 1, second);
        if (!ID.matcher(id).matches()) return;
        String type = data.substring(0, first);
        int offset = second + 1;
        Transfer transfer = active;
        if ("start".equals(type)) {
            if (transfer != null) {
                if (!transfer.matches(id, proxy)) reply(proxy, id, "!", "busy");
            } else {
                begin(id, proxy, data, offset);
            }
            return;
        }
        if ("abort".equals(type)) {
            if (data.length() - offset > 10) return;
            String reason = data.substring(offset);
            if (!TOO_LARGE.equals(reason) && !CANCELLED.equals(reason)) reason = FAILED;
            if (transfer == null) toast(reason); // Fetch can fail before sending start.
            else if (transfer.matches(id, proxy)) abort(transfer, reason);
            return;
        }
        if (transfer == null || !transfer.matches(id, proxy) || transfer.stopped) return;
        if (transfer.pending || !("chunk".equals(type) || "end".equals(type))) {
            abort(transfer, FAILED);
            return;
        }
        // The chunk number must match the next sequence exactly; don't queue a second write.
        int separator = data.indexOf('\n', offset);
        if (separator < offset || separator - offset > 10 || !Integer.toString(transfer.next).equals(
                data.substring(offset, separator))) {
            abort(transfer, FAILED);
            return;
        }
        int sequence = transfer.next++;
        int start = separator + 1;
        int length = data.length() - start;
        Command command;
        if ("chunk".equals(type) && length > 0 && length <= MAX_ENCODED) {
            command = new Command(sequence, data.substring(start), -1);
        } else if ("end".equals(type) && length > 0 && length <= 9) {
            long count = number(data.substring(start));
            command = count >= 0 && count <= MAX_BYTES ? new Command(sequence, null, count) : null;
        } else {
            command = null;
        }
        if (command == null || !transfer.inbox.offer(command)) {
            abort(transfer, FAILED);
        } else {
            transfer.pending = true;
            resetTimeout(transfer);
        }
    }

    private void begin(String id, JavaScriptReplyProxy proxy, String data, int start) {
        int sizeEnd = data.indexOf('\n', start);
        int mimeEnd = sizeEnd < 0 ? -1 : data.indexOf('\n', sizeEnd + 1);
        if (sizeEnd < start || sizeEnd - start > 16 || mimeEnd < 0 || mimeEnd - sizeEnd - 1 > MAX_MIME
                || data.length() - mimeEnd - 1 > MAX_NAME) {
            rejected(id, proxy, FAILED);
            return;
        }
        String sizeText = data.substring(start, sizeEnd);
        long expected = "-1".equals(sizeText) ? -1 : number(sizeText);
        if (expected < -1) {
            rejected(id, proxy, FAILED);
            return;
        }
        if (expected > MAX_BYTES) {
            rejected(id, proxy, TOO_LARGE);
            return;
        }
        String mime = data.substring(sizeEnd + 1, mimeEnd);
        String type = MIME.matcher(mime).matches() ? mime : "application/octet-stream";
        String name = data.substring(mimeEnd + 1);
        Transfer transfer = new Transfer(id, proxy);
        active = transfer;
        resetTimeout(transfer);
        new Thread(() -> write(transfer, name, type, expected), "Blob download").start();
    }

    private void write(Transfer transfer, String name, String mime, long expected) {
        DownloadFile file = null;
        long written = 0;
        int endSequence = -1;
        String error = FAILED;
        try {
            if (transfer.state.get() != Transfer.RUNNING) return;
            file = DownloadFile.open(context, name, mime);
            OutputStream stream = file.stream();
            acknowledge(transfer, -1);
            while (transfer.state.get() == Transfer.RUNNING) {
                Command command = transfer.inbox.take();
                if (transfer.state.get() != Transfer.RUNNING) return;
                if (command.encoded == null) {
                    if (written != command.count || (expected >= 0 && written != expected)) return;
                    // Cancellation and publication have a single commit point. Once finish has
                    // begun the destination may already be published, and cannot be rolled back.
                    if (transfer.state.compareAndSet(Transfer.RUNNING, Transfer.PUBLISHING)) {
                        file.finish();
                        endSequence = command.sequence;
                    }
                    return;
                }
                byte[] bytes = decode(command.encoded);
                if (bytes == null || bytes.length > CHUNK_BYTES) return;
                if (bytes.length > MAX_BYTES - written) {
                    error = TOO_LARGE;
                    return;
                }
                if (expected >= 0 && bytes.length > expected - written) return;
                stream.write(bytes);
                written += bytes.length;
                acknowledge(transfer, command.sequence);
            }
        } catch (IOException | RuntimeException e) {
            Log.w(TAG, "Blob download could not be written", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            try {
                if (file != null) file.close();
            } catch (RuntimeException e) {
                Log.w(TAG, "Blob download cleanup failed", e);
            } finally {
                int result = endSequence;
                String reason = error;
                ui.post(() -> complete(transfer, result, reason));
            }
        }
    }

    private void acknowledge(Transfer transfer, int sequence) {
        ui.post(() -> {
            if (active != transfer || transfer.stopped) return;
            transfer.pending = false;
            resetTimeout(transfer);
            if (!reply(transfer.proxy, transfer.id, Integer.toString(sequence), "ok")) {
                abort(transfer, CANCELLED);
            }
        });
    }

    private void complete(Transfer transfer, int sequence, String error) {
        active = null; // Only this worker can release the slot, after destination cleanup.
        ui.removeCallbacks(transfer.timeout);
        if (transfer.stopped) return;
        if (sequence >= 0) {
            reply(transfer.proxy, transfer.id, Integer.toString(sequence), "ok");
            Toast.makeText(context, R.string.download_saved, Toast.LENGTH_SHORT).show();
        } else {
            rejected(transfer.id, transfer.proxy, error);
        }
    }

    private void resetTimeout(Transfer transfer) {
        ui.removeCallbacks(transfer.timeout);
        ui.postDelayed(transfer.timeout, IDLE_MS);
    }

    private void abort(Transfer transfer, String reason) {
        if (transfer.stopped) return;
        transfer.stopped = true;
        if (transfer.state.compareAndSet(Transfer.RUNNING, Transfer.ABORTED)) {
            transfer.inbox.clear();
            transfer.inbox.offer(Command.WAKE);
        }
        ui.removeCallbacks(transfer.timeout);
        if (!closed) rejected(transfer.id, transfer.proxy, reason);
    }

    private void rejected(String id, JavaScriptReplyProxy proxy, String reason) {
        reply(proxy, id, "!", reason);
        toast(reason);
    }

    private void toast(String reason) {
        if (CANCELLED.equals(reason)) return;
        int text = TOO_LARGE.equals(reason) ? R.string.download_too_large : R.string.download_failed;
        Toast.makeText(context, text, Toast.LENGTH_SHORT).show();
    }

    @SuppressLint("RequiresFeature") // Proxies come from an installed WebView message listener.
    private static boolean reply(JavaScriptReplyProxy proxy, String id, String sequence, String status) {
        try {
            proxy.postMessage(id + '\n' + sequence + '\n' + status);
            return true;
        } catch (RuntimeException e) {
            // The page or renderer may have disappeared before we could reply.
            return false;
        }
    }

    private static long number(String text) {
        if (text.isEmpty()) return -2;
        long value = 0; // Callers bound the digit count to at most 16.
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < '0' || c > '9') return -2;
            value = value * 10 + (c - '0');
        }
        return value;
    }

    private static byte[] decode(String data) {
        int length = data.length();
        if (length < 4 || (length & 3) != 0) return null;
        int body = length;
        if (data.charAt(body - 1) == '=') body--;
        if (data.charAt(body - 1) == '=') body--;
        for (int i = 0; i < body; i++) {
            char c = data.charAt(i);
            if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9')
                    && c != '+' && c != '/') return null;
        }
        return Base64.decode(data, Base64.NO_WRAP);
    }

    private final class Transfer {
        static final int RUNNING = 0;
        static final int ABORTED = 1;
        static final int PUBLISHING = 2;

        final String id;
        final JavaScriptReplyProxy proxy;
        final ArrayBlockingQueue<Command> inbox = new ArrayBlockingQueue<>(1);
        final AtomicInteger state = new AtomicInteger(RUNNING);
        final Runnable timeout = () -> abort(this, FAILED);
        // UI thread only.
        int next;
        boolean pending = true;
        boolean stopped;

        Transfer(String id, JavaScriptReplyProxy proxy) {
            this.id = id;
            this.proxy = proxy;
        }

        boolean matches(String id, JavaScriptReplyProxy proxy) {
            return this.id.equals(id) && this.proxy == proxy;
        }
    }

    private static final class Command {
        static final Command WAKE = new Command(-1, null, -1);
        final int sequence;
        final String encoded;
        final long count;

        Command(int sequence, String encoded, long count) {
            this.sequence = sequence;
            this.encoded = encoded;
            this.count = count;
        }
    }
}
