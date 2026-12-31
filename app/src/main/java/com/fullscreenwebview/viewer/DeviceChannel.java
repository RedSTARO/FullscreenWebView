package com.fullscreenwebview.viewer;

import android.annotation.SuppressLint;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.webkit.WebView;

import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.ScriptHandler;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;

/** The two things shouldInterceptRequest cannot carry: request bodies and the DSH text mux.
 * No unrestricted JavascriptInterface, URL-based socket factory or access to cookies. */
final class DeviceChannel implements AutoCloseable {
    private static final String BRIDGE = "__remoteDevice";
    private static final String TAG = "RemoteDSH-Mux";
    // Validate individual IPC envelopes, never the full inbound/outbound message.
    private static final int MAX_BRIDGE_PACKET = 8 * 1024 * 1024;
    private final WebView view;
    private final String origin;
    private final DeviceTransport transport;
    private final DeviceRequests requests;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ThreadPoolExecutor worker = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(256));
    private final Map<String, Socket> sockets = new HashMap<>();
    private final Map<String, Runnable> timers = new HashMap<>();
    private final ScriptHandler script;
    private volatile boolean closed;

    @SuppressLint("RequiresFeature")
    DeviceChannel(WebView view, String origin, DeviceTransport transport, DeviceRequests requests) throws IOException {
        this.view = view;
        this.origin = origin;
        this.transport = transport;
        this.requests = requests;
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)
                || !WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
            throw new UnsupportedOperationException("Update Android WebView");
        }
        String source;
        try (InputStream input = view.getContext().getAssets().open("device-channel.js")) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            for (int n; (n = input.read(buffer)) != -1;) bytes.write(buffer, 0, n);
            source = new String(bytes.toByteArray(), StandardCharsets.UTF_8);
        }
        Set<String> scope = Collections.singleton(origin);
        WebViewCompat.addWebMessageListener(view, BRIDGE, scope, this::onMessage);
        try {
            script = WebViewCompat.addDocumentStartJavaScript(view, source, scope);
        } catch (RuntimeException failure) {
            WebViewCompat.removeWebMessageListener(view, BRIDGE);
            throw failure;
        }
    }

    private void onMessage(WebView sender, WebMessageCompat message, Uri source, boolean mainFrame,
                           JavaScriptReplyProxy proxy) {
        if (closed || sender != view || !mainFrame || !origin.equals(WebAddress.rootOrigin(source.toString()))
                || message.getType() != WebMessageCompat.TYPE_STRING) return;
        String data = message.getData();
        if (data == null || data.length() > MAX_BRIDGE_PACKET) return;
        try {
            worker.execute(() -> handle(proxy, data));
        } catch (RejectedExecutionException busy) {
            // The sender must wait for each ack. A flooded channel cannot safely stay connected.
            if (!closed) close();
        }
    }

    private void handle(JavaScriptReplyProxy proxy, String data) {
        if (closed) return;
        String id = null;
        try {
            JSONObject message = new JSONObject(data);
            id = message.getString("id");
            if (!DeviceRequests.validId(id)) return;
            String op = message.getString("op");
            switch (op) {
                case "open":
                case "send":
                case "send-part":
                case "close":
                    socket(proxy, id, op, message);
                    return;
                case "begin": requests.begin(id, message); break;
                case "chunk": requests.chunk(id, message.getString("data")); break;
                case "end": requests.end(id); break;
                case "cancel":
                    requests.release(id, true);
                    timeout(id, false);
                    return;
                default: throw new IOException("Unknown operation");
            }
            timeout(id, true);
            reply(proxy, id, "ack", null);
        } catch (IOException | JSONException | RuntimeException badRequest) {
            if (!DeviceRequests.validId(id)) return;
            requests.release(id, true);
            timeout(id, false);
            reply(proxy, id, "error", null);
        }
    }

    // A renderer can disappear between 'end' and the single-use GET. Do not retain its body.
    private void timeout(String id, boolean arm) {
        ui.post(() -> {
            if (closed) return;
            Runnable old = timers.remove(id);
            if (old != null) ui.removeCallbacks(old);
            if (!arm) return;
            Runnable expire = () -> {
                timers.remove(id);
                requests.expire(id);
            };
            timers.put(id, expire);
            ui.postDelayed(expire, 60_000);
        });
    }

    void consumed(String id) { timeout(id, false); }

    @SuppressLint("RequiresFeature")
    private void reply(JavaScriptReplyProxy recipient, String id, String event, Object data) {
        if (closed) return;
        try {
            JSONObject result = new JSONObject().put("id", id).put("event", event);
            if (data instanceof Integer) {
                int code = (Integer) data;
                result.put("code", code).put("clean", code != 1006).put("reason", "");
            } else if (data != null) result.put("data", data);
            String json = result.toString();
            ui.post(() -> {
                if (closed) return;
                try { recipient.postMessage(json); }
                catch (IllegalStateException ignored) { /* Document already left. */ }
            });
        } catch (JSONException impossible) { throw new AssertionError(impossible); }
    }

    private synchronized void socket(JavaScriptReplyProxy proxy, String id, String op, JSONObject message) {
        if (closed) return;
        Socket current = sockets.get(id);
        try {
            if ("open".equals(op)) {
                if (!transport.signedIn()) {
                    transport.checkSession();
                    throw new IOException("Sign-in required");
                }
                if (current != null || sockets.size() >= 8) {
                    throw new IOException("Socket unavailable");
                }
                current = new Socket(proxy, id);
                sockets.put(id, current);
                current.connection = transport.socket(current);
            } else if (current != null && current.proxy == proxy) {
                if ("send".equals(op)) {
                    if (!current.connection.send(message.getString("data"))) throw new IOException("Socket closed");
                } else if ("send-part".equals(op)) {
                    String wire = current.text.uplink(message.getString("data"), message.getBoolean("last"), current.negotiated);
                    if (wire != null && !current.connection.send(wire)) throw new IOException("Socket closed");
                    current.acknowledge();
                } else {
                    int code = message.optInt("code", 1000);
                    if (code != 1000 && (code < 3000 || code > 4999)) throw new IOException("Bad close code");
                    current.connection.close(code, message.optString("reason", ""));
                }
            }
        } catch (IOException | JSONException | RuntimeException failure) {
            if (current != null && current.proxy == proxy) {
                sockets.remove(id);
                if (current.connection != null) current.connection.cancel();
            }
            reply(proxy, id, "error", null);
            reply(proxy, id, "close", 1006);
        }
    }

    private final class Socket extends WebSocketListener {
        final JavaScriptReplyProxy proxy;
        final String id;
        final SocketText text = new SocketText();
        volatile boolean negotiated;
        WebSocket connection;

        Socket(JavaScriptReplyProxy proxy, String id) { this.proxy = proxy; this.id = id; }

        @Override public void onOpen(WebSocket ws, Response response) {
            negotiated = "1".equals(response.header(SocketText.HEADER));
            reply(proxy, id, "open", null);
        }

        void acknowledge() {
            synchronized (DeviceChannel.this) {
                if (closed || sockets.get(id) != this) return;
                if (connection.queueSize() > 1024 * 1024) {
                    ui.postDelayed(this::acknowledge, 15);
                    return;
                }
                reply(proxy, id, "sent", null);
            }
        }
        @Override public void onMessage(WebSocket ws, String text) {
            // OkHttp has already reassembled the WSS message. Keep each UI
            // bridge post small and deliver just one complete event to DSH.
            SocketText.deliver(text, (event, part) -> reply(proxy, id, event, part));
        }
        @Override public void onMessage(WebSocket ws, ByteString bytes) { ws.close(1003, "Text only"); }
        @Override public void onClosing(WebSocket ws, int code, String reason) { ws.close(1000, ""); }
        @Override public void onClosed(WebSocket ws, int code, String reason) { finish(code); }
        @Override public void onFailure(WebSocket ws, Throwable failure, Response response) {
            // Do not log exception messages, URLs, cookie headers or payloads.
            if (!closed) Log.w(TAG, "Closed: " + failure.getClass().getSimpleName()
                    + " http=" + (response == null ? 0 : response.code()));
            finish(1006);
        }

        private void finish(int code) {
            synchronized (DeviceChannel.this) {
                if (!sockets.remove(id, this)) return;
            }
            if (code == 1006) reply(proxy, id, "error", null);
            reply(proxy, id, "close", code);
        }
    }

    @SuppressLint("RequiresFeature")
    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        worker.shutdownNow();
        ui.removeCallbacksAndMessages(null);
        timers.clear();
        for (Socket socket : sockets.values()) socket.connection.cancel();
        sockets.clear();
        requests.close();
        script.remove();
        WebViewCompat.removeWebMessageListener(view, BRIDGE);
    }
}
