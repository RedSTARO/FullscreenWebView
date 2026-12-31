package com.fullscreenwebview.viewer;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.widget.Toast;

import androidx.webkit.URLUtilCompat;

import java.io.ByteArrayInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SSLException;

import okhttp3.Call;
import okhttp3.Callback;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.Response;
import okhttp3.ResponseBody;

/** One app-owned HTTPS WebView origin per enrollment. It never resolves on the network:
 * only DeviceTransport connects to the real upstream (verified HTTPS/WSS). */
final class DevicePage implements AutoCloseable {
    static final int TLS_FAILURE = 598, NETWORK_FAILURE = 599;
    final TrustedDevice device;
    final String origin;
    final String route;
    private final Context context;
    private final DeviceTransport transport;
    private final DeviceRequests requests;
    private final DeviceChannel channel;
    private final AtomicInteger downloading = new AtomicInteger();
    private volatile boolean closed;
    private volatile boolean loginRequired, loggedOut;

    static String origin(String id) { return "https://" + id + ".remotedsh.invalid"; }

    DevicePage(WebView view, TrustedDevice device, String route, DeviceTransport.Session session, LanNetwork network)
            throws GeneralSecurityException, IOException {
        this.device = device;
        this.route = route;
        this.origin = origin(device.pageId(route));
        context = view.getContext().getApplicationContext();
        view.getSettings().setCacheMode(WebSettings.LOAD_NO_CACHE);
        transport = new DeviceTransport(route, device.ca, session, network);
        requests = new DeviceRequests(context.getCacheDir());
        try {
            channel = new DeviceChannel(view, origin, transport, requests);
        } catch (RuntimeException | IOException failure) {
            transport.close();
            throw failure;
        }
    }

    String startUrl() { return origin + (transport.signedIn() ? "/" : "/__login"); }

    void changeNetwork(LanNetwork network) { transport.changeNetwork(network); }

    void onSessionExpired(Runnable callback) { transport.onSessionExpired(callback); }
    boolean signedIn() { return !closed && transport.signedIn(); }
    boolean needsLogin(String url) { return loginRequired && (origin + "/__login").equals(url); }
    boolean loggedOut() { return loggedOut; }

    boolean login(byte[] password) throws IOException {
        if (closed || !transport.login(password)) return false;
        loginRequired = loggedOut = false;
        return true;
    }

    static String path(String origin, String url) {
        if (!origin.equals(WebAddress.origin(url)) || !url.equals(WebAddress.withoutDshToken(url))) return null;
        HttpUrl parsed = HttpUrl.parse(url);
        if (parsed == null || !parsed.isHttps() || !origin.equals("https://" + parsed.host())
                || parsed.port() != 443 || !parsed.username().isEmpty() || !parsed.password().isEmpty()
                || parsed.encodedPath().startsWith("//")) return null;
        return parsed.encodedPath() + (parsed.encodedQuery() == null ? "" : "?" + parsed.encodedQuery());
    }

    boolean canNavigate(String url) {
        String path = path(origin, url);
        return !closed && path != null && !path.startsWith(DeviceRequests.RESPONSE);
    }

    // DSH mounts static HTML using srcdoc, and interactive HTML using a sandboxed
    // Blob owned by the device page. These local child URLs have no upstream path.
    static boolean localPreview(String origin, String url, boolean main) {
        if (main) return false;
        if ("about:srcdoc".equals(url) || "about:blank".equals(url)) return true;
        String prefix = "blob:" + origin + "/";
        return url.startsWith(prefix) && url.substring(prefix.length()).matches(
                "[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(?:#.*)?");
    }

    // Markdown may use an external HTTPS <img> rather than the authenticated /api/file
    // route. Only a browser image load may use WebView's own network stack. It has
    // neither DeviceTransport's private CookieJar nor the enrolled CA.
    static boolean externalImage(String url, String method, boolean main, Map<String, String> headers) {
        if (main || !"GET".equals(method) || !url.startsWith("https://")) return false;
        HttpUrl parsed = HttpUrl.parse(url);
        if (parsed == null || !parsed.isHttps() || !parsed.username().isEmpty() || !parsed.password().isEmpty()) return false;
        String host = parsed.host();
        if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        if (!host.contains(".") || host.endsWith(".invalid") || host.endsWith(".local")
                || host.endsWith(".localhost") || host.matches("[0-9.]+")) return false;
        String dest = null, accept = null;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String name = entry.getKey();
            if ("Cookie".equalsIgnoreCase(name) || "Authorization".equalsIgnoreCase(name)) return false;
            if ("Sec-Fetch-Dest".equalsIgnoreCase(name)) dest = entry.getValue();
            if ("Accept".equalsIgnoreCase(name)) accept = entry.getValue();
        }
        return dest != null ? "image".equalsIgnoreCase(dest)
                : accept != null && accept.trim().regionMatches(true, 0, "image/", 0, 6);
    }

    WebResourceResponse intercept(WebResourceRequest request) {
        String method = request.getMethod();
        String url = request.getUrl().toString();
        boolean main = request.isForMainFrame();
        boolean get = "GET".equals(method);
        if (!closed && get && localPreview(origin, url, main)) return null;
        String target = path(origin, url);
        if (!closed && target == null && externalImage(url, method, main, request.getRequestHeaders())) return null;
        if (closed || target == null || (!get && !"HEAD".equals(method))) return empty(403);
        String id = null;
        Response response = null;
        try {
            Call call;
            if (target.startsWith(DeviceRequests.RESPONSE)) {
                if (main || !get) return empty(403);
                String key = target.substring(DeviceRequests.RESPONSE.length());
                if (!DeviceRequests.validId(key)) return empty(404);
                DeviceRequests.Upload upload = requests.take(key);
                id = key;
                channel.consumed(id);
                target = upload.path;
                call = transport.call(upload.method, target, upload.headers, upload);
                requests.bind(id, upload, call);
            } else {
                call = transport.call(method, target, request.getRequestHeaders(), null);
            }
            response = call.execute();
            if (closed) return empty(403);
            int status = response.code();
            if (main && get && "/__login".equals(target) && status == 200) {
                // Render the credential prompt natively. Neither the password nor the
                // remember choice is exposed to the page's scripts or to its storage.
                loginRequired = true;
                return empty(200);
            }
            if ("/__logout".equals(target) && status == 303 && "/__login".equals(response.header("Location"))) {
                loggedOut = true;
            }
            if (status >= 300 && status < 400) {
                // Android's WebResourceResponse cannot represent a redirect. Only synthesize
                // the gateway's two known login transitions; never open a Location URL.
                String location = response.header("Location");
                if (status != 303) return empty(502);
                if ("/__login".equals(target) && "/".equals(location) && transport.signedIn()) {
                    return id != null ? empty(204) : main ? navigate("/") : empty(403);
                }
                if ("/__login".equals(location) && main) return navigate("/__login");
                return empty(403);
            }
            if (main && status == 401 && !"/__login".equals(target)) return navigate("/__login");
            if (status < 200 || status > 599 || status == 204 || status == 205) {
                return empty(status == 204 || status == 205 ? status : 502);
            }
            WebResourceResponse result = stream(response, id, main);
            response = null; // WebView now owns the body. Release the transaction when the stream closes.
            id = null;
            return result;
        } catch (SSLException failure) {
            return empty(TLS_FAILURE);
        } catch (IOException | RuntimeException failure) {
            return empty(NETWORK_FAILURE);
        } finally {
            if (response != null) response.close();
            if (id != null) requests.release(id, false);
        }
    }

    private WebResourceResponse stream(Response response, String id, boolean main) throws IOException {
        ResponseBody body = response.body();
        if (body == null) throw new IOException("Missing response");
        MediaType type = body.contentType();
        String mime = type == null ? "application/octet-stream" : type.type() + "/" + type.subtype();
        String encoding = type == null || type.charset() == null ? null : type.charset().name();
        Map<String, String> headers = responseHeaders(response, id != null, main);
        InputStream stream = new FilterInputStream(body.byteStream()) {
            @Override public void close() throws IOException {
                try { super.close(); }
                finally { if (id != null) requests.release(id, false); }
            }
        };
        return new WebResourceResponse(mime, encoding, response.code(), response.isSuccessful() ? "OK" : "Error",
                headers, stream);
    }

    static Map<String, String> responseHeaders(Response response, boolean bridged, boolean main) {
        Map<String, String> headers = new LinkedHashMap<>();
        // Never surface session, transport, redirect or cross-origin permission headers to JS.
        for (String name : new String[]{"Content-Type", "Content-Length", "Content-Disposition",
                "Content-Range", "Accept-Ranges", "X-Content-Type-Options", "Content-Security-Policy",
                "Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Permissions-Policy"}) {
            String value = response.header(name);
            if (value != null) headers.put(name, value);
        }
        // WebView can synthesize a bare Content-Type from mimeType and combine it
        // with our header. Fetch then sees an ambiguous media type or no boundary.
        // Carry the original field once, separately, only for one-shot RPC reads.
        String contentType = headers.get("Content-Type");
        if (bridged && !main && contentType != null
                && "multipart/form-data".equalsIgnoreCase(contentType.split(";", 2)[0].trim())) {
            headers.put("X-RemoteDSH-Multipart", headers.remove("Content-Type"));
        }
        headers.put("Cache-Control", "no-store");
        if (main) {
            headers.put("Referrer-Policy", "no-referrer");
            // Keep the WebView interceptor authoritative. No persistent service worker, native
            // form submission, or direct WebSocket outside the authenticated app channel.
            String policy = "worker-src blob:; connect-src 'self' blob: data:; form-action 'none'; base-uri 'self'";
            String previous = headers.get("Content-Security-Policy");
            headers.put("Content-Security-Policy", previous == null ? policy : previous + ", " + policy);
        }
        return headers;
    }

    private static WebResourceResponse navigate(String path) {
        String html = "<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=\"0;url=" + path + "\">";
        return new WebResourceResponse("text/html", "UTF-8", 200, "OK",
                Collections.singletonMap("Cache-Control", "no-store"),
                new ByteArrayInputStream(html.getBytes(StandardCharsets.UTF_8)));
    }

    private static WebResourceResponse empty(int code) {
        return new WebResourceResponse("text/plain", "UTF-8", code, code == 204 ? "No Content" : "Unavailable",
                Collections.singletonMap("Cache-Control", "no-store"), new ByteArrayInputStream(new byte[0]));
    }

    void download(String url, String disposition, String mime) {
        String target = path(origin, url);
        if (target == null || !canNavigate(url)) { toast(R.string.download_unsupported); return; }
        if (downloading.incrementAndGet() > 4) {
            downloading.decrementAndGet();
            toast(R.string.download_busy);
            return;
        }
        try {
            transport.call("GET", target, Collections.emptyMap(), null).enqueue(new Callback() {
                @Override public void onFailure(Call call, IOException error) {
                    downloading.decrementAndGet();
                    toast(R.string.download_failed);
                }

                @Override public void onResponse(Call call, Response response) {
                    try (Response ignored = response) {
                        ResponseBody body = response.body();
                        if (response.code() == 401 || response.code() == 403) { toast(R.string.download_sign_in); return; }
                        if (response.code() != 200 || body == null || closed) throw new IOException();
                        String type = response.header("Content-Type", mime);
                        String name = URLUtilCompat.guessFileName(url, response.header("Content-Disposition", disposition), type);
                        try (DownloadFile file = DownloadFile.open(context, DownloadFile.safeName(name), type)) {
                            byte[] buf = new byte[65536];
                            long total = 0;
                            InputStream stream = body.byteStream();
                            for (int n; (n = stream.read(buf)) != -1;) {
                                if (closed) throw new IOException();
                                file.stream().write(buf, 0, n);
                                total += n;
                            }
                            if (closed || (body.contentLength() >= 0 && total != body.contentLength())) throw new IOException();
                            file.finish();
                        }
                        toast(R.string.download_saved);
                    } catch (IOException | RuntimeException error) {
                        toast(R.string.download_failed);
                    } finally { downloading.decrementAndGet(); }
                }
            });
            toast(R.string.download_in_progress);
        } catch (RuntimeException error) {
            downloading.decrementAndGet();
            toast(R.string.download_failed);
        }
    }

    private void toast(int message) {
        new Handler(Looper.getMainLooper()).post(() -> {
            if (!closed) Toast.makeText(context, message, Toast.LENGTH_SHORT).show();
        });
    }

    @Override public void close() {
        closed = true;
        transport.onSessionExpired(() -> {});
        try { channel.close(); } finally { transport.close(); }
    }
}
