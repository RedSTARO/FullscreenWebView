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
 * only DeviceTransport connects to the real upstream (verified HTTPS/WSS on port 3081). */
final class DevicePage implements AutoCloseable {
    static final int TLS_FAILURE = 598, NETWORK_FAILURE = 599;
    final TrustedDevice device;
    final String origin;
    private final Context context;
    private final DeviceTransport transport;
    private final DeviceRequests requests;
    private final DeviceChannel channel;
    private final AtomicInteger downloading = new AtomicInteger();
    private volatile boolean closed;

    static String origin(String id) { return "https://" + id + ".remotedsh.invalid"; }

    DevicePage(WebView view, TrustedDevice device, DeviceTransport.Session session)
            throws GeneralSecurityException, IOException {
        this.device = device;
        this.origin = origin(device.id);
        context = view.getContext().getApplicationContext();
        view.getSettings().setCacheMode(WebSettings.LOAD_NO_CACHE);
        transport = new DeviceTransport(device.origin, device.ca, session);
        requests = new DeviceRequests(context.getCacheDir());
        try {
            channel = new DeviceChannel(view, origin, transport, requests);
        } catch (RuntimeException | IOException failure) {
            transport.close();
            throw failure;
        }
    }

    String startUrl() { return origin + (transport.signedIn() ? "/" : "/__login"); }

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

    WebResourceResponse intercept(WebResourceRequest request) {
        String method = request.getMethod();
        String target = path(origin, request.getUrl().toString());
        boolean main = request.isForMainFrame();
        boolean get = "GET".equals(method);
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
        Map<String, String> headers = new LinkedHashMap<>();
        // Never surface session, transport, redirect or cross-origin permission headers to JS.
        for (String name : new String[]{"Content-Type", "Content-Length", "Content-Disposition",
                "Content-Range", "Accept-Ranges", "X-Content-Type-Options", "Content-Security-Policy",
                "Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Permissions-Policy"}) {
            String value = response.header(name);
            if (value != null) headers.put(name, value);
        }
        headers.put("Cache-Control", "no-store");
        if (main) {
            // Keep the WebView interceptor authoritative. No persistent service worker, native
            // form submission, or direct WebSocket outside the authenticated app channel.
            String policy = "worker-src blob:; connect-src 'self' blob: data:; form-action 'none'; base-uri 'self'";
            String previous = headers.get("Content-Security-Policy");
            headers.put("Content-Security-Policy", previous == null ? policy : previous + ", " + policy);
        }
        InputStream stream = new FilterInputStream(body.byteStream()) {
            @Override public void close() throws IOException {
                try { super.close(); }
                finally { if (id != null) requests.release(id, false); }
            }
        };
        return new WebResourceResponse(mime, encoding, response.code(), response.isSuccessful() ? "OK" : "Error",
                headers, stream);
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
        try { channel.close(); } finally { transport.close(); }
    }
}
