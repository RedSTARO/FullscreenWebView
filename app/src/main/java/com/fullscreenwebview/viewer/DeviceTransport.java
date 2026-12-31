package com.fullscreenwebview.viewer;

import java.io.IOException;
import java.net.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import okhttp3.Call;
import okhttp3.ConnectionPool;
import okhttp3.ConnectionSpec;
import okhttp3.Cookie;
import okhttp3.CookieJar;
import okhttp3.EventListener;
import okhttp3.FormBody;
import okhttp3.HttpUrl;
import okhttp3.Interceptor;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;

/** One enrollment, one HTTPS authority and one private TLS connection pool. */
final class DeviceTransport implements AutoCloseable {
    private static final String LOGIN = "/__login";
    private static final String COOKIE = "__Host-dsh_remote_web";
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final Pattern ROOT_PATH = Pattern.compile("(?i);\\s*Path\\s*=\\s*/\\s*(?:;|$)");
    private static final Pattern DOMAIN = Pattern.compile("(?i);\\s*Domain\\s*=");
    private static final Pattern INVALID_PATH = Pattern.compile("[\\x00-\\x1f\\x7f#\\\\]");

    /** Retained only by the activity while switching between enrolled devices. */
    static final class Session {
        private final String origin;
        private final X509Certificate ca;
        private Cookie cookie;
        private long generation;

        Session(String origin, X509Certificate ca) {
            this.origin = origin;
            this.ca = ca;
        }

        synchronized void clear() {
            cookie = null;
            generation++; // A late login response must not resurrect the session.
        }
    }

    private final HttpUrl base;
    private final Session session;
    private final boolean retainSession;
    private final long generation;
    // Both fields are protected by session. Never pool sockets across Android networks.
    private OkHttpClient client;
    private LanNetwork network;
    private long acceptedLogins;
    private volatile Runnable sessionExpired = () -> {};
    // Dispatcher alone no longer tracks a synchronous call once execute() returns a stream.
    private final Set<Call> calls = Collections.newSetFromMap(new WeakHashMap<>());
    private final Set<WebSocket> sockets = Collections.newSetFromMap(new WeakHashMap<>());

    DeviceTransport(String origin, X509Certificate ca) throws GeneralSecurityException {
        this(origin, ca, null);
    }

    DeviceTransport(String origin, X509Certificate ca, Session retained) throws GeneralSecurityException {
        this(origin, ca, retained, LanNetwork.SYSTEM);
    }

    DeviceTransport(String origin, X509Certificate ca, Session retained, LanNetwork network) throws GeneralSecurityException {
        // TrustedDevice validates the LAN host and port. Reject paths, userinfo and non-HTTPS here too.
        base = HttpUrl.parse(origin);
        if (base == null || !base.isHttps() || !origin.equals("https://" + base.host() + ":" + base.port())) {
            throw new IllegalArgumentException("Expected a canonical HTTPS origin");
        }
        retainSession = retained != null;
        session = retainSession ? retained : new Session(origin, ca);
        if (!origin.equals(session.origin) || !ca.equals(session.ca)) {
            throw new IllegalArgumentException("Session belongs to a different device");
        }
        this.network = LanEndpoint.LOCAL_IP.equals(base.host()) ? LanNetwork.SYSTEM : network;
        client = this.network.bind(verifiedClient(ca))
                .cookieJar(new DeviceCookies())
                .addInterceptor(this::exchange)
                .eventListener(new EventListener() {
                    @Override public void callEnd(Call call) { finished(call); }
                    @Override public void callFailed(Call call, IOException failure) { finished(call); }
                })
                .connectTimeout(5, TimeUnit.SECONDS)
                .writeTimeout(60, TimeUnit.SECONDS)
                .readTimeout(90, TimeUnit.SECONDS) // SSE sends heartbeats every 15 s; no total deadline.
                .pingInterval(12, TimeUnit.SECONDS)
                .build();
        synchronized (session) {
            generation = ++session.generation;
        }
    }

    // Selection and actual traffic must enforce the same CA, hostname, TLS and redirect rules.
    // Only the selected route gets a session jar, never the availability checks.
    static OkHttpClient.Builder verifiedClient(X509Certificate ca) throws GeneralSecurityException {
        X509TrustManager trust = deviceTrust(ca);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, new TrustManager[]{trust}, null);
        return new OkHttpClient.Builder()
                .sslSocketFactory(tls.getSocketFactory(), trust)
                .connectionSpecs(Collections.singletonList(ConnectionSpec.MODERN_TLS))
                .proxy(Proxy.NO_PROXY)
                .followRedirects(false).followSslRedirects(false)
                .retryOnConnectionFailure(false);
    }

    private static X509TrustManager deviceTrust(X509Certificate ca) throws GeneralSecurityException {
        ca.checkValidity();
        TrustedDevice.verifyRoot(ca);
        KeyStore anchors = KeyStore.getInstance(KeyStore.getDefaultType());
        try {
            anchors.load(null, null);
        } catch (IOException e) {
            throw new GeneralSecurityException("Cannot initialize device trust", e);
        }
        anchors.setCertificateEntry("device", ca);
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(anchors);
        TrustManager[] managers = factory.getTrustManagers();
        if (managers.length != 1 || !(managers[0] instanceof X509TrustManager delegate)) {
            throw new GeneralSecurityException("No X.509 trust manager");
        }
        return new X509TrustManager() {
            @Override public X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }

            @Override public void checkClientTrusted(X509Certificate[] chain, String type) throws CertificateException {
                delegate.checkClientTrusted(chain, type);
            }

            @Override public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
                delegate.checkServerTrusted(chain, type);
                // PKIX may accept an intermediate and does not check the trust anchor's dates.
                X509Certificate leaf = chain[0];
                ca.checkValidity();
                leaf.checkValidity();
                if (leaf.getBasicConstraints() >= 0 || !leaf.getIssuerX500Principal().equals(ca.getSubjectX500Principal())) {
                    throw new CertificateException("Expected a device server certificate");
                }
                try {
                    leaf.verify(ca.getPublicKey());
                } catch (GeneralSecurityException e) {
                    throw new CertificateException("Server not directly signed by the device CA", e);
                }
            }
        };
    }

    Call call(String method, String path, Map<String, String> headers, RequestBody body) {
        if (path == null || !path.startsWith("/") || path.startsWith("//") || INVALID_PATH.matcher(path).find()) {
            throw new IllegalArgumentException("Expected a device path");
        }
        int query = path.indexOf('?');
        String route = query < 0 ? path : path.substring(0, query);
        // Set components, never resolve an untrusted reference against the origin.
        HttpUrl url = base.newBuilder().encodedPath(route)
                .encodedQuery(query < 0 ? null : path.substring(query + 1)).build();
        if (!route.equals(url.encodedPath()) || url.queryParameterNames().contains("token")) {
            throw new IllegalArgumentException("Noncanonical path or URL login");
        }
        boolean post = "POST".equals(method);
        boolean write = post || "PUT".equals(method) || "PATCH".equals(method) || "DELETE".equals(method);
        if (!"GET".equals(method) && !"HEAD".equals(method)
                && !(post && (LOGIN.equals(route) || "/remote-web-control/control".equals(route)))
                && !(write && route.startsWith("/api/"))) {
            throw new IllegalArgumentException("Unsupported device route");
        }
        if (write && body == null) body = RequestBody.create(new byte[0]);
        Request.Builder request = new Request.Builder().url(url).method(method, body)
                .header("Origin", session.origin).header("Cache-Control", "no-store");
        if (headers != null) {
            for (Map.Entry<String, String> header : headers.entrySet()) {
                switch (header.getKey().toLowerCase(Locale.ROOT)) {
                    case "accept", "content-type", "range", "if-range", "last-event-id", "x-dsh-remote-control" ->
                            request.header(header.getKey(), header.getValue());
                }
            }
        }
        synchronized (session) {
            ensureOpen();
            Call call = client.newCall(request.tag(LanNetwork.class, network).build());
            calls.add(call);
            return call;
        }
    }

    WebSocket socket(WebSocketListener listener) {
        // OkHttp uses WSS for an HTTPS upgrade request, with the very same TLS and cookie policy.
        Request.Builder request = new Request.Builder().url(base.newBuilder().encodedPath("/api/remote.mux").build())
                .header(SocketText.HEADER, "1")
                .header("Origin", session.origin);
        synchronized (session) {
            ensureOpen();
            // Bound just the upgrade. After 101 OkHttp uses ping/pong for liveness.
            WebSocket socket = client.newBuilder().readTimeout(8, TimeUnit.SECONDS).build()
                    .newWebSocket(request.tag(LanNetwork.class, network).build(), listener);
            sockets.add(socket);
            return socket;
        }
    }

    void changeNetwork(LanNetwork next) {
        // A Wi-Fi handoff must neither bind loopback to Wi-Fi nor cancel a
        // working local HTTPS stream, upload, login or WSS subscription.
        if (LanEndpoint.LOCAL_IP.equals(base.host())) return;
        List<Call> pending;
        List<WebSocket> open;
        ConnectionPool oldPool;
        synchronized (session) {
            if (generation != session.generation || next == network) return;
            oldPool = client.connectionPool();
            client = next.bind(client.newBuilder()).connectionPool(new ConnectionPool()).build();
            network = next;
            pending = new ArrayList<>(calls);
            open = new ArrayList<>(sockets);
            calls.clear();
            sockets.clear();
        }
        // Only cancel the old generation's transports. DSH owns subscription recovery;
        // never replay a login, RPC or upload, or reload the editor on a handoff.
        for (Call call : pending) call.cancel();
        for (WebSocket socket : open) socket.cancel();
        oldPool.evictAll();
    }

    private void ensureOpen() {
        if (session.generation != generation) throw new IllegalStateException("Device transport closed");
    }

    private void finished(Call call) {
        synchronized (session) { calls.remove(call); }
    }

    boolean signedIn() {
        synchronized (session) {
            if (session.generation != generation) return false;
            if (session.cookie != null && session.cookie.expiresAt() <= System.currentTimeMillis()) session.cookie = null;
            return session.cookie != null;
        }
    }

    void onSessionExpired(Runnable callback) { sessionExpired = callback; }

    void checkSession() {
        if (!signedIn()) sessionExpired.run();
    }

    /** Only the native login prompt and a remembered login use this operation. A stale
     * cookie, a redirect, or an HTTP 200 without a new gateway session is not success. */
    boolean login(byte[] password) throws IOException {
        FormBody body = new FormBody.Builder().add("password", new String(password, StandardCharsets.UTF_8)).build();
        if (body.contentLength() > 4096) throw new IOException("Login too large");
        long before;
        synchronized (session) { before = acceptedLogins; }
        Call login = call("POST", LOGIN, Collections.emptyMap(), body);
        login.timeout().timeout(12, TimeUnit.SECONDS);
        try (Response response = login.execute()) {
            if (response.code() == 401) return false;
            synchronized (session) {
                if (response.code() == 303 && acceptedLogins != before && signedIn()) return true;
            }
            throw new IOException("Gateway did not confirm login");
        }
    }

    private final class DeviceCookies implements CookieJar {
        @Override public List<Cookie> loadForRequest(HttpUrl url) {
            synchronized (session) {
                return signedIn() && url.port() == base.port() && session.cookie.matches(url)
                        ? Collections.singletonList(session.cookie) : Collections.emptyList();
            }
        }

        @Override public void saveFromResponse(HttpUrl url, List<Cookie> cookies) {
            // CookieJar lacks the method, status, and explicit Path attribute. Only exchange()
            // accepts a successful gateway login, never arbitrary response headers or trailers.
        }
    }

    /** DSH's /api/file first returns a query-only 302 naming the current version.
     * Never dereference the Location as a URL. Rebuild only this same file request. */
    private static Request versionedFile(Response response) {
        Request request = response.request();
        HttpUrl url = request.url();
        if (response.code() != 302 || !"/api/file".equals(url.encodedPath())
                || !("GET".equals(request.method()) || "HEAD".equals(request.method()))
                || url.queryParameterValues("path").size() != 1) return null;
        String path = url.queryParameter("path");
        String location = response.header("Location");
        if (path == null || path.isEmpty() || location == null || !location.startsWith("?")
                || response.headers("Location").size() != 1 || INVALID_PATH.matcher(location).find()) return null;
        HttpUrl next = url.newBuilder().encodedQuery(location.substring(1)).build();
        String version = next.queryParameter("v");
        if (next.querySize() != 2 || !path.equals(next.queryParameter("path"))
                || version == null || version.isEmpty() || version.equals(url.queryParameter("v"))) return null;
        return request.newBuilder().url(url.newBuilder().query(null)
                .addQueryParameter("path", path).addQueryParameter("v", version).build()).build();
    }

    private Response exchange(Interceptor.Chain chain) throws IOException {
        LanNetwork pathAtStart = chain.request().tag(LanNetwork.class);
        synchronized (session) {
            if (generation != session.generation || pathAtStart != network) throw new IOException("Device transport closed");
            calls.add(chain.call()); // Also track a Call.clone() until its response stream completes.
        }
        Response response = chain.proceed(chain.request());
        Request versioned = versionedFile(response);
        if (versioned != null) {
            response.close();
            synchronized (session) {
                if (generation != session.generation || pathAtStart != network || chain.call().isCanceled()) {
                    throw new IOException("Device closed");
                }
            }
            response = chain.proceed(versioned); // One hop only. General redirect following stays off.
        }
        boolean stale, expired = false;
        synchronized (session) {
            stale = generation != session.generation || pathAtStart != network || chain.call().isCanceled();
            if (!stale && response.code() == 303) updateLogin(response);
            String path = response.request().url().encodedPath();
            if (!stale && response.code() == 401 && ("/api/remote.mux".equals(path)
                    || "/plugins/events".equals(path) || "/remote-web-control/control".equals(path))) {
                if (matchesSentCookie(response)) session.cookie = null;
                expired = !signedIn();
            }
        }
        if (expired) sessionExpired.run(); // The failed operation itself must never be replayed.
        if (stale) {
            response.close();
            throw new IOException("Device request canceled");
        }
        // OkHttp's nested network response includes the actual wire request (and its Cookie).
        return response.newBuilder().networkResponse(null).priorResponse(null).cacheResponse(null)
                .removeHeader("Set-Cookie").removeHeader("Set-Cookie2").removeHeader("Cookie").build();
    }

    private void updateLogin(Response response) {
        Request request = response.request();
        String path = request.url().encodedPath();
        String location = response.header("Location");
        if (LOGIN.equals(path) && "POST".equals(request.method()) && "/".equals(location)) {
            for (String raw : response.headers("Set-Cookie")) {
                Cookie cookie = Cookie.parse(base, raw);
                if (cookie != null && COOKIE.equals(cookie.name()) && TOKEN.matcher(cookie.value()).matches()
                        && cookie.secure() && cookie.httpOnly() && cookie.hostOnly() && cookie.matches(base)
                        && "/".equals(cookie.path()) && ROOT_PATH.matcher(raw).find() && !DOMAIN.matcher(raw).find()
                        && cookie.expiresAt() > System.currentTimeMillis()) {
                    session.cookie = cookie;
                    acceptedLogins++;
                    break;
                }
            }
        } else if (LOGIN.equals(location) && ("/".equals(path) || "/index.html".equals(path) || "/__logout".equals(path))
                && matchesSentCookie(response)) {
            session.cookie = null;
        }
    }

    private boolean matchesSentCookie(Response response) {
        // A delayed response from before a new login must not erase the new session.
        if (session.cookie == null || response.networkResponse() == null) return false;
        String sent = response.networkResponse().request().header("Cookie");
        return (COOKIE + "=" + session.cookie.value()).equals(sent);
    }

    @Override public void close() {
        List<Call> pending;
        List<WebSocket> open;
        synchronized (session) {
            if (generation == session.generation) {
                session.generation++;
                if (!retainSession) session.cookie = null;
            }
            pending = new ArrayList<>(calls);
            open = new ArrayList<>(sockets);
            calls.clear();
            sockets.clear();
        }
        for (Call call : pending) call.cancel();
        for (WebSocket socket : open) socket.cancel();
        client.dispatcher().cancelAll();
        client.connectionPool().evictAll();
        client.dispatcher().executorService().shutdown();
    }
}
