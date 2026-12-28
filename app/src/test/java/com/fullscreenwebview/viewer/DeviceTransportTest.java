package com.fullscreenwebview.viewer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLPeerUnverifiedException;

import okhttp3.Call;
import okhttp3.Protocol;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

public class DeviceTransportTest {
    private static final String COOKIE = "__Host-dsh_remote_web=";
    private static final String FIRST = COOKIE + "a-_" + "X".repeat(40);
    private static final String SECOND = COOKIE + "Y".repeat(43);
    private static final String FLAGS = "; HttpOnly; SameSite=Lax; Path=/; Secure; Max-Age=43200";
    private static final Map<String, String> NONE = Collections.emptyMap();
    private static X509Certificate a, b;

    @ClassRule public static final TemporaryFolder TLS = TemporaryFolder.builder().assureDeletion().build();

    /** All keys stay in an ephemeral test directory. Never read or modify the system trust store. */
    @BeforeClass public static void createIdentities() throws Exception {
        for (String name : List.of("a", "b")) {
            openssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-keyout", name + ".key", "-out", name + ".pem", "-days", "2", "-subj", "/CN=RemoteDSH test CA",
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1", "-addext", "keyUsage=critical,keyCertSign,cRLSign");
        }
        a = certificate("a");
        b = certificate("b");
        assertEquals(a.getSubjectX500Principal(), b.getSubjectX500Principal());
        assertNotEquals(a.getPublicKey(), b.getPublicKey());
        issue("alpha", "a", "127.0.0.1");
        issue("beta", "b", "127.0.0.1");
        issue("mismatch", "a", "127.0.0.2");
        issue("intermediate", "a", null);
        issue("indirect", "intermediate", "127.0.0.1");
        issue("expired", "a", "127.0.0.1");
    }

    private static void issue(String name, String issuer, String ip) throws Exception {
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", name + ".key",
                "-out", "req.csr", "-subj", ip == null ? "/CN=intermediate" : "/CN=127.0.0.1");
        String ext = ip == null ? "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n"
                : "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:" + ip + "\n";
        Files.write(new File(TLS.getRoot(), "ext.cnf").toPath(), ext.getBytes(StandardCharsets.US_ASCII));
        openssl("x509", "-req", "-in", "req.csr", "-CA", issuer + ".pem", "-CAkey", issuer + ".key", "-CAcreateserial",
                "-days", name.equals("expired") ? "0" : "1", "-extfile", "ext.cnf", "-out", name + ".pem");
        if (ip != null) {
            openssl("pkcs12", "-export", "-in", name + ".pem", "-inkey", name + ".key", "-certfile", issuer + ".pem",
                    "-out", name + ".p12", "-passout", "pass:test-only");
        }
    }

    private static X509Certificate certificate(String name) throws Exception {
        try (InputStream input = new FileInputStream(new File(TLS.getRoot(), name + ".pem"))) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
    }

    private static void openssl(String... arguments) throws Exception {
        List<String> command = new ArrayList<>();
        command.add("openssl");
        Collections.addAll(command, arguments);
        Process process = new ProcessBuilder(command).directory(TLS.getRoot()).redirectErrorStream(true).start();
        try (InputStream output = process.getInputStream()) {
            byte[] buffer = new byte[1024];
            while (output.read(buffer) != -1) { /* Discard fixture output. */ }
        }
        assertEquals("OpenSSL fixture: " + arguments[0], 0, process.waitFor());
    }

    private static MockWebServer server(String identity) throws Exception {
        char[] password = "test-only".toCharArray();
        KeyStore store = KeyStore.getInstance(new File(TLS.getRoot(), identity + ".p12"), password);
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, password);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(keys.getKeyManagers(), null, null);
        MockWebServer server = new MockWebServer();
        server.setProtocols(Collections.singletonList(Protocol.HTTP_1_1));
        server.useHttps(tls.getSocketFactory(), false);
        server.start(InetAddress.getByName("127.0.0.1"), 0);
        return server;
    }

    private static String origin(MockWebServer server) { return "https://127.0.0.1:" + server.getPort(); }

    private static RecordedRequest received(MockWebServer server) throws Exception {
        RecordedRequest request = server.takeRequest(3, TimeUnit.SECONDS);
        assertNotNull(request);
        return request;
    }

    private static int execute(Call call) throws IOException {
        try (Response response = call.execute()) {
            assertNull(response.header("Set-Cookie"));
            assertNull(response.request().header("Cookie"));
            assertNull(response.networkResponse());
            return response.code();
        }
    }

    private static Call get(DeviceTransport transport, String path) {
        return transport.call("GET", path, NONE, null);
    }

    private static Call login(DeviceTransport transport) {
        return transport.call("POST", "/__login", Map.of("Content-Type", "application/x-www-form-urlencoded"),
                RequestBody.create("password=fixture".getBytes(StandardCharsets.UTF_8)));
    }

    private static MockResponse signedIn(String cookie) {
        return new MockResponse().setResponseCode(303).setHeader("Location", "/").addHeader("Set-Cookie", cookie + FLAGS);
    }

    private static MockResponse signedOut() {
        return new MockResponse().setResponseCode(303).setHeader("Location", "/__login");
    }

    @Test public void trustsOnlyTheSelectedRootEvenForMatchingSubjects() throws Exception {
        try (MockWebServer alpha = server("alpha"); MockWebServer beta = server("beta");
             DeviceTransport first = new DeviceTransport(origin(alpha), a);
             DeviceTransport second = new DeviceTransport(origin(beta), b);
             DeviceTransport wrong = new DeviceTransport(origin(alpha), b)) {
            alpha.enqueue(new MockResponse());
            beta.enqueue(new MockResponse());
            alpha.enqueue(new MockResponse());
            assertEquals(200, execute(get(first, "/")));
            assertEquals(200, execute(get(second, "/")));
            assertThrows(SSLException.class, () -> execute(get(wrong, "/")));
            assertThrows(CertificateException.class, () -> new DeviceTransport(origin(alpha), certificate("alpha")));
        }
    }

    @Test public void rejectsWrongIpExpiredLeafAndOtherwiseValidIntermediate() throws Exception {
        for (String name : List.of("mismatch", "expired", "indirect")) {
            try (MockWebServer server = server(name); DeviceTransport transport = new DeviceTransport(origin(server), a)) {
                server.enqueue(new MockResponse());
                SSLException error = assertThrows(SSLException.class, () -> execute(get(transport, "/")));
                if (name.equals("mismatch")) assertTrue(error instanceof SSLPeerUnverifiedException);
            }
        }
    }

    @Test public void acceptsOnlyGatewaySessionAndIsolatesEvenIdenticalOrigins() throws Exception {
        try (MockWebServer server = server("alpha"); DeviceTransport first = new DeviceTransport(origin(server), a);
             DeviceTransport second = new DeviceTransport(origin(server), a)) {
            server.enqueue(signedIn(FIRST).addHeader("Set-Cookie", "other=unrelated" + FLAGS));
            assertEquals(303, execute(login(first)));
            RecordedRequest login = received(server);
            assertEquals("/__login", login.getPath());
            assertEquals(origin(server), login.getHeader("Origin"));
            assertNull(login.getHeader("Cookie"));
            assertTrue(first.signedIn());
            assertFalse(second.signedIn());
            for (DeviceTransport device : List.of(first, second)) {
                server.enqueue(new MockResponse());
                assertEquals(200, execute(device.call("GET", "/", Map.of("Cookie", SECOND), null)));
                assertEquals(device == first ? FIRST : null, received(server).getHeader("Cookie"));
            }
            server.enqueue(signedOut().addHeader("Set-Cookie", COOKIE + "; HttpOnly; Path=/; Secure; Max-Age=0"));
            assertEquals(303, execute(get(first, "/__logout")));
            assertFalse(first.signedIn());
        }
    }

    @Test public void rejectsOtherCookiesAndNonLoginResponses() throws Exception {
        try (MockWebServer server = server("alpha"); DeviceTransport transport = new DeviceTransport(origin(server), a)) {
            for (String raw : List.of(FIRST.replace("__Host-", "") + FLAGS, COOKIE + "short" + FLAGS,
                    FIRST + FLAGS.replace("; Secure", ""), FIRST + FLAGS.replace("; HttpOnly", ""),
                    FIRST + FLAGS.replace("; Path=/", ""), FIRST + FLAGS.replace("Path=/", "Path=/api"),
                    FIRST + FLAGS + "; Domain=127.0.0.1", FIRST + FLAGS.replace("43200", "0"))) {
                server.enqueue(signedIn(FIRST).setHeader("Set-Cookie", raw));
                assertEquals(303, execute(login(transport)));
                assertFalse(transport.signedIn());
            }
            server.enqueue(signedIn(FIRST).setResponseCode(401));
            server.enqueue(signedIn(FIRST));
            server.enqueue(signedIn(FIRST));
            assertEquals(401, execute(login(transport)));
            assertEquals(303, execute(get(transport, "/__login")));
            assertEquals(303, execute(get(transport, "/api/foo")));
            assertFalse(transport.signedIn());
        }
    }

    @Test public void retainedLoginBoundToExactOriginAndCaOnlyUntilForgotten() throws Exception {
        try (MockWebServer server = server("alpha"); MockWebServer other = server("alpha")) {
            String origin = origin(server);
            DeviceTransport.Session session = new DeviceTransport.Session(origin, a);
            try (DeviceTransport first = new DeviceTransport(origin, a, session)) {
                server.enqueue(signedIn(FIRST));
                assertEquals(303, execute(login(first)));
                received(server);
            }
            assertThrows(IllegalArgumentException.class, () -> new DeviceTransport(origin(other), a, session));
            assertThrows(IllegalArgumentException.class, () -> new DeviceTransport(origin, b, session));
            try (DeviceTransport next = new DeviceTransport(origin, a, session)) {
                assertTrue(next.signedIn());
                server.enqueue(signedOut());
                assertEquals(303, execute(get(next, "/")));
                assertEquals(FIRST, received(server).getHeader("Cookie"));
                assertFalse(next.signedIn());
                server.enqueue(signedIn(SECOND));
                assertEquals(303, execute(login(next)));
                assertTrue(next.signedIn());
                session.clear();
                assertFalse(next.signedIn());
            }
            try (DeviceTransport fresh = new DeviceTransport(origin, a, session)) {
                assertFalse(fresh.signedIn());
            }
        }
    }

    @Test public void delayedRedirectCannotInvalidateNewLogin() throws Exception {
        try (MockWebServer server = server("alpha"); DeviceTransport transport = new DeviceTransport(origin(server), a)) {
            CountDownLatch release = new CountDownLatch(1);
            server.setDispatcher(new Dispatcher() {
                @Override public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
                    if ("/__login".equals(request.getPath())) return signedIn(request.getHeader("Cookie") == null ? FIRST : SECOND);
                    if ("/".equals(request.getPath())) {
                        release.await(5, TimeUnit.SECONDS);
                        return signedOut();
                    }
                    return new MockResponse();
                }
            });
            assertEquals(303, execute(login(transport)));
            received(server);
            FutureTask<Integer> stale = new FutureTask<>(() -> execute(get(transport, "/")));
            new Thread(stale).start();
            try {
                assertEquals(FIRST, received(server).getHeader("Cookie"));
                assertEquals(303, execute(login(transport)));
                received(server);
            } finally {
                release.countDown();
            }
            assertEquals(303, (int) stale.get(3, TimeUnit.SECONDS));
            assertTrue(transport.signedIn());
            assertEquals(200, execute(get(transport, "/index.html")));
            assertEquals(SECOND, received(server).getHeader("Cookie"));
        }
    }

    @Test public void forgottenSessionRejectsLoginAlreadyInFlight() throws Exception {
        try (MockWebServer server = server("alpha")) {
            CountDownLatch release = new CountDownLatch(1);
            server.setDispatcher(new Dispatcher() {
                @Override public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
                    release.await(5, TimeUnit.SECONDS);
                    return signedIn(FIRST);
                }
            });
            String origin = origin(server);
            DeviceTransport.Session session = new DeviceTransport.Session(origin, a);
            try (DeviceTransport old = new DeviceTransport(origin, a, session)) {
                FutureTask<IOException> pending = new FutureTask<>(() -> assertThrows(IOException.class, () -> execute(login(old))));
                new Thread(pending).start();
                assertEquals("/__login", received(server).getPath());
                session.clear();
                try (DeviceTransport fresh = new DeviceTransport(origin, a, session)) {
                    release.countDown();
                    assertNotNull(pending.get(3, TimeUnit.SECONDS));
                    assertFalse(old.signedIn());
                    assertFalse(fresh.signedIn());
                }
            } finally {
                release.countDown();
            }
        }
    }

    @Test public void originAndMethodAreFixedAndOnlyRequiredHeadersReachGateway() throws Exception {
        for (String bad : List.of("http://127.0.0.1:3081", "https://user@localhost:3081", "https://localhost:3081/path")) {
            assertThrows(IllegalArgumentException.class, () -> new DeviceTransport(bad, a));
        }
        try (MockWebServer server = server("alpha"); DeviceTransport device = new DeviceTransport(origin(server), a)) {
            for (String bad : List.of("", "http://example.com/", "//example.com/", "/\\example.com", "/a/../b", "/api/%2e%2e/root",
                    "/a\n", "/#foo", "/?token=x", "/?x=1&%74oken=x")) {
                assertThrows(IllegalArgumentException.class, () -> get(device, bad));
            }
            assertThrows(IllegalArgumentException.class, () -> device.call("POST", "/plugins/events", NONE, null));
            assertThrows(IllegalArgumentException.class, () -> device.call("PUT", "/__login", NONE, null));
            assertThrows(IllegalArgumentException.class, () -> device.call("CONNECT", "/api/foo", NONE, null));
            assertEquals(0, server.getRequestCount());
            String path = "/api/session/uploadFileBinary?name=x%2Fy+z&mediaType=image%2Fpng";
            Map<String, String> headers = Map.of("Origin", "null", "Host", "elsewhere", "Authorization", "bogus", "Cookie", SECOND,
                    "X-Forwarded-Host", "elsewhere", "Accept-Encoding", "br", "If-Modified-Since", "yesterday", "If-None-Match", "*",
                    "content-type", "application/octet-stream", "Accept", "application/json");
            server.enqueue(new MockResponse());
            assertEquals(200, execute(device.call("POST", path, headers, RequestBody.create(new byte[]{1, 2, 3}))));
            RecordedRequest upload = received(server);
            assertEquals(path, upload.getPath());
            assertEquals(origin(server), upload.getHeader("Origin"));
            assertEquals("127.0.0.1:" + server.getPort(), upload.getHeader("Host"));
            assertEquals("application/octet-stream", upload.getHeader("Content-Type"));
            assertEquals("application/json", upload.getHeader("Accept"));
            assertEquals("gzip", upload.getHeader("Accept-Encoding"));
            for (String header : List.of("Cookie", "Authorization", "X-Forwarded-Host", "If-Modified-Since", "If-None-Match")) {
                assertNull(upload.getHeader(header));
            }
            server.enqueue(new MockResponse());
            assertEquals(200, execute(device.call("POST", "/remote-web-control/control", Map.of("X-DSH-Remote-Control", "1"), null)));
            assertEquals("1", received(server).getHeader("X-DSH-Remote-Control"));
            server.enqueue(new MockResponse());
            assertEquals(200, execute(device.call("HEAD", "/api/download", Map.of("Range", "bytes=0-5", "If-Range", "tag"), null)));
            RecordedRequest download = received(server);
            assertEquals("bytes=0-5", download.getHeader("Range"));
            assertEquals("tag", download.getHeader("If-Range"));
        }
    }

    @Test public void neverFollowsRedirectsIncludingDowngrades() throws Exception {
        try (MockWebServer server = server("alpha"); MockWebServer other = server("alpha");
             DeviceTransport transport = new DeviceTransport(origin(server), a)) {
            for (String location : List.of("/elsewhere", origin(other) + "/", "http://127.0.0.1:" + other.getPort() + "/")) {
                server.enqueue(new MockResponse().setResponseCode(307).setHeader("Location", location));
            }
            other.enqueue(new MockResponse());
            for (int i = 0; i < 3; i++) assertEquals(307, execute(get(transport, "/")));
            assertEquals(3, server.getRequestCount());
            assertEquals(0, other.getRequestCount());
        }
    }

    @Test public void wssUsesFixedAuthenticatedMuxAndClosesWithDevice() throws Exception {
        try (MockWebServer server = server("alpha"); DeviceTransport transport = new DeviceTransport(origin(server), a)) {
            server.enqueue(signedIn(FIRST));
            assertEquals(303, execute(login(transport)));
            received(server);
            server.enqueue(new MockResponse().withWebSocketUpgrade(new WebSocketListener() {
                @Override public void onOpen(WebSocket ws, Response response) { ws.send("ready"); }
            }));
            CountDownLatch ready = new CountDownLatch(1), stopped = new CountDownLatch(1);
            AtomicReference<Response> upgrade = new AtomicReference<>();
            WebSocket socket = transport.socket(new WebSocketListener() {
                @Override public void onOpen(WebSocket ws, Response response) { upgrade.set(response); }
                @Override public void onMessage(WebSocket ws, String text) { if ("ready".equals(text)) ready.countDown(); }
                @Override public void onFailure(WebSocket ws, Throwable failure, Response response) { stopped.countDown(); }
            });
            assertTrue(ready.await(3, TimeUnit.SECONDS));
            RecordedRequest request = received(server);
            assertTrue(socket.request().url().isHttps());
            assertEquals("/api/remote.mux", request.getPath());
            assertEquals(origin(server), request.getHeader("Origin"));
            assertEquals(FIRST, request.getHeader("Cookie"));
            assertNull(upgrade.get().request().header("Cookie"));
            assertNull(upgrade.get().networkResponse());
            transport.close();
            assertTrue(stopped.await(3, TimeUnit.SECONDS));
            assertFalse(transport.signedIn());
            assertThrows(IllegalStateException.class, () -> transport.socket(new WebSocketListener() {}));
        }
    }

    @Test public void wssRejectsAnotherDeviceRoot() throws Exception {
        try (MockWebServer server = server("beta"); DeviceTransport transport = new DeviceTransport(origin(server), a)) {
            server.enqueue(new MockResponse());
            CountDownLatch rejected = new CountDownLatch(1);
            AtomicReference<Throwable> error = new AtomicReference<>();
            transport.socket(new WebSocketListener() {
                @Override public void onFailure(WebSocket ws, Throwable failure, Response response) {
                    error.set(failure);
                    rejected.countDown();
                }
            });
            assertTrue(rejected.await(3, TimeUnit.SECONDS));
            assertTrue(error.get() instanceof SSLException);
        }
    }

    @Test public void wssDoesNotFollowRedirects() throws Exception {
        try (MockWebServer server = server("alpha"); MockWebServer other = server("alpha");
             DeviceTransport transport = new DeviceTransport(origin(server), a)) {
            server.enqueue(new MockResponse().setResponseCode(307).setHeader("Location", origin(other) + "/api/remote.mux"));
            other.enqueue(new MockResponse());
            CountDownLatch rejected = new CountDownLatch(1);
            AtomicReference<Response> status = new AtomicReference<>();
            transport.socket(new WebSocketListener() {
                @Override public void onFailure(WebSocket ws, Throwable failure, Response response) {
                    status.set(response);
                    rejected.countDown();
                }
            });
            assertTrue(rejected.await(3, TimeUnit.SECONDS));
            assertEquals(307, status.get().code());
            assertEquals(0, other.getRequestCount());
        }
    }

    @Test public void closeCancelsPendingAndLiveStreamsAndRefusesLateCalls() throws Exception {
        try (MockWebServer server = server("alpha"); DeviceTransport transport = new DeviceTransport(origin(server), a)) {
            server.enqueue(new MockResponse().setBody(": ping\n\n").setBodyDelay(1, TimeUnit.SECONDS));
            Call stream = get(transport, "/plugins/events").clone();
            Call pending = login(transport);
            try (Response response = stream.execute()) {
                transport.close();
                assertTrue(stream.isCanceled());
                assertTrue(pending.isCanceled());
                assertThrows(IOException.class, () -> response.body().bytes());
                assertThrows(IOException.class, () -> execute(pending.clone()));
                assertThrows(IllegalStateException.class, () -> get(transport, "/"));
                assertEquals(1, server.getRequestCount());
            }
        }
    }
}
