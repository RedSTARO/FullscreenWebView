package com.fullscreenwebview.viewer;

import static com.fullscreenwebview.viewer.DshConnectionsTest.KEY;
import static com.fullscreenwebview.viewer.DshConnectionsTest.OTHER_KEY;
import static com.fullscreenwebview.viewer.DshConnectionsTest.manifest;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okhttp3.mockwebserver.SocketPolicy;

public class DshTransportTest {
    private static final String PROBE = "/__remote-dsh/probe";
    private static final String SESSION = "dsh_remote_web=" + "A".repeat(43);
    private static final String HOST_SESSION = "__Host-dsh_remote_web=" + "x-_" + "B".repeat(40);

    @ClassRule public static final TemporaryFolder TLS = new TemporaryFolder(new File("build"));
    private static SSLContext serverTls;
    private static final String OLD_STORE = System.getProperty("javax.net.ssl.trustStore");
    private static final String OLD_PASSWORD = System.getProperty("javax.net.ssl.trustStorePassword");

    /** Generate a disposable loopback-only fixture, independent of the app and the LAN CA. */
    @BeforeClass
    public static void useLoopbackHttps() throws Exception {
        File fixture = new File(TLS.getRoot(), "loopback.p12");
        String password = "test-only";
        String keytool = new File(System.getProperty("java.home"), "bin/keytool").getAbsolutePath();
        Process process = new ProcessBuilder(keytool, "-genkeypair", "-alias", "loopback", "-keyalg", "EC",
                "-dname", "CN=127.0.0.1", "-ext", "SAN=IP:127.0.0.1", "-validity", "1", "-storetype", "PKCS12",
                "-keystore", fixture.getAbsolutePath(), "-storepass", password).inheritIO().start();
        assertEquals(0, process.waitFor());
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(KeyStore.getInstance(fixture, password.toCharArray()), password.toCharArray());
        serverTls = SSLContext.getInstance("TLS");
        serverTls.init(keys.getKeyManagers(), null, null);
        System.setProperty("javax.net.ssl.trustStore", fixture.getAbsolutePath());
        System.setProperty("javax.net.ssl.trustStorePassword", password);
    }

    @AfterClass
    public static void restoreJvmTrust() {
        restore("javax.net.ssl.trustStore", OLD_STORE);
        restore("javax.net.ssl.trustStorePassword", OLD_PASSWORD);
    }

    private static void restore(String key, String value) {
        if (value == null) System.clearProperty(key);
        else System.setProperty(key, value);
    }

    private static MockWebServer server() throws Exception {
        MockWebServer server = new MockWebServer();
        server.useHttps(serverTls.getSocketFactory(), false);
        server.start(InetAddress.getByName("127.0.0.1"), 0);
        return server;
    }

    private static String origin(MockWebServer server) {
        return "https://127.0.0.1:" + server.getPort();
    }

    private static RecordedRequest received(MockWebServer server) throws InterruptedException {
        RecordedRequest request = server.takeRequest(1, TimeUnit.SECONDS);
        assertNotNull(request);
        return request;
    }

    @Test
    public void fetchesTheManifestWithOnlyTheDshSessionCookie() throws Exception {
        try (MockWebServer server = server()) {
            String alias = "https://dsh.example.com";
            server.enqueue(new MockResponse().setHeader("Content-Type", "application/json; charset=utf-8")
                    .setBody(manifest(KEY, Collections.singletonList(alias))));
            assertNull(DshTransport.sessionCookie(origin(server), "other=abc; dsh_remote_web=bad"));
            String cookie = DshTransport.sessionCookie(origin(server),
                    "other=private; " + SESSION + "; " + HOST_SESSION + "; third=example");
            assertEquals(HOST_SESSION, cookie);
            DshConnections connections = discover(origin(server), cookie);
            assertNotNull(connections);
            RecordedRequest request = received(server);
            assertEquals(DshTransport.CONNECTIONS_PATH, request.getPath());
            assertEquals(HOST_SESSION, request.getHeader("Cookie"));
            assertEquals(KEY, connections.probeKey);
            assertEquals(Collections.singletonList(alias), connections.origins);
        }
    }

    @Test
    public void legacyCookiesAreOnlyForOtherHttpsSites() {
        String lan = WebAddress.LAN_ORIGIN;
        String other = "https://other.example";
        assertEquals(HOST_SESSION, DshTransport.sessionCookie(lan, SESSION + "; " + HOST_SESSION));
        assertEquals(HOST_SESSION, DshTransport.sessionCookie(other, HOST_SESSION + "; " + SESSION));
        assertEquals(SESSION, DshTransport.sessionCookie(other, SESSION));
        assertNull(DshTransport.sessionCookie(lan, SESSION));
        assertNull(DshTransport.sessionCookie("https://192.168.2.5:3081", SESSION));
        if (!BuildConfig.EXTRA_LAN_IP.isEmpty()) {
            assertNull(DshTransport.sessionCookie("https://" + BuildConfig.EXTRA_LAN_IP + ":3081", SESSION));
        }
        assertNull(DshTransport.sessionCookie(lan, HOST_SESSION + "X"));
        assertNull(DshTransport.sessionCookie(lan, HOST_SESSION.substring(0, HOST_SESSION.length() - 1)));
        assertNull(DshTransport.sessionCookie(lan, "prefix" + HOST_SESSION));
        assertThrows(IllegalArgumentException.class, () -> DshTransport.discovery(lan, SESSION));
    }

    @Test
    public void cleartextNeverReachesDiscoveryOrProbing() {
        String http = "http://192.168.2.5:3081";
        assertNull(DshTransport.sessionCookie(http, HOST_SESSION));
        assertNull(DshTransport.sessionCookie(http, SESSION));
        assertThrows(IllegalArgumentException.class, () -> DshTransport.discovery(http, HOST_SESSION));
        assertThrows(IllegalArgumentException.class, () -> DshTransport.newProbe(http));
        assertThrows(IllegalArgumentException.class, () -> DshTransport.pageProbe(http + "/?token=secret"));
    }

    @Test
    public void discoveryAndProbeNeverFollowRedirectsToOtherOrigins() throws Exception {
        try (MockWebServer source = server(); MockWebServer target = server()) {
            source.enqueue(new MockResponse().setResponseCode(307).setHeader("Location", target.url("/")));
            source.enqueue(new MockResponse().setResponseCode(307).setHeader("Location", target.url("/")));
            assertNull(discover(origin(source), SESSION));
            assertFalse(probe(origin(source), KEY));
            assertEquals(0, target.getRequestCount());
        }
    }

    @Test
    public void probesHaveFreshChallengesAndNoCredentials() throws Exception {
        try (MockWebServer server = server()) {
            respondWithProof(server, KEY, () -> {});
            assertTrue(probe(origin(server), KEY));
            assertTrue(probe(origin(server), KEY));
            RecordedRequest first = received(server);
            RecordedRequest second = received(server);
            assertEquals(PROBE, first.getPath());
            assertEquals("HEAD", first.getMethod());
            assertNull(first.getHeader("Cookie"));
            assertNull(second.getHeader("Cookie"));
            assertNull(first.getHeader("Authorization"));
            String nonce = first.getHeader("X-RemoteDSH-Nonce");
            assertTrue(nonce != null && nonce.matches("[0-9a-f]{32}"));
            assertFalse(nonce.equals(second.getHeader("X-RemoteDSH-Nonce")));
            assertFalse(probe(origin(server), OTHER_KEY));
        }
    }

    private static java.util.List<String> reachable(String... urls) throws Exception {
        DshConnections pair = DshConnections.parse(manifest(KEY, Arrays.asList(urls)));
        SavedAddresses saved = new SavedAddresses();
        saved.entries.put(urls[0], pair);
        return DshRouteRace.reachable(saved.targets(Collections.emptySet())).stream()
                .map(t -> WebAddress.origin(t.page)).toList();
    }

    @Test
    public void collectsBothVerifiedRoutesInParallel() throws Exception {
        try (MockWebServer first = server(); MockWebServer second = server()) {
            CountDownLatch started = new CountDownLatch(2);
            respondWithProof(first, KEY, () -> {
                started.countDown();
                assertTrue(started.await(2, TimeUnit.SECONDS));
            });
            respondWithProof(second, KEY, () -> {
                started.countDown();
                assertTrue(started.await(2, TimeUnit.SECONDS));
            });
            assertEquals(java.util.Set.of(origin(first), origin(second)),
                    java.util.Set.copyOf(reachable(origin(first), origin(second))));
        }
    }

    @Test
    public void manualAddressesKeepPathsAndSkipUnavailablePages() throws Exception {
        try (MockWebServer good = server(); MockWebServer bad = server()) {
            good.enqueue(new MockResponse());
            bad.enqueue(new MockResponse().setResponseCode(503));
            String page = origin(good) + "/app?token=secret";
            SavedAddresses saved = SavedAddresses.parse(page + "\n\n" + page + "\n" + origin(bad), new SavedAddresses());
            assertEquals(2, saved.entries.size());
            assertEquals(Collections.singletonList(page), DshRouteRace.reachable(
                    saved.targets(Collections.emptySet())).stream().map(t -> t.page).toList());
            assertEquals("/app", good.takeRequest().getPath());
            assertNull(SavedAddresses.parse(page + "\nnot valid", saved));
        }
    }

    @Test
    public void rejectsAQuickResponseFromTheWrongHost() throws Exception {
        try (MockWebServer wrong = server(); MockWebServer paired = server()) {
            respondWithProof(wrong, OTHER_KEY, () -> {});
            respondWithProof(paired, KEY, () -> {});
            assertEquals(Collections.singletonList(origin(paired)), reachable(origin(wrong), origin(paired)));
            assertTrue(reachable(origin(wrong)).isEmpty());
        }
    }

    @Test
    public void returnsNoWinnerWithinDeadlineWhenAllRoutesHang() throws Exception {
        try (MockWebServer server = server()) {
            server.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE));
            long started = System.nanoTime();
            assertTrue(reachable(origin(server)).isEmpty());
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < DshRouteRace.DEADLINE_MS + 1500L);
        }
    }

    @Test
    public void rejectsOversizedManifest() throws Exception {
        try (MockWebServer server = server()) {
            server.enqueue(new MockResponse().setHeader("Content-Type", "application/json")
                    .setBody(" ".repeat(DshConnections.MAX_MANIFEST_BYTES + 1)));
            assertNull(discover(origin(server), SESSION));
        }
    }

    private static DshConnections discover(String origin, String cookie) throws Exception {
        try (okhttp3.Response response = DshTransport.discovery(origin, cookie).execute()) {
            return DshTransport.readManifest(response);
        }
    }

    private static boolean probe(String origin, String key) throws Exception {
        okhttp3.Call call = DshTransport.newProbe(origin);
        try (okhttp3.Response response = call.execute()) {
            return DshTransport.proves(response, call.request().header("X-RemoteDSH-Nonce"), key);
        }
    }

    private interface BeforeProof {
        void run() throws InterruptedException;
    }

    private static void respondWithProof(MockWebServer server, String key, BeforeProof before) {
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
                before.run();
                try {
                    String nonce = request.getHeader("X-RemoteDSH-Nonce");
                    Mac mac = Mac.getInstance("HmacSHA256");
                    mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.US_ASCII), "HmacSHA256"));
                    byte[] value = mac.doFinal(("remotedsh-probe-v1:" + nonce).getBytes(StandardCharsets.US_ASCII));
                    return new MockResponse().setResponseCode(204)
                            .setHeader("X-RemoteDSH-Proof", HexFormat.of().formatHex(value));
                } catch (GeneralSecurityException impossible) {
                    throw new AssertionError(impossible);
                }
            }
        });
    }
}
