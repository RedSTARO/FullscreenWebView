package com.fullscreenwebview.viewer;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.content.SharedPreferences;

import org.junit.BeforeClass;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertificateExpiredException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

public class TrustedDeviceTest {
    private static final String IP = "https://192.168.1.8:3081";
    private static byte[] der;
    private static String pem;
    private static TrustedDevice host;

    /** Test-only public certificate. The ephemeral key goes straight to the null device. */
    private static byte[] certificate(boolean ca, String usage) throws Exception {
        String discard = File.separatorChar == '\\' ? "NUL" : "/dev/null";
        List<String> args = new ArrayList<>(List.of("openssl", "req", "-new", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", discard, "-outform", "der",
                "-days", "1", "-sha256", "-subj", "/CN=Test Host", "-addext", "basicConstraints=critical,CA:" + ca));
        if (usage != null) args.addAll(List.of("-addext", "keyUsage=critical," + usage));
        Process process = new ProcessBuilder(args).redirectError(new File(discard)).start();
        byte[] bytes = process.getInputStream().readAllBytes();
        assertEquals("OpenSSL failed to generate test CA", 0, process.waitFor());
        return bytes;
    }

    @BeforeClass
    public static void fixture() throws Exception {
        der = certificate(true, "keyCertSign,cRLSign");
        pem = armor(der);
        host = read(der);
    }

    private static String armor(byte[] data) {
        return "-----BEGIN CERTIFICATE-----\r\n" + Base64.getMimeEncoder().encodeToString(data)
                + "\r\n-----END CERTIFICATE-----\r\n";
    }

    private static TrustedDevice read(byte[] data) throws Exception {
        return TrustedDevice.read(new ByteArrayInputStream(data));
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    @Test
    public void singlePemAndDerAgreeOnFullFingerprintAndSuggestedOrigin() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(der);
        String prefix = HexFormat.of().formatHex(digest, 0, 6);
        for (TrustedDevice device : List.of(host, read(bytes(pem)), read(bytes(pem.replace("\r", ""))))) {
            assertArrayEquals(der, device.ca.getEncoded());
            assertEquals(HexFormat.ofDelimiter(":").withUpperCase().formatHex(digest), device.fingerprint());
            assertEquals(prefix, device.shortId());
            assertEquals("https://remotedsh-" + prefix + ".local:3081", device.origin);
            assertEquals(device.origin, device.stableOrigin());
            assertTrue(device.name.contains(prefix));
        }
    }

    @Test
    public void rejectsKeysBundlesJunkAndExtraBytesEvenInsidePem() {
        String key = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";
        byte[] pair = Arrays.copyOf(der, der.length * 2);
        System.arraycopy(der, 0, pair, der.length, der.length);
        for (byte[] invalid : List.of(new byte[0], bytes(key), bytes("comment\n" + pem), bytes(pem + "!"),
                bytes(pem + "\0"), bytes(pem + key), bytes(key + pem), bytes(pem + pem), bytes(armor(pair)),
                bytes(pem.replaceFirst("\\r\\n", "\n!")), bytes(pem.replace("CERTIFICATE", "PRIVATE KEY")),
                bytes(Base64.getEncoder().encodeToString(der)), pair, Arrays.copyOf(der, der.length + 1),
                Arrays.copyOf(der, der.length - 1))) {
            assertThrows(GeneralSecurityException.class, () -> read(invalid));
        }
    }

    @Test
    public void limitsReadsEvenWhenSizeIsUnknown() throws Exception {
        String max = pem + " ".repeat(TrustedDevice.MAX_CERT_BYTES - pem.length());
        assertEquals(host.sha256, read(bytes(max)).sha256);
        ByteArrayInputStream input = new ByteArrayInputStream(bytes(max + " ".repeat(2000)));
        assertThrows(GeneralSecurityException.class, () -> TrustedDevice.read(input));
        assertEquals(1999, input.available());
    }

    @Test
    public void requiresCaKeyUsageAndSelfSignature() throws Exception {
        byte[] badSignature = der.clone();
        badSignature[badSignature.length - 1] ^= 1;
        for (byte[] invalid : List.of(badSignature, certificate(false, "keyCertSign"),
                certificate(true, "digitalSignature"), certificate(true, null))) {
            assertThrows(GeneralSecurityException.class, () -> read(invalid));
        }
    }

    @Test
    public void expiredPublicCaCanOnlyBeRestoredForRemoval() throws Exception {
        // Test-only public root valid 2000-01-01 to 2000-01-02. No dependency on OpenSSL's -not_after option.
        String expired = "MIIBmTCCAUCgAwIBAgIUVXU1lhxECZ62L6y9dnoAa1y9AukwCgYIKoZIzj0EAwIw"
                + "GTEXMBUGA1UEAwwORXhwaXJlZEZpeHR1cmUwHhcNMDAwMTAxMDAwMDAwWhcNMDAw"
                + "MTAyMDAwMDAwWjAZMRcwFQYDVQQDDA5FeHBpcmVkRml4dHVyZTBZMBMGByqGSM49"
                + "AgEGCCqGSM49AwEHA0IABFMLVLqmLBq8xjLfnmFG12BtQm0m1dg3FBlCu87Z858p"
                + "Dr5hOMH37dese7HpCQGoXPE9UQ8IRHSD7nvsOacLOrmjZjBkMB0GA1UdDgQWBBTJ"
                + "22oeGVV1ZNQV7gV8pcfjly0aDjAfBgNVHSMEGDAWgBTJ22oeGVV1ZNQV7gV8pcfj"
                + "ly0aDjASBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwICBDAKBggqhkjO"
                + "PQQDAgNHADBEAiAFZfR8LsLWbFHAtiW0QuYyEgUA9nz4u+MPEeLsGrHwMAIgCYfN"
                + "zoNk8cIubl5LVumgHw7NS/NGCefVNKh1ymODOqg=";
        assertThrows(CertificateExpiredException.class, () -> read(Base64.getDecoder().decode(expired)));
        TrustedDevice old = TrustedDevice.restore(host.id, "Old", IP, expired);
        assertThrows(CertificateExpiredException.class, () -> old.edit("New", IP));
        assertThrows(CertificateExpiredException.class, () -> TrustedDevice.create("New", IP, old.ca));
    }

    @Test
    public void onlyCanonicalHostsAndOwnDiscoveryNameCanBeBound() throws Exception {
        for (String address : List.of(host.origin, IP, LanEndpoint.LOCAL_ORIGIN, "https://host.local:3081", "https://host.test:3081",
                "https://10.0.0.1:3081", "https://10.255.255.255:3081",
                "https://172.16.0.1:3081", "https://172.31.255.1:3081")) {
            assertEquals(address, host.edit("家庭主机", address).origin);
        }
        String other = read(certificate(true, "keyCertSign")).origin;
        for (String invalid : List.of(other, "192.168.1.8:3081", "https://192.168.1.8", "https://192.168.1.8:65536",
                "https://192.168.1.8:03081", "http://192.168.1.8:3081", "https://192.168.1.8.:3081",
                "https://user@192.168.1.8:3081", "https://192.168.1.8:3081@site.test:3081", "https://[::1]:3081",
                "https://127.0.0.2:3081", "https://172.15.2.1:3081", "https://172.32.1.2:3081", "https://192.169.0.1:3081",
                "https://10.256.1.1:3081", "https://10.01.1.1:3081", "https://10.1.1:3081", "https://10.2.3.4%00:3081",
                "https://100.64.0.1:3081", "https://8.8.8.8:3081", "https://Host.local:3081", "https://host..test:3081",
                IP + "?token=abc", IP + "#", IP + "/", IP + "/path", IP + "\n", host.origin + "/")) {
            assertThrows(invalid, IllegalArgumentException.class, () -> host.edit("主机", invalid));
        }
    }

    @Test
    public void normalizesDomainNamesWithoutAcceptingUrlsOrNoncanonicalNumericAddresses() {
        assertEquals("https://dsh-1.example.com:3081", LanEndpoint.build(true, "DSH-1.Example.COM", ""));
        assertEquals("http://host.local:80", LanEndpoint.build(false, "Host.Local", "80"));
        assertEquals("https://xn--fsqu00a.xn--fiqs8s:443", LanEndpoint.build(true, "例子.中国", "443"));
        for (String input : List.of("http://host.test", "a@host.test", "dsh.example:80", "host.test/path", "host.test?token=1",
                "host.test#abc", "*.test", "host.test.", ".test", "-a.test", "a-.test", "bad_host.test", "a..test",
                "a".repeat(64) + ".test", "a\n.b", "127.1", "0x7f.0x1", "192.168.2.256", "8.8.8.8", "x.localhost",
                "remotedsh-001122334455.local")) {
            assertFalse(input, LanEndpoint.validHost(input));
            assertThrows(input, IllegalArgumentException.class, () -> LanEndpoint.build(true, input, ""));
        }
    }

    @Test
    public void notesStayWithTheirAddressAndKeepLegacyRecordsAndSessionsIntact() throws Exception {
        Map<String, String> data = new HashMap<>();
        SharedPreferences prefs = memoryPreferences(data);
        DeviceStore store = new DeviceStore(prefs);
        String domain = LanEndpoint.build(true, "DSH.Example.com", "");
        TrustedDevice original = host.edit("Home", IP);
        assertTrue(store.save(null, original));
        Map<String, String> before = Map.copyOf(data);
        TrustedDevice noted = original.withIps("Home", List.of(IP), Map.of(IP, " 家里 "));
        assertEquals(original.id, noted.id);
        assertTrue(store.save(original, noted));
        assertEquals(Map.of(IP, "家里"), new DeviceStore(prefs).load().get(0).notes);
        assertFalse(store.current(original));
        assertTrue(store.save(noted, noted.withIps("Home", List.of(IP), Map.of())));
        assertEquals(before, data);
        TrustedDevice both = original.withIps("Home", List.of(domain, IP), Map.of(IP, "家里", domain, "办公 / VPN"));
        assertTrue(store.save(original, both));
        TrustedDevice restored = new DeviceStore(prefs).load().get(0);
        assertEquals(both.notes, restored.notes);
        assertEquals(List.of(LanEndpoint.LOCAL_ORIGIN, domain, IP, host.stableOrigin()), restored.routes(domain));
        assertEquals(original.pageId(IP), restored.pageId(IP));
        assertEquals(HostPasswords.slot(original, IP), HostPasswords.slot(restored, domain));
        assertEquals(Map.of(domain, "办公 / VPN"), restored.withIps("Home", List.of(domain)).notes);
        for (String bad : List.of("a\nb", "x\u202ey", "x".repeat(TrustedDevice.MAX_NOTE + 1))) {
            assertThrows(IllegalArgumentException.class, () -> both.withIps("Home", both.ipOrigins, Map.of(domain, bad)));
        }
    }

    @Test
    public void validatesNicknamesAndRestoredIdentity() throws Exception {
        for (String name : List.of("", "   ", "　", "A\nB", "A\u202EB", "A\uD800", "A\uFFFE", "a".repeat(TrustedDevice.MAX_NAME + 1))) {
            assertThrows(IllegalArgumentException.class, () -> host.edit(name, IP));
        }
        assertEquals("办公室", host.edit(" 办公室 ", IP).name);
        for (String id : List.of("", "other.id", host.id + ".", host.id.toUpperCase(java.util.Locale.ROOT) + "A")) {
            assertThrows(IllegalArgumentException.class, () -> TrustedDevice.restore(id, "主机", IP, host.encodedCa));
        }
    }

    @Test
    public void perRootStoreKeepsSameIpDistinctAndGuardsAgainstStaleChanges() throws Exception {
        Map<String, String> data = new HashMap<>();
        data.put("addresses", IP);
        SharedPreferences prefs = memoryPreferences(data);
        DeviceStore store = new DeviceStore(prefs);
        assertFalse(store.hasDevices());
        TrustedDevice a = host.edit("A", IP);
        TrustedDevice b = read(certificate(true, "keyCertSign")).edit("B", IP);
        assertTrue(store.save(null, a));
        assertTrue(store.save(null, b));
        assertTrue(store.hasDevices());
        assertFalse(store.save(null, host));
        assertFalse(store.save(a, b));
        List<TrustedDevice> loaded = new DeviceStore(prefs).load();
        assertEquals(2, loaded.size());
        assertEquals(a.id, loaded.get(0).id);
        assertEquals(b.id, loaded.get(1).id);
        assertNotEquals(a.id, b.id);
        assertEquals(a.ca, loaded.get(0).ca);
        assertEquals(b.ca, loaded.get(1).ca);
        TrustedDevice renamed = a.edit("C", IP);
        assertEquals(a.id, renamed.id);
        assertTrue(store.save(a, renamed));
        TrustedDevice moved = renamed.edit("C", host.origin);
        assertNotEquals(a.id, moved.id);
        assertTrue(store.save(renamed, moved));
        assertFalse(store.remove(renamed));
        assertTrue(store.current(b));
        assertTrue(store.remove(moved));
        TrustedDevice again = read(der).edit("A", IP);
        assertTrue(store.save(null, again));
        assertNotEquals(a.id, again.id);
        assertNotEquals(moved.id, again.id);
        assertFalse(store.save(moved, a));
        assertFalse(store.remove(a));
        assertTrue(store.remove(again));
        assertTrue(store.remove(b));
        assertEquals(Map.of("addresses", IP), data);
        assertFalse(store.hasDevices());
    }

    @Test
    public void multipleIpsSurviveUpgradeAndKeepDistinctRouteIdentities() throws Exception {
        Map<String, String> data = new HashMap<>();
        SharedPreferences prefs = memoryPreferences(data);
        DeviceStore store = new DeviceStore(prefs);
        TrustedDevice original = host.edit("Home", IP);
        assertTrue(store.save(null, original));
        TrustedDevice old = store.load().get(0);
        assertEquals(List.of(IP), old.ipOrigins);
        String office = "https://10.1.2.3:3081";
        List<String> draft = new ArrayList<>(old.ipOrigins);
        draft.add(LanEndpoint.build(true, "10.1.2.3", ""));
        assertEquals(List.of(IP, office), draft);
        TrustedDevice expanded = old.withIps("Home", draft);
        assertTrue(store.save(old, expanded));
        TrustedDevice restored = new DeviceStore(prefs).load().get(0);
        assertEquals(old.id, restored.id);
        assertEquals(old.ca, restored.ca);
        assertEquals(List.of(LanEndpoint.LOCAL_ORIGIN, office, IP, old.stableOrigin()), restored.routes(office));
        assertEquals(old.pageId(IP), restored.pageId(IP));
        assertNotEquals(restored.pageId(IP), restored.pageId(office));
        assertThrows(IllegalArgumentException.class, () -> old.withIps("Home", List.of(IP, IP)));
        TrustedDevice remaining = restored.withIps("Home", List.of(office));
        assertTrue(store.save(restored, remaining));
        assertNotEquals(remaining.id, restored.id);
        assertEquals(List.of(LanEndpoint.LOCAL_ORIGIN, office, old.stableOrigin()), store.load().get(0).routes(IP));
        assertThrows(IllegalArgumentException.class, () -> remaining.pageId(IP));
        assertEquals(List.of(LanEndpoint.LOCAL_ORIGIN, old.stableOrigin()), remaining.withIps("Home", List.of()).routes(IP));
    }

    @Test
    public void loopbackIsCanonicalHttpsOnlyAndLocalOnlyHostsNeedNoDiscovery() throws Exception {
        String local = "https://127.0.0.1:3081";
        assertTrue(LanEndpoint.validIp("127.0.0.1"));
        for (String ip : List.of("127.0.0.1", "localhost", "LOCALHOST")) {
            assertEquals(local, LanEndpoint.build(true, ip, ""));
            assertEquals(local, LanEndpoint.build(true, ip, "3081"));
            assertThrows(IllegalArgumentException.class, () -> LanEndpoint.build(false, ip, "3081"));
            assertThrows(IllegalArgumentException.class, () -> LanEndpoint.build(true, ip, "3080"));
        }
        for (String bad : List.of("127.0.0.0", "127.0.0.2", "127.1", "127.0.00.1", "localhost.", "localhost.invalid", "::1")) {
            assertThrows(IllegalArgumentException.class, () -> LanEndpoint.build(true, bad, "3081"));
        }
        for (String bad : List.of("http://127.0.0.1:3081", "https://127.0.0.1:3080", "https://127.0.0.1:03081",
                "https://localhost:3081", "https://[::1]:3081", local + "/", local + "?token=x")) {
            assertThrows(IllegalArgumentException.class, () -> host.withIps("Home", List.of(bad)));
        }
        DeviceStore store = new DeviceStore(memoryPreferences(new HashMap<>()));
        assertTrue(store.save(null, host.withIps("Home", List.of(local))));
        TrustedDevice device = store.load().get(0);
        assertEquals(List.of(local), device.routes(host.stableOrigin()));
        TrustedDevice mixed = device.withIps("Home", List.of(IP, local));
        assertEquals(List.of(local, IP, host.stableOrigin()), mixed.routes(IP));
        assertNotEquals(mixed.pageId(local), mixed.pageId(IP));
        assertEquals(HostPasswords.slot(mixed, local), HostPasswords.slot(mixed, IP));
        assertEquals(List.of(local, host.stableOrigin()), host.routes(null));
    }

    @Test
    public void protocolAndPortAreExplicitAndHttpIsNeverAnAutomaticFallback() throws Exception {
        assertEquals(IP, LanEndpoint.build(true, "192.168.1.8", ""));
        String http = LanEndpoint.build(false, "192.168.1.8", "3081");
        String custom = LanEndpoint.build(true, "10.1.2.3", "8443");
        assertEquals("http://192.168.1.8:3081", http);
        assertEquals("https://10.1.2.3:8443", custom);
        for (String bad : List.of("0", "-1", "00443", "65536", "3081/a", "443?token=x")) {
            assertThrows(IllegalArgumentException.class, () -> LanEndpoint.build(true, "10.1.2.3", bad));
        }
        for (String bad : List.of("", "192.168.1", "10.5.8.256", "127.0.0.1", "https://10.1.2.3", "8.8.8.8")) {
            assertThrows(IllegalArgumentException.class, () -> LanEndpoint.build(false, bad, "3081"));
        }
        DeviceStore store = new DeviceStore(memoryPreferences(new HashMap<>()));
        assertTrue(store.save(null, host.withIps("Home", List.of(http, custom, IP))));
        TrustedDevice mixed = store.load().get(0);
        assertEquals(List.of(http, custom, IP), mixed.ipOrigins);
        assertEquals(List.of(LanEndpoint.LOCAL_ORIGIN, custom, IP, host.stableOrigin()), mixed.routes(http));
        assertThrows(IllegalArgumentException.class, () -> mixed.pageId(http));
        assertTrue(host.withIps("Home", List.of(http)).routes(null).isEmpty());
        assertEquals(List.of(custom), host.withIps("Home", List.of(custom)).routes(null));
    }

    @Test
    public void rememberedPasswordSurvivesReopenAndIsClearedOnlyForItsHost() throws Exception {
        String next = "https://10.1.2.3:3081", otherPort = "https://10.1.2.3:8443";
        String http = "http://10.1.2.3:3081";
        TrustedDevice device = host.withIps("Home", List.of(IP, next, otherPort, http));
        TrustedDevice other = read(certificate(true, "keyCertSign")).withIps("Other", List.of(IP));
        javax.crypto.KeyGenerator generator = javax.crypto.KeyGenerator.getInstance("AES");
        generator.init(256);
        javax.crypto.SecretKey key = generator.generateKey();
        String slot = HostPasswords.slot(device, IP);
        assertEquals(slot, HostPasswords.slot(device, next));
        assertNotEquals(slot, HostPasswords.slot(device, otherPort));
        assertThrows(IllegalArgumentException.class, () -> HostPasswords.slot(device, http));
        assertThrows(IllegalArgumentException.class, () -> HostPasswords.slot(device, "https://10.1.2.4:3081"));
        Map<String, String> disk = new HashMap<>();
        SharedPreferences prefs = memoryPreferences(disk);
        HostPasswords vault = new HostPasswords(prefs);
        byte[] example = "fixture-only + 中文".getBytes(StandardCharsets.UTF_8);
        String sealed = HostPasswords.encrypt(key, slot, example);
        vault.remember(device, IP, sealed);
        vault.remember(device, otherPort, HostPasswords.encrypt(key, HostPasswords.slot(device, otherPort), example));
        vault.remember(other, IP, HostPasswords.encrypt(key, HostPasswords.slot(other, IP), example));
        assertFalse(disk.toString().contains("fixture-only"));
        HostPasswords reopened = new HostPasswords(prefs);
        assertTrue(reopened.has(device, next));
        assertArrayEquals(example, HostPasswords.decrypt(key, HostPasswords.slot(device, next), disk.get(slot)));
        assertThrows(GeneralSecurityException.class, () -> HostPasswords.decrypt(key, HostPasswords.slot(other, IP), sealed));
        assertThrows(GeneralSecurityException.class, () -> HostPasswords.decrypt(key, HostPasswords.slot(device, otherPort), sealed));
        reopened.pause(device, IP);
        assertTrue(reopened.paused(device, next));
        reopened.remember(device, next, HostPasswords.encrypt(key, slot, example));
        assertFalse(reopened.paused(device, IP));
        reopened.forget(device);
        assertFalse(vault.has(device));
        assertTrue(vault.has(other, IP));
        assertEquals(1, disk.size());
    }

    @Test
    public void malformedRowsAndMismatchedCaKeysDoNotBroadenTrust() throws Exception {
        Map<String, String> data = new HashMap<>();
        DeviceStore store = new DeviceStore(memoryPreferences(data));
        assertTrue(store.save(null, host));
        String key = data.keySet().iterator().next();
        String row = data.get(key);
        TrustedDevice other = read(certificate(true, "keyCertSign"));
        assertTrue(store.save(null, other));
        for (String damage : List.of("[", row + "junk", row.replace(host.id, "invalid"),
                row.replace(host.shortId(), "other"), row.replace(host.encodedCa, other.encodedCa))) {
            data.put(key, damage);
            List<TrustedDevice> remaining = store.load();
            assertEquals(1, remaining.size());
            assertEquals(other.id, remaining.get(0).id);
        }
    }

    // Plain JVM: exercise the real persistence format without invoking Android's stub methods.
    private static SharedPreferences memoryPreferences(Map<String, String> values) {
        return (SharedPreferences) Proxy.newProxyInstance(TrustedDeviceTest.class.getClassLoader(),
                new Class<?>[]{SharedPreferences.class, SharedPreferences.Editor.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getAll" -> Map.copyOf(values);
                    case "contains" -> values.containsKey(args[0]);
                    case "edit" -> proxy;
                    case "putString", "putBoolean" -> {
                        values.put((String) args[0], args[1].toString());
                        yield proxy;
                    }
                    case "remove" -> {
                        values.remove(args[0]);
                        yield proxy;
                    }
                    case "apply" -> null;
                    default -> throw new AssertionError(method);
                });
    }
}
