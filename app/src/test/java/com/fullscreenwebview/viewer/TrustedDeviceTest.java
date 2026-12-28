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
    public void onlyExactPrivateIpv4OrOwnStableNameCanBeBound() throws Exception {
        for (String address : List.of(host.origin, IP, "https://10.0.0.1:3081", "https://10.255.255.255:3081",
                "https://172.16.0.1:3081", "https://172.31.255.1:3081")) {
            assertEquals(address, host.edit("家庭主机", address).origin);
        }
        String other = read(certificate(true, "keyCertSign")).origin;
        for (String invalid : List.of(other, "192.168.1.8:3081", "https://192.168.1.8", "https://192.168.1.8:443",
                "https://192.168.1.8:03081", "http://192.168.1.8:3081", "https://192.168.1.8.:3081",
                "https://user@192.168.1.8:3081", "https://192.168.1.8:3081@site.test:3081", "https://[::1]:3081",
                "https://127.0.0.1:3081", "https://172.15.2.1:3081", "https://172.32.1.2:3081", "https://192.169.0.1:3081",
                "https://10.256.1.1:3081", "https://10.01.1.1:3081", "https://10.1.1:3081", "https://10.2.3.4%00:3081",
                "https://100.64.0.1:3081", "https://8.8.8.8:3081", "https://host.local:3081", "https://host.test:3081",
                IP + "?token=abc", IP + "#", IP + "/", IP + "/path", IP + "\n", host.origin + "/")) {
            assertThrows(invalid, IllegalArgumentException.class, () -> host.edit("主机", invalid));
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
                    case "putString" -> {
                        values.put((String) args[0], (String) args[1]);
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
