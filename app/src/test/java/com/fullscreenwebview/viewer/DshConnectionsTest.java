package com.fullscreenwebview.viewer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public class DshConnectionsTest {
    static final String KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    static final String OTHER_KEY = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    static String manifest(String key, List<?> urls) throws JSONException {
        return new JSONObject().put("version", 1).put("probeKey", key)
                .put("urls", new JSONArray(urls)).toString();
    }

    @Test
    public void parsesOnlyCanonicalHttpsOriginsAndDeduplicates() throws Exception {
        DshConnections parsed = DshConnections.parse(manifest(KEY, Arrays.asList(
                "HTTPS://DSH.EXAMPLE.COM:443/", "https://dsh.example.com", "https://[FD00::1]:3081",
                "https://user@other.example", "https://other.example/path", "https://host:0", "http://other.example",
                "https://other.example?token=secret", "https://other.example#frag", "file:///etc/passwd", 1)));
        assertNotNull(parsed);
        assertEquals(Arrays.asList("https://dsh.example.com", "https://[fd00::1]:3081"), parsed.origins);
    }

    @Test
    public void rejectsInvalidManifests() {
        assertNull(DshConnections.parse(null));
        assertNull(DshConnections.parse("{"));
        assertNull(DshConnections.parse("{\"version\":1,\"probeKey\":\"short\",\"urls\":[]}"));
        assertNull(DshConnections.parse("{\"version\":2,\"probeKey\":\"" + KEY + "\",\"urls\":[]}"));
    }

    @Test
    public void keepsTheManualEntryAndTemporarilyMissingRoutesForTheSameHost() throws Exception {
        String seed = "https://dsh.example.com/conversation?token=seed-only#anchor";
        DshConnections original = DshConnections.parse(manifest(KEY, Arrays.asList(
                "https://192.168.1.2:3081", "https://[fd00::1]:3081")));
        DshConnections current = DshConnections.parse(manifest(KEY, Collections.singletonList("https://192.168.1.5:3081")));
        DshConnections merged = current.retaining(original, seed, "https://dsh.example.com");
        assertEquals(Arrays.asList("https://dsh.example.com", "https://192.168.1.5:3081",
                "https://192.168.1.2:3081", "https://[fd00::1]:3081"), merged.origins);
        assertEquals(merged.origins, DshConnections.parse(merged.toJson()).origins);
        assertFalse(merged.toJson().contains("seed-only"));
        SavedAddresses saved = new SavedAddresses();
        saved.entries.put(seed, merged);
        List<SavedAddresses.Target> targets = saved.targets(Collections.emptySet());
        assertEquals(seed, targets.get(0).page);
        assertEquals("https://192.168.1.5:3081/", targets.get(1).page);
    }

    @Test
    public void doesNotMixRoutesFromDifferentHosts() throws Exception {
        DshConnections original = DshConnections.parse(manifest(KEY, Collections.singletonList("https://old.example")));
        DshConnections current = DshConnections.parse(manifest(OTHER_KEY, Collections.emptyList()));
        assertEquals(Collections.singletonList("https://new.example"),
                current.retaining(original, "https://new.example", "https://new.example").origins);
    }

    @Test
    public void normalizesIpv6AndStripsOnlyDshLoginTokens() {
        assertEquals("https://[fd00::1]:3081", WebAddress.origin("https://[FD00:0000:0:0:0:0:0:1]:3081/"));
        assertEquals("https://dsh.example.com/t?a=%2B#session",
                WebAddress.withoutDshToken("https://dsh.example.com/t?token=first&a=%2B&%74oken=second#session"));
    }

    @Test
    public void migratesPairedHttpLanWithoutItsTokenOrAnyFallback() throws Exception {
        String old = "http://192.168.2.5:3081";
        String https = "https://192.168.2.5:3081";
        String json = manifest(KEY, List.of(old, "http://192.168.1.2:3081", "https://alias.example"));
        SavedAddresses saved = SavedAddresses.restore(old + "/room/%2B?%74oken=old&n=7#s",
                origin -> old.equals(origin) ? json : null);
        String seed = https + "/room/%2B?n=7#s";
        assertEquals(Collections.singleton(seed), saved.entries.keySet());
        DshConnections pair = saved.entries.get(seed);
        assertEquals(KEY, pair.probeKey);
        assertEquals(List.of(https), pair.origins);
        assertTrue(saved.targets(Collections.singleton(https)).isEmpty());
        assertEquals(List.of(https), DshConnections.parse(json).retaining(pair, seed, https).origins);
        assertEquals(KEY, SavedAddresses.restore(seed, origin -> pair.toJson()).entries.get(seed).probeKey);
    }

    @Test
    public void preferHttpsPairAndPreserveIndependentManualAddresses() throws Exception {
        String old = "http://192.168.2.5:3081";
        String https = "https://192.168.2.5:3081";
        String site = "https://dsh.example.com:8443";
        String alias = "https://alias.example";
        String oldJson = manifest(KEY, List.of(old));
        String newJson = manifest(OTHER_KEY, List.of(https));
        String siteJson = manifest(KEY, List.of(site, alias, "http://insecure.example"));
        SavedAddresses saved = SavedAddresses.restore(old + "\n" + https + "\n" + site + "/x?view=1#id\n"
                + "http://independent.example:9090/y?token=drop", origin -> old.equals(origin) ? oldJson
                : https.equals(origin) ? newJson : site.equals(origin) ? siteJson : null);
        assertEquals(List.of(https, site + "/x?view=1#id", "https://independent.example:9090/y"),
                List.copyOf(saved.entries.keySet()));
        assertEquals(OTHER_KEY, saved.entries.get(https).probeKey);
        assertEquals(List.of(site, alias), saved.pairFor(site).origins);
        assertEquals(4, saved.targets(Collections.emptySet()).size());
        assertNull(SavedAddresses.restore(site, origin -> oldJson).pairFor(site));
    }

    @Test
    public void emptyOrFormerLoopbackSettingsDoNotCarryAnyCredentials() {
        for (String old : List.of("", "http://127.0.0.1:3081/a?token=secret#private", "http://localhost:3081")) {
            SavedAddresses restored = SavedAddresses.restore(old, origin -> { throw new AssertionError(); });
            assertEquals(Collections.singletonMap(WebAddress.LAN_ORIGIN, null), restored.entries);
        }
        SavedAddresses saved = SavedAddresses.restore("http://localhost:3081/a?token=secret\n"
                + WebAddress.LAN_ORIGIN + "/thread", origin -> null);
        assertEquals(Collections.singletonMap(WebAddress.LAN_ORIGIN + "/thread", null), saved.entries);
        assertEquals("https://other.example", SavedAddresses.parse("other.example", saved).targets(
                Collections.emptySet()).get(0).page);
    }

    @Test
    public void rejectsManualCleartextAndUnexpectedLanPorts() {
        assertNull(WebAddress.normalize("http://192.168.2.5:3081"));
        assertNull(WebAddress.normalize("https://192.168.2.5:8080"));
        assertNull(WebAddress.origin("https://192.168.2.5"));
        assertNull(SavedAddresses.parse("http://example.com", new SavedAddresses()));
        assertEquals("https://192.168.2.5:3081", WebAddress.normalize("192.168.2.5:3081"));
    }

    private static List<String> lanIps() {
        List<String> ips = new ArrayList<>(List.of("192.168.2.5"));
        if (!BuildConfig.EXTRA_LAN_IP.isEmpty()) ips.add(BuildConfig.EXTRA_LAN_IP);
        return ips;
    }

    @Test
    public void upgradeOnlyMovesSingleBareIpRootsWithoutCopyingPairOrParameters() throws Exception {
        String stable = "https://remotedsh-9e3d5b406ffd.local:3081";
        assertEquals(stable, WebAddress.LAN_ORIGIN);
        for (String host : lanIps()) {
            String ip = "https://" + host + ":3081";
            for (String old : List.of(ip, ip + "/", "http://" + host + ":3081", host + ":3081/")) {
                SavedAddresses upgraded = SavedAddresses.restore(old, key -> { throw new AssertionError(); }, true);
                assertEquals(Collections.singletonMap(stable, null), upgraded.entries);
                assertTrue(upgraded.singleStableRoot());
            }
            for (String suffix : List.of("/room", "/?token=secret", "?id=4", "#notes", "/?", "/#")) {
                assertEquals(Collections.singletonMap(ip + suffix, null),
                        SavedAddresses.restore(ip + suffix, key -> null, true).entries);
            }
            String pair = manifest(KEY, List.of(ip, stable));
            SavedAddresses multiple = SavedAddresses.restore(ip + "\nhttps://site.example", key -> pair, true);
            assertEquals(List.of(ip, "https://site.example"), List.copyOf(multiple.entries.keySet()));
            SavedAddresses manual = SavedAddresses.restore(ip, key -> pair, false);
            assertFalse(manual.singleStableRoot());
            assertEquals(List.of(ip), manual.pairFor(ip).origins);
            assertNull(manual.pairFor(stable));
        }
        String pair = manifest(KEY, List.of(stable));
        SavedAddresses paired = SavedAddresses.restore(stable, key -> pair, true);
        assertEquals(KEY, paired.pairFor(stable).probeKey);
        assertTrue(paired.singleStableRoot());
        for (String suffix : List.of("?token=x", "#draft", "/other")) {
            assertFalse(SavedAddresses.restore(stable + suffix, key -> null, false).singleStableRoot());
        }
    }

    @Test
    public void lanHostsHaveNoOtherPortsOrAutomaticAlternates() throws Exception {
        List<String> hosts = lanIps();
        hosts.add("remotedsh-9e3d5b406ffd.local");
        List<String> routes = new ArrayList<>(List.of("https://example.com"));
        for (String host : hosts) routes.add("https://" + host + ":3081");
        DshConnections advertised = DshConnections.parse(manifest(KEY, routes));
        for (String host : hosts) {
            String origin = "https://" + host + ":3081";
            assertTrue(WebAddress.isLanOrigin(origin));
            assertEquals(origin, WebAddress.normalize(host + ":3081"));
            assertNull(WebAddress.normalize(host + ":3080"));
            assertNull(WebAddress.normalize(host));
            assertNull(WebAddress.normalize("http://" + host + ":3081"));
            assertNull(WebAddress.normalize("https://" + host + ".:8080"));
            assertEquals(List.of(origin), advertised.retaining(null, origin, origin).origins);
            SavedAddresses addresses = new SavedAddresses();
            addresses.entries.put(origin, advertised);
            assertTrue(addresses.targets(Collections.singleton(origin)).isEmpty());
        }
        assertNull(WebAddress.normalize("HTTPS://REMOTEDSH-9E3D5B406FFD.LOCAL:8080"));
        assertFalse(WebAddress.isLanOrigin("https://other.local:3081"));
        assertEquals("https://example.com:8443", WebAddress.normalize("example.com:8443"));
    }

    @Test
    public void neverHandOffTokensOrStartupRedirectsAcrossOrigins() {
        String lan = WebAddress.LAN_ORIGIN;
        String elsewhere = "https://files.example/download";
        assertTrue(WebAddress.allowsNavigation(lan, lan + "/?token=x", true));
        assertFalse(WebAddress.allowsNavigation(lan, elsewhere, true));
        assertFalse(WebAddress.allowsNavigation(lan, elsewhere + "?n=1&%74oken=x", false));
        assertFalse(WebAddress.allowsNavigation(lan, "http://files.example/", false));
        assertTrue(WebAddress.allowsNavigation(lan, elsewhere, false));
    }

    @Test
    public void retainsMoreRoutesThanTheNumberOfParallelWorkers() throws Exception {
        List<String> urls = new ArrayList<>();
        for (int i = 1; i <= 80; i++) urls.add("https://192.168.1." + i + ":3081");
        DshConnections parsed = DshConnections.parse(manifest(KEY, urls));
        assertEquals(80, parsed.retaining(null, urls.get(0), urls.get(1)).origins.size());
        assertTrue(DshConnections.parse(parsed.toJson()).origins.contains(urls.get(79)));
    }
}
