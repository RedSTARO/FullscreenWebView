package com.fullscreenwebview.viewer;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class SavedAddresses {
    final Map<String, DshConnections> entries = new LinkedHashMap<>();

    interface PairReader {
        String read(String origin);
    }

    static SavedAddresses restore(String text, PairReader pairs) {
        return restore(text, pairs, false);
    }

    static SavedAddresses restore(String text, PairReader pairs, boolean firstUpgrade) {
        SavedAddresses result = new SavedAddresses();
        if (firstUpgrade) {
            // Check the entire original setting before stripping HTTP tokens or merging entries.
            // Only a single bare known IP may switch origins. Never copy an IP's pairing to DNS.
            String root = WebAddress.rootOrigin(WebAddress.storedUrl(text), true);
            String secure = WebAddress.migrate(root);
            if (WebAddress.isLanOrigin(secure) && !WebAddress.LAN_ORIGIN.equals(secure)) {
                result.entries.put(WebAddress.LAN_ORIGIN, null);
                return result;
            }
        }
        for (String line : text.split("\n")) {
            String stored = WebAddress.storedUrl(line);
            String url = WebAddress.migrate(stored);
            if (url == null) continue;
            String origin = WebAddress.origin(url);
            String oldOrigin = WebAddress.storedOrigin(stored);
            DshConnections pair = DshConnections.restore(pairs.read(origin), origin);
            if (pair == null && !origin.equals(oldOrigin)) {
                pair = DshConnections.restore(pairs.read(oldOrigin), oldOrigin);
            }
            if (pair != null) url = WebAddress.withoutDshToken(url);
            if (pair != null || !result.entries.containsKey(url)) result.entries.put(url, pair);
        }
        if (result.entries.isEmpty()) result.entries.put(WebAddress.LAN_ORIGIN, null);
        return result;
    }

    boolean singleStableRoot() {
        return entries.size() == 1 && WebAddress.LAN_ORIGIN.equals(WebAddress.rootOrigin(entries.keySet().iterator().next()));
    }

    static SavedAddresses parse(String text, SavedAddresses previous) {
        SavedAddresses result = new SavedAddresses();
        for (String line : text.split("\n")) {
            if (line.trim().isEmpty()) continue;
            String url = WebAddress.normalize(line);
            if (url == null) return null;
            DshConnections paired = previous.pairFor(url);
            result.entries.put(paired == null ? url : WebAddress.withoutDshToken(url), paired);
        }
        return result.entries.isEmpty() ? null : result;
    }

    DshConnections pairFor(String url) {
        String origin = WebAddress.origin(url);
        for (Map.Entry<String, DshConnections> entry : entries.entrySet()) {
            if (origin.equals(WebAddress.origin(entry.getKey()))) return entry.getValue();
        }
        return null;
    }

    void paired(String oldSeed, String cleanSeed, DshConnections manifest) {
        Map<String, DshConnections> updated = new LinkedHashMap<>();
        for (String url : entries.keySet()) {
            String seed = url.equals(oldSeed) ? cleanSeed : url;
            if (url.equals(oldSeed) || WebAddress.origin(seed).equals(WebAddress.origin(cleanSeed))) {
                updated.put(WebAddress.withoutDshToken(seed), manifest);
            } else updated.put(seed, entries.get(url));
        }
        entries.clear();
        entries.putAll(updated);
    }

    static final class Target {
        final String seed, page;
        final DshConnections paired;

        Target(String seed, String page, DshConnections paired) {
            this.seed = seed;
            this.page = page;
            this.paired = paired;
        }
    }

    List<Target> targets(Set<String> failed) {
        List<Target> result = new ArrayList<>();
        Set<String> explicit = new java.util.HashSet<>();
        for (String url : entries.keySet()) {
            String origin = WebAddress.origin(url);
            if (origin == null) continue;
            explicit.add(origin);
            if (!failed.contains(origin)) result.add(new Target(url, url, entries.get(url)));
        }
        for (Map.Entry<String, DshConnections> entry : entries.entrySet()) {
            DshConnections paired = entry.getValue();
            String seedOrigin = WebAddress.origin(entry.getKey());
            if (paired == null || seedOrigin == null || WebAddress.isLanOrigin(seedOrigin)) continue;
            for (String origin : paired.origins) {
                // Alias routes receive neither the seed's path nor its query or fragment.
                if (!failed.contains(origin) && explicit.add(origin)) {
                    result.add(new Target(entry.getKey(), origin + "/", paired));
                }
            }
        }
        return result;
    }
}
