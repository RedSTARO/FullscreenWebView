package com.fullscreenwebview.viewer;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/** The routes belonging to one DSH plugin instance. A slow or offline route is not removed. */
final class DshConnections {
    static final int MAX_MANIFEST_BYTES = 32 * 1024;
    private static final Pattern PROBE_KEY = Pattern.compile("[0-9a-f]{64}");

    final String probeKey;
    final List<String> origins;

    private DshConnections(String probeKey, List<String> origins) {
        this.probeKey = probeKey;
        this.origins = Collections.unmodifiableList(new ArrayList<>(origins));
    }

    static DshConnections parse(String json) {
        return parse(json, null);
    }

    /** A stored pair must identify its own seed. Do not upgrade advertised HTTP aliases. */
    static DshConnections restore(String json, String storedOrigin) {
        String migrated = WebAddress.migrate(storedOrigin);
        if (migrated == null) return null;
        DshConnections pair = parse(json, storedOrigin);
        if (pair == null || !pair.origins.contains(migrated)) return null;
        return pair.retaining(null, migrated, migrated);
    }

    private static DshConnections parse(String json, String storedOrigin) {
        if (json == null) return null;
        try {
            JSONObject document = new JSONObject(json);
            Object key = document.opt("probeKey");
            JSONArray urls = document.optJSONArray("urls");
            if (!Integer.valueOf(1).equals(document.opt("version")) || !(key instanceof String)
                    || !PROBE_KEY.matcher((String) key).matches() || urls == null) return null;
            Set<String> origins = new LinkedHashSet<>();
            boolean matched = storedOrigin == null;
            for (int i = 0; i < urls.length(); i++) {
                Object url = urls.opt(i);
                if (!(url instanceof String)) continue;
                if (storedOrigin != null && storedOrigin.equals(WebAddress.rootOrigin((String) url, true))) {
                    matched = true;
                    add(origins, WebAddress.migrate(storedOrigin));
                } else {
                    add(origins, WebAddress.rootOrigin((String) url));
                }
            }
            return matched ? new DshConnections((String) key, new ArrayList<>(origins)) : null;
        } catch (JSONException e) {
            return null;
        }
    }

    DshConnections retaining(DshConnections previous, String seed, String connectedOrigin) {
        Set<String> merged = new LinkedHashSet<>();
        String seedOrigin = WebAddress.origin(seed);
        if (WebAddress.LAN_ORIGIN.equals(seedOrigin)) {
            // This gateway has one certified address. Old and newly advertised aliases are not fallbacks.
            return new DshConnections(probeKey, Collections.singletonList(seedOrigin));
        }
        add(merged, seedOrigin);
        add(merged, WebAddress.rootOrigin(connectedOrigin));
        for (String origin : origins) add(merged, origin);
        if (previous != null && probeKey.equals(previous.probeKey)) {
            for (String origin : previous.origins) add(merged, origin);
        }
        return new DshConnections(probeKey, new ArrayList<>(merged));
    }

    private static void add(Set<String> origins, String origin) {
        if (origin != null) origins.add(origin);
    }

    String toJson() {
        try {
            return new JSONObject().put("version", 1).put("probeKey", probeKey)
                    .put("urls", new JSONArray(origins)).toString();
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }
}
