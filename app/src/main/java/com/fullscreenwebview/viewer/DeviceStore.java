package com.fullscreenwebview.viewer;

import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONException;

import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** One private preference per full CA digest. Different hosts can legitimately share an IP. */
final class DeviceStore {
    private static final String PREFIX = "trusted_device_v1:";
    private final SharedPreferences prefs;

    DeviceStore(SharedPreferences prefs) {
        this.prefs = prefs;
    }

    boolean hasDevices() {
        for (String key : prefs.getAll().keySet()) if (key.startsWith(PREFIX)) return true;
        return false;
    }

    List<TrustedDevice> load() {
        List<TrustedDevice> devices = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        for (Map.Entry<String, ?> entry : prefs.getAll().entrySet()) {
            if (!entry.getKey().startsWith(PREFIX) || !(entry.getValue() instanceof String)) continue;
            try {
                JSONArray row = new JSONArray((String) entry.getValue());
                TrustedDevice device = TrustedDevice.restore(row.getString(0), row.getString(1),
                        row.getString(2), row.getString(3));
                if (entry.getKey().equals(PREFIX + device.sha256) && encode(device).equals(entry.getValue())
                        && ids.add(device.id)) devices.add(device);
            } catch (JSONException | GeneralSecurityException | IllegalArgumentException ignored) {
                // Reject the damaged entry without broadening trust or discarding other hosts.
            }
        }
        devices.sort(Comparator.comparing((TrustedDevice d) -> d.name).thenComparing(d -> d.sha256));
        return devices;
    }

    boolean contains(TrustedDevice device) {
        return prefs.contains(PREFIX + device.sha256);
    }

    boolean current(TrustedDevice device) {
        return encode(device).equals(prefs.getAll().get(PREFIX + device.sha256));
    }

    // Called on the UI thread only after confirmation. A stale dialog cannot replace a new enrollment.
    boolean save(TrustedDevice previous, TrustedDevice device) {
        if (previous == null ? contains(device) : !previous.sha256.equals(device.sha256) || !current(previous)) {
            return false;
        }
        prefs.edit().putString(PREFIX + device.sha256, encode(device)).apply();
        return true;
    }

    boolean remove(TrustedDevice device) {
        if (!current(device)) return false;
        prefs.edit().remove(PREFIX + device.sha256).apply();
        return true;
    }

    private static String encode(TrustedDevice device) {
        return new JSONArray().put(device.id).put(device.name).put(device.origin).put(device.encodedCa).toString();
    }
}
