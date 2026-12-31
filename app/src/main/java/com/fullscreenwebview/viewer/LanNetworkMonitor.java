package com.fullscreenwebview.viewer;

import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Handler;
import android.os.Looper;

import java.net.Inet4Address;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;

/** Observe existing Wi-Fi, including a LAN Android no longer considers Internet-capable. */
final class LanNetworkMonitor implements AutoCloseable {
    private final ConnectivityManager manager;
    private final Consumer<LanNetwork> listener;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Map<Network, Inet4Address> wifi = new LinkedHashMap<>();
    private final Runnable refresh = this::choose;
    private Network selected;
    private Inet4Address address;
    private boolean closed, watchingWifi, watchingDefault;

    private final ConnectivityManager.NetworkCallback wifiCallback = new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network network) {
            ui.post(() -> {
                wifi.putIfAbsent(network, null);
                changed();
            });
        }

        @Override public void onLinkPropertiesChanged(Network network, LinkProperties properties) {
            ui.post(() -> {
                if (!wifi.containsKey(network)) return;
                // LinkAddress.equals also compares flags, scope and lease times.
                // Only a change to the actual Wi-Fi path should cancel live calls.
                Inet4Address previous = wifi.get(network), ipv4 = null;
                for (LinkAddress link : properties.getLinkAddresses()) {
                    if (link.getAddress() instanceof Inet4Address candidate) {
                        if (candidate.equals(previous)) { ipv4 = previous; break; }
                        if (ipv4 == null) ipv4 = candidate;
                    }
                }
                wifi.put(network, ipv4);
                changed();
            });
        }

        @Override public void onLost(Network network) {
            ui.post(() -> {
                wifi.remove(network);
                changed();
            });
        }
    };

    private final ConnectivityManager.NetworkCallback defaultCallback = new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network network) { ui.post(LanNetworkMonitor.this::changed); }
        @Override public void onLost(Network network) { ui.post(LanNetworkMonitor.this::changed); }
    };

    LanNetworkMonitor(ConnectivityManager manager, Consumer<LanNetwork> listener) {
        this.manager = manager;
        this.listener = listener;
        if (manager == null) return;
        try {
            NetworkRequest request = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build();
            manager.registerNetworkCallback(request, wifiCallback);
            watchingWifi = true;
            manager.registerDefaultNetworkCallback(defaultCallback);
            watchingDefault = true;
        } catch (RuntimeException unavailable) {
            // If callbacks aren't permitted, keep the platform route.
            close();
        }
    }

    private void changed() {
        if (closed) return;
        // Coalesce the available/link/default callbacks for a single handoff. In particular
        // don't query the new network's capabilities inside onAvailable().
        ui.removeCallbacks(refresh);
        ui.postDelayed(refresh, 150);
    }

    // A cellular default replacing Wi-Fi is not a LAN handoff. Keep the existing
    // network even if another Wi-Fi appears; prefer a usable IPv4 link over one
    // still awaiting DHCP. Older Android versions can omit the initial link event.
    static <N> N selectWifi(Map<N, ?> candidates, N active, N previous, boolean keepSystem) {
        if (keepSystem) return null;
        if (candidates.get(active) != null) return active;
        if (candidates.get(previous) != null) return previous;
        for (N candidate : candidates.keySet()) if (candidates.get(candidate) != null) return candidate;
        if (candidates.containsKey(previous)) return previous;
        return candidates.isEmpty() ? null : candidates.keySet().iterator().next();
    }

    private void choose() {
        if (closed) return;
        Network chosen;
        try {
            Network active = manager.getActiveNetwork();
            NetworkCapabilities caps = active == null ? null : manager.getNetworkCapabilities(active);
            // Preserve system-managed VPN and Ethernet routes. A cellular default, however,
            // must not take over a paired LAN device while Wi-Fi is still connected.
            boolean system = caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET));
            chosen = selectWifi(wifi, active, selected, system);
        } catch (SecurityException unavailable) {
            chosen = null;
        }
        Inet4Address ip = wifi.get(chosen);
        if (samePath(selected, address, chosen, ip)) {
            // Losing the last default network still changes WebView's online
            // state, even if both routes use system sockets (cellular → none).
            if (chosen == null) listener.accept(LanNetwork.SYSTEM);
            return;
        }
        selected = chosen;
        address = ip;
        listener.accept(chosen == null ? LanNetwork.SYSTEM : bound(chosen));
    }

    // Android can briefly report no IPv4 during a lease refresh. Keep the
    // previous address until it is replaced or the Network actually disappears.
    static <N> boolean samePath(N current, Inet4Address oldIp, N next, Inet4Address nextIp) {
        return Objects.equals(current, next) && (nextIp == null || nextIp.equals(oldIp));
    }

    private static LanNetwork bound(Network network) {
        return new LanNetwork(network.getSocketFactory(), host -> Arrays.asList(network.getAllByName(host)));
    }

    @Override public void close() {
        if (closed) return;
        closed = true;
        if (watchingWifi) manager.unregisterNetworkCallback(wifiCallback);
        if (watchingDefault) manager.unregisterNetworkCallback(defaultCallback);
        ui.removeCallbacksAndMessages(null);
        wifi.clear();
    }
}
