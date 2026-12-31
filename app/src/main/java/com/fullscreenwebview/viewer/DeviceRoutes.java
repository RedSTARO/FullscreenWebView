package com.fullscreenwebview.viewer;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLException;

import okhttp3.Call;
import okhttp3.Callback;
import okhttp3.CookieJar;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

/** Only check this CA's allowed routes. No login, cookies or RPC replay during discovery. */
final class DeviceRoutes {
    private static final int DEADLINE_MS = 4000;
    private static final String OFFLINE = "offline", UNTRUSTED = "untrusted";

    private DeviceRoutes() { }

    static String select(TrustedDevice device, String preferred, LanNetwork network)
            throws InterruptedException, GeneralSecurityException, SSLException {
        List<String> routes = device.routes(preferred);
        if (routes.isEmpty()) return null;
        // Even discovery-only devices need a bounded, credential-free check before
        // starting WebView. The page will use exactly this DNS resolver and socket factory.
        OkHttpClient client = network.bind(DeviceTransport.verifiedClient(device.ca))
                .cookieJar(CookieJar.NO_COOKIES).connectTimeout(3, TimeUnit.SECONDS)
                .callTimeout(DEADLINE_MS, TimeUnit.MILLISECONDS).build();
        try {
            return firstAvailable(client, routes, device.ipOrigins.contains(LanEndpoint.LOCAL_ORIGIN));
        } finally {
            client.dispatcher().cancelAll();
            client.connectionPool().evictAll();
            client.dispatcher().executorService().shutdown();
        }
    }

    static String firstAvailable(OkHttpClient client, List<String> routes, boolean explicitLocal)
            throws InterruptedException, SSLException {
        BlockingQueue<String> results = new LinkedBlockingQueue<>();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(DEADLINE_MS);
        boolean mismatch = false, firstLan = true;
        int pending = 0;
        for (String origin : routes) {
            if (Thread.interrupted()) throw new InterruptedException();
            Request request = new Request.Builder().url(origin + "/__login").head()
                    .header("Cache-Control", "no-store").build();
            boolean local = LanEndpoint.LOCAL_IP.equals(request.url().host());
            // A Wi-Fi-bound socket cannot reliably reach Android's own loopback.
            // The derived client shares TLS settings, dispatcher and cleanup.
            OkHttpClient probe = local ? LanNetwork.SYSTEM.bind(client.newBuilder()).build() : client;
            probe.newCall(request).enqueue(new Callback() {
                @Override public void onFailure(Call call, IOException error) {
                    // A different host may be running on this phone. A failed
                    // speculative loopback check must not block a LAN retry.
                    boolean mismatch = error instanceof SSLException && (!local || explicitLocal);
                    results.offer(mismatch ? UNTRUSTED : OFFLINE);
                }

                @Override public void onResponse(Call call, Response response) {
                    try (Response ignored = response) {
                        boolean ok = response.handshake() != null && response.code() == 200
                                && response.header("Content-Type", "").startsWith("text/html");
                        results.offer(ok ? origin : OFFLINE);
                    }
                }
            });
            pending++;
            if (local || firstLan) {
                // Try this phone first. Preserve the last good LAN address's
                // head start, even if the local handshake is still pending.
                if (!local) firstLan = false;
                String first = results.poll(180, TimeUnit.MILLISECONDS);
                if (first != null) {
                    pending--;
                    if (UNTRUSTED.equals(first)) mismatch = true;
                    else if (!OFFLINE.equals(first)) return first;
                }
            }
        }
        while (pending-- > 0) {
            String result = results.poll(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
            if (result == null) break;
            if (UNTRUSTED.equals(result)) mismatch = true;
            else if (!OFFLINE.equals(result)) return result;
        }
        if (mismatch) throw new SSLException("No verified route");
        return null;
    }
}
