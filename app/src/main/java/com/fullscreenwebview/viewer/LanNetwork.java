package com.fullscreenwebview.viewer;

import javax.net.SocketFactory;

import okhttp3.Dns;
import okhttp3.OkHttpClient;

/** One network for both name resolution and TCP. Never bind the entire app. */
final class LanNetwork {
    static final LanNetwork SYSTEM = new LanNetwork(SocketFactory.getDefault(), Dns.SYSTEM);

    private final SocketFactory sockets;
    private final Dns dns;

    LanNetwork(SocketFactory sockets, Dns dns) {
        this.sockets = sockets;
        this.dns = dns;
    }

    OkHttpClient.Builder bind(OkHttpClient.Builder builder) {
        return builder.socketFactory(sockets).dns(dns);
    }
}
