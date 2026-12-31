package com.fullscreenwebview.viewer;

import android.webkit.WebViewClient;

/** Main-thread startup retry state. Never replay a form, URL parameters or another origin. */
final class LanRetry {
    private static final int[] DELAYS_SECONDS = {2, 4, 8, 15, 30};
    private int attempts;
    private boolean waiting;

    static boolean isTransient(String method, String url, int code) {
        if (!"GET".equals(method) || !(WebAddress.LAN_ORIGIN.equals(WebAddress.rootOrigin(url))
                || (WebAddress.LAN_ORIGIN + "/__login").equals(url))) return false;
        return code == WebViewClient.ERROR_HOST_LOOKUP || code == WebViewClient.ERROR_CONNECT
                || code == WebViewClient.ERROR_TIMEOUT || code == WebViewClient.ERROR_IO;
    }

    int fail() {
        waiting = true;
        int delay = DELAYS_SECONDS[attempts];
        if (attempts < DELAYS_SECONDS.length - 1) attempts++;
        return delay;
    }

    boolean waiting() { return waiting; }

    boolean takePending() {
        if (!waiting) return false;
        waiting = false;
        return true;
    }

    void reset() {
        attempts = 0;
        waiting = false;
    }
}
