package com.fullscreenwebview.viewer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.webkit.WebViewClient;

import org.junit.Test;

public class LanRetryTest {
    @Test
    public void boundedDelayResetsAtExplicitRetryOrNewNetwork() {
        LanRetry retry = new LanRetry();
        assertFalse(retry.waiting());
        for (int delay : new int[]{2, 4, 8, 15, 30, 30, 30}) {
            assertEquals(delay, retry.fail());
            assertTrue(retry.waiting());
            assertTrue(retry.takePending());
            assertFalse(retry.takePending());
        }
        assertEquals(30, retry.fail());
        assertTrue(retry.waiting());
        retry.reset();
        assertFalse(retry.takePending());
        assertEquals(2, retry.fail());
    }

    @Test
    public void noAutomaticPostTokenCertificateOrCrossOriginRetry() {
        String stable = WebAddress.LAN_ORIGIN;
        int code = WebViewClient.ERROR_HOST_LOOKUP;
        assertTrue(LanRetry.isTransient("GET", stable + "/", code));
        assertTrue(LanRetry.isTransient("GET", stable + "/__login", WebViewClient.ERROR_CONNECT));
        assertFalse(LanRetry.isTransient("GET", stable, WebViewClient.ERROR_FAILED_SSL_HANDSHAKE));
        assertFalse(LanRetry.isTransient("POST", stable + "/__login", code));
        assertFalse(LanRetry.isTransient("GET", stable + "/?token=secret", code));
        assertFalse(LanRetry.isTransient("GET", stable + "/__logout", code));
        assertFalse(LanRetry.isTransient("GET", "https://192.168.2.5:3081", code));
        assertFalse(LanRetry.isTransient("GET", "https://other.local:3081", code));
    }
}
