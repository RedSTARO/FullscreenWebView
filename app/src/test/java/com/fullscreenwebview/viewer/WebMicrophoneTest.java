package com.fullscreenwebview.viewer;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class WebMicrophoneTest {
    @Test
    public void onlyPureAudioCaptureRequestsAreEligible() {
        assertTrue(WebMicrophone.recordsAudio(new String[] { "android.webkit.resource.AUDIO_CAPTURE" }));
        assertFalse(WebMicrophone.recordsAudio(new String[] { "android.webkit.resource.VIDEO_CAPTURE",
                "android.webkit.resource.AUDIO_CAPTURE" }));
        assertFalse(WebMicrophone.recordsAudio(new String[] { "android.webkit.resource.AUDIO_CAPTURE",
                "android.webkit.resource.UNKNOWN" }));
        assertFalse(WebMicrophone.recordsAudio(null));
    }

    @Test
    public void otherRequestsKeepThePlatformDefault() {
        assertFalse(WebMicrophone.recordsAudio(new String[] { "android.webkit.resource.VIDEO_CAPTURE" }));
        assertFalse(WebMicrophone.recordsAudio(new String[] { "android.webkit.resource.MIDI_SYSEX" }));
        assertFalse(WebMicrophone.recordsAudio(new String[0]));
    }

    @Test
    public void requireAnActiveHttpsPageAndExactTrustedOrigin() {
        String lan = WebAddress.LAN_ORIGIN;
        String onPage = lan + "/thread/1";
        String other = "https://dsh.example.com";
        assertTrue(WebMicrophone.trusted(lan + "/", onPage, lan));
        assertTrue(WebMicrophone.trusted(other + ":443", other + "/", other));
        assertFalse(WebMicrophone.trusted(lan, null, lan));
        assertFalse(WebMicrophone.trusted(null, onPage, lan));
        assertFalse(WebMicrophone.trusted(lan, onPage, null));
        assertFalse(WebMicrophone.trusted(other, onPage, lan));
        assertFalse(WebMicrophone.trusted(lan, other, lan));
        assertFalse(WebMicrophone.trusted(other, other, lan));
        assertFalse(WebMicrophone.trusted(lan, lan + "/__login?next=/", lan));
        assertFalse(WebMicrophone.trusted(other + ":3081", other, other));
        assertFalse(WebMicrophone.trusted("https://dsh.example.com@evil.example", other, other));
        String http = "http://192.168.2.5:3081";
        assertFalse(WebMicrophone.trusted(http, http, http));
    }
}
