package com.fullscreenwebview.viewer;

import java.util.function.BiConsumer;

/** Ordered text pieces for one socket. The wire extension requires an explicit upgrade response. */
final class SocketText {
    static final int PART = 64 * 1024;
    static final String HEADER = "X-RemoteDSH-Mux-Parts";

    private StringBuilder legacy;

    String uplink(String part, boolean last, boolean negotiated) {
        if (part.isEmpty() || part.length() > PART) throw new IllegalArgumentException("Bad text part");
        // Only send non-JSON prefixes to a gateway that agreed to them. An
        // older gateway still receives a single, unmodified DSH message.
        if (negotiated) return (last ? "=" : "+") + part;
        if (legacy == null) legacy = new StringBuilder();
        legacy.append(part);
        if (!last) return null;
        String text = legacy.toString();
        legacy = null;
        return text;
    }

    // PART is a transfer unit, not a limit on the message or the number of posts.
    static void deliver(String text, BiConsumer<String, String> send) {
        int offset = 0;
        while (text.length() - offset > PART) {
            int end = offset + PART;
            if (Character.isHighSurrogate(text.charAt(end - 1))) end--;
            send.accept("message-part", text.substring(offset, end));
            offset = end;
        }
        send.accept("message", text.substring(offset));
    }
}
