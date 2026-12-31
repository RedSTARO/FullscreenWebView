package com.fullscreenwebview.viewer;

import org.junit.Test;

import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class SocketTextTest {
    @Test public void realSessionSizesAndUnicodeArriveOnceInOrder() {
        for (int size : new int[]{0, 1, SocketText.PART, SocketText.PART + 1, 8_628_371, 12_268_034, 17 * 1024 * 1024 + 1}) {
            String prefix = size > SocketText.PART ? "a".repeat(SocketText.PART - 1) + "\ud83c\udf0d" : "";
            String text = prefix + "中".repeat(size - prefix.length());
            StringBuilder result = new StringBuilder();
            AtomicInteger terminal = new AtomicInteger();
            SocketText.deliver(text, (event, part) -> {
                assertTrue(part.length() <= SocketText.PART);
                assertTrue(part.isEmpty() || !Character.isHighSurrogate(part.charAt(part.length() - 1)));
                assertEquals(0, terminal.get());
                if (event.equals("message")) terminal.incrementAndGet();
                else assertEquals("message-part", event);
                result.append(part);
            });
            assertEquals(1, terminal.get());
            assertTrue(text.contentEquals(result));
        }
    }

    @Test public void uplinkOnlyUsesPartsAfterNegotiationAndResetsBetweenMessages() {
        SocketText current = new SocketText();
        assertEquals("+first", current.uplink("first", false, true));
        assertEquals("=last", current.uplink("last", true, true));
        SocketText legacy = new SocketText();
        assertNull(legacy.uplink("hello ", false, false));
        assertNull(legacy.uplink("中", false, false));
        assertEquals("hello 中文", legacy.uplink("文", true, false));
        assertNull(legacy.uplink("new", false, false));
        assertEquals("new frame", legacy.uplink(" frame", true, false));
        assertThrows(IllegalArgumentException.class, () -> current.uplink("", false, true));
    }
}
