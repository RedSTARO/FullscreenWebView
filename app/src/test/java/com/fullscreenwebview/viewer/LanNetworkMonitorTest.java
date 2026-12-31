package com.fullscreenwebview.viewer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.LinkedHashMap;
import java.util.Map;

public class LanNetworkMonitorTest {
    @Test public void renewalDoesNotInterruptAnUnchangedWifiPath() throws Exception {
        Inet4Address ip = (Inet4Address) InetAddress.getByName("10.44.172.26");
        Inet4Address renewed = (Inet4Address) InetAddress.getByName("10.44.172.26");
        Inet4Address changed = (Inet4Address) InetAddress.getByName("10.44.172.27");
        assertTrue(LanNetworkMonitor.samePath(106, ip, 106, null));
        assertTrue(LanNetworkMonitor.samePath(106, ip, 106, renewed));
        assertFalse(LanNetworkMonitor.samePath(106, ip, 106, changed));
        assertFalse(LanNetworkMonitor.samePath(106, ip, 107, renewed));
        assertFalse(LanNetworkMonitor.samePath(106, ip, null, null));
        assertFalse(LanNetworkMonitor.samePath(106, null, 106, renewed));
    }

    @Test public void cellularTakingDefaultDoesNotDisruptLocalWifi() {
        Map<String, String> links = new LinkedHashMap<>();
        links.put("wlan0", "192.168.2.7");
        assertEquals("wlan0", LanNetworkMonitor.selectWifi(links, "wwan2", null, false));
        assertEquals("wlan0", LanNetworkMonitor.selectWifi(links, null, "wlan0", false));
        links.put("wlan1", "192.168.4.2");
        assertEquals("wlan0", LanNetworkMonitor.selectWifi(links, "wwan2", "wlan0", false));
        assertEquals("wlan1", LanNetworkMonitor.selectWifi(links, "wlan1", "wlan0", false));
        assertNull(LanNetworkMonitor.selectWifi(links, "vpn", "wlan0", true));
        assertNull(LanNetworkMonitor.selectWifi(links, "ethernet", null, true));
    }

    @Test public void lostNetworkIsNotRetainedWhileDhcpOrWifiReturns() {
        Map<String, String> links = new LinkedHashMap<>();
        assertNull(LanNetworkMonitor.selectWifi(links, "wwan2", "disconnected", false));
        links.put("new", null);
        assertEquals("new", LanNetworkMonitor.selectWifi(links, "wwan2", "disconnected", false));
        links.put("ready", "192.168.2.7");
        assertEquals("ready", LanNetworkMonitor.selectWifi(links, "new", "disconnected", false));
        links.remove("ready");
        links.put("new", "192.168.2.8");
        assertEquals("new", LanNetworkMonitor.selectWifi(links, "wwan2", "ready", false));
    }
}
