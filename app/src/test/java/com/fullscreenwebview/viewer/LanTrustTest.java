package com.fullscreenwebview.viewer;

import static org.junit.Assert.assertEquals;

import org.junit.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;

import javax.xml.parsers.DocumentBuilderFactory;

public class LanTrustTest {
    @Test
    public void appAndNetworkSecurityConfigAgreeWithTheBundledCa() throws Exception {
        Path resources = Path.of("src/main/res");
        String host;
        try (InputStream stream = Files.newInputStream(resources.resolve("raw/remotedsh_lan_ca.pem"))) {
            byte[] der = CertificateFactory.getInstance("X.509").generateCertificate(stream).getEncoded();
            byte[] fingerprint = MessageDigest.getInstance("SHA-256").digest(der);
            host = "remotedsh-" + HexFormat.of().formatHex(fingerprint, 0, 6) + ".local";
        }
        assertEquals("https://" + host + ":3081", WebAddress.LAN_ORIGIN);
        Document config = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(Path.of("build/generated/lan/res/xml/network_security_config.xml").toFile());
        assertEquals(2, config.getElementsByTagName("certificates").getLength());
        for (String tag : new String[]{"base-config", "domain-config"}) {
            assertEquals(1, config.getElementsByTagName(tag).getLength());
            Element section = (Element) config.getElementsByTagName(tag).item(0);
            assertEquals("false", section.getAttribute("cleartextTrafficPermitted"));
            Element anchor = (Element) section.getElementsByTagName("certificates").item(0);
            assertEquals(tag.equals("base-config") ? "system" : "@raw/remotedsh_lan_ca", anchor.getAttribute("src"));
        }
        NodeList domains = config.getElementsByTagName("domain");
        Set<String> trusted = new HashSet<>();
        for (int i = 0; i < domains.getLength(); i++) {
            Element domain = (Element) domains.item(i);
            assertEquals("false", domain.getAttribute("includeSubdomains"));
            trusted.add(domain.getTextContent());
        }
        Set<String> expected = new HashSet<>(Set.of(host, "192.168.2.5"));
        if (!BuildConfig.EXTRA_LAN_IP.isEmpty()) expected.add(BuildConfig.EXTRA_LAN_IP);
        assertEquals(expected.size(), domains.getLength());
        assertEquals(expected, trusted);
    }
}
