package com.fullscreenwebview.viewer;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import okio.ByteString;

/** One public CA per enrollment. The fixed discovery name is derived, never supplied by the user. */
final class TrustedDevice {
    static final int MAX_CERT_BYTES = 16 * 1024;
    static final int MAX_NAME = 40;
    static final int MAX_NOTE = 80;
    static final int MAX_IPS = 12;
    private static final Pattern PEM = Pattern.compile("[ \\t\\r\\n]*-----BEGIN CERTIFICATE-----\\r?\\n"
            + "([A-Za-z0-9+/=\\r\\n]+)\\r?\\n-----END CERTIFICATE-----[ \\t\\r\\n]*");
    private static final Pattern ID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");

    final String id;
    final String name;
    final String origin;
    final List<String> ipOrigins;
    final Map<String, String> notes;
    final X509Certificate ca;
    final String sha256;
    final String encodedCa;

    private TrustedDevice(String id, String name, String origin, X509Certificate ca) throws CertificateException {
        this(id, name, origin, ca, Collections.emptyList(), Collections.emptyMap());
    }

    private TrustedDevice(String id, String name, String origin, X509Certificate ca, List<String> extra,
                          Map<String, String> notes)
            throws CertificateException {
        ByteString der = ByteString.of(ca.getEncoded());
        if (der.size() > MAX_CERT_BYTES) throw new CertificateException("Oversized CA");
        sha256 = der.sha256().hex();
        encodedCa = der.base64();
        if (!ID.matcher(id).matches() || !validName(name) || !(stableOrigin().equals(origin) || LanEndpoint.valid(origin))) {
            throw new IllegalArgumentException("Invalid device");
        }
        this.id = id;
        this.name = name.trim();
        this.origin = origin;
        this.ca = ca;
        LinkedHashSet<String> ips = new LinkedHashSet<>();
        if (!origin.equals(stableOrigin())) ips.add(origin);
        for (String address : extra) {
            if (!LanEndpoint.valid(address) || !ips.add(address)) {
                throw new IllegalArgumentException("Invalid or duplicate LAN address");
            }
        }
        if (ips.size() > MAX_IPS || (!ips.isEmpty() && origin.equals(stableOrigin()))) {
            throw new IllegalArgumentException("Invalid address list");
        }
        ipOrigins = Collections.unmodifiableList(new ArrayList<>(ips));
        Map<String, String> saved = new LinkedHashMap<>();
        for (String address : ips) {
            String note = notes.getOrDefault(address, "");
            if (!validNote(note)) throw new IllegalArgumentException("Invalid address note");
            if (!note.trim().isEmpty()) saved.put(address, note.trim());
        }
        this.notes = Collections.unmodifiableMap(saved);
    }

    static TrustedDevice create(String name, String address, X509Certificate ca) throws GeneralSecurityException {
        ca.checkValidity();
        verifyRoot(ca);
        if (address == null || !address.startsWith("https://")) throw new IllegalArgumentException("Expected HTTPS");
        return new TrustedDevice(UUID.randomUUID().toString(), name, address, ca);
    }

    TrustedDevice edit(String name, String address) throws CertificateException {
        ca.checkValidity();
        if (!validOrigin(address)) throw new IllegalArgumentException("Expected HTTPS");
        String nextId = origin.equals(address) ? id : UUID.randomUUID().toString();
        return new TrustedDevice(nextId, name, address, ca, Collections.emptyList(), notes);
    }

    TrustedDevice withIps(String name, List<String> ips) throws CertificateException {
        return withIps(name, ips, notes);
    }

    TrustedDevice withIps(String name, List<String> ips, Map<String, String> notes) throws CertificateException {
        ca.checkValidity();
        if (ips.contains(stableOrigin())) throw new IllegalArgumentException("Discovery is automatic");
        // Adding a backup keeps existing sessions. Removal revokes the previous enrollment.
        String nextId = ips.containsAll(ipOrigins) ? id : UUID.randomUUID().toString();
        return ips.isEmpty() ? new TrustedDevice(nextId, name, stableOrigin(), ca)
                : new TrustedDevice(nextId, name, ips.get(0), ca, ips.subList(1, ips.size()), notes);
    }

    // HTTP bookmarks are explicit browser actions, never candidates for a trusted connection.
    List<String> routes(String preferred) {
        List<String> origins = new ArrayList<>();
        boolean discover = ipOrigins.isEmpty();
        boolean local = false;
        for (String route : ipOrigins) {
            if (!route.startsWith("https://")) continue;
            if (LanEndpoint.LOCAL_ORIGIN.equals(route)) {
                local = true;
                continue; // An explicitly local-only host never needs Wi-Fi or mDNS.
            }
            origins.add(route);
            if (route.endsWith(":" + LanEndpoint.DEFAULT_PORT)) discover = true;
        }
        if (discover) origins.add(stableOrigin());
        if (preferred != null && origins.remove(preferred)) origins.add(0, preferred);
        // This is not an extra saved IP: the selected CA must authenticate the
        // local gateway, just as it authenticates a discovered .local address.
        if (local || discover) origins.add(0, LanEndpoint.LOCAL_ORIGIN);
        return origins;
    }

    // This UUID namespaces WebView storage, not authentication. Neither a removed IP nor a
    // different host using the same IP can inherit this route's page data.
    String pageId(String route) {
        if (!routes(null).contains(route)) throw new IllegalArgumentException("Unregistered route");
        return UUID.nameUUIDFromBytes((id + "\n" + route).getBytes(StandardCharsets.UTF_8)).toString();
    }

    static boolean validName(String name) {
        return name != null && name.length() <= MAX_NAME && !name.matches("\\p{Zs}*")
                && name.matches("[^\\p{Cc}\\p{Cf}\\p{Cs}\\p{Zl}\\p{Zp}\\uFFFE\\uFFFF]+");
    }

    static boolean validNote(String note) {
        return note != null && note.length() <= MAX_NOTE
                && note.matches("[^\\p{Cc}\\p{Cf}\\p{Cs}\\p{Zl}\\p{Zp}\\uFFFE\\uFFFF]*");
    }

    boolean validOrigin(String address) {
        return stableOrigin().equals(address) || (LanEndpoint.valid(address) && address.startsWith("https://"));
    }

    private static String stableOrigin(String sha256) {
        return "https://remotedsh-" + sha256.substring(0, 12) + ".local:3081";
    }

    String stableOrigin() {
        return stableOrigin(sha256);
    }

    String shortId() {
        return sha256.substring(0, 12);
    }

    // Match the colon-separated SHA-256 fingerprint on the host, not the short filename identifier.
    String fingerprint() {
        StringBuilder text = new StringBuilder(95);
        for (int i = 0; i < sha256.length(); i += 2) {
            if (i != 0) text.append(':');
            text.append(sha256, i, i + 2);
        }
        return text.toString().toUpperCase(Locale.ROOT);
    }

    /** Build an unsaved proposal from a single bounded SAF stream, without trusting its name or MIME type. */
    static TrustedDevice read(InputStream input) throws IOException, GeneralSecurityException {
        byte[] bytes = new byte[MAX_CERT_BYTES + 1];
        int size = 0;
        while (size < bytes.length) {
            int n = input.read(bytes, size, bytes.length - size);
            if (n == -1) break;
            if (n == 0) throw new IOException("Empty read");
            size += n;
        }
        if (size == 0 || size > MAX_CERT_BYTES) throw new CertificateException("Invalid certificate size");
        byte[] der;
        if (bytes[0] == 0x30) {
            der = Arrays.copyOf(bytes, size);
        } else {
            Matcher pem = PEM.matcher(new String(bytes, 0, size, StandardCharsets.US_ASCII));
            if (!pem.matches()) throw new CertificateException("Expected one PEM certificate");
            der = decodeBase64(pem.group(1).replace("\r", "").replace("\n", ""));
        }
        X509Certificate ca = parseDer(der);
        String hash = ByteString.of(der).sha256().hex();
        return create("RemoteDSH " + hash.substring(0, 12), stableOrigin(hash), ca);
    }

    static TrustedDevice restore(String id, String name, String address, String encodedCa)
            throws GeneralSecurityException {
        return restore(id, name, address, encodedCa, Collections.emptyList());
    }

    static TrustedDevice restore(String id, String name, String address, String encodedCa, List<String> extra)
            throws GeneralSecurityException {
        return restore(id, name, address, encodedCa, extra, Collections.emptyMap());
    }

    static TrustedDevice restore(String id, String name, String address, String encodedCa, List<String> extra,
                                 Map<String, String> notes) throws GeneralSecurityException {
        X509Certificate ca = parseDer(decodeBase64(encodedCa));
        // Expired roots must remain visible for removal. Check dates again before each connection.
        verifyRoot(ca);
        return new TrustedDevice(id, name, address, ca, extra, notes);
    }

    private static byte[] decodeBase64(String encoded) throws CertificateException {
        if (encoded.length() > ((MAX_CERT_BYTES + 2) / 3) * 4) throw new CertificateException("Oversized CA");
        ByteString bytes = ByteString.decodeBase64(encoded);
        if (bytes == null || !bytes.base64().equals(encoded)) throw new CertificateException("Invalid base64");
        return bytes.toByteArray();
    }

    private static X509Certificate parseDer(byte[] der) throws CertificateException {
        if (der.length == 0 || der.length > MAX_CERT_BYTES || der[0] != 0x30) {
            throw new CertificateException("Invalid DER");
        }
        ByteArrayInputStream stream = new ByteArrayInputStream(der);
        X509Certificate ca = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(stream);
        // Providers can accept a first certificate and ignore other objects or trailing bytes.
        if (stream.available() != 0 || !Arrays.equals(der, ca.getEncoded())) {
            throw new CertificateException("Expected one DER certificate");
        }
        return ca;
    }

    // Callers that import or connect must also check current validity; the list allows expired roots.
    static void verifyRoot(X509Certificate ca) throws GeneralSecurityException {
        boolean[] usage = ca.getKeyUsage();
        if (ca.getBasicConstraints() < 0 || usage == null || usage.length <= 5 || !usage[5]
                || ca.hasUnsupportedCriticalExtension()
                || !ca.getSubjectX500Principal().equals(ca.getIssuerX500Principal())) {
            throw new CertificateException("Expected a self-signed issuing CA");
        }
        ca.verify(ca.getPublicKey());
    }
}
