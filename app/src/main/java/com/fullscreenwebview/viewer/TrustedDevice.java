package com.fullscreenwebview.viewer;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import okio.ByteString;

/** An enrollment has one public CA and one exact origin. Its browser identity is not the IP or CA. */
final class TrustedDevice {
    static final int MAX_CERT_BYTES = 16 * 1024;
    static final int MAX_NAME = 40;
    private static final Pattern PEM = Pattern.compile("[ \\t\\r\\n]*-----BEGIN CERTIFICATE-----\\r?\\n"
            + "([A-Za-z0-9+/=\\r\\n]+)\\r?\\n-----END CERTIFICATE-----[ \\t\\r\\n]*");
    private static final Pattern ID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");
    private static final String OCTET = "(0|[1-9][0-9]{0,2})";
    private static final Pattern IP_ORIGIN = Pattern.compile("https://(10|172|192)\\." + OCTET
            + "\\." + OCTET + "\\." + OCTET + ":3081");

    final String id;
    final String name;
    final String origin;
    final X509Certificate ca;
    final String sha256;
    final String encodedCa;

    private TrustedDevice(String id, String name, String origin, X509Certificate ca) throws CertificateException {
        ByteString der = ByteString.of(ca.getEncoded());
        if (der.size() > MAX_CERT_BYTES) throw new CertificateException("Oversized CA");
        sha256 = der.sha256().hex();
        encodedCa = der.base64();
        if (!ID.matcher(id).matches() || !validName(name) || !validOrigin(origin)) {
            throw new IllegalArgumentException("Invalid device");
        }
        this.id = id;
        this.name = name.trim();
        this.origin = origin;
        this.ca = ca;
    }

    static TrustedDevice create(String name, String address, X509Certificate ca) throws GeneralSecurityException {
        ca.checkValidity();
        verifyRoot(ca);
        return new TrustedDevice(UUID.randomUUID().toString(), name, address, ca);
    }

    TrustedDevice edit(String name, String address) throws CertificateException {
        ca.checkValidity();
        String nextId = origin.equals(address) ? id : UUID.randomUUID().toString();
        return new TrustedDevice(nextId, name, address, ca);
    }

    static boolean validName(String name) {
        return name != null && name.length() <= MAX_NAME && !name.matches("\\p{Zs}*")
                && name.matches("[^\\p{Cc}\\p{Cf}\\p{Cs}\\p{Zl}\\p{Zp}\\uFFFE\\uFFFF]+");
    }

    boolean validOrigin(String address) {
        if (address == null) return false;
        if (stableOrigin(sha256).equals(address)) return true;
        Matcher ip = IP_ORIGIN.matcher(address);
        if (!ip.matches()) return false;
        int first = Integer.parseInt(ip.group(1));
        int second = Integer.parseInt(ip.group(2));
        if (second > 255 || Integer.parseInt(ip.group(3)) > 255 || Integer.parseInt(ip.group(4)) > 255) return false;
        return first == 10 || (first == 172 && second >= 16 && second <= 31) || (first == 192 && second == 168);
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
        X509Certificate ca = parseDer(decodeBase64(encodedCa));
        // Expired roots must remain visible for removal. Check dates again before each connection.
        verifyRoot(ca);
        return new TrustedDevice(id, name, address, ca);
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
