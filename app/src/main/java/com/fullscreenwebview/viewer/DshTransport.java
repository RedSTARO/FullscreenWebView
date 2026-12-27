package com.fullscreenwebview.viewer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import okhttp3.Authenticator;
import okhttp3.Call;
import okhttp3.CookieJar;
import okhttp3.Dispatcher;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;

final class DshTransport {
    static final String CONNECTIONS_PATH = "/__remote-dsh/connections";
    static final int TIMEOUT_MS = 3_000;
    static final int PARALLEL_LIMIT = 64;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern SESSION = Pattern.compile("(?:__Host-)?dsh_remote_web=[A-Za-z0-9_-]{43}");
    private static final Pattern PROOF = Pattern.compile("[0-9a-f]{64}");
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static final OkHttpClient CLIENT = new OkHttpClient.Builder()
            .dispatcher(dispatcher())
            .followRedirects(false)
            .followSslRedirects(false)
            .cookieJar(CookieJar.NO_COOKIES)
            .authenticator(Authenticator.NONE)
            .proxyAuthenticator(Authenticator.NONE)
            .callTimeout(TIMEOUT_MS, TimeUnit.MILLISECONDS)
            .build();

    private DshTransport() {}

    private static Dispatcher dispatcher() {
        Dispatcher dispatcher = new Dispatcher();
        dispatcher.setMaxRequests(PARALLEL_LIMIT);
        dispatcher.setMaxRequestsPerHost(PARALLEL_LIMIT); // Different ports can also be distinct routes.
        return dispatcher;
    }

    static String sessionCookie(String origin, String cookies) {
        if (WebAddress.rootOrigin(origin) == null) return null;
        String legacy = null;
        if (cookies != null) {
            for (String part : cookies.split(";")) {
                String value = part.trim();
                if (!SESSION.matcher(value).matches()) continue;
                if (value.startsWith("__Host-")) return value;
                if (legacy == null) legacy = value;
            }
        }
        // A pre-migration cookie on our LAN host may have been set over HTTP.
        return WebAddress.LAN_ORIGIN.equals(WebAddress.rootOrigin(origin)) ? null : legacy;
    }

    static Call discovery(String origin, String cookie) {
        if (cookie == null || !cookie.equals(sessionCookie(origin, cookie))) {
            throw new IllegalArgumentException("Expected an HTTPS session cookie");
        }
        return CLIENT.newCall(request(origin + CONNECTIONS_PATH)
                .header("Accept", "application/json").header("Cookie", cookie).build());
    }

    static DshConnections readManifest(Response response) throws IOException {
        ResponseBody body = response.body();
        if (response.code() != 200 || body == null || body.contentType() == null
                || !"application".equals(body.contentType().type()) || !"json".equals(body.contentType().subtype())) {
            return null;
        }
        try (InputStream input = body.byteStream()) {
            ByteArrayOutputStream data = new ByteArrayOutputStream();
            byte[] buffer = new byte[2048];
            for (int read; (read = input.read(buffer)) != -1;) {
                if (read > DshConnections.MAX_MANIFEST_BYTES - data.size()) return null;
                data.write(buffer, 0, read);
            }
            return DshConnections.parse(new String(data.toByteArray(), StandardCharsets.UTF_8));
        }
    }

    static Call pageProbe(String page) {
        return CLIENT.newCall(request(WebAddress.withoutDshToken(page)).head().build());
    }

    static Call newProbe(String origin) {
        byte[] random = new byte[16];
        RANDOM.nextBytes(random);
        return CLIENT.newCall(request(origin + "/__remote-dsh/probe").head()
                .header("X-RemoteDSH-Nonce", hex(random)).build());
    }

    static boolean proves(Response response, String nonce, String probeKey) {
        if (response.code() != 204) return false;
        String proof = response.header("X-RemoteDSH-Proof");
        if (proof == null || !PROOF.matcher(proof).matches()) return false;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(probeKey.getBytes(StandardCharsets.US_ASCII), "HmacSHA256"));
            byte[] expected = mac.doFinal(("remotedsh-probe-v1:" + nonce).getBytes(StandardCharsets.US_ASCII));
            return MessageDigest.isEqual(hex(expected).getBytes(StandardCharsets.US_ASCII),
                    proof.getBytes(StandardCharsets.US_ASCII));
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static Request.Builder request(String url) {
        if (WebAddress.origin(url) == null) throw new IllegalArgumentException("Expected an HTTPS URL");
        return new Request.Builder().url(url).header("Cache-Control", "no-cache, no-store");
    }

    private static String hex(byte[] bytes) {
        char[] chars = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            chars[2 * i] = HEX[(bytes[i] & 0xff) >>> 4];
            chars[2 * i + 1] = HEX[bytes[i] & 0x0f];
        }
        return new String(chars);
    }
}
