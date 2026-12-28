package com.fullscreenwebview.viewer;

import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.util.Locale;
import java.util.regex.Pattern;

import okhttp3.HttpUrl;

final class WebAddress {
    private static final String LAN_HOST = "remotedsh-9e3d5b406ffd.local";
    static final String LAN_ORIGIN = "https://" + LAN_HOST + ":3081";
    private static final Pattern SCHEME = Pattern.compile("^[A-Za-z][A-Za-z0-9+.-]*://.*", Pattern.DOTALL);

    private WebAddress() {}

    static String normalize(String input) {
        String url = storedUrl(input);
        return origin(url) == null ? null : url;
    }

    // Only the preferences migration reads the old HTTP form. It is never a network target.
    static String storedUrl(String input) {
        if (input == null) return null;
        String candidate = input.trim();
        if (candidate.startsWith("//")) candidate = "https:" + candidate;
        else if (!SCHEME.matcher(candidate).matches()) candidate = "https://" + candidate;
        URI uri = parse(candidate);
        if (uri == null) return null;
        return origin(uri) + uri.getRawPath()
                + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery())
                + (uri.getRawFragment() == null ? "" : "#" + uri.getRawFragment());
    }

    static String origin(String url) {
        return httpsOrigin(parse(url));
    }

    private static boolean isLanHost(String host) {
        return LAN_HOST.equalsIgnoreCase(host) || "192.168.2.5".equals(host)
                || (!BuildConfig.EXTRA_LAN_IP.isEmpty() && BuildConfig.EXTRA_LAN_IP.equals(host));
    }

    static boolean isLanOrigin(String origin) {
        URI uri = parse(origin);
        return uri != null && isLanHost(uri.getHost()) && httpsOrigin(uri) != null;
    }

    private static String httpsOrigin(URI uri) {
        if (uri == null || !"https".equalsIgnoreCase(uri.getScheme())) return null;
        if (isLanHost(uri.getHost()) && uri.getPort() != 3081) return null;
        return origin(uri);
    }

    static String rootOrigin(String url) {
        return rootOrigin(url, false);
    }

    static boolean allowsNavigation(String openedOrigin, String url, boolean opening) {
        String target = origin(url);
        if (target == null) return false;
        // Never hand off a seed or its login parameter to another host, including via a redirect.
        return target.equals(openedOrigin) || (!opening && url.equals(withoutDshToken(url)));
    }

    static String rootOrigin(String url, boolean stored) {
        URI uri = parse(url);
        if (uri == null || uri.getRawQuery() != null || uri.getRawFragment() != null) return null;
        String path = uri.getRawPath();
        if (!path.isEmpty() && !"/".equals(path)) return null;
        return stored ? origin(uri) : httpsOrigin(uri);
    }

    static String storedOrigin(String url) {
        URI uri = parse(url);
        return uri == null ? null : origin(uri);
    }

    static String migrate(String stored) {
        String from = storedOrigin(stored);
        if (from == null) return null;
        if (!from.startsWith("http://")) return normalize(stored);
        // A former on-device gateway is not the LAN server. Never transplant its path or secrets.
        if (from.equals("http://localhost:3081") || from.equals("http://127.0.0.1:3081")
                || from.equals("http://[::1]:3081")) return null;
        String upgraded = normalize("https:" + stored.substring("http:".length()));
        return withoutDshToken(upgraded);
    }

    private static URI parse(String url) {
        if (url == null) return null;
        try {
            URI uri = new URI(url);
            String host = uri.getHost();
            if (!("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()))
                    || host == null || host.contains("%")
                    || uri.getRawUserInfo() != null || uri.getRawAuthority().endsWith(":")
                    || uri.getPort() == 0 || uri.getPort() > 65535) return null;
            if (host.endsWith(".") && isLanHost(host.substring(0, host.length() - 1))) return null;
            return uri;
        } catch (URISyntaxException e) {
            return null;
        }
    }

    static boolean isDshLoginPage(String url) {
        String path = path(url);
        return "/__login".equals(path) || "/__logout".equals(path);
    }

    static boolean isRootPage(String url) {
        String path = path(url);
        return "".equals(path) || "/".equals(path);
    }

    private static String path(String url) {
        URI uri = parse(url);
        return uri == null ? null : uri.getPath();
    }

    static String withoutDshToken(String url) {
        URI uri = parse(url);
        if (uri == null || uri.getRawQuery() == null) return url;
        StringBuilder query = new StringBuilder();
        boolean kept = false;
        boolean removed = false;
        for (String field : uri.getRawQuery().split("&", -1)) {
            int separator = field.indexOf('=');
            String name = separator < 0 ? field : field.substring(0, separator);
            try {
                if ("token".equals(URLDecoder.decode(name, "UTF-8"))) {
                    removed = true;
                    continue;
                }
            } catch (UnsupportedEncodingException impossible) {
                throw new AssertionError(impossible);
            }
            if (kept) query.append('&');
            query.append(field);
            kept = true;
        }
        if (!removed) return url;
        return origin(uri) + uri.getRawPath() + (query.length() == 0 ? "" : "?" + query)
                + (uri.getRawFragment() == null ? "" : "#" + uri.getRawFragment());
    }

    private static String origin(URI uri) {
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (host.startsWith("[")) {
            // Use the same compressed IPv6 spelling as Chromium, regardless of the pasted spelling.
            HttpUrl parsed = HttpUrl.parse(scheme + "://" + host);
            if (parsed != null) host = parsed.uri().getHost();
        }
        int port = uri.getPort();
        int defaultPort = "https".equals(scheme) ? 443 : 80;
        return scheme + "://" + host + (port < 0 || port == defaultPort ? "" : ":" + port);
    }
}
