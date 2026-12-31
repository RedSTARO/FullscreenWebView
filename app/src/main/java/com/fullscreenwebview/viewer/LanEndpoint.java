package com.fullscreenwebview.viewer;

import java.net.IDN;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** User-selected DNS names, private IPv4 addresses and the one local HTTPS endpoint. */
final class LanEndpoint {
    static final String DEFAULT_PORT = "3081";
    static final String LOCAL_IP = "127.0.0.1";
    static final String LOCAL_ORIGIN = "https://" + LOCAL_IP + ":" + DEFAULT_PORT;
    private static final String OCTET = "(0|[1-9][0-9]{0,2})";
    private static final Pattern IPV4 = Pattern.compile("(10|172|192)\\." + OCTET + "\\." + OCTET + "\\." + OCTET);
    private static final Pattern PORT = Pattern.compile("[1-9][0-9]{0,4}");
    private static final Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
    private static final Pattern DISCOVERY = Pattern.compile("remotedsh-[^.]+\\.local");

    private LanEndpoint() { }

    static boolean isLocal(String value) {
        return LOCAL_IP.equals(value) || "localhost".equalsIgnoreCase(value);
    }

    static boolean validIp(String value) {
        return LOCAL_IP.equals(value) || privateIp(value);
    }

    static boolean validHost(String value) {
        return isLocal(value) || privateIp(value) || domain(value) != null;
    }

    // Canonicalize before duplicate detection, TLS, and storage. Never let a numeric
    // address bypass the private-IP policy or a bookmark impersonate a discovery name.
    private static String domain(String input) {
        if (input == null || input.length() > 1024 || input.isEmpty()) return null;
        String ascii;
        try {
            ascii = IDN.toASCII(input, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException invalid) { return null; }
        if (ascii.length() > 253 || !ascii.contains(".") || ascii.endsWith(".invalid")
                || ascii.endsWith(".localhost") || DISCOVERY.matcher(ascii).matches()) return null;
        String[] labels = ascii.split("\\.", -1);
        for (String label : labels) if (!LABEL.matcher(label).matches()) return null;
        if (labels[labels.length - 1].matches("[0-9]+|0x[0-9a-f]*")) return null;
        return ascii;
    }

    private static boolean privateIp(String value) {
        if (value == null) return false;
        Matcher ip = IPV4.matcher(value);
        if (!ip.matches()) return false;
        int first = Integer.parseInt(ip.group(1));
        int second = Integer.parseInt(ip.group(2));
        if (second > 255 || Integer.parseInt(ip.group(3)) > 255 || Integer.parseInt(ip.group(4)) > 255) return false;
        return first == 10 || (first == 172 && second >= 16 && second <= 31) || (first == 192 && second == 168);
    }

    static boolean validPort(String value) {
        return value != null && PORT.matcher(value).matches() && Integer.parseInt(value) <= 65535;
    }

    static String build(boolean secure, String host, String port) {
        String number = port.isEmpty() ? DEFAULT_PORT : port;
        // Never use DNS for localhost or persist alternative spellings.
        if (isLocal(host) && secure && DEFAULT_PORT.equals(number)) return LOCAL_ORIGIN;
        String canonical = privateIp(host) ? host : domain(host);
        if (canonical == null || !validPort(number)) throw new IllegalArgumentException("Invalid host or port");
        return (secure ? "https://" : "http://") + canonical + ":" + number;
    }

    static boolean valid(String address) {
        if (address == null) return false;
        if (LOCAL_ORIGIN.equals(address)) return true;
        int offset = address.startsWith("https://") ? 8 : address.startsWith("http://") ? 7 : -1;
        int colon = address.lastIndexOf(':');
        if (offset < 0 || colon <= offset || !validPort(address.substring(colon + 1))) return false;
        String host = address.substring(offset, colon);
        return privateIp(host) || host.equals(domain(host));
    }
}
