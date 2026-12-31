package com.fullscreenwebview.viewer;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import okio.ByteString;

/** This store contains ciphertext only. The key is non-exportable and never enters preferences. */
final class HostPasswords {
    private static final String ALIAS = "remotedsh.host-passwords.v1";
    private static final String TRANSFORM = "AES/GCM/NoPadding";
    private final SharedPreferences prefs;

    HostPasswords(Context context) {
        this(context.getSharedPreferences("encrypted_logins_v1", Context.MODE_PRIVATE));
    }

    HostPasswords(SharedPreferences prefs) { this.prefs = prefs; }

    // Keystore operations run on the connection worker, not the UI thread.
    private static synchronized SecretKey key(boolean create) throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        SecretKey existing = (SecretKey) store.getKey(ALIAS, null);
        if (existing != null) return existing;
        if (!create) throw new GeneralSecurityException("Device key unavailable");
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).build());
        return generator.generateKey();
    }

    // A host can roam across IPs. A different certificate or service port is a different login.
    static String slot(TrustedDevice device, String route) {
        if (!device.routes(null).contains(route) || !route.startsWith("https://")) {
            throw new IllegalArgumentException("Untrusted password target");
        }
        return device.sha256 + ":" + URI.create(route).getPort();
    }

    private static byte[] binding(String slot) {
        return (ALIAS + ":" + slot).getBytes(StandardCharsets.US_ASCII);
    }

    static String encrypt(SecretKey key, String slot, byte[] password) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORM);
        cipher.init(Cipher.ENCRYPT_MODE, key);
        cipher.updateAAD(binding(slot));
        byte[] sealed = cipher.doFinal(password);
        return ByteString.of(cipher.getIV()).base64() + ":" + ByteString.of(sealed).base64();
    }

    static byte[] decrypt(SecretKey key, String slot, String record) throws GeneralSecurityException {
        if (record.length() > 8192) throw new GeneralSecurityException("Invalid record");
        String[] fields = record.split(":", -1);
        if (fields.length != 2) throw new GeneralSecurityException("Invalid record");
        ByteString iv = ByteString.decodeBase64(fields[0]), sealed = ByteString.decodeBase64(fields[1]);
        if (iv == null || iv.size() != 12 || sealed == null || sealed.size() <= 16) {
            throw new GeneralSecurityException("Invalid envelope");
        }
        Cipher cipher = Cipher.getInstance(TRANSFORM);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv.toByteArray()));
        cipher.updateAAD(binding(slot));
        return cipher.doFinal(sealed.toByteArray());
    }

    boolean has(TrustedDevice device) {
        for (String name : prefs.getAll().keySet()) if (name.startsWith(device.sha256 + ":")) return true;
        return false;
    }

    boolean has(TrustedDevice device, String route) { return prefs.contains(slot(device, route)); }

    boolean paused(TrustedDevice device, String route) {
        return prefs.contains(slot(device, route) + ":paused");
    }

    void pause(TrustedDevice device, String route) {
        if (has(device, route)) prefs.edit().putBoolean(slot(device, route) + ":paused", true).apply();
    }

    byte[] read(TrustedDevice device, String route) throws GeneralSecurityException, IOException {
        String name = slot(device, route);
        String record = prefs.getString(name, null);
        if (record == null || paused(device, route)) return null;
        return decrypt(key(false), name, record);
    }

    // Seal in the background, but only commit on the UI thread after rechecking the page owner.
    String seal(TrustedDevice device, String route, byte[] password) throws GeneralSecurityException, IOException {
        return encrypt(key(true), slot(device, route), password);
    }

    void remember(TrustedDevice device, String route, String record) {
        String name = slot(device, route);
        prefs.edit().putString(name, record).remove(name + ":paused").apply();
    }

    void forget(TrustedDevice device, String route) {
        String name = slot(device, route);
        prefs.edit().remove(name).remove(name + ":paused").apply();
    }

    void forget(TrustedDevice device) {
        SharedPreferences.Editor editor = prefs.edit();
        for (String name : prefs.getAll().keySet()) if (name.startsWith(device.sha256 + ":")) editor.remove(name);
        editor.apply();
    }
}
