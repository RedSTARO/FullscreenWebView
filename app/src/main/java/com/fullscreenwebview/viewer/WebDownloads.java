package com.fullscreenwebview.viewer;

import android.app.DownloadManager;
import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.webkit.CookieManager;
import android.webkit.WebView;
import android.widget.Toast;

import androidx.webkit.URLUtilCompat;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

final class WebDownloads {
    private static final ThreadPoolExecutor AUTHENTICATED_DOWNLOADS = new ThreadPoolExecutor(
            0, 1, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(4));
    private static final int TIMEOUT_MS = 30_000;

    private WebDownloads() {}

    static void start(WebView view, String url, String userAgent, String disposition, String mimeType) {
        Uri uri = url == null ? Uri.EMPTY : Uri.parse(url).normalizeScheme();
        String downloadOrigin = origin(uri);
        Context context = view.getContext().getApplicationContext();
        if (downloadOrigin == null) {
            toast(context, R.string.download_unsupported);
            return;
        }

        try {
            String page = view.getUrl();
            String cookies = page != null && downloadOrigin.equals(origin(Uri.parse(page)))
                    ? CookieManager.getInstance().getCookie(uri.toString()) : null;
            if (TextUtils.isEmpty(cookies) && !WebAddress.LAN_ORIGIN.equals(downloadOrigin)) {
                enqueue(context, uri, userAgent, disposition, mimeType);
            } else {
                // DownloadManager can replay caller-supplied Cookie headers at a redirected URL.
                // It also runs outside the app's LAN-only CA configuration.
                AUTHENTICATED_DOWNLOADS.execute(() ->
                        saveInApp(context, uri, cookies, userAgent, disposition, mimeType));
                toast(context, R.string.download_in_progress);
            }
        } catch (RejectedExecutionException e) {
            toast(context, R.string.download_busy);
        } catch (IllegalArgumentException | IllegalStateException | SecurityException e) {
            toast(context, R.string.download_failed);
        }
    }

    private static void enqueue(Context context, Uri uri, String userAgent, String disposition, String mimeType) {
        DownloadManager manager = context.getSystemService(DownloadManager.class);
        if (manager == null) {
            toast(context, R.string.download_failed);
            return;
        }
        String name = filename(uri, disposition, mimeType);
        DownloadManager.Request request = new DownloadManager.Request(uri)
                .setTitle(name)
                .setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
        if (!TextUtils.isEmpty(mimeType)) request.setMimeType(DownloadFile.mediaType(name, mimeType));
        if (!TextUtils.isEmpty(userAgent)) request.addRequestHeader("User-Agent", userAgent);
        if (Build.VERSION.SDK_INT >= 29) {
            request.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, name);
        } else {
            request.setDestinationInExternalFilesDir(context, Environment.DIRECTORY_DOWNLOADS, name);
        }
        toast(context, manager.enqueue(request) > 0 ? R.string.download_started : R.string.download_failed);
    }

    private static void saveInApp(Context context, Uri uri, String cookies, String userAgent,
                                  String disposition, String mimeType) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URI(uri.toString()).toURL().openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(TIMEOUT_MS);
            connection.setReadTimeout(TIMEOUT_MS);
            if (!TextUtils.isEmpty(cookies)) connection.setRequestProperty("Cookie", cookies);
            if (!TextUtils.isEmpty(userAgent)) connection.setRequestProperty("User-Agent", userAgent);
            int status = connection.getResponseCode();
            if (status == HttpURLConnection.HTTP_UNAUTHORIZED || status == HttpURLConnection.HTTP_FORBIDDEN) {
                report(context, R.string.download_sign_in);
                return;
            }
            if (status != HttpURLConnection.HTTP_OK) throw new IOException("Download did not return a file");
            String header = connection.getHeaderField("Content-Disposition");
            String type = connection.getContentType();
            if (TextUtils.isEmpty(type)) type = mimeType;
            String name = filename(uri, TextUtils.isEmpty(header) ? disposition : header, type);
            int expected = connection.getContentLength(); // Larger or chunked responses have unknown length.
            try (InputStream input = connection.getInputStream(); DownloadFile file = DownloadFile.open(context, name, type)) {
                long received = 0;
                byte[] buffer = new byte[64 * 1024];
                int read;
                while ((read = input.read(buffer)) != -1) {
                    file.stream().write(buffer, 0, read);
                    received += read;
                }
                if (expected >= 0 && received != expected) throw new IOException("Incomplete download");
                file.finish();
            }
            report(context, R.string.download_saved);
        } catch (IOException | URISyntaxException | RuntimeException e) {
            report(context, R.string.download_failed);
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private static void report(Context context, int message) {
        new Handler(Looper.getMainLooper()).post(() -> toast(context, message));
    }

    private static void toast(Context context, int message) {
        Toast.makeText(context, message, Toast.LENGTH_SHORT).show();
    }

    private static String filename(Uri uri, String disposition, String mimeType) {
        return DownloadFile.safeName(URLUtilCompat.guessFileName(uri.toString(), disposition, mimeType));
    }

    /** Share the same HTTPS-only origin policy as the main page. */
    static String origin(Uri uri) {
        return uri == null ? null : WebAddress.origin(uri.toString());
    }
}
