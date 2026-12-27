package com.fullscreenwebview.viewer;

import android.app.Activity;
import android.app.Instrumentation;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.webkit.CookieManager;
import android.webkit.SslErrorHandler;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.io.ByteArrayInputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Standalone, read-only WebView capability check. No Activity, session, permission or recording. */
public final class HttpsProbe extends Instrumentation {
    private static final String LOGIN = WebAddress.LAN_ORIGIN + "/__login";
    private final CountDownLatch done = new CountDownLatch(1);
    private WebView view;
    private String failure = "timeout";

    @Override
    public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        start();
    }

    @Override
    public void onStart() {
        if (Build.VERSION.SDK_INT < 28) {
            failure = "API 28+ required for WebView data isolation";
        } else {
            runOnMainSync(() -> {
                try {
                    // Fail closed if another component already initialized the normal WebView profile.
                    WebView.setDataDirectorySuffix("remotedsh_https_probe");
                    CookieManager.getInstance().setAcceptCookie(false);
                    probe();
                } catch (RuntimeException e) {
                    complete("initialization: " + e.getClass().getSimpleName());
                }
            });
            try {
                if (!done.await(20, TimeUnit.SECONDS)) runOnMainSync(() -> complete("timeout"));
            } catch (InterruptedException e) {
                runOnMainSync(() -> complete("interrupted"));
            } finally {
                runOnMainSync(() -> {
                    if (view != null) {
                        view.stopLoading();
                        view.destroy();
                    }
                });
            }
        }
        Bundle results = new Bundle();
        results.putString("stream", failure == null
                ? "PASS HTTPS /__login: TLS verified, isSecureContext, getUserMedia, MediaRecorder"
                : "FAIL HTTPS /__login: " + failure);
        finish(failure == null ? Activity.RESULT_OK : Activity.RESULT_CANCELED, results);
    }

    private void complete(String error) {
        if (done.getCount() == 0) return;
        failure = error;
        done.countDown();
    }

    private void probe() {
        view = new WebView(getTargetContext());
        WebSettings settings = view.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        view.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView web, WebResourceRequest request) {
                if (!request.isForMainFrame()) return true;
                complete("unexpected navigation");
                return true;
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView web, WebResourceRequest request) {
                if (request.isForMainFrame() && LOGIN.equals(request.getUrl().toString())
                        && "GET".equals(request.getMethod())) return null;
                return new WebResourceResponse("text/plain", "UTF-8", new ByteArrayInputStream(new byte[0]));
            }

            @Override
            public void onReceivedSslError(WebView web, SslErrorHandler handler, SslError error) {
                handler.cancel();
                complete("TLS error " + error.getPrimaryError());
            }

            @Override
            public void onReceivedError(WebView web, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame()) complete("WebView error " + error.getErrorCode());
            }

            @Override
            public void onReceivedHttpError(WebView web, WebResourceRequest request, WebResourceResponse response) {
                if (request.isForMainFrame()) complete("HTTP " + response.getStatusCode());
            }

            @Override
            public void onPageFinished(WebView web, String url) {
                if (done.getCount() == 0) return;
                if (!LOGIN.equals(url) || !LOGIN.equals(web.getUrl()) || web.getCertificate() == null) {
                    complete("unexpected document or absent TLS certificate");
                    return;
                }
                web.evaluateJavascript("[location.href === '" + LOGIN + "', window.isSecureContext === true, "
                                + "!!navigator.mediaDevices && typeof navigator.mediaDevices.getUserMedia === 'function', "
                                + "typeof window.MediaRecorder === 'function']",
                        flags -> complete("[true,true,true,true]".equals(flags) ? null : "capabilities: " + flags));
            }
        });
        view.loadUrl(LOGIN);
    }
}
