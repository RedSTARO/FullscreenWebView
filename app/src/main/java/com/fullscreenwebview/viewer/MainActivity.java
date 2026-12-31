package com.fullscreenwebview.viewer;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Bitmap;
import android.net.ConnectivityManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebStorage;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Toast;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.net.ssl.SSLException;

public final class MainActivity extends Activity {
    // Retain the action so existing launcher shortcuts still navigate to the host list.
    static final String CHANGE_URL = "com.fullscreenwebview.viewer.CHANGE_URL";
    private static final long INITIAL_PAGE_TIMEOUT_MS = 12_000;
    private final Map<String, DeviceTransport.Session> sessions = new HashMap<>();
    private final ExecutorService selector = Executors.newSingleThreadExecutor();
    private Future<?> selection;
    private int selectionId;
    private TrustedDevice selected;
    private final LanRetry lanRetry = new LanRetry();
    private final Runnable reconnect = this::retryFailedLan;
    private LanNetworkMonitor networkMonitor;
    private LanNetwork network = LanNetwork.SYSTEM;
    private Runnable pageDeadline;
    private FrameLayout root;
    private View home;
    private WebView webView;
    private LoadingTerminal loadingTerminal;
    private long loadId;
    private WebFileChooser fileChooser;
    private WebMicrophone microphone;
    private boolean started, committed, failed, opening;
    private BlobDownloads blobDownloads;
    private DevicePanel devicePanel;
    private DevicePage devicePage;
    private HostPasswords passwords;
    private HostLogin login;
    private boolean manualLogin, clearLoginHistory;
    private View video;
    private WebChromeClient.CustomViewCallback videoCallback;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        fileChooser = new WebFileChooser(this);
        microphone = new WebMicrophone(this);
        passwords = new HostPasswords(this);
        devicePanel = new DevicePanel(this, getSharedPreferences("settings", MODE_PRIVATE), passwords,
                this::openDevice, this::updatePassword);
        devicePanel.onForget(this::forgetDevice);
        devicePanel.onClearSessions(this::clearSessions);
        root = new FrameLayout(this);
        loadingTerminal = new LoadingTerminal(this, root, this::retry, this::showHome);
        setContentView(root);
        networkMonitor = new LanNetworkMonitor(getSystemService(ConnectivityManager.class), this::networkChanged);
        if (Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                    () -> { if (!handleBack()) finish(); });
        }
        showHome();
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (CHANGE_URL.equals(intent.getAction())) showHome();
    }

    private void showHome() {
        if (home != null) return;
        cancelLanRetry();
        cancelSelection();
        selected = null;
        destroyWebView();
        loadingTerminal.hide();
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(getColor(R.color.home_background));
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.setVerticalScrollBarEnabled(false);
        if (Build.VERSION.SDK_INT >= 30) {
            scroll.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets safe = insets.getInsets(WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                view.setPadding(safe.left, safe.top, safe.right, safe.bottom);
                return insets;
            });
        }
        FrameLayout center = new FrameLayout(this);
        scroll.addView(center, new ScrollView.LayoutParams(-1, -2));
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        FrameLayout.LayoutParams layout = new FrameLayout.LayoutParams(-1, -2, Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        center.addView(content, layout);
        float density = getResources().getDisplayMetrics().density;
        center.addOnLayoutChangeListener((v, l, t, r, b, pl, pt, pr, pb) -> {
            int width = Math.min(r - l, Math.round(640 * density));
            int side = Math.round((width / density >= 480 ? 32 : 20) * density);
            if (layout.width != width) {
                layout.width = width;
                content.setLayoutParams(layout);
                content.setPadding(side, Math.round(16 * density), side, Math.round(28 * density));
            }
            int minHeight = scroll.getHeight() - scroll.getPaddingTop() - scroll.getPaddingBottom();
            if (content.getMinimumHeight() != minHeight) content.setMinimumHeight(Math.max(0, minHeight));
        });
        home = scroll;
        devicePanel.attach(content);
        root.addView(scroll, new FrameLayout.LayoutParams(-1, -1));
        updateFullscreen();
        scroll.requestApplyInsets();
    }

    private void clearSessions(TrustedDevice device) {
        for (String route : device.routes(null)) {
            DeviceTransport.Session session = sessions.remove(device.pageId(route));
            if (session != null) session.clear();
        }
    }

    private void forgetDevice(TrustedDevice device) {
        clearSessions(device);
        WebStorage storage = WebStorage.getInstance();
        storage.deleteOrigin(DevicePage.origin(device.id)); // Pre-1.6.1 storage.
        for (String route : device.routes(null)) storage.deleteOrigin(DevicePage.origin(device.pageId(route)));
    }

    private void updatePassword(TrustedDevice device) {
        clearSessions(device);
        cancelLanRetry();
        manualLogin = true;
        connect(device);
    }

    private void retry() {
        cancelLanRetry();
        if (selected != null) connect(selected);
    }

    private void cancelLanRetry() {
        root.removeCallbacks(reconnect);
        lanRetry.reset();
    }

    private void lanFailed() {
        root.removeCallbacks(reconnect);
        int delay = lanRetry.fail();
        if (delay > 0 && started && home == null) {
            loadingTerminal.showError(getString(R.string.lan_retry, delay));
            root.postDelayed(reconnect, delay * 1000L);
        } else loadingTerminal.showError(getText(R.string.device_connect_error));
    }

    private void retryFailedLan() {
        if (!started || home != null || selected == null || isFinishing() || isDestroyed()
                || !lanRetry.takePending()) return;
        connect(selected);
    }

    private void networkChanged(LanNetwork next) {
        if (isFinishing() || isDestroyed()) return;
        if (devicePage != null && !failed && LanEndpoint.LOCAL_ORIGIN.equals(devicePage.route)) {
            network = next; // For the next selection, not the current local page.
            webView.setNetworkAvailable(true);
            return;
        }
        if (network == next) return;
        network = next;
        if (selected == null || home != null) return;
        if (started && (selection != null || lanRetry.waiting())) {
            retry(); // Only the initial, credential-free address selection is restarted.
            return;
        }
        if (devicePage != null && !failed) {
            // The document, including any draft, stays put. DSH will reopen its own mux.
            devicePage.changeNetwork(next);
            if (next != LanNetwork.SYSTEM) webView.setNetworkAvailable(true);
        }
    }

    private void openDevice(TrustedDevice device) {
        cancelLanRetry();
        manualLogin = false;
        connect(device);
    }

    private void cancelSelection() {
        selectionId++;
        if (selection != null) selection.cancel(true);
        selection = null;
    }

    private void connect(TrustedDevice device) {
        if (isFinishing() || isDestroyed()) return;
        if (home != null) {
            devicePanel.close();
            root.removeView(home);
            home = null;
        }
        cancelSelection();
        destroyWebView();
        selected = device;
        failed = false;
        opening = true;
        loadingTerminal.show(device.name);
        updateFullscreen();
        int request = selectionId;
        String preferred = devicePanel.lastRoute(device);
        LanNetwork path = network;
        selection = selector.submit(() -> {
            try {
                String route = DeviceRoutes.select(device, preferred, path);
                runOnUiThread(() -> {
                    if (request != selectionId || isFinishing() || isDestroyed()) return;
                    selection = null;
                    if (route == null || (path != network && !LanEndpoint.LOCAL_ORIGIN.equals(route))) {
                        pageLoadFailed(getText(R.string.device_connect_error), true);
                    } else openRoute(device, route);
                });
            } catch (InterruptedException cancelled) {
                Thread.currentThread().interrupt();
            } catch (GeneralSecurityException | SSLException | RuntimeException error) {
                runOnUiThread(() -> {
                    if (request != selectionId || isFinishing() || isDestroyed()) return;
                    selection = null;
                    pageLoadFailed(getText(error instanceof RuntimeException
                            ? R.string.device_connect_error : R.string.device_tls_error), false);
                });
            }
        });
    }

    private void openRoute(TrustedDevice device, String route) {
        webView = new WebView(this);
        WebView currentView = webView;
        if (network != LanNetwork.SYSTEM || LanEndpoint.LOCAL_ORIGIN.equals(route)) currentView.setNetworkAvailable(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(currentView, false);
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setUseWideViewPort(true);
        settings.setLoadWithOverviewMode(true);
        try {
            DeviceTransport.Session session = sessions.computeIfAbsent(device.pageId(route),
                    ignored -> new DeviceTransport.Session(route, device.ca));
            devicePage = new DevicePage(currentView, device, route, session, network);
        } catch (IOException | GeneralSecurityException | RuntimeException failure) {
            int message = failure instanceof GeneralSecurityException || failure instanceof IllegalArgumentException
                    ? R.string.device_tls_error : R.string.device_webview_old;
            showHome();
            Toast.makeText(this, message, Toast.LENGTH_LONG).show();
            return;
        }
        // IO callbacks keep the routing decision of their own WebView, even after a switch.
        DevicePage page = devicePage;
        clearLoginHistory = false;
        login = new HostLogin(this, page, passwords, selector, () -> {
            if (page != devicePage) return;
            manualLogin = false;
            if (WebAddress.isDshLoginPage(currentView.getUrl())) {
                clearLoginHistory = true;
                opening = true;
                armPageDeadline(currentView);
                beginLoad();
                currentView.loadUrl(page.origin + "/");
            }
            // A live page's mux and EventSource reconnect independently. Keep its unsent draft.
        }, this::showHome);
        page.onSessionExpired(() -> runOnUiThread(() -> {
            if (devicePage == page && activePage() != null && !page.signedIn() && !page.loggedOut()) {
                login.request(false);
            }
        }));
        blobDownloads = BlobDownloads.install(webView, page.origin);
        webView.setWebViewClient(new WebViewClient() {
            @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                return page.intercept(request);
            }

            @Override public void onPageStarted(WebView view, String url, Bitmap favicon) {
                if (view != webView || failed) return;
                beginLoad();
                fileChooser.cancel();
                if (blobDownloads != null) blobDownloads.cancel();
            }

            @Override public void onPageCommitVisible(WebView view, String url) {
                if (view != webView || failed) return;
                committed = page.canNavigate(url) && page.canNavigate(view.getUrl());
            }

            @Override public void onPageFinished(WebView view, String url) {
                if (view != webView || failed || !loadingTerminal.isLoading() || !url.equals(view.getUrl())) return;
                if (page.needsLogin(url)) {
                    cancelPageDeadline();
                    cancelLanRetry();
                    opening = false;
                    devicePanel.connected(device, route, false);
                    login.request(manualLogin);
                    return;
                }
                if (clearLoginHistory && !WebAddress.isDshLoginPage(url)) {
                    view.clearHistory();
                    clearLoginHistory = false;
                }
                loadingTerminal.updateProgress(100);
                view.postVisualStateCallback(loadId, new WebView.VisualStateCallback() {
                    @Override public void onComplete(long requestId) {
                        if (view == webView && requestId == loadId && !failed && loadingTerminal.isLoading()) {
                            if (page.canNavigate(url)) devicePanel.connected(device, route, !WebAddress.isDshLoginPage(url));
                            hideLoading();
                        }
                    }
                });
            }

            @Override public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (view != webView || failed || !request.isForMainFrame() || !loadingTerminal.isLoading()) return;
                pageLoadFailed(error.getDescription(), false);
            }

            @Override public void onReceivedHttpError(WebView view, WebResourceRequest request, WebResourceResponse response) {
                if (view != webView || failed || !request.isForMainFrame()) return;
                int code = response.getStatusCode();
                pageLoadFailed(code == DevicePage.TLS_FAILURE ? getText(R.string.device_tls_error)
                        : code == DevicePage.NETWORK_FAILURE ? getText(R.string.device_connect_error)
                        : getString(R.string.terminal_http_error, code), code == DevicePage.NETWORK_FAILURE);
            }

            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                if (view != webView || failed) return true;
                if (DevicePage.localPreview(page.origin, request.getUrl().toString(), request.isForMainFrame())) return false;
                if (!page.canNavigate(request.getUrl().toString())) {
                    if (request.isForMainFrame() && loadingTerminal.isLoading()) {
                        pageLoadFailed(getText(R.string.terminal_unverified_redirect), false);
                    }
                    return true;
                }
                if (request.isForMainFrame()) microphone.discard();
                return false;
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override public void onProgressChanged(WebView view, int progress) {
                if (view == webView && loadingTerminal.isLoading()) loadingTerminal.updateProgress(progress);
            }

            @Override public void onPermissionRequest(PermissionRequest request) {
                microphone.request(request, currentView == webView && hasWindowFocus() ? activePage() : null,
                        page.origin);
            }

            @Override public void onPermissionRequestCanceled(PermissionRequest request) {
                microphone.canceled(request);
            }

            @Override public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                return view == webView && activePage() != null && fileChooser.show(callback, params);
            }

            @Override public void onShowCustomView(View view, CustomViewCallback callback) {
                if (currentView != webView || video != null || home != null) {
                    callback.onCustomViewHidden();
                    return;
                }
                video = view;
                microphone.discard();
                videoCallback = callback;
                webView.setVisibility(View.INVISIBLE);
                root.addView(view, new FrameLayout.LayoutParams(-1, -1));
                updateFullscreen();
            }

            @Override public void onHideCustomView() {
                if (currentView == webView) hideVideo();
            }
        });
        webView.setDownloadListener((url, userAgent, disposition, mimeType, length) -> {
            if (webView != currentView) return;
            if (loadingTerminal.isLoading()) {
                if (currentView.getUrl() != null) hideLoading();
                else loadingTerminal.showError(getText(R.string.terminal_download));
            }
            page.download(url, disposition, mimeType);
        });
        root.addView(webView, 0, new FrameLayout.LayoutParams(-1, -1));
        armPageDeadline(currentView);
        beginLoad();
        webView.loadUrl(page.startUrl());
        updateFullscreen();
    }

    private void armPageDeadline(WebView currentView) {
        cancelPageDeadline();
        pageDeadline = () -> {
            if (currentView == webView && loadingTerminal.isLoading() && !isFinishing()) {
                pageLoadFailed(getText(R.string.terminal_page_timeout), true);
            }
        };
        root.postDelayed(pageDeadline, INITIAL_PAGE_TIMEOUT_MS);
    }

    private void cancelPageDeadline() {
        if (pageDeadline == null) return;
        root.removeCallbacks(pageDeadline);
        pageDeadline = null;
    }

    private void pageLoadFailed(CharSequence description, boolean networkFailure) {
        if (failed) return;
        failed = true;
        committed = false;
        microphone.discard();
        cancelPageDeadline();
        if (networkFailure && opening && selected != null) lanFailed();
        else loadingTerminal.showError(description);
    }

    private void beginLoad() {
        microphone.discard();
        loadId++;
        loadingTerminal.show(devicePage.device.name);
        webView.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
    }

    private void hideLoading() {
        cancelPageDeadline();
        cancelLanRetry();
        opening = false;
        loadingTerminal.hide();
        webView.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
        if (video == null) webView.requestFocus();
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (devicePanel.onResult(requestCode, resultCode, data)) return;
        if (!fileChooser.handleResult(requestCode, resultCode, data)) super.onActivityResult(requestCode, resultCode, data);
    }

    @Override public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        if (!microphone.result(requestCode, permissions, grantResults, activePage(), devicePage == null ? null : devicePage.origin)) {
            super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        }
    }

    private String activePage() {
        return started && committed && !isFinishing() && !isDestroyed() && home == null && video == null
                && !failed && !loadingTerminal.isVisible() && webView != null && webView.isShown()
                ? webView.getUrl() : null;
    }

    @Override protected void onStart() {
        super.onStart();
        started = true;
        if (webView != null && (network != LanNetwork.SYSTEM
                || (devicePage != null && LanEndpoint.LOCAL_ORIGIN.equals(devicePage.route)))) {
            webView.setNetworkAvailable(true);
        }
        if (login != null && devicePage != null && activePage() != null && !devicePage.signedIn()) {
            login.request(false);
        }
        if (home == null && lanRetry.waiting()) retry();
    }

    @Override protected void onStop() {
        started = false;
        root.removeCallbacks(reconnect);
        microphone.discard();
        super.onStop();
    }

    private void hideVideo() {
        if (video == null) return;
        root.removeView(video);
        video = null;
        WebChromeClient.CustomViewCallback callback = videoCallback;
        videoCallback = null;
        if (webView != null) webView.setVisibility(View.VISIBLE);
        callback.onCustomViewHidden();
        updateFullscreen();
    }

    private void updateFullscreen() {
        boolean full = home == null;
        if (Build.VERSION.SDK_INT >= 28) {
            WindowManager.LayoutParams params = getWindow().getAttributes();
            int mode = full && Build.VERSION.SDK_INT >= 30
                    ? WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
                    : WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_DEFAULT;
            if (params.layoutInDisplayCutoutMode != mode) {
                params.layoutInDisplayCutoutMode = mode;
                getWindow().setAttributes(params);
            }
        }
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
            WindowInsetsController bars = getWindow().getInsetsController();
            if (bars != null) {
                if (full) {
                    bars.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
                    bars.hide(WindowInsets.Type.systemBars());
                } else bars.show(WindowInsets.Type.systemBars());
            }
        } else {
            int flags = getWindow().getDecorView().getSystemUiVisibility();
            int immersive = View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                    | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                    | View.SYSTEM_UI_FLAG_FULLSCREEN | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION;
            getWindow().getDecorView().setSystemUiVisibility(full ? flags | immersive : flags & ~immersive);
        }
    }

    @Override public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus && root != null) updateFullscreen();
    }

    @android.annotation.SuppressLint("GestureBackNavigation")
    @Override public void onBackPressed() {
        if (!handleBack()) super.onBackPressed();
    }

    private boolean handleBack() {
        if (video != null) hideVideo();
        else if (home != null) return false;
        else if (!failed && !loadingTerminal.isLoading() && webView != null && webView.canGoBack()) {
            microphone.discard();
            webView.goBack();
        } else showHome();
        return true;
    }

    private void destroyWebView() {
        cancelPageDeadline();
        if (login != null) { login.close(); login = null; }
        if (webView == null) return;
        hideVideo();
        WebView obsolete = webView;
        webView = null;
        fileChooser.cancel();
        microphone.discard();
        committed = false;
        if (devicePage != null) {
            devicePage.close();
            devicePage = null;
        }
        if (blobDownloads != null) {
            blobDownloads.close();
            blobDownloads = null;
        }
        obsolete.stopLoading();
        if (obsolete.getParent() instanceof ViewGroup) ((ViewGroup) obsolete.getParent()).removeView(obsolete);
        obsolete.destroy();
    }

    @Override protected void onDestroy() {
        if (networkMonitor != null) networkMonitor.close();
        cancelSelection();
        selector.shutdownNow();
        destroyWebView();
        devicePanel.close();
        for (DeviceTransport.Session session : sessions.values()) session.clear();
        sessions.clear();
        super.onDestroy();
    }
}
