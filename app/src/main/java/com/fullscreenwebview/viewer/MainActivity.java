package com.fullscreenwebview.viewer;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import com.fullscreenwebview.viewer.SavedAddresses.Target;
import android.view.inputmethod.InputMethodManager;
import android.webkit.CookieManager;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.PermissionRequest;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import okhttp3.Call;
import okhttp3.Callback;
import okhttp3.Response;

public final class MainActivity extends Activity {
    static final String CHANGE_URL = "com.fullscreenwebview.viewer.CHANGE_URL";
    private static final String URL_KEY = "url";
    private static final String CONNECTIONS_KEY = "dsh_connections_v1";
    private static final String LAN_MIGRATED = "stable_lan_v1";
    private static final long INITIAL_PAGE_TIMEOUT_MS = 12_000;

    private final ExecutorService routeSelection = Executors.newSingleThreadExecutor();
    private final Set<String> failedOrigins = new HashSet<>();
    private SharedPreferences preferences;
    private SavedAddresses addresses;
    private android.app.AlertDialog chooser;
    private String seedUrl;
    private DshConnections connections;
    private Future<?> selection;
    private Call discovery;
    private Runnable pageDeadline;
    private final LanRetry lanRetry = new LanRetry();
    private final Runnable reconnect = this::retryFailedLan;
    private ConnectivityManager.NetworkCallback networkCallback;
    private Network lastWifi;
    private boolean openingStableRoot;
    private long selectionId;
    private String openedOrigin;
    private boolean allowPairing;
    private boolean autoOpening;
    private boolean startupNavigationPaused;
    private boolean initialSignInRedirectTried;
    private FrameLayout root;
    private View setup;
    private WebView webView;
    private LoadingTerminal loadingTerminal;
    private String loadingUrl;
    private long loadId;
    private WebFileChooser fileChooser;
    private WebMicrophone microphone;
    private boolean started;
    private boolean committed;
    private BlobDownloads blobDownloads;
    private DevicePanel devicePanel;
    private DevicePage devicePage;
    private final Map<String, DeviceTransport.Session> sessions = new HashMap<>();
    private View video;
    private WebChromeClient.CustomViewCallback videoCallback;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        preferences = getSharedPreferences("settings", MODE_PRIVATE);
        String urls = preferences.getString("addresses", preferences.getString(URL_KEY, ""));
        addresses = SavedAddresses.restore(urls, origin -> preferences.getString(
                preferences.contains("addresses") ? "pair:" + origin : CONNECTIONS_KEY, null),
                !preferences.getBoolean(LAN_MIGRATED, false));
        seedUrl = addresses.entries.keySet().iterator().next();
        connections = addresses.entries.get(seedUrl);
        // The built-in fallback is only a suggestion on a fresh install, never an opt-in.
        if (!urls.isEmpty()) persistAddresses();
        fileChooser = new WebFileChooser(this);
        microphone = new WebMicrophone(this);
        devicePanel = new DevicePanel(this, preferences, this::openDevice);
        devicePanel.onForget(this::forgetDevice);
        root = new FrameLayout(this);
        loadingTerminal = new LoadingTerminal(this, root, this::retry, this::showSetup);
        setContentView(root);
        if (Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                    () -> { if (!handleBack()) finish(); });
        }
        if (consumeSetupIntent(getIntent()) || urls.isEmpty() || devicePanel.hasDevices()
                || preferences.getBoolean("choose_device", false)
                || (state != null && state.getBoolean("showSetup"))) showSetup();
        else startSavedConnection();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (consumeSetupIntent(intent) || seedUrl == null) showSetup();
        else if (setup != null && !devicePanel.hasDevices() && webView != null) leaveSetup();
    }

    private static boolean consumeSetupIntent(Intent intent) {
        if (!CHANGE_URL.equals(intent.getAction())) return false;
        intent.setAction(Intent.ACTION_MAIN);
        return true;
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putBoolean("showSetup", setup != null);
    }

    private void showSetup() {
        if (setup != null) return;
        cancelLanRetry();
        microphone.discard();
        cancelSelection();
        cancelDiscovery();
        // Never manage, switch or revoke an imported identity underneath an active page.
        if (devicePage != null) destroyWebView();
        if (webView == null) loadingTerminal.hide();
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(Color.WHITE);
        FrameLayout center = new FrameLayout(this);
        int base = dp(24);
        center.setPadding(base, base, base, base);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets safe = insets.getInsets(WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                center.setPadding(base + safe.left, base + safe.top, base + safe.right, base + safe.bottom);
            }
            return insets;
        });
        scroll.addView(center, new ScrollView.LayoutParams(-1, -2));

        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setFocusableInTouchMode(true);
        FrameLayout.LayoutParams layout = new FrameLayout.LayoutParams(-1, -2, Gravity.CENTER);
        center.addView(form, layout);
        devicePanel.attach(form);

        TextView title = new TextView(this);
        title.setText(R.string.setup_title);
        title.setTextSize(20);
        title.setTextColor(0xff152332);
        addSpacing(form, title, 28);

        TextView message = new TextView(this);
        String direct = "https://192.168.2.5:3081";
        if (!BuildConfig.EXTRA_LAN_IP.isEmpty()) direct += "\nhttps://" + BuildConfig.EXTRA_LAN_IP + ":3081";
        message.setText(getString(R.string.setup_message, WebAddress.LAN_ORIGIN, direct));
        message.setTextIsSelectable(true);
        message.setTextSize(16);
        message.setTextColor(0xff4a5660);
        addSpacing(form, message, 10);

        EditText address = new EditText(this);
        address.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        address.setMinLines(3);
        address.setGravity(Gravity.TOP | Gravity.START);
        address.setHint(WebAddress.LAN_ORIGIN);
        address.setContentDescription(getText(R.string.device_address_label));
        address.setText(android.text.TextUtils.join("\n", addresses.entries.keySet()));
        address.setSelection(address.length());
        addSpacing(form, address, 16);

        Button save = new Button(this);
        save.setText(R.string.save_and_open);
        addSpacing(form, save, 12);
        save.setOnClickListener(view -> {
            SavedAddresses edited = SavedAddresses.parse(address.getText().toString(), addresses);
            if (edited == null) {
                address.setError(getString(R.string.url_error));
                address.requestFocus();
                return;
            }
            addresses = edited;
            seedUrl = addresses.entries.keySet().iterator().next();
            connections = addresses.entries.get(seedUrl);
            persistAddresses();
            preferences.edit().remove("choose_device").apply();
            startSavedConnection();
        });
        Set<String> origins = new java.util.LinkedHashSet<>();
        for (DshConnections pair : addresses.entries.values()) {
            if (pair != null) origins.addAll(pair.origins);
        }
        if (!origins.isEmpty()) {
            TextView routes = new TextView(this);
            routes.setText(getString(R.string.setup_routes, origins.size(),
                    android.text.TextUtils.join("\n", origins)));
            routes.setTextColor(0xff4a5660);
            Button raceAgain = new Button(this);
            raceAgain.setText(R.string.race_again);
            raceAgain.setOnClickListener(view -> startSavedConnection());
            addSpacing(form, raceAgain, 4);
            Button manual = new Button(this);
            manual.setText(R.string.manual_pair);
            manual.setOnClickListener(view -> {
                String[] seeds = addresses.entries.keySet().toArray(new String[0]);
                if (seeds.length == 1) {
                    openManual(seeds[0]);
                    return;
                }
                String[] labels = new String[seeds.length];
                for (int i = 0; i < labels.length; i++) labels[i] = WebAddress.withoutDshToken(seeds[i]);
                chooser = new android.app.AlertDialog.Builder(this)
                        .setTitle(R.string.manual_pair)
                        .setItems(labels, (dialog, which) -> openManual(seeds[which])).show();
            });
            addSpacing(form, manual, 4);
            addSpacing(form, routes, 16);
            Button exit = new Button(this);
            exit.setText(R.string.exit_app);
            exit.setOnClickListener(view -> finish());
            addSpacing(form, exit, 12);
        }
        setup = scroll;
        hideVideo();
        root.addView(scroll, new FrameLayout.LayoutParams(-1, -1));
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
                | WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
        updateFullscreen();
        scroll.requestApplyInsets();
        form.requestFocus();
    }

    private void addSpacing(LinearLayout form, View field, int topDp) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(topDp);
        form.addView(field, params);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void openManual(String seed) {
        seedUrl = seed;
        connections = addresses.entries.get(seed);
        open(seed, true, false);
    }

    private void startSavedConnection() {
        cancelLanRetry();
        failedOrigins.clear();
        selectRoute();
    }

    private void persistAddresses() {
        SharedPreferences.Editor editor = preferences.edit().remove(URL_KEY).remove(CONNECTIONS_KEY)
                .remove("allow_http_fallback");
        for (String key : preferences.getAll().keySet()) {
            if (key.startsWith("pair:")) editor.remove(key);
        }
        for (String url : addresses.entries.keySet()) {
            DshConnections pair = addresses.entries.get(url);
            if (pair != null) editor.putString("pair:" + WebAddress.origin(url), pair.toJson());
        }
        editor.putString("addresses", android.text.TextUtils.join("\n", addresses.entries.keySet()))
                .putBoolean(LAN_MIGRATED, true).apply();
    }

    private void selectRoute() {
        closeSetup();
        cancelSelection();
        destroyWebView();
        List<Target> candidates = addresses.targets(failedOrigins);
        if (addresses.entries.size() == 1 && candidates.size() == 1 && candidates.get(0).paired == null) {
            enter(candidates.get(0));
            return;
        }
        loadingTerminal.showProbe(candidates.size());
        if (candidates.isEmpty()) {
            loadingTerminal.showProbeFailure();
            return;
        }
        long requestId = selectionId;
        selection = routeSelection.submit(() -> {
            try {
                List<Target> available = DshRouteRace.reachable(candidates);
                runOnUiThread(() -> {
                    if (requestId != selectionId || isFinishing() || isDestroyed()) return;
                    selection = null;
                    if (available.isEmpty() && addresses.singleStableRoot()) {
                        loadingTerminal.setTarget(WebAddress.LAN_ORIGIN);
                        lanFailed();
                    } else if (available.isEmpty()) loadingTerminal.showProbeFailure();
                    else if (available.size() == 1) enter(available.get(0));
                    else choose(available);
                });
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        });
    }

    private void enter(Target target) {
        seedUrl = target.seed;
        connections = target.paired;
        open(target.page, connections == null, connections != null);
    }

    private void choose(List<Target> available) {
        String[] labels = new String[available.size()];
        for (int i = 0; i < labels.length; i++) {
            labels[i] = WebAddress.withoutDshToken(available.get(i).page);
        }
        chooser = new android.app.AlertDialog.Builder(this)
                .setTitle(R.string.choose_address)
                .setItems(labels, (dialog, which) -> enter(available.get(which)))
                .setNegativeButton(R.string.change_url, (dialog, which) -> showSetup())
                .setOnCancelListener(dialog -> showSetup())
                .show();
    }

    private void cancelSelection() {
        if (chooser != null) {
            chooser.dismiss();
            chooser = null;
        }
        selectionId++;
        if (selection == null) return;
        selection.cancel(true);
        selection = null;
    }

    private void cancelDiscovery() {
        if (discovery == null) return;
        discovery.cancel();
        discovery = null;
    }

    private void syncConnections(WebView view, String page) {
        if (devicePage != null) return; // Imported roots never participate in legacy pairing or probes.
        String origin = WebAddress.origin(page);
        if (!committed || setup != null || origin == null || !origin.equals(WebAddress.origin(view.getUrl()))
                || !origin.equals(openedOrigin)
                || WebAddress.isDshLoginPage(page)) return;
        // Use only the DSH session for this exact, committed origin. Never copy it between routes.
        String cookie = DshTransport.sessionCookie(origin,
                CookieManager.getInstance().getCookie(origin + DshTransport.CONNECTIONS_PATH));
        if (cookie == null) return;
        if (discovery != null) {
            if (discovery.request().url().toString().equals(origin + DshTransport.CONNECTIONS_PATH)
                    && cookie.equals(discovery.request().header("Cookie"))) return;
            cancelDiscovery();
        }
        discovery = DshTransport.discovery(origin, cookie);
        discovery.enqueue(new Callback() {
            @Override
            public void onFailure(Call call, IOException error) {
                finishDiscovery(call, view, origin, null);
            }

            @Override
            public void onResponse(Call call, Response response) {
                DshConnections advertised = null;
                try (Response ignored = response) {
                    advertised = DshTransport.readManifest(response);
                } catch (IOException ignored) {
                    // Keep the existing route list when an authenticated refresh fails.
                }
                finishDiscovery(call, view, origin, advertised);
            }
        });
    }

    private void finishDiscovery(Call call, WebView view, String origin, DshConnections advertised) {
        runOnUiThread(() -> {
            if (call != discovery || view != webView || isFinishing() || isDestroyed()) return;
            discovery = null;
            if (advertised == null || !origin.equals(WebAddress.origin(view.getUrl()))
                    || (!allowPairing && (connections == null || !connections.probeKey.equals(advertised.probeKey)))) return;
            DshConnections merged = advertised.retaining(connections, seedUrl, origin);
            String cleanSeed = WebAddress.withoutDshToken(seedUrl);
            if (connections == null || !connections.probeKey.equals(merged.probeKey)
                    || !connections.origins.equals(merged.origins) || !seedUrl.equals(cleanSeed)) {
                addresses.paired(seedUrl, cleanSeed, merged);
                seedUrl = cleanSeed;
                connections = merged;
                persistAddresses();
            }
            openedOrigin = origin;
            allowPairing = false;
        });
    }

    private void retry() {
        if (devicePage != null) openDevice(devicePage.device);
        else if (webView == null || autoOpening || openingStableRoot) startSavedConnection();
        else if (loadingUrl != null) loadPage(loadingUrl);
    }

    private void cancelLanRetry() {
        root.removeCallbacks(reconnect);
        lanRetry.reset();
    }

    private void lanFailed() {
        root.removeCallbacks(reconnect);
        int delay = lanRetry.fail();
        if (delay > 0 && started && setup == null) {
            loadingTerminal.showError(getString(R.string.lan_retry, delay));
            root.postDelayed(reconnect, delay * 1000L);
        } else {
            loadingTerminal.showError(getText(R.string.lan_failed));
        }
    }

    private void retryFailedLan() {
        if (!started || setup != null || isFinishing() || isDestroyed() || !lanRetry.takePending()) return;
        failedOrigins.clear();
        selectRoute();
    }

    private void wifiAvailable(Network network) {
        if (network.equals(lastWifi)) return;
        boolean changed = lastWifi != null;
        lastWifi = network;
        if (devicePage != null) {
            if (changed && activePage() != null) Toast.makeText(this, R.string.device_wifi_changed, Toast.LENGTH_LONG).show();
            return;
        }
        if (setup != null || !addresses.singleStableRoot()) return;
        if (lanRetry.waiting()) {
            lanRetry.reset();
            lanFailed();
        } else if (changed && WebAddress.LAN_ORIGIN.equals(WebAddress.origin(activePage()))) {
            // Don't reload an already visible document: it may contain an unsent draft.
            Toast.makeText(this, R.string.lan_wifi_changed, Toast.LENGTH_LONG).show();
        }
    }

    private void leaveSetup() {
        if (webView == null) startSavedConnection();
        else {
            closeSetup();
            syncConnections(webView, webView.getUrl());
        }
    }

    private void forgetDevice(String id) {
        preferences.edit().putBoolean("choose_device", true).apply();
        DeviceTransport.Session session = sessions.remove(id);
        if (session != null) session.clear();
        android.webkit.WebStorage.getInstance().deleteOrigin(DevicePage.origin(id));
    }

    private void openDevice(TrustedDevice device) {
        if (isFinishing() || isDestroyed()) return;
        cancelLanRetry();
        open(DevicePage.origin(device.id), false, false, device);
    }

    private void open(String url, boolean pairingAllowed, boolean fromRace) {
        open(url, pairingAllowed, fromRace, null);
    }

    private String target(String url) { return devicePage == null ? url : devicePage.device.origin; }

    private void open(String url, boolean pairingAllowed, boolean fromRace, TrustedDevice device) {
        if (WebAddress.origin(url) == null) {
            showSetup();
            return;
        }
        closeSetup();
        cancelSelection();
        destroyWebView();
        openedOrigin = WebAddress.origin(url);
        openingStableRoot = addresses.singleStableRoot() && WebAddress.LAN_ORIGIN.equals(WebAddress.rootOrigin(url));
        allowPairing = pairingAllowed;
        autoOpening = fromRace;
        startupNavigationPaused = false;
        initialSignInRedirectTried = false;
        webView = new WebView(this);
        WebView currentView = webView;
        webView.getSettings().setJavaScriptEnabled(true);
        webView.getSettings().setDomStorageEnabled(true);
        webView.getSettings().setAllowFileAccess(false);
        webView.getSettings().setAllowContentAccess(false);
        webView.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        webView.getSettings().setUseWideViewPort(true);
        webView.getSettings().setLoadWithOverviewMode(true);
        if (device != null) {
            try {
                DeviceTransport.Session session = sessions.computeIfAbsent(device.id,
                        ignored -> new DeviceTransport.Session(device.origin, device.ca));
                devicePage = new DevicePage(currentView, device, session);
                url = devicePage.startUrl();
            } catch (IOException | GeneralSecurityException | RuntimeException failure) {
                int message = failure instanceof GeneralSecurityException || failure instanceof IllegalArgumentException
                        ? R.string.device_tls_error : R.string.device_webview_old;
                destroyWebView();
                showSetup();
                Toast.makeText(this, message, Toast.LENGTH_LONG).show();
                return;
            }
        }
        // Capture this view's immutable routing decision, even in a delayed IO-thread callback.
        DevicePage page = devicePage;
        blobDownloads = BlobDownloads.install(webView, WebDownloads.origin(Uri.parse(url)));
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                return page == null ? null : page.intercept(request);
            }

            @Override
            public void onPageStarted(WebView view, String url, Bitmap favicon) {
                if (view != webView || startupNavigationPaused) return;
                beginLoad(url);
                fileChooser.cancel();
                if (blobDownloads != null) blobDownloads.cancel();
            }

            @Override
            public void onPageCommitVisible(WebView view, String url) {
                if (view != webView || startupNavigationPaused) return;
                committed = openedOrigin.equals(WebAddress.origin(url))
                        && openedOrigin.equals(WebAddress.origin(view.getUrl()));
                if (committed) syncConnections(view, url);
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                if (view != webView || startupNavigationPaused || !loadingTerminal.isLoading()) return;
                if (!url.equals(loadingUrl) && !url.equals(view.getUrl())) return;
                syncConnections(view, url);
                loadingTerminal.setTarget(target(url));
                loadingTerminal.updateProgress(100);
                // A finished load is not necessarily ready to draw on the next frame yet.
                view.postVisualStateCallback(loadId, new WebView.VisualStateCallback() {
                    @Override
                    public void onComplete(long requestId) {
                        if (view == webView && requestId == loadId && loadingTerminal.isLoading()) {
                            hideLoading();
                        }
                    }
                });
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (view != webView || startupNavigationPaused || !request.isForMainFrame()
                        || (!autoOpening && !loadingTerminal.isLoading())) return;
                loadingUrl = request.getUrl().toString();
                loadingTerminal.setTarget(target(loadingUrl));
                boolean retryable = LanRetry.isTransient(request.getMethod(), loadingUrl, error.getErrorCode());
                pageLoadFailed(view, error.getDescription(), retryable);
            }

            @Override
            public void onReceivedHttpError(WebView view, WebResourceRequest request, WebResourceResponse response) {
                if (view != webView || startupNavigationPaused || !request.isForMainFrame()) return;
                int code = response.getStatusCode();
                if (page != null) {
                    pageLoadFailed(view, code == DevicePage.TLS_FAILURE ? getText(R.string.device_tls_error)
                            : code == DevicePage.NETWORK_FAILURE ? getText(R.string.device_connect_error)
                            : getString(R.string.terminal_http_error, code));
                    return;
                }
                if (!autoOpening) return;
                String url = request.getUrl().toString();
                if (code == 401 && !initialSignInRedirectTried
                        && !WebAddress.isRootPage(url) && !WebAddress.isDshLoginPage(url)) {
                    initialSignInRedirectTried = true;
                    startupNavigationPaused = true;
                    // Chromium can dispatch PageStarted for the error document after this callback.
                    root.post(() -> {
                        if (view != webView || isFinishing()) return;
                        if (setup == null) {
                            startupNavigationPaused = false;
                            loadPage(openedOrigin + "/");
                        } else {
                            loadingTerminal.showError(getText(R.string.terminal_sign_in));
                        }
                    });
                } else if (code == 404 || code >= 500) {
                    pageLoadFailed(view, getString(R.string.terminal_http_error, code));
                }
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                if (view != webView || startupNavigationPaused) return true;
                String url = request.getUrl().toString();
                boolean opening = request.isForMainFrame() && (autoOpening || loadingTerminal.isLoading());
                if (page != null ? !page.canNavigate(url) : !WebAddress.allowsNavigation(openedOrigin, url, opening)) {
                    if (opening) pageLoadFailed(view, getText(R.string.terminal_unverified_redirect));
                    return true;
                }
                if (request.isForMainFrame()) {
                    // A link may only start a download or update the hash. Wait for onPageStarted
                    // before covering the existing document with the loading overlay.
                    microphone.discard();
                    if (request.isRedirect() && loadingTerminal.isLoading()) {
                        loadingUrl = url;
                        loadingTerminal.setTarget(target(url));
                    }
                }
                return false;
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onProgressChanged(WebView view, int progress) {
                if (view == webView && loadingTerminal.isLoading()) {
                    loadingTerminal.updateProgress(progress);
                }
            }

            @Override
            public void onPermissionRequest(PermissionRequest request) {
                microphone.request(request, currentView == webView && hasWindowFocus() ? activePage() : null,
                        openedOrigin);
            }

            @Override
            public void onPermissionRequestCanceled(PermissionRequest request) {
                microphone.canceled(request);
            }

            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                return fileChooser.show(callback, params);
            }

            @Override
            public void onShowCustomView(View view, CustomViewCallback callback) {
                if (video != null || setup != null) {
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

            @Override
            public void onHideCustomView() {
                hideVideo();
            }
        });
        webView.setDownloadListener((downloadUrl, userAgent, disposition, mimeType, length) -> {
            if (webView != currentView) return;
            if (loadingTerminal.isLoading()) {
                if (currentView.getUrl() != null) hideLoading();
                else loadingTerminal.showError(getText(R.string.terminal_download));
            }
            if (page != null) {
                page.download(downloadUrl, disposition, mimeType);
            } else if (WebAddress.allowsNavigation(openedOrigin, downloadUrl, false)) {
                WebDownloads.start(currentView, downloadUrl, userAgent, disposition, mimeType);
            }
        });
        root.addView(webView, 0, new FrameLayout.LayoutParams(-1, -1));
        if (fromRace || openingStableRoot || page != null) {
            pageDeadline = () -> {
                if (currentView == webView && loadingTerminal.isLoading() && !isFinishing()) {
                    pageLoadFailed(currentView, getText(R.string.terminal_page_timeout), openingStableRoot);
                }
            };
            root.postDelayed(pageDeadline, INITIAL_PAGE_TIMEOUT_MS);
        }
        loadPage(url);
        updateFullscreen();
    }

    private void cancelPageDeadline() {
        if (pageDeadline == null) return;
        root.removeCallbacks(pageDeadline);
        pageDeadline = null;
    }

    private void pageLoadFailed(WebView view, CharSequence description) {
        pageLoadFailed(view, description, false);
    }

    private void pageLoadFailed(WebView view, CharSequence description, boolean retryable) {
        if (startupNavigationPaused) return;
        committed = false;
        microphone.discard();
        cancelPageDeadline();
        if (devicePage != null) {
            startupNavigationPaused = true;
            loadingTerminal.showError(description);
            return;
        }
        if (openingStableRoot) {
            startupNavigationPaused = true;
            if (retryable) lanFailed();
            else loadingTerminal.showError(description);
            return;
        }
        loadingTerminal.showError(description);
        if (!autoOpening || openedOrigin == null) return;
        startupNavigationPaused = true;
        failedOrigins.add(openedOrigin);
        // Ignore callbacks from Chromium's replacement error document and leave the callback before destroying it.
        root.post(() -> {
            if (view == webView && setup == null && !isFinishing()) selectRoute();
        });
    }

    private void loadPage(String url) {
        if (WebAddress.origin(url) == null) {
            showSetup();
            return;
        }
        beginLoad(url);
        webView.loadUrl(url);
    }

    private void beginLoad(String url) {
        // The overlay blocks permission requests while a navigation is in flight. A download
        // may leave the last committed document in place instead of committing a new one.
        microphone.discard();
        cancelDiscovery();
        loadId++;
        loadingUrl = url;
        loadingTerminal.show(target(url));
        webView.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
    }

    private void hideLoading() {
        cancelPageDeadline();
        cancelLanRetry();
        openingStableRoot = false;
        autoOpening = false;
        loadingTerminal.hide();
        webView.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
        if (setup == null && video == null) webView.requestFocus();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (devicePanel.onResult(requestCode, resultCode, data)) return;
        if (!fileChooser.handleResult(requestCode, resultCode, data)) {
            super.onActivityResult(requestCode, resultCode, data);
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        if (!microphone.result(requestCode, permissions, grantResults, activePage(), openedOrigin)) {
            super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        }
    }

    private String activePage() {
        return started && committed && !isFinishing() && !isDestroyed() && setup == null && video == null
                && !startupNavigationPaused && !loadingTerminal.isVisible() && webView != null && webView.isShown()
                ? webView.getUrl() : null;
    }

    @Override
    protected void onStart() {
        super.onStart();
        started = true;
        if (setup == null && lanRetry.waiting()) {
            lanRetry.reset();
            lanFailed();
        }
        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        if (manager == null) return;
        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return;
                runOnUiThread(() -> {
                    if (this == networkCallback && started && !isFinishing()) wifiAvailable(network);
                });
            }
        };
        try {
            manager.registerDefaultNetworkCallback(networkCallback);
        } catch (RuntimeException unavailable) {
            // A device policy or the system callback limit must not block manual connection.
            networkCallback = null;
        }
    }

    @Override
    protected void onStop() {
        started = false;
        root.removeCallbacks(reconnect);
        if (networkCallback != null) {
            getSystemService(ConnectivityManager.class).unregisterNetworkCallback(networkCallback);
            networkCallback = null;
        }
        microphone.discard();
        super.onStop();
    }

    private void closeSetup() {
        if (setup != null) {
            devicePanel.close();
            getSystemService(InputMethodManager.class).hideSoftInputFromWindow(setup.getWindowToken(), 0);
            root.removeView(setup);
            setup = null;
        }
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        updateFullscreen();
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
        boolean full = setup == null;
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
            getWindow().setDecorFitsSystemWindows(!full);
            WindowInsetsController bars = getWindow().getInsetsController();
            if (bars != null) {
                if (full) {
                    bars.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
                    bars.hide(WindowInsets.Type.systemBars());
                } else {
                    bars.show(WindowInsets.Type.systemBars());
                }
            }
        } else {
            getWindow().getDecorView().setSystemUiVisibility(full
                    ? View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                    | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                    | View.SYSTEM_UI_FLAG_FULLSCREEN | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION : 0);
        }
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus && root != null) updateFullscreen();
    }

    // API 33+ uses the platform callback registered in onCreate.
    @android.annotation.SuppressLint("GestureBackNavigation")
    @Override
    public void onBackPressed() {
        if (!handleBack()) super.onBackPressed();
    }

    private boolean handleBack() {
        if (video != null) hideVideo();
        else if (setup != null && webView == null) return false;
        else if (setup != null && seedUrl != null) leaveSetup();
        else if (devicePage != null && (startupNavigationPaused || loadingTerminal.isLoading())) showSetup();
        else if (webView != null && webView.canGoBack()) {
            microphone.discard();
            webView.goBack();
        } else if (setup == null && webView != null && !loadingTerminal.isLoading()) showSetup();
        else return false;
        return true;
    }

    private void destroyWebView() {
        cancelPageDeadline();
        cancelDiscovery();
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

    @Override
    protected void onDestroy() {
        cancelSelection();
        routeSelection.shutdownNow();
        destroyWebView();
        devicePanel.close();
        for (DeviceTransport.Session session : sessions.values()) session.clear();
        sessions.clear();
        super.onDestroy();
    }
}
