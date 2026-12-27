package com.fullscreenwebview.viewer;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.webkit.PermissionRequest;

/** WebView owns capture. Only authorize a pure microphone request from the active HTTPS origin. */
final class WebMicrophone {
    static final int REQUEST = 101;

    private final Activity activity;
    private PermissionRequest pending;
    private boolean awaitingAndroid;

    WebMicrophone(Activity activity) {
        this.activity = activity;
    }

    static boolean recordsAudio(String[] resources) {
        return resources != null && resources.length == 1
                && PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(resources[0]);
    }

    static boolean trusted(String requester, String activePage, String openedOrigin) {
        return openedOrigin != null && openedOrigin.equals(WebAddress.rootOrigin(requester))
                && openedOrigin.equals(WebAddress.origin(activePage)) && !WebAddress.isDshLoginPage(activePage);
    }

    private static boolean allowed(PermissionRequest request, String activePage, String openedOrigin) {
        return recordsAudio(request.getResources()) && request.getOrigin() != null
                && trusted(request.getOrigin().toString(), activePage, openedOrigin);
    }

    private boolean granted() {
        return activity.checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED;
    }

    void request(PermissionRequest request, String activePage, String openedOrigin) {
        if (awaitingAndroid || !allowed(request, activePage, openedOrigin)) {
            finish(request, false);
            return;
        }
        if (granted()) {
            finish(request, true);
            return;
        }
        pending = request;
        awaitingAndroid = true;
        activity.requestPermissions(new String[] { Manifest.permission.RECORD_AUDIO }, REQUEST);
    }

    void canceled(PermissionRequest request) {
        if (request == pending) pending = null;
    }

    /** Never transfer an outstanding system dialog to a later page, even on the same origin. */
    void discard() {
        PermissionRequest request = pending;
        pending = null;
        if (request != null) finish(request, false);
    }

    boolean result(int requestCode, String[] permissions, int[] grantResults, String activePage, String openedOrigin) {
        if (requestCode != REQUEST) return false;
        awaitingAndroid = false;
        PermissionRequest request = pending;
        pending = null;
        if (request != null) {
            finish(request, permissions.length == 1 && Manifest.permission.RECORD_AUDIO.equals(permissions[0])
                    && grantResults.length == 1 && grantResults[0] == PackageManager.PERMISSION_GRANTED
                    && granted() && allowed(request, activePage, openedOrigin));
        }
        return true;
    }

    private void finish(PermissionRequest request, boolean granted) {
        try {
            if (granted) request.grant(new String[] { PermissionRequest.RESOURCE_AUDIO_CAPTURE });
            else request.deny();
        } catch (RuntimeException ignored) {
            // Chromium may have already completed or released the request.
        }
    }

}
