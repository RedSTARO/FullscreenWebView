package com.fullscreenwebview.viewer;

import android.app.Activity;
import android.os.Build;
import android.view.DisplayCutout;
import android.view.View;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

final class LoadingTerminal {
    private final View overlay;
    private final TextView title;
    private final TextView target;
    private final ProgressBar progressBar;
    private final TextView percent;
    private final TextView status;
    private final Button retry;
    private final Button settings;
    private int statusRes;

    LoadingTerminal(Activity activity, FrameLayout parent, Runnable onRetry, Runnable onSettings) {
        overlay = activity.getLayoutInflater().inflate(R.layout.loading_terminal, parent, false);
        title = overlay.findViewById(R.id.load_title);
        target = overlay.findViewById(R.id.load_target);
        progressBar = overlay.findViewById(R.id.load_progress);
        percent = overlay.findViewById(R.id.load_percent);
        status = overlay.findViewById(R.id.load_status);
        retry = overlay.findViewById(R.id.load_retry);
        settings = overlay.findViewById(R.id.load_settings);
        retry.setOnClickListener(view -> onRetry.run());
        settings.setOnClickListener(view -> onSettings.run());
        if (Build.VERSION.SDK_INT >= 28) {
            int padding = overlay.getPaddingLeft();
            overlay.setOnApplyWindowInsetsListener((view, insets) -> {
                DisplayCutout cutout = insets.getDisplayCutout();
                view.setPadding(padding + (cutout == null ? 0 : cutout.getSafeInsetLeft()),
                        padding + (cutout == null ? 0 : cutout.getSafeInsetTop()),
                        padding + (cutout == null ? 0 : cutout.getSafeInsetRight()),
                        padding + (cutout == null ? 0 : cutout.getSafeInsetBottom()));
                return insets;
            });
        }
        parent.addView(overlay);
    }

    void show(String url) {
        title.setText(R.string.terminal_loading);
        setTarget(url);
        retry.setVisibility(View.GONE);
        settings.setVisibility(View.GONE);
        progressBar.setIndeterminate(false);
        percent.setVisibility(View.VISIBLE);
        updateProgress(0);
        reveal();
    }

    void showProbe(int count) {
        title.setText(R.string.terminal_probe_title);
        target.setText(overlay.getResources().getString(R.string.terminal_probe_count, count));
        target.setVisibility(View.VISIBLE);
        retry.setVisibility(View.GONE);
        settings.setVisibility(View.GONE);
        progressBar.setIndeterminate(true);
        percent.setVisibility(View.GONE);
        status.setText(R.string.terminal_probe_status);
        statusRes = 0;
        reveal();
    }

    void showProbeFailure() {
        showError(overlay.getResources().getText(R.string.terminal_probe_failure));
    }

    private void reveal() {
        if (overlay.getVisibility() != View.VISIBLE) {
            overlay.setVisibility(View.VISIBLE);
            overlay.requestApplyInsets();
        }
    }

    void setTarget(String url) {
        // Show the origin rather than exposing tokens or other sensitive URL data.
        String origin = WebAddress.origin(url);
        target.setVisibility(origin == null ? View.GONE : View.VISIBLE);
        if (origin != null) target.setText(overlay.getResources().getString(R.string.terminal_target, origin));
    }

    boolean isLoading() {
        return overlay.getVisibility() == View.VISIBLE && retry.getVisibility() != View.VISIBLE;
    }

    boolean isVisible() {
        return overlay.getVisibility() == View.VISIBLE;
    }

    void updateProgress(int progress) {
        progressBar.setProgress(progress);
        percent.setText(overlay.getResources().getString(R.string.terminal_percent, progress));
        int nextStatus = progress == 0 ? R.string.terminal_connecting
                : progress == 100 ? R.string.terminal_rendering : R.string.terminal_receiving;
        if (statusRes != nextStatus) {
            status.setText(nextStatus);
            statusRes = nextStatus;
        }
    }

    void showError(CharSequence description) {
        progressBar.setIndeterminate(false);
        progressBar.setProgress(0);
        percent.setVisibility(View.GONE);
        title.setText(R.string.terminal_failed);
        status.setText(overlay.getResources().getString(R.string.terminal_error, description));
        statusRes = 0;
        retry.setVisibility(View.VISIBLE);
        settings.setVisibility(View.VISIBLE);
    }

    void hide() {
        overlay.setVisibility(View.GONE);
    }
}
