package com.fullscreenwebview.viewer;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import com.fullscreenwebview.viewer.SavedAddresses.Target;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import okhttp3.Call;
import okhttp3.Callback;
import okhttp3.Response;

/** Collect successful probes in response order, bounded by a shared deadline. */
final class DshRouteRace {
    static final int DEADLINE_MS = DshTransport.TIMEOUT_MS + 750;
    private static final Target FAILED = new Target(null, null, null);

    private DshRouteRace() {}

    static List<Target> reachable(List<Target> targets) throws InterruptedException {
        List<Target> available = new ArrayList<>();
        if (targets.isEmpty()) return available;
        int waves = 1 + (targets.size() - 1) / DshTransport.PARALLEL_LIMIT;
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos((long) DEADLINE_MS * waves);
        BlockingQueue<Target> results = new LinkedBlockingQueue<>();
        List<Call> probes = new ArrayList<>(targets.size());
        try {
            for (Target target : targets) {
                Call probe;
                try {
                    probe = target.paired == null ? DshTransport.pageProbe(target.page)
                            : DshTransport.newProbe(WebAddress.origin(target.page));
                } catch (IllegalArgumentException invalidAddress) {
                    continue;
                }
                probes.add(probe);
                String nonce = probe.request().header("X-RemoteDSH-Nonce");
                probe.enqueue(new Callback() {
                    @Override
                    public void onFailure(Call call, IOException error) {
                        results.add(FAILED);
                    }

                    @Override
                    public void onResponse(Call call, Response response) {
                        boolean valid = false;
                        try (Response ignored = response) {
                            int code = response.code();
                            valid = target.paired != null
                                    ? DshTransport.proves(response, nonce, target.paired.probeKey)
                                    : response.isSuccessful() || response.isRedirect() || code == 401
                                            || code == 403 || code == 405 || code == 501;
                        } finally {
                            results.add(valid ? target : FAILED);
                        }
                    }
                });
            }
            for (int i = 0; i < probes.size(); i++) {
                long timeLeft = deadline - System.nanoTime();
                if (timeLeft <= 0) break;
                Target result = results.poll(timeLeft, TimeUnit.NANOSECONDS);
                if (result == null) break;
                if (result != FAILED) available.add(result);
            }
            return available;
        } finally {
            for (Call probe : probes) probe.cancel();
        }
    }
}
