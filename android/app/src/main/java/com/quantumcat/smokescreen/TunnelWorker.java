package com.quantumcat.smokescreen;

import android.os.Handler;
import android.os.HandlerThread;

/**
 * Network binding is process-wide. A new VPN service can be created while
 * the last one is still in Bridge.stop. Queue its startup behind the old
 * cleanup, using a separate Handler so each service removes only its own work.
 */
final class TunnelWorker {
    private static HandlerThread thread;
    private static int services;

    private TunnelWorker() {}

    static synchronized Handler acquire() {
        if (thread == null) {
            thread = new HandlerThread("qcat-tunnel");
            thread.start();
        }
        services++;
        return new Handler(thread.getLooper());
    }

    static void release(Handler work, Runnable cleanup) {
        work.removeCallbacksAndMessages(null);
        work.postAtFrontOfQueue(() -> {
            try {
                cleanup.run();
            } finally {
                synchronized (TunnelWorker.class) {
                    if (--services == 0) {
                        thread.quitSafely();
                        thread = null;
                    }
                }
            }
        });
    }
}
