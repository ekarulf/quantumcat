package com.quantumcat.smokescreen;

import android.os.Handler;
import android.os.SystemClock;

import java.util.function.Consumer;

/** Worker-thread only. Collapse a burst of network callbacks into one new route. */
final class RouteStart implements Runnable {
    private static final long QUIET_MS = 250;
    private static final long MAX_MS = 1000;
    private final Handler worker;
    private final Consumer<String> start;
    private String reason;
    private long deadline, scheduledAt;

    RouteStart(Handler worker, Consumer<String> start) {
        this.worker = worker;
        this.start = start;
    }

    // Never extend a pending start indefinitely. Once the deadline is due,
    // leave it in the queue to avoid falling behind more network callbacks.
    void schedule(String latest) {
        long now = SystemClock.uptimeMillis();
        boolean pending = pending();
        reason = latest;
        if (!pending) deadline = now + MAX_MS;
        long next = Math.min(now + QUIET_MS, deadline);
        if (pending && scheduledAt == next) return;
        worker.removeCallbacks(this);
        scheduledAt = next;
        worker.postAtTime(this, scheduledAt);
    }

    void cancel() {
        worker.removeCallbacks(this);
        reason = null;
    }

    boolean pending() { return reason != null; }

    @Override public void run() {
        String latest = reason;
        reason = null;
        if (latest != null) start.accept(latest);
    }
}
