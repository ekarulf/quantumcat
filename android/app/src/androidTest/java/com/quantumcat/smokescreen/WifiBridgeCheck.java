package com.quantumcat.smokescreen;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

/** PilotCheck -e check wifiBridge. No VPN, saved profile, actual SSID or location access. */
final class WifiBridgeCheck {
    // Two disposable tailcat.ConnInfo.Addr() values. Each embeds only
    // 127.0.0.1:1 with normal TLS checks, IPv6 disabled and STUNPort -1.
    // The instrumentation caller cannot supply or redirect these endpoints.
    private static final String AWAY =
            "tco2FwWCBxJarhgUThmIVhAQCemciAPdoA5xQciHCYJbyY5tsEG2FrWCC5UNtsqmi8Cdlwy-rhBXSQc0OjnDS6unKMOPYuyu6JVmFygaFhToGlYWhpMTI3LjAuMC4xYTRpMTI3LjAuMC4xYTZkbm9uZWFzIGFkAQ";
    private static final String HOME =
            "tco2FwWCB6Cpl9rfqfdR-9WikRCps-javqR0ih-9QKkSs5soHkWWFrWCCLQdtGpPQdH9Nq0W5HMftu5bk6cPobQ6oHmYnIT2e9FmFygaFhToGlYWhpMTI3LjAuMC4xYTRpMTI3LjAuMC4xYTZkbm9uZWFzIGFkAQ";

    private WifiBridgeCheck() {}

    private static JSONObject server(String name, String endpoint) throws Exception {
        byte[] seed = Bridge.generate();
        try {
            return new JSONObject(Bridge.publicPeer(seed)).put("Name", name).put("Endpoint", endpoint);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    private static Network selectWifi(Context context) throws InterruptedException {
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        ArrayBlockingQueue<Network> available = new ArrayBlockingQueue<>(1);
        ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
            @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                    available.offer(network);
                }
            }
        };
        // Observe existing physical Wi-Fi without requesting or binding a network.
        cm.registerNetworkCallback(new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), callback);
        try {
            Network selected = available.poll(5, TimeUnit.SECONDS);
            if (selected == null || selected.getNetworkHandle() == 0) {
                throw new AssertionError("Need validated Wi-Fi on the emulator");
            }
            return selected;
        } finally {
            cm.unregisterNetworkCallback(callback);
        }
    }

    static void run(Context context) throws Exception {
        checkRouteStarts();
        checkRapidReconnect();
        checkTimelineLifetime();
        Network selected = selectWifi(context);
        checkLinkChange(selected, context.getSystemService(ConnectivityManager.class).getLinkProperties(selected));
        Bundle policy = new Bundle();
        policy.putString("servers", new JSONArray().put(server("away", AWAY)).toString());
        policy.putString("home", new JSONObject().put("server", server("home", HOME))
                .put("lanAddress", "192.168.240.42").toString());
        byte[] first = Bridge.generate();
        byte[] second = null;
        try {
            second = Bridge.generate();
            String firstID = new JSONObject(Bridge.publicPeer(first)).getString("PeerID");
            String secondID = new JSONObject(Bridge.publicPeer(second)).getString("PeerID");
            policy.putString("directFor", firstID);
            checkSession(selected, policy, first, true);
            policy.remove("directFor");
            policy.putString("directDevices", new JSONArray().put(firstID).put(secondID).toString());
            checkSession(selected, policy, first, true);
            checkSession(selected, policy, second, true);
            policy.putString("directDevices", new JSONArray().put(secondID).toString());
            checkSession(selected, policy, first, false);
        } finally {
            Arrays.fill(first, (byte) 0);
            if (second != null) Arrays.fill(second, (byte) 0);
        }
    }

    private static void checkLinkChange(Network network, LinkProperties wifi) {
        if (wifi == null || wifi.getInterfaceName() == null || wifi.getLinkAddresses().isEmpty()
                || wifi.getRoutes().isEmpty()) throw new AssertionError("Missing emulator Wi-Fi link");
        Diagnostics d = new Diagnostics(Diagnostics.Event.MANUAL, false, false);
        try {
            TunnelService.LinkHistory links = new TunnelService.LinkHistory();
            // Wi-Fi changes while unselected. Its latest properties must still
            // be available for the very first callback after selection.
            if (links.changed(network, wifi, null, d)
                    || links.changed(network, new LinkProperties(), null, d)
                    || !Diagnostics.report(true).events().equals("+0.000s  Manual start"))
                throw new AssertionError("Inactive link restarted the route");
            if (!links.changed(network, wifi, network, d)) throw new AssertionError("Missed link change");
            if (links.changed(network, wifi, network, d)) throw new AssertionError("Duplicate link change");
            links.lost(network);
            if (links.changed(network, new LinkProperties(), network, d))
                throw new AssertionError("Reused baseline after network loss");
            String[] log = Diagnostics.report(true).events().split("\n");
            if (log.length != 4 || !log[1].endsWith("  Network interface changed")
                    || !log[2].endsWith("  Network addresses changed")
                    || !log[3].endsWith("  Network routes changed"))
                throw new AssertionError("Expected only category labels for a link change");
        } finally {
            d.finish();
        }
    }

    private static void checkRapidReconnect() throws InterruptedException {
        CountDownLatch stopping = new CountDownLatch(1), resume = new CountDownLatch(1);
        CountDownLatch started = new CountDownLatch(1);
        AtomicInteger binding = new AtomicInteger(1), previous = new AtomicInteger(-1);
        Handler first = TunnelWorker.acquire();
        TunnelWorker.release(first, () -> {
            stopping.countDown();
            try {
                // Model Bridge.stop still draining the old session.
                if (!resume.await(5, TimeUnit.SECONDS)) return;
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return;
            }
            binding.set(0);
        });
        Handler next = null;
        try {
            if (!stopping.await(3, TimeUnit.SECONDS)) throw new AssertionError("Cleanup never started");
            next = TunnelWorker.acquire();
            if (next == first || next.getLooper() != first.getLooper())
                throw new AssertionError("VPN services need separate handlers on one queue");
            next.post(() -> {
                previous.set(binding.getAndSet(2));
                started.countDown();
            });
            resume.countDown();
            if (!started.await(3, TimeUnit.SECONDS) || previous.get() != 0 || binding.get() != 2)
                throw new AssertionError("Reconnection raced the previous network unbind");
        } finally {
            resume.countDown();
            if (next != null) TunnelWorker.release(next, () -> binding.set(0));
        }
    }

    private static void checkRouteStarts() throws InterruptedException {
        HandlerThread thread = new HandlerThread("test-route-start");
        thread.start();
        try {
            Handler worker = new Handler(thread.getLooper());
            ArrayBlockingQueue<String> starts = new ArrayBlockingQueue<>(8);
            RouteStart start = new RouteStart(worker, starts::add);
            // The Chromebook delivered these three callbacks in under 40 ms.
            worker.post(() -> {
                start.schedule("network selected");
                worker.postDelayed(() -> start.schedule("validation changed"), 15);
                worker.postDelayed(() -> start.schedule("link changed"), 38);
            });
            if (!"link changed".equals(starts.poll(3, TimeUnit.SECONDS))) {
                throw new AssertionError("Started on an intermediate network");
            }
            worker.post(() -> {
                start.schedule("lost before start");
                start.cancel();
            });
            if (starts.poll(500, TimeUnit.MILLISECONDS) != null)
                throw new AssertionError("Stale start after network loss");
            // A burst that never goes quiet must still yield a start.
            AtomicBoolean keepChanging = new AtomicBoolean(true);
            worker.post(new Runnable() {
                @Override public void run() {
                    if (keepChanging.get()) {
                        start.schedule("busy network");
                        worker.postDelayed(this, 80);
                    }
                }
            });
            String first = starts.poll(3, TimeUnit.SECONDS);
            keepChanging.set(false);
            if (!"busy network".equals(first)) throw new AssertionError("Start starved");
        } finally {
            thread.quit();
            thread.join(2000);
        }
    }

    private static void checkTimelineLifetime() {
        Diagnostics d = new Diagnostics(Diagnostics.Event.BOOT, false, false);
        d.event(Diagnostics.Event.ESTABLISHED);
        d.event(Diagnostics.Event.SETTLING);
        d.startRoute();
        d.mode(Diagnostics.Event.REMOTE_PROXY);
        d.mode(Diagnostics.Event.REMOTE_PROXY);
        d.endRoute();
        d.startRoute();
        d.endRoute();
        String visible = Diagnostics.report(true).events();
        if (!visible.startsWith("+0.000s  Android startup") || !visible.contains("VPN established")
                || !visible.contains("Waiting for network changes to settle")
                || !visible.contains("Route started · 1") || !visible.contains("Route started · 2")
                || visible.split("Remote proxy route active", -1).length != 2
                || !Diagnostics.report(false).events().isEmpty()) {
            throw new AssertionError("Timeline lifecycle or deduplication");
        }
        d.finish();
        String saved = Diagnostics.report(true).events();
        if (!saved.startsWith(visible) || !saved.endsWith("VPN stopped")
                || !Diagnostics.report(true).copy().endsWith(saved)
                || !Bridge.timeline(d.timeline, false).isEmpty()) {
            throw new AssertionError("Stopped report or native cleanup");
        }
        Diagnostics next = new Diagnostics(Diagnostics.Event.MANUAL, false, false);
        if (!Diagnostics.report(true).events().equals("+0.000s  Manual start")) {
            throw new AssertionError("Retained a prior VPN session");
        }
        for (int i = 0; i < 250; i++) next.startRoute();
        next.finish();
        String[] lines = Diagnostics.report(true).events().split("\n");
        if (lines.length != 200 || !lines[0].endsWith("Route started · 52")
                || !lines[199].endsWith("VPN stopped")) throw new AssertionError("Retention limit");
    }

    private static void checkSession(Network selected, Bundle policy, byte[] seed, boolean approved) throws Exception {
        AtomicBoolean allowed = new AtomicBoolean(true);
        AtomicInteger checks = new AtomicInteger();
        BooleanSupplier supplier = () -> {
            checks.incrementAndGet();
            return allowed.get();
        };

        ParcelFileDescriptor[] pair = ParcelFileDescriptor.createSocketPair();
        try (ParcelFileDescriptor tunnel = pair[0]; ParcelFileDescriptor other = pair[1]) {
            long timeline = Bridge.newTimeline();
            long session = Bridge.start(seed, Profile.configuration(policy), TunnelService.PROXY, tunnel.getFd(),
                    selected.getNetworkHandle(), supplier, timeline);
            if (session == 0) throw new AssertionError("Could not open synthetic session");
            try {
                if (!approved) {
                    // Allow a full check interval. A removed identity must never consult the Wi-Fi callback.
                    SystemClock.sleep(1250);
                    if (checks.get() != 0 || Bridge.ready(session) != 0 || Bridge.wifiReady(session)
                            || Bridge.directCount(session) != -1) {
                        throw new AssertionError("Unlisted device received direct access");
                    }
                    return;
                }
                await(session, true);
                checkReport(session);
                int initial = checks.get();
                if (initial == 0) throw new AssertionError("Missing Java callback");
                allowed.set(false);
                await(session, false);
                if (checks.get() <= initial) throw new AssertionError("Missing callback after revocation");
                // A later positive signal cannot revive this network generation.
                allowed.set(true);
                SystemClock.sleep(1250);
                await(session, false);
            } finally {
                Bridge.stop(session);
                String events = Bridge.timeline(timeline, true);
                if (events.contains("qpeer:") || events.contains("127.0.0.1")
                        || events.contains("example.org") || events.contains(AWAY) || events.contains(HOME)
                        || (approved && !events.contains("Server check · 1 not ready"))) {
                    throw new AssertionError("Unexpected native timeline");
                }
            }
            if (Bridge.ready(session) != -1 || Bridge.wifiReady(session)
                    || Bridge.directCount(session) != -1 || Bridge.diagnostics(session) != null
                    || Bridge.checkServers(session)) throw new AssertionError("Session not released");
        }
    }

    private static void checkReport(long session) throws Exception {
        JSONObject counters = new JSONObject(Bridge.diagnostics(session));
        if (!counters.getString("Check").isEmpty() || counters.getLong("Accepted") != 0
                || counters.getLong("SentBytes") != 0 || counters.getLong("ReceivedBytes") != 0
                || counters.getLong("ProxyActive") != 0
                || !Diagnostics.describe(counters, false).contains("No packets")) {
            throw new AssertionError("Unexpected initial diagnostics");
        }
        long end = SystemClock.elapsedRealtime() + 3000;
        // Wi-Fi readiness can precede the worker accepting requests.
        while (!Bridge.checkServers(session)) {
            if (SystemClock.elapsedRealtime() >= end) throw new AssertionError("Missing check worker");
            SystemClock.sleep(20);
        }
        end = SystemClock.elapsedRealtime() + 3000;
        do {
            SystemClock.sleep(20);
            counters = new JSONObject(Bridge.diagnostics(session));
        } while (counters.getString("Check").equals("Checking…") && SystemClock.elapsedRealtime() < end);
        // One synthetic remote peer is offline. No probe may fall back to
        // the trusted Wi-Fi route, and controls must not count as user traffic.
        if (!counters.getString("Check").equals("1 not ready") || counters.getLong("In") != 0
                || counters.getLong("Attempts") != 0 || counters.getLong("Direct") != 0) {
            throw new AssertionError("Check used an unintended route");
        }
        String report = Diagnostics.describe(counters, true);
        if (!report.contains("HTTPS check · 1 not ready") || !report.contains("active before stop 0")
                || !report.contains("Proxy bytes · sent 0 · received 0"))
            throw new AssertionError("Unexpected offline check counts");
        counters.put("SentBytes", 4294967296L).put("ReceivedBytes", 5000000000L)
                .put("ProxyActive", 1).put("Check", "1 HTTPS 200 (513 B) · 2 TLS timeout");
        String live = Diagnostics.describe(counters, false);
        if (!live.contains("Proxy bytes · sent 4294967296 · received 5000000000")
                || !live.contains(" · active 1") || !live.contains("HTTPS check · 1 HTTPS 200 (513 B) · 2 TLS timeout"))
            throw new AssertionError("Missing proxy totals or check stages");
        counters.put("Check", "Checking…");
        if (!Diagnostics.describe(counters, true).contains("HTTPS check · Interrupted"))
            throw new AssertionError("Check survived route change");
        counters.put("Accepted", 1).put("Waited", 1);
        if (!Diagnostics.describe(counters, false).contains("Waiting for a route before forwarding"))
            throw new AssertionError("Missing wait state");
        counters.put("NoPeer", 1);
        if (!Diagnostics.describe(counters, false).contains("No route became ready within 5 seconds"))
            throw new AssertionError("Missing route timeout");
        counters.put("NoPeer", 0).put("Resumed", 1);
        if (!Diagnostics.describe(counters, false).contains("Route wait · queued 1 · resumed 1 · timed out 0"))
            throw new AssertionError("Missing wait counters");
        if (report.contains("qpeer:") || report.contains("127.0.0.1") || report.contains(AWAY)
                || report.contains(HOME) || report.contains("example.org")) {
            throw new AssertionError("Report included a network identifier");
        }
        if (!Diagnostics.proxyLabel(android.net.ProxyInfo.buildDirectProxy(
                TunnelService.PROXY, 4750)).equals("QuantumCat")
                || !Diagnostics.proxyLabel(null).equals("none")
                || !Diagnostics.proxyLabel(android.net.ProxyInfo.buildDirectProxy(
                "other.test", 8080)).equals("other")) throw new AssertionError("Proxy classification");
    }

    private static void await(long session, boolean expected) {
        long end = SystemClock.elapsedRealtime() + 5000;
        while ((Bridge.wifiReady(session) != expected || Bridge.directCount(session) < 0)
                && SystemClock.elapsedRealtime() < end) {
            if (Bridge.ready(session) < 0) throw new AssertionError("Session stopped early");
            SystemClock.sleep(20);
        }
        if (Bridge.wifiReady(session) != expected) throw new AssertionError("Unexpected Wi-Fi eligibility");
        if (Bridge.ready(session) != 0 || Bridge.homeReady(session) || Bridge.directCount(session) != 0) {
            throw new AssertionError("Unexpected server, device or request state");
        }
    }
}
