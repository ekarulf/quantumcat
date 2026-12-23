package com.quantumcat.smokescreen;

import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.ProxyInfo;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.HashSet;
import java.util.Objects;

/** A live session and its previous route, kept only in this app process. */
final class Diagnostics {
    // Only these numeric event codes and route ordinals cross JNI. The
    // native allowlist in android_events.go supplies the corresponding labels.
    enum Event {
        MANUAL(1), BOOT(2), ALWAYS_ON(3), RESTART(4), ESTABLISHED(5), START_FAILED(6),
        NEED_CONSENT(7), REVOKED(8), SKIPPED(9), STOPPED(10), NO_NETWORK(11),
        WIFI(12), CELLULAR(13), ETHERNET(14), OTHER(15), VALIDATED(16), UNVALIDATED(17),
        PORTAL(18), BOUND(19), BIND_FAILED(20), UNBOUND(21), SELF_PROXY(22),
        OTHER_PROXY(23), NO_PROXY(24), VPN_ROUTE(25), UNKNOWN_NETWORK(26),
        ROUTE_START(27), ROUTE_END(28), INTERFACE_CHANGED(29), RECOGNITION(30), APPROVAL(31),
        POLICY(32), RETRY(33), CONFIG_ERROR(34), KEY_ERROR(35), SESSION_ERROR(36),
        HOME_DIRECT(37), WIFI_DIRECT(38), REMOTE_PROXY(39), HOME_PROXY(40),
        WAITING(41), DISCONNECT(42), BOOT_DISABLED(43), NO_DEFAULT(44),
        SELECTED_DEFAULT(45), OTHER_DEFAULT(46), SETTLING(47),
        ADDRESSES_CHANGED(48), ROUTES_CHANGED(49);

        final int code;
        Event(int code) { this.code = code; }
    }

    final long timeline = Bridge.newTimeline();
    private String finalLog = "";
    private Event lastMode;
    private static volatile Diagnostics latest;
    private final String start;
    private int generation;
    private long handle, since;
    private String route = "", originalRoute = "";
    private String reason;
    private String status = "Starting VPN…";
    private String previous = "";
    private boolean stopped, checking, refreshRequested;

    Diagnostics(Event source, boolean alwaysOn, boolean lockdown) {
        String origin = switch (source) {
            case BOOT -> "Android startup";
            case ALWAYS_ON -> "Always-on";
            case RESTART -> "Service restart";
            default -> "Manual";
        };
        start = origin + " · Always-on " + onOff(alwaysOn) + " · blocking " + onOff(lockdown);
        event(source);
        latest = this;
    }

    void event(Event event) { Bridge.event(timeline, event.code, 0); }

    // Compare the same fields used for route invalidation. Record every
    // changed category, never the network values or Android's debug strings.
    boolean linkChanged(LinkProperties previous, LinkProperties next) {
        if (previous == null) return false;
        boolean device = !Objects.equals(previous.getInterfaceName(), next.getInterfaceName());
        boolean addresses = !new HashSet<>(previous.getLinkAddresses()).equals(new HashSet<>(next.getLinkAddresses()));
        boolean routes = !new HashSet<>(previous.getRoutes()).equals(new HashSet<>(next.getRoutes()));
        if (device) event(Event.INTERFACE_CHANGED);
        if (addresses) event(Event.ADDRESSES_CHANGED);
        if (routes) event(Event.ROUTES_CHANGED);
        return device || addresses || routes;
    }

    // The existing service poll runs every 1.5 seconds. Log transitions only.
    void mode(Event mode) {
        if (mode != lastMode) event(mode);
        lastMode = mode;
    }

    void startRoute() {
        lastMode = null;
        Bridge.event(timeline, Event.ROUTE_START.code, ++generation);
    }

    void endRoute() { Bridge.event(timeline, Event.ROUTE_END.code, generation); }

    private static String onOff(boolean enabled) { return enabled ? "on" : "off"; }

    static String proxyLabel(ProxyInfo proxy) {
        if (proxy == null) return "none";
        return TunnelService.PROXY.equals(proxy.getHost()) && proxy.getPort() == 4750
                ? "QuantumCat" : "other";
    }

    private static String networkLabel(Network n, Network selected, ConnectivityManager cm) {
        if (n == null) return "none";
        if (n.equals(selected)) return "selected";
        NetworkCapabilities caps = cm.getNetworkCapabilities(n);
        if (caps == null) return "unknown";
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ? "VPN" : "other";
    }

    // Worker only. Read after the bind attempt. Never keep a Network, address,
    // proxy URL or Wi-Fi name. Failure to observe must not fail the connection.
    String network(ConnectivityManager cm, Network selected, NetworkCapabilities caps,
                   boolean validated, boolean requested) {
        String type = "physical";
        if (caps != null) {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) type = "Wi-Fi";
            else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) type = "Ethernet";
            else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) type = "cellular";
        }
        String label = type + (validated ? " validated" : " unvalidated");
        try {
            String active = networkLabel(cm.getActiveNetwork(), selected, cm);
            String bound = networkLabel(cm.getBoundNetworkForProcess(), selected, cm);
            String proxy = proxyLabel(cm.getDefaultProxy());
            boolean suspect = "VPN".equals(active) || "VPN".equals(bound) || "QuantumCat".equals(proxy);
            String details = label + " · app default " + active + "\nBinding " + bound
                    + (requested ? " (requested)" : "") + " · app proxy " + proxy
                    + (suspect ? "\nCheck routing. Android reports a VPN or QuantumCat’s proxy for this app." : "");
            if (handle == 0 || !details.equals(route)) {
                event(switch (active) {
                    case "none" -> Event.NO_DEFAULT;
                    case "selected" -> Event.SELECTED_DEFAULT;
                    case "VPN" -> Event.VPN_ROUTE;
                    default -> Event.OTHER_DEFAULT;
                });
                if (bound.equals("VPN") && !active.equals("VPN")) event(Event.VPN_ROUTE);
                event(switch (proxy) {
                    case "QuantumCat" -> Event.SELF_PROXY;
                    case "none" -> Event.NO_PROXY;
                    default -> Event.OTHER_PROXY;
                });
            }
            return details;
        } catch (RuntimeException ignored) {
            String details = label + " · app network details unavailable";
            if (handle == 0 || !details.equals(route)) event(Event.UNKNOWN_NETWORK);
            return details;
        }
    }

    synchronized void attach(long id, String cause, String network) {
        reason = cause;
        handle = id;
        since = SystemClock.elapsedRealtime();
        route = originalRoute = network;
        checking = false;
        status = "Starting qcat servers…";
    }

    synchronized void update(String text) { status = text; }

    synchronized boolean needsRefresh() {
        boolean requested = refreshRequested;
        refreshRequested = false;
        return requested;
    }

    synchronized void refresh(String network) { route = network; }

    // Sample before JNI releases the session. Keep one previous route so a
    // network transition or manual disconnect doesn't erase a failed attempt.
    synchronized void detach() {
        if (handle == 0) return;
        previous = sample(true);
        handle = 0;
    }

    synchronized void finish() {
        if (stopped) return;
        event(Event.STOPPED);
        finalLog = Bridge.timeline(timeline, true);
        stopped = true;
    }

    // A tap must apply to the route on screen. JNI rejects a stale handle
    // if a handoff or a disconnect occurred since the last UI refresh.
    record Report(String current, String previous, long handle, boolean checking, String events) {
        String copy() {
            String summary = previous.isEmpty() ? current : current + "\n\nLast route\n" + previous;
            return events.isEmpty() ? summary : summary + "\n\nEvent log · last 200 events\n" + events;
        }
    }

    // The live counters refresh each second. Only serialize the log for
    // an explicit view, refresh or copy, keeping the displayed snapshot stable.
    static Report report(boolean includeEvents) {
        Diagnostics d = latest;
        if (d == null) return new Report("QuantumCat " + BuildConfig.VERSION_NAME
                + "\nConnect once to see connection details.", "", 0, false, "");
        synchronized (d) {
            String title = "QuantumCat " + BuildConfig.VERSION_NAME + " · Android API " + android.os.Build.VERSION.SDK_INT;
            String header = title + "\n" + d.start + "\n\n";
            if (d.stopped) {
                String last = d.previous.isEmpty() ? "" : "\n\nLast route\n" + d.previous;
                return new Report(header + "VPN stopped" + last, "", 0, false, includeEvents ? d.finalLog : "");
            }
            d.refreshRequested = true;
            String current = d.handle == 0 ? d.status : d.sample(false);
            return new Report(header + current, d.previous,
                    d.handle, d.handle != 0 && d.checking, includeEvents ? Bridge.timeline(d.timeline, false) : "");
        }
    }

    private String sample(boolean closing) {
        long age = Math.max(0, SystemClock.elapsedRealtime() - since) / 1000;
        String heading = status + "\nRoute " + generation + " · " + age + "s · " + reason
                + "\nVPN exclusion requested\n" + route
                + (route.equals(originalRoute) ? "" : "\nAt start · " + originalRoute);
        String data = Bridge.diagnostics(handle);
        try {
            if (data != null) {
                JSONObject snapshot = new JSONObject(data);
                checking = snapshot.getString("Check").equals("Checking…");
                return heading + "\n\n" + describe(snapshot, closing);
            }
        } catch (JSONException ignored) {
            // No raw fallback. Diagnostics must never surface a native error.
        }
        return heading + "\nCounters unavailable";
    }

    static String describe(JSONObject s, boolean closing) throws JSONException {
        JSONArray peers = s.getJSONArray("Peers");
        StringBuilder servers = new StringBuilder();
        for (int i = 0; i < peers.length(); i++) {
            String phase = peers.getString(i);
            if (!phase.isEmpty()) {
                if (servers.length() > 0) servers.append(" · ");
                servers.append(i + 1).append(" ").append(phase);
            }
        }
        long accepted = s.getLong("Accepted"), attempts = s.getLong("Attempts");
        long waited = s.getLong("Waited"), resumed = s.getLong("Resumed"), expired = s.getLong("NoPeer");
        long opened = s.getLong("Opened"), sent = s.getLong("Sent"), received = s.getLong("Received");
        long direct = s.getLong("Direct"), code = s.getLong("LastStatus");
        String signal;
        if (accepted == 0) signal = s.getLong("In") == 0 ? "No packets reached the VPN."
                : "Packets arrived. No local TCP connection accepted.";
        else if (expired == accepted) signal = "No route became ready within 5 seconds.";
        else if (!closing && waited > resumed + expired && attempts == 0 && direct <= 0)
            signal = "Waiting for a route before forwarding.";
        else if (s.getLong("Busy") == accepted) signal = "The local proxy was at capacity.";
        else if (direct > 0 && attempts == 0) signal = "Direct connections opened.";
        else if (attempts == 0) signal = "No connection attempted through a proxy server.";
        else if (opened == 0) signal = "No proxy connection opened on port 4750.";
        else if (sent == 0) signal = "Proxy opened. No request bytes sent yet.";
        else if (received == 0) signal = "Request sent. No reply delivered yet.";
        else signal = "Proxy replies reached the local connection.";
        String check = s.getString("Check");
        if (closing && check.equals("Checking…")) check = "Interrupted";
        return "This route · " + signal
                + "\nVPN packets · in " + s.getLong("In") + " · out " + s.getLong("Out")
                + " · oversized " + s.getLong("Oversize")
                + "\nLocal TCP · SYN " + s.getLong("SYN") + " · accepted " + accepted
                + "\nBusy " + s.getLong("Busy") + " · no route " + expired
                + (direct < 0 ? "" : " · direct " + direct)
                + "\nRoute wait · queued " + waited + " · resumed " + resumed + " · timed out " + expired
                + "\n\nqcat servers · " + (servers.length() == 0 ? "starting" : servers)
                + "\nPort 4750 · attempts " + attempts + " · opened " + opened
                + "\nTimeouts " + s.getLong("Timeouts") + " · other failures " + s.getLong("Failed")
                + "\nStreams · sent " + sent + " · replied " + received
                + (closing ? " · active before stop " : " · active ") + s.getLong("ProxyActive")
                + "\nProxy bytes · sent " + s.getLong("SentBytes") + " · received " + s.getLong("ReceivedBytes")
                + "\nLast attempt " + slot(s.getLong("LastAttempt"), attempts)
                + " · last open " + slot(s.getLong("LastOpened"), opened)
                + "\nLast observed proxy HTTP status " + (code == 0 ? "—" : code)
                + "\n\nHTTPS check · " + (check.isEmpty() ? "not run" : check);
    }

    private static String slot(long n, long count) {
        return count == 0 ? "—" : n == 0 ? "home" : "#" + n;
    }
}
