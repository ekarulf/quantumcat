package com.quantumcat.smokescreen;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ServiceInfo;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.ProxyInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.ParcelFileDescriptor;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;
import org.json.JSONObject;
import com.quantumcat.smokescreen.Diagnostics.Event;

/** One VPN route for the proxy. Chrome policy controls the disconnected state. */
public final class TunnelService extends VpnService {
    static final String PROXY = "198.18.47.50";
    private static final String LOCAL = "198.18.47.49";
    private static final String CHANNEL = "tunnel";
    private static final int NOTIFICATION = 4750;
    private static final String STOP = "dev.qcat.smokescreen.STOP";
    private static final String ENABLE_WIFI = "dev.qcat.smokescreen.ENABLE_WIFI";
    private static final String AFTER_BOOT = "dev.qcat.smokescreen.AFTER_BOOT";
    private static volatile boolean active, locked, recognizeWifi;
    private static volatile String message = "Disconnected";
    private static volatile long directCount = -1;

    static boolean running(Context context) { return active; }
    static boolean canStop(Context context) { return !locked; }
    static String status(Context context) { return message; }
    static long directConnections() { return directCount; }
    static boolean checkingWifi() { return recognizeWifi; }
    static void enableWifi(Context context) {
        if (active && !recognizeWifi) {
            context.startService(new Intent(context, TunnelService.class).setAction(ENABLE_WIFI));
        }
    }
    static void start(Context context) {
        start(context, false, false);
    }
    static void start(Context context, boolean wifi, boolean remember) {
        context.startForegroundService(new Intent(context, TunnelService.class)
                .putExtra("wifi", wifi).putExtra("remember", remember));
    }
    static void startAfterBoot(Context context) {
        context.startForegroundService(new Intent(context, TunnelService.class).setAction(AFTER_BOOT));
    }
    static void stop(Context context) {
        if (active && !locked) context.startService(new Intent(context, TunnelService.class).setAction(STOP));
    }

    private Handler work;
    private RouteStart routeStart;
    private ConnectivityManager networks;
    private NotificationManager notices;
    private volatile boolean closing;
    private boolean listening, bootSession;
    private Diagnostics diagnostics;
    // Only the worker touches the following fields.
    private ParcelFileDescriptor tunnel;
    private long session;
    private Network current;
    private boolean portal, validated;
    private int total;
    private boolean hasHome;
    private boolean bound, requestBind, startedOnTrustedWifi, rememberWhenConnected;
    private BooleanSupplier wifiCheck;

    private final BroadcastReceiver restrictions = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            work.post(() -> {
                diagnostics.event(Event.POLICY);
                if (bootSession && !bootPolicyValid()) {
                    diagnostics.event(Event.BOOT_DISABLED);
                    getMainExecutor().execute(() -> shutdown("Disconnected"));
                } else {
                    restart("policy changed");
                }
            });
        }
    };

    // The VPN itself can become Android's default during a portal login.
    // Watch physical networks independently so the validated event isn't lost.
    private final Map<Network, NetworkCapabilities> physical = new LinkedHashMap<>();
    private final LinkHistory links = new LinkHistory();

    // Android may send a network's initial link properties while a different
    // network is selected. Keep that baseline without restarting the active
    // route or reporting changes to an unrelated network.
    static final class LinkHistory {
        private final Map<Network, LinkProperties> latest = new HashMap<>();

        boolean changed(Network network, LinkProperties next, Network selected, Diagnostics diagnostics) {
            LinkProperties previous = latest.put(network, next);
            return network.equals(selected) && diagnostics.linkChanged(previous, next);
        }

        void lost(Network network) { latest.remove(network); }
    }

    private void selectNetwork() {
        if (closing) return;
        Network selected = null;
        int best = -1;
        Network systemDefault = networks.getActiveNetwork();
        for (Map.Entry<Network, NetworkCapabilities> entry : physical.entrySet()) {
            NetworkCapabilities caps = entry.getValue();
            int score = entry.getKey().equals(systemDefault) ? 16 : 0;
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 8;
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) score += 4;
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) score += 2;
            if (entry.getKey().equals(current)) score++;
            if (score > best) {
                selected = entry.getKey();
                best = score;
            }
        }
        NetworkCapabilities caps = physical.get(selected);
        boolean login = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL);
        boolean online = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        if (Objects.equals(selected, current) && login == portal && online == validated) return;
        boolean changed = !Objects.equals(selected, current);
        String reason = changed ? "network selected" : login != portal ? "sign-in changed" : "validation changed";
        current = selected;
        portal = login;
        validated = online;
        if (caps != null) {
            if (changed) {
                diagnostics.event(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? Event.WIFI
                        : caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ? Event.ETHERNET
                        : caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? Event.CELLULAR : Event.OTHER);
            }
            diagnostics.event(online ? Event.VALIDATED : Event.UNVALIDATED);
        }
        restart(reason);
    }

    private final ConnectivityManager.NetworkCallback changes = new ConnectivityManager.NetworkCallback() {
        @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
            if (closing || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return;
            physical.put(network, caps);
            selectNetwork();
        }
        @Override public void onLinkPropertiesChanged(Network network, LinkProperties next) {
            if (!closing && links.changed(network, next, current, diagnostics)) restart("link changed");
        }
        @Override public void onLost(Network network) {
            links.lost(network);
            physical.remove(network);
            selectNetwork();
        }
    };

    @Override public void onCreate() {
        super.onCreate();
        networks = getSystemService(ConnectivityManager.class);
        notices = getSystemService(NotificationManager.class);
        notices.createNotificationChannel(new NotificationChannel(CHANNEL, "VPN status",
                NotificationManager.IMPORTANCE_LOW));
        work = TunnelWorker.acquire();
        routeStart = new RouteStart(work, this::startRoute);
    }

    private boolean enableLocationType(int type) {
        try {
            if (getSystemService(LocationManager.class).isLocationEnabled()
                    && checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION)
                    == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                startForeground(NOTIFICATION, notification(message),
                        type | ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION);
                return true;
            }
        } catch (RuntimeException unavailable) {
            // The activity may have left the foreground while starting the service.
        }
        return false;
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        locked = isLockdownEnabled() || isAlwaysOn();
        if (intent != null && STOP.equals(intent.getAction()) && !locked) {
            if (diagnostics != null) diagnostics.event(Event.DISCONNECT);
            shutdown("Disconnected");
            return START_NOT_STICKY;
        }
        int type = Build.VERSION.SDK_INT >= 34 ? ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED : 0;
        // An OS-started VPN can acquire the location service type later, but
        // only after a user action in the visible app. Keep the TUN in place.
        boolean enable = intent != null && ENABLE_WIFI.equals(intent.getAction());
        if (closing) return START_NOT_STICKY;
        if (listening) {
            if (enable && !recognizeWifi) {
                recognizeWifi = enableLocationType(type);
                if (recognizeWifi) {
                    diagnostics.event(Event.RECOGNITION);
                    work.post(() -> restart("Wi-Fi recognition enabled"));
                }
                else android.widget.Toast.makeText(this, "Turn on Location and check Wi-Fi permissions.",
                        android.widget.Toast.LENGTH_LONG).show();
            }
            return bootSession ? START_NOT_STICKY : START_STICKY;
        }
        // If the prior service died before this tap arrived, don't resurrect a
        // manual VPN. A system-managed VPN starts normally without location.
        if (enable && !locked) {
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        bootSession = intent != null && AFTER_BOOT.equals(intent.getAction());
        Event origin = bootSession ? Event.BOOT : isAlwaysOn() ? Event.ALWAYS_ON
                : intent == null ? Event.RESTART : Event.MANUAL;
        diagnostics = new Diagnostics(origin, isAlwaysOn(), isLockdownEnabled());
        boolean remember = intent != null && intent.getBooleanExtra("remember", false);
        try {
            if (bootSession) startForeground(NOTIFICATION, notification("Starting VPN…"), type);
            if (bootSession && (locked || !BootReceiver.canPrepare(this))) {
                diagnostics.event(Event.SKIPPED);
                shutdown("Disconnected");
                return START_NOT_STICKY;
            }
            if (prepare(this) != null) {
                diagnostics.event(Event.NEED_CONSENT);
                shutdown("Open QuantumCat to approve the VPN");
                return START_NOT_STICKY;
            }
            message = "Starting VPN…";
            recognizeWifi = !bootSession && !enable && intent != null && intent.getBooleanExtra("wifi", false)
                    && enableLocationType(type);
            if (!bootSession && !recognizeWifi) startForeground(NOTIFICATION, notification(message), type);
        } catch (RuntimeException unavailable) {
            diagnostics.event(Event.START_FAILED);
            shutdown("Open QuantumCat to connect");
            return START_NOT_STICKY;
        }
        active = true;
        IntentFilter filter = new IntentFilter(Intent.ACTION_APPLICATION_RESTRICTIONS_CHANGED);
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(restrictions, filter, RECEIVER_NOT_EXPORTED);
        else registerReceiver(restrictions, filter);
        listening = true;
        work.post(() -> {
            if (closing) return;
            try {
                if (bootSession && !bootPolicyValid()) {
                    diagnostics.event(Event.BOOT_DISABLED);
                    getMainExecutor().execute(() -> shutdown("Disconnected"));
                    return;
                }
                // Keep the route installed even if qcat is offline or a login
                // is pending. The OS owns the captive-portal sign-in window.
                tunnel = new Builder().setSession(getString(R.string.app_name))
                        .setMtu(1280).addAddress(LOCAL, 32).addRoute(PROXY, 32)
                        .setHttpProxy(ProxyInfo.buildDirectProxy(PROXY, 4750))
                        .addDisallowedApplication(getPackageName())
                        .setConfigureIntent(openApp()).setBlocking(false).establish();
                if (tunnel == null) throw new IOException();
                diagnostics.event(Event.ESTABLISHED);
                update("Waiting for a network");
                networks.registerNetworkCallback(new NetworkRequest.Builder()
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        .build(), changes, work);
                rememberWhenConnected = remember && !bootSession;
            } catch (Exception failure) {
                diagnostics.event(Event.START_FAILED);
                getMainExecutor().execute(() -> shutdown("Couldn’t start the VPN. Check VPN permissions."));
            }
        });
        return bootSession ? START_NOT_STICKY : START_STICKY;
    }

    private boolean bootPolicyValid() {
        try {
            Profile.Selection settings = Profile.selection(this);
            if (!settings.connectOnBoot()) return false;
            Bridge.describe(settings.json);
            return true;
        } catch (IOException | RuntimeException unavailable) {
            return false;
        }
    }

    private void restart(String reason) {
        work.removeCallbacks(check);
        if (closing || tunnel == null) return;
        // Revoke the old network and direct permissions immediately. Only
        // delay creation of the replacement. Keep the same VPN interface so
        // early SYNs can queue while Android reports validation and routes.
        stopSession();
        if (current == null) {
            routeStart.cancel();
            diagnostics.event(Event.NO_NETWORK);
            update("Waiting for a network");
            return;
        }
        if (portal) {
            routeStart.cancel();
            diagnostics.event(Event.PORTAL);
            update("Sign in using the Wi-Fi prompt. QuantumCat will retry.");
            return;
        }
        if (!routeStart.pending()) {
            diagnostics.event(Event.SETTLING);
            update("Connecting to servers…");
        }
        routeStart.schedule(reason);
    }

    private void startRoute(String reason) {
        if (closing || tunnel == null || current == null || portal) return;
        String servers;
        Profile.Selection settings;
        try {
            settings = Profile.selection(this);
            if (!settings.connectOnBoot()) {
                rememberWhenConnected = false;
                if (bootSession) {
                    diagnostics.event(Event.BOOT_DISABLED);
                    getMainExecutor().execute(() -> shutdown("Disconnected"));
                    return;
                }
            }
            servers = settings.json;
            String description = Bridge.describe(servers);
            total = description.split("\\n").length;
            hasHome = description.contains("\nHome · ");
        } catch (IOException | IllegalArgumentException invalid) {
            diagnostics.event(Event.CONFIG_ERROR);
            if (bootSession) {
                getMainExecutor().execute(() -> shutdown("Disconnected"));
                return;
            }
            update("Proxy unavailable. Check the server settings.");
            work.postDelayed(check, 15000);
            return;
        }
        byte[] seed = null;
        try {
            seed = Profile.existingSeed(this);
            if (closing) return;
            final Network selected = current;
            Set<String> approved = Profile.directDevices(settings.policy);
            requestBind = false;
            if (hasHome && !approved.isEmpty()
                    && approved.contains(new JSONObject(Bridge.publicPeer(seed)).getString("PeerID"))) {
                try {
                    requestBind = validated && selected.equals(networks.getActiveNetwork());
                    bound = requestBind && networks.bindProcessToNetwork(selected);
                } catch (RuntimeException unavailable) {
                    bound = false;
                }
                if (!bound) {
                    // Without a single usable network keep only filtered peers.
                    servers = settings.policy.getString("servers", "");
                    total = Bridge.describe(servers).split("\\n").length;
                    hasHome = false;
                } else if (recognizeWifi) {
                    Set<String> names = TrustedWifi.names(settings.policy);
                    if (names != null) {
                        wifiCheck = () -> !closing && TrustedWifi.allowed(this, selected, names);
                        startedOnTrustedWifi = wifiCheck.getAsBoolean();
                    }
                }
            }
            diagnostics.event(bound ? Event.BOUND : requestBind ? Event.BIND_FAILED : Event.UNBOUND);
            String network = diagnostics.network(networks, selected, physical.get(selected), validated, requestBind);
            diagnostics.startRoute();
            session = Bridge.start(seed, servers, PROXY, tunnel.getFd(),
                    bound ? selected.getNetworkHandle() : 0, startedOnTrustedWifi ? wifiCheck : null,
                    diagnostics.timeline);
            diagnostics.attach(session, reason, network);
            check.run();
        } catch (IllegalArgumentException invalid) {
            diagnostics.event(Event.CONFIG_ERROR);
            stopSession();
            update("Proxy unavailable. Check the server settings.");
        } catch (Exception unavailable) {
            diagnostics.event(Event.KEY_ERROR);
            stopSession();
            update("Unlock this device to use its identity.");
            work.postDelayed(check, 5000);
        } finally {
            if (seed != null) Arrays.fill(seed, (byte) 0);
        }
    }

    private final Runnable check = new Runnable() {
        @Override public void run() {
            if (closing) return;
            if (session == 0) {
                diagnostics.event(Event.RETRY);
                restart("retry");
                return;
            }
            if (diagnostics.needsRefresh()) {
                diagnostics.refresh(diagnostics.network(networks, current, physical.get(current), validated, requestBind));
            }
            int count = Bridge.ready(session);
            if (count < 0) {
                diagnostics.event(Event.SESSION_ERROR);
                stopSession();
                update("Reconnecting…");
                work.postDelayed(this, 3000);
                return;
            }
            boolean home = hasHome && Bridge.homeReady(session);
            // Native startup publishes Wi-Fi eligibility before the first
            // direct count. Read the ready marker first so we cannot combine
            // an earlier, uninitialized Wi-Fi flag with a later count.
            long opened = Bridge.directCount(session);
            boolean wifi = Bridge.wifiReady(session);
            // ARC can keep a network handle across a Wi-Fi change. A retired
            // grant is only re-established by a new session with fresh checks.
            if (wifiCheck != null && (startedOnTrustedWifi != wifiCheck.getAsBoolean()
                    || (startedOnTrustedWifi && !wifi && opened >= 0))) {
                long expected = session;
                work.postDelayed(() -> {
                    if (session == expected && !closing) {
                        diagnostics.event(Event.APPROVAL);
                        restart("Wi-Fi approval changed");
                    }
                }, 200);
                return;
            }
            if (rememberWhenConnected && (count > 0 || (wifi && opened >= 0))) {
                rememberWhenConnected = false;
                if (bootPolicyValid()) BootReceiver.recordManualStart(TunnelService.this);
            }
            directCount = home || wifi ? opened : -1;
            int eligible = hasHome && !home ? total - 1 : total;
            // The home state and count can change between native reads.
            if (wifi && opened >= 0) {
                diagnostics.mode(Event.WIFI_DIRECT);
                update("Connected · Trusted Wi-Fi · Direct");
            } else if (count <= eligible) {
                diagnostics.mode(count == 0 ? Event.WAITING : !home ? Event.REMOTE_PROXY
                        : opened >= 0 ? Event.HOME_DIRECT : Event.HOME_PROXY);
                update(count == 0 ? (validated ? "Connecting to servers…" : "Check for a Wi-Fi sign-in prompt")
                        : routeStatus(count, eligible, home, opened));
            }
            work.postDelayed(this, 1500);
        }
    };

    static String routeStatus(int count, int eligible, boolean home, long opened) {
        if (home && opened >= 0) return "Connected · Home · Direct";
        return "Connected · " + count + " of " + eligible + (eligible == 1 ? " server" : " servers")
                + (home ? " · Home preferred" : " · qcat proxy");
    }

    private void stopSession() {
        directCount = -1;
        if (session != 0) {
            diagnostics.detach();
            Bridge.stop(session);
            diagnostics.endRoute();
        }
        session = 0;
        wifiCheck = null;
        startedOnTrustedWifi = false;
        if (bound) {
            networks.bindProcessToNetwork(null);
            bound = false;
        }
    }

    private PendingIntent openApp() {
        return PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE);
    }

    private Notification notification(String text) {
        return new Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.notification)
                .setContentTitle(getString(R.string.app_name)).setContentText(text)
                .setContentIntent(openApp()).setOngoing(true).setOnlyAlertOnce(true).build();
    }

    private void update(String text) {
        diagnostics.update(text);
        getMainExecutor().execute(() -> {
            if (closing || text.equals(message)) return;
            message = text;
            notices.notify(NOTIFICATION, notification(text));
        });
    }

    private void shutdown(String text) {
        if (closing) return;
        closing = true;
        active = locked = recognizeWifi = false;
        directCount = -1;
        message = text;
        if (listening) unregisterReceiver(restrictions);
        TunnelWorker.release(work, () -> {
            routeStart.cancel();
            work.removeCallbacks(check);
            try { networks.unregisterNetworkCallback(changes); }
            catch (IllegalArgumentException notRegistered) { /* Startup was interrupted. */ }
            stopSession();
            if (tunnel != null) {
                try { tunnel.close(); } catch (IOException ignored) {}
                tunnel = null;
            }
            if (diagnostics != null) diagnostics.finish();
        });
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override public void onRevoke() {
        getMainExecutor().execute(() -> {
            if (diagnostics != null) diagnostics.event(Event.REVOKED);
            shutdown("VPN permission was revoked");
        });
    }

    @Override public void onDestroy() {
        shutdown("Disconnected");
        super.onDestroy();
    }
}
