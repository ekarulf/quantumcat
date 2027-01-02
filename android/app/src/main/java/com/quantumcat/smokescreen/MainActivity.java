package com.quantumcat.smokescreen;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final int PUBLIC_FILE = 1, SERVER_FILES = 2, VPN_PERMISSION = 3, ALERTS = 4, WIFI_NAME = 5;
    private static final int INK = 0xFF14293B, MUTED = 0xFF466173, TEAL = 0xFF006B67;
    private static final int WHITE = 0xFFFFFFFF, MINT = 0xFF81ECDA, SKY = 0xFFF1F6F8;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private TextView status, identity, serverList, guidance, source, routeDetail, wifiInfo, startupPolicy;
    private Button toggle, export, choose, importLink, serverQR, notifications, wifiPermission;
    private boolean busy, configured, managed, checkingRegistration;
    private boolean connectOnBoot, rememberOnConsent;
    private String localId = "";
    private Set<String> wifiDevices = Collections.emptySet();
    private boolean foreground;
    private AlertDialog diagnosticsDialog, eventDialog, discoveryDialog;
    private long activePairing;
    private Diagnostics.Report eventSnapshot;
    private TextView diagnosticsText, previousRoute;
    private Diagnostics.Report report;
    private Button testServers;

    private final BroadcastReceiver policyChanged = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            cancelPairing();
            refresh();
        }
    };

    private final Runnable poll = new Runnable() {
        @Override public void run() {
            render();
            if (foreground) main.postDelayed(this, 1000);
        }
    };

    @Override protected void onCreate(Bundle savedState) {
        super.onCreate(savedState);
        rememberOnConsent = savedState != null && savedState.getBoolean("rememberOnConsent");
        buildPage();
        render();
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("rememberOnConsent", rememberOnConsent);
        super.onSaveInstanceState(state);
    }

    @Override protected void onResume() {
        super.onResume();
        foreground = true;
        IntentFilter filter = new IntentFilter(Intent.ACTION_APPLICATION_RESTRICTIONS_CHANGED);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(policyChanged, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(policyChanged, filter);
        }
        refresh();
        poll.run();
    }

    @Override protected void onPause() {
        foreground = false;
        cancelPairing();
        unregisterReceiver(policyChanged);
        main.removeCallbacks(poll);
        super.onPause();
    }

    @Override protected void onDestroy() {
        if (discoveryDialog != null) discoveryDialog.dismiss();
        if (eventDialog != null) eventDialog.dismiss();
        if (diagnosticsDialog != null) diagnosticsDialog.dismiss();
        // Let an in-flight key creation finish its atomic write across resizes.
        worker.shutdown();
        super.onDestroy();
    }

    private void post(Runnable action) {
        main.post(() -> {
            if (!isFinishing() && !isDestroyed()) action.run();
        });
    }

    private String publicPeer() throws Exception {
        byte[] seed = Profile.seed(this);
        try {
            return Bridge.publicPeer(seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    private void refresh() {
        boolean needKey = localId.isEmpty();
        wifiDevices = Collections.emptySet();
        worker.execute(() -> {
            if (needKey) {
                try {
                    String id = new JSONObject(publicPeer()).getString("PeerID");
                    post(() -> {
                        identity.setText(id);
                        localId = id;
                        render();
                    });
                } catch (Exception e) {
                    post(() -> identity.setText(R.string.key_unavailable));
                }
            }
            try {
                Profile.Selection saved = Profile.selection(this);
                String description;
                boolean valid = false;
                if (saved.json.isEmpty()) {
                    description = saved.managed ? "Waiting for the administrator’s settings."
                            : "Choose server files or paste a discovery link from your administrator.";
                } else {
                    try {
                        description = Bridge.describe(saved.json).replace(" qpeer:", "\nqpeer:");
                        valid = true;
                    } catch (IllegalArgumentException invalid) {
                        description = saved.managed ? "Ask your administrator to check the server list."
                                : "Choose valid server files to replace this list.";
                    }
                }
                String message = description;
                boolean ready = valid;
                Set<String> allowed = ready && saved.managed && description.contains("\nHome · ")
                        && TrustedWifi.configured(saved.policy)
                        ? Profile.directDevices(saved.policy) : Collections.emptySet();
                post(() -> {
                    connectOnBoot = ready && saved.connectOnBoot();
                    showServers(saved.managed, ready, message, allowed);
                });
            } catch (Exception e) {
                post(() -> {
                    connectOnBoot = false;
                    showServers(true, false, "Couldn’t read server settings. Reopen the app to try again.",
                            Collections.emptySet());
                });
            }
        });
    }

    private void showServers(boolean locked, boolean ready, String message, Set<String> allowed) {
        managed = locked;
        configured = ready;
        wifiDevices = allowed;
        source.setText(managed ? "Managed" : "Local setup");
        startupPolicy.setVisibility(managed && ready ? View.VISIBLE : View.GONE);
        startupPolicy.setText(connectOnBoot ? R.string.startup_on : R.string.startup_off);
        serverList.setTypeface(ready ? Typeface.MONOSPACE : Typeface.DEFAULT);
        serverList.setTextSize(ready ? 13 : 15);
        serverList.setText(message);
        choose.setVisibility(managed ? View.GONE : View.VISIBLE);
        choose.setText(ready ? "Replace servers" : "Choose server files");
        importLink.setVisibility(managed ? View.GONE : View.VISIBLE);
        serverQR.setVisibility(!managed && ready ? View.VISIBLE : View.GONE);
        if (managed && discoveryDialog != null) discoveryDialog.dismiss();
        render();
    }

    private void render() {
        if (diagnosticsDialog != null) refreshDiagnostics();
        boolean hasKey = !localId.isEmpty();
        boolean running = TunnelService.running(this);
        boolean enforced = running && !TunnelService.canStop(this);
        String message = TunnelService.status(this);
        if (!running && !hasKey) message = "Device identity required";
        else if (!running && !configured) message = "Finish setup to connect";
        if (!status.getText().toString().equals(message)) status.setText(message);
        long opened = TunnelService.directConnections();
        String detail = running && opened >= 0
                ? "Direct connections this session · " + opened
                : "Chrome proxy  ·  " + TunnelService.PROXY + ":4750";
        if (!routeDetail.getText().toString().equals(detail)) routeDetail.setText(detail);
        String action = enforced ? "Always on" : running ? "Disconnect" : "Connect";
        if (!toggle.getText().toString().equals(action)) toggle.setText(action);
        toggle.setEnabled(running ? !enforced : hasKey && configured && !busy);
        boolean offerAlerts = running && Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED;
        notifications.setVisibility(offerAlerts ? View.VISIBLE : View.GONE);
        boolean wifi = wifiEligible();
        boolean granted = wifi && preciseGranted();
        wifiInfo.setVisibility(wifi ? View.VISIBLE : View.GONE);
        boolean resume = running && granted && !TunnelService.checkingWifi();
        wifiPermission.setVisibility(wifi && (!granted || resume) ? View.VISIBLE : View.GONE);
        if (wifi) {
            String info = resume
                    ? "The VPN started without checking Wi-Fi names. Enable recognition for this session "
                            + "to use approved names. This can briefly interrupt connections."
                    : granted
                    ? "Wi-Fi recognition needs Location turned on and ChromeOS to share the network name. "
                            + "An exact match allows direct browsing. Other networks can copy that name."
                    : "Optional Wi-Fi recognition lets this device browse directly on a matching network. "
                            + "Otherwise QuantumCat uses the qcat proxy unless it verifies the home server.";
            if (!wifiInfo.getText().toString().equals(info)) wifiInfo.setText(info);
        }
        choose.setEnabled(!managed && !running && !busy);
        importLink.setEnabled(!managed && !running && !busy);
        serverQR.setEnabled(!managed && configured && !busy);
        export.setEnabled(hasKey && !busy);
        String notice = managed ? "Your administrator manages this list."
                : checkingRegistration ? "Verifying the server registration…"
                : running ? "Disconnect before replacing servers."
                : "Compare codes for invitations. Verify server IDs for public links and files.";
        if (!guidance.getText().toString().equals(notice)) guidance.setText(notice);
    }

    private void changeConnection() {
        try {
            if (TunnelService.running(this)) {
                if (TunnelService.canStop(this)) TunnelService.stop(this);
            } else {
                String direct = wifiEligible()
                        ? "Sites can open directly when QuantumCat verifies the home server or, with your permission, "
                                + "the Wi-Fi name exactly matches your administrator’s list. Another network can copy that name."
                        : "On approved devices, sites can open directly while the local home server is verified.";
                boolean remember = connectOnBoot;
                String startup = remember ? "Your administrator has enabled automatic startup. "
                        + "After you connect, QuantumCat will try again when Android next starts. "
                        + "You can disconnect for the rest of a session.\n\n" : "";
                new AlertDialog.Builder(this)
                        .setTitle("Connect to QuantumCat?")
                        .setMessage(startup + "QuantumCat uses an Android VPN for Chrome’s configured web proxy. "
                                + direct + " Otherwise the VPN sends requests to a qcat server over an encrypted connection.\n\n"
                                + "Server operators can see destination names and unencrypted HTTP content. "
                                + "Other apps may use their own connection.")
                        .setNegativeButton("Cancel", null)
                        .setPositiveButton("Continue", (dialog, which) -> prepareVpn(remember))
                        .show();
            }
            render();
        } catch (RuntimeException unavailable) {
            tell("Couldn’t change the VPN. Check the device’s VPN settings.");
        }
    }

    private void prepareVpn(boolean remember) {
        if (!configured || TunnelService.running(this)) return;
        try {
            Intent consent = VpnService.prepare(this);
            if (consent == null) TunnelService.start(this, wifiEligible() && preciseGranted(), remember);
            else {
                rememberOnConsent = remember;
                startActivityForResult(consent, VPN_PERMISSION);
            }
        } catch (RuntimeException unavailable) {
            tell("Couldn’t request the VPN. Check the device’s VPN settings.");
        }
    }

    private boolean wifiEligible() {
        return !localId.isEmpty() && wifiDevices.contains(localId);
    }

    private boolean preciseGranted() {
        return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }

    private void explainWifiAccess() {
        if (!foreground || !wifiEligible()) return;
        if (preciseGranted()) {
            try {
                TunnelService.enableWifi(this);
            } catch (RuntimeException unavailable) {
                tell("Couldn’t enable Wi-Fi recognition. Check Location and try again.");
            }
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("Allow Wi-Fi name checks?")
                .setMessage("Android requires precise location permission to read the current Wi-Fi name. "
                        + "QuantumCat uses this permission only to compare the name on this device. "
                        + "It doesn’t request GPS coordinates or background location access.\n\n"
                        + "An exact match lets Chrome connect directly even when the home server is unavailable. "
                        + "Someone else can copy the network name.\n\n"
                        + "To opt in, choose Precise and While using the app. "
                        + "You can skip this and keep using the qcat proxy and home server verification.")
                .setNegativeButton("Skip", null)
                .setPositiveButton("Continue", (dialog, which) -> {
                    if (foreground && wifiEligible() && !preciseGranted()) {
                        requestPermissions(new String[]{Manifest.permission.ACCESS_COARSE_LOCATION,
                                Manifest.permission.ACCESS_FINE_LOCATION}, WIFI_NAME);
                    }
                })
                .show();
    }

    @Override public void onRequestPermissionsResult(int request, String[] names, int[] results) {
        super.onRequestPermissionsResult(request, names, results);
        if (request == WIFI_NAME) {
            tell(preciseGranted() ? (TunnelService.running(this)
                    ? "Tap Enable Wi-Fi recognition to use it for this session."
                    : "Connect QuantumCat to check the Wi-Fi name.")
                    : "Wi-Fi name matching is off. The qcat proxy and home server verification still work.");
        } else if (request == ALERTS && (results.length == 0 || results[0] != PackageManager.PERMISSION_GRANTED)) {
            tell("Alerts are off. Check Wi-Fi sign-in and proxy status in QuantumCat.");
        }
        render();
    }

    private void pick(boolean saving) {
        Intent picker = new Intent(saving ? Intent.ACTION_CREATE_DOCUMENT : Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE);
        if (saving) {
            picker.setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, "chromebook.qpeer");
        } else {
            picker.setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        }
        try {
            startActivityForResult(picker, saving ? PUBLIC_FILE : SERVER_FILES);
        } catch (RuntimeException unavailable) {
            tell("Couldn’t open the system file picker.");
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == VPN_PERMISSION) {
            boolean remember = rememberOnConsent;
            rememberOnConsent = false;
            if (result != RESULT_OK) {
                tell("VPN permission is required to connect.");
            } else {
                try {
                    TunnelService.start(this, wifiEligible() && preciseGranted(), remember);
                } catch (RuntimeException e) {
                    tell("Couldn’t start the VPN. Check device settings.");
                }
            }
        } else if (result == RESULT_OK && data != null) {
            if (request == PUBLIC_FILE && data.getData() != null) {
                Uri uri = data.getData();
                runFileTask("Couldn’t save the public identity.", () -> {
                    if (!"content".equals(uri.getScheme())) throw new IOException();
                    byte[] file = publicPeer().getBytes(StandardCharsets.UTF_8);
                    try (OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                        if (out == null) throw new IOException();
                        out.write(file);
                    }
                    return () -> tell("Public identity saved.");
                });
            } else if (request == SERVER_FILES) {
                runFileTask("Choose one to four valid .qpeer server files.", () -> {
                    ClipData clip = data.getClipData();
                    int count = clip == null ? 1 : clip.getItemCount();
                    if (count < 1 || count > 4) throw new IOException();
                    StringBuilder json = new StringBuilder("[");
                    for (int i = 0; i < count; i++) {
                        if (i > 0) json.append(',');
                        json.append(readServer(clip == null ? data.getData() : clip.getItemAt(i).getUri()));
                    }
                    String servers = json.append(']').toString();
                    String ids = Bridge.describe(servers);
                    return () -> confirm(servers, ids);
                });
            }
        }
    }

    private String readServer(Uri uri) throws IOException {
        if (uri == null || !"content".equals(uri.getScheme())) throw new IOException();
        try (InputStream input = getContentResolver().openInputStream(uri)) {
            if (input == null) throw new IOException();
            ByteArrayOutputStream content = new ByteArrayOutputStream();
            byte[] block = new byte[8192];
            int n;
            while ((n = input.read(block)) > 0) {
                if (content.size() + n > 128 * 1024) throw new IOException();
                content.write(block, 0, n);
            }
            return Bridge.importServer(content.toString("UTF-8"));
        }
    }

    private void importLink() {
        if (managed || TunnelService.running(this) || busy) return;
        EditText field = new EditText(this);
        field.setSingleLine();
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        field.setHint("https://discover.qcat.dev/peer/…");
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        if (Build.VERSION.SDK_INT >= 30) {
            field.setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO);
        }
        field.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        field.setSaveEnabled(false);
        LinearLayout body = group(LinearLayout.VERTICAL);
        body.setPadding(dp(24), dp(8), dp(24), 0);
        label(body, "Paste a server link or a private invitation from qcat pair. "
                + "Lookup sends the server ID to discover.qcat.dev. The directory and relay map provider see your IP address. "
                + "Only use invitations from a server you trust.\n\n"
                + "When you connect, QuantumCat checks stale relay maps without sending the server ID "
                + "or contacting discovery. If the check fails, it uses saved relays.", 15, MUTED, 0, false);
        body.addView(field, size(-1, 12));
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Add a server from a link")
                .setView(body)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Look up", null).create();
        discoveryDialog = dialog;
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            String link = field.getText().toString().trim();
            DiscoveryLink parsed;
            try {
                parsed = DiscoveryLink.parse(link);
            } catch (IllegalArgumentException invalid) {
                field.setError("Paste a complete discover.qcat.dev server link.");
                return;
            }
            field.setText("");
            dialog.dismiss();
            if (managed || TunnelService.running(this) || busy) return;
            checkingRegistration = !parsed.invitation;
            runFileTask("Couldn’t verify this server. Check the link and the server’s registration.", () -> {
                Profile.Selection saved = Profile.selection(this);
                if (saved.managed || TunnelService.running(this)) throw new IOException();
                if (!saved.json.isEmpty()) {
                    String[] current = Bridge.describe(saved.json).split("\n");
                    for (String line : current) {
                        if (line.endsWith(" " + parsed.peerID)) return () -> tell("This server is already saved.");
                    }
                    if (current.length >= 4) return () -> tell("Four servers are saved. Replace the list first.");
                }
                if (parsed.invitation) return () -> offerPairing(link, saved.json);
                String servers = DiscoveryLink.append(saved.json, Bridge.discover(parsed.peerID));
                String ids = Bridge.describe(servers);
                if (Profile.selection(this).managed) throw new IOException();
                return () -> confirm(servers, ids, true);
            });
        });
    }

    private void offerPairing(String link, String previous) {
        if (!foreground || managed || TunnelService.running(this)) return;
        if (localId.isEmpty()) {
            tell("Open QuantumCat again to load your device identity before pairing.");
            return;
        }
        discoveryDialog = new AlertDialog.Builder(this)
                .setTitle("Request access to this server?")
                .setMessage("Only continue if you trust this invitation. QuantumCat will verify the server "
                        + "and send it this device’s public identity under the name Chromebook. "
                        + "Compare all six digits. Once both sides confirm, QuantumCat saves the server without connecting.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Request pairing", (dialog, which) -> requestPairing(link, previous))
                .show();
    }

    private void cancelPairing() {
        if (activePairing == 0) return;
        Bridge.cancelPairing(activePairing);
        activePairing = 0;
        discoveryDialog.dismiss();
        busy = false;
        render();
    }

    private void requestPairing(String link, String previous) {
        if (!foreground || managed || TunnelService.running(this) || busy || localId.isEmpty()) return;
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Pair Chromebook")
                .setMessage("Verifying the invitation…")
                .setPositiveButton("Codes match", null)
                .setNegativeButton("Cancel", null).create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        discoveryDialog = dialog;
        long handle = Bridge.newPairing();
        activePairing = handle;
        busy = true;
        render();
        dialog.setOnDismissListener(ignored -> {
            if (activePairing == handle) cancelPairing();
        });
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(false);
        worker.execute(() -> {
            try {
                Profile.Selection saved = Profile.selection(this);
                if (saved.managed || !previous.equals(saved.json) || TunnelService.running(this)) throw new IOException();
                byte[] seed = Profile.existingSeed(this);
                try {
                    Bridge.requestPairing(handle, seed, link);
                } finally {
                    Arrays.fill(seed, (byte) 0);
                }
                String code = Bridge.pairingCode(handle);
                post(() -> showPairingCode(handle, dialog, code));
                // The native join returns a descriptor only after verifying the
                // invited server's signed approval of this specific request.
                String approved = Bridge.pairingServer(handle);
                post(() -> {
                    if (activePairing != handle || !dialog.isShowing()) return;
                    cancelPairing();
                    if (!foreground || managed || TunnelService.running(this)) return;
                    runFileTask("Pairing was approved, but this device couldn’t save the server.", () -> {
                        Profile.appendApproved(this, previous, approved);
                        return () -> {
                            refresh();
                            tell("Server paired.");
                        };
                    });
                });
            } catch (Exception error) {
                post(() -> {
                    if (activePairing == handle && dialog.isShowing()) {
                        cancelPairing();
                        tell("Pairing didn’t finish. Check the server’s peer list before retrying.");
                    }
                });
            } finally {
                Bridge.cancelPairing(handle);
            }
        });
    }

    private void showPairingCode(long handle, AlertDialog dialog, String code) {
        if (activePairing != handle || !dialog.isShowing()) return;
        String heading = "Verification code\n\n" + code + "\n\n";
        dialog.setMessage(heading + "Compare all six digits with the server. Cancel if they differ.");
        Button match = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        // Replace the default dismiss action. Keep the code and Cancel available
        // if the operator is still comparing the two screens.
        match.setOnClickListener(view -> {
            if (activePairing != handle || !dialog.isShowing() || !match.isEnabled()) return;
            match.setEnabled(false);
            if (!foreground || managed || TunnelService.running(this)) {
                cancelPairing();
                return;
            }
            if (!Bridge.confirmPairing(handle)) {
                cancelPairing();
                tell("This pairing request has ended. Ask for a new invitation.");
                return;
            }
            dialog.setMessage(heading + "Confirmed on this device. Waiting for the server…");
        });
        match.setEnabled(true);
    }

    private void chooseQR() {
        if (managed || busy) return;
        runFileTask("Couldn’t read the saved servers.", () -> {
            Profile.Selection saved = Profile.selection(this);
            if (saved.managed) throw new IOException();
            String[] servers = Bridge.describe(saved.json).split("\n");
            return () -> {
                if (managed) return;
                if (servers.length == 1) {
                    confirmQR(servers[0], 0);
                    return;
                }
                discoveryDialog = new AlertDialog.Builder(this)
                        .setTitle("Choose a server")
                        .setItems(servers, (dialog, index) -> confirmQR(servers[index], index))
                        .setNegativeButton("Cancel", null).show();
            };
        });
    }

    private void confirmQR(String server, int index) {
        if (managed) return;
        String name = server.substring(0, server.lastIndexOf(' '));
        String id = server.substring(server.lastIndexOf(' ') + 1);
        discoveryDialog = new AlertDialog.Builder(this)
                .setTitle("Show QR for " + name + "?")
                .setMessage("QuantumCat will send this server ID to discover.qcat.dev to verify "
                        + "the current registration against your saved keys. The directory and relay map provider see your IP address.\n\n" + id)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Verify and show", (dialog, which) -> prepareQR(name, id, index))
                .show();
    }

    private void prepareQR(String name, String id, int index) {
        if (managed || busy) return;
        checkingRegistration = true;
        runFileTask("No matching registration. Check that the server is running with --discover.", () -> {
            Profile.Selection saved = Profile.selection(this);
            if (saved.managed) throw new IOException();
            String pin = new JSONArray(saved.json).getJSONObject(index).toString();
            String link = DiscoveryLink.forServer(id);
            byte[] bytes = Bridge.serverQR(id, pin);
            Bitmap image = BitmapFactory.decodeByteArray(bytes, 0, bytes.length);
            if (image == null || Profile.selection(this).managed) throw new IOException();
            return () -> showQR(name, link, image);
        });
    }

    private void showQR(String name, String link, Bitmap image) {
        if (managed) return;
        ScrollView scroll = new ScrollView(this);
        LinearLayout body = group(LinearLayout.VERTICAL);
        body.setPadding(dp(22), dp(8), dp(22), dp(12));
        scroll.addView(body);
        ImageView code = new ImageView(this);
        code.setImageBitmap(image);
        code.setContentDescription("Server discovery QR code");
        code.setAdjustViewBounds(true);
        code.setMaxHeight(dp(320));
        code.setScaleType(ImageView.ScaleType.FIT_CENTER);
        body.addView(code, size(-1, 0));
        TextView url = label(body, link, 13, INK, 8, false);
        url.setTypeface(Typeface.MONOSPACE);
        url.setTextIsSelectable(true);
        label(body, "This code works while the server is registered with discover.qcat.dev. "
                + "Your administrator must still authorize the new device.", 15, MUTED, 12, false);
        discoveryDialog = new AlertDialog.Builder(this)
                .setTitle(name)
                .setView(scroll)
                .setNeutralButton("Copy link", (dialog, which) -> {
                    if (!managed) getSystemService(ClipboardManager.class)
                            .setPrimaryClip(ClipData.newPlainText("Server link", link));
                })
                .setPositiveButton("Close", null).show();
    }

    private void confirm(String servers, String ids) {
        confirm(servers, ids, false);
    }

    private void confirm(String servers, String ids, boolean appending) {
        if (managed || TunnelService.running(this)) {
            tell("Server changes are unavailable while connected or managed.");
            return;
        }
        String prompt = "Compare every ID with your administrator’s copy. Only save exact matches.";
        if (configured) prompt += appending ? " This adds the last server to your list."
                : " This replaces the entire saved list.";
        new AlertDialog.Builder(this)
                .setTitle("Verify server IDs")
                .setMessage(prompt + "\n\n" + ids.replace("\n", "\n\n").replace(" qpeer:", "\nqpeer:"))
                .setNegativeButton("Cancel", null)
                .setPositiveButton("IDs match · Save", (dialog, which) ->
                        runFileTask("Couldn’t save the list. Check VPN and management settings.", () -> {
                            Profile.save(this, servers);
                            return this::refresh;
                        }))
                .show();
    }

    private void runFileTask(String error, Callable<Runnable> operation) {
        busy = true;
        render();
        worker.execute(() -> {
            try {
                post(operation.call());
            } catch (Exception e) {
                post(() -> tell(error));
            } finally {
                post(() -> {
                    busy = false;
                    checkingRegistration = false;
                    render();
                });
            }
        });
    }

    private void tell(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    private void refreshDiagnostics() {
        report = Diagnostics.report(false);
        if (!report.current().contentEquals(diagnosticsText.getText())) diagnosticsText.setText(report.current());
        String last = report.previous().isEmpty() ? "" : "Last route\n" + report.previous();
        if (!last.contentEquals(previousRoute.getText())) previousRoute.setText(last);
        previousRoute.setVisibility(last.isEmpty() ? View.GONE : View.VISIBLE);
        testServers.setText(report.checking() ? "Checking…" : "Check HTTPS");
        testServers.setEnabled(!report.checking());
        testServers.setVisibility(report.handle() == 0 ? View.GONE : View.VISIBLE);
    }

    private void copyDiagnostics(Diagnostics.Report snapshot) {
        if (snapshot == null) return;
        getSystemService(ClipboardManager.class).setPrimaryClip(
                ClipData.newPlainText("QuantumCat diagnostics", snapshot.copy()));
        if (Build.VERSION.SDK_INT < 33) tell("Report copied.");
    }

    private void showEvents() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout body = group(LinearLayout.VERTICAL);
        body.setPadding(dp(22), dp(8), dp(22), dp(10));
        scroll.addView(body, -1, -2);
        label(body, "Elapsed time from VPN start · Up to 200 events", 14, MUTED, 0, true);
        TextView log = label(body, "", 13, INK, 14, false);
        log.setTypeface(Typeface.MONOSPACE);
        log.setLineSpacing(dp(3), 1.1f);
        Runnable refresh = () -> {
            eventSnapshot = Diagnostics.report(true);
            String events = eventSnapshot.events();
            if (events.isEmpty()) {
                log.setText(R.string.empty_event_log);
                return;
            }
            SpannableString text = new SpannableString(events);
            for (int offset = 0; offset < events.length();) {
                int time = events.indexOf("s  ", offset);
                if (time < 0) break;
                text.setSpan(new ForegroundColorSpan(TEAL), offset, time + 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                int next = events.indexOf('\n', time);
                if (next < 0) break;
                offset = next + 1;
            }
            log.setText(text);
            scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
        };
        eventDialog = new AlertDialog.Builder(this)
                .setTitle("Event log").setView(scroll)
                .setNeutralButton("Copy report", null)
                .setNegativeButton("Refresh", null)
                .setPositiveButton("Close", null).create();
        eventDialog.setOnDismissListener(dialog -> {
            eventSnapshot = null;
            eventDialog = null;
        });
        eventDialog.show();
        refresh.run();
        eventDialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(view -> refresh.run());
        eventDialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(view -> copyDiagnostics(eventSnapshot));
    }

    private void showDiagnostics() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout body = group(LinearLayout.VERTICAL);
        body.setPadding(dp(22), dp(8), dp(22), dp(8));
        scroll.addView(body, -1, -2);
        diagnosticsText = label(body, "", 15, INK, 0, false);
        testServers = action(body, "Check HTTPS", false, () -> {
            if (!Bridge.checkServers(report.handle())) tell("Check unavailable. Wait for the VPN and try again.");
            refreshDiagnostics();
        });
        label(body, "Check HTTPS fetches example.org through each ready remote qcat server. "
                + "It checks the certificate and reads the page independently of Chrome. "
                + "Server numbers follow the list, excluding home.",
                14, MUTED, 9, false);
        action(body, "View event log", false, this::showEvents);
        label(body, "Proxy bytes count traffic from all apps on this route, excluding the HTTPS check. "
                + "Copy report includes the last 200 events and why proxy connections closed. "
                + "The log stays in memory and omits website names, Wi-Fi names and device IDs.", 14, MUTED, 10, false);
        previousRoute = label(body, "", 14, MUTED, 18, false);
        diagnosticsDialog = new AlertDialog.Builder(this)
                .setTitle("Connection diagnostics").setView(scroll)
                .setNeutralButton("Copy report", null).setPositiveButton("Close", null).create();
        diagnosticsDialog.setOnDismissListener(dialog -> {
            diagnosticsDialog = null;
            diagnosticsText = null;
            previousRoute = null;
            report = null;
            testServers = null;
        });
        refreshDiagnostics();
        diagnosticsDialog.show();
        diagnosticsDialog.getButton(AlertDialog.BUTTON_NEUTRAL)
                .setOnClickListener(view -> copyDiagnostics(Diagnostics.report(true)));
    }

    private int dp(int n) {
        return Math.round(n * getResources().getDisplayMetrics().density);
    }

    private LinearLayout.LayoutParams size(int width, int marginTop) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(width, -2);
        params.topMargin = dp(marginTop);
        return params;
    }

    private LinearLayout group(int direction) {
        LinearLayout result = new LinearLayout(this);
        result.setOrientation(direction);
        return result;
    }

    private GradientDrawable shape(int fill, int radius) {
        GradientDrawable result = new GradientDrawable();
        result.setColor(fill);
        result.setCornerRadius(dp(radius));
        return result;
    }

    private LinearLayout panel(LinearLayout parent, int background, boolean split) {
        LinearLayout card = group(LinearLayout.VERTICAL);
        card.setBackground(shape(background, 20));
        int inset = dp(getResources().getConfiguration().screenWidthDp < 380 ? 16 : 22);
        card.setPadding(inset, dp(20), inset, dp(20));
        LinearLayout.LayoutParams params = size(split ? 0 : -1, 14);
        if (split) {
            params.weight = 1;
            params.height = -1;
            if (parent.getChildCount() > 0) params.setMarginStart(dp(14));
        }
        parent.addView(card, params);
        return card;
    }

    private TextView label(LinearLayout parent, String value, int sp, int color, int margin, boolean bold) {
        TextView text = new TextView(this);
        text.setText(value);
        text.setTextSize(sp);
        text.setTextColor(color);
        text.setLineSpacing(0f, 1.10f);
        if (bold) text.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        parent.addView(text, size(-1, margin));
        return text;
    }

    private Button action(LinearLayout parent, String name, boolean primary, Runnable handler) {
        Button button = new Button(this);
        button.setText(name);
        button.setAllCaps(false);
        button.setMinWidth(0);
        button.setTextSize(16);
        button.setMinHeight(dp(48));
        button.setPadding(dp(12), dp(10), dp(12), dp(10));
        int[][] states = {{-android.R.attr.state_enabled}, {}};
        button.setTextColor(new ColorStateList(states, new int[]{MUTED, primary ? INK : TEAL}));
        GradientDrawable fill = shape(primary ? MINT : 0xFFE2F5F2, 14);
        fill.setColor(new ColorStateList(states, new int[]{0xFFE1EAED, primary ? MINT : 0xFFE2F5F2}));
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(0x22004142), fill, null));
        button.setOnClickListener(view -> handler.run());
        parent.addView(button, size(-1, 16));
        return button;
    }

    @SuppressWarnings("deprecation") // Android 11–14 need the opt-in for edge-to-edge layout.
    private void buildPage() {
        int width = getResources().getConfiguration().screenWidthDp;
        boolean wide = width >= 760;
        int padding = dp(Math.max(wide ? 28 : 16, (width - (wide ? 940 : 610)) / 2));
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(SKY);
        if (Build.VERSION.SDK_INT >= 30) {
            if (Build.VERSION.SDK_INT < 35) getWindow().setDecorFitsSystemWindows(false);
            scroll.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return insets;
            });
        }
        LinearLayout column = group(LinearLayout.VERTICAL);
        column.setPadding(padding, dp(22), padding, dp(24));
        scroll.addView(column, -1, -2);
        setContentView(scroll);
        if (Build.VERSION.SDK_INT >= 30 && getWindow().getInsetsController() != null) {
            int flags = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                    | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            getWindow().getInsetsController().setSystemBarsAppearance(flags, flags);
        }

        LinearLayout header = group(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        column.addView(header, size(-1, 0));
        if (getApplicationInfo().icon != 0) {
            ImageView mark = new ImageView(this);
            mark.setImageDrawable(getApplicationInfo().loadIcon(getPackageManager()));
            LinearLayout.LayoutParams icon = new LinearLayout.LayoutParams(dp(38), dp(38));
            icon.setMarginEnd(dp(10));
            header.addView(mark, icon);
        }
        TextView title = label(header, "QuantumCat", 24, INK, 0, true);
        title.setAccessibilityHeading(true);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
        source = label(header, "", 13, TEAL, 0, true);
        source.setLayoutParams(size(-2, 0));
        if (width < 360 || getResources().getConfiguration().fontScale > 1.25f) {
            source.setVisibility(View.GONE);
        }

        LinearLayout hero = panel(column, INK, false);
        label(hero, "VPN STATUS", 13, MINT, 0, true).setLetterSpacing(0.13f);
        status = label(hero, "", wide ? 25 : 21, WHITE, 7, true);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        routeDetail = label(hero, "", 14, 0xFFCCE1E9, 7, false);
        startupPolicy = label(hero, "", 14, 0xFFCCE1E9, 4, false);
        startupPolicy.setVisibility(View.GONE);
        toggle = action(hero, "Connect", true, this::changeConnection);
        if (wide) toggle.setLayoutParams(size(dp(228), 16));

        Button diagnostics = action(column, "Connection diagnostics", false, this::showDiagnostics);
        if (wide) diagnostics.setLayoutParams(size(dp(260), 12));

        LinearLayout cards = group(wide ? LinearLayout.HORIZONTAL : LinearLayout.VERTICAL);
        column.addView(cards, size(-1, 0));
        LinearLayout device = panel(cards, WHITE, wide);
        label(device, "This Chromebook", 19, INK, 0, true).setAccessibilityHeading(true);
        label(device, "Send your public file to the server administrator to authorize this device.",
                15, MUTED, 7, false);
        identity = label(device, "Opening device identity…", 13, INK, 13, false);
        identity.setTextIsSelectable(true);
        identity.setTypeface(Typeface.MONOSPACE);
        if (wide) device.addView(new View(this), new LinearLayout.LayoutParams(-1, 0, 1));
        export = action(device, "Save public file", false, () -> pick(true));

        LinearLayout servers = panel(cards, WHITE, wide);
        label(servers, getString(R.string.servers_title), 19, INK, 0, true).setAccessibilityHeading(true);
        serverList = label(servers, "Checking server settings…", 15, INK, 8, false);
        serverList.setTextIsSelectable(true);
        guidance = label(servers, "", 14, MUTED, 10, false);
        if (wide) servers.addView(new View(this), new LinearLayout.LayoutParams(-1, 0, 1));
        choose = action(servers, "Choose server files", false, () -> pick(false));
        choose.setVisibility(View.GONE);
        importLink = action(servers, "Import server link", false, this::importLink);
        importLink.setVisibility(View.GONE);
        serverQR = action(servers, "Show server QR", false, this::chooseQR);
        serverQR.setVisibility(View.GONE);

        label(column, "Wi-Fi sign-in", 16, INK, 20, true).setAccessibilityHeading(true);
        label(column, "On a hotspot, open the ChromeOS network sign-in prompt and finish there. "
                + "If the prompt doesn’t appear, select the network again. Wait for Connected before browsing.",
                14, MUTED, 5, false);
        notifications = action(column, "Enable status alerts", false, () -> {
            if (Build.VERSION.SDK_INT >= 33) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, ALERTS);
            }
        });
        if (wide) notifications.setLayoutParams(size(dp(228), 16));
        wifiInfo = label(column, "", 14, MUTED, 18, false);
        wifiPermission = action(column, "Enable Wi-Fi recognition", false, this::explainWifiAccess);
        if (wide) wifiPermission.setLayoutParams(size(dp(260), 16));

        TextView notices = label(column, "Open-source licenses", 14, TEAL, 6, true);
        notices.setLayoutParams(size(-2, 6));
        notices.setGravity(Gravity.CENTER_VERTICAL);
        notices.setMinHeight(dp(48));
        notices.setFocusable(true);
        notices.setOnClickListener(view -> runFileTask("Couldn’t read licenses.", () -> {
            try (InputStream stream = getAssets().open("Notices.txt");
                    ByteArrayOutputStream data = new ByteArrayOutputStream()) {
                byte[] block = new byte[8192];
                int n;
                while ((n = stream.read(block)) > 0) data.write(block, 0, n);
                String text = new String(data.toByteArray(), StandardCharsets.UTF_8);
                return () -> new AlertDialog.Builder(this).setTitle("Open-source licenses")
                        .setMessage(text).setPositiveButton("Close", null).show();
            }
        }));
    }
}
