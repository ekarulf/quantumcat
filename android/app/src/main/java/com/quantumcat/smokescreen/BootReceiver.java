package com.quantumcat.smokescreen;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.UserManager;
import android.provider.Settings;

import java.util.Arrays;

/** One ordinary, disconnectable VPN attempt after Android's first unlock. */
public final class BootReceiver extends BroadcastReceiver {
    private static final String LAST_BOOT = "lastBoot";

    private static SharedPreferences state(Context context) {
        return context.getSharedPreferences("startup", Context.MODE_PRIVATE);
    }

    private static int bootNumber(Context context) {
        return Settings.Global.getInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
    }

    // An absent value means no manual start has enabled this feature yet.
    static synchronized void recordManualStart(Context context) {
        try {
            state(context).edit().putInt(LAST_BOOT, bootNumber(context)).apply();
        } catch (RuntimeException unavailable) {
            // Startup is optional. Keep the current connection.
        }
    }

    static boolean eligible(int previous, int current, Profile.Selection settings) {
        return previous >= 0 && current > previous && settings.connectOnBoot();
    }

    private static synchronized boolean claim(Context context, Profile.Selection settings) {
        int boot = bootNumber(context);
        SharedPreferences prefs = state(context);
        int last = prefs.getInt(LAST_BOOT, -1);
        // Android can redeliver BOOT_COMPLETED after a force-stop. Do not
        // undo an intentional disconnect or retry a failed start.
        if (last < 0 || boot <= last || !prefs.edit().putInt(LAST_BOOT, boot).commit()) return false;
        return eligible(last, boot, settings);
    }

    // prepare() itself can replace an existing VPN. Check visible networks first.
    @SuppressWarnings("deprecation")
    static boolean canPrepare(Context context) {
        if (TunnelService.running(context)) return false;
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        if (manager == null) return false;
        for (Network network : manager.getAllNetworks()) {
            NetworkCapabilities caps = manager.getNetworkCapabilities(network);
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return false;
        }
        return true;
    }

    @Override public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        Context app = context.getApplicationContext();
        PendingResult pending = goAsync();
        new Thread(() -> {
            try {
                if (!app.getSystemService(UserManager.class).isUserUnlocked()) return;
                Profile.Selection settings = Profile.selection(app);
                if (!claim(app, settings)) return;
                Bridge.describe(settings.json);
                byte[] seed = Profile.existingSeed(app);
                Arrays.fill(seed, (byte) 0);
                if (canPrepare(app) && VpnService.prepare(app) == null) {
                    TunnelService.startAfterBoot(app);
                }
            } catch (Exception unavailable) {
                // No UI, alarms or retries. Manual Connect remains available.
            } finally {
                pending.finish();
            }
        }, "qcat-boot").start();
    }
}
