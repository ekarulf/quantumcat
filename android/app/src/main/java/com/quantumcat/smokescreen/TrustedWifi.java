package com.quantumcat.smokescreen;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Bundle;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Set;

/** Additional restriction on the native device identity and authenticated LAN checks. */
final class TrustedWifi {
    private TrustedWifi() {}

    static boolean configured(Bundle policy) {
        return names(policy) != null;
    }

    static boolean allowed(Context context, Network selected, Bundle policy) {
        return allowed(context, selected, names(policy));
    }

    // getConnectionInfo returns the current Internet Wi-Fi for apps that haven't
    // requested a secondary connection. Synchronous capabilities may redact SSIDs.
    @SuppressWarnings("deprecation")
    static boolean allowed(Context context, Network selected, Set<String> accepted) {
        if (selected == null || accepted == null) return false;
        try {
            if (context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                    != PackageManager.PERMISSION_GRANTED
                    || context.checkSelfPermission(Manifest.permission.ACCESS_WIFI_STATE)
                    != PackageManager.PERMISSION_GRANTED) return false;
            LocationManager location = context.getSystemService(LocationManager.class);
            if (location == null || !location.isLocationEnabled()) return false;
            ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
            if (cm == null || !current(cm, selected)) return false;
            WifiManager wifi = context.getApplicationContext().getSystemService(WifiManager.class);
            WifiInfo info = wifi == null ? null : wifi.getConnectionInfo();
            return info != null && matches(accepted, info.getSSID()) && current(cm, selected);
        } catch (RuntimeException unavailable) {
            // A permission or network can disappear between any two service calls.
            return false;
        }
    }

    private static boolean current(ConnectivityManager cm, Network selected) {
        NetworkCapabilities caps = cm.getNetworkCapabilities(selected);
        return caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
                && selected.equals(cm.getActiveNetwork())
                && selected.equals(cm.getBoundNetworkForProcess());
    }

    // Android quotes UTF-8 SSIDs. An unquoted hex encoding could collide with
    // the literal name of another network. Remove only the two framing quotes.
    static boolean matches(Set<String> accepted, String reported) {
        if (reported == null || reported.length() < 3 || reported.length() > 34
                || !reported.startsWith("\"") || !reported.endsWith("\"")) return false;
        return accepted != null && accepted.contains(reported.substring(1, reported.length() - 1));
    }

    static Set<String> names(Bundle policy) {
        if (policy == null) return null;
        try {
            if (Profile.directDevices(policy).isEmpty()) return null;
            String encoded = policy.getString("directWifi", "");
            return Profile.readStringSet(encoded, Integer.MAX_VALUE, TrustedWifi::validName);
        } catch (IOException | RuntimeException invalid) {
            // Parser errors can contain policy text. Never log them.
            return null;
        }
    }

    private static boolean validName(String name) {
        if (name.isEmpty() || name.length() > 32 || WifiManager.UNKNOWN_SSID.equalsIgnoreCase(name)
                || !StandardCharsets.UTF_8.newEncoder().canEncode(name)
                || name.getBytes(StandardCharsets.UTF_8).length > 32) return false;
        for (int i = 0; i < name.length(); i++) {
            if (Character.isISOControl(name.charAt(i)) || name.charAt(i) == '\ufffd') return false;
        }
        return true;
    }
}
