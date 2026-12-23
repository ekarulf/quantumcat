package com.quantumcat.smokescreen;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.wifi.WifiManager;
import android.os.Bundle;

import java.util.Set;

/** Uses synthetic names. No Wi-Fi scan, policy changes or process binding. */
final class TrustedWifiCheck {
    private static final String GRANT = "qpeer:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private TrustedWifiCheck() {}

    static void run(Context context) {
        Bundle policy = new Bundle();
        deny(null);
        deny(policy);
        policy.putString("directWifi", "[\"Library Wi-Fi\", \"OFFICE\"]");
        deny(policy);
        policy.putString("directFor", " ");
        deny(policy);
        policy.putString("directFor", GRANT);
        if (!TrustedWifi.configured(policy)) throw new AssertionError("valid Wi-Fi policy rejected");
        Set<String> names = TrustedWifi.names(policy);
        if (!TrustedWifi.matches(names, "\"Library Wi-Fi\"") || !TrustedWifi.matches(names, "\"OFFICE\"")) {
            throw new AssertionError("exact Wi-Fi name rejected");
        }
        Bundle shared = new Bundle(policy);
        shared.remove("directFor");
        shared.putString("directDevices", "[\"" + GRANT + "\",\"" + GRANT.replace('A', 'Q') + "\"]");
        if (!names.equals(TrustedWifi.names(shared))) throw new AssertionError("Shared Wi-Fi exceptions changed");
        shared.remove("directDevices");
        deny(shared);
        for (String actual : new String[]{null, "", "\"\"", WifiManager.UNKNOWN_SSID,
                "\"<unknown ssid>\"", "OFFICE", "\"OFFICE", "OFFICE\"", "\"office\"",
                "\"OFFICE \"", "\" OFFICE\"", "\"OFFICE2\"", "\"Library  Wi-Fi\"", "\"Other\""}) {
            if (TrustedWifi.matches(names, actual)) throw new AssertionError("ambiguous Wi-Fi name accepted");
        }
        if (TrustedWifi.allowed(context, null, policy)) throw new AssertionError("no selected network");
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        if (cm != null && cm.getBoundNetworkForProcess() == null
                && TrustedWifi.allowed(context, cm.getActiveNetwork(), policy)) {
            throw new AssertionError("unbound process allowed direct access");
        }

        // Exactly 32 UTF-8 bytes, a quoted name with spaces, and literal hex digits.
        String boundary = "éééééééééééééééé";
        policy.putString("directWifi", " [\"" + boundary + "\",\" A\\\"B \",\"C0FFEE\",\"\\u00e9\"]\n");
        names = TrustedWifi.names(policy);
        if (!TrustedWifi.matches(names, "\"" + boundary + "\"") || !TrustedWifi.matches(names, "\" A\"B \"")
                || TrustedWifi.matches(names, "\"A\"B\"") || !TrustedWifi.matches(names, "\"C0FFEE\"")
                || TrustedWifi.matches(names, "C0FFEE") || !TrustedWifi.matches(names, "\"é\"")
                || TrustedWifi.matches(names, "\"e\u0301\"")) {
            throw new AssertionError("Wi-Fi name representation changed");
        }
        policy.remove("directWifi");
        deny(policy);
        for (String invalid : new String[]{"", "[]", "null", "{}", "\"OFFICE\"", "[OFFICE]",
                "['OFFICE']", "[\"OFFICE\",]", "[\"OFFICE\"] []", "[\"OFFICE\"] // comment",
                "[\"OFFICE\",null]", "[\"OFFICE\",1]", "[\"OFFICE\",true]", "[\"OFFICE\",{}]",
                "[\"OFFICE\",[]]", "[\"OFFICE\",\"\"]", "[\"OFFICE\",\"OFFICE\"]",
                "[\"<unknown ssid>\"]", "[\"OFFICE\",\"<unknown ssid>\"]", "[\"\\OFFICE\"]",
                "[\"\\uD800\"]", "[\"\\u0000\"]", "[\"a\\nb\"]", "[\"\\ufffd\"]",
                "[\"123456789012345678901234567890123\"]", "[\"" + boundary + "a\"]"}) {
            policy.putString("directWifi", invalid);
            deny(policy);
        }
    }

    private static void deny(Bundle policy) {
        if (TrustedWifi.configured(policy)) throw new AssertionError("invalid Wi-Fi policy accepted");
    }
}
