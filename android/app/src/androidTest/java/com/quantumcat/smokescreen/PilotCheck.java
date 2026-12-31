package com.quantumcat.smokescreen;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Base64;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;

/** Explicit emulator integration checks. Never packaged in the distributed APK. */
public final class PilotCheck extends Instrumentation {
    private String mode;
    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        mode = args.getString("check", "identity");
        start();
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        Context c = getTargetContext();
        try {
            if (!c.getPackageName().endsWith(".pilot.debug")) throw new AssertionError("debug only");
            if ("discovery".equals(mode)) {
                DiscoveryLinkCheck.checkBridge();
                result.putString("discovery", "Canonical link and local JNI checks passed");
                finish(Activity.RESULT_OK, result);
                return;
            }
            if ("wifiBridge".equals(mode)) {
                WifiBridgeCheck.run(c);
                result.putString("wifiBridge", "JNI shared device approval, exclusion, revocation and shutdown passed");
                finish(Activity.RESULT_OK, result);
                return;
            }
            if ("shared".equals(mode)) {
                PolicyCheck.shared(c);
                result.putString("shared", "Two device grants, two regular servers, home and both Wi-Fi names passed");
                finish(Activity.RESULT_OK, result);
                return;
            }
            if ("policy".equals(mode)) {
                // Public descriptors only. No key generation, policy writes or VPN connection.
                PolicyCheck.run(c);
                TrustedWifiCheck.run(c);
                result.putString("policy", "Legacy, home, device grants, exact Wi-Fi names and invalid settings passed");
                finish(Activity.RESULT_OK, result);
                return;
            }
            byte[] first = Profile.seed(c);
            byte[] second = null;
            try {
                second = Profile.seed(c);
                if (!Arrays.equals(first, second)) throw new AssertionError("identity changed");
                byte[] descriptor = Bridge.publicPeer(first).getBytes(StandardCharsets.UTF_8);
                byte[] wrapped = Files.readAllBytes(
                        new File(c.getNoBackupFilesDir(), "quantumcat.identity.v1").toPath());
                if (first.length == 0 || wrapped.length <= first.length) throw new AssertionError("invalid envelope");
                byte[] encoded = Base64.encode(first, Base64.NO_WRAP | Base64.NO_PADDING);
                try {
                    assertAbsent(wrapped, first);
                    assertAbsent(wrapped, encoded);
                    assertAbsent(descriptor, first);
                    assertAbsent(descriptor, encoded);
                } finally {
                    Arrays.fill(encoded, (byte) 0);
                }
                Files.write(new File(c.getFilesDir(), "emulator.qpeer").toPath(), descriptor);
            } finally {
                Arrays.fill(first, (byte) 0);
                if (second != null) Arrays.fill(second, (byte) 0);
            }
            result.putString("identity", "Keystore round trip and public export passed");
            if ("vpn".equals(mode) || "portal".equals(mode)) {
                String servers = new String(Files.readAllBytes(new File(c.getFilesDir(), "pilot.json")
                        .toPath()), StandardCharsets.UTF_8);
                int expected = Bridge.describe(servers).split("\\n").length;
                Profile.save(c, servers);
                startActivitySync(new Intent(c, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                if (VpnService.prepare(c) != null) throw new AssertionError("approve the test VPN first");
                TunnelService.start(c);
                long end = SystemClock.elapsedRealtime() + 60000;
                if ("portal".equals(mode)) {
                    while (!TunnelService.status(c).startsWith("Sign in using") && SystemClock.elapsedRealtime() < end)
                        SystemClock.sleep(200);
                    if (!TunnelService.status(c).startsWith("Sign in using")) throw new AssertionError("No portal detected");
                    result.putString("portal", "Sign-in prompt detected");
                    sendStatus(1, result);
                    while (!TunnelService.status(c).startsWith("Connecting to servers")
                            && !TunnelService.status(c).startsWith("Connected ·")
                            && SystemClock.elapsedRealtime() < end) SystemClock.sleep(200);
                    String status = TunnelService.status(c);
                    if (!status.startsWith("Connecting to servers") && !status.startsWith("Connected ·"))
                        throw new AssertionError(status);
                    result.putString("resumed", status);
                    TunnelService.stop(c);
                    SystemClock.sleep(800);
                    finish(Activity.RESULT_OK, result);
                    return;
                }
                String expectedText = "Connected · " + expected + " of " + expected;
                while (!TunnelService.status(c).startsWith(expectedText)
                        && SystemClock.elapsedRealtime() < end) SystemClock.sleep(250);
                String status = TunnelService.status(c);
                if (!status.startsWith(expectedText)) throw new AssertionError(status);
                result.putString("vpn", status);
                sendStatus(1, result);
                // Exercise from a second UID while the instrumented app is alive.
                File done = new File(c.getFilesDir(), "finish-test");
                end = SystemClock.elapsedRealtime() + 180000;
                while (!done.exists() && SystemClock.elapsedRealtime() < end) SystemClock.sleep(500);
                done.delete();
                TunnelService.stop(c);
                SystemClock.sleep(800);
                if (TunnelService.running(c)) throw new AssertionError("VPN stop failed");
            }
            finish(Activity.RESULT_OK, result);
        } catch (Throwable err) {
            result.putString("failure", err.toString());
            finish(Activity.RESULT_CANCELED, result);
        }
    }

    private static void assertAbsent(byte[] data, byte[] secret) {
        outer: for (int i = 0; i <= data.length - secret.length; i++) {
            for (int j = 0; j < secret.length; j++) {
                if (data[i + j] != secret[j]) continue outer;
            }
            throw new AssertionError("device seed exposed");
        }
    }
}
