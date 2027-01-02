package com.quantumcat.smokescreen;

import android.content.Context;
import android.os.Bundle;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Iterator;
import java.util.Set;

/** Run PilotCheck with "-e check policy". The last public server in files/pilot.json is Home. */
final class PolicyCheck {
    private static final String LAN = "192.168.240.42";
    private static final String UNKNOWN = "qpeer:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private PolicyCheck() {}

    static void run(Context context) throws Exception {
        File file = new File(context.getFilesDir(), "pilot.json");
        try {
            check(new JSONArray(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8)));
        } catch (JSONException invalid) {
            // Android JSON exceptions can echo the complete input string.
            throw new AssertionError("Invalid public server array or managed JSON structure");
        }
    }

    // Check the staged app restrictions without applying them or opening a connection.
    static void shared(Context context) {
        File file = new File(context.getFilesDir(), "shared.json");
        try {
            JSONObject input = new JSONObject(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8));
            Bundle policy = new Bundle();
            for (Iterator<String> keys = input.keys(); keys.hasNext();) {
                String key = keys.next();
                Object value = input.get(key);
                if (Profile.CONNECT_ON_BOOT.equals(key)) {
                    if (!(value instanceof Boolean)) throw new AssertionError("Expected startup boolean");
                    policy.putBoolean(key, (Boolean) value);
                    continue;
                }
                if (!(value instanceof String)) throw new AssertionError("Expected string restrictions");
                policy.putString(key, (String) value);
            }
            JSONArray devices = new JSONArray(policy.getString("directDevices", ""));
            JSONArray wifi = new JSONArray(policy.getString("directWifi", ""));
            Set<String> names = TrustedWifi.names(policy);
            String[] lines = Bridge.describe(Profile.configuration(policy)).split("\\n");
            if (lines.length != 3 || !lines[2].startsWith("Home · ")
                    || devices.length() != 2 || wifi.length() != 2 || names == null || names.size() != 2
                    || !names.contains(wifi.getString(0)) || !names.contains(wifi.getString(1))) {
                throw new AssertionError("Unexpected shared policy");
            }
            requireBoth(policy, devices.getString(0), devices.getString(1));
        } catch (JSONException | IOException | RuntimeException invalid) {
            // Never echo a supplied descriptor or Wi-Fi name in the instrumentation output.
            throw new AssertionError("Could not validate the staged managed policy");
        }
    }

    private static void check(JSONArray input) throws IOException, JSONException {
        if (input.length() < 2 || input.length() > 5) {
            throw new AssertionError("Use one to four regular public servers, then a distinct home server");
        }
        JSONObject homeServer = input.getJSONObject(input.length() - 1);
        input.remove(input.length() - 1);
        String servers = input.toString();
        String away = Bridge.describe(servers);
        String home = new JSONObject().put("server", homeServer).put("lanAddress", LAN).toString();
        checkRelayImports(input.getJSONObject(0), homeServer);

        Bundle policy = new Bundle();
        policy.putString("servers", servers);
        requireLegacy(policy, servers, away);
        checkStartup(policy, servers);
        policy.putString("home", "");
        requireLegacy(policy, servers, away);
        String padded = " [ " + servers.substring(1, servers.length() - 1) + " ] ";
        policy.putString("servers", padded);
        requireLegacy(policy, padded, away);
        policy.putString("servers", servers + " []");
        requireRejected(policy, "trailing data on an ordinary managed list");
        policy.putString("servers", servers);

        policy.putString("home", home);
        String config = Profile.configuration(policy);
        JSONObject joined = new JSONObject(config);
        JSONArray regular = joined.getJSONArray("servers");
        if (regular.length() != input.length()) throw new AssertionError("regular server count changed");
        for (int i = 0; i < regular.length(); i++) {
            requireSameServer(input.getJSONObject(i), regular.getJSONObject(i));
        }
        JSONObject local = joined.getJSONObject("home");
        if (!LAN.equals(local.getString("lanAddress"))) throw new AssertionError("home address changed");
        requireSameServer(homeServer, local.getJSONObject("server"));
        String homeLine = "Home · " + homeServer.getString("Name") + " " + homeServer.getString("PeerID");
        if (!(away + "\n" + homeLine).equals(Bridge.describe(config))) {
            throw new AssertionError("unexpected display order or home identity");
        }

        String grant = input.getJSONObject(0).getString("PeerID");
        policy.putString("directFor", grant);
        String direct = Profile.configuration(policy);
        if (!grant.equals(new JSONObject(direct).getJSONObject("home").getString("directFor"))
                || !Profile.directDevices(policy).contains(grant)
                || !Bridge.describe(config).equals(Bridge.describe(direct))) {
            throw new AssertionError("direct device grant changed server pins or order");
        }
        if (!TunnelService.routeStatus(2, 2, true, 0).endsWith("Home · Direct")
                || !TunnelService.routeStatus(1, 1, false, 5).endsWith("qcat proxy")
                || !TunnelService.routeStatus(2, 2, true, -1).endsWith("Home preferred")
                || Bridge.directCount(0) != -1) throw new AssertionError("incorrect direct status");
        policy.putString("directFor", "invalid");
        requireRejected(policy, "malformed direct device grant");
        policy.remove("directFor");
        checkGrants(new Bundle(policy), grant, homeServer.getString("PeerID"));
        policy.putString("home", new JSONObject(home).put("directFor", grant).toString());
        requireRejected(policy, "unexpected nested grant");
        policy.putString("home", "{");
        requireRejected(policy, "malformed home settings");
        policy.putString("home", "{}");
        requireRejected(policy, "missing home server");
        policy.putString("home", home);
        policy.putString("servers", "[");
        requireRejected(policy, "malformed server list");
        policy.putString("servers", "[]");
        requireRejected(policy, "empty regular server list");
        policy.remove("servers");
        requireRejected(policy, "home without regular servers");
        policy.remove("home");
        policy.putString("servers", direct);
        requireRejected(policy, "embedded direct policy in ordinary server settings");
    }

    private static void checkRelayImports(JSONObject regular, JSONObject home) throws JSONException, IOException {
        JSONObject relay = new JSONObject().put("Network", "qcat").put("Region", 1).put("Fetched", 123);
        JSONObject file = new JSONObject(regular.toString()).put("rELAY", relay);
        JSONObject imported = new JSONObject(Bridge.importServer(file.toString()));
        requireSameServer(regular, imported);
        if (imported.has("Relay") || imported.has("rELAY")) throw new AssertionError("File enabled map refresh");

        Bundle policy = new Bundle();
        policy.putString("servers", new JSONArray().put(file).toString());
        JSONObject saved = new JSONArray(Profile.configuration(policy)).getJSONObject(0);
        if (saved.has("Relay") || saved.has("rELAY")) throw new AssertionError("Policy enabled map refresh");
        policy.putString("home", new JSONObject().put("lanAddress", LAN)
                .put("server", new JSONObject(home.toString()).put("Relay", relay)).toString());
        JSONObject combined = new JSONObject(Profile.configuration(policy));
        JSONObject server = combined.getJSONObject("home").getJSONObject("server");
        requireSameServer(home, server);
        if (server.has("Relay") || combined.getJSONArray("servers").getJSONObject(0).has("Relay")) {
            throw new AssertionError("Managed home enabled map refresh");
        }
    }

    private static void checkStartup(Bundle source, String servers) {
        Bundle policy = new Bundle(source);
        Profile.Selection managed = new Profile.Selection(true, servers, policy);
        if (BootReceiver.eligible(3, 4, managed)) throw new AssertionError("Unexpected default startup");
        policy.putString(Profile.CONNECT_ON_BOOT, "true");
        if (BootReceiver.eligible(3, 4, managed)) throw new AssertionError("String enabled startup");
        policy.putBoolean(Profile.CONNECT_ON_BOOT, true);
        if (!BootReceiver.eligible(3, 4, managed)
                || BootReceiver.eligible(3, 3, managed)
                || BootReceiver.eligible(-1, 4, managed)
                || BootReceiver.eligible(4, -1, managed)
                || BootReceiver.eligible(3, 4, new Profile.Selection(false, servers, policy))
                || BootReceiver.eligible(3, 4, new Profile.Selection(true, "", policy))) {
            throw new AssertionError("Startup preconditions");
        }
        policy.putBoolean(android.os.UserManager.KEY_RESTRICTIONS_PENDING, true);
        if (BootReceiver.eligible(3, 4, managed)) throw new AssertionError("Pending policy enabled startup");
    }

    private static void requireBoth(Bundle policy, String first, String second) throws IOException, JSONException {
        Set<String> devices = Profile.directDevices(policy);
        JSONObject home = new JSONObject(Profile.configuration(policy)).getJSONObject("home");
        JSONArray pins = home.getJSONArray("directDevices");
        if (devices.size() != 2 || !devices.contains(first) || !devices.contains(second) || devices.contains(UNKNOWN)
                || home.has("directFor") || pins.length() != 2 || pins.getString(0).equals(pins.getString(1))
                || !devices.contains(pins.getString(0)) || !devices.contains(pins.getString(1))) {
            throw new AssertionError("Shared device grants changed during conversion");
        }
    }

    private static void checkGrants(Bundle policy, String first, String second) throws IOException, JSONException {
        String baseline = Bridge.describe(Profile.configuration(policy));
        JSONArray both = new JSONArray().put(first).put(second);
        policy.putString("directDevices", both.toString());
        policy.putString("directFor", "");
        requireBoth(policy, first, second);
        if (!baseline.equals(Bridge.describe(Profile.configuration(policy)))) {
            throw new AssertionError("Shared grants changed the server order");
        }
        policy.putString("directFor", first);
        requireRejected(policy, "both grant formats");
        policy.remove("directFor");
        policy.putString("directDevices", new JSONArray().put(second).toString());
        Set<String> remaining = Profile.directDevices(policy);
        if (remaining.size() != 1 || !remaining.contains(second) || remaining.contains(first)) {
            throw new AssertionError("Removed device still approved");
        }
        String quoted = JSONObject.quote(first);
        for (String invalid : new String[]{"[]", "{}", "null", quoted, both + " []",
                "[" + quoted + "," + quoted + "]", "[" + quoted + ",null]", "[" + quoted + ",1]",
                "[" + quoted + ",\"*\"]", "[" + quoted + ",]", "['" + first + "']"}) {
            policy.putString("directDevices", invalid);
            requireRejected(policy, "invalid device list");
        }
        policy.putInt("directDevices", 1);
        requireRejected(policy, "wrong restriction type");
        policy.remove("directDevices");
        if (!Profile.directDevices(policy).isEmpty()) throw new AssertionError("Stale direct grants");
        policy.putString("home", new JSONObject(policy.getString("home", "")).put("directDevices", both).toString());
        requireRejected(policy, "nested device list");
    }

    private static void requireSameServer(JSONObject expected, JSONObject actual) throws JSONException {
        for (String key : new String[]{"Version", "Name", "PeerID", "PublicKey", "Endpoint"}) {
            if (!expected.get(key).equals(actual.get(key))) throw new AssertionError("server " + key + " changed");
        }
    }

    private static void requireLegacy(Bundle policy, String servers, String away) throws IOException {
        String config = Profile.configuration(policy);
        if (!servers.equals(config) || !away.equals(Bridge.describe(config))) {
            throw new AssertionError("legacy array changed when home was unset");
        }
    }

    private static void requireRejected(Bundle policy, String label) {
        try {
            Bridge.describe(Profile.configuration(policy));
        } catch (IOException | IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("accepted " + label);
    }
}
