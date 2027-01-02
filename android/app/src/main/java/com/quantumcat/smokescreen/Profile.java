package com.quantumcat.smokescreen;

import android.content.Context;
import android.content.RestrictionsManager;
import android.os.Bundle;
import android.os.UserManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.JsonReader;
import android.util.JsonToken;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Blocking storage operations shared by the activity and VPN in the same process. */
final class Profile {
    private static final String STORE = "AndroidKeyStore";
    private static final String ALIAS = "quantumcat.identity.v1";
    private static final String SERVERS = "servers";
    private static final String HOME = "home";
    private static final String DIRECT_FOR = "directFor";
    private static final String DIRECT_DEVICES = "directDevices";
    static final String CONNECT_ON_BOOT = "connectOnBoot";
    // Unpadded base32 encoding of a 32-byte ID. Native code validates the
    // server policy independently and checks the actual signing identity.
    private static final Pattern PEER_ID = Pattern.compile("qpeer:[A-Z2-7]{51}[AQ]");
    private static final String TRANSFORM = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private Profile() {}

    private static byte[] read(File file) throws IOException {
        try {
            return Files.readAllBytes(file.toPath());
        } catch (NoSuchFileException absent) {
            return null;
        }
    }

    private static void replace(File file, byte[] bytes) throws IOException {
        File temp = File.createTempFile("qcat", ".tmp", file.getParentFile());
        try {
            try (FileOutputStream out = new FileOutputStream(temp)) {
                out.write(bytes);
                out.getFD().sync();
            }
            Files.move(temp.toPath(), file.toPath(),
                    StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            temp.delete();
        }
    }

    /**
     * The Android Keystore holds the wrapping key. The Go signer needs the
     * unwrapped ML-DSA seed in memory. Callers must wipe the returned array.
     * Never generate a replacement when either half of an identity is missing.
     */
    static byte[] seed(Context context) throws IOException, GeneralSecurityException {
        return seed(context, true);
    }

    static byte[] existingSeed(Context context) throws IOException, GeneralSecurityException {
        return seed(context, false);
    }

    private static synchronized byte[] seed(Context context, boolean create) throws IOException, GeneralSecurityException {
        File file = new File(context.getNoBackupFilesDir(), ALIAS);
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        byte[] saved = read(file);
        Cipher cipher = Cipher.getInstance(TRANSFORM);
        byte[] label = ALIAS.getBytes(StandardCharsets.UTF_8);
        if (saved != null) {
            SecretKey key = (SecretKey) store.getKey(ALIAS, null);
            if (key == null || saved.length <= IV_BYTES + TAG_BITS / 8) {
                throw new GeneralSecurityException("Incomplete device identity");
            }
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, saved, 0, IV_BYTES));
            cipher.updateAAD(label);
            return cipher.doFinal(saved, IV_BYTES, saved.length - IV_BYTES);
        }
        if (!create || store.containsAlias(ALIAS)) {
            throw new GeneralSecurityException("Missing device identity");
        }
        byte[] fresh = Bridge.generate();
        if (fresh == null || fresh.length == 0) {
            throw new GeneralSecurityException("Identity generation failed");
        }
        try {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
            generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build());
            cipher.init(Cipher.ENCRYPT_MODE, generator.generateKey());
            cipher.updateAAD(label);
            byte[] iv = cipher.getIV();
            if (iv == null || iv.length != IV_BYTES) {
                throw new GeneralSecurityException("Invalid identity nonce");
            }
            byte[] encrypted = cipher.doFinal(fresh);
            byte[] envelope = Arrays.copyOf(iv, IV_BYTES + encrypted.length);
            System.arraycopy(encrypted, 0, envelope, IV_BYTES, encrypted.length);
            replace(file, envelope);
            return fresh.clone();
        } finally {
            Arrays.fill(fresh, (byte) 0);
        }
    }

    static final class Selection {
        final boolean managed;
        final String json;
        final Bundle policy;

        Selection(boolean managed, String json) {
            this(managed, json, Bundle.EMPTY);
        }

        Selection(boolean managed, String json, Bundle policy) {
            this.managed = managed;
            this.json = json;
            this.policy = policy;
        }

        boolean connectOnBoot() {
            return managed && !json.isEmpty() && policy.getBoolean(CONNECT_ON_BOOT, false)
                    && !policy.getBoolean(UserManager.KEY_RESTRICTIONS_PENDING, false);
        }
    }

    private static String grantString(Bundle policy, String field) throws IOException {
        if (!policy.containsKey(field)) return "";
        String value = policy.getString(field);
        if (value == null) throw new IOException("Invalid device policy");
        return value;
    }

    static Set<String> directDevices(Bundle policy) throws IOException {
        String single = grantString(policy, DIRECT_FOR);
        String shared = grantString(policy, DIRECT_DEVICES);
        if (!single.isEmpty()) {
            if (!shared.isEmpty() || !PEER_ID.matcher(single).matches()) {
                throw new IOException("Invalid or conflicting device settings");
            }
            return Collections.singleton(single);
        }
        if (shared.isEmpty()) return Collections.emptySet();
        return readStringSet(shared, 64, id -> PEER_ID.matcher(id).matches());
    }

    // A partial parse could accidentally grant access. Reject the entire
    // setting and keep raw parser errors (which include policy text) private.
    static Set<String> readStringSet(String value, int limit,
                                     Predicate<String> valid) throws IOException {
        if (validEscapes(value)) {
            try (JsonReader reader = new JsonReader(new StringReader(value))) {
                Set<String> entries = new LinkedHashSet<>();
                reader.beginArray();
                while (reader.hasNext()) {
                    if (entries.size() >= limit || reader.peek() != JsonToken.STRING) {
                        throw new IOException();
                    }
                    String entry = reader.nextString();
                    if (!valid.test(entry) || !entries.add(entry)) throw new IOException();
                }
                reader.endArray();
                if (!entries.isEmpty() && reader.peek() == JsonToken.END_DOCUMENT) {
                    return Collections.unmodifiableSet(entries);
                }
            } catch (IOException | RuntimeException invalid) {
                // Use the generic error below.
            }
        }
        throw new IOException("Invalid list in managed settings");
    }

    // Android's JsonReader accepts non-JSON escapes even in strict mode.
    private static boolean validEscapes(String encoded) {
        for (int i = 0; i < encoded.length(); i++) {
            if (encoded.charAt(i) != '\\') continue;
            if (++i == encoded.length()) return false;
            char escape = encoded.charAt(i);
            if (escape == 'u') {
                for (int n = 0; n < 4; n++) {
                    if (++i == encoded.length()
                            || "0123456789abcdefABCDEF".indexOf(encoded.charAt(i)) < 0) return false;
                }
            } else if ("\"\\/bfnrt".indexOf(escape) < 0) return false;
        }
        return true;
    }

    // Older releases see only the ordinary list, so a delayed Play update can
    // never turn the home peer into an unrestricted fallback.
    static String configuration(Bundle policy) throws IOException {
        String servers = policy.getString(SERVERS, "");
        String home = policy.getString(HOME, "");
        Set<String> devices = directDevices(policy);
        if (servers.trim().isEmpty()) return "";
        requireArray(servers);
        try {
            servers = Bridge.importServers(servers);
            if (home.trim().isEmpty()) return servers;
            // Keep the direct grant separate from the home server so an older
            // build can still use the unchanged, proxy-only configuration.
            JSONObject local = new JSONObject(home);
            local.put("server", new JSONObject(Bridge.importServer(local.getJSONObject("server").toString())));
            if (local.has(DIRECT_FOR) || local.has(DIRECT_DEVICES)) {
                throw new IOException("Unexpected nested device policy");
            }
            if (!devices.isEmpty()) {
                if (policy.getString(DIRECT_FOR, "").isEmpty()) {
                    local.put(DIRECT_DEVICES, new JSONArray(devices));
                } else {
                    local.put(DIRECT_FOR, devices.iterator().next());
                }
            }
            return new JSONObject().put("servers", new JSONArray(servers)).put("home", local).toString();
        } catch (JSONException | IllegalArgumentException invalid) {
            throw new IOException("Invalid managed server settings");
        }
    }

    private static void requireArray(String servers) throws IOException {
        if (!servers.trim().startsWith("[")) throw new IOException("Expected a server array");
    }

    static synchronized Selection selection(Context context) throws IOException {
        RestrictionsManager manager = context.getSystemService(RestrictionsManager.class);
        if (manager == null) {
            throw new IOException("Cannot read app policy");
        }
        Bundle policy = manager.getApplicationRestrictions();
        // After enrollment, a temporarily missing bundle must never fall
        // back to an arbitrary pre-enrollment server. Clearing app storage
        // also removes the device key, requiring an explicit new pairing.
        File managed = new File(context.getNoBackupFilesDir(), "managed");
        boolean pending = policy != null && policy.getBoolean(UserManager.KEY_RESTRICTIONS_PENDING);
        if (pending || (policy != null && (policy.containsKey(SERVERS) || policy.containsKey(HOME)
                || policy.containsKey(DIRECT_FOR) || policy.containsKey(DIRECT_DEVICES)
                || policy.containsKey("directWifi") || policy.getBoolean(CONNECT_ON_BOOT, false)))) {
            if (!managed.exists()) replace(managed, new byte[]{1});
            if (pending) return new Selection(true, "");
            return new Selection(true, configuration(policy), policy);
        }
        if (managed.exists()) return new Selection(true, "");
        byte[] local = read(new File(context.getNoBackupFilesDir(), SERVERS));
        if (local == null) return new Selection(false, "");
        String json = new String(local, StandardCharsets.UTF_8);
        requireArray(json);
        return new Selection(false, json);
    }

    static void save(Context context, String servers) throws IOException {
        save(context, servers, null);
    }

    static void appendApproved(Context context, String previous, String descriptor) throws IOException {
        save(context, DiscoveryLink.append(previous, descriptor), previous);
    }

    // Pairing can take two minutes. Recheck the snapshot under the same lock
    // as the write so a late approval cannot overwrite another server change.
    private static synchronized void save(Context context, String servers, String expected) throws IOException {
        Selection current = selection(context);
        if (current.managed || TunnelService.running(context)
                || (expected != null && !expected.equals(current.json))) {
            throw new IOException("Server settings locked");
        }
        requireArray(servers);
        Bridge.describe(servers);
        replace(new File(context.getNoBackupFilesDir(), SERVERS), servers.getBytes(StandardCharsets.UTF_8));
    }
}
