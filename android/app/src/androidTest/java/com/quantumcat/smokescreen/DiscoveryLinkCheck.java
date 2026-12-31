package com.quantumcat.smokescreen;

/** Offline checks. These synthetic IDs do not refer to any saved devices. */
public final class DiscoveryLinkCheck {
    private DiscoveryLinkCheck() {}

    private static void reject(Runnable parse) {
        try {
            parse.run();
            throw new AssertionError("Invalid discovery input was accepted");
        } catch (IllegalArgumentException expected) {
            // No network or clipboard access is needed.
        }
    }

    public static void main(String[] args) {
        String base = "https://discover.qcat.dev/peer/";
        String stem = new String(new char[51]).replace('\0', 'B');
        for (String last : new String[]{"A", "Q"}) {
            String id = "qpeer:" + stem + last;
            String link = base + stem + last;
            DiscoveryLink publicLink = DiscoveryLink.parse(link);
            if (publicLink.invitation || !id.equals(publicLink.peerID) || !link.equals(DiscoveryLink.forServer(id))) {
                throw new AssertionError("Canonical link failed to round trip");
            }
            String invitation = link + "#pair=";
            String token = stem.substring(0, 40) + "-_";
            for (char suffix : "AEIMQUYcgkosw048".toCharArray()) {
                DiscoveryLink parsed = DiscoveryLink.parse(invitation + token + suffix);
                if (!parsed.invitation || !id.equals(parsed.peerID) || !link.equals(DiscoveryLink.forServer(parsed.peerID))) {
                    throw new AssertionError("Invitation was not distinguished from its public link");
                }
            }
            for (String bad : new String[]{"", token, token + "B", token + "A=", token + "/",
                    token + "A#pair=", token + "A?", token + "A\n", token + "A "}) {
                reject(() -> DiscoveryLink.parse(invitation + bad));
            }
        }
        for (String bad : new String[]{"", stem, stem + "B", stem + "AA", stem + "1",
                "qpeer:" + stem + "A", stem + "A/", stem + "A?query", stem + "A#fragment",
                stem + "A\n", stem + "a", stem + "%41"}) {
            reject(() -> DiscoveryLink.parse(base + bad));
            reject(() -> DiscoveryLink.forServer("qpeer:" + bad));
        }
        for (String host : new String[]{"http://discover.qcat.dev", "https://example.org",
                "https://discover.qcat.dev:443", "https://discover.qcat.dev@example.org",
                "https://discover.qcat.dev.example.org", "https://discover.qcat.dev/foo/.."}) {
            reject(() -> DiscoveryLink.parse(host + "/peer/" + stem + "Q"));
        }
        String item = "{\"Name\":\"new\"}";
        if (!("[" + item + "]").equals(DiscoveryLink.append("", item))
                || !("[{\"Name\":\"first\"}," + item + "]").equals(
                        DiscoveryLink.append("[{\"Name\":\"first\"}]\n", item))) {
            throw new AssertionError("A link import changed the previous entry");
        }
    }

    static void checkBridge() {
        main(new String[0]);
        reject(() -> Bridge.discover("invalid"));
        reject(() -> Bridge.serverQR("invalid", "{}"));
        reject(() -> Bridge.serverQR("invalid", null));
        long handle = Bridge.newPairing();
        if (Bridge.confirmPairing(handle)) throw new AssertionError("Confirmed before receiving a code");
        Bridge.cancelPairing(handle);
        Bridge.cancelPairing(handle);
        if (Bridge.confirmPairing(handle)) throw new AssertionError("Confirmed a cancelled pairing");
        reject(() -> Bridge.pairingCode(handle));
        reject(() -> Bridge.pairingServer(handle));
        byte[] seed = Bridge.generate();
        handleInvalidInvitation(seed);
    }

    private static void handleInvalidInvitation(byte[] seed) {
        long handle = Bridge.newPairing();
        try {
            Bridge.requestPairing(handle, seed, "invalid");
            reject(() -> Bridge.pairingCode(handle));
            if (Bridge.confirmPairing(handle)) throw new AssertionError("Confirmed an invalid invitation");
            reject(() -> Bridge.pairingServer(handle));
        } finally {
            java.util.Arrays.fill(seed, (byte) 0);
            Bridge.cancelPairing(handle);
        }
    }
}
