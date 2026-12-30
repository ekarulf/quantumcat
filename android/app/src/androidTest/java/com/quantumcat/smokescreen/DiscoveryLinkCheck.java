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
            if (!id.equals(DiscoveryLink.peerID(link)) || !link.equals(DiscoveryLink.forServer(id))) {
                throw new AssertionError("Canonical link failed to round trip");
            }
        }
        for (String bad : new String[]{"", stem, stem + "B", stem + "AA", stem + "1",
                "qpeer:" + stem + "A", stem + "A/", stem + "A?query", stem + "A#fragment",
                stem + "A\n", stem + "a", stem + "%41"}) {
            reject(() -> DiscoveryLink.peerID(base + bad));
            reject(() -> DiscoveryLink.forServer("qpeer:" + bad));
        }
        for (String host : new String[]{"http://discover.qcat.dev", "https://example.org",
                "https://discover.qcat.dev:443", "https://discover.qcat.dev@example.org",
                "https://discover.qcat.dev.example.org", "https://discover.qcat.dev/foo/.."}) {
            reject(() -> DiscoveryLink.peerID(host + "/peer/" + stem + "Q"));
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
    }
}
