package com.quantumcat.smokescreen;

import java.util.regex.Pattern;

/** Only the canonical public discovery origin is offered by the Chromebook pilot. */
final class DiscoveryLink {
    private static final String BASE = "https://discover.qcat.dev/peer/";
    private static final Pattern ID = Pattern.compile("qpeer:[A-Z2-7]{51}[AQ]");

    private DiscoveryLink() {}

    static String peerID(String link) {
        if (!link.startsWith(BASE)) throw new IllegalArgumentException();
        String id = "qpeer:" + link.substring(BASE.length());
        if (!ID.matcher(id).matches()) throw new IllegalArgumentException();
        return id;
    }

    static String forServer(String id) {
        if (!ID.matcher(id).matches()) throw new IllegalArgumentException();
        return BASE + id.substring("qpeer:".length());
    }

    // Both inputs come from the native descriptor validator. Preserve existing
    // pins byte-for-byte, including any fields that a JSON re-encoder might alter.
    static String append(String previous, String descriptor) {
        if (previous.isEmpty()) return "[" + descriptor + "]";
        int end = previous.lastIndexOf(']');
        if (end < 0) throw new IllegalArgumentException();
        return previous.substring(0, end) + "," + descriptor + "]";
    }
}
