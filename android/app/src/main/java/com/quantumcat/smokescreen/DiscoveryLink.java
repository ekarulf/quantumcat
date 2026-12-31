package com.quantumcat.smokescreen;

import java.util.regex.Pattern;

/** Only the canonical public discovery origin is offered by the Chromebook pilot. */
final class DiscoveryLink {
    private static final String BASE = "https://discover.qcat.dev/peer/";
    private static final Pattern ID = Pattern.compile("qpeer:[A-Z2-7]{51}[AQ]");
    // The last base64url digit of 32 bytes has two zero padding bits.
    private static final Pattern INVITE = Pattern.compile("pair=[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]");

    final String peerID;
    final boolean invitation;

    private DiscoveryLink(String peerID, boolean invitation) {
        this.peerID = peerID;
        this.invitation = invitation;
    }

    // Decide which flow to use only after validating the whole URL. Never
    // retain the private fragment in the public server description.
    static DiscoveryLink parse(String link) {
        if (!link.startsWith(BASE)) throw new IllegalArgumentException();
        int fragment = link.indexOf('#');
        if (fragment != -1 && !INVITE.matcher(link.substring(fragment + 1)).matches()) {
            throw new IllegalArgumentException();
        }
        String id = "qpeer:" + link.substring(BASE.length(), fragment == -1 ? link.length() : fragment);
        if (!ID.matcher(id).matches()) throw new IllegalArgumentException();
        return new DiscoveryLink(id, fragment != -1);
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
