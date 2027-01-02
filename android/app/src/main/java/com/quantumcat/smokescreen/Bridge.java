package com.quantumcat.smokescreen;

final class Bridge {
    static { System.loadLibrary("qcat"); }
    private Bridge() {}
    static native byte[] generate();
    static native String publicPeer(byte[] seed);
    static native String importServer(String descriptor);
    static native String importServers(String servers);
    static native String describe(String servers);
    static native byte[] serverQR(String peerID, String saved);
    static native String discover(String peerID);
    static native long newPairing();
    static native void requestPairing(long handle, byte[] seed, String invitation);
    static native String pairingCode(long handle);
    static native boolean confirmPairing(long handle);
    static native String pairingServer(long handle);
    static native void cancelPairing(long handle);
    static native long newTimeline();
    static native void event(long timeline, int kind, int route);
    static native String timeline(long timeline, boolean finish);
    static native long start(byte[] seed, String servers, String proxyAddress, int fd,
                             long network, java.util.function.BooleanSupplier wifi, long timeline);
    static native int ready(long handle);
    static native boolean homeReady(long handle);
    static native long directCount(long handle);
    static native boolean wifiReady(long handle);
    static native String diagnostics(long handle);
    static native boolean checkServers(long handle);
    static native void stop(long handle);
}
