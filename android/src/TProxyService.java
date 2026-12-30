// JNI entry points required by the native library bundled in com.zaneschepke:hevtunnel:1.0.1.
package org.amnezia.awg.hevtunnel;
public final class TProxyService {
    private TProxyService() {}
    static { System.loadLibrary("hev-socks5-tunnel"); }
    public static native void TProxyStartService(String path, int fd);
    public static native void TProxyStopService();
    public static native long[] TProxyGetStats();
}
