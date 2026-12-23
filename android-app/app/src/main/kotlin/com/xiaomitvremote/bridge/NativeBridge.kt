package com.xiaomitvremote.bridge

/**
 * Callback interface invoked from the Rust core worker thread when state or events change.
 */
interface CoreEventCallback {
    fun onCoreEvent(eventJson: String)
}

/**
 * Direct JNI bridge to `libxiaomi_tv_remote_core.so`.
 *
 * All networking, mDNS discovery, TLS 1.2 mTLS, Polo v2 pairing, MiLink framing, and
 * reconnection execute inside the Rust worker thread — never on Android's main thread.
 */
object NativeBridge {
    init {
        System.loadLibrary("xiaomi_tv_remote_core")
    }

    @JvmStatic
    external fun nativeGenerateIdentity(): ByteArray?

    @JvmStatic
    external fun nativeInit(
        packedIdentity: ByteArray,
        storeJson: String,
        callback: CoreEventCallback
    ): Boolean

    @JvmStatic
    external fun nativeStartDiscovery(windowMs: Int): Boolean

    @JvmStatic
    external fun nativeStopDiscovery(): Boolean

    @JvmStatic
    external fun nativeConnect(deviceId: String, name: String, ip: String): Boolean

    @JvmStatic
    external fun nativeStartPairing(deviceId: String, name: String, ip: String): Boolean

    @JvmStatic
    external fun nativeSubmitPairingCode(code: String): Boolean

    @JvmStatic
    external fun nativeCancelPairing(): Boolean

    @JvmStatic
    external fun nativeSendKey(keyName: String, actionName: String): Boolean

    @JvmStatic
    external fun nativeSendText(text: String): Boolean

    @JvmStatic
    external fun nativeDisconnect(): Boolean

    @JvmStatic
    external fun nativeRemoveDevice(deviceId: String): Boolean

    @JvmStatic
    external fun nativeUpdatePreferences(
        autoReconnectOnLaunch: Boolean,
        preferExperimentalMilink: Boolean
    ): Boolean

    @JvmStatic
    external fun nativeOnAppBackground(): Boolean

    @JvmStatic
    external fun nativeOnAppForeground(): Boolean

    @JvmStatic
    external fun nativeShutdown(): Boolean
}
