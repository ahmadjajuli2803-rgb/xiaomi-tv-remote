# Keep JNI bridge methods and callback invoked directly by libxiaomi_tv_remote_core.so
-keep class com.xiaomitvremote.bridge.NativeBridge {
    public static native *;
}
-keep interface com.xiaomitvremote.bridge.CoreEventCallback {
    public void onCoreEvent(java.lang.String);
}
-keep class * implements com.xiaomitvremote.bridge.CoreEventCallback {
    public void onCoreEvent(java.lang.String);
}

# Strip debug/verbose logs in release builds
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
