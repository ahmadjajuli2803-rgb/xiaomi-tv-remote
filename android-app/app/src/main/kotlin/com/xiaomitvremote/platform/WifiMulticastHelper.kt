package com.xiaomitvremote.platform

import android.content.Context
import android.net.wifi.WifiManager

/**
 * Holds Android's `WifiManager.MulticastLock` ONLY during bounded mDNS discovery windows
 * so Wi-Fi hardware delivers UDP 224.0.0.251:5353 responses without draining battery at idle.
 */
class WifiMulticastHelper(context: Context) {
    private val wifiManager =
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private var multicastLock: WifiManager.MulticastLock? = null

    @Synchronized
    fun acquire() {
        val mgr = wifiManager ?: return
        if (multicastLock == null) {
            multicastLock = mgr.createMulticastLock("XiaomiTvRemote:mDNS").apply {
                setReferenceCounted(false)
            }
        }
        runCatching {
            if (multicastLock?.isHeld == false) {
                multicastLock?.acquire()
            }
        }
    }

    @Synchronized
    fun release() {
        runCatching {
            if (multicastLock?.isHeld == true) {
                multicastLock?.release()
            }
        }
    }
}
