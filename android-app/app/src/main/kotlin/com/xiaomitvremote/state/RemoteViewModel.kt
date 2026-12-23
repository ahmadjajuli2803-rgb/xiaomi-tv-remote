package com.xiaomitvremote.state

import android.content.Context
import com.xiaomitvremote.bridge.CoreEventCallback
import com.xiaomitvremote.bridge.NativeBridge
import com.xiaomitvremote.platform.KeystoreVault
import com.xiaomitvremote.platform.WifiMulticastHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONObject

enum class AppScreen {
    Home,
    Pairing,
    Remote,
    Settings
}

enum class ConnectionStateUi {
    DISCONNECTED,
    PROBING,
    PAIRING_REQUIRED,
    PAIRING_IN_PROGRESS,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    UNSUPPORTED
}

data class CapabilitiesUi(
    val dpad: Boolean = false,
    val ok: Boolean = false,
    val back: Boolean = false,
    val home: Boolean = false,
    val menu: Boolean = false,
    val volume: Boolean = false,
    val mute: Boolean = false,
    val power: Boolean = false,
    val playPause: Boolean = false,
    val textInput: Boolean = false,
    val holdRepeat: Boolean = false
)

data class DiscoveredDeviceUi(
    val id: String,
    val name: String,
    val ip: String,
    val model: String?,
    val hasAtvV2Mdns: Boolean,
    val isXiaomiHint: Boolean
)

data class SavedDeviceUi(
    val id: String,
    val name: String,
    val ip: String,
    val model: String?,
    val protocol: String,
    val hasPinnedCert: Boolean
)

data class RemoteUiState(
    val initialized: Boolean = false,
    val screen: AppScreen = AppScreen.Home,
    val isScanning: Boolean = false,
    val discoveredDevices: List<DiscoveredDeviceUi> = emptyList(),
    val savedDevices: List<SavedDeviceUi> = emptyList(),
    val connectionState: ConnectionStateUi = ConnectionStateUi.DISCONNECTED,
    val activeDeviceId: String? = null,
    val activeDeviceName: String? = null,
    val activeIp: String? = null,
    val activeProtocol: String? = null,
    val reconnectAttempt: Int? = null,
    val capabilities: CapabilitiesUi = CapabilitiesUi(),
    val volumeLevel: Int? = null,
    val volumeMax: Int? = null,
    val isMuted: Boolean? = null,
    val isPowerOn: Boolean? = null,
    val currentApp: String? = null,
    val latencyMs: Int? = null,
    val autoReconnectOnLaunch: Boolean = true,
    val preferExperimentalMilink: Boolean = true,
    val pairingCodePromptActive: Boolean = false,
    val errorCode: String? = null,
    val errorMessage: String? = null
)

/**
 * Thin Android state holder bridging Jetpack Compose UI and the Rust core via Direct JNI.
 */
class RemoteController(context: Context) : CoreEventCallback {

    private val appContext = context.applicationContext
    private val vault = KeystoreVault(appContext)
    private val multicastHelper = WifiMulticastHelper(appContext)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _uiState = MutableStateFlow(RemoteUiState())
    val uiState: StateFlow<RemoteUiState> = _uiState.asStateFlow()

    private var autoReconnectAttempted = false

    fun initialize() {
        scope.launch {
            val packedIdentity = vault.loadOrCreateIdentity { NativeBridge.nativeGenerateIdentity() }
            val storeJson = vault.loadStoreJson()
            val ok = NativeBridge.nativeInit(packedIdentity, storeJson, this@RemoteController)
            if (ok) {
                _uiState.update { it.copy(initialized = true) }
            } else {
                _uiState.update {
                    it.copy(
                        errorCode = "INIT_FAILED",
                        errorMessage = "Failed to initialize Rust core runtime"
                    )
                }
            }
        }
    }

    fun navigate(screen: AppScreen) {
        _uiState.update { it.copy(screen = screen, errorCode = null, errorMessage = null) }
    }

    fun clearError() {
        _uiState.update { it.copy(errorCode = null, errorMessage = null) }
    }

    fun startDiscovery(windowMs: Int = 4000) {
        clearError()
        multicastHelper.acquire()
        NativeBridge.nativeStartDiscovery(windowMs)
    }

    fun stopDiscovery() {
        NativeBridge.nativeStopDiscovery()
        multicastHelper.release()
        _uiState.update { it.copy(isScanning = false) }
    }

    fun connectDevice(deviceId: String = "", name: String = "", ip: String) {
        clearError()
        NativeBridge.nativeConnect(deviceId, name, ip.trim())
    }

    fun startPairing(deviceId: String, name: String, ip: String) {
        clearError()
        _uiState.update {
            it.copy(
                screen = AppScreen.Pairing,
                activeDeviceId = deviceId,
                activeDeviceName = name,
                activeIp = ip,
                activeProtocol = "ANDROID_TV_REMOTE_V2",
                pairingCodePromptActive = false
            )
        }
        NativeBridge.nativeStartPairing(deviceId, name, ip)
    }

    fun submitPairingCode(code: String) {
        clearError()
        NativeBridge.nativeSubmitPairingCode(code.trim().uppercase())
    }

    fun cancelPairing() {
        NativeBridge.nativeCancelPairing()
        _uiState.update {
            it.copy(
                screen = AppScreen.Home,
                pairingCodePromptActive = false,
                errorCode = null,
                errorMessage = null
            )
        }
    }

    fun sendKey(keyName: String, actionName: String = "TAP") {
        NativeBridge.nativeSendKey(keyName, actionName)
    }

    fun sendText(text: String) {
        if (text.isNotEmpty()) {
            NativeBridge.nativeSendText(text)
        }
    }

    fun disconnect() {
        NativeBridge.nativeDisconnect()
        _uiState.update { it.copy(screen = AppScreen.Home) }
    }

    fun removeSavedDevice(deviceId: String) {
        NativeBridge.nativeRemoveDevice(deviceId)
    }

    fun updatePreferences(autoReconnect: Boolean, preferMilink: Boolean) {
        NativeBridge.nativeUpdatePreferences(autoReconnect, preferMilink)
    }

    fun onAppForeground() {
        if (_uiState.value.initialized) {
            NativeBridge.nativeOnAppForeground()
        }
    }

    fun onAppBackground() {
        multicastHelper.release()
        if (_uiState.value.initialized) {
            NativeBridge.nativeOnAppBackground()
        }
    }

    fun shutdown() {
        multicastHelper.release()
        NativeBridge.nativeShutdown()
        scope.cancel()
    }

    override fun onCoreEvent(eventJson: String) {
        runCatching {
            val obj = JSONObject(eventJson)
            when (obj.optString("type")) {
                "DISCOVERY_STARTED" -> {
                    _uiState.update { it.copy(isScanning = true) }
                }

                "DISCOVERY_FINISHED" -> {
                    multicastHelper.release()
                    val arr = obj.optJSONArray("devices")
                    val list = buildList {
                        if (arr != null) {
                            for (i in 0 until arr.length()) {
                                val d = arr.getJSONObject(i)
                                add(
                                    DiscoveredDeviceUi(
                                        id = d.optString("id"),
                                        name = d.optString("name"),
                                        ip = d.optString("ip"),
                                        model = d.optString("model").takeIf { it.isNotEmpty() && it != "null" },
                                        hasAtvV2Mdns = d.optBoolean("has_atv_remote_v2_mdns", false),
                                        isXiaomiHint = d.optBoolean("is_xiaomi_hint", false)
                                    )
                                )
                            }
                        }
                    }
                    _uiState.update { it.copy(isScanning = false, discoveredDevices = list) }
                }

                "CONNECTION_STATE_CHANGED" -> {
                    val stateStr = obj.optString("state", "DISCONNECTED")
                    val state = runCatching { ConnectionStateUi.valueOf(stateStr) }
                        .getOrDefault(ConnectionStateUi.DISCONNECTED)
                    val devId = obj.optString("device_id").takeIf { it.isNotEmpty() && it != "null" }
                    val devName = obj.optString("device_name").takeIf { it.isNotEmpty() && it != "null" }
                    val ip = obj.optString("ip").takeIf { it.isNotEmpty() && it != "null" }
                    val proto = obj.optString("protocol").takeIf { it.isNotEmpty() && it != "null" }
                    val attempt = if (obj.has("attempt") && !obj.isNull("attempt")) obj.optInt("attempt") else null

                    _uiState.update { cur ->
                        val nextScreen = when (state) {
                            ConnectionStateUi.CONNECTED -> AppScreen.Remote
                            ConnectionStateUi.PAIRING_REQUIRED,
                            ConnectionStateUi.PAIRING_IN_PROGRESS -> AppScreen.Pairing
                            else -> cur.screen
                        }
                        cur.copy(
                            screen = nextScreen,
                            connectionState = state,
                            activeDeviceId = devId ?: cur.activeDeviceId,
                            activeDeviceName = devName ?: cur.activeDeviceName,
                            activeIp = ip ?: cur.activeIp,
                            activeProtocol = proto ?: cur.activeProtocol,
                            reconnectAttempt = attempt,
                            pairingCodePromptActive = if (state == ConnectionStateUi.PAIRING_REQUIRED) false else cur.pairingCodePromptActive
                        )
                    }

                    // Automatically kick off pairing handshake on port 6467 when PairingRequired is entered
                    if (state == ConnectionStateUi.PAIRING_REQUIRED && !ip.isNullOrEmpty()) {
                        NativeBridge.nativeStartPairing(devId ?: "", devName ?: "", ip)
                    }
                }

                "PAIRING_PROMPT" -> {
                    _uiState.update {
                        it.copy(
                            screen = AppScreen.Pairing,
                            activeDeviceId = obj.optString("device_id"),
                            activeDeviceName = obj.optString("device_name"),
                            activeIp = obj.optString("ip"),
                            activeProtocol = obj.optString("protocol"),
                            pairingCodePromptActive = true,
                            errorCode = null,
                            errorMessage = null
                        )
                    }
                }

                "PAIRING_SUCCEEDED" -> {
                    _uiState.update { it.copy(pairingCodePromptActive = false) }
                }

                "CAPABILITIES_UPDATED" -> {
                    val c = obj.optJSONObject("capabilities") ?: return
                    _uiState.update {
                        it.copy(
                            capabilities = CapabilitiesUi(
                                dpad = c.optBoolean("dpad"),
                                ok = c.optBoolean("ok"),
                                back = c.optBoolean("back"),
                                home = c.optBoolean("home"),
                                menu = c.optBoolean("menu"),
                                volume = c.optBoolean("volume"),
                                mute = c.optBoolean("mute"),
                                power = c.optBoolean("power"),
                                playPause = c.optBoolean("play_pause"),
                                textInput = c.optBoolean("text_input"),
                                holdRepeat = c.optBoolean("hold_repeat")
                            )
                        )
                    }
                }

                "VOLUME_UPDATED" -> {
                    _uiState.update {
                        it.copy(
                            volumeLevel = obj.optInt("level"),
                            volumeMax = obj.optInt("max"),
                            isMuted = obj.optBoolean("muted")
                        )
                    }
                }

                "POWER_UPDATED" -> {
                    _uiState.update { it.copy(isPowerOn = obj.optBoolean("is_on")) }
                }

                "CURRENT_APP_UPDATED" -> {
                    _uiState.update { it.copy(currentApp = obj.optString("package_name")) }
                }

                "LATENCY_UPDATED" -> {
                    _uiState.update { it.copy(latencyMs = obj.optInt("rtt_ms")) }
                }

                "SAVED_DEVICES_UPDATED" -> {
                    val storeJson = obj.optString("store_json")
                    if (storeJson.isNotEmpty()) {
                        scope.launch { vault.saveStoreJson(storeJson) }
                    }
                    val prefs = obj.optJSONObject("preferences")
                    val autoReconnect = prefs?.optBoolean("auto_reconnect_on_launch", true) ?: true
                    val preferMilink = prefs?.optBoolean("prefer_experimental_milink", true) ?: true
                    val lastId = prefs?.optString("last_device_id")?.takeIf { it.isNotEmpty() && it != "null" }

                    val arr = obj.optJSONArray("devices")
                    val saved = buildList {
                        if (arr != null) {
                            for (i in 0 until arr.length()) {
                                val d = arr.getJSONObject(i)
                                add(
                                    SavedDeviceUi(
                                        id = d.optString("id"),
                                        name = d.optString("name"),
                                        ip = d.optString("ip"),
                                        model = d.optString("model").takeIf { it.isNotEmpty() && it != "null" },
                                        protocol = d.optString("protocol"),
                                        hasPinnedCert = d.optString("pinned_cert_sha256")
                                            .let { it.isNotEmpty() && it != "null" }
                                    )
                                )
                            }
                        }
                    }

                    _uiState.update {
                        it.copy(
                            savedDevices = saved,
                            autoReconnectOnLaunch = autoReconnect,
                            preferExperimentalMilink = preferMilink
                        )
                    }

                    // Controlled one-shot auto-reconnect on launch if enabled
                    if (!autoReconnectAttempted && autoReconnect && saved.isNotEmpty()) {
                        autoReconnectAttempted = true
                        val target = saved.firstOrNull { it.id == lastId } ?: saved.first()
                        NativeBridge.nativeConnect(target.id, target.name, target.ip)
                    }
                }

                "ERROR" -> {
                    val err = obj.optJSONObject("error") ?: return
                    _uiState.update {
                        it.copy(
                            errorCode = err.optString("code"),
                            errorMessage = err.optString("message")
                        )
                    }
                }
            }
        }
    }
}

fun formatProtocolLabel(protocol: String?): String = when (protocol) {
    "MI_LINK" -> "Xiaomi MiLink (Experimental · TCP 6091)"
    "ANDROID_TV_REMOTE_V2" -> "Android TV Remote v2 (TLS 1.2)"
    else -> "Auto / Detecting"
}
