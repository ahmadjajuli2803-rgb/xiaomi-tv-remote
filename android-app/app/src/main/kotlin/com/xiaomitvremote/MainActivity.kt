package com.xiaomitvremote

import android.os.Bundle
import android.view.KeyEvent
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.xiaomitvremote.state.AppScreen
import com.xiaomitvremote.state.ConnectionStateUi
import com.xiaomitvremote.state.RemoteController
import com.xiaomitvremote.ui.HomeScreen
import com.xiaomitvremote.ui.PairingScreen
import com.xiaomitvremote.ui.RemoteScreen
import com.xiaomitvremote.ui.SettingsScreen
import com.xiaomitvremote.ui.theme.RemoteColors
import com.xiaomitvremote.ui.theme.XiaomiTvRemoteTheme

class MainActivity : ComponentActivity() {

    private lateinit var controller: RemoteController

    private val lifecycleObserver = LifecycleEventObserver { _, event ->
        when (event) {
            Lifecycle.Event.ON_START -> controller.onAppForeground()
            Lifecycle.Event.ON_STOP -> controller.onAppBackground()
            else -> Unit
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        controller = RemoteController(applicationContext)
        controller.initialize()
        lifecycle.addObserver(lifecycleObserver)

        setContent {
            XiaomiTvRemoteTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = RemoteColors.Bg
                ) {
                    val state by controller.uiState.collectAsState()

                    when (state.screen) {
                        AppScreen.Home -> HomeScreen(
                            state = state,
                            onScanToggle = {
                                if (state.isScanning) controller.stopDiscovery()
                                else controller.startDiscovery()
                            },
                            onConnectDiscovered = { dev ->
                                controller.connectDevice(dev.id, dev.name, dev.ip)
                            },
                            onConnectSaved = { dev ->
                                controller.connectDevice(dev.id, dev.name, dev.ip)
                            },
                            onRemoveSaved = { controller.removeSavedDevice(it) },
                            onConnectManualIp = { ip, label ->
                                controller.connectDevice("", label, ip)
                            },
                            onOpenRemote = { controller.navigate(AppScreen.Remote) },
                            onOpenSettings = { controller.navigate(AppScreen.Settings) },
                            onDismissError = { controller.clearError() }
                        )

                        AppScreen.Pairing -> PairingScreen(
                            state = state,
                            onSubmitCode = { controller.submitPairingCode(it) },
                            onRetryStartPairing = {
                                val ip = state.activeIp
                                if (!ip.isNullOrBlank()) {
                                    controller.startPairing(
                                        state.activeDeviceId ?: "",
                                        state.activeDeviceName ?: "Xiaomi TV",
                                        ip
                                    )
                                }
                            },
                            onCancel = { controller.cancelPairing() },
                            onDismissError = { controller.clearError() }
                        )

                        AppScreen.Remote -> RemoteScreen(
                            state = state,
                            onSendKey = { k, a -> controller.sendKey(k, a) },
                            onSendText = { controller.sendText(it) },
                            onBackToHome = { controller.navigate(AppScreen.Home) },
                            onOpenSettings = { controller.navigate(AppScreen.Settings) },
                            onDisconnect = { controller.disconnect() },
                            onDismissError = { controller.clearError() }
                        )

                        AppScreen.Settings -> SettingsScreen(
                            state = state,
                            onUpdatePreferences = { auto, milink ->
                                controller.updatePreferences(auto, milink)
                            },
                            onRemoveSavedDevice = { controller.removeSavedDevice(it) },
                            onBack = {
                                val dest = if (state.connectionState == ConnectionStateUi.CONNECTED) {
                                    AppScreen.Remote
                                } else {
                                    AppScreen.Home
                                }
                                controller.navigate(dest)
                            }
                        )
                    }
                }
            }
        }
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent?): Boolean {
        val state = controller.uiState.value
        if (state.screen == AppScreen.Remote &&
            state.connectionState == ConnectionStateUi.CONNECTED &&
            state.capabilities.volume
        ) {
            when (keyCode) {
                KeyEvent.KEYCODE_VOLUME_UP -> {
                    controller.sendKey("VOLUME_UP", "TAP")
                    return true
                }
                KeyEvent.KEYCODE_VOLUME_DOWN -> {
                    controller.sendKey("VOLUME_DOWN", "TAP")
                    return true
                }
            }
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun onDestroy() {
        lifecycle.removeObserver(lifecycleObserver)
        controller.shutdown()
        super.onDestroy()
    }
}
