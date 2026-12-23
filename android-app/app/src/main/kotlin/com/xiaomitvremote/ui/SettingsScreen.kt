package com.xiaomitvremote.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xiaomitvremote.BuildConfig
import com.xiaomitvremote.state.RemoteUiState
import com.xiaomitvremote.state.formatProtocolLabel
import com.xiaomitvremote.ui.theme.RemoteColors

@Composable
fun SettingsScreen(
    state: RemoteUiState,
    onUpdatePreferences: (autoReconnect: Boolean, preferMilink: Boolean) -> Unit,
    onRemoveSavedDevice: (String) -> Unit,
    onBack: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(RemoteColors.Bg)
            .padding(horizontal = 16.dp, vertical = 14.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "Settings & Diagnostics",
                color = RemoteColors.TextPrimary,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold
            )
            OutlinedButton(onClick = onBack) {
                Text("Back", color = RemoteColors.TextPrimary)
            }
        }

        // Active Protocol & Connection Info
        SettingsSectionCard(title = "Connection & Protocol Info") {
            InfoRow("Active TV", state.activeDeviceName ?: "None")
            InfoRow("IP Address", state.activeIp ?: "-")
            InfoRow("Protocol", formatProtocolLabel(state.activeProtocol))
            InfoRow("Status", state.connectionState.name)
            state.currentApp?.takeIf { it.isNotEmpty() }?.let { InfoRow("TV Foreground App", it) }
            state.latencyMs?.let { InfoRow("MiLink RTT Latency", "${it} ms") }
        }

        // Reconnect & Protocol Preferences
        SettingsSectionCard(title = "Preferences") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Auto-reconnect on launch", color = RemoteColors.TextPrimary, fontSize = 14.sp)
                    Text(
                        "Verify saved TV service and reconnect automatically when opening app.",
                        color = RemoteColors.TextSecondary,
                        fontSize = 12.sp
                    )
                }
                Switch(
                    checked = state.autoReconnectOnLaunch,
                    onCheckedChange = { onUpdatePreferences(it, state.preferExperimentalMilink) }
                )
            }
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Try experimental MiLink first", color = RemoteColors.TextPrimary, fontSize = 14.sp)
                    Text(
                        "Probe TCP 6091 before Android TV Remote v2 (disable to force TLS 1.2 pairing).",
                        color = RemoteColors.TextSecondary,
                        fontSize = 12.sp
                    )
                }
                Switch(
                    checked = state.preferExperimentalMilink,
                    onCheckedChange = { onUpdatePreferences(state.autoReconnectOnLaunch, it) }
                )
            }
        }

        // Saved Devices
        SettingsSectionCard(title = "Saved Devices (${state.savedDevices.size})") {
            if (state.savedDevices.isEmpty()) {
                Text("No saved devices.", color = RemoteColors.TextSecondary, fontSize = 13.sp)
            } else {
                state.savedDevices.forEach { dev ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(dev.name, color = RemoteColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                            Text(
                                "${dev.ip} · ${formatProtocolLabel(dev.protocol)}" +
                                    if (dev.hasPinnedCert) " · Cert Pinned" else "",
                                color = RemoteColors.TextSecondary,
                                fontSize = 12.sp
                            )
                        }
                        TextButton(onClick = { onRemoveSavedDevice(dev.id) }) {
                            Text("Delete", color = RemoteColors.StatusRed, fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        // Troubleshooting
        SettingsSectionCard(title = "Troubleshooting") {
            Text(
                text = "• Ensure phone and Xiaomi TV are on the same local Wi-Fi network (AP isolation disabled).\n" +
                    "• If auto-discovery finds no TV, enter the TV IP manually (TV Settings → Network → Wi-Fi).\n" +
                    "• Newer global Xiaomi Android TV / Google TV models use Android TV Remote v2 (TLS 1.2, ports 6466/6467) with a one-time 6-character hex code.\n" +
                    "• MiLink (TCP 6091) is experimental and only exists on select PatchWall/Mi TV firmware.\n" +
                    "• Older China/India MIUI TV models using only HTTP port 6095 are not supported in v2.0.\n" +
                    "• TVs in deep standby with Wi-Fi powered off cannot be woken over Wi-Fi (use the Bluetooth/IR remote).",
                color = RemoteColors.TextSecondary,
                fontSize = 12.sp,
                lineHeight = 18.sp
            )
        }

        // App Information
        SettingsSectionCard(title = "Application Info") {
            InfoRow("Version", "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
            InfoRow("Core Engine", "Rust (Direct JNI · Tokio · rustls TLS 1.2)")
            InfoRow("Network Mode", "100% Local LAN · Zero Cloud · Zero Telemetry")
        }
    }
}

@Composable
private fun SettingsSectionCard(
    title: String,
    content: @Composable () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(RemoteColors.Surface)
            .border(1.dp, RemoteColors.ControlBorder, RoundedCornerShape(12.dp))
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Text(
            text = title,
            color = RemoteColors.Accent,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold
        )
        content()
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            color = RemoteColors.TextSecondary,
            fontSize = 13.sp
        )
        Text(
            text = value,
            color = RemoteColors.TextPrimary,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
            textAlign = androidx.compose.ui.text.style.TextAlign.End,
            modifier = Modifier.weight(1f)
        )
    }
}
