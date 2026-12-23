package com.xiaomitvremote.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xiaomitvremote.state.AppScreen
import com.xiaomitvremote.state.ConnectionStateUi
import com.xiaomitvremote.state.DiscoveredDeviceUi
import com.xiaomitvremote.state.RemoteUiState
import com.xiaomitvremote.state.SavedDeviceUi
import com.xiaomitvremote.state.formatProtocolLabel
import com.xiaomitvremote.ui.theme.RemoteColors

@Composable
fun HomeScreen(
    state: RemoteUiState,
    onScanToggle: () -> Unit,
    onConnectDiscovered: (DiscoveredDeviceUi) -> Unit,
    onConnectSaved: (SavedDeviceUi) -> Unit,
    onRemoveSaved: (String) -> Unit,
    onConnectManualIp: (String, String) -> Unit,
    onOpenRemote: () -> Unit,
    onOpenSettings: () -> Unit,
    onDismissError: () -> Unit
) {
    var manualIp by remember { mutableStateOf("") }
    var manualName by remember { mutableStateOf("") }
    var showManual by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(RemoteColors.Bg)
            .padding(horizontal = 16.dp, vertical = 14.dp)
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column {
                Text(
                    text = "Xiaomi TV Remote",
                    color = RemoteColors.TextPrimary,
                    fontSize = 21.sp,
                    fontWeight = FontWeight.Bold
                )
                StatusBadge(state.connectionState, state.activeDeviceName, state.reconnectAttempt)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (state.connectionState == ConnectionStateUi.CONNECTED) {
                    OutlinedButton(onClick = onOpenRemote) {
                        Text("Remote", color = RemoteColors.Accent, fontSize = 13.sp)
                    }
                }
                OutlinedButton(onClick = onOpenSettings) {
                    Text("Settings", color = RemoteColors.TextPrimary, fontSize = 13.sp)
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        if (state.errorMessage != null) {
            ErrorBanner(
                code = state.errorCode,
                message = state.errorMessage,
                onDismiss = onDismissError
            )
            Spacer(Modifier.height(10.dp))
        }

        // Primary Action Row: Scan TV + Manual IP Toggle
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Button(
                onClick = onScanToggle,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (state.isScanning) RemoteColors.Control else RemoteColors.Accent
                ),
                shape = RoundedCornerShape(12.dp)
            ) {
                Text(
                    text = if (state.isScanning) "Stop Scan (mDNS…)" else "Scan TV",
                    fontWeight = FontWeight.SemiBold,
                    color = RemoteColors.TextPrimary
                )
            }

            OutlinedButton(
                onClick = { showManual = !showManual },
                modifier = Modifier.height(48.dp),
                shape = RoundedCornerShape(12.dp)
            ) {
                Text(
                    text = if (showManual) "Hide IP" else "Manual IP",
                    color = RemoteColors.TextPrimary
                )
            }
        }

        if (showManual) {
            Spacer(Modifier.height(12.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(RemoteColors.Surface)
                    .border(1.dp, RemoteColors.ControlBorder, RoundedCornerShape(12.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Connect by IP Address",
                    color = RemoteColors.TextPrimary,
                    fontWeight = FontWeight.Medium,
                    fontSize = 14.sp
                )
                OutlinedTextField(
                    value = manualIp,
                    onValueChange = { manualIp = it },
                    label = { Text("TV IPv4 (e.g. 192.168.1.42)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = manualName,
                    onValueChange = { manualName = it },
                    label = { Text("Label (optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        if (manualIp.isNotBlank()) {
                            onConnectManualIp(manualIp.trim(), manualName.trim())
                        }
                    },
                    enabled = manualIp.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = RemoteColors.Accent)
                ) {
                    Text("Connect")
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // Discovered TVs Section
            item {
                Text(
                    text = "Discovered Devices (${state.discoveredDevices.size})",
                    color = RemoteColors.TextSecondary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
            if (state.discoveredDevices.isEmpty()) {
                item {
                    EmptyHintCard(
                        if (state.isScanning) {
                            "Searching local Wi-Fi via mDNS (_androidtvremote2._tcp & _googlecast._tcp)…"
                        } else {
                            "Tap 'Scan TV' while on the same Wi-Fi network as your Xiaomi TV, or use Manual IP."
                        }
                    )
                }
            } else {
                items(state.discoveredDevices, key = { "disc-${it.id}-${it.ip}" }) { dev ->
                    DeviceCard(
                        title = dev.name,
                        subtitle = buildString {
                            append(dev.ip)
                            dev.model?.let { append(" · $it") }
                            if (dev.hasAtvV2Mdns) append(" · ATV v2")
                            if (dev.isXiaomiHint) append(" · Xiaomi")
                        },
                        actionLabel = "Connect",
                        onClick = { onConnectDiscovered(dev) }
                    )
                }
            }

            item { Spacer(Modifier.height(6.dp)) }

            // Saved TVs Section
            item {
                Text(
                    text = "Saved Devices (${state.savedDevices.size})",
                    color = RemoteColors.TextSecondary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
            if (state.savedDevices.isEmpty()) {
                item {
                    EmptyHintCard("No saved TVs yet. Connected or paired TVs will appear here for quick reconnect.")
                }
            } else {
                items(state.savedDevices, key = { "saved-${it.id}" }) { dev ->
                    DeviceCard(
                        title = dev.name,
                        subtitle = "${dev.ip} · ${formatProtocolLabel(dev.protocol)}",
                        actionLabel = "Connect",
                        secondaryLabel = "Remove",
                        onClick = { onConnectSaved(dev) },
                        onSecondaryClick = { onRemoveSaved(dev.id) }
                    )
                }
            }
        }
    }
}

@Composable
fun StatusBadge(state: ConnectionStateUi, deviceName: String?, attempt: Int?) {
    val (color, label) = when (state) {
        ConnectionStateUi.CONNECTED -> RemoteColors.StatusGreen to "Connected · ${deviceName ?: "TV"}"
        ConnectionStateUi.PROBING -> RemoteColors.StatusAmber to "Checking TV services…"
        ConnectionStateUi.CONNECTING -> RemoteColors.StatusAmber to "Connecting…"
        ConnectionStateUi.PAIRING_REQUIRED,
        ConnectionStateUi.PAIRING_IN_PROGRESS -> RemoteColors.StatusAmber to "Pairing required"
        ConnectionStateUi.RECONNECTING -> RemoteColors.StatusAmber to "Reconnecting (attempt ${attempt ?: 1})…"
        ConnectionStateUi.UNSUPPORTED -> RemoteColors.StatusRed to "Device unsupported"
        ConnectionStateUi.DISCONNECTED -> RemoteColors.TextSecondary to "Disconnected"
    }
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 2.dp)) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Spacer(Modifier.width(6.dp))
        Text(text = label, color = color, fontSize = 12.sp)
    }
}

@Composable
fun ErrorBanner(code: String?, message: String, onDismiss: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(RemoteColors.StatusRed.copy(alpha = 0.16f))
            .border(1.dp, RemoteColors.StatusRed.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f)) {
            if (!code.isNullOrEmpty()) {
                Text(code, color = RemoteColors.StatusRed, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            }
            Text(message, color = RemoteColors.TextPrimary, fontSize = 13.sp)
        }
        TextButton(onClick = onDismiss) {
            Text("OK", color = RemoteColors.TextPrimary)
        }
    }
}

@Composable
private fun EmptyHintCard(text: String) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(RemoteColors.Surface)
            .padding(14.dp)
    ) {
        Text(text = text, color = RemoteColors.TextSecondary, fontSize = 13.sp)
    }
}

@Composable
private fun DeviceCard(
    title: String,
    subtitle: String,
    actionLabel: String,
    secondaryLabel: String? = null,
    onClick: () -> Unit,
    onSecondaryClick: (() -> Unit)? = null
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(RemoteColors.Surface)
            .border(1.dp, RemoteColors.ControlBorder, RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = RemoteColors.TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(2.dp))
            Text(text = subtitle, color = RemoteColors.TextSecondary, fontSize = 12.sp)
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (secondaryLabel != null && onSecondaryClick != null) {
                TextButton(onClick = onSecondaryClick) {
                    Text(secondaryLabel, color = RemoteColors.StatusRed, fontSize = 12.sp)
                }
            }
            TextButton(onClick = onClick) {
                Text(actionLabel, color = RemoteColors.Accent, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            }
        }
    }
}
