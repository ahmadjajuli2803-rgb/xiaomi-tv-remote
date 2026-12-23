package com.xiaomitvremote.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xiaomitvremote.state.ConnectionStateUi
import com.xiaomitvremote.state.RemoteUiState
import com.xiaomitvremote.state.formatProtocolLabel
import com.xiaomitvremote.ui.theme.RemoteColors

@Composable
fun RemoteScreen(
    state: RemoteUiState,
    onSendKey: (keyName: String, actionName: String) -> Unit,
    onSendText: (String) -> Unit,
    onBackToHome: () -> Unit,
    onOpenSettings: () -> Unit,
    onDisconnect: () -> Unit,
    onDismissError: () -> Unit
) {
    val haptics = LocalHapticFeedback.current
    val caps = state.capabilities
    val isConnected = state.connectionState == ConnectionStateUi.CONNECTED
    var showKeyboard by remember { mutableStateOf(false) }
    var textDraft by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(RemoteColors.Bg)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Top Header: TV Name, Status, Protocol Info, Navigation
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = state.activeDeviceName ?: "Xiaomi TV",
                    color = RemoteColors.TextPrimary,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold
                )
                StatusBadge(state.connectionState, state.activeIp, state.reconnectAttempt)
                val meta = buildString {
                    append(formatProtocolLabel(state.activeProtocol))
                    state.latencyMs?.let { append(" · ${it}ms") }
                    if (state.volumeLevel != null && state.volumeMax != null) {
                        val muteTag = if (state.isMuted == true) " (Muted)" else ""
                        append(" · Vol ${state.volumeLevel}/${state.volumeMax}$muteTag")
                    }
                }
                Text(text = meta, color = RemoteColors.TextSecondary, fontSize = 11.sp)
            }

            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                SmallHeaderButton("TVs", onClick = onBackToHome)
                SmallHeaderButton("Info", onClick = onOpenSettings)
            }
        }

        if (state.errorMessage != null) {
            Spacer(Modifier.height(8.dp))
            ErrorBanner(state.errorCode, state.errorMessage, onDismissError)
        }

        Spacer(Modifier.height(10.dp))

        // Top Utility Row: Conditional Power + Conditional Keyboard + Disconnect
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (caps.power) {
                PillKeyButton(
                    label = "POWER",
                    accentColor = RemoteColors.StatusRed,
                    enabled = isConnected,
                    onTap = {
                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                        onSendKey("POWER", "TAP")
                    }
                )
            } else {
                Spacer(Modifier.width(72.dp))
            }

            if (caps.textInput) {
                PillKeyButton(
                    label = if (showKeyboard) "HIDE KB" else "KEYBOARD",
                    accentColor = if (showKeyboard) RemoteColors.Accent else RemoteColors.TextPrimary,
                    enabled = isConnected,
                    onTap = { showKeyboard = !showKeyboard }
                )
            }

            PillKeyButton(
                label = "DISCONNECT",
                accentColor = RemoteColors.TextSecondary,
                enabled = true,
                onTap = onDisconnect
            )
        }

        // Native Android Keyboard Input Panel (only when supported & opened)
        if (caps.textInput && showKeyboard) {
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(RemoteColors.Surface)
                    .border(1.dp, RemoteColors.ControlBorder, RoundedCornerShape(12.dp))
                    .padding(10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                OutlinedTextField(
                    value = textDraft,
                    onValueChange = { textDraft = it },
                    placeholder = { Text("Type text for TV…", fontSize = 13.sp) },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                Button(
                    onClick = {
                        if (textDraft.isNotEmpty()) {
                            onSendText(textDraft)
                            textDraft = ""
                        }
                    },
                    enabled = isConnected && textDraft.isNotEmpty(),
                    colors = ButtonDefaults.buttonColors(containerColor = RemoteColors.Accent)
                ) {
                    Text("Send", fontSize = 12.sp)
                }
                OutlinedButton(
                    onClick = { onSendKey("BACKSPACE", "TAP") },
                    enabled = isConnected
                ) {
                    Text("⌫", color = RemoteColors.TextPrimary, fontSize = 14.sp)
                }
            }
        }

        Spacer(Modifier.weight(1f))

        // Large One-Handed Directional Pad + Center OK
        Box(
            modifier = Modifier
                .size(264.dp)
                .clip(CircleShape)
                .background(RemoteColors.Surface)
                .border(1.dp, RemoteColors.ControlBorder, CircleShape),
            contentAlignment = Alignment.Center
        ) {
            // UP
            HoldablePadButton(
                label = "▲",
                enabled = isConnected && caps.dpad,
                supportsHold = caps.holdRepeat,
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .padding(top = 12.dp)
                    .size(72.dp),
                onTap = {
                    haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSendKey("UP", "TAP")
                },
                onHoldStart = {
                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                    onSendKey("UP", "HOLD_START")
                },
                onHoldEnd = { onSendKey("UP", "HOLD_END") }
            )

            // DOWN
            HoldablePadButton(
                label = "▼",
                enabled = isConnected && caps.dpad,
                supportsHold = caps.holdRepeat,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 12.dp)
                    .size(72.dp),
                onTap = {
                    haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSendKey("DOWN", "TAP")
                },
                onHoldStart = {
                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                    onSendKey("DOWN", "HOLD_START")
                },
                onHoldEnd = { onSendKey("DOWN", "HOLD_END") }
            )

            // LEFT
            HoldablePadButton(
                label = "◀",
                enabled = isConnected && caps.dpad,
                supportsHold = caps.holdRepeat,
                modifier = Modifier
                    .align(Alignment.CenterStart)
                    .padding(start = 12.dp)
                    .size(72.dp),
                onTap = {
                    haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSendKey("LEFT", "TAP")
                },
                onHoldStart = {
                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                    onSendKey("LEFT", "HOLD_START")
                },
                onHoldEnd = { onSendKey("LEFT", "HOLD_END") }
            )

            // RIGHT
            HoldablePadButton(
                label = "▶",
                enabled = isConnected && caps.dpad,
                supportsHold = caps.holdRepeat,
                modifier = Modifier
                    .align(Alignment.CenterEnd)
                    .padding(end = 12.dp)
                    .size(72.dp),
                onTap = {
                    haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSendKey("RIGHT", "TAP")
                },
                onHoldStart = {
                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                    onSendKey("RIGHT", "HOLD_START")
                },
                onHoldEnd = { onSendKey("RIGHT", "HOLD_END") }
            )

            // Center OK Button
            Box(
                modifier = Modifier
                    .size(92.dp)
                    .clip(CircleShape)
                    .background(if (isConnected && caps.ok) RemoteColors.Accent else RemoteColors.Control)
                    .clickable(enabled = isConnected && caps.ok) {
                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                        onSendKey("OK", "TAP")
                    },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "OK",
                    color = Color.White,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }

        Spacer(Modifier.height(22.dp))

        // Navigation Row: Back, Home, Conditional Menu
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (caps.back) {
                ActionKeyCard(
                    label = "BACK",
                    enabled = isConnected,
                    modifier = Modifier.weight(1f),
                    onTap = {
                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSendKey("BACK", "TAP")
                    }
                )
            }
            if (caps.home) {
                ActionKeyCard(
                    label = "HOME",
                    enabled = isConnected,
                    modifier = Modifier.weight(1f),
                    onTap = {
                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSendKey("HOME", "TAP")
                    }
                )
            }
            if (caps.menu) {
                ActionKeyCard(
                    label = "MENU",
                    enabled = isConnected,
                    modifier = Modifier.weight(1f),
                    onTap = {
                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSendKey("MENU", "TAP")
                    }
                )
            }
        }

        Spacer(Modifier.height(14.dp))

        // Audio & Conditional Media Row: Vol -, Mute, Vol +, Conditional Play/Pause
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (caps.volume) {
                HoldableActionKeyCard(
                    label = "VOL −",
                    enabled = isConnected,
                    supportsHold = caps.holdRepeat,
                    modifier = Modifier.weight(1f),
                    onTap = {
                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSendKey("VOLUME_DOWN", "TAP")
                    },
                    onHoldStart = { onSendKey("VOLUME_DOWN", "HOLD_START") },
                    onHoldEnd = { onSendKey("VOLUME_DOWN", "HOLD_END") }
                )
            }
            if (caps.mute) {
                ActionKeyCard(
                    label = if (state.isMuted == true) "UNMUTE" else "MUTE",
                    enabled = isConnected,
                    modifier = Modifier.weight(1f),
                    onTap = {
                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSendKey("MUTE", "TAP")
                    }
                )
            }
            if (caps.volume) {
                HoldableActionKeyCard(
                    label = "VOL +",
                    enabled = isConnected,
                    supportsHold = caps.holdRepeat,
                    modifier = Modifier.weight(1f),
                    onTap = {
                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSendKey("VOLUME_UP", "TAP")
                    },
                    onHoldStart = { onSendKey("VOLUME_UP", "HOLD_START") },
                    onHoldEnd = { onSendKey("VOLUME_UP", "HOLD_END") }
                )
            }
        }

        if (caps.playPause) {
            Spacer(Modifier.height(12.dp))
            ActionKeyCard(
                label = "PLAY / PAUSE",
                enabled = isConnected,
                modifier = Modifier.fillMaxWidth(),
                height = 48.dp,
                onTap = {
                    haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSendKey("PLAY_PAUSE", "TAP")
                }
            )
        }

        Spacer(Modifier.weight(0.5f))
    }
}

@Composable
private fun SmallHeaderButton(label: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(RemoteColors.Control)
            .border(1.dp, RemoteColors.ControlBorder, RoundedCornerShape(8.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 7.dp)
    ) {
        Text(text = label, color = RemoteColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun PillKeyButton(
    label: String,
    accentColor: Color,
    enabled: Boolean,
    onTap: () -> Unit
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(20.dp))
            .background(RemoteColors.Surface)
            .border(1.dp, RemoteColors.ControlBorder, RoundedCornerShape(20.dp))
            .clickable(enabled = enabled, onClick = onTap)
            .padding(horizontal = 14.dp, vertical = 9.dp)
    ) {
        Text(
            text = label,
            color = if (enabled) accentColor else RemoteColors.TextSecondary.copy(alpha = 0.4f),
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}

@Composable
private fun HoldablePadButton(
    label: String,
    enabled: Boolean,
    supportsHold: Boolean,
    modifier: Modifier,
    onTap: () -> Unit,
    onHoldStart: () -> Unit,
    onHoldEnd: () -> Unit
) {
    Box(
        modifier = modifier
            .clip(CircleShape)
            .background(RemoteColors.Control)
            .pointerInput(enabled, supportsHold) {
                if (!enabled) return@pointerInput
                var holdStarted = false
                detectTapGestures(
                    onTap = { onTap() },
                    onLongPress = {
                        if (supportsHold) {
                            holdStarted = true
                            onHoldStart()
                        } else {
                            onTap()
                        }
                    },
                    onPress = {
                        holdStarted = false
                        try {
                            tryAwaitRelease()
                        } finally {
                            if (holdStarted) {
                                holdStarted = false
                                onHoldEnd()
                            }
                        }
                    }
                )
            },
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = if (enabled) RemoteColors.TextPrimary else RemoteColors.TextSecondary.copy(alpha = 0.3f),
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold
        )
    }
}

@Composable
private fun ActionKeyCard(
    label: String,
    enabled: Boolean,
    modifier: Modifier,
    height: Dp = 54.dp,
    onTap: () -> Unit
) {
    Box(
        modifier = modifier
            .height(height)
            .clip(RoundedCornerShape(14.dp))
            .background(RemoteColors.Control)
            .border(1.dp, RemoteColors.ControlBorder, RoundedCornerShape(14.dp))
            .clickable(enabled = enabled, onClick = onTap),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = if (enabled) RemoteColors.TextPrimary else RemoteColors.TextSecondary.copy(alpha = 0.35f),
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}

@Composable
private fun HoldableActionKeyCard(
    label: String,
    enabled: Boolean,
    supportsHold: Boolean,
    modifier: Modifier,
    height: Dp = 54.dp,
    onTap: () -> Unit,
    onHoldStart: () -> Unit,
    onHoldEnd: () -> Unit
) {
    Box(
        modifier = modifier
            .height(height)
            .clip(RoundedCornerShape(14.dp))
            .background(RemoteColors.Control)
            .border(1.dp, RemoteColors.ControlBorder, RoundedCornerShape(14.dp))
            .pointerInput(enabled, supportsHold) {
                if (!enabled) return@pointerInput
                var holdStarted = false
                detectTapGestures(
                    onTap = { onTap() },
                    onLongPress = {
                        if (supportsHold) {
                            holdStarted = true
                            onHoldStart()
                        } else {
                            onTap()
                        }
                    },
                    onPress = {
                        holdStarted = false
                        try {
                            tryAwaitRelease()
                        } finally {
                            if (holdStarted) {
                                holdStarted = false
                                onHoldEnd()
                            }
                        }
                    }
                )
            },
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = if (enabled) RemoteColors.TextPrimary else RemoteColors.TextSecondary.copy(alpha = 0.35f),
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}
