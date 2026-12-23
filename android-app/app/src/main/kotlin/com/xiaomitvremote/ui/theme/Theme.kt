package com.xiaomitvremote.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object RemoteColors {
    val Bg = Color(0xFF0A0C10)
    val Surface = Color(0xFF141820)
    val Control = Color(0xFF1E2530)
    val ControlBorder = Color(0xFF2D3646)
    val Accent = Color(0xFFFF6900)
    val TextPrimary = Color(0xFFF3F4F6)
    val TextSecondary = Color(0xFF9CA3AF)
    val StatusGreen = Color(0xFF22C55E)
    val StatusAmber = Color(0xFFF59E0B)
    val StatusRed = Color(0xFFEF4444)
}

private val DarkScheme = darkColorScheme(
    primary = RemoteColors.Accent,
    onPrimary = Color.White,
    background = RemoteColors.Bg,
    onBackground = RemoteColors.TextPrimary,
    surface = RemoteColors.Surface,
    onSurface = RemoteColors.TextPrimary,
    surfaceVariant = RemoteColors.Control,
    onSurfaceVariant = RemoteColors.TextSecondary,
    error = RemoteColors.StatusRed
)

@Composable
fun XiaomiTvRemoteTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DarkScheme,
        content = content
    )
}
