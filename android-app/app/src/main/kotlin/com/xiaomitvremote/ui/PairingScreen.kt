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
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xiaomitvremote.state.RemoteUiState
import com.xiaomitvremote.state.formatProtocolLabel
import com.xiaomitvremote.ui.theme.RemoteColors

@Composable
fun PairingScreen(
    state: RemoteUiState,
    onSubmitCode: (String) -> Unit,
    onRetryStartPairing: () -> Unit,
    onCancel: () -> Unit,
    onDismissError: () -> Unit
) {
    var code by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(RemoteColors.Bg)
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text(
            text = "Pair with TV",
            color = RemoteColors.TextPrimary,
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold
        )

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(RemoteColors.Surface)
                .border(1.dp, RemoteColors.ControlBorder, RoundedCornerShape(12.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = state.activeDeviceName ?: "Xiaomi TV",
                color = RemoteColors.TextPrimary,
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text = "IP Address: ${state.activeIp ?: "-"}",
                color = RemoteColors.TextSecondary,
                fontSize = 13.sp
            )
            Text(
                text = "Detected Protocol: ${formatProtocolLabel(state.activeProtocol)}",
                color = RemoteColors.Accent,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium
            )
        }

        if (state.errorMessage != null) {
            ErrorBanner(
                code = state.errorCode,
                message = state.errorMessage,
                onDismiss = onDismissError
            )
        }

        Text(
            text = if (state.pairingCodePromptActive) {
                "Look at your TV screen and enter the 6-character hexadecimal pairing code shown by Android TV Remote Service."
            } else {
                "Requesting pairing code from your TV over TLS 1.2 (port 6467)…"
            },
            color = RemoteColors.TextSecondary,
            fontSize = 14.sp
        )

        OutlinedTextField(
            value = code,
            onValueChange = { raw ->
                val filtered = raw.uppercase().filter { it in '0'..'9' || it in 'A'..'F' }.take(6)
                code = filtered
            },
            label = { Text("6-character hex code (e.g. A1B2C3)") },
            singleLine = true,
            enabled = state.pairingCodePromptActive,
            modifier = Modifier.fillMaxWidth()
        )

        Button(
            onClick = { onSubmitCode(code) },
            enabled = state.pairingCodePromptActive && code.length == 6,
            modifier = Modifier
                .fillMaxWidth()
                .height(50.dp),
            colors = ButtonDefaults.buttonColors(containerColor = RemoteColors.Accent),
            shape = RoundedCornerShape(12.dp)
        ) {
            Text("Connect", fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedButton(
                onClick = onRetryStartPairing,
                modifier = Modifier.weight(1f)
            ) {
                Text("Request New Code", color = RemoteColors.TextPrimary)
            }
            OutlinedButton(
                onClick = onCancel,
                modifier = Modifier.weight(1f)
            ) {
                Text("Cancel", color = RemoteColors.TextSecondary)
            }
        }

        Spacer(Modifier.weight(1f))

        Text(
            text = "Security: Pairing uses mutual TLS 1.2 with a locally generated RSA-2048 key stored in Android Keystore and pins the TV certificate after verification.",
            color = RemoteColors.TextSecondary,
            fontSize = 12.sp
        )
    }
}
