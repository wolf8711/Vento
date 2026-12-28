package com.vento.vpn.ui

import android.content.Intent
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Info
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.vento.vpn.platform.TransitionProtection
import com.vento.vpn.platform.VentoVpnService

internal data class HomeConnectionSummary(val title: String, val warning: Boolean)

/** A short status never equates TUN_READY with a verified connection. */
internal fun homeConnectionSummary(state: String, message: String, autoRunning: Boolean): HomeConnectionSummary =
    when {
        message == TransitionProtection.BLOCKED_MESSAGE -> HomeConnectionSummary("Смена запрещена", true)
        state == VentoVpnService.STATUS_FAILED -> HomeConnectionSummary("Ошибка подключения", true)
        autoRunning -> HomeConnectionSummary("AUTO · поиск", false)
        state == VentoVpnService.STATUS_CONNECTING -> HomeConnectionSummary("Подключение…", false)
        state == VentoVpnService.STATUS_STOPPING -> HomeConnectionSummary("Отключение…", false)
        state == VentoVpnService.STATUS_TUN_READY -> HomeConnectionSummary("HTTPS не подтверждён", true)
        message.isNotBlank() -> HomeConnectionSummary("Есть сообщение", true)
        state == VentoVpnService.STATUS_CONNECTED -> HomeConnectionSummary("HTTPS проверен", false)
        else -> HomeConnectionSummary("", false)
    }

@Composable
internal fun CompactHomeConnectionStatus(
    state: String,
    message: String,
    autoRunning: Boolean,
    lockdownConfirmed: Boolean
) {
    val context = LocalContext.current
    var details by remember { mutableStateOf(false) }
    val summary = homeConnectionSummary(state, message, autoRunning)
    val amber = Color(0xFFFFC247)
    val secure = Color(0xFF62E0CF)
    val protection = if (lockdownConfirmed) "Kill Switch подтверждён" else "Kill Switch не подтверждён"
    val iconColor = if (summary.warning || !lockdownConfirmed) amber
        else if (state == VentoVpnService.STATUS_CONNECTED) secure
        else MaterialTheme.colorScheme.onSurfaceVariant
    // No status text in Home: one header control opens the actual details.
    // The amber indicator and accessible description still convey uncertainty.
    IconButton(onClick = { details = true }, modifier = Modifier.size(36.dp)) {
        Icon(Icons.Default.Info,
            contentDescription = listOf("Состояние VPN", summary.title, protection)
                .filter(String::isNotBlank).joinToString(" · "),
            modifier = Modifier.size(19.dp), tint = iconColor)
    }
    if (details) {
        AlertDialog(
            onDismissRequest = { details = false },
            title = { Text("Состояние подключения") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    val connectionDetail = when (state) {
                        VentoVpnService.STATUS_CONNECTED -> "VPN подключён · HTTPS проверен"
                        VentoVpnService.STATUS_TUN_READY -> "Туннель активен · доступ в интернет не подтверждён"
                        VentoVpnService.STATUS_CONNECTING -> "Подключение…"
                        VentoVpnService.STATUS_STOPPING -> "Отключение…"
                        VentoVpnService.STATUS_FAILED -> "Ошибка подключения"
                        else -> "VPN отключён"
                    }
                    Text(connectionDetail, color = if (state == VentoVpnService.STATUS_TUN_READY ||
                        state == VentoVpnService.STATUS_FAILED) amber else MaterialTheme.colorScheme.onSurface)
                    if (message.isNotBlank() && message != connectionDetail) Text(message)
                    Text(
                        if (lockdownConfirmed) "Android: системная блокировка VPN подтверждена"
                        else "Android: блокировка без VPN не подтверждена. Защита при запуске и разрыве не гарантирована.",
                        color = if (lockdownConfirmed) secure else amber
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    details = false
                    runCatching { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
                        .onFailure { Toast.makeText(context, "Откройте настройки VPN в Android", Toast.LENGTH_LONG).show() }
                }) { Text("Настройки VPN") }
            },
            dismissButton = { TextButton(onClick = { details = false }) { Text("Закрыть") } }
        )
    }
}
