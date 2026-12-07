package com.vento.vpn.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Route
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.*
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.platform.VentoVpnService

private enum class VentoTab(val label: String) {
    HOME("Главная"), SERVERS("Серверы"), PROFILES("Профили"), PING("Пинг"),
    MORE("Ещё"), ROUTING("Маршрут"), DIAGNOSTICS("Диагностика")
}

@Composable
fun VentoApp() {
    val context = LocalContext.current
    var tab by rememberSaveable { mutableStateOf(VentoTab.HOME) }
    var vpnState by rememberSaveable {
        mutableStateOf(
            context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                ?: VentoVpnService.STATUS_DISCONNECTED
        )
    }
    var vpnMessage by rememberSaveable {
        mutableStateOf(
            context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_MESSAGE, "VPN остановлен") ?: "VPN остановлен"
        )
    }
    val connected = vpnState == VentoVpnService.STATUS_CONNECTED ||
        vpnState == VentoVpnService.STATUS_CONNECTING

    DisposableEffect(context) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, intent: Intent?) {
                if (intent?.action != VentoVpnService.ACTION_STATUS) return
                vpnState = intent.getStringExtra(VentoVpnService.EXTRA_STATE)
                    ?: VentoVpnService.STATUS_FAILED
                vpnMessage = intent.getStringExtra(VentoVpnService.EXTRA_MESSAGE)
                    ?: "Статус обновлён"
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(VentoVpnService.ACTION_STATUS),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        onDispose { runCatching { context.unregisterReceiver(receiver) } }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
            vpnState = VentoVpnService.STATUS_CONNECTING
            vpnMessage = "Запуск VPN…"
        } else {
            vpnState = VentoVpnService.STATUS_FAILED
            vpnMessage = "Разрешение VPN отклонено"
        }
    }

    val beginVpnConnection = {
        val permission = VpnService.prepare(context)
        if (permission == null) {
            context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
            vpnState = VentoVpnService.STATUS_CONNECTING
            vpnMessage = "Запуск VPN…"
        } else permissionLauncher.launch(permission)
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        // VPN connection itself is still allowed if notifications are denied.
        beginVpnConnection()
    }

    val toggleVpn = {
        if (connected) {
            context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
            vpnMessage = "Остановка VPN…"
        } else {
            val needsNotificationPermission = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            if (needsNotificationPermission) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                beginVpnConnection()
            }
        }
        DiagnosticsStore(context).add(if (connected) "VPN: запрошена остановка" else "VPN: запрошено подключение")
    }

    BackHandler(enabled = tab != VentoTab.HOME) {
        tab = VentoTab.HOME
    }

    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Color(0xFF9A8CFF),
            secondary = Color(0xFF62E0CF),
            background = Color(0xFF080D19),
            surface = Color(0xFF111A2B),
            surfaceVariant = Color(0xFF1A2740),
            onSurface = Color(0xFFF4F2FF),
            onSurfaceVariant = Color(0xFFA8B2C7)
        )
    ) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                NavigationBar(containerColor = Color(0xFF10192A)) {
                    listOf(VentoTab.HOME, VentoTab.SERVERS, VentoTab.PROFILES, VentoTab.PING, VentoTab.MORE).forEach { item ->
                        val icon = when (item) {
                            VentoTab.HOME -> Icons.Default.Dashboard
                            VentoTab.SERVERS -> Icons.Default.Dns
                            VentoTab.PROFILES -> Icons.Default.Folder
                            VentoTab.PING -> Icons.Default.Speed
                            VentoTab.MORE -> Icons.Default.Settings
                            VentoTab.ROUTING -> Icons.Default.Route
                            VentoTab.DIAGNOSTICS -> Icons.Default.BugReport
                        }
                        NavigationBarItem(
                            selected = tab == item,
                            onClick = { tab = item },
                            icon = { Icon(icon, contentDescription = item.label) },
                            label = { Text(item.label) }
                        )
                    }
                }
            }
        ) { padding ->
            when (tab) {
                VentoTab.HOME -> HomeDashboard(
                    modifier = androidx.compose.ui.Modifier.padding(padding),
                    vpnState = vpnState, vpnMessage = vpnMessage,
                    onToggleVpn = toggleVpn,
                    onOpenServers = { tab = VentoTab.SERVERS },
                    onOpenProfiles = { tab = VentoTab.PROFILES }
                )
                VentoTab.SERVERS -> ServersHub(
                    modifier = androidx.compose.ui.Modifier.padding(padding),
                    showPing = false,
                    onTogglePing = { tab = VentoTab.PING }
                )
                VentoTab.PROFILES -> ProfilesHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.PING -> PingHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.MORE -> SettingsHub(
                    modifier = androidx.compose.ui.Modifier.padding(padding),
                    onOpenPing = { tab = VentoTab.PING },
                    onOpenRouting = { tab = VentoTab.ROUTING },
                    onOpenDiagnostics = { tab = VentoTab.DIAGNOSTICS }
                )
                VentoTab.ROUTING -> RoutingHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.DIAGNOSTICS -> DiagnosticsHub(modifier = androidx.compose.ui.Modifier.padding(padding))
            }
        }
    }
}
