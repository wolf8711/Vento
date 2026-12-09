package com.vento.vpn.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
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
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.unit.dp
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.platform.VentoVpnService

private enum class VentoTab(val label: String) {
    HOME("Главная"), SERVERS("Серверы"), PROFILES("Профили"), PING("Пинг"),
    MORE("Ещё"), ROUTING("Маршрут"), DIAGNOSTICS("Диагностика"), UPDATES("Обновление")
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
        val navigationItems = listOf(
            Triple(VentoTab.HOME, Icons.Filled.Dashboard, Color(0xFF72DFAF)),
            Triple(VentoTab.SERVERS, Icons.Filled.Dns, Color(0xFF63D8E8)),
            Triple(VentoTab.PROFILES, Icons.Filled.Folder, Color(0xFFFFB45C)),
            Triple(VentoTab.PING, Icons.Filled.Speed, Color(0xFFB69AFF)),
            Triple(VentoTab.MORE, Icons.Filled.Settings, Color(0xFF72C7FF))
        )
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                NavigationBar(
                    containerColor = Color(0xFF0D1524),
                    contentColor = Color(0xFFEAF0FF),
                    tonalElevation = 0.dp
                ) {
                    navigationItems.forEach { (itemTab, icon, accent) ->
                        val selected = tab == itemTab
                        val iconScale by animateFloatAsState(
                            targetValue = if (selected) 1.16f else 1f,
                            animationSpec = tween(220, easing = FastOutSlowInEasing),
                            label = "vento-tab-icon-scale-${itemTab.name}"
                        )
                        val iconTint by animateColorAsState(
                            targetValue = if (selected) accent else Color(0xFF8794AA),
                            animationSpec = tween(220),
                            label = "vento-tab-icon-color-${itemTab.name}"
                        )
                        NavigationBarItem(
                            selected = selected,
                            onClick = { tab = itemTab },
                            icon = {
                                Icon(
                                    imageVector = icon,
                                    contentDescription = itemTab.label,
                                    tint = iconTint,
                                    modifier = androidx.compose.ui.Modifier.graphicsLayer(
                                        scaleX = iconScale,
                                        scaleY = iconScale
                                    )
                                )
                            },
                            label = { Text(itemTab.label) },
                            alwaysShowLabel = true,
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = accent,
                                selectedTextColor = accent,
                                indicatorColor = accent.copy(alpha = 0.16f),
                                unselectedIconColor = Color(0xFF8794AA),
                                unselectedTextColor = Color(0xFF8794AA)
                            )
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
                    onOpenProfiles = { tab = VentoTab.PROFILES },
                    onOpenPing = { tab = VentoTab.PING },
                    onOpenSettings = { tab = VentoTab.MORE },
                    onSelectServer = {
                        if (connected) {
                            context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
                            Handler(Looper.getMainLooper()).postDelayed({
                                context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                                vpnState = VentoVpnService.STATUS_CONNECTING
                                vpnMessage = "Переключение сервера…"
                            }, 700L)
                        } else {
                            beginVpnConnection()
                        }
                    }
                )
                VentoTab.SERVERS -> ServersHub(
                    modifier = androidx.compose.ui.Modifier.padding(padding)
                )
                VentoTab.PROFILES -> ProfilesHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.PING -> PingHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.MORE -> SettingsHub(
                    modifier = androidx.compose.ui.Modifier.padding(padding),
                    onOpenRouting = { tab = VentoTab.ROUTING },
                    onOpenDiagnostics = { tab = VentoTab.DIAGNOSTICS },
                    onOpenUpdates = { tab = VentoTab.UPDATES }
                )
                VentoTab.ROUTING -> RoutingHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.DIAGNOSTICS -> DiagnosticsHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.UPDATES -> UpdatesHub(modifier = androidx.compose.ui.Modifier.padding(padding))
            }
        }
    }
}
