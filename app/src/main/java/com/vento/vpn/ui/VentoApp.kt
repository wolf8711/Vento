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
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.platform.VentoVpnService
import com.vento.vpn.platform.AutoConnectCoordinator

private enum class VentoTab(val label: String) {
    HOME("Главная"), SERVERS("Серверы"), PING("Пинг"),
    MORE("Ещё"), ROUTING("Маршрут"), DIAGNOSTICS("Диагностика"), UPDATES("Обновление")
}

@Composable
fun VentoApp() {
    val context = LocalContext.current
    var tab by rememberSaveable { mutableStateOf(VentoTab.HOME) }
    var showProfilesOverlay by rememberSaveable { mutableStateOf(false) }
    val uiPrefs = remember { context.getSharedPreferences("vento_ui_experiments", Context.MODE_PRIVATE) }
    var experimentalUi by rememberSaveable { mutableStateOf(uiPrefs.getBoolean("six_screen_enabled", false)) }
    var profileImportAction by rememberSaveable { mutableStateOf("subscription") }
    var vpnState by rememberSaveable {
        mutableStateOf(
            context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                ?: VentoVpnService.STATUS_DISCONNECTED
        )
    }
    var autoConnectPending by remember { mutableStateOf(false) }
    var autoConnectRunning by remember { mutableStateOf(false) }
    var autoConnectCancel by remember { mutableStateOf<java.util.concurrent.atomic.AtomicBoolean?>(null) }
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

    val launchAutoCoordinator = {
        autoConnectRunning = true
        vpnState = VentoVpnService.STATUS_CONNECTING
        vpnMessage = "Auto: подготовка кандидатов…"
        autoConnectCancel = AutoConnectCoordinator.start(
            context,
            onProgress = { message ->
                Handler(Looper.getMainLooper()).post { vpnMessage = message }
            },
            onFinished = { _, message ->
                Handler(Looper.getMainLooper()).post {
                    autoConnectRunning = false
                    autoConnectCancel = null
                    vpnState = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                        .getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        ?: VentoVpnService.STATUS_DISCONNECTED
                    vpnMessage = message
                }
            }
        )
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (autoConnectPending) {
            autoConnectPending = false
            if (result.resultCode == Activity.RESULT_OK) launchAutoCoordinator()
            else {
                autoConnectRunning = false
                vpnState = VentoVpnService.STATUS_FAILED
                vpnMessage = "Разрешение VPN отклонено"
            }
        } else if (result.resultCode == Activity.RESULT_OK) {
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

    val beginAutoConnection = {
        autoConnectPending = true
        autoConnectRunning = true
        val permission = VpnService.prepare(context)
        if (permission == null) {
            autoConnectPending = false
            launchAutoCoordinator()
        } else permissionLauncher.launch(permission)
    }
    val autoConnectAction = {
        if (autoConnectRunning) {
            autoConnectCancel?.set(true)
            vpnMessage = "Auto: запрошена отмена…"
        } else beginAutoConnection()
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        // VPN connection itself is still allowed if notifications are denied.
        if (autoConnectPending) beginAutoConnection() else beginVpnConnection()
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

    BackHandler(enabled = showProfilesOverlay || tab != VentoTab.HOME) {
        if (showProfilesOverlay) showProfilesOverlay = false else tab = VentoTab.HOME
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
                if (experimentalUi) {
                    NavigationBar(containerColor = Color(0xFF101A2D), contentColor = Color(0xFFF4F2FF)) {
                        NavigationBarItem(
                            selected = tab == VentoTab.HOME,
                            onClick = { tab = VentoTab.HOME },
                            icon = { Icon(Icons.Filled.Dashboard, contentDescription = "Главная") },
                            label = { Text("Главная") },
                            alwaysShowLabel = true
                        )
                        NavigationBarItem(
                            selected = tab == VentoTab.SERVERS,
                            onClick = { tab = VentoTab.SERVERS },
                            icon = { Icon(Icons.Filled.Dns, contentDescription = "Серверы") },
                            label = { Text("Серверы") },
                            alwaysShowLabel = true
                        )
                        NavigationBarItem(
                            selected = tab == VentoTab.PING,
                            onClick = { tab = VentoTab.PING },
                            icon = { Icon(Icons.Filled.Speed, contentDescription = "Пинг") },
                            label = { Text("Пинг") },
                            alwaysShowLabel = true
                        )
                        NavigationBarItem(
                            selected = tab == VentoTab.MORE,
                            onClick = { tab = VentoTab.MORE },
                            icon = { Icon(Icons.Filled.Settings, contentDescription = "Ещё") },
                            label = { Text("Ещё") },
                            alwaysShowLabel = true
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
                    onAutoConnect = autoConnectAction,
                    autoConnectRunning = autoConnectRunning,
                    onOpenServers = { tab = VentoTab.SERVERS },
                    onOpenProfiles = { action -> profileImportAction = action; showProfilesOverlay = true },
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
                VentoTab.PING -> PingHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.MORE -> SettingsHub(
                    modifier = androidx.compose.ui.Modifier.padding(padding),
                    onOpenRouting = { tab = VentoTab.ROUTING },
                    onOpenDiagnostics = { tab = VentoTab.DIAGNOSTICS },
                    onOpenUpdates = { tab = VentoTab.UPDATES },
                    experimentalUi = experimentalUi,
                    onExperimentalUiChange = { enabled ->
                        experimentalUi = enabled
                        uiPrefs.edit().putBoolean("six_screen_enabled", enabled).apply()
                    }
                )
                VentoTab.ROUTING -> RoutingHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.DIAGNOSTICS -> DiagnosticsHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.UPDATES -> UpdatesHub(modifier = androidx.compose.ui.Modifier.padding(padding))
            }
            if (showProfilesOverlay) ProfilesHub(modifier = androidx.compose.ui.Modifier.padding(padding), onDismiss = { showProfilesOverlay = false }, initialAction = profileImportAction)
        }
    }
}
