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
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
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
import com.vento.vpn.platform.AutoConnectMode

private enum class VentoTab(val label: String) {
    HOME("Главная"), SERVERS("Серверы"), PING("Пинг"),
    MORE("Ещё"), ROUTING("Маршрут"), DIAGNOSTICS("Диагностика"), UPDATES("Обновление")
}

@Composable
fun VentoApp() {
    val context = LocalContext.current
    val navigationPrefs = remember(context) {
        context.getSharedPreferences("vento_navigation", Context.MODE_PRIVATE)
    }
    var tab by rememberSaveable {
        mutableStateOf(
            runCatching {
                VentoTab.valueOf(
                    navigationPrefs.getString("last_tab", VentoTab.HOME.name) ?: VentoTab.HOME.name
                )
            }.getOrDefault(VentoTab.HOME)
        )
    }
    LaunchedEffect(tab) {
        navigationPrefs.edit().putString("last_tab", tab.name).apply()
    }
    var showProfilesOverlay by rememberSaveable { mutableStateOf(false) }
    var profileImportAction by rememberSaveable { mutableStateOf("subscription") }
    var homeRefreshToken by remember { mutableIntStateOf(0) }
    var vpnState by rememberSaveable {
        mutableStateOf(
            context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                ?: VentoVpnService.STATUS_DISCONNECTED
        )
    }
    var autoConnectPending by remember { mutableStateOf(false) }
    var pendingAutoMode by remember { mutableStateOf(AutoConnectMode.FAST) }
    var pendingAutoProfileIdentities by remember { mutableStateOf<Set<String>>(emptySet()) }
    var autoConnectRunning by remember { mutableStateOf(false) }
    var autoConnectCancel by remember { mutableStateOf<java.util.concurrent.atomic.AtomicBoolean?>(null) }
    var vpnMessage by rememberSaveable {
        mutableStateOf(
            context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_MESSAGE, "VPN остановлен") ?: "VPN остановлен"
        )
    }
    val connected = vpnState == VentoVpnService.STATUS_CONNECTED ||
        vpnState == VentoVpnService.STATUS_CONNECTING ||
        vpnState == VentoVpnService.STATUS_STOPPING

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

    val launchAutoCoordinator: (AutoConnectMode, Set<String>) -> Unit = { mode, profileIdentities ->
        autoConnectRunning = true
        vpnState = VentoVpnService.STATUS_CONNECTING
        vpnMessage = "Auto: подготовка кандидатов…"
        autoConnectCancel = AutoConnectCoordinator.start(
            context,
            mode = mode,
            allowedProfileIdentities = profileIdentities,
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
            if (result.resultCode == Activity.RESULT_OK) launchAutoCoordinator(pendingAutoMode, pendingAutoProfileIdentities)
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

    val beginAutoConnection: (AutoConnectMode, Set<String>) -> Unit = { mode, profileIdentities ->
        pendingAutoMode = mode
        pendingAutoProfileIdentities = profileIdentities
        autoConnectPending = true
        autoConnectRunning = true
        val permission = VpnService.prepare(context)
        if (permission == null) {
            autoConnectPending = false
            launchAutoCoordinator(mode, profileIdentities)
        } else permissionLauncher.launch(permission)
    }
    val autoConnectAction: (AutoConnectMode, Set<String>) -> Unit = { mode, profileIdentities ->
        if (autoConnectRunning) {
            autoConnectCancel?.set(true)
            vpnMessage = "Auto: запрошена отмена…"
        } else beginAutoConnection(mode, profileIdentities)
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        // VPN connection itself is still allowed if notifications are denied.
        if (autoConnectPending) beginAutoConnection(pendingAutoMode, pendingAutoProfileIdentities) else beginVpnConnection()
    }

    val toggleVpn = {
        if (autoConnectRunning) {
            // The central power button is also the visible Cancel control while AUTO is running.
            // Signal the coordinator instead of stopping only the current tunnel and allowing
            // the candidate loop to continue with the next server.
            autoConnectCancel?.set(true)
            vpnMessage = "Auto: запрошена отмена…"
            DiagnosticsStore(context).add("AUTO: отмена запрошена центральной кнопкой")
        } else if (connected) {
            // Reflect the user's OFF request immediately; native libbox shutdown continues in the service worker.
            vpnState = VentoVpnService.STATUS_STOPPING
            vpnMessage = "Отключение VPN…"
            context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
            DiagnosticsStore(context).add("VPN: запрошена остановка")
        } else {
            val needsNotificationPermission = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            if (needsNotificationPermission) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                beginVpnConnection()
            }
            DiagnosticsStore(context).add("VPN: запрошено подключение")
        }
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
                NavigationBar(
                    containerColor = Color(0xFF101A2B),
                    contentColor = Color(0xFFE7E4F5)
                ) {
                    NavigationBarItem(
                        selected = tab == VentoTab.HOME,
                        onClick = { tab = VentoTab.HOME },
                        icon = { Icon(Icons.Default.Dashboard, contentDescription = null) },
                        label = { Text("Главная") },
                        alwaysShowLabel = true
                    )
                    NavigationBarItem(
                        selected = tab == VentoTab.SERVERS,
                        onClick = { tab = VentoTab.SERVERS },
                        icon = { Icon(Icons.Default.Dns, contentDescription = null) },
                        label = { Text("Серверы") },
                        alwaysShowLabel = true
                    )
                    NavigationBarItem(
                        selected = tab == VentoTab.PING,
                        onClick = { tab = VentoTab.PING },
                        icon = { Icon(Icons.Default.Speed, contentDescription = null) },
                        label = { Text("Пинг") },
                        alwaysShowLabel = true
                    )
                    NavigationBarItem(
                        selected = tab == VentoTab.MORE || tab == VentoTab.ROUTING ||
                            tab == VentoTab.DIAGNOSTICS || tab == VentoTab.UPDATES,
                        onClick = { tab = VentoTab.MORE },
                        icon = { Icon(Icons.Default.Settings, contentDescription = null) },
                        label = { Text("Настройки") },
                        alwaysShowLabel = true
                    )
                }
            }
        ) { padding ->
            Crossfade(targetState = tab, animationSpec = tween(140), label = "vento-tab-transition") { currentTab ->
                when (currentTab) {
                VentoTab.HOME -> HomeDashboard(
                    modifier = androidx.compose.ui.Modifier.padding(padding),
                    refreshFromImport = homeRefreshToken,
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
                            // Queue STOP then START immediately. VentoVpnService serializes
                            // the handoff with restartAfterStop, so a fixed UI delay is unnecessary.
                            context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
                            context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                            vpnState = VentoVpnService.STATUS_CONNECTING
                            vpnMessage = "Переключение сервера…"
                        } else {
                            beginVpnConnection()
                        }
                    }
                )
                VentoTab.SERVERS -> ServersHub(
                    modifier = androidx.compose.ui.Modifier.padding(padding),
                )
                VentoTab.PING -> PingHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.MORE -> SettingsHub(
                    modifier = androidx.compose.ui.Modifier.padding(padding),
                    onOpenProfiles = { profileImportAction = "subscription"; showProfilesOverlay = true },
                    onOpenPing = { tab = VentoTab.PING },
                    onOpenRouting = { tab = VentoTab.ROUTING },
                    onOpenDiagnostics = { tab = VentoTab.DIAGNOSTICS },
                    onOpenUpdates = { tab = VentoTab.UPDATES },
                )
                VentoTab.ROUTING -> RoutingHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.DIAGNOSTICS -> DiagnosticsHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                VentoTab.UPDATES -> UpdatesHub(modifier = androidx.compose.ui.Modifier.padding(padding))
                }
            }
            if (showProfilesOverlay) ProfilesHub(modifier = androidx.compose.ui.Modifier.padding(padding), onDismiss = { showProfilesOverlay = false; homeRefreshToken++ }, initialAction = profileImportAction)
        }
    }
}
