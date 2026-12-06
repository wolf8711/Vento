package com.vento.vpn

import android.app.Activity
import android.content.Context
import android.content.BroadcastReceiver
import android.content.IntentFilter
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.*
import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.routing.AppRoutingStore
import com.vento.vpn.platform.VentoVpnService
import com.vento.vpn.platform.VlessConnectivityCheck
import com.vento.vpn.platform.TunTrafficStats
import kotlinx.coroutines.delay
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executors

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) { super.onCreate(savedInstanceState); setContent { VentoApp() } }
}

@Composable private fun VentoApp() {
    val pageStack = remember { mutableStateListOf("home") }
    val page = pageStack.last()
    fun navigate(destination: String) {
        if (pageStack.lastOrNull() != destination) pageStack.add(destination)
    }
    fun selectTab(destination: String) {
        pageStack.clear()
        pageStack.add(destination)
    }
    fun goBack() {
        if (pageStack.size > 1) pageStack.removeAt(pageStack.lastIndex)
    }
    BackHandler(enabled = pageStack.size > 1) { goBack() }
    val context = LocalContext.current
    val vpnPrefs = remember(context) { context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE) }
    var vpnState by rememberSaveable { mutableStateOf(vpnPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED) ?: VentoVpnService.STATUS_DISCONNECTED) }
    var vpnStatus by rememberSaveable { mutableStateOf(vpnPrefs.getString(VentoVpnService.KEY_MESSAGE, "VPN остановлен") ?: "VPN остановлен") }
    var vpnRequested by rememberSaveable { mutableStateOf(vpnState == VentoVpnService.STATUS_CONNECTING || vpnState == VentoVpnService.STATUS_CONNECTED) }

    DisposableEffect(context) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent?.action != VentoVpnService.ACTION_STATUS) return
                val state = intent.getStringExtra(VentoVpnService.EXTRA_STATE) ?: VentoVpnService.STATUS_FAILED
                vpnState = state
                vpnStatus = intent.getStringExtra(VentoVpnService.EXTRA_MESSAGE) ?: "Статус VPN обновлён"
                vpnRequested = state == VentoVpnService.STATUS_CONNECTING || state == VentoVpnService.STATUS_CONNECTED
            }
        }
        val filter = IntentFilter(VentoVpnService.ACTION_STATUS)
        ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        onDispose { runCatching { context.unregisterReceiver(receiver) } }
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startService(context, VentoVpnService.ACTION_START)
            vpnRequested = true
            vpnState = VentoVpnService.STATUS_CONNECTING
            vpnStatus = "Запуск VPN…"
            DiagnosticsStore(context).add("VPN: разрешение Android получено, TUN запускается")
        } else {
            vpnRequested = false
            vpnState = VentoVpnService.STATUS_FAILED
            vpnStatus = "Разрешение VPN отклонено"
            DiagnosticsStore(context).add("VPN: разрешение VPN отклонено")
        }
    }
    val toggleVpn = {
        if (vpnRequested) {
            startService(context, VentoVpnService.ACTION_STOP)
            vpnRequested = false
            vpnState = VentoVpnService.STATUS_DISCONNECTED
            vpnStatus = "Останавливаем VPN…"
            DiagnosticsStore(context).add("VPN: остановка запрошена")
        } else {
            val intent = VpnService.prepare(context)
            if (intent == null) {
                startService(context, VentoVpnService.ACTION_START)
                vpnRequested = true
                vpnState = VentoVpnService.STATUS_CONNECTING
                vpnStatus = "Запуск VPN…"
                DiagnosticsStore(context).add("VPN: запрос запуска TUN")
            } else permission.launch(intent)
        }
    }

    MaterialTheme(colorScheme = darkColorScheme(
        primary = androidx.compose.ui.graphics.Color(0xFF9A8CFF),
        secondary = androidx.compose.ui.graphics.Color(0xFF62E0CF),
        background = androidx.compose.ui.graphics.Color(0xFF090E1B),
        surface = androidx.compose.ui.graphics.Color(0xFF141D30),
        surfaceVariant = androidx.compose.ui.graphics.Color(0xFF1B2941),
        onSurface = androidx.compose.ui.graphics.Color(0xFFF4F2FF),
        onSurfaceVariant = androidx.compose.ui.graphics.Color(0xFFA8B2C7),
        outline = androidx.compose.ui.graphics.Color(0xFF35445F),
        outlineVariant = androidx.compose.ui.graphics.Color(0xFF27354D)
    )) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                NavigationBar(
                    containerColor = androidx.compose.ui.graphics.Color(0xFF10192A),
                    contentColor = MaterialTheme.colorScheme.onSurface,
                    tonalElevation = 0.dp,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    windowInsets = NavigationBarDefaults.windowInsets
                ) {
                    val navColors = NavigationBarItemDefaults.colors(
                        selectedIconColor = androidx.compose.ui.graphics.Color(0xFF0C1220),
                        selectedTextColor = MaterialTheme.colorScheme.secondary,
                        indicatorColor = MaterialTheme.colorScheme.primary,
                        unselectedIconColor = androidx.compose.ui.graphics.Color(0xFF8794AC),
                        unselectedTextColor = androidx.compose.ui.graphics.Color(0xFF8794AC)
                    )
                    NavigationBarItem(selected = page == "home", onClick = { selectTab("home") },
                        icon = { Icon(Icons.Default.Home, null) }, label = { Text("Главная") }, colors = navColors)
                    NavigationBarItem(selected = page == "servers" || page == "ping", onClick = { selectTab("servers") },
                        icon = { Icon(Icons.Default.Dns, null) }, label = { Text("Серверы") }, colors = navColors)
                    NavigationBarItem(selected = page == "subscriptions", onClick = { selectTab("subscriptions") },
                        icon = { Icon(Icons.Default.FolderOpen, null) }, label = { Text("Профили") }, colors = navColors)
                    NavigationBarItem(selected = page == "settings" || page == "diagnostics" || page == "app-routing",
                        onClick = { selectTab("settings") },
                        icon = { Icon(Icons.Default.GridView, null) }, label = { Text("Ещё") }, colors = navColors)
                }
            }
        ) { padding ->
            when (page) {
                "home" -> HomeScreen(
                    modifier = Modifier.fillMaxSize().padding(padding),
                    vpnStatus = vpnStatus, vpnRequested = vpnRequested, vpnState = vpnState,
                    onSettings = { navigate("settings") },
                    onAddSubscription = { navigate("subscriptions") },
                    onToggleVpn = toggleVpn,
                    onSubscriptions = { navigate("subscriptions") },
                    onDiagnostics = { navigate("diagnostics") }
                )
                "servers" -> ServerHubScreen(Modifier.fillMaxSize().padding(padding), initialTab = 0)
                "ping" -> ServerHubScreen(Modifier.fillMaxSize().padding(padding), initialTab = 1)
                "subscriptions" -> SubscriptionScreen(onBack = { goBack() })
                "settings" -> SettingsScreen(
                    onBack = { goBack() },
                    onServers = { navigate("servers") },
                    onPing = { navigate("ping") },
                    onDiagnostics = { navigate("diagnostics") },
                    onSubscriptions = { navigate("subscriptions") },
                    onAppRouting = { navigate("app-routing") }
                )
                "app-routing" -> AppRoutingScreen(onBack = { goBack() })
                "diagnostics" -> DiagnosticsScreen(onBack = { goBack() })
                else -> selectTab("home")
            }
        }
    }
}

@Composable private fun HomeScreen(
    modifier: Modifier = Modifier,
    vpnStatus: String,
    vpnRequested: Boolean,
    vpnState: String,
    onSettings: () -> Unit,
    onAddSubscription: () -> Unit,
    onToggleVpn: () -> Unit,
    onSubscriptions: () -> Unit,
    onDiagnostics: () -> Unit
) {
    val context = LocalContext.current
    val store = remember(context) { VlessProfileStore(context) }
    var profiles by remember { mutableStateOf(store.profiles()) }
    var selected by remember { mutableStateOf(store.selected()) }
    var trafficText by remember { mutableStateOf("Ожидание статистики") }
    val connected = vpnState == VentoVpnService.STATUS_CONNECTED
    val statusColor = when (vpnState) {
        VentoVpnService.STATUS_CONNECTED -> MaterialTheme.colorScheme.secondary
        VentoVpnService.STATUS_FAILED -> MaterialTheme.colorScheme.error
        VentoVpnService.STATUS_CONNECTING -> MaterialTheme.colorScheme.primary
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    LaunchedEffect(vpnState) {
        if (!connected) {
            trafficText = if (vpnState == VentoVpnService.STATUS_CONNECTING) "Подключаемся к серверу…" else "Трафик появится после подключения"
        } else {
            var previous = TunTrafficStats.read()
            while (true) {
                delay(1000)
                val current = TunTrafficStats.read()
                if (previous != null && current != null) {
                    val down = (current.receivedBytes - previous.receivedBytes).coerceAtLeast(0)
                    val up = (current.transmittedBytes - previous.transmittedBytes).coerceAtLeast(0)
                    trafficText = "↓ ${TunTrafficStats.formatRate(down)}     ↑ ${TunTrafficStats.formatRate(up)}"
                } else if (current == null) trafficText = "Счётчики TUN недоступны"
                previous = current
            }
        }
    }
    Column(
        modifier.fillMaxSize().padding(horizontal = 18.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("VENTO VPN", color = MaterialTheme.colorScheme.secondary,
                    style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.ExtraBold)
                Text("Защищённое соединение", style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.ExtraBold)
            }
            IconButton(onClick = onSettings) {
                Icon(Icons.Default.Tune, contentDescription = "Настройки", modifier = Modifier.size(25.dp))
            }
            IconButton(onClick = onAddSubscription) {
                Icon(Icons.Default.AddCircle, contentDescription = "Добавить профиль",
                    tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(29.dp))
            }
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = androidx.compose.foundation.shape.RoundedCornerShape(28.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
            border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
        ) {
            Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = Arrangement.spacedBy(15.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("СОСТОЯНИЕ VPN", color = MaterialTheme.colorScheme.onSurfaceVariant,
                            style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                        Text(when (vpnState) {
                            VentoVpnService.STATUS_CONNECTING -> "Подключение"
                            VentoVpnService.STATUS_CONNECTED -> "Защита активна"
                            VentoVpnService.STATUS_FAILED -> "Нет соединения"
                            else -> "Отключено"
                        }, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold,
                            color = statusColor)
                    }
                    Surface(shape = androidx.compose.foundation.shape.CircleShape,
                        color = statusColor.copy(alpha = 0.14f), modifier = Modifier.size(54.dp)) {
                        Box(contentAlignment = androidx.compose.ui.Alignment.Center) {
                            Icon(if (connected) Icons.Default.Shield else Icons.Default.ShieldMoon,
                                null, tint = statusColor, modifier = Modifier.size(29.dp))
                        }
                    }
                }
                Text(vpnStatus, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                Button(
                    onClick = onToggleVpn,
                    modifier = Modifier.fillMaxWidth().height(58.dp),
                    shape = androidx.compose.foundation.shape.RoundedCornerShape(18.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (vpnRequested) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                        contentColor = if (vpnRequested) androidx.compose.ui.graphics.Color.White else androidx.compose.ui.graphics.Color(0xFF101426)
                    )
                ) {
                    Icon(if (vpnRequested) Icons.Default.Stop else Icons.Default.PowerSettingsNew, null)
                    Spacer(Modifier.width(10.dp))
                    Text(if (vpnRequested) "ОСТАНОВИТЬ VPN" else "ПОДКЛЮЧИТЬСЯ",
                        fontWeight = FontWeight.ExtraBold, style = MaterialTheme.typography.titleMedium)
                }
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Card(Modifier.weight(1f), shape = androidx.compose.foundation.shape.RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Text("ВЫБРАННЫЙ СЕРВЕР", color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                    Text(selected?.name ?: "Сервер не выбран", fontWeight = FontWeight.Bold,
                        maxLines = 1, style = MaterialTheme.typography.titleSmall)
                    Text(selected?.let { "${it.server}:${it.port}" } ?: "Добавьте профиль",
                        color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.labelSmall,
                        maxLines = 1)
                }
            }
            Card(Modifier.weight(1f), shape = androidx.compose.foundation.shape.RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Text("ПЕРЕДАЧА ДАННЫХ", color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                    Text(if (connected) "LIVE" else "ОЖИДАНИЕ", fontWeight = FontWeight.Bold,
                        color = if (connected) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurface)
                    Text(trafficText, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.labelSmall, maxLines = 2)
                }
            }
        }
        Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Ваши серверы", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text("${profiles.size} профилей сохранено", color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall)
            }
            TextButton(onClick = { profiles = store.profiles(); selected = store.selected() }) {
                Icon(Icons.Default.Refresh, null); Spacer(Modifier.width(5.dp)); Text("Обновить")
            }
        }
        ServerListPanel(Modifier.weight(1f), onProfilesChanged = {
            profiles = store.profiles(); selected = store.selected()
        })
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedButton(onClick = onSubscriptions, modifier = Modifier.weight(1f),
                shape = androidx.compose.foundation.shape.RoundedCornerShape(14.dp)) {
                Icon(Icons.Default.CloudDownload, null); Spacer(Modifier.width(7.dp)); Text("Профили")
            }
            OutlinedButton(onClick = onDiagnostics, modifier = Modifier.weight(1f),
                shape = androidx.compose.foundation.shape.RoundedCornerShape(14.dp)) {
                Icon(Icons.Default.MonitorHeart, null); Spacer(Modifier.width(7.dp)); Text("Диагностика")
            }
        }
    }
}

@Composable private fun SettingsScreen(
    onBack: () -> Unit,
    onServers: () -> Unit,
    onPing: () -> Unit,
    onDiagnostics: () -> Unit,
    onSubscriptions: () -> Unit,
    onAppRouting: () -> Unit
) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 18.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text("VENTO CONTROL CENTER", color = MaterialTheme.colorScheme.secondary,
                    style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.ExtraBold)
                Text("Настройки", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.ExtraBold)
                Text("Управляйте серверами, проверками и маршрутизацией",
                    color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
            }
            Surface(shape = androidx.compose.foundation.shape.RoundedCornerShape(18.dp),
                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f), modifier = Modifier.size(52.dp)) {
                Box(contentAlignment = androidx.compose.ui.Alignment.Center) {
                    Icon(Icons.Default.Tune, null, tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(27.dp))
                }
            }
        }
        Card(Modifier.fillMaxWidth(), shape = androidx.compose.foundation.shape.RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
            Column(Modifier.padding(17.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                Text("ПОДКЛЮЧЕНИЕ", color = MaterialTheme.colorScheme.secondary,
                    style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                Text("Всё управление в одном месте", style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold)
                Text("Выбирайте сервер, обновляйте подписки и проверяйте качество соединения.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Text("СЕРВЕРЫ И ДИАГНОСТИКА", color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.ExtraBold)
        MenuActionCard("Список серверов", "Выбор, поиск и сортировка профилей", Icons.Default.Dns, onServers)
        MenuActionCard("Проверка задержки", "Проверка доступности и качества соединения", Icons.Default.Speed, onPing)
        MenuActionCard("Подписки и импорт", "Добавление ссылок и управление профилями", Icons.Default.Link, onSubscriptions)
        MenuActionCard("Журнал диагностики", "События VPN, подключения и импорта", Icons.Default.BugReport, onDiagnostics)
        Text("МАРШРУТИЗАЦИЯ", color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.ExtraBold)
        MenuActionCard("Маршрутизация приложений", "Белый список и исключения из VPN", Icons.Default.Route, onAppRouting)
        Card(Modifier.fillMaxWidth(), shape = androidx.compose.foundation.shape.RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)) {
            Row(Modifier.fillMaxWidth().padding(15.dp), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Icon(Icons.Default.BuildCircle, null, tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(25.dp))
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text("Расширенные параметры ядра", fontWeight = FontWeight.SemiBold)
                    Text("MUX, Noise и выбор движка станут доступны после интеграции и проверки поддержки.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text("Не готово", color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}

@Composable private fun AppRoutingScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val store = remember(context) { AppRoutingStore(context) }
    var settings by remember { mutableStateOf(store.load()) }
    val apps = remember(context) {
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        context.packageManager.queryIntentActivities(launcher, 0).mapNotNull { info ->
            val packageName = info.activityInfo?.packageName ?: return@mapNotNull null
            if (packageName == context.packageName) return@mapNotNull null
            val label = info.loadLabel(context.packageManager)?.toString()?.takeIf { it.isNotBlank() } ?: packageName
            packageName to label
        }.distinctBy { it.first }.sortedBy { it.second.lowercase() }
    }
    fun update(next: AppRoutingSettings) { settings = next; store.save(next) }
    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.Default.ArrowBack, "Назад") }
            Text("Приложения и белый список", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        Text("Правило применяется при следующем подключении VPN. После изменения отключите и включите VPN заново.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    RadioButton(settings.mode == AppRoutingMode.ALL, onClick = { update(settings.copy(mode = AppRoutingMode.ALL)) })
                    Column { Text("Все приложения через VPN", fontWeight = FontWeight.SemiBold); Text("Обычный режим", style = MaterialTheme.typography.bodySmall) }
                }
                Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    RadioButton(settings.mode == AppRoutingMode.INCLUDE, onClick = { update(settings.copy(mode = AppRoutingMode.INCLUDE)) })
                    Column { Text("Только выбранные приложения", fontWeight = FontWeight.SemiBold); Text("Белый список: через VPN идут только отмеченные", style = MaterialTheme.typography.bodySmall) }
                }
                Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    RadioButton(settings.mode == AppRoutingMode.EXCLUDE, onClick = { update(settings.copy(mode = AppRoutingMode.EXCLUDE)) })
                    Column { Text("Исключить выбранные приложения", fontWeight = FontWeight.SemiBold); Text("Отмеченные приложения обходят VPN", style = MaterialTheme.typography.bodySmall) }
                }
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text("Установленные приложения", fontWeight = FontWeight.Bold)
            Text(settings.packages.size.toString() + " выбрано", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
        }
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            items(apps, key = { it.first }) { app ->
                val packageName = app.first; val label = app.second; val checked = packageName in settings.packages
                Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    Checkbox(checked = checked, onCheckedChange = { selected ->
                        val next = settings.packages.toMutableSet().apply { if (selected) add(packageName) else remove(packageName) }
                        update(settings.copy(packages = next))
                    })
                    Column(Modifier.weight(1f)) { Text(label, fontWeight = FontWeight.Medium); Text(packageName, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            }
        }
        if (settings.mode == AppRoutingMode.INCLUDE && settings.packages.isEmpty()) {
            Text("Для режима белого списка отметьте хотя бы одно приложение. Подключение с пустым списком будет отклонено.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        OutlinedButton(onClick = { update(settings.copy(packages = emptySet())) }, modifier = Modifier.fillMaxWidth()) { Text("Очистить выбор") }
    }
}

@Composable private fun MenuActionCard(
    title: String,
    subtitle: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    onClick: () -> Unit
) {
    Card(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = androidx.compose.foundation.shape.RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp)
    ) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 15.dp, vertical = 15.dp),
            verticalAlignment = androidx.compose.ui.Alignment.CenterVertically
        ) {
            Surface(
                shape = androidx.compose.foundation.shape.RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.16f),
                modifier = Modifier.size(46.dp)
            ) {
                Box(contentAlignment = androidx.compose.ui.Alignment.Center) {
                    Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(23.dp))
                }
            }
            Spacer(Modifier.width(13.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(title, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.titleSmall)
                Text(subtitle, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Icon(Icons.Default.ChevronRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable private fun DisabledSettingsEntry(
    title: String,
    subtitle: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector
) {
    ListItem(
        headlineContent = { Text(title, color = MaterialTheme.colorScheme.onSurfaceVariant) },
        supportingContent = { Text(subtitle, style = MaterialTheme.typography.bodySmall) },
        leadingContent = { Icon(icon, null, tint = MaterialTheme.colorScheme.onSurfaceVariant) },
        trailingContent = { Text("Позже", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    )
}

private fun startService(context: Context, action: String) {
    val intent = Intent(context, VentoVpnService::class.java).setAction(action)
    if (action == VentoVpnService.ACTION_START && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) ContextCompat.startForegroundService(context, intent)
    else context.startService(intent)
}

@Composable private fun ServerHubScreen(modifier: Modifier = Modifier, initialTab: Int) {
    Column(modifier.padding(12.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text(if (initialTab == 1) "Проверка серверов" else "Мои серверы",
                style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }
        ServerListPanel(Modifier.weight(1f), initialTab = initialTab)
    }
}

@Composable private fun InfoScreen(title: String, description: String, onBack: () -> Unit = {}) {
    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.Default.ArrowBack, contentDescription = "Назад") }
            Text(title, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        }
        Text(description, style = MaterialTheme.typography.bodyLarge)
        Text("Раздел доступен; функции, которые ещё не реализованы, не имитируются.")
    }
}


@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable private fun ServerListPanel(modifier: Modifier = Modifier, onProfilesChanged: () -> Unit = {}, initialTab: Int = 0) {
    val context = LocalContext.current
    val store = remember(context) { VlessProfileStore(context) }
    val diagnostics = remember(context) { DiagnosticsStore(context) }
    val prefs = remember(context) { context.getSharedPreferences("vento_ping_settings", Context.MODE_PRIVATE) }
    var profiles by remember { mutableStateOf(store.profiles()) }
    var selected by remember { mutableStateOf(store.selected()?.let { it.id + "@" + it.server + ":" + it.port }) }
    var query by rememberSaveable { mutableStateOf("") }
    var pingMode by rememberSaveable { mutableStateOf((prefs.getString("mode", "TCP") ?: "TCP").takeIf { it == "TCP" || it == "ICMP" || it == "VLESS / Reality" } ?: "TCP") }
    var sortMode by rememberSaveable { mutableStateOf(prefs.getString("sort", "LATENCY") ?: "LATENCY") }
    var autoRefresh by rememberSaveable { mutableStateOf(prefs.getBoolean("auto_refresh", false)) }
    var intervalMinutes by rememberSaveable { mutableIntStateOf(prefs.getInt("interval_minutes", 15)) }
    var testingSelected by remember { mutableStateOf(false) }
    val results = remember {
        mutableStateMapOf<String, String>().apply {
            profiles.forEach { profile ->
                val savedKey = profile.id + "@" + profile.server + ":" + profile.port
                prefs.getString("result_${savedKey}_TCP", null)?.let { put("${savedKey}|TCP", it) }
                prefs.getString("result_${savedKey}_VLESS", null)?.let { put("${savedKey}|VLESS / Reality", it) }
            }
        }
    }
    val executor = remember { Executors.newSingleThreadExecutor() }
    DisposableEffect(executor) { onDispose { executor.shutdownNow() } }

    fun key(profile: VlessProfile) = profile.id + "@" + profile.server + ":" + profile.port

    fun runPing(profile: VlessProfile) {
        val id = key(profile)
        val mode = pingMode
        results["$id|$mode"] = "Проверка…"
        executor.execute {
            val started = System.nanoTime()
            val outcome = try {
                when (mode) {
                    "TCP" -> {
                        Socket().use { socket ->
                            socket.tcpNoDelay = true
                            socket.connect(InetSocketAddress(profile.server, profile.port), 5000)
                        }
                        "${(System.nanoTime() - started) / 1_000_000} мс"
                    }
                    "ICMP" -> {
                        val address = java.net.InetAddress.getByName(profile.server)
                        if (!address.isReachable(2500)) error("ICMP недоступен")
                        "${(System.nanoTime() - started) / 1_000_000} мс"
                    }
                    "VLESS / Reality" -> {
                        val active = store.selected()
                        if (active == null || key(active) != id) "Сначала выберите этот сервер"
                        else if (!VlessConnectivityCheck.isProxyReady()) "VPN не запущен"
                        else {
                            val check = VlessConnectivityCheck.run()
                            if (check.dnsPassed && check.tcpPassed && check.tlsPassed && check.httpStatus in 200..399)
                                "VLESS OK · DNS/TCP/TLS/HTTPS"
                            else "VLESS FAIL · ${check.failedStage ?: "проверка"}"
                        }
                    }
                    else -> error("Неизвестный тип проверки")
                }
            } catch (error: Exception) {
                if (mode == "VLESS / Reality" && !VlessConnectivityCheck.isProxyReady()) {
                    "VPN не запущен"
                } else {
                    when (error) {
                        is java.net.SocketTimeoutException -> "Тайм-аут"
                        else -> error.message?.take(48)?.let { "Ошибка: $it" } ?: "Недоступен"
                    }
                }
            }
            (context as? Activity)?.runOnUiThread {
                results["$id|$mode"] = outcome
                val savedMode = if (mode == "VLESS / Reality") "VLESS" else "TCP"
                prefs.edit().putString("result_${id}_$savedMode", outcome).apply()
                diagnostics.add("Пинг $mode ${profile.server}:${profile.port}: $outcome")
                testingSelected = false
            }
        }
    }

    LaunchedEffect(autoRefresh, intervalMinutes, profiles, pingMode, selected) {
        if (autoRefresh) {
            while (true) {
                kotlinx.coroutines.delay(intervalMinutes * 60_000L)
                val activeProfile = profiles.firstOrNull { key(it) == selected }
                if (!testingSelected && activeProfile != null) {
                    testingSelected = true
                    runPing(activeProfile)
                }
            }
        }
    }

    val filtered = profiles.filter {
        query.isBlank() || it.name.contains(query, true) || it.server.contains(query, true) ||
            it.network.contains(query, true) || it.security.contains(query, true)
    }.let { list ->
        when (sortMode) {
            "NAME" -> list.sortedBy { it.name.lowercase() }
            "ORIGINAL" -> list
            else -> list.sortedWith(compareBy<VlessProfile> {
                val tcpValue = results["${key(it)}|TCP"]
                if (tcpValue == null || tcpValue == "Проверка…" || tcpValue == "Недоступен" ||
                    tcpValue == "Тайм-аут" || tcpValue.startsWith("Ошибка")) Int.MAX_VALUE
                else tcpValue.substringBefore(" ").toIntOrNull() ?: Int.MAX_VALUE
            }.thenBy { it.name })
        }
    }

    var listTab by rememberSaveable { mutableIntStateOf(initialTab.coerceIn(0, 1)) }
    Column(modifier.padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
        TabRow(selectedTabIndex = listTab) {
            Tab(selected = listTab == 0, onClick = { listTab = 0 }, text = { Text("Серверы") }, icon = { Icon(Icons.Default.Dns, null) })
            Tab(selected = listTab == 1, onClick = { listTab = 1 }, text = { Text("Проверка пинга") }, icon = { Icon(Icons.Default.Speed, null) })
        }
        if (listTab == 0) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = {
                    profiles = store.profiles()
                    selected = store.selected()?.let { it.id + "@" + it.server + ":" + it.port }
                    onProfilesChanged()
                }) { Text("Обновить список") }
            }
        }
        if (listTab == 0) {
            OutlinedTextField(
                value = query, onValueChange = { query = it }, modifier = Modifier.fillMaxWidth(),
                singleLine = true, label = { Text("Поиск сервера") }, leadingIcon = { Icon(Icons.Default.Search, null) }
            )
        } else {
            Text("Проверка доступности серверов", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
        }
        if (listTab == 1) {
        Text("Тип проверки", style = MaterialTheme.typography.labelLarge)
        var modeMenu by remember { mutableStateOf(false) }
        Box(Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = { modeMenu = true }, modifier = Modifier.fillMaxWidth()) {
                Text(pingMode)
                Spacer(Modifier.weight(1f))
                Icon(Icons.Default.ArrowDropDown, contentDescription = "Выбрать тип пинга")
            }
            DropdownMenu(expanded = modeMenu, onDismissRequest = { modeMenu = false }) {
                listOf("TCP", "ICMP", "VLESS / Reality").forEach { mode ->
                    DropdownMenuItem(text = { Text(mode) }, onClick = {
                        pingMode = mode
                        prefs.edit().putString("mode", mode).apply()
                        modeMenu = false
                    })
                }
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val selectedProfile = profiles.firstOrNull { key(it) == selected }
            Button(enabled = selectedProfile != null && !testingSelected, onClick = {
                selectedProfile?.let { testingSelected = true; runPing(it) }
            }, modifier = Modifier.weight(1f)) { Text(if (testingSelected) "Проверяю…" else "Проверить выбранный") }
            var sortMenu by remember { mutableStateOf(false) }
            Box(Modifier.weight(1f)) {
                OutlinedButton(onClick = { sortMenu = true }, modifier = Modifier.fillMaxWidth()) {
                    Text(when (sortMode) {
                        "NAME" -> "По названию"
                        "ORIGINAL" -> "Как в подписке"
                        else -> "По пингу"
                    })
                }
                DropdownMenu(expanded = sortMenu, onDismissRequest = { sortMenu = false }) {
                    listOf("LATENCY" to "По пингу", "NAME" to "По названию", "ORIGINAL" to "Как в подписке").forEach { (value, label) ->
                        DropdownMenuItem(text = { Text(label) }, onClick = {
                            sortMode = value
                            prefs.edit().putString("sort", value).apply()
                            sortMenu = false
                        })
                    }
                }
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Column(Modifier.weight(1f)) {
                Text("Автообновление пинга", fontWeight = FontWeight.Medium)
                Text("Повторять проверку серверов", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Switch(checked = autoRefresh, onCheckedChange = {
                autoRefresh = it
                prefs.edit().putBoolean("auto_refresh", it).apply()
            })
        }
        if (autoRefresh) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("Интервал")
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf(5, 15, 30, 60).forEach { minutes ->
                        FilterChip(
                            selected = intervalMinutes == minutes,
                            onClick = {
                                intervalMinutes = minutes
                                prefs.edit().putInt("interval_minutes", minutes).apply()
                            },
                            label = { Text("$minutes мин") }
                        )
                    }
                }
            }
        }
        Text(
            when (pingMode) {
                "VLESS / Reality" ->
                    "Проверка активного выбранного профиля через sing-box: DNS, VLESS TCP, TLS и HTTPS. Это не обычный TCP-пинг порта."
                else -> if (pingMode == "ICMP") "ICMP измеряет ответ узла на сетевой запрос; некоторые серверы и сети блокируют ICMP. Это не проверка VPN-туннеля." else "TCP проверяет только доступность адреса и порта напрямую. Успешный TCP не означает, что VLESS/Reality прошёл рукопожатие."
            },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        }
        if (profiles.isEmpty()) {
            Text("Серверов пока нет. Сначала добавьте подписку во вкладке «Подписки».")
        } else {
            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                items(filtered, key = { key(it) }) { profile ->
                    val id = key(profile)
                    val active = selected == id
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = androidx.compose.foundation.shape.RoundedCornerShape(18.dp),
                        colors = CardDefaults.cardColors(containerColor = if (active)
                            androidx.compose.ui.graphics.Color(0xFF202C49) else MaterialTheme.colorScheme.surface),
                        border = androidx.compose.foundation.BorderStroke(
                            1.dp, if (active) MaterialTheme.colorScheme.primary.copy(alpha = 0.75f)
                            else MaterialTheme.colorScheme.outlineVariant
                        ),
                        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp)
                    ) {
                        Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Column(Modifier.weight(1f)) {
                                    Text(profile.name, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, maxLines = 1)
                                    Text("${profile.server}:${profile.port}", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                                    Text("${profile.network.uppercase()} / ${profile.security.uppercase()}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Column(horizontalAlignment = androidx.compose.ui.Alignment.End) {
                                    Text("TCP: ${results["$id|TCP"] ?: "—"}", style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.SemiBold)
                                    Text("VLESS: ${results["$id|VLESS / Reality"] ?: "—"}", style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = if (results["$id|VLESS / Reality"]?.startsWith("VLESS OK") == true) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface)
                                }
                            }
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                if (listTab == 1) {
                                    TextButton(onClick = { runPing(profile) }, contentPadding = PaddingValues(horizontal = 7.dp, vertical = 0.dp)) { Text("Проверить", style = MaterialTheme.typography.labelMedium) }
                                }
                                TextButton(onClick = {
                                    val vpnState = context.getSharedPreferences(
                                        VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE
                                    ).getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                                    if (vpnState == VentoVpnService.STATUS_CONNECTED ||
                                        vpnState == VentoVpnService.STATUS_CONNECTING) {
                                        android.widget.Toast.makeText(
                                            context,
                                            "Сначала отключите VPN. Новый сервер применяется при следующем подключении.",
                                            android.widget.Toast.LENGTH_LONG
                                        ).show()
                                        diagnostics.add("Выбор сервера отклонён: сначала требуется отключить VPN")
                                    } else {
                                        store.select(profile)
                                        selected = id
                                        diagnostics.add("Выбран сервер для следующего подключения: ${profile.server}:${profile.port}")
                                        onProfilesChanged()
                                    }
                                }, contentPadding = PaddingValues(horizontal = 7.dp, vertical = 0.dp)) {
                                    Text(if (active) "Выбран" else "Выбрать", style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable private fun SubscriptionScreen(onBack: () -> Unit = {}) {
    val context = LocalContext.current
    val store = remember(context) { VlessProfileStore(context) }
    val diagnostics = remember(context) { DiagnosticsStore(context) }
    val prefs = remember(context) { context.getSharedPreferences("vento_subscription", Context.MODE_PRIVATE) }
    var address by rememberSaveable { mutableStateOf(prefs.getString("url", "https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/vless.txt").orEmpty()) }
    var direct by rememberSaveable { mutableStateOf("") }
    var message by rememberSaveable { mutableStateOf("Добавьте HTTPS-ссылку на подписку или одну/несколько vless:// ссылок.") }
    var profiles by remember { mutableStateOf(store.profiles()) }
    var busy by remember { mutableStateOf(false) }
    var listRefresh by remember { mutableIntStateOf(0) }
    Column(Modifier.fillMaxSize().padding(horizontal = 18.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.Default.ArrowBack, contentDescription = "Назад") }
            Column(Modifier.weight(1f)) {
                Text("Профили", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.ExtraBold)
                Text("Подписки и импорт серверов", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = androidx.compose.foundation.shape.RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                Text("ССЫЛКА ПОДПИСКИ", color = MaterialTheme.colorScheme.secondary,
                    style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                OutlinedTextField(address, { address = it }, Modifier.fillMaxWidth(), label = { Text("HTTPS URL подписки") }, placeholder = { Text("https://.../vless.txt") }, singleLine = true)
        Button(enabled = !busy && address.startsWith("https://", true), onClick = {
            busy = true; message = "Загружаю подписку…"
            prefs.edit().putString("url", address.trim()).apply()
            Thread {
                try {
                    val payload = VlessSubscriptionClient().download(address.trim())
                    val entries = VlessSubscriptionParser.parseEntries(payload)
                    val count = store.saveAll(entries)
                    diagnostics.add("Подписка: импортировано профилей: $count")
                    val refreshed = store.profiles()
                    (context as? Activity)?.runOnUiThread { profiles = refreshed; listRefresh++; message = "Импортировано и сохранено: $count профилей"; busy = false }
                } catch (error: Exception) {
                    diagnostics.add("Подписка: ошибка импорта — ${error.message ?: "неизвестная ошибка"}")
                    (context as? Activity)?.runOnUiThread { message = error.message ?: "Ошибка импорта"; busy = false }
                }
            }.start()
        }, modifier = Modifier.fillMaxWidth()) { Text(if (busy) "Загрузка…" else "Загрузить / обновить подписку") }
            }
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = androidx.compose.foundation.shape.RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                Text("БЫСТРЫЙ ИМПОРТ", color = MaterialTheme.colorScheme.secondary,
                    style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                OutlinedTextField(direct, { direct = it }, Modifier.fillMaxWidth(), label = { Text("VLESS-ссылки") }, placeholder = { Text("vless://… (каждая с новой строки)") }, minLines = 2, maxLines = 4)
        OutlinedButton(enabled = direct.isNotBlank(), onClick = {
            try {
                val entries = VlessSubscriptionParser.parseEntries(direct)
                val count = store.saveAll(entries); profiles = store.profiles(); listRefresh++
                message = "Сохранено профилей: $count"; diagnostics.add("Импорт: добавлено профилей: $count"); direct = ""
            } catch (error: Exception) { val reason = error.message ?: "неизвестная ошибка"; message = reason; diagnostics.add("Импорт: ошибка разбора профиля — $reason") }
        }, modifier = Modifier.fillMaxWidth()) { Text("Импортировать ссылки") }
        val importFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) {
                try {
                    val payload = context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                        ?: error("Не удалось открыть выбранный файл")
                    val entries = VlessSubscriptionParser.parseEntries(payload)
                    val count = store.saveAll(entries)
                    profiles = store.profiles()
                    listRefresh++
                    message = "Из файла импортировано и сохранено: $count профилей"
                    diagnostics.add("Импорт файла: сохранено профилей: $count")
                } catch (error: Exception) {
                    message = error.message ?: "Ошибка чтения файла"
                    diagnostics.add("Импорт файла: ошибка — ${error.message ?: error.javaClass.simpleName}")
                }
            }
        }
        OutlinedButton(onClick = { importFile.launch(arrayOf("text/*", "application/octet-stream")) },
            modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Default.FileOpen, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text("Импортировать из файла")
        }
            }
        }
        Text(message, style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text("Мои профили", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f))
            Surface(shape = androidx.compose.foundation.shape.RoundedCornerShape(50),
                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.16f)) {
                Text("${profiles.size} сохранено", modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
                    color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelMedium)
            }
        }
        key(listRefresh) {
            ServerListPanel(Modifier.weight(1f))
        }
    }
}

@Composable private fun DiagnosticsScreen(onBack: () -> Unit = {}) {
    val context = LocalContext.current
    val store = remember(context) { DiagnosticsStore(context) }
    var log by remember { mutableStateOf(store.read()) }
    var showLogWindow by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(store) {
        while (true) {
            kotlinx.coroutines.delay(1000)
            val latest = store.read()
            if (latest != log) log = latest
        }
    }

    fun copyLog() {
        val content = log.ifBlank { "Журнал диагностики пуст." }
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText("VentoVPN diagnostics", content))
        android.widget.Toast.makeText(context, "Журнал скопирован", android.widget.Toast.LENGTH_SHORT).show()
    }

    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.Default.ArrowBack, contentDescription = "Назад") }
            Text("Диагностика", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        }
        Text("События импорта, VPN и сетевого моста. UUID и полные VLESS-ссылки не записываются.")
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { log = store.read() }) { Text("Обновить") }
            OutlinedButton(onClick = { store.clear(); log = "" }) { Text("Очистить") }
            Button(onClick = { copyLog() }, enabled = log.isNotBlank()) {
                Icon(Icons.Default.ContentCopy, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("Копировать")
            }
        }
        OutlinedButton(onClick = {
            log = store.read()
            showLogWindow = true
        }, modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Default.Article, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text("Открыть журнал в отдельном окне")
        }
        Surface(
            Modifier.fillMaxSize().weight(1f),
            color = MaterialTheme.colorScheme.surface,
            shape = MaterialTheme.shapes.medium
        ) {
            SelectionContainer {
                Text(
                    log.ifBlank { "Журнал пока пуст. Запустите VPN или импортируйте подписку — события появятся здесь." },
                    Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp),
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }

    if (showLogWindow) {
        AlertDialog(
            onDismissRequest = { showLogWindow = false },
            title = {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("Журнал диагностики")
                    Text("\${log.lines().size} строк", style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            },
            text = {
                Surface(
                    Modifier.fillMaxWidth().heightIn(min = 220.dp, max = 520.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    shape = MaterialTheme.shapes.small
                ) {
                    SelectionContainer {
                        Text(
                            log.ifBlank { "Журнал пока пуст." },
                            Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(12.dp),
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            },
            confirmButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { log = store.read() }) { Text("Обновить") }
                    Button(onClick = { copyLog() }, enabled = log.isNotBlank()) {
                        Icon(Icons.Default.ContentCopy, contentDescription = null)
                        Spacer(Modifier.width(5.dp))
                        Text("Копировать")
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { showLogWindow = false }) { Text("Закрыть") }
            }
        )
    }
}
