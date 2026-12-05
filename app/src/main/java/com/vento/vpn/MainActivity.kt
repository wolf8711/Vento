package com.vento.vpn

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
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
import com.vento.vpn.platform.VentoVpnService
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executors

private val tabs = listOf("Главная", "Серверы", "Подписки", "Ещё")
private val icons = listOf(Icons.Default.Home, Icons.Default.Dns, Icons.Default.List, Icons.Default.MoreHoriz)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) { super.onCreate(savedInstanceState); setContent { VentoApp() } }
}

@Composable private fun VentoApp() {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var vpnStatus by rememberSaveable { mutableStateOf("VPN остановлен") }
    var vpnRequested by rememberSaveable { mutableStateOf(false) }
    val context = LocalContext.current
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startService(context, VentoVpnService.ACTION_START)
            vpnRequested = true
            vpnStatus = "Запуск VPN…"
            DiagnosticsStore(context).add("VPN: разрешение Android получено, TUN запускается")
        } else {
            vpnRequested = false
            vpnStatus = "Разрешение VPN отклонено"
            DiagnosticsStore(context).add("VPN: разрешение VPN отклонено")
        }
    }

    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = androidx.compose.ui.graphics.Color(0xFF8C83FF),
            secondary = androidx.compose.ui.graphics.Color(0xFF69D8D0),
            background = androidx.compose.ui.graphics.Color(0xFF11143D),
            surface = androidx.compose.ui.graphics.Color(0xFF20245B),
            onSurface = androidx.compose.ui.graphics.Color(0xFFF4F3FF)
        )
    ) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                NavigationBar(containerColor = androidx.compose.ui.graphics.Color(0xFF191D4D)) {
                    tabs.forEachIndexed { index, title ->
                        NavigationBarItem(
                            selected = if (index == 3) tab >= 3 else tab == index,
                            onClick = { tab = if (index == 3) 6 else index },
                            icon = { Icon(icons[index], contentDescription = title) },
                            label = { Text(title) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = MaterialTheme.colorScheme.primary,
                                selectedTextColor = MaterialTheme.colorScheme.primary,
                                indicatorColor = androidx.compose.ui.graphics.Color(0xFF343878),
                                unselectedIconColor = androidx.compose.ui.graphics.Color(0xFFB7B8D7),
                                unselectedTextColor = androidx.compose.ui.graphics.Color(0xFFB7B8D7)
                            )
                        )
                    }
                }
            }
        ) { padding ->
            when (tab) {
                0 -> HomeScreen(
                    modifier = Modifier.fillMaxSize().padding(padding),
                    vpnStatus = vpnStatus,
                    vpnRequested = vpnRequested,
                    onSettings = { tab = 4 },
                    onAddSubscription = { tab = 2 },
                    onToggleVpn = {
                        if (vpnRequested) {
                            startService(context, VentoVpnService.ACTION_STOP)
                            vpnRequested = false
                            vpnStatus = "VPN остановлен"
                            DiagnosticsStore(context).add("VPN: остановка запрошена")
                        } else {
                            val intent = VpnService.prepare(context)
                            if (intent == null) {
                                startService(context, VentoVpnService.ACTION_START)
                                vpnRequested = true
                                vpnStatus = "Запуск VPN…"
                                DiagnosticsStore(context).add("VPN: запрос запуска TUN")
                            } else permission.launch(intent)
                        }
                    }
                )
                1 -> ServersScreen()
                2 -> SubscriptionScreen()
                3 -> InfoScreen("Маршруты", "Пока действует только ограниченный тестовый маршрут. Маршрутизация приложений, белые списки и полный маршрут отключены до готовности сетевого движка.")
                4 -> InfoScreen("Настройки", "Настройки Vento. Дополнительные параметры появятся после реализации и тестирования.")
                5 -> DiagnosticsScreen()
                else -> MoreScreen(
                    onRoutes = { tab = 3 },
                    onSettings = { tab = 4 },
                    onDiagnostics = { tab = 5 }
                )
            }
        }
    }
}

@Composable private fun HomeScreen(
    modifier: Modifier = Modifier,
    vpnStatus: String,
    vpnRequested: Boolean,
    onSettings: () -> Unit,
    onAddSubscription: () -> Unit,
    onToggleVpn: () -> Unit
) {
    val context = LocalContext.current
    val store = remember(context) { VlessProfileStore(context) }
    val profiles = remember { store.profiles() }
    val selected = remember { store.selected() }

    Column(
        modifier.padding(horizontal = 18.dp, vertical = 10.dp),
        horizontalAlignment = androidx.compose.ui.Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            IconButton(onClick = onSettings) {
                Icon(Icons.Default.Settings, contentDescription = "Все настройки", tint = MaterialTheme.colorScheme.onSurface)
            }
            Text("Vento", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            IconButton(onClick = onAddSubscription) {
                Icon(Icons.Default.Add, contentDescription = "Добавить подписку", tint = MaterialTheme.colorScheme.onSurface)
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(if (vpnRequested) "VPN запускается" else "Защищённое подключение", style = MaterialTheme.typography.titleMedium)
        Surface(
            onClick = onToggleVpn,
            shape = androidx.compose.foundation.shape.CircleShape,
            color = if (vpnRequested) androidx.compose.ui.graphics.Color(0xFF5146B8) else androidx.compose.ui.graphics.Color(0xFF292E78),
            modifier = Modifier.size(172.dp),
            shadowElevation = 10.dp
        ) {
            Box(contentAlignment = androidx.compose.ui.Alignment.Center) {
                Icon(
                    if (vpnRequested) Icons.Default.Stop else Icons.Default.PowerSettingsNew,
                    contentDescription = if (vpnRequested) "Отключить VPN" else "Включить VPN",
                    modifier = Modifier.size(68.dp),
                    tint = MaterialTheme.colorScheme.onSurface
                )
            }
        }
        Text(vpnStatus, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.secondary)
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("Подписки", fontWeight = FontWeight.SemiBold)
                    Text("${profiles.size} серверов", color = MaterialTheme.colorScheme.secondary)
                }
                Text(selected?.name ?: "Сервер не выбран", style = MaterialTheme.typography.titleMedium)
                Text(
                    selected?.let { "${it.server}:${it.port}" } ?: "Добавьте подписку кнопкой +",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                TextButton(onClick = onAddSubscription) {
                    Text("Управление подписками")
                }
            }
        }
        Text(
            "Полный маршрут включается только после успешной проверки DNS, TCP и HTTPS.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.weight(1f))
    }
}

@Composable private fun MoreScreen(
    onRoutes: () -> Unit,
    onSettings: () -> Unit,
    onDiagnostics: () -> Unit
) {
    Column(Modifier.fillMaxSize().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Ещё", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text("Дополнительные разделы Vento", color = MaterialTheme.colorScheme.onSurfaceVariant)
        Card(onClick = onRoutes, modifier = Modifier.fillMaxWidth()) {
            ListItem(
                headlineContent = { Text("Маршруты") },
                supportingContent = { Text("Правила и выбор приложений") },
                leadingContent = { Icon(Icons.Default.Route, null) },
                trailingContent = { Icon(Icons.Default.ChevronRight, null) }
            )
        }
        Card(onClick = onSettings, modifier = Modifier.fillMaxWidth()) {
            ListItem(
                headlineContent = { Text("Настройки") },
                supportingContent = { Text("Параметры приложения") },
                leadingContent = { Icon(Icons.Default.Settings, null) },
                trailingContent = { Icon(Icons.Default.ChevronRight, null) }
            )
        }
        Card(onClick = onDiagnostics, modifier = Modifier.fillMaxWidth()) {
            ListItem(
                headlineContent = { Text("Диагностика") },
                supportingContent = { Text("Журнал VPN, DNS и проверки соединения") },
                leadingContent = { Icon(Icons.Default.BugReport, null) },
                trailingContent = { Icon(Icons.Default.ChevronRight, null) }
            )
        }
    }
}

private fun startService(context: Context, action: String) {
    val intent = Intent(context, VentoVpnService::class.java).setAction(action)
    if (action == VentoVpnService.ACTION_START && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) ContextCompat.startForegroundService(context, intent)
    else context.startService(intent)
}

@Composable private fun InfoScreen(title: String, description: String) {
    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(title, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text(description, style = MaterialTheme.typography.bodyLarge)
        Text("Раздел доступен; функции, которые ещё не реализованы, не имитируются.")
    }
}


@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable private fun ServersScreen() {
    val context = LocalContext.current
    val store = remember(context) { VlessProfileStore(context) }
    val diagnostics = remember(context) { DiagnosticsStore(context) }
    val prefs = remember(context) { context.getSharedPreferences("vento_ping_settings", Context.MODE_PRIVATE) }
    var profiles by remember { mutableStateOf(store.profiles()) }
    var selected by remember { mutableStateOf(store.selected()?.let { it.id + it.server + it.port }) }
    var query by rememberSaveable { mutableStateOf("") }
    var pingMode by rememberSaveable { mutableStateOf(prefs.getString("mode", "TCP") ?: "TCP") }
    var sortMode by rememberSaveable { mutableStateOf(prefs.getString("sort", "LATENCY") ?: "LATENCY") }
    var autoRefresh by rememberSaveable { mutableStateOf(prefs.getBoolean("auto_refresh", false)) }
    var intervalMinutes by rememberSaveable { mutableIntStateOf(prefs.getInt("interval_minutes", 15)) }
    var testingAll by remember { mutableStateOf(false) }
    val results = remember {
        mutableStateMapOf<String, String>().apply {
            profiles.forEach { profile ->
                val savedKey = profile.id + "@" + profile.server + ":" + profile.port
                prefs.getString("result_$savedKey", null)?.let { put(savedKey, it) }
            }
        }
    }
    val executor = remember { Executors.newFixedThreadPool(10) }
    DisposableEffect(executor) { onDispose { executor.shutdownNow() } }

    fun key(profile: VlessProfile) = profile.id + "@" + profile.server + ":" + profile.port

    fun runPing(profile: VlessProfile) {
        val id = key(profile)
        results[id] = "Проверка…"
        val mode = pingMode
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
                    "via Proxy GET", "via Proxy HEAD" -> {
                        val proxy = java.net.Proxy(
                            java.net.Proxy.Type.SOCKS,
                            InetSocketAddress("127.0.0.1", 20808)
                        )
                        val connection = java.net.URL("https://www.gstatic.com/generate_204")
                            .openConnection(proxy) as java.net.HttpURLConnection
                        try {
                            connection.connectTimeout = 7000
                            connection.readTimeout = 7000
                            connection.requestMethod = if (mode.endsWith("HEAD")) "HEAD" else "GET"
                            connection.instanceFollowRedirects = false
                            val code = connection.responseCode
                            if (code !in 200..399) error("HTTP $code")
                            "${(System.nanoTime() - started) / 1_000_000} мс · HTTP $code"
                        } finally {
                            connection.disconnect()
                        }
                    }
                    else -> error("Неизвестный тип проверки")
                }
            } catch (error: Exception) {
                when (error) {
                    is java.net.SocketTimeoutException -> "Тайм-аут"
                    else -> error.message?.take(48)?.let { "Ошибка: $it" } ?: "Недоступен"
                }
            }
            (context as? Activity)?.runOnUiThread {
                results[id] = outcome
                prefs.edit().putString("result_$id", outcome).apply()
                diagnostics.add("Пинг $mode ${profile.server}:${profile.port}: $outcome")
                if (testingAll && profiles.all { results[key(it)] != null && results[key(it)] != "Проверка…" }) {
                    testingAll = false
                }
            }
        }
    }

    LaunchedEffect(autoRefresh, intervalMinutes, profiles, pingMode) {
        if (autoRefresh) {
            while (true) {
                kotlinx.coroutines.delay(intervalMinutes * 60_000L)
                if (!testingAll && profiles.isNotEmpty()) {
                    testingAll = true
                    profiles.forEach { runPing(it) }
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
                val value = results[key(it)]
                if (value == null || value == "Проверка…" || value == "Недоступен" ||
                    value == "Тайм-аут" || value.startsWith("Ошибка")) Int.MAX_VALUE
                else value.substringBefore(" ").toIntOrNull() ?: Int.MAX_VALUE
            }.thenBy { it.name })
        }
    }

    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Column(Modifier.weight(1f)) {
                Text("Серверы", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                Text("Сохранено: ${profiles.size}")
            }
            TextButton(onClick = {
                profiles = store.profiles()
                selected = store.selected()?.let { it.id + it.server + it.port }
            }) { Text("Обновить") }
        }
        OutlinedTextField(
            value = query, onValueChange = { query = it }, modifier = Modifier.fillMaxWidth(),
            singleLine = true, label = { Text("Поиск сервера") }, leadingIcon = { Icon(Icons.Default.Search, null) }
        )
        Text("Тип проверки", style = MaterialTheme.typography.labelLarge)
        var modeMenu by remember { mutableStateOf(false) }
        Box(Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = { modeMenu = true }, modifier = Modifier.fillMaxWidth()) {
                Text(pingMode)
                Spacer(Modifier.weight(1f))
                Icon(Icons.Default.ArrowDropDown, contentDescription = "Выбрать тип пинга")
            }
            DropdownMenu(expanded = modeMenu, onDismissRequest = { modeMenu = false }) {
                listOf("via Proxy GET", "via Proxy HEAD", "TCP", "ICMP").forEach { mode ->
                    DropdownMenuItem(text = { Text(mode) }, onClick = {
                        pingMode = mode
                        prefs.edit().putString("mode", mode).apply()
                        results.clear()
                        modeMenu = false
                    })
                }
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(enabled = profiles.isNotEmpty() && !testingAll, onClick = {
                testingAll = true
                profiles.forEach { runPing(it) }
            }, modifier = Modifier.weight(1f)) { Text(if (testingAll) "Проверяю…" else "Проверить все") }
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
                "via Proxy GET", "via Proxy HEAD" ->
                    "Через локальный sing-box SOCKS. Требуется запущенный VPN; измеряется текущий активный прокси, а не каждый неактивный профиль."
                "ICMP" -> "ICMP зависит от поддержки ping-ответов сервером и ограничений Android/оператора."
                else -> "TCP проверяет прямое соединение с адресом и портом сервера. В LTE-сетях с белыми списками прямой TCP может быть заблокирован."
            },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (profiles.isEmpty()) {
            Text("Серверов пока нет. Сначала добавьте подписку во вкладке «Подписки».")
        } else {
            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                items(filtered, key = { key(it) }) { profile ->
                    val id = key(profile)
                    val active = selected == id
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = if (active) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface)
                    ) {
                        Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Column(Modifier.weight(1f)) {
                                    Text(profile.name, fontWeight = FontWeight.SemiBold)
                                    Text("${profile.server}:${profile.port}", style = MaterialTheme.typography.bodySmall)
                                    Text("${profile.network.uppercase()} / ${profile.security.uppercase()}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Text(results[id] ?: "—", fontWeight = FontWeight.Bold,
                                    color = if (results[id]?.contains("мс") == true) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface)
                            }
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                TextButton(onClick = { runPing(profile) }) { Text("Проверить") }
                                TextButton(onClick = {
                                    store.select(profile)
                                    selected = id
                                    diagnostics.add("Профиль выбран: ${profile.server}:${profile.port}")
                                }) { Text(if (active) "Выбран" else "Выбрать") }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable private fun SubscriptionScreen() {
    val context = LocalContext.current
    val store = remember(context) { VlessProfileStore(context) }
    val diagnostics = remember(context) { DiagnosticsStore(context) }
    val prefs = remember(context) { context.getSharedPreferences("vento_subscription", Context.MODE_PRIVATE) }
    var address by rememberSaveable { mutableStateOf(prefs.getString("url", "").orEmpty()) }
    var direct by rememberSaveable { mutableStateOf("") }
    var message by rememberSaveable { mutableStateOf("Добавьте HTTPS-ссылку на подписку или одну/несколько vless:// ссылок.") }
    var profiles by remember { mutableStateOf(store.profiles()) }
    var selected by remember { mutableStateOf(store.selected()?.let { it.server + ":" + it.port }) }
    var busy by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Подписки и VLESS-серверы", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(8.dp))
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
                    (context as? Activity)?.runOnUiThread { profiles = refreshed; selected = store.selected()?.let { it.server + ":" + it.port }; message = "Импортировано и сохранено: $count профилей"; busy = false }
                } catch (error: Exception) {
                    diagnostics.add("Подписка: ошибка импорта — ${error.message ?: "неизвестная ошибка"}")
                    (context as? Activity)?.runOnUiThread { message = error.message ?: "Ошибка импорта"; busy = false }
                }
            }.start()
        }, modifier = Modifier.fillMaxWidth()) { Text(if (busy) "Загрузка…" else "Загрузить / обновить подписку") }
        OutlinedTextField(direct, { direct = it }, Modifier.fillMaxWidth(), label = { Text("Или VLESS-ссылки") }, placeholder = { Text("vless://… (каждая с новой строки)") }, minLines = 2, maxLines = 4)
        OutlinedButton(enabled = direct.isNotBlank(), onClick = {
            try {
                val entries = VlessSubscriptionParser.parseEntries(direct)
                val count = store.saveAll(entries); profiles = store.profiles(); selected = store.selected()?.let { it.server + ":" + it.port }
                message = "Сохранено профилей: $count"; diagnostics.add("Импорт: добавлено профилей: $count"); direct = ""
            } catch (error: Exception) { val reason = error.message ?: "неизвестная ошибка"; message = reason; diagnostics.add("Импорт: ошибка разбора профиля — $reason") }
        }, modifier = Modifier.fillMaxWidth()) { Text("Импортировать ссылки") }
        Text(message, style = MaterialTheme.typography.bodySmall)
        Text("Сохранённые профили (${profiles.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(profiles, key = { it.id + it.server + it.port }) { profile ->
                Card(Modifier.fillMaxWidth()) {
                    Row(Modifier.fillMaxWidth().padding(12.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                        Column(Modifier.weight(1f)) {
                            Text(profile.name, fontWeight = FontWeight.SemiBold)
                            Text("${profile.server}:${profile.port} · ${profile.network.uppercase()} · ${profile.security.uppercase()}", style = MaterialTheme.typography.bodySmall)
                            if (selected == profile.server + ":" + profile.port) Text("Активный профиль", color = MaterialTheme.colorScheme.primary)
                        }
                        TextButton(onClick = { store.select(profile); selected = profile.server + ":" + profile.port; message = "Выбран ${profile.name}"; diagnostics.add("Профиль выбран: ${profile.server}:${profile.port}") }) { Text("Выбрать") }
                    }
                }
            }
        }
    }
}

@Composable private fun DiagnosticsScreen() {
    val context = LocalContext.current
    val store = remember(context) { DiagnosticsStore(context) }
    var log by remember { mutableStateOf(store.read()) }
    var showLogWindow by rememberSaveable { mutableStateOf(false) }

    fun copyLog() {
        val content = log.ifBlank { "Журнал диагностики пуст." }
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText("VentoVPN diagnostics", content))
        android.widget.Toast.makeText(context, "Журнал скопирован", android.widget.Toast.LENGTH_SHORT).show()
    }

    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Диагностика", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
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
