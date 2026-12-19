package com.vento.vpn

import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.VlessProfile
import com.vento.vpn.core.profile.VlessProfileStore
import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.routing.AppRoutingStore
import com.vento.vpn.platform.TunTrafficStats
import com.vento.vpn.platform.VentoVpnService
import com.vento.vpn.ui.UpdatesHub
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.system.measureTimeMillis

internal enum class VentoTab(val label: String) {
    HOME("Главная"), SERVERS("Серверы"), PING("Пинг"),
    PROFILES("Профили"), ROUTING("Маршруты"), SETTINGS("Настройки")
}

private val VentoBackground = Color(0xFF080D18)
private val VentoSurface = Color(0xFF121C2D)
private val VentoSurface2 = Color(0xFF1A2940)
private val VentoPurple = Color(0xFF9B8CFF)
private val VentoMint = Color(0xFF63E0C8)
private val VentoText = Color(0xFFF3F4FF)
private val VentoMuted = Color(0xFF9AA8C0)

@Composable
internal fun VentoTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = VentoPurple, secondary = VentoMint,
            background = VentoBackground, surface = VentoSurface,
            surfaceVariant = VentoSurface2, onSurface = VentoText,
            onSurfaceVariant = VentoMuted
        ),
        content = content
    )
}

@Composable
internal fun VentoShell(
    selectedTab: VentoTab,
    onTabSelected: (VentoTab) -> Unit,
    vpnState: String,
    vpnMessage: String,
    onToggleVpn: () -> Unit,
    profileStore: VlessProfileStore
) {
    Scaffold(
        containerColor = VentoBackground,
        bottomBar = {
            NavigationBar(containerColor = Color(0xFF0D1524), tonalElevation = 0.dp) {
                val tabs = listOf(VentoTab.HOME, VentoTab.SERVERS, VentoTab.PING, VentoTab.PROFILES, VentoTab.ROUTING, VentoTab.SETTINGS)
                tabs.forEach { tab ->
                    val icon = when (tab) {
                        VentoTab.HOME -> Icons.Default.Home
                        VentoTab.SERVERS -> Icons.Default.Dns
                        VentoTab.PING -> Icons.Default.Speed
                        VentoTab.PROFILES -> Icons.Default.FolderOpen
                        else -> Icons.Default.Tune
                    }
                    NavigationBarItem(
                        selected = selectedTab == tab,
                        onClick = { onTabSelected(tab) },
                        icon = { Icon(icon, contentDescription = tab.label) },
                        label = { Text(tab.label, fontSize = 10.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = Color(0xFF101628),
                            selectedTextColor = VentoMint,
                            indicatorColor = VentoPurple,
                            unselectedIconColor = VentoMuted,
                            unselectedTextColor = VentoMuted
                        )
                    )
                }
            }
        }
    ) { padding ->
        when (selectedTab) {
            VentoTab.HOME -> HomePage(Modifier.padding(padding), vpnState, vpnMessage, onToggleVpn, profileStore)
            VentoTab.SERVERS -> ServersPage(Modifier.padding(padding), profileStore)
            VentoTab.PING -> PingPage(Modifier.padding(padding), profileStore)
            VentoTab.PROFILES -> ProfilesPage(Modifier.padding(padding), profileStore)
            VentoTab.ROUTING -> RoutingPage(Modifier.padding(padding))
            VentoTab.SETTINGS -> SettingsPage(Modifier.padding(padding), onOpenRouting = { onTabSelected(VentoTab.ROUTING) })
        }
    }
}

@Composable
private fun PageFrame(title: String, subtitle: String, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxSize().background(VentoBackground).padding(horizontal = 20.dp, vertical = 18.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, color = VentoText, fontSize = 27.sp, fontWeight = FontWeight.Bold)
            Text(subtitle, color = VentoMuted, fontSize = 13.sp)
        }
        content()
    }
}

@Composable
private fun Panel(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxWidth().background(VentoSurface, RoundedCornerShape(22.dp)).padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp), content = content
    )
}

@Composable
private fun HomePage(modifier: Modifier, state: String, message: String, onToggle: () -> Unit, store: VlessProfileStore) {
    val context = LocalContext.current
    var counters by remember { mutableStateOf(TunTrafficStats.read()) }
    LaunchedEffect(state) {
        while (true) {
            counters = TunTrafficStats.read()
            kotlinx.coroutines.delay(1200)
        }
    }
    val selected = remember(state) { store.selected() }
    val connected = state == VentoVpnService.STATUS_CONNECTED
    PageFrame("VENTO VPN", "Защищённое соединение", modifier) {
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Text(if (connected) "Защита включена" else "Соединение выключено", color = VentoText, fontSize = 19.sp, fontWeight = FontWeight.SemiBold)
                    Text(message, color = VentoMuted, fontSize = 12.sp)
                }
                Box(Modifier.size(44.dp).background(if (connected) VentoMint.copy(alpha = .16f) else VentoPurple.copy(alpha = .15f), CircleShape), contentAlignment = Alignment.Center) {
                    Icon(if (connected) Icons.Default.Shield else Icons.Default.ShieldMoon, null, tint = if (connected) VentoMint else VentoPurple)
                }
            }
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                Button(onClick = onToggle, modifier = Modifier.size(190.dp), shape = CircleShape, colors = ButtonDefaults.buttonColors(containerColor = if (connected) Color(0xFF244D50) else Color(0xFF6658C9))) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Icon(if (connected) Icons.Default.PowerSettingsNew else Icons.Default.FlashOn, null, modifier = Modifier.size(34.dp))
                        Text(if (connected) "ОТКЛЮЧИТЬ" else "ПОДКЛЮЧИТЬ", fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
        Panel {
            Text("ТЕКУЩИЙ ПРОФИЛЬ", color = VentoMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            Text(selected?.name ?: "Профиль не выбран", color = VentoText, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
            Text(selected?.let { "${it.server}:${it.port} · ${it.network.uppercase()} · ${it.security.uppercase()}" } ?: "Добавьте VLESS-профиль во вкладке «Профили»", color = VentoMuted, fontSize = 12.sp)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatTile("ПОЛУЧЕНО", formatBytes(counters?.receivedBytes ?: 0L), Modifier.weight(1f))
            StatTile("ОТПРАВЛЕНО", formatBytes(counters?.transmittedBytes ?: 0L), Modifier.weight(1f))
        }
        Text("Сеть: ${currentNetworkName(context)}", color = VentoMuted, fontSize = 12.sp)
    }
}

@Composable
private fun StatTile(label: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier.background(VentoSurface, RoundedCornerShape(18.dp)).padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(label, color = VentoMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold)
        Text(value, color = VentoText, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun ServersPage(modifier: Modifier, store: VlessProfileStore) {
    var profiles by remember { mutableStateOf(store.profiles()) }
    var selected by remember { mutableStateOf(store.selected()?.id) }
    PageFrame("Серверы", "Ваши доступные узлы и выбранное подключение", modifier) {
        if (profiles.isEmpty()) EmptyPanel("Серверов пока нет", "Добавьте ссылку или подписку в разделе «Профили».")
        LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
            items(profiles, key = { it.id + it.server + it.port }) { profile ->
                ProfileCard(profile, isSelected = selected == profile.id, onClick = {
                    store.select(profile); selected = profile.id; profiles = store.profiles()
                })
            }
        }
    }
}

@Composable
private fun ProfileCard(profile: VlessProfile, isSelected: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().background(if (isSelected) Color(0xFF242647) else VentoSurface, RoundedCornerShape(18.dp)).clickable(onClick = onClick).padding(15.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(Modifier.size(38.dp).background(VentoPurple.copy(alpha = .15f), CircleShape), contentAlignment = Alignment.Center) {
            Icon(Icons.Default.Dns, null, tint = VentoPurple)
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(profile.name, color = VentoText, fontWeight = FontWeight.SemiBold)
            Text("${profile.server}:${profile.port}", color = VentoMuted, fontSize = 12.sp)
            Text("${profile.network.uppercase()} · ${profile.security.uppercase()}", color = VentoMint, fontSize = 10.sp)
        }
        if (isSelected) Icon(Icons.Default.CheckCircle, null, tint = VentoMint)
    }
}

@Composable
private fun ProfilesPage(modifier: Modifier, store: VlessProfileStore) {
    var link by remember { mutableStateOf("") }
    var profiles by remember { mutableStateOf(store.profiles()) }
    var feedback by remember { mutableStateOf<String?>(null) }
    PageFrame("Профили", "Импортируйте и управляйте конфигурациями", modifier) {
        Panel {
            Text("Добавить VLESS-ссылку", color = VentoText, fontWeight = FontWeight.SemiBold)
            OutlinedTextField(
                value = link, onValueChange = { link = it }, modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("vless://…") }, minLines = 2, maxLines = 4,
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = VentoPurple, unfocusedBorderColor = VentoSurface2,
                    focusedTextColor = VentoText, unfocusedTextColor = VentoText
                )
            )
            Button(onClick = {
                runCatching { store.save(link); profiles = store.profiles(); link = ""; feedback = "Профиль добавлен и выбран" }
                    .onFailure { feedback = it.message ?: "Не удалось импортировать профиль" }
            }, enabled = link.trim().startsWith("vless://"), modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Default.Add, null); Spacer(Modifier.width(8.dp)); Text("Добавить профиль")
            }
            feedback?.let { Text(it, color = if (it.contains("добавлен")) VentoMint else Color(0xFFFF9C9C), fontSize = 12.sp) }
        }
        Text("СОХРАНЁННЫЕ ПРОФИЛИ · ${profiles.size}", color = VentoMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
        LazyColumn(verticalArrangement = Arrangement.spacedBy(9.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
            items(profiles, key = { it.id + it.server + it.port }) { profile ->
                ProfileCard(profile, store.selected()?.id == profile.id) { store.select(profile); profiles = store.profiles() }
            }
        }
    }
}

@Composable
private fun PingPage(modifier: Modifier, store: VlessProfileStore) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val prefs = remember(context) { context.getSharedPreferences("vento_shell_ping_results", Context.MODE_PRIVATE) }
    var profiles by remember { mutableStateOf(store.profiles()) }
    var results by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var runningId by remember { mutableStateOf<String?>(null) }
    var status by remember { mutableStateOf("Результаты сохраняются на телефоне и остаются после переключения вкладок и перезапуска.") }

    LaunchedEffect(Unit) {
        results = withContext(Dispatchers.IO) {
            profiles.mapNotNull { profile ->
                prefs.getString(profile.id + "@" + profile.server + ":" + profile.port, null)
                    ?.let { profile.id + "@" + profile.server + ":" + profile.port to it }
            }.toMap()
        }
    }

    PageFrame("Пинг серверов", "TCP-проверка доступности узлов · результаты сохраняются", modifier) {
        Panel {
            Text("РЕЗУЛЬТАТЫ", color = VentoMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            Text("${results.size} из ${profiles.size} серверов проверено", color = VentoText, fontWeight = FontWeight.SemiBold)
            Text(status, color = VentoMuted, fontSize = 12.sp)
            OutlinedButton(
                onClick = {
                    profiles = store.profiles()
                    results = profiles.mapNotNull { profile ->
                        val key = profile.id + "@" + profile.server + ":" + profile.port
                        prefs.getString(key, null)?.let { key to it }
                    }.toMap()
                    status = "Список обновлён: ${profiles.size} серверов"
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Обновить список") }
        }
        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(9.dp),
            contentPadding = PaddingValues(bottom = 16.dp)
        ) {
            items(profiles, key = { it.id + "@" + it.server + ":" + it.port }) { profile ->
                val key = profile.id + "@" + profile.server + ":" + profile.port
                val result = results[key]
                Panel {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(profile.name, color = VentoText, fontWeight = FontWeight.SemiBold)
                            Text("${profile.server}:${profile.port}", color = VentoMuted, fontSize = 11.sp)
                        }
                        Text(result ?: "Нет результата", color = if (result?.contains("мс") == true) VentoMint else VentoMuted, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = {
                            if (runningId == null) {
                                runningId = key
                                status = "Проверяю ${profile.name} через обычную сеть…"
                                scope.launch {
                                    val measured = withContext(Dispatchers.IO) {
                                        runCatching {
                                            val elapsed = measureTimeMillis {
                                                Socket().use { socket ->
                                                    socket.connect(InetSocketAddress(profile.server, profile.port), 5000)
                                                }
                                            }
                                            "${elapsed.coerceAtLeast(1)} мс · TCP доступен"
                                        }.getOrElse { "Нет ответа: ${it.javaClass.simpleName}" }
                                    }
                                    results = results + (key to measured)
                                    withContext(Dispatchers.IO) {
                                        prefs.edit()
                                            .putString(key, measured)
                                            .putLong("$key:checked_at", System.currentTimeMillis())
                                            .commit()
                                    }
                                    runningId = null
                                    status = "Результат сохранён для ${profile.name}"
                                }
                            }
                        },
                        enabled = runningId == null,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(if (runningId == key) "Проверка…" else "Проверить сервер")
                    }
                }
            }
            if (profiles.isEmpty()) {
                item { EmptyPanel("Нет серверов", "Сначала добавьте VLESS-профиль.") }
            }
        }
        Text("Это TCP-проверка порта, а не ICMP-пинг и не тест качества полного VPN-туннеля.", color = VentoMuted, fontSize = 11.sp)
    }
}

@Composable
private fun RoutingPage(modifier: Modifier) {
    val context = LocalContext.current
    val store = remember(context) { AppRoutingStore(context) }
    var settings by remember { mutableStateOf(store.load()) }
    val apps = remember(context) { loadLaunchableApps(context) }
    PageFrame("Маршрутизация", "Выберите приложения, которые идут через VPN", modifier) {
        Panel {
            Text("РЕЖИМ МАРШРУТИЗАЦИИ", color = VentoMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            listOf(AppRoutingMode.ALL to "Все приложения", AppRoutingMode.INCLUDE to "Только выбранные", AppRoutingMode.EXCLUDE to "Все, кроме выбранных").forEach { (mode, label) ->
                Row(Modifier.fillMaxWidth().clickable { settings = settings.copy(mode = mode); store.save(settings) }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = settings.mode == mode, onClick = { settings = settings.copy(mode = mode); store.save(settings) })
                    Text(label, color = VentoText)
                }
            }
        }
        Text("ПРИЛОЖЕНИЯ · ${settings.packages.size} ВЫБРАНО", color = VentoMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
            items(apps, key = { it.first }) { (packageName, label) ->
                val checked = packageName in settings.packages
                Row(Modifier.fillMaxWidth().background(VentoSurface, RoundedCornerShape(14.dp)).clickable {
                    val updated = if (checked) settings.packages - packageName else settings.packages + packageName
                    settings = settings.copy(packages = updated); store.save(settings)
                }.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = checked, onCheckedChange = { value ->
                        val updated = if (value) settings.packages + packageName else settings.packages - packageName
                        settings = settings.copy(packages = updated); store.save(settings)
                    })
                    Column(Modifier.weight(1f)) {
                        Text(label, color = VentoText, fontSize = 14.sp)
                        Text(packageName, color = VentoMuted, fontSize = 10.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsPage(modifier: Modifier, onOpenRouting: () -> Unit) {
    val context = LocalContext.current
    val log = remember { DiagnosticsStore(context) }
    var diagnostics by remember { mutableStateOf(log.read()) }
    var showUpdates by remember { mutableStateOf(false) }

    if (showUpdates) {
        Column(
            modifier.fillMaxSize().background(VentoBackground).padding(horizontal = 20.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            TextButton(onClick = { showUpdates = false }) {
                Icon(Icons.Default.ArrowBack, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("Назад в настройки")
            }
            UpdatesHub(Modifier.weight(1f))
        }
        return
    }

    PageFrame("Настройки", "Управление клиентом VentoVPN", modifier) {
        Panel {
            Text("ЯДРО VPN", color = VentoMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            Text("sing-box-lx · libbox 1.14.7-lx.48", color = VentoText, fontWeight = FontWeight.SemiBold)
            Text("Текущая реализация Vento использует sing-box-lx. Дополнительные движки нельзя включать переключателем без отдельной интеграции.", color = VentoMuted, fontSize = 12.sp)
        }
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Route, null, tint = VentoPurple)
                Spacer(Modifier.width(10.dp))
                Text("Маршрутизация приложений", color = VentoText, modifier = Modifier.weight(1f))
                TextButton(onClick = onOpenRouting) { Text("Открыть") }
            }
        }
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.SystemUpdate, null, tint = VentoPurple)
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text("Обновление приложения", color = VentoText, fontWeight = FontWeight.SemiBold)
                    Text("Проверка новой версии и установка APK", color = VentoMuted, fontSize = 12.sp)
                }
                TextButton(onClick = { showUpdates = true }) { Text("Открыть") }
            }
        }
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Диагностика", color = VentoText, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                TextButton(onClick = { diagnostics = log.read() }) { Text("Обновить") }
                TextButton(onClick = { log.clear(); diagnostics = "" }) { Text("Очистить") }
            }
            Text(diagnostics.ifBlank { "Журнал пока пуст" }, color = VentoMuted, fontSize = 11.sp)
        }
    }
}

@Composable
private fun EmptyPanel(title: String, subtitle: String) {
    Panel {
        Text(title, color = VentoText, fontWeight = FontWeight.SemiBold)
        Text(subtitle, color = VentoMuted, fontSize = 12.sp)
    }
}

private fun loadLaunchableApps(context: Context): List<Pair<String, String>> {
    val intent = android.content.Intent(android.content.Intent.ACTION_MAIN).addCategory(android.content.Intent.CATEGORY_LAUNCHER)
    return context.packageManager.queryIntentActivities(intent, 0)
        .map { it.activityInfo.applicationInfo }
        .distinctBy { it.packageName }
        .filter { it.packageName != context.packageName }
        .map { it.packageName to context.packageManager.getApplicationLabel(it).toString() }
        .sortedBy { it.second.lowercase() }
}

private fun currentNetworkName(context: Context): String {
    val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    val network = manager.activeNetwork ?: return "Нет подключения"
    val capabilities = manager.getNetworkCapabilities(network) ?: return "Неизвестно"
    return when {
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Мобильная сеть"
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
        else -> "Другая сеть"
    }
}

private fun formatBytes(bytes: Long): String = when {
    bytes >= 1024L * 1024L * 1024L -> String.format("%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
    bytes >= 1024L * 1024L -> String.format("%.1f MB", bytes / (1024.0 * 1024.0))
    bytes >= 1024L -> String.format("%.1f KB", bytes / 1024.0)
    else -> "$bytes B"
}
