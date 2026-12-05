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

private val tabs = listOf("Главная", "Серверы", "Подписки", "Маршруты", "Настройки", "Диагностика")
private val icons = listOf(Icons.Default.Home, Icons.Default.Dns, Icons.Default.List, Icons.Default.Route, Icons.Default.Settings, Icons.Default.BugReport)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) { super.onCreate(savedInstanceState); setContent { VentoApp() } }
}

@Composable private fun VentoApp() {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var vpnStatus by rememberSaveable { mutableStateOf("VPN остановлен") }
    val context = LocalContext.current
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startService(context, VentoVpnService.ACTION_START); vpnStatus = "Тестовый TUN запущен"
            DiagnosticsStore(context).add("VPN: разрешение Android получено, TUN запускается")
        } else { vpnStatus = "Разрешение VPN отклонено"; DiagnosticsStore(context).add("VPN: разрешение Android отклонено") }
    }
    MaterialTheme(colorScheme = lightColorScheme(primary = androidx.compose.ui.graphics.Color(0xFF315CE8), secondary = androidx.compose.ui.graphics.Color(0xFF16A6A0), background = androidx.compose.ui.graphics.Color(0xFFF4F6FC))) {
        Scaffold(bottomBar = {
            NavigationBar { tabs.forEachIndexed { index, title ->
                NavigationBarItem(selected = tab == index, onClick = { tab = index }, icon = { Icon(icons[index], contentDescription = title) }, label = { Text(title) })
            } }
        }) { padding ->
            when (tab) {
                0 -> Column(Modifier.fillMaxSize().padding(padding).padding(22.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    Text("Vento", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
                    Text(vpnStatus, style = MaterialTheme.typography.titleMedium)
                    Text("Безопасный тестовый режим. Полный маршрут устройства отключён: передача всего трафика пока не включена.")
                    Button(onClick = {
                        val intent = VpnService.prepare(context)
                        if (intent == null) { startService(context, VentoVpnService.ACTION_START); vpnStatus = "Тестовый TUN запущен"; DiagnosticsStore(context).add("VPN: запрос запуска TUN") }
                        else permission.launch(intent)
                    }, modifier = Modifier.fillMaxWidth()) { Text("Разрешить и запустить VPN") }
                    OutlinedButton(onClick = { startService(context, VentoVpnService.ACTION_STOP); vpnStatus = "VPN остановлен"; DiagnosticsStore(context).add("VPN: остановка запрошена") }, modifier = Modifier.fillMaxWidth()) { Text("Остановить") }
                    Text("Состояние «Подключено» не показывается, пока реальный обмен данными не подтверждён.")
                }
                1 -> InfoScreen("Серверы", "Список серверов формируется из импортированных VLESS-подписок. Выбрать активный сервер можно во вкладке «Подписки». Другие протоколы пока не реализованы.")
                2 -> SubscriptionScreen()
                3 -> InfoScreen("Маршруты", "Пока действует только ограниченный тестовый маршрут 10.77.0.1/32. Маршрутизация приложений, белые списки и полный маршрут отключены до готовности сетевого движка.")
                4 -> InfoScreen("Настройки", "Текущий режим: собственный Android VpnService и тестовый IPv4/TCP-мост. Внешние VPN-ядра не используются. Дополнительные параметры появятся после реализации и тестирования.")
                else -> DiagnosticsScreen()
            }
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
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Диагностика", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text("События импорта, VPN и сетевого моста. UUID и полные VLESS-ссылки не записываются.")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { log = store.read() }) { Text("Обновить") }
            OutlinedButton(onClick = { store.clear(); log = "" }) { Text("Очистить") }
        }
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.surface, shape = MaterialTheme.shapes.medium) {
            Text(log.ifBlank { "Журнал пока пуст. Запустите VPN или импортируйте подписку — события появятся здесь." }, Modifier.padding(12.dp), style = MaterialTheme.typography.bodySmall)
        }
    }
}
