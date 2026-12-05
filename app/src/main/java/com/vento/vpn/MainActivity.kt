package com.vento.vpn

import android.app.Activity
import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.animation.core.tween
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Route
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.vento.vpn.platform.VentoVpnService
import com.vento.vpn.core.profile.VlessProfileStore

private data class NavigationTab(val title: String, val icon: androidx.compose.ui.graphics.vector.ImageVector)

private val navigationTabs = listOf(
    NavigationTab("Главная", Icons.Default.Home),
    NavigationTab("Серверы", Icons.Default.Language),
    NavigationTab("Подписки", Icons.AutoMirrored.Filled.List),
    NavigationTab("Маршруты", Icons.Default.Route),
    NavigationTab("Настройки", Icons.Default.Settings)
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { VentoApp() }
    }
}

private val VentoColors = lightColorScheme(
    primary = Color(0xFF315CE8),
    secondary = Color(0xFF16A6A0),
    background = Color(0xFFF4F6FC),
    surface = Color.White
)

@Composable
private fun VentoApp() {
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val context = LocalContext.current
    val density = LocalDensity.current
    val swipeThresholdPx = with(density) { 72.dp.toPx() }
    val isLowRamDevice = remember(context) {
        (context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager).isLowRamDevice
    }
    var vpnStatus by rememberSaveable { mutableStateOf("VPN не запущен") }
    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVentoService(context)
            vpnStatus = "TUN запущен · передача трафика ещё не реализована"
        } else {
            vpnStatus = "Разрешение VPN не предоставлено"
        }
    }

    MaterialTheme(colorScheme = VentoColors) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                NavigationBar {
                    navigationTabs.forEachIndexed { index, tab ->
                        NavigationBarItem(
                            selected = selectedTab == index,
                            onClick = { selectedTab = index },
                            icon = { Icon(tab.icon, contentDescription = tab.title) },
                            label = { Text(tab.title) }
                        )
                    }
                }
            }
        ) { padding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .pointerInput(selectedTab, swipeThresholdPx) {
                        var horizontalDistance = 0f
                        detectHorizontalDragGestures(
                            onHorizontalDrag = { change, dragAmount ->
                                horizontalDistance += dragAmount
                                change.consume()
                            },
                            onDragEnd = {
                                when {
                                    horizontalDistance <= -swipeThresholdPx ->
                                        selectedTab = (selectedTab + 1).coerceAtMost(navigationTabs.lastIndex)
                                    horizontalDistance >= swipeThresholdPx ->
                                        selectedTab = (selectedTab - 1).coerceAtLeast(0)
                                }
                                horizontalDistance = 0f
                            },
                            onDragCancel = { horizontalDistance = 0f }
                        )
                    }
            ) {
                if (isLowRamDevice) {
                    TabContent(selectedTab, vpnStatus, onConnect = {
                        val permissionIntent = VpnService.prepare(context)
                        if (permissionIntent == null) {
                            startVentoService(context)
                            vpnStatus = "TUN запущен · передача трафика ещё не реализована"
                        } else {
                            vpnPermissionLauncher.launch(permissionIntent)
                        }
                    }, onDisconnect = {
                        context.startService(
                            Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)
                        )
                        vpnStatus = "VPN остановлен"
                    })
                } else {
                    AnimatedContent(
                        targetState = selectedTab,
                        transitionSpec = {
                            fadeIn(animationSpec = tween(150)) togetherWith
                                fadeOut(animationSpec = tween(100))
                        },
                        label = "navigation-content"
                    ) { tab ->
                        TabContent(tab, vpnStatus, onConnect = {
                            val permissionIntent = VpnService.prepare(context)
                            if (permissionIntent == null) {
                                startVentoService(context)
                                vpnStatus = "TUN запущен · передача трафика ещё не реализована"
                            } else {
                                vpnPermissionLauncher.launch(permissionIntent)
                            }
                        }, onDisconnect = {
                            context.startService(
                                Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)
                            )
                            vpnStatus = "VPN остановлен"
                        })
                    }
                }
            }
        }
    }
}

private fun startVentoService(context: Context) {
    val intent = Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        ContextCompat.startForegroundService(context, intent)
    } else {
        context.startService(intent)
    }
}

@Composable
private fun TabContent(
    selectedTab: Int,
    vpnStatus: String,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit
) {
    when (selectedTab) {
        0 -> HomeScreen(vpnStatus, onConnect, onDisconnect)
        2 -> SubscriptionScreen()
        else -> PlaceholderScreen(navigationTabs[selectedTab].title)
    }
}

@Composable
private fun HomeScreen(vpnStatus: String, onConnect: () -> Unit, onDisconnect: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 22.dp, vertical = 28.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text("Vento", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text(
            "Ваше подключение под контролем",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(32.dp))
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(28.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(
                modifier = Modifier.padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(vpnStatus, style = MaterialTheme.typography.titleLarge)
                Text(
                    "Сейчас создаётся тестовый TUN-интерфейс с ограниченным маршрутом. Интернет-трафик через сервер пока не передаётся.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Button(onClick = onConnect, modifier = Modifier.fillMaxWidth()) {
                    Text("Разрешить VPN и запустить TUN")
                }
                Button(onClick = onDisconnect, modifier = Modifier.fillMaxWidth()) {
                    Text("Остановить")
                }
                Surface(color = Color(0xFFE9EEFF), shape = RoundedCornerShape(18.dp)) {
                    Text(
                        "Не включайте полный маршрут: сетевой движок ещё не готов",
                        modifier = Modifier.padding(14.dp),
                        color = Color(0xFF2448B8),
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }
        }
        Spacer(Modifier.height(20.dp))
        Text(
            "Основа VpnService · тестовый режим",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun PlaceholderScreen(title: String) {
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(title, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text(
            "Раздел подготовлен в навигации. Реальные функции будут добавляться после подключения соответствующих модулей.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}


@Composable
private fun SubscriptionScreen() {
    val context = LocalContext.current
    val store = remember(context) { VlessProfileStore(context) }
    var link by rememberSaveable { mutableStateOf("") }
    var message by rememberSaveable { mutableStateOf("Вставьте VLESS-ссылку для сохранения профиля.") }
    var selectedName by remember { mutableStateOf(store.selected()?.name.orEmpty()) }

    Column(
        modifier = Modifier.fillMaxSize().padding(22.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text("VLESS-профиль", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text(
            if (selectedName.isBlank()) "Профиль не выбран" else "Выбран: $selectedName",
            style = MaterialTheme.typography.bodyMedium
        )
        OutlinedTextField(
            value = link,
            onValueChange = { link = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("VLESS-ссылка") },
            placeholder = { Text("vless://UUID@server:port?...") },
            minLines = 3,
            maxLines = 6
        )
        Button(
            onClick = {
                try {
                    val profile = store.save(link)
                    selectedName = profile.name
                    message = "Профиль сохранён и выбран. Транспорт: " + profile.network + ", защита: " + profile.security + "."
                    link = ""
                } catch (error: IllegalArgumentException) {
                    message = error.message ?: "Не удалось разобрать VLESS-ссылку"
                } catch (error: IllegalStateException) {
                    message = error.message ?: "Не удалось сохранить профиль"
                }
            },
            modifier = Modifier.fillMaxWidth(),
            enabled = link.isNotBlank()
        ) { Text("Сохранить и выбрать") }
        Button(
            onClick = {
                store.clear()
                selectedName = ""
                message = "Выбранный профиль удалён."
            },
            modifier = Modifier.fillMaxWidth(),
            enabled = selectedName.isNotBlank()
        ) { Text("Удалить выбранный профиль") }
        Text(message, style = MaterialTheme.typography.bodyMedium)
        Text(
            "Сейчас поддерживается сохранение VLESS-профиля. Передача пользовательского трафика будет включена после проверки TCP-моста.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
