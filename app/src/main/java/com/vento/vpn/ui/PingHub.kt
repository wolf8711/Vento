package com.vento.vpn.ui

import android.os.Handler
import android.os.Looper
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.vento.vpn.core.profile.VlessProfileStore
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

@Composable
fun PingHub(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val store = remember { VlessProfileStore(context) }
    var profiles by remember { mutableStateOf(store.profiles()) }
    var selectedKey by remember { mutableStateOf(store.selected()?.let { "${it.id}@${it.server}:${it.port}" }) }
    var results by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var lastSuccess by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var testing by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("Нажмите «Проверить», чтобы измерить TCP-задержку серверов") }

    Column(
        modifier = modifier.fillMaxSize().padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Пинг серверов", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text("Измеряется время TCP-подключения к адресу и порту. Это не ICMP и не проверка полного VLESS-туннеля. Ошибка нового замера не стирает последнее успешное значение.", color = Color(0xFF9EABC2))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                profiles = store.profiles()
                selectedKey = store.selected()?.let { "${it.id}@${it.server}:${it.port}" }
                status = "Список обновлён: ${profiles.size} серверов"
            }) { Text("Обновить") }
            Button(
            onClick = {
                if (!testing && profiles.isNotEmpty()) {
                    testing = true
                    status = "Выполняется проверка…"
                    val snapshot = profiles.toList()
                    val completed = AtomicInteger(0)
                    snapshot.forEach { profile ->
                        Thread({
                            val key = "${profile.id}@${profile.server}:${profile.port}"
                            val start = System.nanoTime()
                            val attempt = runCatching {
                                Socket().use { socket ->
                                    socket.connect(InetSocketAddress(profile.server, profile.port), 4000)
                                }
                                "${((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(1)} мс"
                            }
                            Handler(Looper.getMainLooper()).post {
                                if (attempt.isSuccess) {
                                    val latency = attempt.getOrThrow()
                                    lastSuccess = lastSuccess + (key to latency)
                                    results = results + (key to latency)
                                } else {
                                    val reason = attempt.exceptionOrNull()?.javaClass?.simpleName ?: "ошибка"
                                    results = results + (key to "Сбой новой проверки ($reason)")
                                }
                                val done = completed.incrementAndGet()
                                status = "Проверено: $done из ${snapshot.size}; последнее успешное значение сохраняется"
                                if (done == snapshot.size) {
                                    testing = false
                                    val reachable = snapshot.count { lastSuccess["${it.id}@${it.server}:${it.port}"] != null }
                                    val failed = snapshot.size - reachable
                                    status = "Проверка завершена. Успешный замер есть у $reachable из ${snapshot.size}; сбоев сейчас: $failed. Сбой замера не означает, что сервер отключён."
                                }
                            }
                        }, "Vento-tcp-${profile.id}").start()
                    }
                }
            },
            enabled = !testing && profiles.isNotEmpty(),
            modifier = Modifier.weight(1f)
        ) { Text(if (testing) "Проверка…" else "Проверить все серверы") }
        }
        Text(status, color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
        if (profiles.isEmpty()) {
            Text("Нет профилей. Сначала импортируйте подписку во вкладке «Профили».", color = Color(0xFF9EABC2))
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(profiles, key = { "${it.id}@${it.server}:${it.port}" }) { profile ->
                    val key = "${profile.id}@${profile.server}:${profile.port}"
                    Card(
                        onClick = {
                            store.select(profile)
                            selectedKey = key
                            status = "Выбран сервер: ${profile.name}. Он будет использован при подключении VPN."
                        },
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = if (selectedKey == key) Color(0xFF243451) else Color(0xFF121D31))
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(14.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                Text(profile.name, fontWeight = FontWeight.SemiBold)
                                Text("${profile.server}:${profile.port}", color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
                                if (selectedKey == key) Text("Выбран для подключения", color = Color(0xFF62E0CF), style = MaterialTheme.typography.labelSmall)
                            }
                            Column(horizontalAlignment = androidx.compose.ui.Alignment.End, verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(lastSuccess[key]?.let { "Последний: $it" } ?: "Нет успешного замера", color = if (lastSuccess[key] != null) Color(0xFF62E0CF) else Color(0xFF9EABC2))
                                results[key]?.takeIf { !it.endsWith("мс") }?.let {
                                    Text(it, color = Color(0xFFFFC875), style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}