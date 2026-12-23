package com.vento.vpn.ui

import android.os.Handler
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.heightIn
import android.os.Looper
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.background
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.OutlinedTextField
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.platform.AndroidDefaultNetworkMonitor
import com.vento.vpn.platform.SequentialHttpsProbe
import com.vento.vpn.platform.VentoProbeSession
import com.vento.vpn.platform.VentoVpnService
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.Executors
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

@Composable
fun PingHub(
    modifier: Modifier = Modifier,
    selectionRevision: Int,
    onSelectServer: (com.vento.vpn.core.profile.VpnProfile) -> Unit
) {
    val context = LocalContext.current
    val store = remember { VpnProfileStore(context) }
    val pingPrefs = remember { context.getSharedPreferences("vento_server_ping", android.content.Context.MODE_PRIVATE) }
    var profiles by remember { mutableStateOf(emptyList<com.vento.vpn.core.profile.VpnProfile>()) }
    var selectedKey by remember { mutableStateOf<String?>(null) }
    var directResults by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var checkedAt by remember { mutableStateOf<Map<String, Long>>(emptyMap()) }
    var httpsHistory by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var outboundHistory by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var outboundCheckedAt by remember { mutableStateOf<Map<String, Long>>(emptyMap()) }
    var httpsCheckedAt by remember { mutableStateOf<Map<String, Long>>(emptyMap()) }
    var speedHistory by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var speedCheckedAt by remember { mutableStateOf<Map<String, Long>>(emptyMap()) }
    LaunchedEffect(Unit) {
        val initial = withContext(Dispatchers.IO) {
            val loadedProfiles = store.profiles()
            val savedPings = loadedProfiles.mapNotNull { profile ->
                pingPrefs.getString(profile.identity, null)?.let { profile.identity to it }
            }.toMap()
            val savedTimes = loadedProfiles.mapNotNull { profile ->
                val checked = pingPrefs.getLong("${profile.identity}:checked_at", 0L)
                if (checked > 0L) profile.identity to checked else null
            }.toMap()
            Triple(loadedProfiles, store.selected()?.identity, savedPings) to savedTimes
        }
        profiles = initial.first.first
        selectedKey = initial.first.second
        directResults = initial.first.third
        checkedAt = initial.second
        httpsHistory = initial.first.first.mapNotNull { profile ->
            pingPrefs.getString("${profile.identity}:https_result", null)?.let { profile.identity to it }
        }.toMap()
        outboundHistory = initial.first.first.mapNotNull { profile ->
            pingPrefs.getString("${profile.identity}:outbound_probe_result", null)?.let { profile.identity to it }
        }.toMap()
        outboundCheckedAt = initial.first.first.mapNotNull { profile ->
            val checked = pingPrefs.getLong("${profile.identity}:outbound_probe_checked_at", 0L)
            if (checked > 0L) profile.identity to checked else null
        }.toMap()
        httpsCheckedAt = initial.first.first.mapNotNull { profile ->
            val checked = pingPrefs.getLong("${profile.identity}:https_checked_at", 0L)
            if (checked > 0L) profile.identity to checked else null
        }.toMap()
        speedHistory = initial.first.first.mapNotNull { profile ->
            pingPrefs.getString("${profile.identity}:speed_result", null)?.let { profile.identity to it }
        }.toMap()
        speedCheckedAt = initial.first.first.mapNotNull { profile ->
            val checked = pingPrefs.getLong("${profile.identity}:speed_checked_at", 0L)
            if (checked > 0L) profile.identity to checked else null
        }.toMap()
    }
    LaunchedEffect(selectionRevision) {
        if (selectionRevision > 0) {
            selectedKey = withContext(Dispatchers.IO) { store.selected()?.identity }
        }
    }
    var directTesting by remember { mutableStateOf(false) }
    val directScanGeneration = remember { java.util.concurrent.atomic.AtomicLong() }
    var batchTesting by remember { mutableStateOf(false) }
    var outboundTesting by remember { mutableStateOf(false) }
    var outboundProgress by remember { mutableStateOf("") }
    var outboundCancel by remember { mutableStateOf<java.util.concurrent.atomic.AtomicBoolean?>(null) }
    val outboundActiveRunId = remember { java.util.concurrent.atomic.AtomicLong(-1L) }
    var scanningKeys by remember { mutableStateOf<Set<String>>(emptySet()) }
    var activeScanKeys by remember { mutableStateOf<Set<String>>(emptySet()) }
    var scanCompleted by remember { mutableStateOf(0) }
    var scanTotal by remember { mutableStateOf(0) }
    var sortByLatency by remember { mutableStateOf(true) }
    var searchQuery by remember { mutableStateOf("") }
    var selectingFastest by remember { mutableStateOf(false) }
    val fastestProfile = remember(profiles, directResults, checkedAt, httpsHistory, httpsCheckedAt, outboundHistory, outboundCheckedAt) {
        val freshnessLimit = System.currentTimeMillis() - 15L * 60L * 1000L
        profiles.mapNotNull { profile ->
            val id = profile.identity
            val tcpChecked = checkedAt[id] ?: 0L
            val tcpResult = directResults[id].orEmpty()
            val tcpLatency = tcpResult.substringBefore(" ").toLongOrNull()
            val httpsChecked = httpsCheckedAt[id] ?: 0L
            val httpsOk = httpsChecked >= freshnessLimit && httpsHistory[id].orEmpty().startsWith("HTTPS OK")
            val outboundChecked = outboundCheckedAt[id] ?: 0L
            val outboundResult = outboundHistory[id].orEmpty()
            val outboundFresh = outboundChecked >= freshnessLimit
            val outboundOk = outboundFresh && outboundResult.contains("URLTest OK")
            val outboundFailed = outboundFresh && !outboundOk
            val tcpOk = tcpChecked >= freshnessLimit && tcpLatency != null &&
                (tcpResult.endsWith("TCP") || tcpResult.endsWith("1/2 TCP"))
            // Fresh proxy URLTest is stronger evidence than a raw TCP port handshake.
            if (!outboundFailed && (outboundOk || (tcpOk && httpsOk))) {
                val proxyLatency = if (outboundOk) outboundResult.substringBefore(" ").toLongOrNull() else null
                profile to (proxyLatency ?: tcpLatency ?: Long.MAX_VALUE)
            } else null
        }.minByOrNull { it.second }?.first
    }
    val displayedProfiles = remember(profiles, directResults, checkedAt, httpsHistory, httpsCheckedAt, outboundHistory, outboundCheckedAt, sortByLatency, directTesting, batchTesting, outboundTesting) {
        // Keep the subscription's original order stable while any scan is active.
        if (!sortByLatency || directTesting || batchTesting || outboundTesting) profiles else {
            val freshnessLimit = System.currentTimeMillis() - 15L * 60L * 1000L
            profiles.sortedWith(
                compareBy<com.vento.vpn.core.profile.VpnProfile> { profile ->
                    val id = profile.identity
                    val tcpAt = checkedAt[id] ?: 0L
                    val tcp = directResults[id].orEmpty()
                    val tcpFresh = tcpAt >= freshnessLimit
                    val tcpOk = tcpFresh && tcp.substringBefore(" ").toLongOrNull() != null &&
                        (tcp.endsWith("TCP") || tcp.endsWith("1/2 TCP"))
                    val httpsAt = httpsCheckedAt[id] ?: 0L
                    val httpsOk = httpsAt >= freshnessLimit && httpsHistory[id].orEmpty().startsWith("HTTPS OK")
                    val outboundAt = outboundCheckedAt[id] ?: 0L
                    val outboundFresh = outboundAt >= freshnessLimit
                    val outboundOk = outboundFresh && outboundHistory[id].orEmpty().contains("URLTest OK")
                    when {
                        outboundFresh && !outboundOk -> 6
                        outboundOk -> 0
                        tcpOk && httpsOk -> 1
                        tcpOk -> 2
                        tcpFresh -> 3
                        else -> 5
                    }
                }.thenBy { profile ->
                    val id = profile.identity
                    val outboundAt = outboundCheckedAt[id] ?: 0L
                    val outboundLatency = outboundHistory[id].orEmpty().substringBefore(" ").toLongOrNull()
                    if (outboundAt >= freshnessLimit && outboundLatency != null) outboundLatency
                    else if ((checkedAt[id] ?: 0L) >= freshnessLimit)
                        directResults[id]?.substringBefore(" ")?.toLongOrNull() ?: Long.MAX_VALUE
                    else Long.MAX_VALUE
                }.thenBy { it.name.lowercase() }
            )
        }
    }
    val filteredProfiles = remember(displayedProfiles, searchQuery) {
        val query = searchQuery.trim()
        if (query.isEmpty()) displayedProfiles else displayedProfiles.filter { profile ->
            profile.name.contains(query, ignoreCase = true) ||
                profile.server.contains(query, ignoreCase = true) ||
                profile.protocol.contains(query, ignoreCase = true)
        }
    }
    var tunnelTesting by remember { mutableStateOf(false) }
    var batchProgress by remember { mutableStateOf("") }
    var batchCancel by remember { mutableStateOf<java.util.concurrent.atomic.AtomicBoolean?>(null) }
    var tunnelResult by remember { mutableStateOf("HTTPS ещё не проверялся") }
    var selectedPingMode by remember {
        mutableStateOf(
            (pingPrefs.getString("ping_method", "tcp") ?: "tcp")
                .takeIf { it in setOf("proxy_get", "proxy_head", "tcp") } ?: "tcp"
        )
    }
    val proxyMethod = if (selectedPingMode == "proxy_head") "HEAD" else "GET"
    var status by remember { mutableStateOf("Выбранный режим Ping задаётся в общих настройках Vento.") }

    Column(
        modifier = modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Пинг", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text("Задержка серверов и проверка реального трафика через VPN", color = Color(0xFF9EABC2))
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF17243D))
        ) {
            Row(Modifier.fillMaxWidth().padding(14.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text("Сохранённые серверы", fontWeight = FontWeight.SemiBold)
                    Text("${profiles.size} узлов · ${directResults.size} результатов", color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
                }
                Text(if (directTesting) "ПРОВЕРКА" else "ГОТОВО", color = if (directTesting) Color(0xFF9A8CFF) else Color(0xFF62E0CF), fontWeight = FontWeight.Bold)
            }
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF17243D))
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Проверка · " + when (selectedPingMode) {
                    "proxy_get" -> "Proxy GET"
                    "proxy_head" -> "Proxy HEAD"
                    else -> "TCP"
                }, fontWeight = FontWeight.SemiBold)
                Text(when (selectedPingMode) {
                    "proxy_get", "proxy_head" -> "TCP-проверка ниже работает независимо от выбранного HTTP-режима. HTTP GET/HEAD отдельно проверяет активный VPN."
                    else -> "Быстрый предварительный этап: короткая TCP-попытка через физическую Wi-Fi/мобильную сеть. Он показывает доступность порта, но не подтверждает рабочий VPN."
                }, color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
                if (directTesting) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = androidx.compose.ui.Alignment.CenterVertically
                    ) {
                        Text("Проверка серверов · активно: ${activeScanKeys.size}", color = Color(0xFF9A8CFF), style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                        PingLiveBars()
                    }
                }
                if (directTesting && scanTotal > 0) {
                    Text("Проверено: $scanCompleted из $scanTotal серверов", color = Color(0xFF9A8CFF), style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                    androidx.compose.material3.LinearProgressIndicator(
                        progress = { scanCompleted.toFloat() / scanTotal.toFloat() },
                        modifier = Modifier.fillMaxWidth(),
                        color = Color(0xFF9A8CFF)
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                status = "Обновляю список серверов…"
                Thread({
                    val latest = runCatching {
                        val loadedProfiles = store.profiles()
                        val savedPings = loadedProfiles.mapNotNull { profile ->
                            pingPrefs.getString(profile.identity, null)?.let { profile.identity to it }
                        }.toMap()
                        val savedTimes = loadedProfiles.mapNotNull { profile ->
                            val checked = pingPrefs.getLong("${profile.identity}:checked_at", 0L)
                            if (checked > 0L) profile.identity to checked else null
                        }.toMap()
                        val savedHttps = loadedProfiles.mapNotNull { profile ->
                            pingPrefs.getString("${profile.identity}:https_result", null)?.let { profile.identity to it }
                        }.toMap()
                        val savedHttpsTimes = loadedProfiles.mapNotNull { profile ->
                            val checked = pingPrefs.getLong("${profile.identity}:https_checked_at", 0L)
                            if (checked > 0L) profile.identity to checked else null
                        }.toMap()
                        val savedOutbound = loadedProfiles.mapNotNull { profile ->
                            pingPrefs.getString("${profile.identity}:outbound_probe_result", null)?.let { profile.identity to it }
                        }.toMap()
                        val savedOutboundTimes = loadedProfiles.mapNotNull { profile ->
                            val checked = pingPrefs.getLong("${profile.identity}:outbound_probe_checked_at", 0L)
                            if (checked > 0L) profile.identity to checked else null
                        }.toMap()
                        val savedSpeeds = loadedProfiles.mapNotNull { profile ->
                            pingPrefs.getString("${profile.identity}:speed_result", null)?.let { profile.identity to it }
                        }.toMap()
                        val savedSpeedTimes = loadedProfiles.mapNotNull { profile ->
                            val checked = pingPrefs.getLong("${profile.identity}:speed_checked_at", 0L)
                            if (checked > 0L) profile.identity to checked else null
                        }.toMap()
                        data class SavedPingState(
                            val directTimes: Map<String, Long>,
                            val https: Map<String, String>,
                            val httpsTimes: Map<String, Long>,
                            val outbound: Map<String, String>,
                            val outboundTimes: Map<String, Long>,
                            val speeds: Map<String, String>,
                            val speedTimes: Map<String, Long>
                        )
                        Triple(loadedProfiles, store.selected()?.identity, savedPings) to
                            SavedPingState(savedTimes, savedHttps, savedHttpsTimes, savedOutbound, savedOutboundTimes, savedSpeeds, savedSpeedTimes)
                    }
                    Handler(Looper.getMainLooper()).post {
                        latest.onSuccess {
                            profiles = it.first.first
                            selectedKey = it.first.second
                            directResults = it.first.third
                            checkedAt = it.second.directTimes
                            httpsHistory = it.second.https
                            httpsCheckedAt = it.second.httpsTimes
                            outboundHistory = it.second.outbound
                            outboundCheckedAt = it.second.outboundTimes
                            speedHistory = it.second.speeds
                            speedCheckedAt = it.second.speedTimes
                            status = "Список обновлён: ${it.first.first.size} серверов"
                        }.onFailure { status = "Не удалось обновить список: ${it.message}" }
                    }
                }, "Vento-ping-list-refresh").start()
            }) { Text("Перечитать") }
            Button(
                onClick = {
                    if (!directTesting && profiles.isNotEmpty()) {
                        val generation = directScanGeneration.incrementAndGet()
                        val snapshot = profiles.toList()
                        directTesting = true
                        status = "Подключаюсь к физической сети для проверки…"
                        scanningKeys = snapshot.mapTo(mutableSetOf()) { it.identity }
                        activeScanKeys = emptySet()
                        scanCompleted = 0
                        scanTotal = snapshot.size
                        Thread({
                            // Wait asynchronously for Android to publish the physical Wi-Fi/mobile network.
                            // The first tap starts the scan and is not discarded when the network is briefly unavailable.
                            var network: android.net.Network? = null
                            val deadline = android.os.SystemClock.elapsedRealtime() + 10_000L
                            while (network == null && android.os.SystemClock.elapsedRealtime() < deadline) {
                                network = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
                                if (network == null) {
                                    try { Thread.sleep(300L) } catch (_: InterruptedException) {
                                        Thread.currentThread().interrupt()
                                        break
                                    }
                                }
                            }
                            val physicalNetwork = network
                            if (physicalNetwork == null) {
                                Handler(Looper.getMainLooper()).post {
                                    directTesting = false
                                    scanningKeys = emptySet()
                                    activeScanKeys = emptySet()
                                    status = "Не удалось получить физическую Wi-Fi/мобильную сеть за 10 секунд. Проверьте интернет и нажмите один раз ещё раз."
                                }
                                return@Thread
                            }
                            Handler(Looper.getMainLooper()).post {
                                status = "Проверяю ${snapshot.size} серверов через физическую сеть…"
                            }
                            val completed = AtomicInteger(0)
                            val pendingResults = ConcurrentHashMap<String, String>()
                            val pendingTimes = ConcurrentHashMap<String, Long>()
                            val activeKeys = ConcurrentHashMap.newKeySet<String>()
                            val allKeys = snapshot.mapTo(hashSetOf()) { it.identity }
                            val handler = Handler(Looper.getMainLooper())
                            val updatePosted = java.util.concurrent.atomic.AtomicBoolean(false)
                            val persistLock = Any()
                            val persistBuffer = linkedMapOf<String, Pair<String, Long>>()
                            var lastPersisted = android.os.SystemClock.elapsedRealtime()
                            fun publishBatch() {
                                if (!updatePosted.compareAndSet(false, true)) return
                                handler.postDelayed({
                                    updatePosted.set(false)
                                    if (directScanGeneration.get() != generation) return@postDelayed
                                    val results = pendingResults.toMap()
                                    directResults = directResults + results
                                    checkedAt = checkedAt + pendingTimes.toMap()
                                    scanningKeys = allKeys - results.keys
                                    activeScanKeys = activeKeys.toSet() - results.keys
                                    val done = completed.get()
                                    scanCompleted = done
                                    status = "Пинг: $done из ${snapshot.size}"
                                    if (done == snapshot.size) {
                                        // Completion count is recorded after the result, so the final
                                        // snapshot always has the entire batch.
                                        directResults = directResults + pendingResults.toMap()
                                        checkedAt = checkedAt + pendingTimes.toMap()
                                        directTesting = false
                                        scanningKeys = emptySet()
                                        activeScanKeys = emptySet()
                                        status = "Быстрый TCP-пинг завершён: $done из ${snapshot.size}. Это предварительный замер порта; рабочие серверы подтверждаются HTTPS-этапом."
                                    }
                                }, 100L)
                            }
                            val dnsExecutor = Executors.newFixedThreadPool(16) { task ->
                                Thread(task, "Vento-ping-dns").apply { isDaemon = true }
                            }
                            val executor = Executors.newFixedThreadPool(16) { task ->
                                Thread(task, "Vento-ping-tcp").apply { isDaemon = true }
                            }
                            snapshot.forEach { profile ->
                                executor.execute {
                                    val key = profile.identity
                                    activeKeys.add(key)
                                    publishBatch()
                                    // Hysteria, Hysteria2, TUIC and WireGuard use UDP. A TCP
                                    // handshake cannot measure them and must not be reported as a dead server.
                                    val tcpNotApplicable = profile.protocol.lowercase() in setOf(
                                        "hysteria", "hysteria2", "hysteria+", "tuic", "wireguard", "amneziawg"
                                    )
                                    val attempt = if (tcpNotApplicable) {
                                        Result.success("UDP · TCP не применяется")
                                    } else runCatching {
                                        // Bounded per-server budget; the scan uses a modest pool to avoid exhausting Android sockets.
                                        val probeDeadline = android.os.SystemClock.elapsedRealtime() + 2_600L
                                        val dnsFuture = dnsExecutor.submit<java.net.InetAddress?> {
                                            physicalNetwork.getAllByName(profile.server).firstOrNull()
                                        }
                                        val address = try {
                                            dnsFuture.get(1_200, TimeUnit.MILLISECONDS)
                                        } catch (timeout: Exception) {
                                            dnsFuture.cancel(true)
                                            throw IllegalStateException("DNS timeout", timeout)
                                        } ?: error("DNS не вернул адрес")
                                        val remaining = (probeDeadline - android.os.SystemClock.elapsedRealtime())
                                            .coerceAtLeast(1L).coerceAtMost(1_400L).toInt()
                                        val started = System.nanoTime()
                                        physicalNetwork.socketFactory.createSocket().use { socket ->
                                            socket.connect(InetSocketAddress(address, profile.port), remaining)
                                        }
                                        val latency = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1)
                                        "${latency} мс · TCP"
                                    }
                                    val value = attempt.fold(
                                        onSuccess = { it },
                                        onFailure = { if (it.message?.contains("DNS timeout") == true) "Нет ответа · DNS" else "Нет ответа · TCP" }
                                    )
                                    activeKeys.remove(key)
                                    val checkedTime = System.currentTimeMillis()
                                    val done = synchronized(persistLock) {
                                        pendingResults[key] = value
                                        pendingTimes[key] = checkedTime
                                        persistBuffer[key] = value to checkedTime
                                        val count = completed.incrementAndGet()
                                        if (persistBuffer.size >= 8 || count == snapshot.size ||
                                            android.os.SystemClock.elapsedRealtime() - lastPersisted >= 150L) {
                                            val editor = pingPrefs.edit()
                                            persistBuffer.forEach { (identity, measurement) ->
                                                editor.putString(identity, measurement.first)
                                                    .putLong("${identity}:checked_at", measurement.second)
                                            }
                                            editor.apply()
                                            persistBuffer.clear()
                                            lastPersisted = android.os.SystemClock.elapsedRealtime()
                                        }
                                        count
                                    }
                                    publishBatch()
                                    if (done == snapshot.size) {
                                        executor.shutdown()
                                        dnsExecutor.shutdownNow()
                                    }
                                }
                            }
                        }, "Vento-ping-scan-start").start()
                    }
                },
                enabled = !directTesting && profiles.isNotEmpty()
            ) { Text(if (directTesting) "Проверка…" else "Запустить TCP") }
                }
            }
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF17243D))
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Полный прокси-пинг sing-box", fontWeight = FontWeight.SemiBold)
                Text(
                    "Проверяет каждый сервер реальным HTTPS-запросом через его собственный outbound sing-box. Запускать при отключённом VPN: проверочная сессия использует общий command.sock ядра. Результаты сохраняются после перезапуска.",
                    color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall
                )
                if (outboundProgress.isNotBlank()) Text(outboundProgress, color = Color(0xFF9A8CFF), style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            if (!outboundTesting && profiles.isNotEmpty()) {
                                val vpnPrefs = context.getSharedPreferences("vento_vpn_status", android.content.Context.MODE_PRIVATE)
                                val vpnState = vpnPrefs.getString("state", "disconnected")
                                val vpnDesired = vpnPrefs.getBoolean("desired_connection", false)
                                if (vpnDesired || vpnState == "connecting" || vpnState == "connected" || vpnState == "stopping") {
                                    outboundProgress = "Отключите VPN перед полным прокси-пингом. Активный туннель не будет остановлен."
                                } else {
                                val snapshot = profiles.toList()
                                val cancel = java.util.concurrent.atomic.AtomicBoolean(false)
                                outboundCancel = cancel
                                outboundActiveRunId.set(-1L)
                                outboundTesting = true
                                outboundProgress = "Подготовка: ${snapshot.size} серверов"
                                Thread({
                                    var passed = 0
                                    var failed = 0
                                    snapshot.forEachIndexed { index, profile ->
                                        if (cancel.get()) return@forEachIndexed
                                        Handler(Looper.getMainLooper()).post {
                                            outboundProgress = "Прокси-пинг ${index + 1}/${snapshot.size}: ${profile.name}"
                                        }
                                        var runId: Long? = null
                                        val result = try {
                                            runId = VentoProbeSession.start(context, profile)
                                            outboundActiveRunId.set(runId!!)
                                            if (cancel.get()) {
                                                VentoProbeSession.cancel(runId!!)
                                                VentoProbeSession.Result(0L, "cancelled")
                                            } else {
                                                VentoProbeSession.test(runId = runId!!, url = "https://www.gstatic.com/generate_204", timeoutMillis = 3_000)
                                            }
                                        } catch (error: Throwable) {
                                            VentoProbeSession.Result(0L, error.message ?: error.javaClass.simpleName)
                                        } finally {
                                            runId?.let {
                                                outboundActiveRunId.compareAndSet(it, -1L)
                                                VentoProbeSession.stop(it)
                                            }
                                        }
                                        if (cancel.get()) return@forEachIndexed
                                        val success = result.error.isBlank() && result.delayMillis > 0L
                                        val label = if (success) "${result.delayMillis} мс · URLTest OK" else "Нет ответа · ${result.error.take(100)}"
                                        val checked = System.currentTimeMillis()
                                        pingPrefs.edit().putString("${profile.identity}:outbound_probe_result", label)
                                            .putLong("${profile.identity}:outbound_probe_checked_at", checked).apply()
                                        if (success) passed++ else failed++
                                        Handler(Looper.getMainLooper()).post {
                                            outboundHistory = outboundHistory + (profile.identity to label)
                                            outboundCheckedAt = outboundCheckedAt + (profile.identity to checked)
                                        }
                                    }
                                    Handler(Looper.getMainLooper()).post {
                                        outboundTesting = false
                                        outboundCancel = null
                                        outboundProgress = if (cancel.get()) "Остановлено · успешно $passed · ошибок $failed"
                                            else "Готово · успешно $passed · ошибок $failed из ${snapshot.size}"
                                    }
                                }, "Vento-full-outbound-ping").apply { isDaemon = true }.start()
                                }
                            }
                        },
                        enabled = !outboundTesting && !directTesting && !batchTesting && !tunnelTesting && profiles.isNotEmpty()
                    ) { Text(if (outboundTesting) "Проверка…" else "Проверить все серверы") }
                    if (outboundTesting) OutlinedButton(onClick = {
                        outboundCancel?.set(true)
                        val activeRun = outboundActiveRunId.getAndSet(-1L)
                        if (activeRun >= 0L) VentoProbeSession.cancel(activeRun)
                    }) { Text("Отмена") }
                }
                Text("HTTPS-проверка кандидатов", fontWeight = FontWeight.SemiBold)
                Text("До 5 кандидатов: TCP-серверы и UDP-протоколы (Hysteria, Hysteria2, TUIC, WireGuard). Проверяется реальный HTTPS через отдельный тестовый туннель; текущий VPN должен быть отключён.", color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
                if (batchProgress.isNotBlank()) Text(batchProgress, color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        if (!batchTesting && !outboundTesting) {
                            val freshnessLimit = System.currentTimeMillis() - 900_000L
                            val rankedCandidates = profiles.mapNotNull { profile ->
                                val id = profile.identity
                                val protocol = profile.protocol.lowercase()
                                val tcpNotApplicable = protocol in setOf(
                                    "hysteria", "hysteria2", "hysteria+", "tuic", "wireguard", "amneziawg"
                                )
                                val checked = checkedAt[id] ?: 0L
                                val result = directResults[id].orEmpty()
                                val latency = result.substringBefore(" ").toLongOrNull()
                                val tcpOk = checked >= freshnessLimit && latency != null &&
                                    (result.endsWith("1/2 TCP") || result.endsWith("TCP"))
                                val proxyChecked = outboundCheckedAt[id] ?: 0L
                                val proxyOk = proxyChecked >= freshnessLimit &&
                                    outboundHistory[id].orEmpty().contains("URLTest OK")
                                // UDP protocols cannot pass a TCP-port prefilter. Include them
                                // in the real HTTPS-over-tunnel check instead of discarding them.
                                if (tcpOk || (tcpNotApplicable && !(
                                        proxyChecked >= freshnessLimit &&
                                            !outboundHistory[id].orEmpty().contains("URLTest OK")
                                    ))) {
                                    profile to when {
                                        proxyOk -> 0L
                                        tcpOk -> latency!!
                                        else -> Long.MAX_VALUE
                                    }
                                } else null
                            }.sortedWith(compareBy<Pair<com.vento.vpn.core.profile.VpnProfile, Long>> { it.second }
                                .thenBy { it.first.name.lowercase() })
                            val udpProtocols = setOf("hysteria", "hysteria2", "hysteria+", "tuic", "wireguard", "amneziawg")
                            val tcpCandidates = rankedCandidates.filterNot { it.first.protocol.lowercase() in udpProtocols }
                            val udpCandidates = rankedCandidates.filter { it.first.protocol.lowercase() in udpProtocols }
                            // Reserve one slot by protocol, not by score: a successful UDP URLTest
                            // must not consume all TCP slots and starve TCP-only profiles.
                            val reservedCandidates = tcpCandidates.take(4) + udpCandidates.take(1)
                            val reservedIds = reservedCandidates.mapTo(mutableSetOf()) { it.first.identity }
                            val selectedCandidates = (reservedCandidates +
                                rankedCandidates.filterNot { it.first.identity in reservedIds }).take(5)
                            val candidates = selectedCandidates.map { it.first }
                            if (candidates.isEmpty()) batchProgress = "Нет кандидатов: выполните быстрый скан или прокси-проверку."
                            else {
                                batchTesting = true
                                batchProgress = "Подготовка кандидатов: " + candidates.size
                                batchCancel = SequentialHttpsProbe.start(context, candidates,
                                    onProgress = { message -> Handler(Looper.getMainLooper()).post { batchProgress = message } },
                                    onFinished = { outcomes, cancelled -> Handler(Looper.getMainLooper()).post {
                                        // Persist the same HTTPS evidence that AUTO reads after app restart.
                                        outcomes.forEach { outcome ->
                                            pingPrefs.edit()
                                                .putString("${outcome.identity}:https_result", outcome.label)
                                                .putLong("${outcome.identity}:https_checked_at", outcome.checkedAt)
                                                .apply()
                                        }
                                        httpsHistory = httpsHistory + outcomes.associate { it.identity to it.label }
                                        httpsCheckedAt = httpsCheckedAt + outcomes.associate { it.identity to it.checkedAt }
                                        selectedKey = runCatching { store.selected()?.identity }.getOrNull()
                                        batchTesting = false
                                        batchCancel = null
                                        batchProgress = (if (cancelled) "Отменено. " else "Готово. ") + outcomes.count { it.label.startsWith("HTTPS OK") } + " успешных из " + outcomes.size
                                    } })
                            }
                        }
                    }, enabled = !batchTesting && !outboundTesting && !directTesting && !tunnelTesting && profiles.isNotEmpty()) {
                        Text(if (batchTesting) "Проверка…" else "Проверить до 5 серверов")
                    }
                    if (batchTesting) OutlinedButton(onClick = { batchCancel?.set(true) }) { Text("Отмена") }
                }
                Text("Быстрый выбор", fontWeight = FontWeight.SemiBold)
                Text(
                    fastestProfile?.let { "Проверенный сервер: ${it.name} · TCP ${directResults[it.identity]} · ${httpsHistory[it.identity]}" }
                        ?: "Для TCP нужны успешные TCP и HTTPS; для UDP (Hysteria/TUIC/WireGuard) — успешный Proxy URLTest через этот профиль. Результаты действуют 15 минут.",
                    color = Color(0xFF9EABC2),
                    style = MaterialTheme.typography.bodySmall
                )
                Button(
                    onClick = {
                        val candidate = fastestProfile
                        if (candidate != null && !selectingFastest) {
                            selectingFastest = true
                            status = "Сохраняю сервер с подтверждённым TCP и HTTPS…"
                            Thread({
                                val saved = runCatching { store.select(candidate) }
                                Handler(Looper.getMainLooper()).post {
                                    selectingFastest = false
                                    saved.onSuccess {
                                        selectedKey = candidate.identity
                                        status = "Выбран сервер с подтверждённой проверкой ${candidate.protocol}: ${candidate.name}."
                                        onSelectServer(candidate)
                                    }.onFailure {
                                        status = "Не удалось выбрать сервер: ${it.message}"
                                    }
                                }
                            }, "Vento-ping-fastest-select").start()
                        }
                    },
                    enabled = fastestProfile != null && !directTesting && !selectingFastest
                ) { Text(if (selectingFastest) "Сохраняю…" else "Выбрать проверенный сервер") }
            }
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF17243D))
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Проверка через активный VPN · $proxyMethod", fontWeight = FontWeight.SemiBold)
                Text("Режим берётся из Настройки → Параметры Ping. GET проверяет тело ответа, HEAD — доступность по заголовкам. Это проверка выбранного активного туннеля, а не всех серверов.", color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
                Button(
                    onClick = {
                        val selected = profiles.firstOrNull { it.identity == selectedKey }
                        if (selected == null) {
                            tunnelResult = "Сначала выберите сервер и подключите VPN."
                        } else if (!tunnelTesting) {
                            val vpnPrefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, android.content.Context.MODE_PRIVATE)
                            val vpnState = vpnPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                            val activeProfileId = vpnPrefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null)
                            if (vpnState != VentoVpnService.STATUS_CONNECTED) {
                                tunnelResult = "Сначала подключите VPN. Без активного туннеля GET/HEAD не запускается."
                            } else if (activeProfileId != selected.identity) {
                                tunnelResult = "Подключён другой сервер. Выберите активный сервер в списке или переподключитесь."
                            } else {
                            tunnelTesting = true
                            tunnelResult = "Проверяю HTTPS через активный туннель…"
                            Thread({
                                val method = proxyMethod
                                val result = runCatching { testActiveVpn(method) }
                                val checkedTime = System.currentTimeMillis()
                                val label = result.fold(
                                    onSuccess = { "HTTPS OK · $it" },
                                    onFailure = { "HTTPS FAIL · ${it.javaClass.simpleName}: ${it.message ?: "нет ответа"}" }
                                )
                                pingPrefs.edit()
                                    .putString("${selected.identity}:https_result", label)
                                    .putLong("${selected.identity}:https_checked_at", checkedTime)
                                    .apply()
                                Handler(Looper.getMainLooper()).post {
                                    tunnelTesting = false
                                    tunnelResult = label
                                    httpsHistory = httpsHistory + (selected.identity to label)
                                    httpsCheckedAt = httpsCheckedAt + (selected.identity to checkedTime)
                                }
                            }, "Vento-https-probe").start()
                            }
                        }
                    },
                    enabled = selectedPingMode in setOf("proxy_get", "proxy_head") && !tunnelTesting && profiles.isNotEmpty()
                ) { Text(if (tunnelTesting) "Проверка…" else "Запустить $proxyMethod") }
                Text(tunnelResult, color = if (tunnelResult.startsWith("HTTPS OK")) Color(0xFF62E0CF) else if (tunnelResult.startsWith("HTTPS FAIL")) Color(0xFFFF8A80) else Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
                profiles.firstOrNull { it.identity == selectedKey }?.let { activeProfile ->
                    val savedAt = httpsCheckedAt[activeProfile.identity] ?: 0L
                    val savedResult = httpsHistory[activeProfile.identity]
                    if (savedResult != null) {
                        Text(
                            "Последний результат для выбранного профиля: $savedResult" +
                                if (savedAt > 0L) " · ${java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT).format(java.util.Date(savedAt))}" else "",
                            color = if (savedResult.startsWith("HTTPS OK")) Color(0xFF62E0CF) else Color(0xFFFF8A80),
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                }
            }
        }
        Text(status, color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
        if (profiles.isEmpty()) {
            Text("Нет профилей. Сначала импортируйте подписку во вкладке «Профили».", color = Color(0xFF9EABC2))
        } else {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it.take(100) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Поиск сервера, адреса или протокола") },
                placeholder = { Text("Например, VLESS или example.com") }
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = androidx.compose.ui.Alignment.CenterVertically
            ) {
                Text("Найдено: ${filteredProfiles.size} из ${profiles.size}", color = Color(0xFF9EABC2), modifier = Modifier.weight(1f))
                OutlinedButton(onClick = { sortByLatency = !sortByLatency }) {
                    Text(if (sortByLatency) "По задержке" else "По списку")
                }
            }
            LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 540.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(filteredProfiles, key = { it.identity }) { profile ->
                    val key = profile.identity
                    Card(
                        onClick = {
                            selectedKey = key
                            status = "Сохраняю выбранный сервер…"
                            Thread({
                                val saved = runCatching { store.select(profile) }
                                Handler(Looper.getMainLooper()).post {
                                    status = saved.fold(
                                        onSuccess = { "Выбран сервер: ${profile.name}" },
                                        onFailure = { "Не удалось сохранить выбор: ${it.message}" }
                                    )
                                    if (saved.isSuccess) onSelectServer(profile)
                                }
                            }, "Vento-ping-select").start()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = if (selectedKey == key) Color(0xFF243451) else Color(0xFF17243D))
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(14.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                Text(profile.name, fontWeight = FontWeight.SemiBold)
                                if (key in scanningKeys) {
                                    Text(if (key in activeScanKeys) "Проверка TCP…" else "В очереди…", color = Color(0xFF9A8CFF), style = MaterialTheme.typography.labelSmall)
                                }
                                Text("${profile.server}:${profile.port}", color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
                                if (selectedKey == key) Text("Выбран для подключения", color = Color(0xFF62E0CF), style = MaterialTheme.typography.labelSmall)
                            }
                            Column(horizontalAlignment = androidx.compose.ui.Alignment.End, verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                if (key in scanningKeys) {
                                    PingLiveBars()
                                }
                                val measuredAt = checkedAt[key] ?: 0L
                                val isFresh = measuredAt > 0L && System.currentTimeMillis() - measuredAt <= 15L * 60L * 1000L
                                Text(
                                    if (directResults[key]?.startsWith("UDP") == true)
                                        "TCP: не применяется · UDP-протокол"
                                    else "TCP: " + (directResults[key] ?: "нет замера"),
                                    color = if (directResults[key]?.contains("мс") == true) Color(0xFF62E0CF) else Color(0xFF9EABC2),
                                    style = MaterialTheme.typography.bodySmall
                                )
                                if (measuredAt > 0L) {
                                    Text(
                                        (if (isFresh) "Свежий · " else "Устарел · ") +
                                            java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(measuredAt)),
                                        color = if (isFresh) Color(0xFF62E0CF) else Color(0xFF9EABC2),
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                } else {
                                    Text("Нет истории", color = Color(0xFF9EABC2), style = MaterialTheme.typography.labelSmall)
                                }
                                speedHistory[key]?.let { speed ->
                                    val speedAt = speedCheckedAt[key] ?: 0L
                                    Text(
                                        speed + if (speedAt > 0L) " · " + java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(speedAt)) else "",
                                        color = if (speed.startsWith("SPEED OK")) Color(0xFF62E0CF) else Color(0xFF9EABC2),
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                                outboundHistory[key]?.let { result ->
                                    val at = outboundCheckedAt[key] ?: 0L
                                    Text("Proxy: " + result + if (at > 0L) " · " + java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(at)) else "",
                                        color = if (result.contains("URLTest OK")) Color(0xFF62E0CF) else Color(0xFFFF8A80),
                                        style = MaterialTheme.typography.labelSmall)
                                }
                                httpsHistory[key]?.let { https ->
                                    Text(
                                        https,
                                        color = if (https.startsWith("HTTPS OK")) Color(0xFF62E0CF) else Color(0xFFFF8A80),
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun testActiveVpn(method: String = "GET"): String {
    require(method == "GET" || method == "HEAD") { "Поддерживаются только GET и HEAD" }
    val started = System.nanoTime()
    val connection = (java.net.URL("https://www.cloudflare.com/cdn-cgi/trace").openConnection() as java.net.HttpURLConnection)
    return try {
        connection.connectTimeout = 5_000
        connection.readTimeout = 8_000
        connection.requestMethod = method
        connection.instanceFollowRedirects = false
        connection.useCaches = false
        connection.setRequestProperty("Cache-Control", "no-cache")
        connection.setRequestProperty("User-Agent", "VentoVPN")
        val code = connection.responseCode
        check(code in 200..399) { "$method через VPN вернул HTTP $code" }
        if (method == "GET") {
            runCatching {
                connection.inputStream.use { input ->
                    val buffer = ByteArray(2_048)
                    var remaining = buffer.size
                    while (remaining > 0) {
                        val count = input.read(buffer, 0, remaining)
                        if (count <= 0) break
                        remaining -= count
                    }
                }
            }
        }
        val elapsed = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1)
        "$method через активный VPN: HTTP $code · $elapsed мс"
    } finally {
        connection.disconnect()
    }
}

private fun readExact(input: java.io.InputStream, size: Int): ByteArray {
    val result = ByteArray(size)
    var offset = 0
    while (offset < size) {
        val count = input.read(result, offset, size - offset)
        if (count < 0) throw EOFException("Прокси закрыл соединение")
        offset += count
    }
    return result
}

private fun readAsciiLine(input: java.io.InputStream): String {
    val output = ByteArrayOutputStream()
    while (output.size() < 8192) {
        val value = input.read()
        if (value < 0) break
        if (value == 10) break
        if (value != 13) output.write(value)
    }
    return output.toString(Charsets.US_ASCII.name())
}


@Composable
private fun PingLiveBars() {
    // Fixed-height progress icon. A scan already updates the real result and count.
    Row(
        modifier = Modifier.size(width = 30.dp, height = 22.dp),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
        verticalAlignment = androidx.compose.ui.Alignment.Bottom
    ) {
        listOf(7, 13, 19).forEach { height ->
            androidx.compose.foundation.layout.Box(
                modifier = Modifier.size(width = 5.dp, height = height.dp)
                    .background(Color(0xFF9A8CFF), CircleShape)
            )
        }
    }
}
