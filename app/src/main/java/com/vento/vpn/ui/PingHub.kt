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
import com.vento.vpn.platform.DirectScanGate
import com.vento.vpn.platform.diagnosticDirectScanGate
import com.vento.vpn.platform.DirectPingBatch
import com.vento.vpn.platform.DirectPingTarget
import com.vento.vpn.platform.directPingEndpoints
import com.vento.vpn.platform.isUdpAutoProtocol
import com.vento.vpn.platform.SequentialHttpsProbe
import com.vento.vpn.platform.VentoProbeSession
import com.vento.vpn.platform.VentoVpnService
import com.vento.vpn.platform.withPinnedVpnResponse
import com.vento.vpn.platform.activeVpnPingUrl
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import java.util.concurrent.Executors
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

@Composable
internal fun PingHub(
    modifier: Modifier = Modifier,
    selectionRevision: Int,
    library: LibrarySession,
    autoConnectRunning: Boolean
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
    var reload by remember { mutableStateOf(0) }
    var reading by remember { mutableStateOf(true) }
    var status by remember { mutableStateOf("Загружаю список серверов…") }
    LaunchedEffect(reload) {
        reading = true
        val latest = withContext(Dispatchers.IO) {
            runCatching {
                val nodes = store.profiles().filterNot { com.vento.vpn.core.profile.isSectionHeaderTitle(it.name) }
                val all = pingPrefs.all
                val ids = nodes.map { it.identity }
                fun labels(suffix: String) = ids.mapNotNull { id ->
                    (all[id + suffix] as? String)?.let { id to it }
                }.toMap()
                fun times(suffix: String) = ids.mapNotNull { id ->
                    (all[id + suffix] as? Long)?.takeIf { it > 0L }?.let { id to it }
                }.toMap()
                SavedPingState(nodes, store.selected()?.identity, labels(""), times(":checked_at"),
                    labels(":https_result"), times(":https_checked_at"),
                    labels(":outbound_probe_result"), times(":outbound_probe_checked_at"),
                    labels(":speed_result"), times(":speed_checked_at"))
            }
        }
        latest.onSuccess {
            profiles = it.nodes
            selectedKey = it.selected
            directResults = it.direct
            checkedAt = it.directTimes
            httpsHistory = it.https
            httpsCheckedAt = it.httpsTimes
            outboundHistory = it.outbound
            outboundCheckedAt = it.outboundTimes
            speedHistory = it.speeds
            speedCheckedAt = it.speedTimes
            status = "Загружено серверов: ${profiles.size}"
        }.onFailure { status = "Не удалось загрузить список серверов" }
        reading = false
    }
    LaunchedEffect(selectionRevision, library.selected) {
        library.selected?.let { selectedKey = it }
    }
    fun selectServer(profile: com.vento.vpn.core.profile.VpnProfile) {
        val sources = library.catalog?.sources.orEmpty()
        val previous = context.getSharedPreferences("vento_subscriptions", android.content.Context.MODE_PRIVATE)
            .getString("home_last_selected_subscription", null)
        val source = sources[previous]?.takeIf { profile.identity in it.autoScope.identities }
            ?: sources.values.firstOrNull { profile.identity in it.autoScope.identities }
        val display = source?.profiles?.firstOrNull { it.identity == profile.identity } ?: profile
        library.select(source?.url, display)
    }
    var directTesting by remember { mutableStateOf(false) }
    var directLease by remember { mutableStateOf<DirectScanGate.Lease?>(null) }
    var directStopping by remember { mutableStateOf(false) }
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
                .takeIf { it in setOf("proxy_get", "proxy_head", "tcp", "icmp") } ?: "tcp"
        )
    }
    val proxyMethod = if (selectedPingMode == "proxy_head") "HEAD" else "GET"
    val listBusy = library.manual || library.checking.isNotEmpty()
    var waitingForList by remember { mutableStateOf(false) }
    LaunchedEffect(listBusy) {
        if (listBusy) waitingForList = true else if (waitingForList) {
            waitingForList = false
            reload++
        }
    }
    val idle = !reading && !autoConnectRunning && !listBusy &&
        library.pending == null && !directTesting && !outboundTesting && !batchTesting && !tunnelTesting
    fun stopScan() {
        directLease?.stop()
        directStopping = true
        status = "Останавливаю TCP-проверку…"
    }
    androidx.compose.runtime.DisposableEffect(Unit) {
        onDispose {
            directLease?.retire()
            directLease = null
            batchCancel?.set(true)
            outboundCancel?.set(true)
            val run = outboundActiveRunId.getAndSet(-1L)
            if (run >= 0L) VentoProbeSession.cancel(run)
        }
    }

    Column(
        modifier = modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Пинг", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text("Задержка серверов и проверка реального трафика через VPN", color = Color(0xFF9EABC2))
        if (listBusy) {
            Text(library.message.ifBlank { "Завершается проверка списка серверов…" })
            if (library.manual) OutlinedButton(onClick = { library.cancelPing() }) { Text("Остановить пинг списка") }
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF17243D))
        ) {
            Row(Modifier.fillMaxWidth().padding(14.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text("Сохранённые серверы", fontWeight = FontWeight.SemiBold)
                    Text("Серверов: ${profiles.size} · Замеров: ${directResults.size}", color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
                }
                Text(when {
                    reading -> "ЗАГРУЗКА"
                    autoConnectRunning -> "AUTO"
                    library.pending != null -> "ВЫБОР"
                    !idle -> "ПРОВЕРКА"
                    else -> "ГОТОВО"
                }, color = if (!idle) Color(0xFF9A8CFF) else Color(0xFF62E0CF), fontWeight = FontWeight.Bold)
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
                    "icmp" -> "ICMP"
                    else -> "TCP"
                }, fontWeight = FontWeight.SemiBold)
                if (selectedPingMode != "tcp") Button(enabled = idle && filteredProfiles.isNotEmpty(), onClick = {
                    library.ping(filteredProfiles.mapTo(linkedSetOf()) { it.identity }, null)
                }) { Text("Проверить список · " + if (selectedPingMode == "icmp") "ICMP" else proxyMethod) }
                Text(when (selectedPingMode) {
                    "proxy_get", "proxy_head" -> "Отключите VPN. Proxy GET/HEAD проверяет до четырёх совместимых серверов одновременно; сложные конфигурации — отдельно. Результаты появятся рядом с серверами на главной."
                    else -> "Быстрый предварительный этап: TCP напрямую через физическую Wi-Fi/мобильную сеть (мимо VPN). Он показывает доступность порта, но не подтверждает рабочий VPN."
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
            Button(enabled = idle, onClick = {
                reload++
            }) { Text("Перечитать") }
            Button(
                onClick = {
                    if (directTesting) stopScan() else if (idle && profiles.isNotEmpty()) {
                        val lease = diagnosticDirectScanGate.begin()
                        if (lease == null) {
                            status = "Предыдущая TCP-проверка ещё завершается"
                            return@Button
                        }
                        directLease = lease
                        val snapshot = profiles.distinctBy { it.identity }
                        directTesting = true
                        directStopping = false
                        status = "Подключаюсь к физической сети для проверки…"
                        scanningKeys = snapshot.mapTo(mutableSetOf()) { it.identity }
                        activeScanKeys = emptySet()
                        scanCompleted = 0
                        scanTotal = snapshot.size
                        Thread({
                            val handler = Handler(Looper.getMainLooper())
                            val pendingResults = linkedMapOf<String, String>()
                            val pendingTimes = linkedMapOf<String, Long>()
                            val activeKeys = ConcurrentHashMap.newKeySet<String>()
                            val allKeys = snapshot.mapTo(hashSetOf()) { it.identity }
                            val updatePosted = java.util.concurrent.atomic.AtomicBoolean(false)
                            val persistLock = Any()
                            val persistBuffer = linkedMapOf<String, Pair<String, Long>>()
                            var lastPersisted = android.os.SystemClock.elapsedRealtime()
                            var batch: DirectPingBatch? = null
                            var executor: java.util.concurrent.ExecutorService? = null
                            var failure: String? = null

                            fun flush() {
                                if (persistBuffer.isEmpty()) return
                                val editor = pingPrefs.edit()
                                persistBuffer.forEach { (identity, measurement) ->
                                    editor.putString(identity, measurement.first)
                                        .putLong("${identity}:checked_at", measurement.second)
                                }
                                editor.apply()
                                persistBuffer.clear()
                                lastPersisted = android.os.SystemClock.elapsedRealtime()
                            }
                            fun publishBatch() {
                                if (!updatePosted.compareAndSet(false, true)) return
                                handler.postDelayed({
                                    updatePosted.set(false)
                                    if (!lease.running() || directLease !== lease) return@postDelayed
                                    val (results, times) = synchronized(persistLock) {
                                        pendingResults.toMap() to pendingTimes.toMap()
                                    }
                                    directResults = directResults + results
                                    checkedAt = checkedAt + times
                                    scanningKeys = allKeys - results.keys
                                    activeScanKeys = activeKeys.toSet() - results.keys
                                    scanCompleted = results.size
                                    status = "Пинг: ${results.size} из ${snapshot.size}"
                                    // Keep the lane busy until all workers are joined.
                                }, 100L)
                            }
                            fun record(keys: Collection<String>, value: String) {
                                if (value == "Отменено") return
                                val accepted = lease.accept {
                                    val checkedTime = System.currentTimeMillis()
                                    synchronized(persistLock) {
                                        keys.forEach { key ->
                                            pendingResults[key] = value
                                            pendingTimes[key] = checkedTime
                                            persistBuffer[key] = value to checkedTime
                                        }
                                        if (persistBuffer.size >= 8 || pendingResults.size == snapshot.size ||
                                            android.os.SystemClock.elapsedRealtime() - lastPersisted >= 150L) flush()
                                    }
                                }
                                if (accepted) publishBatch()
                            }
                            try {
                                // Wait for the physical network without blocking Compose.
                                var network: android.net.Network? = null
                                val deadline = android.os.SystemClock.elapsedRealtime() + 10_000L
                                while (network == null && lease.running() && android.os.SystemClock.elapsedRealtime() < deadline) {
                                    network = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
                                    if (network == null) Thread.sleep(300L)
                                }
                                val physicalNetwork = network
                                if (physicalNetwork == null) {
                                    failure = "Не удалось получить физическую Wi-Fi/мобильную сеть за 10 секунд."
                                } else if (lease.running()) {
                                    handler.post {
                                        if (lease.running() && directLease === lease) status = "TCP напрямую (мимо VPN): ${snapshot.size} серверов…"
                                    }
                                    val tcpProfiles = snapshot.filterNot { isUdpAutoProtocol(it.protocol) }
                                    val endpoints = directPingEndpoints(tcpProfiles.map {
                                        DirectPingTarget(it.identity, it.server, it.port)
                                    })
                                    val currentBatch = DirectPingBatch(pingPrefs.getInt("list_timeout_ms", 700).coerceIn(500, 3000),
                                        { physicalNetwork.getAllByName(it).toList() },
                                        { physicalNetwork.socketFactory.createSocket() },
                                        isCancelled = { !lease.running() })
                                    batch = currentBatch
                                    val workers = Executors.newFixedThreadPool(minOf(16, endpoints.size.coerceAtLeast(1))) { task ->
                                        Thread(task, "Vento-ping-tcp").apply { isDaemon = true }
                                    }
                                    executor = workers
                                    val udp = snapshot.filter { isUdpAutoProtocol(it.protocol) }.map { it.identity }
                                    if (udp.isNotEmpty()) record(udp, "UDP · TCP не применяется")
                                    endpoints.forEach { endpoint ->
                                        if (!lease.running()) return@forEach
                                        workers.execute {
                                            if (!lease.running()) return@execute
                                            activeKeys.addAll(endpoint.identities)
                                            publishBatch()
                                            try {
                                                val value = currentBatch.measure(endpoint)
                                                record(endpoint.identities, value)
                                            } finally {
                                                activeKeys.removeAll(endpoint.identities.toSet())
                                            }
                                        }
                                    }
                                    workers.shutdown()
                                    while (lease.running() && !workers.awaitTermination(150, TimeUnit.MILLISECONDS)) { }
                                }
                            } catch (_: InterruptedException) {
                                failure = "TCP-проверка прервана"
                            } catch (_: Exception) {
                                failure = "Не удалось завершить TCP-проверку"
                            } finally {
                                batch?.close()
                                executor?.shutdownNow()
                                // After close the bounded endpoint workers can return;
                                // a DNS resolver escaping interruption remains in DirectPingBatch's
                                // existing bounded process pool, not in this scan's workers.
                                var interrupted = false
                                executor?.let { workers ->
                                    while (!workers.isTerminated) {
                                        try { workers.awaitTermination(100, TimeUnit.MILLISECONDS) }
                                        catch (_: InterruptedException) { interrupted = true }
                                    }
                                }
                                if (interrupted) Thread.currentThread().interrupt()
                                try { lease.flushCommitted { synchronized(persistLock) { flush() } } }
                                catch (_: Exception) { failure = "Не удалось сохранить TCP-проверку" }
                                val (results, times) = synchronized(persistLock) {
                                    pendingResults.toMap() to pendingTimes.toMap()
                                }
                                handler.post {
                                    val reason = lease.finish()
                                    if (directLease !== lease) return@post
                                    directLease = null
                                    directTesting = false
                                    directStopping = false
                                    scanningKeys = emptySet()
                                    activeScanKeys = emptySet()
                                    if (reason == null || reason == DirectScanGate.End.RETIRED) return@post
                                    directResults = directResults + results
                                    checkedAt = checkedAt + times
                                    scanCompleted = results.size
                                    status = when {
                                        reason == DirectScanGate.End.STOPPED -> "TCP-проверка остановлена: ${results.size} из ${snapshot.size}"
                                        failure != null -> failure!!
                                        else -> "Быстрый TCP-пинг завершён: ${results.size} из ${snapshot.size}. Рабочие серверы подтверждаются HTTPS-этапом."
                                    }
                                }
                            }
                        }, "Vento-ping-scan-start").start()
                    }
                },
                enabled = (directTesting && !directStopping) || (idle && profiles.isNotEmpty())
            ) { Text(if (directStopping) "Остановка…" else if (directTesting) "Стоп" else "Запустить TCP") }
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
                                if (vpnDesired || vpnState in setOf("connecting", "connected", "stopping", VentoVpnService.STATUS_TUN_READY)) {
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
                        enabled = idle && profiles.isNotEmpty()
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
                                        reload++
                                        batchTesting = false
                                        batchCancel = null
                                        batchProgress = (if (cancelled) "Отменено. " else "Готово. ") + outcomes.count { it.label.startsWith("HTTPS OK") } + " успешных из " + outcomes.size
                                    } })
                            }
                        }
                    }, enabled = idle && profiles.isNotEmpty()) {
                        Text(if (batchTesting) "Проверка…" else "Проверить до 5 серверов")
                    }
                    if (batchTesting) OutlinedButton(onClick = { batchCancel?.set(true) }) { Text("Отмена") }
                }
                Text("Быстрый выбор", fontWeight = FontWeight.SemiBold)
                Text(
                    fastestProfile?.let { best ->
                        val evidence = outboundHistory[best.identity]?.takeIf { it.contains("URLTest OK") }
                            ?: listOfNotNull(directResults[best.identity], httpsHistory[best.identity]).joinToString(" · ")
                        "Проверенный сервер: ${best.name} · $evidence"
                    }
                        ?: "Для TCP нужны успешные TCP и HTTPS; для UDP (Hysteria/TUIC/WireGuard) — успешный Proxy URLTest через этот профиль. Результаты действуют 15 минут.",
                    color = Color(0xFF9EABC2),
                    style = MaterialTheme.typography.bodySmall
                )
                Button(
                    onClick = {
                        fastestProfile?.let(::selectServer)
                    },
                    enabled = fastestProfile != null && idle
                ) { Text(if (library.pending != null) "Сохраняю…" else "Выбрать проверенный сервер") }
            }
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF17243D))
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Проверка через активный VPN · $proxyMethod", fontWeight = FontWeight.SemiBold)
                Text("GET загружает ответ, HEAD проверяет заголовки. Для режима TCP эта отдельная кнопка использует GET через активный туннель.", color = Color(0xFF9EABC2), style = MaterialTheme.typography.bodySmall)
                Button(
                    onClick = {
                        val selected = profiles.firstOrNull { it.identity == selectedKey }
                        if (selected == null) {
                            tunnelResult = "Сначала выберите сервер и подключите VPN."
                        } else if (!tunnelTesting) {
                            val vpnPrefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, android.content.Context.MODE_PRIVATE)
                            val vpnState = vpnPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                            val activeProfileId = vpnPrefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null)
                            if (vpnState !in setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_TUN_READY)) {
                                tunnelResult = "Сначала подключите VPN. Без активного туннеля GET/HEAD не запускается."
                            } else if (activeProfileId != selected.identity) {
                                tunnelResult = "Подключён другой сервер. Выберите активный сервер в списке или переподключитесь."
                            } else {
                            tunnelTesting = true
                            tunnelResult = "Проверяю HTTPS через активный туннель…"
                            Thread({
                                val method = proxyMethod
                                val result = runCatching {
                                    val measured = testActiveVpn(context, selected.identity, method)
                                    check(vpnPrefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) == selected.identity &&
                                        vpnPrefs.getString(VentoVpnService.KEY_STATE, null) in setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_TUN_READY)) {
                                        "Активный туннель изменился"
                                    }
                                    measured
                                }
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
                    enabled = idle && profiles.isNotEmpty()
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
                            selectServer(profile)
                        },
                        enabled = idle,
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
                                if (selectedPingMode != "tcp") Text(
                                    if (key in library.checking) "Проверка…" else library.pings[key] ?: "Нет замера",
                                    color = Color(0xFF62E0CF), style = MaterialTheme.typography.bodySmall)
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

private fun testActiveVpn(context: android.content.Context, profileId: String, method: String = "GET"): String {
    require(method == "GET" || method == "HEAD") { "Поддерживаются только GET и HEAD" }
    val lease = VentoVpnService.ownVpnRequestLease(context, profileId)
        ?: error("Сеть собственного VPN недоступна; прямой обход запрещён")
    val started = System.nanoTime()
    return withPinnedVpnResponse(lease,activeVpnPingUrl(method),method,
        headers=mapOf("Cache-Control" to "no-cache","User-Agent" to "VentoVPN")){response->
        val code=response.code
        check(code in 200..399){"$method через VPN вернул HTTP $code"}
        if(method=="GET"){
            checkNotNull(response.body).byteStream().use{input->
                val buffer=ByteArray(2_048)
                var remaining=buffer.size
                while(remaining>0){
                    check(lease.isCurrent()){"Активный VPN изменился"}
                    val count=input.read(buffer,0,remaining)
                    if(count<=0)break
                    remaining-=count
                }
            }
        }
        check(lease.isCurrent()){"Активный VPN изменился"}
        val elapsed=((System.nanoTime()-started)/1_000_000L).coerceAtLeast(1)
        "$method через активный VPN: HTTP $code · $elapsed мс"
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


private class SavedPingState(
    val nodes: List<com.vento.vpn.core.profile.VpnProfile>,
    val selected: String?,
    val direct: Map<String, String>,
    val directTimes: Map<String, Long>,
    val https: Map<String, String>,
    val httpsTimes: Map<String, Long>,
    val outbound: Map<String, String>,
    val outboundTimes: Map<String, Long>,
    val speeds: Map<String, String>,
    val speedTimes: Map<String, Long>
)
