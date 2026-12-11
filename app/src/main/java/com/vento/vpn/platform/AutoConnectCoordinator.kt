package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import java.net.InetSocketAddress
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Performs a bounded physical-network TCP preflight for up to 50 profiles, then validates real VPN routes sequentially.
 * The service's normal full-route connectivity check remains the connection acceptance test.
 */
enum class AutoConnectMode { FAST, FASTEST }

class AutoConnectCoordinator private constructor(
    private val context: Context,
    private val cancelled: AtomicBoolean,
    private val mode: AutoConnectMode,
    private val allowedProfileIdentities: Set<String>,
    private val onProgress: (String) -> Unit,
    private val onFinished: (Boolean, String) -> Unit
) {
    private val store = VpnProfileStore(context)
    private val statusPrefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    private val pingPrefs = context.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE)
    private val diagnostics = DiagnosticsStore(context)
    private val scopedProfiles: List<VpnProfile> by lazy {
        val allowed = allowedProfileIdentities
        store.profiles().filter { it.identity in allowed }
    }
    private fun log(message: String) { diagnostics.add("AUTO: $message") }

    fun run() {
        log("Запуск AUTO mode=$mode")
        Thread({
            val original = runCatching { store.selected() }.getOrNull()
            try {
                if (allowedProfileIdentities.isEmpty()) {
                    finish(false, "Откройте нужную подписку: AUTO работает только с её серверами.")
                    return@Thread
                }
                val all = scopedProfiles
                if (all.isEmpty()) {
                    finish(false, "В выбранной подписке нет сохранённых серверов.")
                    return@Thread
                }
                if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                    !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                    finish(false, "Сначала отключите текущий VPN. AUTO не прерывает активное соединение.")
                    return@Thread
                }
                val physicalNetwork = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
                if (physicalNetwork == null) {
                    finish(false, "Не найдена физическая сеть Wi-Fi/мобильная для проверки серверов.")
                    return@Thread
                }

                val freshnessCutoff = System.currentTimeMillis() - PING_FRESHNESS_MS
                val preRanked = all.withIndex().sortedWith(
                    compareByDescending<IndexedValue<VpnProfile>> {
                        val id = it.value.identity
                        val httpsAt = pingPrefs.getLong("${id}:https_checked_at", 0L)
                        val speedAt = pingPrefs.getLong("${id}:speed_checked_at", 0L)
                        val speed = pingPrefs.getFloat("${id}:speed_mbps", 0f)
                        val httpsOk = pingPrefs.getString("${id}:https_result", "").orEmpty().startsWith("HTTPS OK")
                        if (httpsAt >= freshnessCutoff && speedAt >= freshnessCutoff && httpsOk) speed else -1f
                    }.thenBy {
                        val id = it.value.identity
                        val at = pingPrefs.getLong("${id}:checked_at", 0L)
                        val ms = pingPrefs.getString(id, "").orEmpty().substringBefore(" ").toLongOrNull()
                        if (at >= freshnessCutoff) ms ?: Long.MAX_VALUE else Long.MAX_VALUE
                    }.thenBy { it.index }
                ).map { it.value }

                // AUTO deliberately samples at most 50 profiles. A very large imported
                // subscription may contain many stale/dead endpoints; sweeping all of
                // them makes AUTO slow and does not improve the quality of its decision.
                // Manual full Ping remains available when the user explicitly requests it.
                val scanPool = preRanked.take(AUTO_SCAN_LIMIT)
                val skipped = (all.size - scanPool.size).coerceAtLeast(0)
                var scanned = 0
                var winner: VpnProfile? = null
                var lastFailure = "Нет доступных серверов"
                val totalBatches = (scanPool.size + AUTO_SCAN_LIMIT - 1) / AUTO_SCAN_LIMIT
                log("AUTO sample=${scanPool.size}/${all.size}; ignored=$skipped")
                for ((batchIndex, batch) in scanPool.chunked(AUTO_SCAN_LIMIT).withIndex()) {
                    if (cancelled.get()) break
                    onProgress("Auto: проверка серверов ${scanPool.size} из ${all.size}")
                    log("TCP preflight sample=${scanPool.size}/${all.size}, concurrency=${TCP_SCAN_CONCURRENCY}")
                    val executor = Executors.newFixedThreadPool(TCP_SCAN_CONCURRENCY)
                    val reachable = try {
                        val tasks = batch.mapIndexed { index, profile ->
                            Callable {
                                if (cancelled.get()) return@Callable null
                                val startedAt = SystemClock.elapsedRealtime()
                                val latency = runCatching {
                                    val addresses = physicalNetwork.getAllByName(profile.server)
                                    var connected = false
                                    for (address in addresses) {
                                        if (cancelled.get()) break
                                        val socketConnected = runCatching {
                                            physicalNetwork.socketFactory.createSocket().use { socket ->
                                                socket.connect(InetSocketAddress(address, profile.port), TCP_CONNECT_TIMEOUT_MS)
                                            }
                                        }.isSuccess
                                        if (socketConnected) { connected = true; break }
                                    }
                                    if (connected) (SystemClock.elapsedRealtime() - startedAt).coerceAtLeast(1L) else null
                                }.getOrNull()
                                val value = latency?.let { "$it ms TCP" } ?: "FAIL TCP"
                                pingPrefs.edit().putString(profile.identity, value)
                                    .putLong("${profile.identity}:checked_at", System.currentTimeMillis()).apply()
                                log("TCP ${scanned + index + 1}/${all.size} ${profile.name}: $value")
                                latency?.let { profile to it }
                            }
                        }
                        val futures = executor.invokeAll(tasks, TCP_SCAN_DEADLINE_MS, TimeUnit.MILLISECONDS)
                        futures.mapNotNull { future ->
                            if (future.isCancelled) null else runCatching { future.get() }.getOrNull()
                        }
                    } finally {
                        executor.shutdownNow()
                    }
                    scanned += batch.size
                    if (cancelled.get()) break

                    val tcpRanked = reachable.sortedWith(
                        compareByDescending<Pair<VpnProfile, Long>> { pair ->
                            val id = pair.first.identity
                            val httpsAt = pingPrefs.getLong("${id}:https_checked_at", 0L)
                            val speedAt = pingPrefs.getLong("${id}:speed_checked_at", 0L)
                            val speed = pingPrefs.getFloat("${id}:speed_mbps", 0f)
                            val httpsOk = pingPrefs.getString("${id}:https_result", "").orEmpty().startsWith("HTTPS OK")
                            if (httpsAt >= freshnessCutoff && speedAt >= freshnessCutoff && httpsOk) speed else -1f
                        }.thenBy { pair ->
                            val id = pair.first.identity
                            val httpsAt = pingPrefs.getLong("${id}:https_checked_at", 0L)
                            if (httpsAt >= freshnessCutoff && pingPrefs.getString("${id}:https_result", "").orEmpty().startsWith("HTTPS OK")) 0 else 1
                        }.thenBy { it.second }
                    ).take(MAX_AUTO_ATTEMPTS)

                    // A TCP handshake only proves that a port accepts connections.
                    // Before spending time on a real TUN attempt, ask sing-box to
                    // perform an outbound URL test for each short-listed profile.
                    // Keep the TCP order as a safe fallback if the headless probe
                    // cannot start on this device/network.
                    val ranked = rankWithOutboundProbe(tcpRanked.map { it.first to it.second }, batchIndex + 1)

                    log("Batch ${batchIndex + 1}: reachable=${reachable.size}/${batch.size}, tcpShortlist=${tcpRanked.size}, outboundReady=${ranked.size}")
                    if (ranked.isEmpty()) {
                        lastFailure = "в группе ${batchIndex + 1} нет доступных TCP endpoint"
                        continue
                    }

                    for ((attemptIndex, candidate) in ranked.withIndex()) {
                        if (cancelled.get()) break
                        val profile = candidate.first
                        val ping = "${candidate.second} ms probe/TCP"
                        onProgress("Auto: подключаю ${profile.name} · ${scanned}/${all.size}")
                        log("Попытка ${attemptIndex + 1}/${ranked.size} группы ${batchIndex + 1}: ${profile.name}, $ping")
                        store.select(profile)
                        context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                        val result = awaitAttempt()
                        log("Результат ${profile.name}: $result")
                        if (cancelled.get()) {
                            log("Отмена во время попытки ${profile.name}; останавливаю туннель")
                            if (!stopAndWait()) lastFailure = "Остановка туннеля после отмены не подтверждена"
                            break
                        }
                        if (result == VentoVpnService.STATUS_CONNECTED) {
                            winner = profile
                            break
                        }
                        lastFailure = statusPrefs.getString(VentoVpnService.KEY_MESSAGE, "Сервер не подключился")
                            ?: "Сервер не подключился"
                        if (!stopAndWait()) {
                            lastFailure = "$lastFailure; остановка предыдущей попытки не подтверждена"
                            break
                        }
                    }
                    if (winner != null || cancelled.get()) break
                    if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                        lastFailure = "$lastFailure; состояние туннеля не позволяет продолжить"
                        break
                    }
                }

                if (cancelled.get() && winner != null) {
                    log("Отмена после успешного статуса; закрываю туннель")
                    stopAndWait()
                    winner = null
                }
                if (winner != null) {
                    finish(true, "Авто подключил сервер: ${winner!!.name}.")
                } else {
                    if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                        stopAndWait()
                    }
                    original?.let { store.select(it) }
                    finish(false, if (cancelled.get()) "Автоподключение отменено."
                        else "Проверено ${scanned} из ${all.size} серверов (лимит AUTO — $AUTO_SCAN_LIMIT). Подключение не удалось. Последняя ошибка: $lastFailure")
                }
            } catch (error: Throwable) {
                log("Исключение: ${error.javaClass.simpleName}: ${error.message ?: "без сообщения"}")
                runCatching { stopAndWait() }
                original?.let { runCatching { store.select(it) } }
                finish(false, "Ошибка Auto: ${error.message ?: error.javaClass.simpleName}")
            }
        }, "Vento-auto-connect").start()
    }

    private fun rankWithOutboundProbe(
        candidates: List<Pair<VpnProfile, Long>>,
        batchNumber: Int
    ): List<Pair<VpnProfile, Long>> {
        if (candidates.isEmpty() || cancelled.get()) return candidates
        val tested = mutableListOf<Pair<VpnProfile, Long>>()
        for ((index, candidate) in candidates.withIndex()) {
            if (cancelled.get()) break
            val profile = candidate.first
            onProgress("Auto: проверка прокси ${index + 1}/${candidates.size} · ${profile.name}")
            var runId: Long? = null
            val startedAt = SystemClock.elapsedRealtime()
            val result = try {
                runId = VentoProbeSession.start(context, profile)
                VentoProbeSession.test(
                    runId = runId!!,
                    url = OUTBOUND_TEST_URL,
                    timeoutMillis = OUTBOUND_TEST_TIMEOUT_MS
                )
            } catch (error: Throwable) {
                VentoProbeSession.Result(0L, error.message ?: error.javaClass.simpleName)
            } finally {
                runId?.let { VentoProbeSession.stop(it) }
            }
            val checkedAt = System.currentTimeMillis()
            val success = result.error.isBlank() && result.delayMillis > 0L
            val display = if (success) "${result.delayMillis} ms URLTest" else "FAIL URLTest: ${result.error.take(120)}"
            pingPrefs.edit()
                .putString("${profile.identity}:outbound_probe_result", display)
                .putLong("${profile.identity}:outbound_probe_checked_at", checkedAt)
                .apply()
            log("URLTest batch=$batchNumber ${profile.name}: $display (elapsed=${SystemClock.elapsedRealtime() - startedAt}ms)")
            if (success) tested += profile to result.delayMillis
        }
        // If URLTest is supported and at least one outbound passed, do not waste
        // actual TUN attempts on profiles whose proxy outbound failed the test.
        return if (tested.isNotEmpty()) tested.sortedBy { it.second } else candidates
    }

    private fun awaitAttempt(): String {
        val deadline = SystemClock.elapsedRealtime() + ATTEMPT_TIMEOUT_MS
        while (SystemClock.elapsedRealtime() < deadline) {
            if (cancelled.get()) return VentoVpnService.STATUS_FAILED
            val state = statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                ?: VentoVpnService.STATUS_DISCONNECTED
            if (state == VentoVpnService.STATUS_CONNECTED || state == VentoVpnService.STATUS_FAILED) return state
            SystemClock.sleep(POLL_MS)
        }
        return VentoVpnService.STATUS_FAILED
    }

    private fun stopAndWait(): Boolean {
        context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
        val deadline = SystemClock.elapsedRealtime() + STOP_TIMEOUT_MS
        while (SystemClock.elapsedRealtime() < deadline) {
            val state = statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
            if (state == VentoVpnService.STATUS_DISCONNECTED) return true
            SystemClock.sleep(POLL_MS)
        }
        return false
    }

    private fun finish(success: Boolean, message: String) {
        log("Завершение success=$success: $message")
        onFinished(success, message)
    }

    companion object {
        private const val AUTO_SCAN_LIMIT = 50
        private const val TCP_SCAN_CONCURRENCY = 8
        private const val TCP_CONNECT_TIMEOUT_MS = 1_800
        private const val TCP_SCAN_DEADLINE_MS = 12_000L
        private const val MAX_AUTO_ATTEMPTS = 5
        private const val OUTBOUND_TEST_URL = "https://www.gstatic.com/generate_204"
        private const val OUTBOUND_TEST_TIMEOUT_MS = 5_000
        private const val PING_FRESHNESS_MS = 15L * 60L * 1000L
        private const val ATTEMPT_TIMEOUT_MS = 40_000L
        private const val STOP_TIMEOUT_MS = 4_000L
        private const val POLL_MS = 300L

        fun start(
            context: Context,
            cancelled: AtomicBoolean = AtomicBoolean(false),
            mode: AutoConnectMode = AutoConnectMode.FAST,
            allowedProfileIdentities: Set<String>,
            onProgress: (String) -> Unit,
            onFinished: (Boolean, String) -> Unit
        ): AtomicBoolean {
            AutoConnectCoordinator(context.applicationContext, cancelled, mode, allowedProfileIdentities.toSet(), onProgress, onFinished).run()
            return cancelled
        }
    }
}
