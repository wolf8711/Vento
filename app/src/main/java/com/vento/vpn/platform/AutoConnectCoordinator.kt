package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * TCP-checks every imported profile, measures real download throughput
 * through a small latency-ranked set of full TUN probes, then connects the fastest.
 * Each full-TUN attempt gets enough time for libbox startup and the HTTPS acceptance probe.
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
        log("Запуск координатора mode=$mode")
        Thread({
            val original = runCatching { store.selected() }.getOrNull()
            try {
                if (allowedProfileIdentities.isEmpty()) {
                    finish(false, "Откройте нужную подписку: AUTO проверяет только серверы выбранной подписки.")
                    return@Thread
                }
                log("Профилей в выбранной подписке: ${scopedProfiles.size}")
                if (scopedProfiles.isEmpty()) {
                    finish(false, "В выбранной подписке нет сохранённых серверов.")
                    return@Thread
                }
                var candidates = eligibleProfiles()
                log("Готовых TCP+HTTPS+speed кандидатов: ${candidates.size}")
                if (candidates.isEmpty()) {
                    val scannedTcpCandidates = refreshTcpShortlist()
                    if (cancelled.get()) {
                        original?.let { store.select(it) }
                        finish(false, "Автоподключение отменено во время TCP-проверки; исходный сервер сохранён.")
                        return@Thread
                    }
                    // TCP preflight already bounds the scan to 50 profiles. Do not
                    // truncate that shortlist to 2–4: if the first few nodes have a
                    // reachable port but broken VLESS/HTTPS, Auto must continue to
                    // later nodes. Full TUN tests remain sequential in groups of 3
                    // and stop after six verified working servers have been compared.
                    val candidateLimit = MAX_TCP_SCAN
                    val allTcpCandidates = scannedTcpCandidates.take(candidateLimit)
                    log("Короткий список для полного теста: ${allTcpCandidates.size} из ${scannedTcpCandidates.size} TCP-кандидатов; лимит=$candidateLimit; TUN-группы по $MAX_HTTPS_CANDIDATES")
                    if (allTcpCandidates.isEmpty()) {
                        finish(false, "Нет серверов с успешным свежим TCP-пингом. Сначала обновите проверку серверов.")
                        return@Thread
                    }
                    if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                        finish(false, "Для скоростного теста отключите активный VPN. Текущее соединение не прерывал.")
                        return@Thread
                    }
                    // First rank every imported profile with parallel TCP checks. Full TUN is
                    // exclusive on Android, so only a small best-latency shortlist is
                    // tested sequentially; the single AUTO mode compares up to six live nodes.
                    val speedBatches = allTcpCandidates.chunked(MAX_HTTPS_CANDIDATES)
                    for ((batchIndex, batch) in speedBatches.withIndex()) {
                        if (cancelled.get()) break
                        onProgress("Auto: проверяю группу ${batchIndex + 1}/${speedBatches.size} · ${batch.size} серверов")
                        log("Full-route speed batch ${batchIndex + 1}/${speedBatches.size}: ${batch.size} candidates")
                        val completed = CountDownLatch(1)
                        val probeCancel = SequentialHttpsProbe.start(
                            context, batch, measureSpeed = true,
                            stopAfterFirstSuccess = false,
                            connectTimeoutMs = if (mode == AutoConnectMode.FAST) FAST_CONNECT_TIMEOUT_MS else FULL_CONNECT_TIMEOUT_MS,
                            onProgress = onProgress,
                            onFinished = { _, _ -> completed.countDown() }
                        )
                        while (!completed.await(POLL_MS, TimeUnit.MILLISECONDS)) {
                            if (cancelled.get()) probeCancel.set(true)
                        }
                        if (cancelled.get()) break
                        candidates = eligibleProfiles()
                        val workingHttps = eligibleHttpsProfiles()
                        log("После группы ${batchIndex + 1}: измеренных HTTPS+speed кандидатов=${candidates.size}; подтверждённых HTTPS=${workingHttps.size}")
                        if (workingHttps.isNotEmpty()) {
                            val requiredComparisons = if (mode == AutoConnectMode.FAST) {
                                MAX_FAST_SPEED_COMPARISONS
                            } else {
                                MAX_SPEED_COMPARISONS
                            }
                            if (workingHttps.size >= requiredComparisons) {
                                log("Достаточно рабочих HTTPS-серверов для сравнения скорости (${workingHttps.size}/$requiredComparisons); дальнейшие TUN-проверки остановлены")
                                break
                            }
                            log("Рабочих HTTPS-серверов ${workingHttps.size}/$requiredComparisons; проверяю следующую короткую группу")
                        }
                    }
                    candidates = eligibleProfiles()
                    log("После проверки всех TCP-кандидатов: измеренных HTTPS+speed кандидатов=${candidates.size}")
                    if (cancelled.get()) {
                        val stopped = stopAndWait()
                        original?.let { store.select(it) }
                        finish(false, if (stopped) "Автоподключение отменено; исходный сервер восстановлен."
                            else "Отмена: не удалось подтвердить остановку туннеля. Перебор прекращён.")
                        return@Thread
                    }
                    log("Полная проверка завершена. Измерено скоростей: ${candidates.size}; TCP-кандидатов было: ${allTcpCandidates.size}")
                }
                if (candidates.isEmpty()) {
                    // A server that passed the real full-TUN HTTPS check is still usable
                    // when the throughput endpoint is slow or unavailable. Prefer a
                    // measured-speed winner; use fresh HTTPS+TCP candidates as fallback.
                    candidates = eligibleHttpsProfiles()
                    log("Серверов с подтверждённым HTTPS, но без измеренной скорости: ${candidates.size}")
                }
                if (candidates.isEmpty()) {
                    finish(false, "Ни один сервер не прошёл проверку полного TUN и HTTPS.")
                    return@Thread
                }
                // A temporary TUN success is not enough: reconnect the exact tested
                // profile, and if it fails, stop it fully before trying the next verified
                // candidate. This avoids returning failure after a single flaky restart.
                val orderedCandidates = candidates.distinctBy { it.identity }
                var connectedProfile: VpnProfile? = null
                var lastFailure = "Проверка не пройдена"
                for ((index, candidate) in orderedCandidates.withIndex()) {
                    if (cancelled.get()) break
                    val candidateMbps = pingPrefs.getFloat("${candidate.identity}:speed_mbps", 0f)
                    val speedLabel = if (candidateMbps > 0f) {
                        " · ${"%.2f".format(java.util.Locale.US, candidateMbps)} Мбит/с"
                    } else {
                        " · HTTPS подтверждён"
                    }
                    onProgress("Auto: подключаю проверенный сервер ${index + 1}/${orderedCandidates.size} — ${candidate.name}$speedLabel")
                    log("Повторное подключение кандидата ${index + 1}/${orderedCandidates.size}: ${candidate.name}, identity=${candidate.identity}, speed=$candidateMbps Mbps")
                    if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                        if (!stopAndWait()) {
                            lastFailure = "Предыдущий туннель не остановился; следующий кандидат не запускаю"
                            log(lastFailure)
                            break
                        }
                    }
                    store.select(candidate)
                    statusPrefs.edit()
                        .putString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        .putString(VentoVpnService.KEY_MESSAGE, "Подключение к проверенному серверу")
                        .apply()
                    context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                    val result = awaitAttempt()
                    log("Финальное подключение ${candidate.name}: $result")
                    if (result == VentoVpnService.STATUS_CONNECTED) {
                        connectedProfile = candidate
                        break
                    }
                    lastFailure = statusPrefs.getString(VentoVpnService.KEY_MESSAGE, "Повторное подключение не прошло")
                        ?: "Повторное подключение не прошло"
                    if (!stopAndWait()) {
                        lastFailure = "$lastFailure; остановка туннеля не подтверждена"
                        log(lastFailure)
                        break
                    }
                }
                if (connectedProfile != null) {
                    val winner = connectedProfile!!
                    val winnerMbps = pingPrefs.getFloat("${winner.identity}:speed_mbps", 0f)
                    finish(true, if (winnerMbps > 0f) {
                        "Подключено к проверенному серверу: ${winner.name} · ${"%.2f".format(java.util.Locale.US, winnerMbps)} Мбит/с."
                    } else {
                        "Подключено к рабочему серверу: ${winner.name}. HTTPS подтверждён, скорость измерить не удалось."
                    })
                } else {
                    if (cancelled.get()) {
                        original?.let { store.select(it) }
                        finish(false, "Автоподключение отменено.")
                    } else {
                        original?.let { store.select(it) }
                        finish(false, "Не удалось повторно подключиться ни к одному из ${orderedCandidates.size} проверенных серверов. Последняя ошибка: $lastFailure")
                    }
                }
            } catch (error: Throwable) {
                log("Исключение: ${error.javaClass.simpleName}: ${error.message ?: "без сообщения"}")
                val stopped = runCatching { stopAndWait() }.getOrDefault(false)
                original?.let { runCatching { store.select(it) } }
                finish(false, if (stopped) "Ошибка Auto: ${error.message ?: error.javaClass.simpleName}"
                    else "Ошибка Auto; остановка туннеля не подтверждена: ${error.message ?: error.javaClass.simpleName}")
            }
        }, "Vento-auto-connect").start()
    }

    /**
     * Auto mode performs its own bounded preflight inside the explicitly selected
     * subscription/profile scope instead of scanning unrelated saved subscriptions. The full Ping screen
     * remains responsible for checking every imported profile.
     */
    private fun refreshTcpShortlist(): List<VpnProfile> {
        val network = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
            ?: run {
                log("Физическая Wi-Fi/мобильная сеть не найдена для TCP-предпроверки")
                return tcpEligibleProfiles()
            }
        val allProfiles = scopedProfiles
        if (allProfiles.isEmpty()) return emptyList()
        // Ping tab checks the full subscription; Auto checks a bounded sample.
        val snapshot = allProfiles.withIndex()
            .sortedWith(compareBy<IndexedValue<VpnProfile>> {
                val checkedAt = pingPrefs.getLong("${it.value.identity}:checked_at", 0L)
                val result = pingPrefs.getString(it.value.identity, "").orEmpty()
                val latency = result.substringBefore(" ").toLongOrNull()
                if (checkedAt > 0L) latency ?: Long.MAX_VALUE else Long.MAX_VALUE
            }.thenBy { it.index })
            .take(MAX_TCP_SCAN)
            .map { it.value }
        onProgress("Auto: быстрый пинг до ${snapshot.size} из ${allProfiles.size} серверов…")
        log("Ограниченный TCP-скан: ${snapshot.size}/${allProfiles.size}; полный пинг всех серверов остаётся во вкладке Ping")
        val executor = java.util.concurrent.Executors.newFixedThreadPool(MAX_TCP_PARALLEL)
        val dnsExecutor = java.util.concurrent.Executors.newFixedThreadPool(MAX_TCP_PARALLEL)
        val completed = CountDownLatch(snapshot.size)
        val freshAt = System.currentTimeMillis()
        try {
            snapshot.forEach { profile ->
                executor.execute {
                    try {
                        val dns = dnsExecutor.submit<java.net.InetAddress?> {
                            network.getAllByName(profile.server).firstOrNull()
                        }
                        val address = try {
                            dns.get(1_500L, TimeUnit.MILLISECONDS)
                        } catch (_: Exception) {
                            dns.cancel(true)
                            null
                        }
                        val value = if (address == null) {
                            "Нет ответа · DNS"
                        } else {
                            val started = System.nanoTime()
                            val socket = network.socketFactory.createSocket()
                            try {
                                socket.connect(java.net.InetSocketAddress(address, profile.port), 1_500)
                                val ms = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
                                "${ms} мс · TCP"
                            } finally {
                                runCatching { socket.close() }
                            }
                        }
                        pingPrefs.edit()
                            .putString(profile.identity, value)
                            .putLong("${profile.identity}:checked_at", freshAt)
                            .apply()
                    } catch (error: Exception) {
                        pingPrefs.edit()
                            .putString(profile.identity, "Нет ответа · TCP")
                            .putLong("${profile.identity}:checked_at", freshAt)
                            .apply()
                    } finally {
                        completed.countDown()
                    }
                }
            }
            while (!completed.await(POLL_MS, TimeUnit.MILLISECONDS)) {
                if (cancelled.get()) break
                val done = snapshot.size - completed.count
                onProgress("Auto: TCP-пинг $done/${snapshot.size}")
            }
        } finally {
            executor.shutdownNow()
            dnsExecutor.shutdownNow()
        }
        val ranked = snapshot.mapNotNull { profile ->
            val checkedAt = pingPrefs.getLong("${profile.identity}:checked_at", 0L)
            val result = pingPrefs.getString(profile.identity, "").orEmpty()
            val latency = result.substringBefore(" ").toLongOrNull()
            if (checkedAt == freshAt && latency != null && result.endsWith("TCP")) profile to latency else null
        }.sortedBy { it.second }.map { it.first }
        log("TCP shortlist завершён: ${ranked.size}/${snapshot.size} успешных")
        return ranked
    }

    private fun tcpEligibleProfiles(): List<VpnProfile> {
        val freshAfter = System.currentTimeMillis() - FRESH_MS
        return scopedProfiles.mapNotNull { profile ->
            val checkedAt = pingPrefs.getLong("${profile.identity}:checked_at", 0L)
            val result = pingPrefs.getString(profile.identity, "").orEmpty()
            val latency = result.substringBefore(" ").toLongOrNull()
            val pingHubSuccesses = Regex("""·\s*(\d+)\s*/\s*(\d+)""").find(result)?.groupValues?.get(1)?.toIntOrNull() ?: 0
            val autoTcpSuccess = result.endsWith("· TCP")
            if (checkedAt >= freshAfter && latency != null && (pingHubSuccesses > 0 || autoTcpSuccess)) profile to latency else null
        }.sortedBy { it.second }.map { it.first }
    }

    private fun eligibleProfiles(): List<VpnProfile> {
        val freshAfter = System.currentTimeMillis() - FRESH_MS
        return tcpEligibleProfiles().mapNotNull { profile ->
            val httpsAt = pingPrefs.getLong("${profile.identity}:https_checked_at", 0L)
            val https = pingPrefs.getString("${profile.identity}:https_result", "").orEmpty()
            val speedAt = pingPrefs.getLong("${profile.identity}:speed_checked_at", 0L)
            val measuredSpeed = pingPrefs.getFloat("${profile.identity}:speed_mbps", 0f)
            if (httpsAt >= freshAfter && https.startsWith("HTTPS OK")) {
                // A failed/blocked throughput endpoint must not disqualify a server
                // whose full-TUN HTTPS connectivity was already proven. Keep it as a
                // zero-speed fallback after measured candidates, preserving TCP order.
                val speed = if (speedAt >= freshAfter && measuredSpeed > 0f) measuredSpeed else 0f
                profile to speed
            } else {
                null
            }
        }.sortedByDescending { it.second }.map { it.first }
    }

    /** Fresh TCP + real full-TUN HTTPS candidates, even when the speed endpoint fails. */
    private fun eligibleHttpsProfiles(): List<VpnProfile> {
        val freshAfter = System.currentTimeMillis() - FRESH_MS
        return tcpEligibleProfiles().mapNotNull { profile ->
            val httpsAt = pingPrefs.getLong("${profile.identity}:https_checked_at", 0L)
            val https = pingPrefs.getString("${profile.identity}:https_result", "").orEmpty()
            if (httpsAt >= freshAfter && https.startsWith("HTTPS OK")) profile else null
        }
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
        private const val FRESH_MS = 15L * 60L * 1000L
        private const val MAX_TCP_PARALLEL = 24
        private const val MAX_TCP_SCAN = 50
        private const val MAX_SPEED_COMPARISONS = 6
        private const val MAX_FAST_SPEED_COMPARISONS = 6
        private const val FAST_CONNECT_TIMEOUT_MS = 12_000L
        private const val FULL_CONNECT_TIMEOUT_MS = 18_000L
        private const val MAX_HTTPS_CANDIDATES = 3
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
