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
        log("Запуск упрощённого AUTO mode=$mode")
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

                // Reuse recent quality history to order the first sample, but actively probe its endpoints.
                val pingFreshnessCutoff = System.currentTimeMillis() - PING_FRESHNESS_MS
                val preRanked = all.withIndex().sortedWith(
                    compareByDescending<IndexedValue<VpnProfile>> {
                        val id = it.value.identity
                        val httpsAt = pingPrefs.getLong("${id}:https_checked_at", 0L)
                        val speedAt = pingPrefs.getLong("${id}:speed_checked_at", 0L)
                        val speed = pingPrefs.getFloat("${id}:speed_mbps", 0f)
                        val httpsOk = pingPrefs.getString("${id}:https_result", "").orEmpty().startsWith("HTTPS OK")
                        if (httpsAt >= pingFreshnessCutoff && speedAt >= pingFreshnessCutoff && httpsOk) speed else -1f
                    }.thenBy {
                        val id = it.value.identity
                        val at = pingPrefs.getLong("${id}:checked_at", 0L)
                        val ms = pingPrefs.getString(id, "").orEmpty().substringBefore(" ").toLongOrNull()
                        if (at >= pingFreshnessCutoff) ms ?: Long.MAX_VALUE else Long.MAX_VALUE
                    }.thenBy { it.index }
                ).map { it.value }
                val sample = preRanked.take(minOf(AUTO_SCAN_LIMIT, preRanked.size))
                val physicalNetwork = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
                if (physicalNetwork == null) {
                    finish(false, "Не найдена физическая сеть Wi-Fi/мобильная для проверки серверов.")
                    return@Thread
                }
                onProgress("Auto: быстрая проверка доступности · 0/${sample.size}")
                log("TCP preflight: sample=${sample.size}/${all.size}, concurrency=$TCP_SCAN_CONCURRENCY")
                val executor = Executors.newFixedThreadPool(TCP_SCAN_CONCURRENCY)
                val reachable = try {
                    val tasks = sample.mapIndexed { index, profile ->
                        Callable {
                            if (cancelled.get()) return@Callable null
                            val startedAt = SystemClock.elapsedRealtime()
                            val result = runCatching {
                                val addresses = physicalNetwork.getAllByName(profile.server)
                                var connected = false
                                for (address in addresses) {
                                    if (cancelled.get()) break
                                    runCatching {
                                        physicalNetwork.socketFactory.createSocket().use { socket ->
                                            socket.connect(InetSocketAddress(address, profile.port), TCP_CONNECT_TIMEOUT_MS)
                                        }
                                        connected = true
                                    }
                                    if (connected) break
                                }
                                if (connected) (SystemClock.elapsedRealtime() - startedAt).coerceAtLeast(1L) else null
                            }.getOrNull()
                            val value = result?.let { it.toString() + " ms TCP" } ?: "FAIL TCP"
                            pingPrefs.edit().putString(profile.identity, value)
                                .putLong("${profile.identity}:checked_at", System.currentTimeMillis()).apply()
                            log("TCP ${index + 1}/${sample.size} ${profile.name}: $value")
                            result?.let { profile to it }
                        }
                    }
                    val futures = executor.invokeAll(tasks, TCP_SCAN_DEADLINE_MS, TimeUnit.MILLISECONDS)
                    futures.mapNotNull { future -> if (future.isCancelled) null else runCatching { future.get() }.getOrNull() }
                } finally { executor.shutdownNow() }
                if (cancelled.get()) { finish(false, "Автоподключение отменено."); return@Thread }
                onProgress("Auto: доступно ${reachable.size} из ${sample.size}; ранжирую серверы")
                val ranked = reachable.sortedWith(
                    compareByDescending<Pair<VpnProfile, Long>> { pair ->
                        val id = pair.first.identity
                        val httpsAt = pingPrefs.getLong("${id}:https_checked_at", 0L)
                        val speedAt = pingPrefs.getLong("${id}:speed_checked_at", 0L)
                        val speed = pingPrefs.getFloat("${id}:speed_mbps", 0f)
                        val httpsOk = pingPrefs.getString("${id}:https_result", "").orEmpty().startsWith("HTTPS OK")
                        if (httpsAt >= pingFreshnessCutoff && speedAt >= pingFreshnessCutoff && httpsOk) speed else -1f
                    }.thenBy { pair ->
                        val id = pair.first.identity
                        val httpsAt = pingPrefs.getLong("${id}:https_checked_at", 0L)
                        if (httpsAt >= pingFreshnessCutoff && pingPrefs.getString("${id}:https_result", "").orEmpty().startsWith("HTTPS OK")) 0 else 1
                    }.thenBy { it.second }
                ).take(MAX_AUTO_ATTEMPTS)
                val freshHttpsCount = all.count { p -> pingPrefs.getLong("${p.identity}:https_checked_at", 0L) >= pingFreshnessCutoff && pingPrefs.getString("${p.identity}:https_result", "").orEmpty().startsWith("HTTPS OK") }
                val freshSpeedCount = all.count { p -> pingPrefs.getLong("${p.identity}:speed_checked_at", 0L) >= pingFreshnessCutoff && pingPrefs.getLong("${p.identity}:https_checked_at", 0L) >= pingFreshnessCutoff && pingPrefs.getString("${p.identity}:https_result", "").orEmpty().startsWith("HTTPS OK") && pingPrefs.getFloat("${p.identity}:speed_mbps", 0f) > 0f }
                log("Preflight reachable=${reachable.size}/${sample.size}; HTTPS fresh OK=$freshHttpsCount; speed fresh=$freshSpeedCount; real VPN attempts=${ranked.size}")
                if (ranked.isEmpty()) { finish(false, "В первых ${sample.size} серверах не найден доступный TCP endpoint. Выполните полный Ping или повторите AUTO."); return@Thread }
                if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                    !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                    finish(false, "Сначала отключите текущий VPN. AUTO не прерывает активное соединение.")
                    return@Thread
                }

                var winner: VpnProfile? = null
                var lastFailure = "Подключение не удалось"
                for ((index, candidate) in ranked.withIndex()) {
                    val profile = candidate.first
                    if (cancelled.get()) break
                    val ping = candidate.second.toString() + " ms TCP"
                    onProgress("Auto: подключаю сервер ${index + 1}/${ranked.size} — ${profile.name}" +
                        if (ping.isNotBlank()) " · $ping" else "")
                    log("Попытка ${index + 1}/${ranked.size}: ${profile.name}, savedPing=$ping")
                    store.select(profile)
                    context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                    val result = awaitAttempt()
                    log("Результат ${profile.name}: $result")
                    if (cancelled.get()) {
                        log("Отмена получена во время попытки ${profile.name}; останавливаю туннель")
                        if (!stopAndWait()) lastFailure = "Отмена запрошена, но остановка туннеля не подтверждена"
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

                if (cancelled.get() && winner != null) {
                    log("Отмена получена сразу после успешного статуса; закрываю туннель")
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
                        else "Не удалось подключиться к ${ranked.size} лучшим доступным серверам из выборки. Последняя ошибка: $lastFailure")
                }
            } catch (error: Throwable) {
                log("Исключение: ${error.javaClass.simpleName}: ${error.message ?: "без сообщения"}")
                runCatching { stopAndWait() }
                original?.let { runCatching { store.select(it) } }
                finish(false, "Ошибка Auto: ${error.message ?: error.javaClass.simpleName}")
            }
        }, "Vento-auto-connect").start()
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
