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

                // Reuse ping results already collected by the Ping screen.
                // No TCP sweep, temporary tunnels, download speed tests or 50-node scan.
                val ranked = all.withIndex().sortedWith(
                    compareBy<IndexedValue<VpnProfile>> {
                        val value = pingPrefs.getString(it.value.identity, "").orEmpty()
                        val checkedAt = pingPrefs.getLong("\${it.value.identity}:checked_at", 0L)
                        val latency = value.substringBefore(" ").toLongOrNull()
                        if (checkedAt > 0L && latency != null) latency else Long.MAX_VALUE
                    }.thenBy { it.index }
                ).map { it.value }.take(MAX_AUTO_ATTEMPTS)

                log("Выбраны \${ranked.size} серверов по сохранённому пингу; всего в подписке=\${all.size}")
                if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                    !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                    finish(false, "Сначала отключите текущий VPN. AUTO не прерывает активное соединение.")
                    return@Thread
                }

                var winner: VpnProfile? = null
                var lastFailure = "Подключение не удалось"
                for ((index, profile) in ranked.withIndex()) {
                    if (cancelled.get()) break
                    val ping = pingPrefs.getString(profile.identity, "").orEmpty()
                    onProgress("Auto: подключаю сервер \${index + 1}/\${ranked.size} — \${profile.name}" +
                        if (ping.isNotBlank()) " · $ping" else "")
                    log("Попытка \${index + 1}/\${ranked.size}: \${profile.name}, savedPing=$ping")
                    store.select(profile)
                    context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                    val result = awaitAttempt()
                    log("Результат \${profile.name}: $result")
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

                if (winner != null) {
                    finish(true, "Авто подключил сервер: \${winner!!.name}.")
                } else {
                    if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                        stopAndWait()
                    }
                    original?.let { store.select(it) }
                    finish(false, if (cancelled.get()) "Автоподключение отменено."
                        else "Не удалось подключиться к трём лучшим серверам по сохранённому пингу. Последняя ошибка: $lastFailure")
                }
            } catch (error: Throwable) {
                log("Исключение: \${error.javaClass.simpleName}: \${error.message ?: "без сообщения"}")
                runCatching { stopAndWait() }
                original?.let { runCatching { store.select(it) } }
                finish(false, "Ошибка Auto: \${error.message ?: error.javaClass.simpleName}")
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
        private const val MAX_AUTO_ATTEMPTS = 3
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
