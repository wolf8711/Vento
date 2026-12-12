package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Probes up to 50 profiles with headless sing-box URLTest, then tries the best three real VPN connections.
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

                if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                    !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                    finish(false, "Сначала отключите текущий VPN. AUTO не прерывает активное соединение.")
                    return@Thread
                }

                // Check at most 50 profiles with headless sing-box URLTest.
                // This does not create Android VPN tunnels or perform raw TCP sweeps.
                val freshnessCutoff = System.currentTimeMillis() - PING_FRESHNESS_MS
                val candidates = all.withIndex().sortedWith(
                    compareByDescending<IndexedValue<VpnProfile>> {
                        val id = it.value.identity
                        val checked = pingPrefs.getLong("${id}:outbound_probe_checked_at", 0L)
                        val ok = pingPrefs.getString("${id}:outbound_probe_result", "").orEmpty()
                            .contains("URLTest OK")
                        if (checked >= freshnessCutoff && ok) 1 else 0
                    }.thenByDescending {
                        val id = it.value.identity
                        val speedAt = pingPrefs.getLong("${id}:speed_checked_at", 0L)
                        val httpsAt = pingPrefs.getLong("${id}:https_checked_at", 0L)
                        val speed = pingPrefs.getFloat("${id}:speed_mbps", 0f)
                        val httpsOk = pingPrefs.getString("${id}:https_result", "").orEmpty()
                            .startsWith("HTTPS OK")
                        if (speedAt >= freshnessCutoff && httpsAt >= freshnessCutoff && httpsOk && speed > 0f) speed else -1f
                    }.thenBy {
                        val id = it.value.identity
                        val pingAt = pingPrefs.getLong("${id}:checked_at", 0L)
                        val latency = pingPrefs.getString(id, "").orEmpty().substringBefore(" ").toLongOrNull()
                        if (pingAt >= freshnessCutoff && latency != null) latency else Long.MAX_VALUE
                    }.thenBy { it.index }
                ).take(if (mode == AutoConnectMode.FAST) FAST_AUTO_SCAN else MAX_AUTO_SCAN).map { it.value }

                val tested = ArrayList<Pair<VpnProfile, Long>>(candidates.size)
                var failedProbes = 0
                for ((index, profile) in candidates.withIndex()) {
                    if (cancelled.get()) break
                    onProgress("Auto: проверяю сервер ${index + 1}/${candidates.size} — ${profile.name}")
                    var probeId: Long? = null
                    val probe = try {
                        probeId = VentoProbeSession.start(context, profile)
                        if (cancelled.get()) {
                            VentoProbeSession.cancel(probeId!!)
                            VentoProbeSession.Result(0L, "cancelled")
                        } else {
                            VentoProbeSession.test(
                                runId = probeId!!,
                                url = "https://www.gstatic.com/generate_204",
                                timeoutMillis = AUTO_PROBE_TIMEOUT_MS
                            )
                        }
                    } catch (error: Throwable) {
                        VentoProbeSession.Result(0L, error.message ?: error.javaClass.simpleName)
                    } finally {
                        probeId?.let { VentoProbeSession.stop(it) }
                    }
                    if (cancelled.get()) break
                    val checkedAt = System.currentTimeMillis()
                    val success = probe.error.isBlank() && probe.delayMillis > 0L
                    val label = if (success) "${probe.delayMillis} мс · URLTest OK"
                        else "Нет ответа · ${probe.error.take(100)}"
                    pingPrefs.edit()
                        .putString("${profile.identity}:outbound_probe_result", label)
                        .putLong("${profile.identity}:outbound_probe_checked_at", checkedAt)
                        .apply()
                    if (success) tested.add(profile to probe.delayMillis) else failedProbes++
                }

                if (cancelled.get()) {
                    finish(false, "Автоподключение отменено.")
                    return@Thread
                }

                // URLTest is only a ranking hint, never a hard gate: some working profiles
                // can fail the headless probe while the normal VPN service can still connect.
                // Always make up to three real connection attempts from the scanned candidates.
                val currentProbeDelays = tested.associate { it.first.identity to it.second }
                val ranked = candidates.withIndex().sortedWith(
                    compareByDescending<IndexedValue<VpnProfile>> {
                        currentProbeDelays.containsKey(it.value.identity)
                    }.thenBy {
                        currentProbeDelays[it.value.identity] ?: Long.MAX_VALUE
                    }.thenByDescending {
                        val id = it.value.identity
                        val speedAt = pingPrefs.getLong("${id}:speed_checked_at", 0L)
                        val httpsAt = pingPrefs.getLong("${id}:https_checked_at", 0L)
                        val speed = pingPrefs.getFloat("${id}:speed_mbps", 0f)
                        val httpsOk = pingPrefs.getString("${id}:https_result", "").orEmpty()
                            .startsWith("HTTPS OK")
                        if (speedAt >= freshnessCutoff && httpsAt >= freshnessCutoff && httpsOk && speed > 0f) speed else -1f
                    }.thenBy {
                        val id = it.value.identity
                        val pingAt = pingPrefs.getLong("${id}:checked_at", 0L)
                        val latency = pingPrefs.getString(id, "").orEmpty().substringBefore(" ").toLongOrNull()
                        if (pingAt >= freshnessCutoff && latency != null) latency else Long.MAX_VALUE
                    }.thenBy { it.index }
                ).take(MAX_AUTO_ATTEMPTS).map { it.value }

                log("Проверено URLTest: ${candidates.size}; доступно: ${tested.size}; ошибок: $failedProbes; к реальному подключению: ${ranked.size}")

                var winner: VpnProfile? = null
                var lastFailure = "Подключение не удалось"
                for ((index, profile) in ranked.withIndex()) {
                    if (cancelled.get()) break
                    val ping = pingPrefs.getString(profile.identity, "").orEmpty()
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
                        else "Не удалось подключиться к лучшим серверам по сохранённым результатам Ping. Последняя ошибка: $lastFailure")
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
        private const val FAST_AUTO_SCAN = 10
        private const val MAX_AUTO_SCAN = 50
        private const val MAX_AUTO_ATTEMPTS = 3
        private const val AUTO_PROBE_TIMEOUT_MS = 2_000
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
