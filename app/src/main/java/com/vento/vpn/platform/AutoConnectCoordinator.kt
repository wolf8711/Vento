package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Ranks only profiles belonging to the selected subscription using headless sing-box URLTest.
 * The production VPN service remains the only connection acceptance test.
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
            var lastAttemptedIdentity: String? = null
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

                val freshnessCutoff = System.currentTimeMillis() - PING_FRESHNESS_MS
                val cachedGoodProbes = all.count { profile ->
                    val id = profile.identity
                    pingPrefs.getLong("${id}:outbound_probe_checked_at", 0L) >= freshnessCutoff &&
                        pingPrefs.getString("${id}:outbound_probe_result", "").orEmpty().contains("URLTest OK")
                }

                // FAST reuses fresh URLTest results and only probes a small fallback set.
                // FASTEST performs a sequential headless URLTest over at most 50 profiles.
                // Neither mode opens a TUN or runs raw TCP pre-scans over the whole subscription.
                val probeLimit = when (mode) {
                    AutoConnectMode.FAST -> if (cachedGoodProbes >= FAST_ATTEMPTS) 0 else FAST_PROBE_CANDIDATES
                    AutoConnectMode.FASTEST -> FASTEST_PROBE_CANDIDATES
                }
                if (probeLimit > 0) {
                    val probeCandidates = rankProfiles(all, freshnessCutoff).take(probeLimit)
                    log("Headless URLTest: mode=$mode, candidates=${probeCandidates.size}/${all.size}")
                    for ((index, profile) in probeCandidates.withIndex()) {
                        if (cancelled.get()) break
                        val state = statusPrefs.getString(
                            VentoVpnService.KEY_STATE,
                            VentoVpnService.STATUS_DISCONNECTED
                        ) ?: VentoVpnService.STATUS_DISCONNECTED
                        if (state !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                            log("URLTest остановлен: VPN перешёл в состояние $state")
                            break
                        }
                        onProgress("Auto: проверка сервера ${index + 1}/${probeCandidates.size} — ${profile.name}")
                        var runId: Long? = null
                        var label = "Нет ответа · probe не запущен"
                        try {
                            val activeRunId = VentoProbeSession.start(context, profile)
                            runId = activeRunId
                            val probeFinished = AtomicBoolean(false)
                            val cancellationWatcher = Thread({
                                while (!probeFinished.get()) {
                                    if (cancelled.get()) {
                                        VentoProbeSession.cancel(activeRunId)
                                        break
                                    }
                                    SystemClock.sleep(50L)
                                }
                            }, "Vento-auto-probe-cancel").apply {
                                isDaemon = true
                                start()
                            }
                            val result = try {
                                VentoProbeSession.test(
                                    activeRunId,
                                    url = PROBE_URL,
                                    timeoutMillis = PROBE_TIMEOUT_MS
                                )
                            } finally {
                                probeFinished.set(true)
                                runCatching { cancellationWatcher.join(250L) }
                            }
                            label = if (result.error.isBlank() && result.delayMillis > 0L) {
                                "${result.delayMillis} мс · URLTest OK"
                            } else {
                                "Нет ответа · ${result.error.take(100)}"
                            }
                        } catch (error: Throwable) {
                            label = "Нет ответа · ${(error.message ?: error.javaClass.simpleName).take(100)}"
                            log("URLTest ошибка для ${profile.name}: ${error.javaClass.simpleName}")
                        } finally {
                            runId?.let { VentoProbeSession.stop(it) }
                            pingPrefs.edit()
                                .putString("${profile.identity}:outbound_probe_result", label)
                                .putLong("${profile.identity}:outbound_probe_checked_at", System.currentTimeMillis())
                                .apply()
                        }
                        log("URLTest ${profile.name}: ${label}")

                        // FASTEST is adaptive: after a useful first batch, avoid probing
                        // the remaining subscription merely to confirm what we already know.
                        if (mode == AutoConnectMode.FASTEST &&
                            index + 1 >= FASTEST_MIN_PROBES &&
                            countFreshGoodProbes(all, freshnessCutoff) >= FASTEST_TARGET_GOOD
                        ) {
                            log("FASTEST early stop: проверено=${index + 1}; свежих успешных URLTest=${countFreshGoodProbes(all, freshnessCutoff)}")
                            break
                        }
                    }
                }

                if (cancelled.get()) {
                    finish(false, "Автоподключение отменено.")
                    return@Thread
                }

                val ranked = rankProfiles(all, System.currentTimeMillis() - PING_FRESHNESS_MS)
                    .take(if (mode == AutoConnectMode.FAST) FAST_ATTEMPTS else FASTEST_ATTEMPTS)

                log("AUTO ranking завершён: режим=$mode; профилей подписки=${all.size}; к реальному подключению=${ranked.size}")

                var winner: VpnProfile? = null
                var lastFailure = "Подключение не удалось"
                fun restoreOriginalSelectionIfUnchanged() {
                    val currentIdentity = runCatching { store.selected()?.identity }.getOrNull()
                    if (currentIdentity == original?.identity || currentIdentity == lastAttemptedIdentity) {
                        original?.let { runCatching { store.select(it) } }
                    } else {
                        log("Выбор пользователя изменён во время AUTO; сохраняю новый профиль вместо восстановления старого")
                    }
                }
                for ((index, profile) in ranked.withIndex()) {
                    if (cancelled.get()) break
                    val ping = pingPrefs.getString(profile.identity, "").orEmpty()
                    onProgress("Auto: подключаю сервер ${index + 1}/${ranked.size} — ${profile.name}" +
                        if (ping.isNotBlank()) " · $ping" else "")
                    log("Попытка ${index + 1}/${ranked.size}: ${profile.name}, savedPing=$ping")
                    lastAttemptedIdentity = profile.identity
                    store.select(profile)
                    context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                    val now = System.currentTimeMillis()
                    val proxyAt = pingPrefs.getLong("${profile.identity}:outbound_probe_checked_at", 0L)
                    val proxyOk = proxyAt >= now - PING_FRESHNESS_MS &&
                        pingPrefs.getString("${profile.identity}:outbound_probe_result", "").orEmpty().contains("URLTest OK")
                    val httpsAt = pingPrefs.getLong("${profile.identity}:https_checked_at", 0L)
                    val httpsOk = httpsAt >= now - PING_FRESHNESS_MS &&
                        pingPrefs.getString("${profile.identity}:https_result", "").orEmpty().startsWith("HTTPS OK")
                    val attemptTimeout = if (proxyOk || httpsOk) VERIFIED_ATTEMPT_TIMEOUT_MS else UNVERIFIED_ATTEMPT_TIMEOUT_MS
                    log("Таймаут для ${profile.name}: ${attemptTimeout / 1000} с; proxyOk=$proxyOk; httpsOk=$httpsOk")
                    val result = awaitAttempt(attemptTimeout)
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
                    restoreOriginalSelectionIfUnchanged()
                    finish(false, if (cancelled.get()) "Автоподключение отменено."
                        else "Не удалось подключиться к лучшим серверам по сохранённым результатам Ping. Последняя ошибка: $lastFailure")
                }
            } catch (error: Throwable) {
                log("Исключение: ${error.javaClass.simpleName}: ${error.message ?: "без сообщения"}")
                runCatching { stopAndWait() }
                val currentIdentity = runCatching { store.selected()?.identity }.getOrNull()
                if (currentIdentity == original?.identity || currentIdentity == lastAttemptedIdentity) {
                    original?.let { runCatching { store.select(it) } }
                } else {
                    log("Выбор пользователя изменён во время AUTO; сохраняю новый профиль вместо восстановления старого")
                }
                finish(false, "Ошибка Auto: ${error.message ?: error.javaClass.simpleName}")
            }
        }, "Vento-auto-connect").start()
    }

    private fun countFreshGoodProbes(profiles: List<VpnProfile>, freshnessCutoff: Long): Int =
        profiles.count { profile ->
            val id = profile.identity
            pingPrefs.getLong("${id}:outbound_probe_checked_at", 0L) >= freshnessCutoff &&
                pingPrefs.getString("${id}:outbound_probe_result", "").orEmpty().contains("URLTest OK")
        }

    private fun rankProfiles(profiles: List<VpnProfile>, freshnessCutoff: Long): List<VpnProfile> {
        // A manually selected profile must not win merely because it happens to be
        // first in storage order. Keep it last only when all measured quality fields tie.
        // Fresh successful URLTest/HTTPS/speed/ping results still take precedence.
        val manuallySelectedIdentity = runCatching { store.selected()?.identity }.getOrNull()
        return profiles.withIndex().sortedWith(
            compareByDescending<IndexedValue<VpnProfile>> { indexed ->
                val id = indexed.value.identity
                val checked = pingPrefs.getLong("${id}:outbound_probe_checked_at", 0L)
                checked >= freshnessCutoff &&
                    pingPrefs.getString("${id}:outbound_probe_result", "").orEmpty().contains("URLTest OK")
            }.thenBy { indexed ->
                val id = indexed.value.identity
                val checked = pingPrefs.getLong("${id}:outbound_probe_checked_at", 0L)
                val result = pingPrefs.getString("${id}:outbound_probe_result", "").orEmpty()
                if (checked >= freshnessCutoff && result.contains("URLTest OK")) {
                    result.substringBefore(" ").toLongOrNull() ?: Long.MAX_VALUE
                } else Long.MAX_VALUE
            }.thenBy { indexed ->
                val id = indexed.value.identity
                val checked = pingPrefs.getLong("${id}:outbound_probe_checked_at", 0L)
                val result = pingPrefs.getString("${id}:outbound_probe_result", "").orEmpty()
                if (checked >= freshnessCutoff && !result.contains("URLTest OK")) 1 else 0
            }.thenByDescending { indexed ->
                val id = indexed.value.identity
                val checked = pingPrefs.getLong("${id}:https_checked_at", 0L)
                checked >= freshnessCutoff &&
                    pingPrefs.getString("${id}:https_result", "").orEmpty().startsWith("HTTPS OK")
            }.thenByDescending { indexed ->
                val id = indexed.value.identity
                val checked = pingPrefs.getLong("${id}:speed_checked_at", 0L)
                val result = pingPrefs.getString("${id}:speed_result", "").orEmpty()
                if (checked >= freshnessCutoff && result.startsWith("SPEED OK")) {
                    pingPrefs.getFloat("${id}:speed_mbps", 0f).takeIf { it > 0f } ?: -1f
                } else -1f
            }.thenBy { indexed ->
                val id = indexed.value.identity
                val checked = pingPrefs.getLong("${id}:checked_at", 0L)
                val latency = pingPrefs.getString(id, "").orEmpty().substringBefore(" ").toLongOrNull()
                if (checked >= freshnessCutoff && latency != null) latency else Long.MAX_VALUE
            }.thenBy { indexed ->
                if (indexed.value.identity == manuallySelectedIdentity) 1 else 0
            }.thenBy { it.index }
        ).map { it.value }
    }

    private fun awaitAttempt(timeoutMillis: Long): String {
        val deadline = SystemClock.elapsedRealtime() + timeoutMillis
        while (SystemClock.elapsedRealtime() < deadline) {
            if (cancelled.get()) return VentoVpnService.STATUS_FAILED
            val state = statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                ?: VentoVpnService.STATUS_DISCONNECTED
            if (state == VentoVpnService.STATUS_CONNECTED || state == VentoVpnService.STATUS_FAILED) return state
            SystemClock.sleep(POLL_MS)
        }
        log("Таймаут подключения: сервер не завершил проверку за ${timeoutMillis / 1000} с")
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
        private const val FAST_ATTEMPTS = 3
        private const val FASTEST_ATTEMPTS = 5
        private const val FAST_PROBE_CANDIDATES = 12
        private const val FASTEST_PROBE_CANDIDATES = 50
        private const val FASTEST_MIN_PROBES = 8
        private const val FASTEST_TARGET_GOOD = 3
        private const val PROBE_TIMEOUT_MS = 3_000
        private const val PROBE_URL = "https://www.gstatic.com/generate_204"
        private const val PING_FRESHNESS_MS = 15L * 60L * 1000L
        private const val UNVERIFIED_ATTEMPT_TIMEOUT_MS = 30_000L
        private const val VERIFIED_ATTEMPT_TIMEOUT_MS = 40_000L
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
