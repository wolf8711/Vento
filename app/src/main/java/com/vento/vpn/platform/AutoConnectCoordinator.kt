package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.matchesAnyStoredIdentity
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Quickly ranks the whole selected subscription, then tries up to 32 best real VPN candidates.
 * The service's normal full-route connectivity check remains the connection acceptance test.
 */
enum class AutoConnectMode { FAST, FASTEST }

class AutoConnectCoordinator private constructor(
    private val context: Context,
    private val cancelled: AtomicBoolean,
    private val mode: AutoConnectMode,
    private val allowedProfileIdentities: Set<String>,
    private val switchFromActive: Boolean,
    private val onProgress: (String) -> Unit,
    private val onFinished: (Boolean, String) -> Unit
) {
    private val store = VpnProfileStore(context)
    private val statusPrefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    private val pingPrefs = context.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE)
    private val diagnostics = DiagnosticsStore(context)
    private val scopedProfiles: List<VpnProfile> by lazy {
        val allowed = allowedProfileIdentities
        val storedProfiles = store.profiles()
        val currentIdentities = storedProfiles.mapTo(mutableSetOf()) { it.identity }
        storedProfiles.filter { it.matchesAnyStoredIdentity(allowed, currentIdentities) }
    }
    private fun log(message: String) { diagnostics.add("AUTO: $message") }

    fun run() {
        log("Запуск упрощённого AUTO mode=$mode")
        Thread({
            val initialState = statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
            val activeId = statusPrefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null)
            val original = runCatching {
                if (initialState == VentoVpnService.STATUS_CONNECTED && activeId != null)
                    store.profiles().firstOrNull { it.identity == activeId } ?: store.selected()
                else store.selected()
            }.getOrNull()
            var lastAttemptedIdentity: String? = null
            var switchedFromActive = false
            var ownsAttempt = false
            try {
                if (allowedProfileIdentities.isEmpty()) {
                    finish(false, "Откройте нужную подписку: AUTO работает только с её серверами.")
                    return@Thread
                }
                val autoDeadline = SystemClock.elapsedRealtime() + AUTO_TOTAL_BUDGET_MS
                val all = scopedProfiles
                if (all.isEmpty()) {
                    finish(false, "В выбранной подписке нет сохранённых серверов.")
                    return@Thread
                }

                val stateBeforeSearch = statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                if (stateBeforeSearch == VentoVpnService.STATUS_CONNECTED && switchFromActive) {
                    if (cancelled.get()) {
                        finish(false, "Автоподключение отменено.")
                        return@Thread
                    }
                    onProgress("Auto: переключаю текущий VPN…")
                    if (!stopAndWait()) {
                        finish(false, "Не удалось остановить текущий VPN. AUTO не запущен.")
                        return@Thread
                    }
                    switchedFromActive = true
                } else if (stateBeforeSearch !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                    finish(false, "Дождитесь завершения текущего подключения.")
                    return@Thread
                }

                // Fast, network-bound TCP pre-scan: one bounded parallel batch, no
                // per-profile sing-box startup/shutdown. This is only a ranking hint;
                // the normal VPN service remains the final protocol/connectivity test.
                val freshnessCutoff = System.currentTimeMillis() - PING_FRESHNESS_MS
                val physicalNetwork = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
                val tcpLatencies = if (physicalNetwork == null) {
                    log("Быстрый скан пропущен: физическая сеть не найдена")
                    emptyMap()
                } else {
                    onProgress("Auto: быстрый параллельный поиск ${all.size} серверов…")
                    scanTcpCandidates(all, physicalNetwork)
                }

                if (cancelled.get()) {
                    finish(false, "Автоподключение отменено.")
                    return@Thread
                }

                // A recent successful per-server proxy test is stronger than a raw TCP port check.
                // Keep every profile in the ranking so UDP-based protocols are not discarded.
                val ranked = all.withIndex().sortedWith(
                    compareByDescending<IndexedValue<VpnProfile>> {
                        val id = it.value.identity
                        val checked = pingPrefs.getLong("${id}:outbound_probe_checked_at", 0L)
                        checked >= freshnessCutoff &&
                            pingPrefs.getString("${id}:outbound_probe_result", "").orEmpty().contains("URLTest OK")
                    }.thenBy {
                        val id = it.value.identity
                        val checked = pingPrefs.getLong("${id}:outbound_probe_checked_at", 0L)
                        val latency = pingPrefs.getString("${id}:outbound_probe_result", "").orEmpty()
                            .substringBefore(" ").toLongOrNull()
                        if (checked >= freshnessCutoff) latency ?: Long.MAX_VALUE else Long.MAX_VALUE
                    }.thenBy {
                        val id = it.value.identity
                        val checked = pingPrefs.getLong("${id}:outbound_probe_checked_at", 0L)
                        if (checked >= freshnessCutoff &&
                            !pingPrefs.getString("${id}:outbound_probe_result", "").orEmpty().contains("URLTest OK")
                        ) 1 else 0
                    }.thenByDescending {
                        val id = it.value.identity
                        val checked = pingPrefs.getLong("${id}:https_checked_at", 0L)
                        checked >= freshnessCutoff &&
                            pingPrefs.getString("${id}:https_result", "").orEmpty().startsWith("HTTPS OK")
                    }.thenByDescending {
                        tcpLatencies.containsKey(it.value.identity)
                    }.thenBy {
                        tcpLatencies[it.value.identity] ?: Long.MAX_VALUE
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

                log("Быстрый TCP-скан: ${all.size}; TCP-ответили: ${tcpLatencies.size}; к реальному подключению: ${ranked.size}")

                var winner: VpnProfile? = null
                var lastFailure = "Подключение не удалось"
                var budgetExpired = false
                fun restoreOriginalSelectionIfUnchanged(): Boolean {
                    val currentIdentity = runCatching { store.selected()?.identity }.getOrNull()
                    if (currentIdentity == original?.identity || currentIdentity == lastAttemptedIdentity) {
                        return original?.let { runCatching { store.select(it); store.selected()?.identity == it.identity }.getOrDefault(false) } ?: false
                    }
                    log("Выбор пользователя изменён во время AUTO; сохраняю новый профиль вместо восстановления старого")
                    return false
                }
                for ((index, profile) in ranked.withIndex()) {
                    if (cancelled.get()) break
                    val remainingBudget = autoDeadline - SystemClock.elapsedRealtime()
                    if (remainingBudget <= 0L) {
                        budgetExpired = true
                        lastFailure = "Истёк общий лимит быстрого AUTO"
                        break
                    }
                    val ping = pingPrefs.getString(profile.identity, "").orEmpty()
                    onProgress("Auto: подключаю сервер ${index + 1}/${ranked.size} — ${profile.name}" +
                        if (ping.isNotBlank()) " · $ping" else "")
                    log("Попытка ${index + 1}/${ranked.size}: ${profile.name}, savedPing=$ping")
                    lastAttemptedIdentity = profile.identity
                    store.select(profile)
                    // Ignore a terminal state left by the previous candidate. The service
                    // publishes a fresh status timestamp when it accepts this start request.
                    val statusUpdatedAtBeforeStart = statusPrefs.getLong(VentoVpnService.KEY_UPDATED_AT, 0L)
                    if (cancelled.get()) break
                    ownsAttempt = true
                    context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                    val now = System.currentTimeMillis()
                    val proxyAt = pingPrefs.getLong("${profile.identity}:outbound_probe_checked_at", 0L)
                    val proxyOk = proxyAt >= now - PING_FRESHNESS_MS &&
                        pingPrefs.getString("${profile.identity}:outbound_probe_result", "").orEmpty().contains("URLTest OK")
                    val httpsAt = pingPrefs.getLong("${profile.identity}:https_checked_at", 0L)
                    val httpsOk = httpsAt >= now - PING_FRESHNESS_MS &&
                        pingPrefs.getString("${profile.identity}:https_result", "").orEmpty().startsWith("HTTPS OK")
                    val configuredTimeout = if (proxyOk || httpsOk) VERIFIED_ATTEMPT_TIMEOUT_MS else UNVERIFIED_ATTEMPT_TIMEOUT_MS
                    val attemptTimeout = minOf(configuredTimeout, remainingBudget)
                    log("Таймаут для ${profile.name}: ${attemptTimeout / 1000} с; proxyOk=$proxyOk; httpsOk=$httpsOk; общий лимит=${AUTO_TOTAL_BUDGET_MS / 1000} с")
                    val result = awaitAttempt(attemptTimeout, statusUpdatedAtBeforeStart, profile.identity)
                    if (SystemClock.elapsedRealtime() >= autoDeadline) budgetExpired = true
                    log("Результат ${profile.name}: $result")
                    if (cancelled.get()) {
                        log("Отмена получена во время попытки ${profile.name}; останавливаю туннель")
                        if (!stopAndWait()) lastFailure = "Отмена запрошена, но остановка туннеля не подтверждена"
                        break
                    }
                    if (budgetExpired) {
                        lastFailure = "Общий лимит быстрого AUTO исчерпан; результат последней попытки не принимается"
                        log("Общий deadline достигнут; отклоняю результат последней попытки и останавливаю туннель")
                        if (!stopAndWait()) {
                            lastFailure = "$lastFailure; остановка туннеля не подтверждена"
                        }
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
                    if (budgetExpired) {
                        lastFailure = "Общий лимит быстрого AUTO исчерпан; $lastFailure"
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
                    val restored = restoreOriginalSelectionIfUnchanged()
                    if (switchedFromActive && restored && !cancelled.get() &&
                        statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED) == VentoVpnService.STATUS_DISCONNECTED) {
                        onProgress("Auto: рабочий сервер не найден, восстанавливаю прежний…")
                        val stamp = statusPrefs.getLong(VentoVpnService.KEY_UPDATED_AT, 0L)
                        context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                        val rollback = awaitAttempt(UNVERIFIED_ATTEMPT_TIMEOUT_MS, stamp, original?.identity)
                        if (!cancelled.get() && rollback == VentoVpnService.STATUS_CONNECTED) {
                            finish(false, "AUTO не нашёл рабочий сервер. Прежнее соединение восстановлено.")
                            return@Thread
                        }
                        stopAndWait()
                    }
                    finish(false, if (cancelled.get()) "Автоподключение отменено."
                        else if (budgetExpired) "Быстрый AUTO завершил поиск за ${AUTO_TOTAL_BUDGET_MS / 60_000} мин. Рабочий сервер не найден. Последняя ошибка: $lastFailure"
                        else "Не удалось подключиться к лучшим серверам по сохранённым результатам Ping. Последняя ошибка: $lastFailure")
                }
            } catch (error: Throwable) {
                log("Исключение: ${error.javaClass.simpleName}: ${error.message ?: "без сообщения"}")
                if (ownsAttempt || switchedFromActive) runCatching { stopAndWait() }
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

    private fun scanTcpCandidates(
        profiles: List<VpnProfile>,
        network: android.net.Network
    ): Map<String, Long> {
        if (profiles.isEmpty()) return emptyMap()
        val workers = Executors.newFixedThreadPool(minOf(TCP_SCAN_WORKERS, profiles.size))
        return try {
            val tasks = profiles.map { profile ->
                Callable<Pair<String, Long>?> {
                    if (cancelled.get()) return@Callable null
                    val started = SystemClock.elapsedRealtime()
                    try {
                        val address = network.getAllByName(profile.server).firstOrNull()
                            ?: return@Callable null
                        network.socketFactory.createSocket().use { socket ->
                            socket.tcpNoDelay = true
                            socket.connect(
                                java.net.InetSocketAddress(address, profile.port),
                                TCP_CONNECT_TIMEOUT_MS
                            )
                        }
                        (profile.identity to (SystemClock.elapsedRealtime() - started).coerceAtLeast(1L))
                    } catch (_: Throwable) {
                        null
                    }
                }
            }
            val futures = workers.invokeAll(tasks, TCP_SCAN_TOTAL_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            val reachable = LinkedHashMap<String, Long>()
            futures.forEach { future ->
                if (!cancelled.get() && !future.isCancelled) {
                    runCatching { future.get() }.getOrNull()?.let { (identity, latency) ->
                        reachable[identity] = latency
                    }
                }
            }
            log("TCP pre-scan completed: ${reachable.size}/${profiles.size} reachable")
            reachable
        } finally {
            workers.shutdownNow()
        }
    }

    private fun awaitAttempt(timeoutMillis: Long, statusUpdatedAtBeforeStart: Long, expectedIdentity: String?): String {
        val deadline = SystemClock.elapsedRealtime() + timeoutMillis
        while (SystemClock.elapsedRealtime() < deadline) {
            if (cancelled.get()) return VentoVpnService.STATUS_FAILED
            val state = statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                ?: VentoVpnService.STATUS_DISCONNECTED
            val statusUpdatedAt = statusPrefs.getLong(VentoVpnService.KEY_UPDATED_AT, 0L)
            // FAILED may belong to the previous candidate. Accept terminal states only
            // after this start request has caused a new service status publication.
            if (statusUpdatedAt > statusUpdatedAtBeforeStart &&
                (state == VentoVpnService.STATUS_FAILED ||
                    (state == VentoVpnService.STATUS_CONNECTED &&
                        statusPrefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) == expectedIdentity))
            ) return state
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
        private const val MAX_AUTO_ATTEMPTS = 32
        // Rank the whole subscription, but bound sequential full-tunnel attempts.
        private const val AUTO_TOTAL_BUDGET_MS = 180_000L
        private const val PING_FRESHNESS_MS = 15L * 60L * 1000L
        private const val TCP_SCAN_WORKERS = 32
        private const val TCP_CONNECT_TIMEOUT_MS = 850
        private const val TCP_SCAN_TOTAL_TIMEOUT_MS = 10_000L
        private const val UNVERIFIED_ATTEMPT_TIMEOUT_MS = 30_000L
        private const val VERIFIED_ATTEMPT_TIMEOUT_MS = 40_000L
        private const val STOP_TIMEOUT_MS = 4_000L
        private const val POLL_MS = 300L

        fun start(
            context: Context,
            cancelled: AtomicBoolean = AtomicBoolean(false),
            mode: AutoConnectMode = AutoConnectMode.FAST,
            allowedProfileIdentities: Set<String>,
            switchFromActive: Boolean = false,
            onProgress: (String) -> Unit,
            onFinished: (Boolean, String) -> Unit
        ): AtomicBoolean {
            AutoConnectCoordinator(context.applicationContext, cancelled, mode, allowedProfileIdentities.toSet(), switchFromActive, onProgress, onFinished).run()
            return cancelled
        }
    }
}
