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
 * Sequential Auto connection: only profiles with fresh successful TCP and
 * HTTPS prechecks are attempted. A candidate is accepted only when the VPN
 * service reports CONNECTED after its full-TUN validation.
 */
class AutoConnectCoordinator private constructor(
    private val context: Context,
    private val cancelled: AtomicBoolean,
    private val onProgress: (String) -> Unit,
    private val onFinished: (Boolean, String) -> Unit
) {
    private val store = VpnProfileStore(context)
    private val statusPrefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    private val pingPrefs = context.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE)
    private val diagnostics = DiagnosticsStore(context)
    private fun log(message: String) { diagnostics.add("AUTO: $message") }

    fun run() {
        log("Запуск координатора")
        Thread({
            val original = runCatching { store.selected() }.getOrNull()
            try {
                log("Профилей загружено: ${store.profiles().size}")
                var candidates = eligibleProfiles()
                log("Готовых TCP+HTTPS кандидатов: ${candidates.size}")
                if (candidates.isEmpty()) {
                    val allTcpCandidates = tcpEligibleProfiles()
                    log("Свежих успешных TCP кандидатов: ${allTcpCandidates.size}")
                    if (allTcpCandidates.isEmpty()) {
                        finish(false, "Нет серверов с успешным свежим TCP-пингом. Сначала обновите проверку серверов.")
                        return@Thread
                    }
                    if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                        finish(false, "Для первичной HTTPS-проверки отключите активный VPN. Текущее соединение не прерывал.")
                        return@Thread
                    }
                    // Walk the complete TCP-ranked list in small batches. Each probe starts
                    // one VPN tunnel, validates full-TUN HTTPS, then confirms STOP before
                    // the next profile. Stop early only after at least one HTTPS OK.
                    val batches = allTcpCandidates.chunked(MAX_HTTPS_CANDIDATES)
                    for ((batchIndex, batch) in batches.withIndex()) {
                        if (cancelled.get()) break
                        onProgress("Auto: HTTPS-группа " + (batchIndex + 1) + "/" + batches.size + " · серверов " + batch.size)
                        log("HTTPS batch " + (batchIndex + 1) + "/" + batches.size + ", candidates=" + batch.size)
                        val completed = CountDownLatch(1)
                        val probeCancel = SequentialHttpsProbe.start(
                            context,
                            batch,
                            onProgress = onProgress,
                            onFinished = { _, _ -> completed.countDown() }
                        )
                        while (!completed.await(POLL_MS, TimeUnit.MILLISECONDS)) {
                            if (cancelled.get()) probeCancel.set(true)
                        }
                        if (cancelled.get()) break
                        candidates = eligibleProfiles()
                        log("После HTTPS-группы " + (batchIndex + 1) + ": пригодных кандидатов=" + candidates.size)
                        if (candidates.isNotEmpty()) break
                    }
                    if (cancelled.get()) {
                        val stopped = stopAndWait()
                        original?.let { store.select(it) }
                        finish(false, if (stopped) "Автоподключение отменено; исходный сервер восстановлен."
                            else "Отмена: не удалось подтвердить остановку туннеля. Перебор прекращён.")
                        return@Thread
                    }
                    log("После полного перебора TCP-кандидатов пригодных HTTPS: " + candidates.size)
                }
                if (candidates.isEmpty()) {
                    finish(false, "Первые TCP-кандидаты не прошли HTTPS-проверку. Попробуйте обновить список или повторить Auto.")
                    return@Thread
                }
                onProgress("Auto: подтверждённых кандидатов — ${candidates.size}")
                for ((index, profile) in candidates.withIndex()) {
                    if (cancelled.get()) {
                        val stopped = stopAndWait()
                        original?.let { store.select(it) }
                        finish(false, if (stopped) "Автоподключение отменено; исходный сервер восстановлен."
                            else "Отмена: не удалось подтвердить остановку туннеля. Перебор прекращён.")
                        return@Thread
                    }
                    onProgress("Auto ${index + 1}/${candidates.size}: ${profile.name} · запуск и проверка полного TUN…")
                    log("Кандидат ${index + 1}/${candidates.size}: ${profile.name}")
                    store.select(profile)
                    statusPrefs.edit()
                        .putString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        .putString(VentoVpnService.KEY_MESSAGE, "Подготовка Auto")
                        .apply()
                    context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                    val result = awaitAttempt()
                    log("Результат ${profile.name}: $result")
                    if (result == VentoVpnService.STATUS_CONNECTED) {
                        finish(true, "Подключено: ${profile.name}. Полный TUN и HTTPS подтверждены.")
                        return@Thread
                    }
                    if (cancelled.get()) {
                        val stopped = stopAndWait()
                        original?.let { store.select(it) }
                        finish(false, if (stopped) "Автоподключение отменено; исходный сервер восстановлен."
                            else "Отмена: не удалось подтвердить остановку туннеля. Перебор прекращён.")
                        return@Thread
                    }
                    val message = statusPrefs.getString(VentoVpnService.KEY_MESSAGE, "Проверка не пройдена")
                    onProgress("Сервер ${profile.name} не прошёл полный TUN: $message · отключаю перед следующим")
                    if (!stopAndWait()) {
                        finish(false, "Не удалось подтвердить остановку туннеля. Перебор прекращён для безопасности.")
                        return@Thread
                    }
                }
                original?.let { store.select(it) }
                finish(false, "Все ${candidates.size} кандидатов не прошли проверку полного TUN. Исходный сервер восстановлен.")
            } catch (error: Throwable) {
                log("Исключение: ${error.javaClass.simpleName}: ${error.message ?: "без сообщения"}")
                val stopped = runCatching { stopAndWait() }.getOrDefault(false)
                original?.let { runCatching { store.select(it) } }
                finish(false, if (stopped) "Ошибка Auto: ${error.message ?: error.javaClass.simpleName}"
                    else "Ошибка Auto; остановка туннеля не подтверждена: ${error.message ?: error.javaClass.simpleName}")
            }
        }, "Vento-auto-connect").start()
    }

    private fun tcpEligibleProfiles(): List<VpnProfile> {
        val freshAfter = System.currentTimeMillis() - FRESH_MS
        return store.profiles().mapNotNull { profile ->
            val checkedAt = pingPrefs.getLong("${profile.identity}:checked_at", 0L)
            val result = pingPrefs.getString(profile.identity, "").orEmpty()
            val latency = result.substringBefore(" ").toLongOrNull()
            val successes = Regex("""·\s*(\d+)\s*/\s*(\d+)""").find(result)?.groupValues?.get(1)?.toIntOrNull() ?: 0
            if (checkedAt >= freshAfter && latency != null && successes > 0) profile to latency else null
        }.sortedBy { it.second }.map { it.first }
    }

    private fun eligibleProfiles(): List<VpnProfile> {
        val freshAfter = System.currentTimeMillis() - FRESH_MS
        return tcpEligibleProfiles().mapNotNull { profile ->
            val httpsAt = pingPrefs.getLong("${profile.identity}:https_checked_at", 0L)
            val https = pingPrefs.getString("${profile.identity}:https_result", "").orEmpty()
            val latency = pingPrefs.getString(profile.identity, "").orEmpty().substringBefore(" ").toLongOrNull()
            if (httpsAt >= freshAfter && https.startsWith("HTTPS OK") && latency != null) profile to latency else null
        }.sortedBy { it.second }.map { it.first }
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
        private const val MAX_HTTPS_CANDIDATES = 5
        private const val ATTEMPT_TIMEOUT_MS = 60_000L
        private const val STOP_TIMEOUT_MS = 12_000L
        private const val POLL_MS = 300L

        fun start(
            context: Context,
            cancelled: AtomicBoolean = AtomicBoolean(false),
            onProgress: (String) -> Unit,
            onFinished: (Boolean, String) -> Unit
        ): AtomicBoolean {
            AutoConnectCoordinator(context.applicationContext, cancelled, onProgress, onFinished).run()
            return cancelled
        }
    }
}
