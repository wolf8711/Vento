package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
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

    fun run() {
        Thread({
            val original = runCatching { store.selected() }.getOrNull()
            try {
                val candidates = eligibleProfiles()
                if (candidates.isEmpty()) {
                    finish(false, "Нет подходящих серверов: нужны успешные TCP и HTTPS-проверки не старше 15 минут.")
                    return@Thread
                }
                onProgress("Auto: найдено кандидатов — ${candidates.size}")
                for ((index, profile) in candidates.withIndex()) {
                    if (cancelled.get()) {
                        val stopped = stopAndWait()
                        original?.let { store.select(it) }
                        finish(false, if (stopped) "Автоподключение отменено; исходный сервер восстановлен."
                            else "Отмена: не удалось подтвердить остановку туннеля. Перебор прекращён.")
                        return@Thread
                    }
                    onProgress("Auto ${index + 1}/${candidates.size}: ${profile.name} · запуск и проверка полного TUN…")
                    store.select(profile)
                    statusPrefs.edit()
                        .putString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        .putString(VentoVpnService.KEY_MESSAGE, "Подготовка Auto")
                        .apply()
                    context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                    val result = awaitAttempt()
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
            } catch (error: Exception) {
                val stopped = runCatching { stopAndWait() }.getOrDefault(false)
                original?.let { runCatching { store.select(it) } }
                finish(false, if (stopped) "Ошибка Auto: ${error.message ?: error.javaClass.simpleName}"
                    else "Ошибка Auto; остановка туннеля не подтверждена: ${error.message ?: error.javaClass.simpleName}")
            }
        }, "Vento-auto-connect").start()
    }

    private fun eligibleProfiles(): List<VpnProfile> {
        val now = System.currentTimeMillis()
        val freshAfter = now - FRESH_MS
        return store.profiles().mapNotNull { profile ->
            val tcpAt = pingPrefs.getLong("${profile.identity}:checked_at", 0L)
            val tcp = pingPrefs.getString(profile.identity, "").orEmpty()
            val latency = tcp.substringBefore(" ").toLongOrNull()
            val tcpOk = tcpAt >= freshAfter && latency != null &&
                (tcp.endsWith("TCP") || tcp.endsWith("1/2 TCP") || tcp.endsWith("2/3 TCP") || tcp.endsWith("3/3 TCP"))
            val httpsAt = pingPrefs.getLong("${profile.identity}:https_checked_at", 0L)
            val https = pingPrefs.getString("${profile.identity}:https_result", "").orEmpty()
            if (tcpOk && httpsAt >= freshAfter && https.startsWith("HTTPS OK")) profile to latency!! else null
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
        onFinished(success, message)
    }

    companion object {
        private const val FRESH_MS = 15L * 60L * 1000L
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
