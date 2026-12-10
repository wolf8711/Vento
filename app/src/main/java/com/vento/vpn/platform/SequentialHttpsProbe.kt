package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.Build
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean

/** Runs one temporary VPN profile at a time. Never interrupts an already active VPN. */
object SequentialHttpsProbe {
    data class Outcome(val identity: String, val label: String, val checkedAt: Long)

    fun start(
        context: Context,
        candidates: List<VpnProfile>,
        measureSpeed: Boolean = true,
        stopAfterFirstSuccess: Boolean = true,
        connectTimeoutMs: Long = 35_000L,
        onProgress: (String) -> Unit,
        onFinished: (List<Outcome>, Boolean) -> Unit
    ): AtomicBoolean {
        val app = context.applicationContext
        val cancel = AtomicBoolean(false)
        Thread({
            val store = VpnProfileStore(app)
            val statusPrefs = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
            val pingPrefs = app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE)
            val original = runCatching { store.selected() }.getOrNull()
            val outcomes = mutableListOf<Outcome>()
            fun state(): String = statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED) ?: VentoVpnService.STATUS_DISCONNECTED
            fun publish(value: String) { onProgress(value) }
            fun send(action: String) {
                val intent = Intent(app, VentoVpnService::class.java).setAction(action)
                if (Build.VERSION.SDK_INT >= 26 && action == VentoVpnService.ACTION_START) app.startForegroundService(intent)
                else app.startService(intent)
            }
            fun await(states: Set<String>, timeoutMs: Long, ignoreCancel: Boolean = false): String? {
                val until = System.currentTimeMillis() + timeoutMs
                while (System.currentTimeMillis() < until && (ignoreCancel || !cancel.get())) {
                    val current = state()
                    if (current in states) return current
                    Thread.sleep(250L)
                }
                return null
            }
            try {
                require(candidates.isNotEmpty()) { "Нет кандидатов для HTTPS-проверки" }
                require(candidates.size <= 5) { "За один проход разрешено не более 5 серверов" }
                require(state() == VentoVpnService.STATUS_DISCONNECTED || state() == VentoVpnService.STATUS_FAILED) {
                    "Сначала отключите действующий VPN; сканирование не прерывает активное соединение"
                }
                for ((index, profile) in candidates.withIndex()) {
                    if (cancel.get()) break
                    publish("Сервер ${index + 1}/${candidates.size}: ${profile.name} — запуск VPN")
                    store.select(profile)
                    send(VentoVpnService.ACTION_START)
                    val started = await(setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_FAILED), connectTimeoutMs)
                    val checkedAt = System.currentTimeMillis()
                    val label = if (started == VentoVpnService.STATUS_CONNECTED) {
                        // CONNECTED means real DNS/TCP/TLS/HTTPS traffic has passed through full TUN.
                        "HTTPS OK · полный TUN подтверждён сервисом"
                    } else {
                        "HTTPS FAIL · VPN не подключился${if (started == null) " за ${connectTimeoutMs / 1000} с" else ""}"
                    }
                    pingPrefs.edit()
                        .putString("${profile.identity}:https_result", label)
                        .putLong("${profile.identity}:https_checked_at", checkedAt)
                        .apply()
                    if (started == VentoVpnService.STATUS_CONNECTED && !cancel.get() && measureSpeed) {
                        publish("Сервер ${index + 1}/${candidates.size}: HTTPS OK · измеряю скорость загрузки…")
                        val speed = measureDownloadMbps()
                        val speedAt = System.currentTimeMillis()
                        pingPrefs.edit()
                            .putFloat("${profile.identity}:speed_mbps", speed ?: 0f)
                            .putLong("${profile.identity}:speed_checked_at", speedAt)
                            .putString("${profile.identity}:speed_result",
                                if (speed != null) "SPEED OK · ${"%.2f".format(java.util.Locale.US, speed)} Мбит/с"
                                else "SPEED FAIL · тест загрузки не завершён")
                            .apply()
                        publish(if (speed != null) {
                            "Сервер ${index + 1}/${candidates.size}: ${"%.2f".format(java.util.Locale.US, speed)} Мбит/с"
                        } else {
                            "Сервер ${index + 1}/${candidates.size}: HTTPS работает, скорость измерить не удалось"
                        })
                    } else {
                        pingPrefs.edit()
                            .putFloat("${profile.identity}:speed_mbps", 0f)
                            .putLong("${profile.identity}:speed_checked_at", checkedAt)
                            .putString("${profile.identity}:speed_result", "SPEED SKIP · HTTPS не пройден")
                            .apply()
                    }
                    outcomes += Outcome(profile.identity, label, checkedAt)
                    publish("Сервер ${index + 1}/${candidates.size}: $label; останавливаю тестовый туннель")
                    send(VentoVpnService.ACTION_STOP)
                    val stopped = await(setOf(VentoVpnService.STATUS_DISCONNECTED), 5_000L, ignoreCancel = true)
                    check(stopped == VentoVpnService.STATUS_DISCONNECTED || cancel.get()) {
                        "VPN не подтвердил остановку; следующие серверы не запускаются"
                    }
                    // Full-route CONNECTED is the acceptance criterion. Do not start
                    // another profile after finding a working one; the coordinator will
                    // reconnect only this winner after the temporary tunnel is closed.
                    if (started == VentoVpnService.STATUS_CONNECTED && stopAfterFirstSuccess) {
                        publish("Найден рабочий сервер ${profile.name}; дальнейший перебор остановлен")
                        break
                    }
                }
            } catch (error: Exception) {
                publish("Сканирование остановлено: ${error.message ?: error.javaClass.simpleName}")
            } finally {
                if (state() != VentoVpnService.STATUS_DISCONNECTED) {
                    runCatching { send(VentoVpnService.ACTION_STOP) }
                    runCatching { await(setOf(VentoVpnService.STATUS_DISCONNECTED), 5_000L, ignoreCancel = true) }
                }
                runCatching { if (original != null) store.select(original) }
                onFinished(outcomes, cancel.get())
            }
        }, "Vento-sequential-https-probe").start()
        return cancel
    }

    /** Downloads up to 1 MiB through the active VPN, with a hard time budget.
     * Partial transfers are useful too: a slow but working server must not stall Auto
     * for ~40 seconds or be discarded just because the full payload did not finish.
     */
    private fun measureDownloadMbps(): Float? {
        val connection = (URL("https://speed.cloudflare.com/__down?bytes=1048576").openConnection() as HttpURLConnection)
        return try {
            connection.connectTimeout = 4_000
            connection.readTimeout = 2_500
            connection.requestMethod = "GET"
            connection.useCaches = false
            connection.setRequestProperty("Cache-Control", "no-cache")
            connection.setRequestProperty("Accept-Encoding", "identity")
            val startedAt = System.nanoTime()
            val deadline = startedAt + 8_000_000_000L
            val code = connection.responseCode
            if (code !in 200..299) return null
            var total = 0L
            val buffer = ByteArray(16 * 1024)
            connection.inputStream.use { input ->
                while (total < 524_288L && System.nanoTime() < deadline) {
                    val count = input.read(buffer, 0, minOf(buffer.size.toLong(), 524_288L - total).toInt())
                    if (count < 0) break
                    total += count
                }
            }
            val elapsedSeconds = (System.nanoTime() - startedAt).coerceAtLeast(1L) / 1_000_000_000.0
            if (total < 32L * 1024L) null else ((total * 8.0 / elapsedSeconds) / 1_000_000.0).toFloat()
        } catch (_: Exception) {
            null
        } finally {
            connection.disconnect()
        }
    }
}
