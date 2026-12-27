package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.Build
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean
import java.util.UUID

/** Runs one temporary VPN profile at a time. Never interrupts an already active VPN. */
object SequentialHttpsProbe {
    data class Outcome(val identity: String, val label: String, val checkedAt: Long)
    private data class SpeedMeasurement(val mbps: Float?, val httpStatus: Int?, val bytes: Long, val elapsedMs: Long, val error: String?)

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
            val diagnostics = DiagnosticsStore(app)
            fun log(message: String) { diagnostics.add("HTTPS-PROBE: $message") }
            val statusPrefs = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
            val pingPrefs = app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE)
            val original = runCatching { store.selected() }.getOrNull()
            val probeSessionId = UUID.randomUUID().toString()
            val initialManualCommandGeneration = statusPrefs.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, 0L)
            var probeCommandGeneration = initialManualCommandGeneration
            var lastProbeSelection: String? = null
            val outcomes = mutableListOf<Outcome>()
            // Cleanup may stop only a tunnel started by this probe. A rejected
            // run must never send ACTION_STOP to the user's active VPN.
            var ownsTunnel = false
            fun state(): String = statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED) ?: VentoVpnService.STATUS_DISCONNECTED
            fun publish(value: String) { onProgress(value) }
            fun send(action: String) {
                val intent = Intent(app, VentoVpnService::class.java).setAction(action)
                    .putExtra(VentoVpnService.EXTRA_PROBE_SESSION_ID, probeSessionId)
                    .putExtra(VentoVpnService.EXTRA_PROBE_COMMAND_GENERATION, probeCommandGeneration)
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
                log("Старт: кандидатов=${candidates.size}, measureSpeed=$measureSpeed, stopAfterFirstSuccess=$stopAfterFirstSuccess")
                require(candidates.isNotEmpty()) { "Нет кандидатов для HTTPS-проверки" }
                require(candidates.size <= 5) { "За один проход разрешено не более 5 серверов" }
                require(state() == VentoVpnService.STATUS_DISCONNECTED || state() == VentoVpnService.STATUS_FAILED) {
                    "Сначала отключите действующий VPN; сканирование не прерывает активное соединение"
                }
                for ((index, profile) in candidates.withIndex()) {
                    if (cancel.get()) break
                    if (statusPrefs.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, 0L) != initialManualCommandGeneration) {
                        cancel.set(true)
                        break
                    }
                    require(state() == VentoVpnService.STATUS_DISCONNECTED || state() == VentoVpnService.STATUS_FAILED) {
                        "VPN был включён во время проверки; активное соединение не трогаю"
                    }
                    publish("Сервер ${index + 1}/${candidates.size}: ${profile.name} — запуск VPN")
                    log("Кандидат ${index + 1}/${candidates.size}: protocol=${profile.protocol}")
                    store.select(profile)
                    lastProbeSelection = profile.identity
                    check(store.selected()?.identity == profile.identity) { "Не удалось закрепить выбранный сервер для проверки" }
                    val attemptStartedAt = System.currentTimeMillis()
                    ownsTunnel = true
                    val startIntent = Intent(app, VentoVpnService::class.java)
                        .setAction(VentoVpnService.ACTION_START)
                        .putExtra(VentoVpnService.EXTRA_PROBE_SESSION_ID, probeSessionId)
                        .putExtra(VentoVpnService.EXTRA_PROBE_COMMAND_GENERATION, probeCommandGeneration)
                    if (Build.VERSION.SDK_INT >= 26) app.startForegroundService(startIntent) else app.startService(startIntent)
                    val observedState = await(setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_FAILED), connectTimeoutMs)
                    if (statusPrefs.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, 0L) != initialManualCommandGeneration) {
                        ownsTunnel = false
                        lastProbeSelection = null
                        cancel.set(true)
                        break
                    }
                    if (statusPrefs.getString(VentoVpnService.KEY_PROBE_CANCELLED_SESSION_ID, null) == probeSessionId) {
                        ownsTunnel = false
                        lastProbeSelection = null
                        cancel.set(true)
                        break
                    }
                    val activeProfileId = statusPrefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null)
                    val activeProbeOwner = statusPrefs.getString(VentoVpnService.KEY_ACTIVE_PROBE_SESSION_ID, null)
                    if (observedState == VentoVpnService.STATUS_CONNECTED &&
                        (activeProfileId != profile.identity || activeProbeOwner != probeSessionId)) {
                        // A manual connection may take over even to the same profile.
                        // A session token, not profile identity, decides who may stop this TUN.
                        // If our session token still owns the service, this is a probe-started
                        // tunnel for a profile that changed underneath us; finally may stop only
                        // that exact session. A manual takeover has a different/null owner.
                        ownsTunnel = activeProbeOwner == probeSessionId
                        lastProbeSelection = null
                        throw IllegalStateException("Проверка потеряла владение VPN; активное подключение оставлено без изменений")
                    }
                    val started = observedState
                    val checkedAt = System.currentTimeMillis()
                    log("Результат старта ${index + 1}/${candidates.size}: protocol=${profile.protocol}, state=${started ?: "timeout"}, elapsed=${checkedAt - attemptStartedAt}ms")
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
                        val measurement = measureDownloadMbps(app, profile.identity, probeSessionId)
                        val manualChange = statusPrefs.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, 0L) != initialManualCommandGeneration
                        val owner = statusPrefs.getString(VentoVpnService.KEY_ACTIVE_PROBE_SESSION_ID, null)
                        if (manualChange || owner != probeSessionId) {
                            ownsTunnel = !manualChange && owner == null && state() == VentoVpnService.STATUS_FAILED
                            if (!ownsTunnel) lastProbeSelection = null
                            cancel.set(true)
                            break
                        }
                        val speed = measurement.mbps
                        val speedAt = System.currentTimeMillis()
                        log("Замер ${index + 1}/${candidates.size}: protocol=${profile.protocol}, HTTP=${measurement.httpStatus ?: "нет"}, bytes=${measurement.bytes}, elapsed=${measurement.elapsedMs}ms, speed=${speed?.let { "%.2f".format(java.util.Locale.US, it) } ?: "не измерена"} Mbps, error_present=${measurement.error != null}")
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
                    log("HTTPS ${index + 1}/${candidates.size}: protocol=${profile.protocol}, result=$label")
                    outcomes += Outcome(profile.identity, label, checkedAt)
                    publish("Сервер ${index + 1}/${candidates.size}: $label; останавливаю тестовый туннель")
                    send(VentoVpnService.ACTION_STOP)
                    val stopped = await(setOf(VentoVpnService.STATUS_DISCONNECTED), 3_500L, ignoreCancel = true)
                    if (statusPrefs.getString(VentoVpnService.KEY_PROBE_CANCELLED_SESSION_ID, null) == probeSessionId) {
                        ownsTunnel = false
                        cancel.set(true)
                        break
                    }
                    log("Остановка тестового туннеля ${index + 1}/${candidates.size}: ${stopped ?: "timeout"}")
                    check(stopped == VentoVpnService.STATUS_DISCONNECTED || cancel.get()) {
                        "VPN не подтвердил остановку; следующие серверы не запускаются"
                    }
                    if (stopped == VentoVpnService.STATUS_DISCONNECTED) ownsTunnel = false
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
                if (ownsTunnel && state() != VentoVpnService.STATUS_DISCONNECTED) {
                    runCatching { send(VentoVpnService.ACTION_STOP) }
                    runCatching { await(setOf(VentoVpnService.STATUS_DISCONNECTED), 5_000L, ignoreCancel = true) }
                }
                // Do not overwrite a newer user selection made while this probe ran.
                if (lastProbeSelection != null && store.selected()?.identity == lastProbeSelection) {
                    runCatching { if (original != null) store.select(original) }
                }
                log("Завершение: outcomes=${outcomes.size}, cancelled=${cancel.get()}")
                onFinished(outcomes, cancel.get())
            }
        }, "Vento-sequential-https-probe").start()
        return cancel
    }

    /** Downloads up to 512 KiB through the active VPN, with a short hard time budget.
     * Partial transfers are useful too: a slow but working server must not stall Auto
     * for ~40 seconds or be discarded just because the full payload did not finish.
     */
    private fun measureDownloadMbps(context: Context, profileId: String, probeSessionId: String): SpeedMeasurement {
        val lease = VentoVpnService.ownVpnRequestLease(context, profileId, probeSessionId)
            ?: return SpeedMeasurement(null, null, 0, 0, "Сеть тестового VPN недоступна")
        val connection = runCatching {
            lease.network.openConnection(URL("https://speed.cloudflare.com/__down?bytes=524288"),
                java.net.Proxy.NO_PROXY) as HttpURLConnection
        }.getOrElse { return SpeedMeasurement(null, null, 0, 0, "Не удалось открыть соединение через тестовый VPN") }
        val startedAt = System.nanoTime()
        var total = 0L
        var code: Int? = null
        var failure: String? = null
        return try {
            connection.connectTimeout = 1_800
            connection.readTimeout = 1_200
            connection.requestMethod = "GET"
            connection.useCaches = false
            connection.setRequestProperty("Cache-Control", "no-cache")
            connection.setRequestProperty("Accept-Encoding", "identity")
            check(lease.isCurrent()) { "Тестовый VPN изменился" }
            val responseCode = connection.responseCode
            code = responseCode
            if (responseCode !in 200..299) {
                failure = "HTTP $responseCode"
            } else {
                val deadline = startedAt + 2_500_000_000L
                val buffer = ByteArray(16 * 1024)
                connection.inputStream.use { input ->
                    while (total < 524_288L && System.nanoTime() < deadline) {
                        check(lease.isCurrent()) { "Тестовый VPN изменился" }
                        val count = input.read(buffer, 0, minOf(buffer.size.toLong(), 524_288L - total).toInt())
                        if (count < 0) break
                        total += count
                    }
                }
            }
            check(lease.isCurrent()) { "Тестовый VPN изменился" }
            val elapsedMs = ((System.nanoTime() - startedAt).coerceAtLeast(1L) / 1_000_000L)
            val speed = if (code != null && code in 200..299 && total >= 64L * 1024L) {
                ((total * 8.0 / (elapsedMs / 1000.0)) / 1_000_000.0).toFloat()
            } else null
            if (speed == null && failure == null) {
                failure = if (total < 64L * 1024L) "меньше 64 KiB получено" else "скорость не рассчитана"
            }
            SpeedMeasurement(speed, code, total, elapsedMs, failure)
        } catch (error: Exception) {
            val elapsedMs = ((System.nanoTime() - startedAt).coerceAtLeast(1L) / 1_000_000L)
            failure = "${error.javaClass.simpleName}: ${error.message ?: "без сообщения"}"
            SpeedMeasurement(null, code, total, elapsedMs, failure)
        } finally {
            connection.disconnect()
        }
    }
}
