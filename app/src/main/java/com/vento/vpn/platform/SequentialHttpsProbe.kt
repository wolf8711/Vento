package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.Build
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import java.util.concurrent.atomic.AtomicBoolean

/** Runs one temporary VPN profile at a time. Never interrupts an already active VPN. */
object SequentialHttpsProbe {
    data class Outcome(val identity: String, val label: String, val checkedAt: Long)

    fun start(
        context: Context,
        candidates: List<VpnProfile>,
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
                candidates.forEachIndexed { index, profile ->
                    if (cancel.get()) return@forEachIndexed
                    publish("Сервер ${index + 1}/${candidates.size}: ${profile.name} — запуск VPN")
                    store.select(profile)
                    send(VentoVpnService.ACTION_START)
                    val started = await(setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_FAILED), 65_000L)
                    val checkedAt = System.currentTimeMillis()
                    val label = if (started == VentoVpnService.STATUS_CONNECTED) {
                        // STATUS_CONNECTED is published only after FullRouteConnectivityCheck
                        // proves DNS + TCP + TLS + HTTPS response through Android's real TUN.
                        // Do not run a second SOCKS-only probe here: it can fail independently
                        // (e.g. local SOCKS inbound/port) and falsely reject a working profile.
                        "HTTPS OK · полный TUN подтверждён сервисом"
                    } else {
                        "HTTPS FAIL · VPN не подключился${if (started == null) " за 65 с" else ""}"
                    }
                    pingPrefs.edit()
                        .putString("${profile.identity}:https_result", label)
                        .putLong("${profile.identity}:https_checked_at", checkedAt)
                        .apply()
                    outcomes += Outcome(profile.identity, label, checkedAt)
                    publish("Сервер ${index + 1}/${candidates.size}: $label; останавливаю тестовый туннель")
                    send(VentoVpnService.ACTION_STOP)
                    val stopped = await(setOf(VentoVpnService.STATUS_DISCONNECTED), 20_000L, ignoreCancel = true)
                    check(stopped == VentoVpnService.STATUS_DISCONNECTED || cancel.get()) {
                        "VPN не подтвердил остановку; следующие серверы не запускаются"
                    }
                }
            } catch (error: Exception) {
                publish("Сканирование остановлено: ${error.message ?: error.javaClass.simpleName}")
            } finally {
                if (state() != VentoVpnService.STATUS_DISCONNECTED) {
                    runCatching { send(VentoVpnService.ACTION_STOP) }
                    runCatching { await(setOf(VentoVpnService.STATUS_DISCONNECTED), 20_000L, ignoreCancel = true) }
                }
                runCatching { if (original != null) store.select(original) }
                onFinished(outcomes, cancel.get())
            }
        }, "Vento-sequential-https-probe").start()
        return cancel
    }
}
