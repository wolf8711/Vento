package com.vento.vpn.platform

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.util.Log
import com.vento.vpn.MainActivity
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.VlessProfileStore
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.VlessVpnProfile
import com.vento.vpn.core.routing.AppRoutingStore
import com.vento.vpn.core.protocol.vless.VlessWsHostMode
import com.vento.vpn.platform.VlessConnectivityCheck

/**
 * Android VPN lifecycle. sing-box/libbox owns the packet engine and the TUN
 * descriptor. The old hand-written TCP/DNS packet bridge is no longer started.
 *
 * Starts with DNS-only routing, verifies real VLESS/Reality traffic through
 * the local proxy, and enables IPv4/IPv6 default routes only after success.
 */
class VentoVpnService : VpnService() {
    @Volatile private var engine: SingBoxEngine? = null
    @Volatile private var starting = false
    @Volatile private var startGeneration = 0L
    @Volatile private var userRequestedStop = false
    @Volatile private var stopping = false
    @Volatile private var restartAfterStop = false
    private var reconnectAttempts = 0
    private val serviceHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private var reconnectRunnable: Runnable? = null
    private val lifecycleLock = Any()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val requestedAction = intent?.action ?: if (
            getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).getBoolean(KEY_DESIRED, false)
        ) ACTION_RECONNECT else null
        when (requestedAction) {
            ACTION_STOP -> {
                userRequestedStop = true
                getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_DESIRED, false).apply()
                cancelReconnect()
                if (!stopping) {
                    stopping = true
                    restartAfterStop = false
                    publishStatus(STATUS_CONNECTING, "Отключение VPN…")
                    // sing-box shutdown can block while native sockets and TUN are released.
                    // Never do that work on Android's service main thread.
                    Thread({
                        try {
                            stopEngine()
                            publishStatus(STATUS_DISCONNECTED, "VPN остановлен")
                            removeForegroundNotification()
                        } finally {
                            stopping = false
                            val restart = restartAfterStop && !userRequestedStop
                            restartAfterStop = false
                            stopSelf(startId)
                            if (restart) {
                                DiagnosticsStore(this).add("VPN: получена команда включения во время остановки; запускаю после освобождения TUN")
                                val restartIntent = Intent(this, VentoVpnService::class.java).setAction(ACTION_START)
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(restartIntent)
                                else startService(restartIntent)
                            }
                        }
                    }, "Vento-vpn-stop").start()
                }
                return START_NOT_STICKY
            }
            ACTION_START, ACTION_RECONNECT -> {
                if (requestedAction == ACTION_START) {
                    userRequestedStop = false
                    reconnectAttempts = 0
                    getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_DESIRED, true).apply()
                }
                if (stopping) {
                    // Preserve a fast OFF→ON tap without starting a second libbox/TUN instance.
                    restartAfterStop = true
                    return START_STICKY
                }
                if (userRequestedStop || starting || engine != null) return START_STICKY
                cancelReconnect()
                starting = true
                val requestGeneration = ++startGeneration
                publishStatus(STATUS_CONNECTING, "Запуск VPN…")
                startForeground(NOTIFICATION_ID, buildNotification("Проверка VLESS/Reality"))
                Thread({
                    try {
                        if (!isCurrentStart(requestGeneration)) return@Thread
                        val selectedProfile = VpnProfileStore(this).selected()
                            ?: throw IllegalStateException("Не выбран профиль VPN")

                        // Do not create the libbox command server or start a VLESS
                        // probe until Android exposes a real physical upstream.
                        val upstream = AndroidDefaultNetworkMonitor.awaitPhysicalInterface(this)
                            ?: throw IllegalStateException(
                                "Нет готовой физической сети Wi-Fi/мобильной связи: интерфейс, индекс или LinkProperties недоступны"
                            )
                        DiagnosticsStore(this).add(
                            "Физическая сеть до sing-box: ${upstream.diagnostic()}"
                        )

                        val diagnostics = DiagnosticsStore(this)
                        if (selectedProfile !is VlessVpnProfile) {
                            val appRouting = AppRoutingStore(this).load()
                            diagnostics.add(
                                "${selectedProfile.protocol}: ${selectedProfile.server}:${selectedProfile.port}; проверяю через sing-box"
                            )
                            val probeEngine = SingBoxEngine(this) {
                                runOnUiThread { handleUnexpectedEngineStop() }
                            }
                            synchronized(lifecycleLock) {
                                if (!isCurrentStart(requestGeneration)) return@Thread
                                engine = probeEngine
                                probeEngine.startProfile(selectedProfile, fullRoute = false, appRouting = appRouting)
                            }
                            try {
                                if (!AndroidDefaultNetworkMonitor.awaitPublishedInterface(10_000L)) {
                                    throw IllegalStateException("sing-box не подтвердил физический интерфейс")
                                }
                                val probe = VlessConnectivityCheck.run()
                                probeEngine.assertUpstreamSocketsProtected()
                                diagnostics.add(
                                    "${selectedProfile.protocol} проверка: DNS=${probe.dnsPassed}, TCP=${probe.tcpPassed}, TLS=${probe.tlsPassed}, HTTPS=${probe.httpStatus ?: "нет ответа"}"
                                )
                                check(probe.dnsPassed && probe.tcpPassed && probe.tlsPassed &&
                                    probe.httpStatus in 200..399 && probe.responseBytes > 0) {
                                    "${selectedProfile.protocol} не прошёл проверку TCP/DNS/TLS/HTTPS: ${probe.error ?: probe.failedStage}"
                                }
                            } finally {
                                probeEngine.stop()
                                synchronized(lifecycleLock) { if (engine === probeEngine) engine = null }
                            }
                            if (!isCurrentStart(requestGeneration)) return@Thread
                            val fullEngine = SingBoxEngine(this) {
                                runOnUiThread { handleUnexpectedEngineStop() }
                            }
                            synchronized(lifecycleLock) {
                                if (!isCurrentStart(requestGeneration)) return@Thread
                                engine = fullEngine
                                fullEngine.startProfile(selectedProfile, fullRoute = true, appRouting = appRouting)
                            }
                            if (!AndroidDefaultNetworkMonitor.awaitPublishedInterface(10_000L)) {
                                throw IllegalStateException("Полный TUN не подтвердил физический интерфейс")
                            }
                            val fullProbe = FullRouteConnectivityCheck.run()
                            fullEngine.assertUpstreamSocketsProtected()
                            diagnostics.add(
                                "${selectedProfile.protocol} полный TUN: DNS=${fullProbe.dnsPassed}, TCP=${fullProbe.tcpPassed}, TLS=${fullProbe.tlsPassed}, HTTPS=${fullProbe.httpStatus ?: "нет ответа"}"
                            )
                            if (!fullProbe.passed) {
                                stopEngine()
                                publishStatus(STATUS_FAILED, "Ошибка: ${selectedProfile.protocol} не передаёт трафик через TUN")
                                removeForegroundNotification()
                                stopSelf(startId)
                            } else {
                                diagnostics.add("${selectedProfile.protocol}: реальный HTTPS-трафик через полный TUN подтверждён")
                                publishStatus(STATUS_CONNECTED, "${selectedProfile.protocol} подключён · HTTPS проверен")
                                updateNotification("VPN подключён")
                            }
                            if (isCurrentStart(requestGeneration)) starting = false
                            return@Thread
                        }
                        val profile = selectedProfile.value
                        val appRouting = AppRoutingStore(this).load()
                        DiagnosticsStore(this).add("Маршрутизация приложений: режим=" + appRouting.mode + ", выбрано=" + appRouting.packages.size)
                        DiagnosticsStore(this).add(
                            "VLESS-профиль: ${profile.server}:${profile.port}, transport=${profile.network}, " +
                                "security=${profile.security}, flow=${profile.flow ?: "none"}, " +
                                "sni=${profile.serverName ?: "не задан"}, hostHeader=${if (profile.hostHeader.isNullOrBlank()) "нет" else "есть"}, " +
                                "path=${if (profile.path.isNullOrBlank()) "нет" else "есть"}, " +
                                "alpn=${profile.alpn.joinToString(",").ifBlank { "default" }}, fp=${profile.fingerprint ?: "default"}"
                        )
                        DiagnosticsStore(this).add(
                            "sing-box: запуск VLESS ${profile.network}/${profile.security}, flow=${profile.flow ?: "none"}"
                        )
                        val wsHostModes = if (profile.network == "ws" && profile.hostHeader.isNullOrBlank()) {
                            listOf(VlessWsHostMode.OMIT, VlessWsHostMode.SNI_FALLBACK)
                        } else {
                            listOf(VlessWsHostMode.PROFILE)
                        }
                        var selectedWsHostMode = VlessWsHostMode.PROFILE
                        var probe: VlessConnectivityCheck.Result? = null
                        var successfulProbe: VlessConnectivityCheck.Result? = null
                        for (mode in wsHostModes) {
                            if (!isCurrentStart(requestGeneration)) return@Thread
                            val modeLabel = when (mode) {
                                VlessWsHostMode.OMIT -> "A: без HTTP Host"
                                VlessWsHostMode.SNI_FALLBACK -> "B: Host из TLS SNI"
                                VlessWsHostMode.PROFILE -> "профильный Host"
                            }
                            diagnostics.add("WS Host A/B: запуск варианта $modeLabel")
                            val candidateEngine = SingBoxEngine(this) {
                                runOnUiThread { handleUnexpectedEngineStop() }
                            }
                            synchronized(lifecycleLock) {
                                if (!isCurrentStart(requestGeneration)) return@Thread
                                engine = candidateEngine
                                candidateEngine.start(
                                    profile,
                                    fullRoute = false,
                                    appRouting = appRouting,
                                    wsHostMode = mode
                                )
                            }
                            if (!isCurrentStart(requestGeneration)) {
                                candidateEngine.stop()
                                return@Thread
                            }
                            try {
                                if (!AndroidDefaultNetworkMonitor.awaitPublishedInterface(10_000L)) {
                                    throw IllegalStateException(
                                        "sing-box не подтвердил физический интерфейс; вариант $modeLabel отменён"
                                    )
                                }
                                diagnostics.add("WS Host A/B: проверка DNS, TCP, TLS и HTTPS — $modeLabel")
                                val currentProbe = VlessConnectivityCheck.run()
                                candidateEngine.assertUpstreamSocketsProtected()
                                probe = currentProbe
                                diagnostics.add(
                                    "WS Host A/B результат ($modeLabel): DNS=${currentProbe.dnsPassed}, " +
                                        "TCP=${currentProbe.tcpPassed}, TLS=${currentProbe.tlsPassed}, " +
                                        "HTTPS=${currentProbe.httpStatus ?: "нет ответа"}"
                                )
                                if (currentProbe.dnsPassed && currentProbe.tcpPassed &&
                                    currentProbe.tlsPassed && currentProbe.httpStatus in 200..399 &&
                                    currentProbe.responseBytes > 0) {
                                    if (successfulProbe == null) {
                                        selectedWsHostMode = mode
                                        successfulProbe = currentProbe
                                    }
                                    diagnostics.add("WS Host A/B: вариант $modeLabel прошёл проверку; лишний запуск второго варианта пропускаю")
                                    break
                                }
                            } finally {
                                candidateEngine.stop()
                                synchronized(lifecycleLock) {
                                    if (engine === candidateEngine) engine = null
                                }
                            }
                        }
                        val finalProbe = successfulProbe ?: probe
                            ?: throw IllegalStateException("Не удалось выполнить ни один вариант проверки VLESS")
                        diagnostics.add("WS Host A/B: выбран режим $selectedWsHostMode")
                        if (!isCurrentStart(requestGeneration)) return@Thread
                        val probeResult = finalProbe
                        if (probeResult.dnsPassed && probeResult.tcpPassed && probeResult.tlsPassed &&
                            probeResult.httpStatus in 200..399 && probeResult.responseBytes > 0) {
                            diagnostics.add("VLESS/Reality подтверждён; переключаюсь на полный маршрут IPv4/IPv6")
                            if (!isCurrentStart(requestGeneration)) return@Thread

                            val fullEngine = SingBoxEngine(this) {
                                runOnUiThread { handleUnexpectedEngineStop() }
                            }
                            synchronized(lifecycleLock) {
                                if (!isCurrentStart(requestGeneration)) return@Thread
                                engine = fullEngine
                                fullEngine.start(profile, fullRoute = true, appRouting = appRouting, wsHostMode = selectedWsHostMode)
                            }
                            if (!isCurrentStart(requestGeneration)) {
                                fullEngine.stop()
                                return@Thread
                            }
                            diagnostics.add("VPN: полный маршрут включён; проверяю системный DNS и реальный трафик приложения через TUN")
                            val fullProbe = FullRouteConnectivityCheck.run()
                            fullEngine.assertUpstreamSocketsProtected()
                            if (!isCurrentStart(requestGeneration)) {
                                fullEngine.stop()
                                return@Thread
                            }
                            diagnostics.add(
                                "Проверка полного TUN: DNS=${fullProbe.dnsPassed}, TCP=${fullProbe.tcpPassed}, TLS=${fullProbe.tlsPassed}, HTTPS=${fullProbe.httpStatus ?: "нет ответа"}, bytes=${fullProbe.responseBytes}"
                            )
                            if (fullProbe.passed) {
                                diagnostics.add("VPN: полный маршрут подтверждён реальным HTTPS-трафиком через TUN")
                                val tunCounters = TunTrafficStats.read()
                                if (tunCounters != null) {
                                    diagnostics.add(
                                        "Счётчики доступны (${tunCounters.sourceDescription}): ${tunCounters.interfaceName}, " +
                                            "RX=${tunCounters.receivedBytes}, TX=${tunCounters.transmittedBytes}"
                                    )
                                } else {
                                    diagnostics.add(
                                        "HTTPS через полный TUN подтверждён; счётчики Android для UID приложения недоступны"
                                    )
                                }
                                // Report exactly what was verified. TUN counter visibility is
                                // displayed separately and must not be implied by the HTTPS test.
                                publishStatus(
                                    STATUS_CONNECTED,
                                    if (tunCounters != null) "VPN подключён · HTTPS проверен"
                                    else "VPN подключён · HTTPS проверен; счётчики TUN недоступны"
                                )
                                updateNotification("VPN подключён")
                            } else {
                                diagnostics.add("VPN: полный маршрут не прошёл проверку; отключаю туннель")
                                if (fullProbe.error != null) diagnostics.add(
                                    "Проверка TUN: этап ${fullProbe.failedStage ?: "неизвестен"}; ${fullProbe.error}"
                                )
                                stopEngine()
                                publishStatus(STATUS_FAILED, "Ошибка: полный маршрут не передаёт трафик")
                                removeForegroundNotification()
                                stopSelf(startId)
                            }
                        } else {
                            diagnostics.add("VPN: полный маршрут НЕ включён — проверка VLESS не пройдена; тестовый TUN закрывается")
                            if (probeResult.error != null) diagnostics.add("VLESS: этап ${probeResult.failedStage ?: "неизвестен"}; ${probeResult.error}")
                            stopEngine()
                            publishStatus(STATUS_FAILED, "Не удалось подключиться: VLESS/Reality не прошёл проверку")
                            removeForegroundNotification()
                            stopSelf(startId)
                        }
                        if (isCurrentStart(requestGeneration)) starting = false
                    } catch (error: Exception) {
                        Log.e(TAG, "sing-box startup failed", error)
                        DiagnosticsStore(this).add(
                            "sing-box: ошибка запуска ${error.javaClass.simpleName}: ${error.message ?: "без описания"}"
                        )
                        stopEngine()
                        publishStatus(STATUS_FAILED, "Ошибка запуска VPN: ${error.message ?: error.javaClass.simpleName}")
                        removeForegroundNotification()
                        stopSelf(startId)
                        if (isCurrentStart(requestGeneration)) starting = false
                    }
                }, "Vento-sing-box-start").start()
            }
            else -> return START_NOT_STICKY
        }
        return START_STICKY
    }

    private fun handleUnexpectedEngineStop() {
        if (userRequestedStop) return
        DiagnosticsStore(this).add("sing-box: неожиданная остановка ядра; запускаю автоматическое переподключение")
        stopEngine()
        val attempt = ++reconnectAttempts
        val delayMillis = (2_000L shl (attempt - 1).coerceAtMost(4)).coerceAtMost(30_000L)
        val delaySeconds = delayMillis / 1_000L
        publishStatus(STATUS_CONNECTING, "Соединение потеряно · переподключение через ${delaySeconds} с")
        updateNotification("Переподключение через ${delaySeconds} с")
        DiagnosticsStore(this).add("Автопереподключение: попытка $attempt через ${delaySeconds} с")
        cancelReconnect()
        val task = Runnable {
            reconnectRunnable = null
            if (!userRequestedStop) {
                onStartCommand(Intent(this, VentoVpnService::class.java).setAction(ACTION_RECONNECT), 0, 0)
            }
        }
        reconnectRunnable = task
        serviceHandler.postDelayed(task, delayMillis)
    }

    private fun cancelReconnect() {
        reconnectRunnable?.let(serviceHandler::removeCallbacks)
        reconnectRunnable = null
    }

    private fun publishStatus(state: String, message: String) {
        getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit()
            .putString(KEY_STATE, state)
            .putString(KEY_MESSAGE, message)
            .putLong(KEY_UPDATED_AT, System.currentTimeMillis())
            .apply()
        sendBroadcast(Intent(ACTION_STATUS).setPackage(packageName)
            .putExtra(EXTRA_STATE, state).putExtra(EXTRA_MESSAGE, message))
    }

    private fun updateNotification(message: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification(message))
    }

    private fun runOnUiThread(action: () -> Unit) {
        android.os.Handler(mainLooper).post(action)
    }

    private fun isCurrentStart(generation: Long): Boolean = startGeneration == generation

    private fun stopEngine() {
        synchronized(lifecycleLock) {
            startGeneration++
            starting = false
            val current = engine
            engine = null
            try {
                current?.stop()
            } catch (error: Exception) {
                Log.w(TAG, "sing-box stop failed", error)
                DiagnosticsStore(this).add("sing-box: ошибка остановки ${error.javaClass.simpleName}")
            }
        }
    }

    private fun removeForegroundNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    override fun onBind(intent: Intent): IBinder? = super.onBind(intent)

    override fun onRevoke() {
        userRequestedStop = true
        getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_DESIRED, false).apply()
        cancelReconnect()
        stopEngine()
        publishStatus(STATUS_DISCONNECTED, "VPN разрешение отозвано системой")
        removeForegroundNotification()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopEngine()
        super.onDestroy()
    }

    private fun buildNotification(status: String): Notification {
        createNotificationChannel()
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, VentoVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Vento · sing-box")
                .setContentText(status)
                .setContentIntent(openApp)
                .addAction(Notification.Action.Builder(null, "Остановить", stop).build())
                .setOngoing(true)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Vento · sing-box")
                .setContentText(status)
                .setContentIntent(openApp)
                .setOngoing(true)
                .build()
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "VPN service",
                NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    companion object {
        const val ACTION_START = "com.vento.vpn.action.START_TUN"
        const val ACTION_STOP = "com.vento.vpn.action.STOP_TUN"
        const val ACTION_STATUS = "com.vento.vpn.action.STATUS"
        const val EXTRA_STATE = "state"
        const val EXTRA_MESSAGE = "message"
        const val STATUS_CONNECTING = "connecting"
        const val STATUS_CONNECTED = "connected"
        const val STATUS_FAILED = "failed"
        const val STATUS_DISCONNECTED = "disconnected"
        const val STATUS_PREFS = "vento_vpn_status"
        const val KEY_STATE = "state"
        const val KEY_MESSAGE = "message"
        const val KEY_UPDATED_AT = "updated_at"
        private const val KEY_DESIRED = "desired_connection"
        const val ACTION_RECONNECT = "com.vento.vpn.action.RECONNECT"
        private const val TAG = "VentoVpnService"
        private const val CHANNEL_ID = "vento_vpn"
        private const val NOTIFICATION_ID = 7101
    }
}
