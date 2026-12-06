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
import com.vento.vpn.platform.VlessConnectivityCheck

/**
 * Android VPN lifecycle. sing-box/libbox owns the packet engine and the TUN
 * descriptor. The old hand-written TCP/DNS packet bridge is no longer started.
 *
 * Initial rollout deliberately routes only DNS (1.1.1.1/32) through sing-box.
 * A full-device default route remains disabled until physical-device tests pass.
 */
class VentoVpnService : VpnService() {
    @Volatile private var engine: SingBoxEngine? = null
    @Volatile private var starting = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopEngine()
                removeForegroundNotification()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                if (starting || engine != null) return START_NOT_STICKY
                starting = true
                startForeground(NOTIFICATION_ID, buildNotification("Запуск sing-box"))
                Thread({
                    try {
                        val profile = VlessProfileStore(this).selected()
                            ?: throw IllegalStateException("Не выбран VLESS-профиль")
                        DiagnosticsStore(this).add(
                            "sing-box: запуск VLESS ${profile.network}/${profile.security}, flow=${profile.flow ?: "none"}"
                        )
                        val newEngine = SingBoxEngine(this) {
                            runOnUiThread {
                                DiagnosticsStore(this).add("sing-box: запрос остановки от ядра")
                                stopEngine()
                                removeForegroundNotification()
                                stopSelf()
                            }
                        }
                        engine = newEngine
                        newEngine.start(profile, fullRoute = false)
                        val diagnostics = DiagnosticsStore(this)
                        diagnostics.add("Проверка VLESS: выполняются DNS, TCP, TLS и HTTPS через локальный прокси")
                        val probe = VlessConnectivityCheck.run()
                        diagnostics.add("VLESS-проверка: DNS=${probe.dnsPassed}, TCP/Reality=${probe.tcpPassed}, TLS=${probe.tlsPassed}, HTTPS=${probe.httpStatus ?: "нет ответа"}")
                        if (probe.dnsPassed && probe.tcpPassed && probe.tlsPassed && probe.httpStatus == 200 && probe.responseBytes > 0) {
                            diagnostics.add("VLESS/Reality подтверждён; переключаюсь на полный маршрут IPv4/IPv6")
                            newEngine.stop()
                            val fullEngine = SingBoxEngine(this) {
                                runOnUiThread {
                                    DiagnosticsStore(this).add("sing-box: запрос остановки от ядра")
                                    stopEngine()
                                    removeForegroundNotification()
                                    stopSelf()
                                }
                            }
                            engine = fullEngine
                            fullEngine.start(profile, fullRoute = true)
                            diagnostics.add("VPN: включена маршрутизация всего трафика через VLESS")
                        } else {
                            diagnostics.add("VPN: полный маршрут НЕ включён — проверка VLESS не пройдена; оставлен DNS-only режим")
                            if (probe.error != null) diagnostics.add("VLESS: этап ${probe.failedStage ?: "неизвестен"}; ${probe.error}")
                        }
                        starting = false
                    } catch (error: Exception) {
                        Log.e(TAG, "sing-box startup failed", error)
                        DiagnosticsStore(this).add(
                            "sing-box: ошибка запуска ${error.javaClass.simpleName}: ${error.message ?: "без описания"}"
                        )
                        stopEngine()
                        removeForegroundNotification()
                        stopSelf(startId)
                        starting = false
                    }
                }, "Vento-sing-box-start").start()
            }
            else -> return START_NOT_STICKY
        }
        return START_NOT_STICKY
    }

    private fun runOnUiThread(action: () -> Unit) {
        android.os.Handler(mainLooper).post(action)
    }

    @Synchronized
    private fun stopEngine() {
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
        stopEngine()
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
        private const val TAG = "VentoVpnService"
        private const val CHANNEL_ID = "vento_vpn"
        private const val NOTIFICATION_ID = 7101
    }
}
