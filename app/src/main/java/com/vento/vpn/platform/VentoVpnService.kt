package com.vento.vpn.platform

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.vento.vpn.core.packet.IpPacketParser
import com.vento.vpn.core.packet.Ipv4TcpCodec
import com.vento.vpn.core.packet.VlessTcpPacketBridge
import com.vento.vpn.core.profile.VlessProfileStore
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.protocol.vless.SocketVlessConnectionFactory
import com.vento.vpn.core.protocol.vless.VlessTcpFlowDispatcher
import com.vento.vpn.MainActivity
import java.io.IOException
import java.net.Socket

/**
 * Owns the Android TUN descriptor lifecycle.
 *
 * The current route is deliberately limited to a private test address. This
 * prevents the unfinished engine from black-holing the device's default route.
 * No CONNECTED state is published: packet forwarding is not implemented yet.
 */
class VentoVpnService : VpnService() {
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetPump: TunPacketPump? = null
    private var flowDispatcher: VlessTcpFlowDispatcher? = null
    private var tcpBridge: VlessTcpPacketBridge? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                closeTun()
                removeForegroundNotification()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                startForeground(NOTIFICATION_ID, buildNotification())
                try {
                    establishTestTunnel()
                } catch (error: Exception) {
                    Log.e(TAG, "Unable to establish test TUN", error)
                    DiagnosticsStore(this).add("VPN: ошибка создания TUN (" + error.javaClass.simpleName + ")")
                    closeTun()
                    removeForegroundNotification()
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
            }
            else -> return START_NOT_STICKY
        }
        return START_NOT_STICKY
    }

    private fun establishTestTunnel() {
        closeTun()
        DiagnosticsStore(this).add("VPN: создание тестового TUN")
        val descriptor = Builder()
            .setSession("Vento · подготовка TUN")
            .setMtu(TUN_MTU)
            .addAddress(TUN_ADDRESS, 32)
            // Intentionally NOT a default route. The packet engine is not ready.
            .addRoute(TEST_ROUTE, 32)
            .establish() ?: throw IOException("Android не разрешил создать TUN-интерфейс")
        tunInterface = descriptor
        DiagnosticsStore(this).add("VPN: тестовый TUN создан; основной трафик не перенаправляется")
        // Selected profile and independent VLESS streams are owned by this service.
        // TCP SYN is not acknowledged until the bidirectional TUN bridge is ready.
        flowDispatcher = VlessTcpFlowDispatcher(
            profileProvider = { VlessProfileStore(this).selected() },
            connectionFactory = SocketVlessConnectionFactory(::protectSocket),
            onData = { key, data -> tcpBridge?.onUpstreamData(key, data) },
            onClosed = { key, error ->
                tcpBridge?.onUpstreamClosed(key, error)
                if (error != null) {
                    Log.w(TAG, "VLESS flow closed: " + error.message)
                    DiagnosticsStore(this).add("VLESS/TLS: ошибка потока (" + error.javaClass.simpleName + ")")
                } else {
                    DiagnosticsStore(this).add("VLESS/TLS: поток закрыт штатно")
                }
            },
            onReady = { key ->
                DiagnosticsStore(this).add("VLESS: upstream-соединение установлено")
                tcpBridge?.onUpstreamReady(key)
            }
        )
        tcpBridge = VlessTcpPacketBridge(
            openUpstream = { key -> flowDispatcher?.open(key) == true },
            writeUpstream = { key, data -> flowDispatcher?.send(key, data) == true },
            closeUpstream = { key -> flowDispatcher?.closeFlow(key) },
            halfCloseUpstream = { key -> flowDispatcher?.shutdownOutput(key) },
            emitPacket = { response ->
                try {
                    packetPump?.writePacket(response)
                } catch (error: IOException) {
                    Log.w(TAG, "Unable to write TCP response to TUN", error)
                }
            }
        )
        packetPump = TunPacketPump(
            descriptor = descriptor,
            onPacket = ::inspectTunPacket,
            onFailure = { error ->
                Log.e(TAG, "TUN reader stopped", error)
                DiagnosticsStore(this).add("TUN: ошибка чтения пакетов")
                closeTun()
                stopSelf()
            }
        ).also { it.start() }
    }

    /**
     * Must be called on every outbound socket before connect(), otherwise the
     * socket can be captured by this VPN and create a routing loop.
     */
    fun protectSocket(socket: Socket): Boolean = protect(socket)

    fun currentTunFileDescriptor(): ParcelFileDescriptor? = tunInterface

    private fun removeForegroundNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    /**
     * Reads IPv4/TCP packets from the test route and passes them through the
     * VLESS TCP bridge. The default route remains disabled until device-level
     * end-to-end verification is complete.
     */
    private fun inspectTunPacket(packet: ByteArray) {
        try {
            val info = IpPacketParser.parse(packet)
            if (info.version == 4 && info.protocol == 6) {
                tcpBridge?.onPacket(packet.copyOf(info.packetLength))
            }
        } catch (error: IllegalArgumentException) {
            // Invalid/unsupported packets are counted by the diagnostic log only;
            // never log packet payloads, UUIDs, or subscription data.
            Log.w(TAG, "Drop unsupported or malformed TUN packet: ${error.message}")
        }
    }

    private fun closeTun() {
        try {
            tcpBridge?.close()
        } finally {
            tcpBridge = null
        }
        try {
            flowDispatcher?.close()
        } finally {
            flowDispatcher = null
        }
        try {
            packetPump?.stop()
        } finally {
            packetPump = null
        }
        try {
            tunInterface?.close()
        } catch (_: IOException) {
            // Closing is best-effort and safe to repeat.
        } finally {
            tunInterface = null
        }
    }

    override fun onRevoke() {
        closeTun()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        closeTun()
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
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
                .setContentTitle("Vento")
                .setContentText("Подготовлен тестовый TUN · трафик ещё не маршрутизируется")
                .setContentIntent(openApp)
                .addAction(Notification.Action.Builder(null, "Остановить", stop).build())
                .setOngoing(true)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Vento")
                .setContentText("Подготовлен тестовый TUN · трафик ещё не маршрутизируется")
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
        private const val TUN_MTU = 1500
        private const val TUN_ADDRESS = "10.77.0.2"
        private const val TEST_ROUTE = "10.77.0.1"
    }
}
