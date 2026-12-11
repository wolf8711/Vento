package com.vento.vpn.platform

import android.content.Context
import android.os.Process
import android.util.Log
import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientHandler
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.ConnectionEvents
import io.nekohasekai.libbox.DnsQuery
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.LogIterator
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification
import io.nekohasekai.libbox.OutboundGroupIterator
import io.nekohasekai.libbox.OutboundGroupItemIterator
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.StatusMessage
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import java.lang.reflect.Proxy
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Exclusive, headless libbox owner used for per-outbound URL tests.
 * It is only allowed while Vento's VPN service is fully stopped.
 */
internal object VentoProbeSession : CommandServerHandler {
    data class Result(val delayMillis: Long, val error: String)

    private data class Active(
        val id: Long,
        val server: CommandServer,
        val client: CommandClient,
        val context: Context
    ) {
        val cancelled = AtomicBoolean(false)
        val clientClosed = AtomicBoolean(false)
        fun disconnect() {
            if (clientClosed.compareAndSet(false, true)) runCatching { client.disconnect() }
        }
    }

    private val lock = Any()
    private val ids = AtomicLong()
    private val active = AtomicReference<Active?>(null)
    private val clientHandler = object : CommandClientHandler {
        override fun connected() {}
        override fun disconnected(message: String) { Log.d(TAG, "probe client disconnected: $message") }
        override fun clearLogs() {}
        override fun setDefaultLogLevel(level: Int) {}
        override fun initializeClashMode(modeList: StringIterator?, currentMode: String?) {}
        override fun updateClashMode(newMode: String?) {}
        override fun writeLogs(messageList: LogIterator?) {}
        override fun writeStatus(message: StatusMessage?) {}
        override fun writeGroups(groups: OutboundGroupIterator?) {}
        override fun writeOutbounds(outbounds: OutboundGroupItemIterator?) {}
        override fun writeConnectionEvents(message: ConnectionEvents?) {}
        override fun writeDNSQuery(query: DnsQuery?) {}
    }

    fun start(context: Context, profile: com.vento.vpn.core.profile.VpnProfile): Long = synchronized(lock) {
        check(!isVpnRunning(context)) { "VPN работает или запускается: проверка должна использовать активный туннель" }
        stopLocked()
        val app = context.applicationContext
        VentoLibboxRuntime.ensure(app)
        val monitorListener = createInterfaceListener()
        AndroidDefaultNetworkMonitor.start(app, monitorListener)
        check(AndroidDefaultNetworkMonitor.awaitDefaultNetwork(8_000L) != null) {
            "Не обнаружена физическая сеть Wi-Fi/мобильной связи для проверки"
        }
        var server: CommandServer? = null
        var client: CommandClient? = null
        try {
            val platform = createPlatform(app)
            val commandServer = CommandServer(this, platform)
            server = commandServer
            commandServer.start()
            commandServer.startOrReloadService(VentoProbeConfig.create(profile), OverrideOptions())
            val commandClient = CommandClient(clientHandler, CommandClientOptions())
            client = commandClient
            commandClient.connect()
            val id = ids.incrementAndGet()
            active.set(Active(id, commandServer, commandClient, app))
            Log.i(TAG, "headless probe session started id=$id")
            id
        } catch (error: Throwable) {
            runCatching { client?.disconnect() }
            server?.let(::closeServer)
            AndroidDefaultNetworkMonitor.stop(app)
            throw error
        }
    }

    fun test(runId: Long, outboundTag: String = VentoProbeConfig.OUTBOUND_TAG, url: String, timeoutMillis: Int = 5_000): Result {
        val session = active.get() ?: return Result(0, "probe session not running")
        if (session.id != runId || session.cancelled.get()) return Result(0, "stale or cancelled probe run")
        return try {
            val result = session.client.urlTestOutbound(outboundTag, url, timeoutMillis)
            Result(result.delay.toLong(), result.error ?: "")
        } catch (error: Throwable) {
            Result(0, error.message ?: "urlTestOutbound failed")
        }
    }

    fun cancel(runId: Long) {
        val session = active.get() ?: return
        if (session.id == runId) {
            session.cancelled.set(true)
            session.disconnect()
        }
    }

    fun stop(runId: Long? = null) = synchronized(lock) {
        val current = active.get()
        if (runId != null && current?.id != runId) return@synchronized
        stopLocked()
    }

    private fun stopLocked() {
        val session = active.getAndSet(null)
        session?.let {
            it.cancelled.set(true)
            it.disconnect()
            closeServer(it.server)
            AndroidDefaultNetworkMonitor.stop(it.context)
        }
    }

    private fun closeServer(server: CommandServer) {
        val done = CountDownLatch(1)
        Thread({
            runCatching { server.close() }
            runCatching { server.closeService() }
            done.countDown()
        }, "Vento-probe-close").apply { isDaemon = true }.start()
        runCatching { done.await(3, TimeUnit.SECONDS) }
    }

    private fun isVpnRunning(context: Context): Boolean {
        val prefs = context.getSharedPreferences("vento_vpn_status", Context.MODE_PRIVATE)
        val status = prefs.getString("status", "") ?: ""
        val desired = prefs.getBoolean("desired_connected", false)
        return desired || status.contains("CONNECT", true) || status.contains("START", true) ||
            status.contains("STOP", true) || status.contains("CONNECTED", true)
    }

    private fun createInterfaceListener(): InterfaceUpdateListener =
        Proxy.newProxyInstance(InterfaceUpdateListener::class.java.classLoader,
            arrayOf(InterfaceUpdateListener::class.java)) { _, method, _ ->
            when (method.name) {
                "toString" -> "VentoProbeInterfaceListener"
                "hashCode" -> System.identityHashCode(this)
                "equals" -> false
                else -> null
            }
        } as InterfaceUpdateListener

    private fun createPlatform(context: Context): PlatformInterface =
        Proxy.newProxyInstance(PlatformInterface::class.java.classLoader,
            arrayOf(PlatformInterface::class.java)) { _, method, args ->
            when (method.name) {
                "localDNSTransport" -> VentoLocalDnsTransport
                "usePlatformAutoDetectInterfaceControl" -> true
                "autoDetectInterfaceControl" -> null
                "startDefaultInterfaceMonitor" -> {
                    val listener = args?.getOrNull(0) as? InterfaceUpdateListener
                    if (listener != null) AndroidDefaultNetworkMonitor.start(context, listener)
                    null
                }
                "closeDefaultInterfaceMonitor" -> {
                    AndroidDefaultNetworkMonitor.stop(context)
                    null
                }
                "findConnectionOwner" -> ConnectionOwner().apply { userId = Process.INVALID_UID }
                "getInterfaces" -> emptyNetworkInterfaces()
                "underNetworkExtension", "includeAllNetworks", "usePlatformShell", "usePlatformBridge" -> false
                "clearDNSCache", "registerMyInterface", "checkPlatformShell", "startNeighborMonitor",
                "closeNeighborMonitor", "sendNotification", "cancelNotification" -> null
                "readWIFIState" -> null
                "lookupUser" -> io.nekohasekai.libbox.PlatformUser()
                "lookupSFTPServer", "readSystemSSHHostKey", "tailscaleHostname" -> ""
                "openTun", "openShellSession", "createBridge" ->
                    throw UnsupportedOperationException("headless probe must not request TUN, shell or bridge")
                "toString" -> "VentoHeadlessProbePlatform"
                "hashCode" -> System.identityHashCode(this)
                "equals" -> false
                else -> defaultValue(method.returnType)
            }
        } as PlatformInterface

    private fun emptyNetworkInterfaces(): NetworkInterfaceIterator =
        Proxy.newProxyInstance(NetworkInterfaceIterator::class.java.classLoader,
            arrayOf(NetworkInterfaceIterator::class.java)) { _, method, _ ->
            when (method.name) {
                "hasNext" -> false
                "next" -> io.nekohasekai.libbox.NetworkInterface()
                "toString" -> "EmptyNetworkInterfaceIterator"
                else -> defaultValue(method.returnType)
            }
        } as NetworkInterfaceIterator

    private fun defaultValue(type: Class<*>): Any? = when (type) {
        java.lang.Boolean.TYPE -> false
        java.lang.Integer.TYPE -> 0
        java.lang.Long.TYPE -> 0L
        java.lang.Float.TYPE -> 0f
        java.lang.Double.TYPE -> 0.0
        java.lang.Short.TYPE -> 0.toShort()
        java.lang.Byte.TYPE -> 0.toByte()
        java.lang.Character.TYPE -> 0.toChar()
        else -> null
    }

    override fun serviceReload() {}
    override fun serviceStop() { Thread { stop() }.start() }
    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
    override fun setSystemProxyEnabled(isEnabled: Boolean) {}
    override fun connectSSHAgent(): Int = throw UnsupportedOperationException("SSH agent not supported")
    override fun triggerNativeCrash() {}
    override fun writeDebugMessage(message: String) { Log.d(TAG, message.take(400)) }

    private const val TAG = "VentoProbe"
}
