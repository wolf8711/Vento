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

    fun start(context: Context, profile: com.vento.vpn.core.profile.VpnProfile): Long = open(context, profile, null)

    @androidx.annotation.Keep
    fun icmpDelay(address: java.net.InetAddress, iface: String?, timeout: Int): Long {
        val executable = if (address is java.net.Inet6Address) "/system/bin/ping6" else "/system/bin/ping"
        val args = mutableListOf(executable, "-n", "-c", "1", "-W", ((timeout + 999) / 1000).toString())
        if (!iface.isNullOrBlank()) args.addAll(listOf("-I", iface))
        args.add(checkNotNull(address.hostAddress))
        val process = ProcessBuilder(args).redirectErrorStream(true).start()
        try {
            val output = process.inputStream.bufferedReader().use { it.readText() }
            check(process.waitFor() == 0)
            val time = Regex("time[=<]([0-9.,]+)").find(output)?.groupValues?.get(1) ?: error("ICMP")
            return time.replace(',', '.').toDouble().toLong().coerceAtLeast(1)
        } finally { process.destroy() }
    }

    fun measureHttp(context: Context, profile: com.vento.vpn.core.profile.VpnProfile, method: String,
                    localFixture: Boolean = false): Long {
        require(!localFixture || profile.server == "127.0.0.1")
        val probe = MethodProbe()
        val id = synchronized(lock) {
            check(active.get() == null)
            open(context, profile, probe)
        }
        try {
            val delay = probe.run(method, localFixture)
            check(owns(id))
            return delay
        } finally { stop(id) }
    }

    private fun open(context: Context, profile: com.vento.vpn.core.profile.VpnProfile, probe: MethodProbe?): Long = synchronized(lock) {
        check(!isVpnRunning(context)) { "VPN работает или запускается: проверка должна использовать активный туннель" }
        stopLocked()
        val app = context.applicationContext
        VentoLibboxRuntime.ensure(app)
        check(AndroidDefaultNetworkMonitor.findPhysicalNetwork(app) != null) {
            "Не обнаружена физическая сеть Wi-Fi/мобильной связи для проверки"
        }
        var server: CommandServer? = null
        var client: CommandClient? = null
        try {
            val platform = createPlatform(app)
            val commandServer = CommandServer(this, platform)
            server = commandServer
            commandServer.start()
            val config = VentoProbeConfig.create(profile, options = app.tunnelOptions(),
                detailedLogging = com.vento.vpn.core.diagnostics.DiagnosticsStore(app).detailedNativeLogs())
            commandServer.startOrReloadService(probe?.attach(config) ?: config, OverrideOptions())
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

    /** UI list checks never interrupt AUTO or another diagnostic session. */
    fun startIfIdle(context: Context, profile: com.vento.vpn.core.profile.VpnProfile): Long? = synchronized(lock) {
        if (active.get() != null || isVpnRunning(context)) null else start(context, profile)
    }

    fun owns(runId: Long): Boolean = active.get()?.let { it.id == runId && !it.cancelled.get() } == true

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
        VentoVpnService.reconcileOrphanedStatus(context)
        val prefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val status = prefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
            ?: VentoVpnService.STATUS_DISCONNECTED
        val desired = prefs.getBoolean(VentoVpnService.KEY_DESIRED, false)
        return vpnBlocksHeadlessProbe(status, desired, VentoVpnService.serviceLive)
    }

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
                "getInterfaces" -> LibboxPhysicalInterfaces.enumerate(context)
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

/** A short-lived authenticated HTTP inlet used only by an explicit GET or HEAD test. */
internal class MethodProbe {
    private val secret = java.util.UUID.randomUUID().toString()
    private val port = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }

    fun attach(raw: String): String {
        val user = org.json.JSONObject().put("username", "vento").put("password", secret)
        val inlet = org.json.JSONObject().put("type", "http").put("tag", "method-check")
            .put("listen", "127.0.0.1").put("listen_port", port)
            .put("users", org.json.JSONArray().put(user))
        return org.json.JSONObject(raw).put("inbounds", org.json.JSONArray().put(inlet)).toString()
    }

    /** The default route of the headless configuration is the single tested profile. */
    fun run(method: String, localFixture: Boolean): Long {
        require(method == "GET" || method == "HEAD")
        val host = if (localFixture) "192.0.2.1" else "www.gstatic.com"
        val token = android.util.Base64.encodeToString("vento:$secret".toByteArray(), android.util.Base64.NO_WRAP)
        val start = System.nanoTime()
        java.net.Socket().use { socket ->
            socket.soTimeout = 4000
            socket.connect(java.net.InetSocketAddress("127.0.0.1", port), 1000)
            val connect = "CONNECT $host:443 HTTP/1.1\r\nHost: $host:443\r\nProxy-Authorization: Basic $token\r\n\r\n"
            socket.getOutputStream().write(connect.toByteArray())
            val input = socket.getInputStream()
            val header = StringBuilder()
            while (!header.endsWith("\r\n\r\n")) {
                val b = input.read()
                check(b >= 0 && header.length < 8192)
                header.append(b.toChar())
            }
            check(header.toString().substringBefore("\r\n").split(' ').getOrNull(1) == "200")
            val channel = if (localFixture) socket else {
                val factory = javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
                (factory.createSocket(socket, host, 443, true) as javax.net.ssl.SSLSocket).apply {
                    soTimeout = 4000
                    sslParameters = sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                    startHandshake()
                }
            }
            channel.use { tls ->
                tls.getOutputStream().write("$method /generate_204 HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray())
                val status = tls.getInputStream().bufferedReader().readLine()
                check(status?.split(' ')?.getOrNull(1) == "204")
                return ((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(1)
            }
        }
    }
}
