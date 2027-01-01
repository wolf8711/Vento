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
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import com.vento.vpn.core.profile.VpnProfile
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
        val context: Context,
        val monitorOwner: Any,
        val monitorLive: AtomicBoolean,
        val methodProbes: List<MethodProbe> = emptyList()
    ) {
        val cancelled = AtomicBoolean(false)
        val clientClosed = AtomicBoolean(false)
        fun disconnect() {
            methodProbes.forEach { it.close() }
            if (clientClosed.compareAndSet(false, true)) runCatching { client.disconnect() }
        }
    }

    private val lock = Any()
    // Never let a delayed JNI teardown share command.sock with a future owner.
    // Access only under lock.
    private var closing: CountDownLatch? = null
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
    fun icmpDelay(address: java.net.InetAddress, iface: String?, timeout: Int): Long =
        icmpDelay(address, iface, timeout) { false }

    /** Explicitly bound kernel echo; never fall back to another interface or TCP. */
    fun icmpDelay(address: java.net.InetAddress, iface: String?, timeout: Int,
                  cancelled: () -> Boolean): Long {
        require(!iface.isNullOrBlank() && android.system.Os.if_nametoindex(iface) > 0) { "ICMP: no physical interface" }
        require(timeout > 0)
        fun checkCurrent() {
            if (cancelled() || Thread.currentThread().isInterrupted)
                throw java.io.InterruptedIOException("ICMP cancelled")
        }
        checkCurrent()
        val executable = if (address is java.net.Inet6Address) "/system/bin/ping6" else "/system/bin/ping"
        val args = listOf(executable, "-n", "-c", "1", "-W", ((timeout + 999) / 1000).toString(),
            "-I", iface, checkNotNull(address.hostAddress))
        val deadline = android.os.SystemClock.elapsedRealtime() + timeout
        val process = ProcessBuilder(args).redirectErrorStream(true).start()
        try {
            // The command uses whole seconds. Enforce the caller's millisecond
            // budget rather than blocking on readText or waiting for the tool.
            while (true) {
                checkCurrent()
                val remaining = deadline - android.os.SystemClock.elapsedRealtime()
                if (remaining <= 0L) throw java.net.SocketTimeoutException("ICMP")
                val exit = try { process.exitValue() } catch (_: IllegalThreadStateException) { null }
                if (exit != null) {
                    check(exit == 0) { "ICMP: no echo" }
                    val output = process.inputStream.bufferedReader().use { it.readText() }
                    checkCurrent()
                    val time = Regex("time[=<]([0-9.,]+)").find(output)?.groupValues?.get(1) ?: error("ICMP")
                    return time.replace(',', '.').toDouble().toLong().coerceAtLeast(1)
                }
                Thread.sleep(minOf(remaining, 25L))
            }
        } finally {
            // Interrupt/cancel/timeout also terminate the actual child.
            if (android.os.Build.VERSION.SDK_INT >= 26) runCatching { process.destroyForcibly() }
            else runCatching { process.destroy() }
            runCatching { process.inputStream.close() }
            runCatching { process.outputStream.close() }
            runCatching { process.errorStream.close() }
        }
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

    private fun open(context: Context, profile: VpnProfile, probe: MethodProbe?): Long = synchronized(lock) {
        check(!isVpnRunning(context)) { "VPN работает или запускается: проверка должна использовать активный туннель" }
        stopLocked()
        val app = context.applicationContext
        val config = VentoProbeConfig.create(profile, options = app.tunnelOptions(),
            detailedLogging = com.vento.vpn.core.diagnostics.DiagnosticsStore(app).detailedNativeLogs())
        openConfig(app, probe?.attach(config) ?: config, listOfNotNull(probe))
    }

    // Only called while holding lock, after the old native owner is released.
    private fun openConfig(app: Context, config: String, probes: List<MethodProbe>): Long {
        awaitClosingLocked()
        VentoLibboxRuntime.ensure(app)
        check(AndroidDefaultNetworkMonitor.findPhysicalNetwork(app) != null) {
            "Не обнаружена физическая сеть Wi-Fi/мобильной связи для проверки"
        }
        var server: CommandServer? = null
        var client: CommandClient? = null
        val monitorOwner = Any()
        val monitorLive = AtomicBoolean(true)
        try {
            val platform = createPlatform(app, monitorOwner, monitorLive)
            val commandServer = CommandServer(this, platform)
            server = commandServer
            commandServer.start()
            commandServer.startOrReloadService(config, OverrideOptions())
            val commandClient = CommandClient(clientHandler, CommandClientOptions())
            client = commandClient
            commandClient.connect()
            val id = ids.incrementAndGet()
            active.set(Active(id, commandServer, commandClient, app, monitorOwner, monitorLive, probes))
            Log.i(TAG, "headless probe session started id=$id inlets=${probes.size}")
            return id
        } catch (error: Throwable) {
            monitorLive.set(false)
            probes.forEach { it.close() }
            runCatching { client?.disconnect() }
            if (server != null) closeServer(server, app, monitorOwner)
            else AndroidDefaultNetworkMonitor.stop(app, monitorOwner)
            throw error
        }
    }

    private data class MethodCandidate(val profile: VpnProfile, val config: String, val eligible: Boolean)
    private data class MethodGroup(val results: Map<String, Result>, val startFailed: Boolean = false)

    /**
     * A single exclusive libbox server, at most four authenticated loopback
     * inlets, four real HTTP requests. Return null if cancelled or ownership
     * changes; such results must not enter the UI history. Complex profiles
     * retain the former serial path.
     */
    @androidx.annotation.Keep
    fun measureHttpChunk(context: Context, profiles: List<VpnProfile>, method: String,
                         cancelled: () -> Boolean, localFixture: Boolean = false): Map<String, Result>? {
        require(profiles.size in 1..VentoMethodBatchConfig.MAX_PARALLEL)
        require(method == "GET" || method == "HEAD")
        require(!localFixture || profiles.all { it.server == "127.0.0.1" })
        val app = context.applicationContext
        fun allowed() = !cancelled() && !isVpnRunning(app) && automaticDirectPingAllowed(app)
        if (!allowed()) return null
        // Conservative eligibility snapshot. Do not reparse the entire
        // profile store for every one of hundreds of published rows.
        val subscriptions = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        val policyIdentities = subscriptions.all.keys.asSequence()
            .filter { it.startsWith("runtime_policy_") &&
                !subscriptions.getString(it, null).isNullOrBlank() }
            .flatMap { subscriptions.getStringSet("profiles_" + it.removePrefix("runtime_policy_"), emptySet()).orEmpty().asSequence() }
            .toHashSet()
        val options = app.tunnelOptions()
        val logging = com.vento.vpn.core.diagnostics.DiagnosticsStore(app).detailedNativeLogs()
        val results = linkedMapOf<String, Result>()
        val pending = profiles.mapNotNull { profile ->
            try {
                val config = VentoProbeConfig.create(profile, options = options, detailedLogging = logging)
                MethodCandidate(profile, config,
                    profile.identity !in policyIdentities &&
                        profile.legacyIdentity?.let { it in policyIdentities } != true &&
                        VentoMethodBatchConfig.eligible(config))
            } catch (_: Exception) {
                results[profile.identity] = Result(0, "Конфигурация не поддерживает Proxy $method")
                null
            }
        }
        val parallel = pending.filter { it.eligible }
        val serial = pending.filterNot { it.eligible }.toMutableList()
        if (parallel.size > 1) {
            if (!allowed()) return null
            val group = runMethodGroup(app, parallel, method, cancelled, localFixture) ?: return null
            if (group.startFailed) {
                // A native incompatibility is not a measured network failure.
                // Retry the same selected profiles using their original
                // one-outbound configuration, but never retry another peer.
                serial.addAll(parallel)
            } else results.putAll(group.results)
        } else serial.addAll(parallel)
        for (candidate in serial) {
            if (!allowed()) return null
            val group = runMethodGroup(app, listOf(candidate), method, cancelled, localFixture) ?: return null
            results.putAll(group.results)
        }
        return if (allowed()) results else null
    }

    private fun runMethodGroup(app: Context, candidates: List<MethodCandidate>, method: String,
                               cancelled: () -> Boolean, localFixture: Boolean): MethodGroup? {
        val ports = hashSetOf<Int>()
        val probes = candidates.mapIndexed { index, _ ->
            var probe = MethodProbe("method-in-$index")
            while (!ports.add(probe.listenPort)) probe = MethodProbe("method-in-$index")
            probe
        }
        val config = try {
            if (candidates.size == 1) probes.single().attach(candidates.single().config)
            else VentoMethodBatchConfig.create(candidates.map { it.config }, probes.map { it.inlet() })
        } catch (_: Exception) {
            return MethodGroup(candidates.associate { it.profile.identity to Result(0, "Конфигурация Proxy $method") },
                startFailed = true)
        }
        val id = try {
            synchronized(lock) {
                if (active.get() != null || cancelled() || isVpnRunning(app) || !automaticDirectPingAllowed(app))
                    return null
                openConfig(app, config, probes)
            }
        } catch (error: Exception) {
            // If cleanup timed out, do not immediately retry and overlap JNI.
            if (synchronized(lock) { closing != null }) return null
            return MethodGroup(candidates.associate { it.profile.identity to Result(0, "Запуск Proxy $method") },
                startFailed = true)
        }
        val blocked = AtomicBoolean(false)
        val executor = Executors.newFixedThreadPool(candidates.size) { task ->
            Thread(task, "Vento-method-probe").apply { isDaemon = true }
        }
        val completion = ExecutorCompletionService<Pair<String, Result>>(executor)
        var watch: java.io.Closeable? = null
        try {
            watch = watchAutomaticDirectPing(app) {
                blocked.set(true)
                // Preference/network callbacks may arrive on the UI thread;
                // close Java sockets immediately but leave JNI teardown to
                // the worker's finally block / service takeover.
                probes.forEach { it.close() }
            }
            if (cancelled() || blocked.get() || !owns(id)) return null
            candidates.forEachIndexed { index, candidate ->
                completion.submit(Callable {
                    val result = try {
                        check(owns(id) && !blocked.get())
                        val elapsed = probes[index].run(method, localFixture,
                            fixtureDomain = candidates.size > 1)
                        Result(elapsed, "")
                    } catch (_: Exception) {
                        Result(0, "Нет ответа · $method")
                    }
                    candidate.profile.identity to result
                })
            }
            val results = linkedMapOf<String, Result>()
            var completed = 0
            // Socket read timeout is per read, not a total deadline. A peer
            // trickling bytes must not keep an entire list scan alive forever.
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8)
            while (completed < candidates.size) {
                if (cancelled() || blocked.get() || !owns(id)) return null
                val ready = completion.poll(50, TimeUnit.MILLISECONDS)
                if (ready != null) {
                    val result = ready.get()
                    results[result.first] = result.second
                    completed++
                } else if (System.nanoTime() >= deadline) {
                    probes.forEach { it.close() }
                    candidates.forEach {
                        results.putIfAbsent(it.profile.identity, Result(0, "Истекло время Proxy $method"))
                    }
                    break
                }
            }
            return if (!cancelled() && !blocked.get() && owns(id) && automaticDirectPingAllowed(app))
                MethodGroup(results) else null
        } finally {
            watch?.close()
            probes.forEach { it.close() }
            executor.shutdownNow()
            stop(id)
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
        awaitClosingLocked()
        val session = active.getAndSet(null)
        session?.let {
            it.cancelled.set(true)
            it.monitorLive.set(false)
            it.disconnect()
            closeServer(it.server, it.context, it.monitorOwner)
        }
    }

    private fun awaitClosingLocked() {
        val done = closing ?: return
        check(done.await(3, TimeUnit.SECONDS)) { "Завершение проверки ядра ещё не подтверждено" }
        closing = null
    }

    private fun closeServer(server: CommandServer, context: Context, monitorOwner: Any) {
        awaitClosingLocked()
        val done = CountDownLatch(1)
        closing = done
        Thread({
            try {
                runCatching { server.close() }
                runCatching { server.closeService() }
                runCatching { AndroidDefaultNetworkMonitor.stop(context, monitorOwner) }
            } finally { done.countDown() }
        }, "Vento-probe-close").apply { isDaemon = true }.start()
        awaitClosingLocked()
    }

    private fun isVpnRunning(context: Context): Boolean {
        VentoVpnService.reconcileOrphanedStatus(context)
        val prefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val status = prefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
            ?: VentoVpnService.STATUS_DISCONNECTED
        val desired = prefs.getBoolean(VentoVpnService.KEY_DESIRED, false)
        return vpnBlocksHeadlessProbe(status, desired, VentoVpnService.serviceLive)
    }

    private fun createPlatform(context: Context, monitorOwner: Any, monitorLive: AtomicBoolean): PlatformInterface =
        Proxy.newProxyInstance(PlatformInterface::class.java.classLoader,
            arrayOf(PlatformInterface::class.java)) { _, method, args ->
            when (method.name) {
                "localDNSTransport" -> VentoLocalDnsTransport
                "usePlatformAutoDetectInterfaceControl" -> true
                "autoDetectInterfaceControl" -> null
                "startDefaultInterfaceMonitor" -> {
                    val listener = args?.getOrNull(0) as? InterfaceUpdateListener
                    if (listener != null) AndroidDefaultNetworkMonitor.start(context, monitorOwner, listener, { monitorLive.get() })
                    null
                }
                "closeDefaultInterfaceMonitor" -> {
                    AndroidDefaultNetworkMonitor.stop(context, monitorOwner)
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
internal class MethodProbe(private val tag: String = "method-check") {
    private val secret = java.util.UUID.randomUUID().toString()
    val listenPort = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
    private val closed = AtomicBoolean(false)
    private val activeSocket = AtomicReference<java.net.Socket?>(null)

    fun inlet(): org.json.JSONObject {
        val user = org.json.JSONObject().put("username", "vento").put("password", secret)
        return org.json.JSONObject().put("type", "http").put("tag", tag)
            .put("listen", "127.0.0.1").put("listen_port", listenPort)
            .put("users", org.json.JSONArray().put(user))
    }

    fun attach(raw: String): String = org.json.JSONObject(raw)
        .put("inbounds", org.json.JSONArray().put(inlet())).toString()

    fun close() {
        closed.set(true)
        activeSocket.getAndSet(null)?.let { runCatching { it.close() } }
    }

    /** The authenticated inlet is routed to the tested profile only. */
    fun run(method: String, localFixture: Boolean, fixtureDomain: Boolean = false): Long {
        require(method == "GET" || method == "HEAD")
        val host = if (localFixture) (if (fixtureDomain) "proxy-probe.invalid" else "192.0.2.1")
            else "www.gstatic.com"
        val token = android.util.Base64.encodeToString("vento:$secret".toByteArray(), android.util.Base64.NO_WRAP)
        val start = System.nanoTime()
        java.net.Socket().use { socket ->
            check(activeSocket.compareAndSet(null, socket) && !closed.get())
            socket.soTimeout = 4000
            socket.connect(java.net.InetSocketAddress("127.0.0.1", listenPort), 1000)
            val connect = "CONNECT $host:443 HTTP/1.1\r\nHost: $host:443\r\nProxy-Authorization: Basic $token\r\n\r\n"
            socket.getOutputStream().write(connect.toByteArray())
            val connectHeader = readHeaders(socket.getInputStream())
            check(statusCode(connectHeader) == 200)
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
                val response = readHeaders(tls.getInputStream())
                check(statusCode(response) == 204)
                // No redirected response or a malformed partial status line
                // can be treated as a successful HTTPS check.
                val lengths = response.lineSequence().drop(1)
                    .filter { it.substringBefore(':').equals("Content-Length", true) }
                    .map { it.substringAfter(':').trim() }.toList()
                check(lengths.all { it == "0" })
                check(response.lineSequence().drop(1).none {
                    it.substringBefore(':').equals("Transfer-Encoding", true)
                })
                return ((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(1)
            }
        }
    }
    private fun readHeaders(input: java.io.InputStream): String {
        val header = StringBuilder()
        while (!header.endsWith("\r\n\r\n")) {
            val b = input.read()
            check(b >= 0 && header.length < 8192)
            header.append(b.toChar())
        }
        return header.toString()
    }

    private fun statusCode(header: String): Int? {
        val line = header.substringBefore("\r\n")
        val match = Regex("HTTP/1\\.[01] ([0-9]{3})(?: .*)?").matchEntire(line)
        return match?.groupValues?.get(1)?.toIntOrNull()
    }

}
