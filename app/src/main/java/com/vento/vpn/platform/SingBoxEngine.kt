package com.vento.vpn.platform

import android.net.VpnService
import com.vento.vpn.BuildConfig
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.SystemClock
import android.net.wifi.WifiManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.diagnostics.NativeLogPolicy
import com.vento.vpn.core.profile.VlessProfile
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import com.vento.vpn.core.protocol.SingBoxConfigValidator
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.protocol.vless.VlessSingBoxConfig
import com.vento.vpn.core.protocol.vless.VlessWsHostMode
import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.net.InetAddress
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.Socket
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONObject

/**
 * Thin Android host for the official sing-box libbox Android binding.
 *
 * Reflection is used at the binding boundary so the Kotlin app does not couple
 * to generated Go wrapper implementation details. The binding itself remains
 * strongly selected by the pinned Gradle artifact.
 */
internal class SingBoxEngine(
    private val vpnService: VpnService,
    private val onProtectionFailed: (() -> Unit)? = null,
    private val onStopped: () -> Unit
) {
    private val diagnosticLog = DiagnosticsStore(vpnService)
    @Volatile private var commandServer: CommandServer? = null
    @Volatile private var activeMonitorOwner: VentoPlatformInterface? = null
    @Volatile private var activeConfig: String? = null
    private var tunDescriptor: ParcelFileDescriptor? = null
    @Volatile private var tunProbeAddresses: Set<InetAddress> = emptySet()
    @Volatile private var tunProbePrefixes: List<VpnSourcePrefix> = emptyList()
    @Volatile private var tunProbeDns: Set<InetAddress> = emptySet()
    private val vpnFlowWitnesses = VpnFlowWitnesses()
    // Staged post-flow diagnostics only. No production group start entry point.
    // The isolated opt-in fixture starts the exact source-bound plan, then attaches this owner.
    private class GroupDiagnosticSession(
        val plan: NativeProviderCatalogPlan.Plan,
        val guard: NativeProviderStartupGuard,
        val telemetry: NativeGroupDiagnostics,
        val client: CommandClient
    ) {
        private val closed = AtomicBoolean(false)
        private val probes = ConcurrentHashMap.newKeySet<java.io.Closeable>()
        fun current() = !closed.get()
        fun register(socket: java.io.Closeable): Boolean {
            if (closed.get() || !probes.add(socket)) return false
            if (closed.get()) {
                release(socket)
                return false
            }
            return true
        }
        fun release(socket: java.io.Closeable) {
            probes.remove(socket)
            runCatching { socket.close() }
        }
        fun closeProbes() {
            closed.set(true)
            probes.toList().forEach(::release)
        }
    }

    /** Staging TCP probe only. No provider update, DNS, LAN or production
     * transport authority is returned. Closing a generation closes all probes. */
    internal class StagedGroupProbe internal constructor(
        val socket: Socket,
        val tuple: NativeGroupTerminalWitness.Tuple,
        private val valid: () -> Boolean,
        private val release: () -> Unit
    ) : java.io.Closeable {
        fun requireCurrent() {
            if (!valid() || socket.isClosed || Thread.currentThread().isInterrupted)
                throw IOException("Staged group generation changed")
        }
        override fun close() = release()
    }

    /** Additional staging-only admission fence for Android's asynchronous
     * route publication. A Network ID and assigned source alone are insufficient:
     * a baseline emulator observed a payload-free direct TCP accept before the
     * VPN became the default validated network. Validation is not a permanent
     * route or lockdown guarantee; the native prepayload witness is still mandatory.
     */
    internal fun stagedGroupNetworkPublished(network: Network, target: InetAddress): Boolean {
        val cm = vpnService.getSystemService(ConnectivityManager::class.java)
        return runCatching {
            val caps = cm.getNetworkCapabilities(network) ?: return@runCatching false
            val links = cm.getLinkProperties(network) ?: return@runCatching false
            val iface = links.interfaceName ?: return@runCatching false
            val route = links.routes.filter { it.destination.contains(target) }
                .maxByOrNull { it.destination.prefixLength } ?: return@runCatching false
            currentVpnProbeNetwork() == network &&
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                route.`interface` == iface
        }.getOrDefault(false)
    }

    internal fun openStagedGroupProbe(network: Network, target: InetAddress, port: Int): StagedGroupProbe {
        val session = groupDiagnosticSession ?: throw IOException("No group generation")
        val sources = tunProbeAddresses
        val source = sources.filterIsInstance<Inet4Address>().singleOrNull()
            ?: throw IOException("No unique IPv4 TUN source")
        val cm = vpnService.getSystemService(ConnectivityManager::class.java)
        val interfaceName = cm.getLinkProperties(network)?.interfaceName
            ?: throw IOException("No exact TUN interface")
        fun valid(): Boolean = session.current() && groupDiagnosticSession === session &&
            stagedGroupActive && !stopping && !upstreamProtectFailed.get() &&
            session.guard.isCurrent() && stagedLockdownCurrent() &&
            session.telemetry.isCurrent() && activeConfig == session.plan.config &&
            tunProbeAddresses == sources && stagedGroupNetworkPublished(network, target) &&
            cm.getLinkProperties(network)?.interfaceName == interfaceName
        // Every member was generated and validated against the same routing
        // policy. Explicit direct CIDRs and virtual DNS never admit a probe.
        if (target !is Inet4Address || port !in 1..65535 || port == 53 ||
            target in tunProbeDns || target in sources ||
            !NativeProviderCatalogPlan.allowsStagedProbeTarget(session.plan, target) || !valid())
            throw IOException("Group probe route is not admitted")
        val raw = Socket()
        val probe = try {
            if (!session.register(raw)) throw IOException("Group generation stopped")
            network.bindSocket(raw)
            raw.bind(InetSocketAddress(source, 0))
            if (!valid() || raw.localAddress != source) throw IOException("TUN source changed")
            val tuple = NativeGroupTerminalWitness.Tuple(source, raw.localPort, target, port)
            if (!session.telemetry.expect(tuple)) throw IOException("Tuple registration rejected")
            vpnFlowWitnesses.expect(source, raw.localPort, target, port).use { ticket ->
                if (!valid()) throw IOException("Group generation stopped")
                raw.connect(InetSocketAddress(target, port), 2000)
                if (raw.localAddress != source || !ticket.await(::valid, 1500) || !valid())
                    throw IOException("Native TUN did not observe the group probe")
            }
            StagedGroupProbe(raw, tuple, ::valid) { session.release(raw) }.also { it.requireCurrent() }
        } catch (error: Exception) {
            session.release(raw)
            throw error
        }
        return probe
    }
    /**
     * Isolated emulator-only UDP observation. Unlike TCP a datagram is itself
     * payload, so this cannot establish pre-payload admission. Send one fixed
     * synthetic nonce to the exact local fixture port; never accept caller data,
     * DNS, arbitrary addresses, or a production transport. The host independently
     * rejects/logs direct traffic. Require native tuple/terminal evidence after it.
     */
    internal fun stagedUdpFixture(network: Network, nonce: String,
                                  onReadyForRetirement: ((NativeGroupTerminalWitness.Tuple) -> Unit)? = null
    ): Pair<String, NativeGroupTerminalWitness.Tuple> {
        if (!BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE ||
            !(Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish")))
            throw IOException("UDP fixture disabled")
        val session = groupDiagnosticSession ?: throw IOException("No group generation")
        if (!nonce.matches(Regex("[a-f0-9]{32}"))) throw IOException("Invalid fixture nonce")
        val target = InetAddress.getByAddress(byteArrayOf(10, 0, 2, 2))
        val port = 38095
        val sources = tunProbeAddresses
        val source = sources.filterIsInstance<Inet4Address>().singleOrNull()
            ?: throw IOException("No unique IPv4 TUN source")
        val cm = vpnService.getSystemService(ConnectivityManager::class.java)
        val interfaceName = cm.getLinkProperties(network)?.interfaceName
            ?: throw IOException("No exact TUN interface")
        fun valid(): Boolean = session.current() && groupDiagnosticSession === session &&
            stagedGroupActive && !stopping && !upstreamProtectFailed.get() &&
            session.guard.isCurrent() && stagedLockdownCurrent() &&
            session.telemetry.isCurrent() && activeConfig == session.plan.config &&
            tunProbeAddresses == sources && stagedGroupNetworkPublished(network, target) &&
            cm.getLinkProperties(network)?.interfaceName == interfaceName &&
            !Thread.currentThread().isInterrupted
        if (target in tunProbeDns || target in sources ||
            !NativeProviderCatalogPlan.allowsStagedProbeTarget(session.plan,target) || !valid())
            throw IOException("UDP fixture route not admitted")
        val raw = java.net.DatagramSocket(null as java.net.SocketAddress?)
        try {
            if (!session.register(raw)) throw IOException("Group generation stopped")
            network.bindSocket(raw)
            raw.bind(InetSocketAddress(source,0))
            raw.connect(InetSocketAddress(target,port))
            if (!valid() || raw.localAddress != source) throw IOException("TUN source changed")
            val tuple = NativeGroupTerminalWitness.Tuple(source,raw.localPort,target,port,
                NativeGroupTerminalWitness.Network.UDP)
            if (!session.telemetry.expect(tuple)) throw IOException("UDP tuple registration rejected")
            val payload = ("VENTO-UDP:" + nonce).toByteArray(Charsets.US_ASCII)
            val buffer = ByteArray(128)
            val response = java.net.DatagramPacket(buffer,buffer.size)
            vpnFlowWitnesses.expectUdpFixture(source,raw.localPort,target,port).use { ticket ->
                if (!valid()) throw IOException("Group generation stopped")
                raw.soTimeout = 5000
                raw.send(java.net.DatagramPacket(payload,payload.size,target,port))
                // No replay or second datagram if this synthetic probe fails.
                if (!ticket.await(::valid,2000) || !valid())
                    throw IOException("Native TUN did not observe the UDP fixture")
                try { raw.receive(response) } catch (error: IOException) {
                    // Record only fixture classification, not the socket tuple or ID.
                    Log.i("ProviderUdpFixture", "UDP_RECEIVE_FAILURE state=" +
                        session.telemetry.diagnosticState(tuple) + " type=" + error.javaClass.simpleName)
                    // Give the existing log stream a bounded chance to deliver its
                    // error before the fixture disposes the generation. No retry.
                    Thread.sleep(250L)
                    throw error
                }
                if (!valid() || response.address != target || response.port != port)
                    throw IOException("UDP response route changed")
            }
            val leaf=String(buffer,response.offset,response.length,Charsets.US_ASCII)
            if (leaf != "A:$nonce" && leaf != "B:$nonce") throw IOException("Unexpected UDP fixture response")
            if (onReadyForRetirement != null) {
                // The controlled peer already echoed the synthetic nonce. Keep
                // this exact association alive without sending further data or
                // claiming its native close ID. The fixture independently
                // retires the captured source while this read is pending.
                val readyDeadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(3000)
                while (valid() && System.nanoTime() < readyDeadline &&
                    session.telemetry.diagnosticState(tuple) != "new-only") Thread.sleep(25)
                if (!valid() || session.telemetry.diagnosticState(tuple) != "new-only")
                    throw IOException("Live UDP fixture association absent")
                // Android's DatagramSocket.close() may not wake a blocked
                // native receive immediately on every API. Use bounded read
                // slices without sending another packet. A timeout alone is
                // never a retirement: require actual local socket closure and
                // invalidated exact generation, independent of the host EOF.
                raw.soTimeout = 250
                onReadyForRetirement(tuple)
                val readDeadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(6000)
                val heldResponse = java.net.DatagramPacket(ByteArray(128),128)
                while (true) {
                    if (System.nanoTime() >= readDeadline)
                        throw IOException("Held UDP fixture did not retire")
                    try {
                        raw.receive(heldResponse)
                        throw IOException("Unexpected second UDP fixture response")
                    } catch (error: java.net.SocketTimeoutException) {
                        if (raw.isClosed && !session.current() && !valid()) {
                            Log.i("ProviderRuntimeFixture","UDP_HELD_READ_RELEASE mode=timeout_closed")
                            break
                        }
                    } catch (error: java.net.SocketException) {
                        if (!raw.isClosed || session.current() || valid()) throw error
                        Log.i("ProviderRuntimeFixture","UDP_HELD_READ_RELEASE mode=socket_closed")
                        break
                    }
                }
                // Observation of local socket retirement only, not a terminal
                // member proof. The host must independently observe EOF.
                return leaf.substringBefore(':') to tuple
            }
            // Native UDP flow outlives the datagram socket. Close only the
            // exact observed ID of THIS synthetic UDP tuple, never all flows.
            val deadline=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(3000)
            var id:String?=null
            while(valid() && System.nanoTime()<deadline && id==null) {
                id=session.telemetry.claimUdpCloseId(tuple)
                if(id==null)Thread.sleep(25)
            }
            if(id==null || !valid())throw IOException("UDP fixture association absent")
            session.client.closeConnection(id)
            if(!valid())throw IOException("Group generation stopped")
            return leaf.substringBefore(':') to tuple
        } finally { session.release(raw) }
    }

    @Volatile private var groupDiagnosticSession: GroupDiagnosticSession? = null
    @Volatile private var stagedGroupActive = false

    /** Must be called under the engine lifecycle lock, after native start.
     * No conversion into VpnSourceTransport or LAN-sharing authority. */
    private fun attachGroupDiagnostics(plan: NativeProviderCatalogPlan.Plan, guard: NativeProviderStartupGuard): NativeGroupDiagnostics {
        check(stagedGroupActive && started && !stopping && !upstreamProtectFailed.get())
        check(activeConfig == plan.config && vpnProxyProofPolicy(plan.config) == null)
        check(groupDiagnosticSession == null)
        val generation = groupDiagnosticGenerations.incrementAndGet()
        check(generation > 0) { "Native diagnostic generation exhausted" }
        val telemetry = NativeGroupDiagnostics(generation, plan)
        val options = CommandClientOptions().apply {
            addCommand(Libbox.CommandConnections)
            if (BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE) addCommand(Libbox.CommandLog)
            setStatusInterval(250_000_000L)
        }
        val client = CommandClient(telemetry, options)
        groupDiagnosticSession = GroupDiagnosticSession(plan, guard, telemetry, client)
        try {
            client.connect()
            check(telemetry.awaitReady(5000) && telemetry.error == null &&
                !stopping && !upstreamProtectFailed.get() && stagedLockdownCurrent() && guard.isCurrent() && activeConfig == plan.config) {
                "Native diagnostic connection stream not ready"
            }
            return telemetry
        } catch (error: Exception) {
            closeGroupDiagnostics()
            throw error
        }
    }

    /** Invalidate first; disconnect outside the native service callback. */
    private fun invalidateGroupDiagnostics() {
        groupDiagnosticSession?.let { session ->
            session.closeProbes()
            session.telemetry.stop()
        }
    }

    private fun closeGroupDiagnostics() {
        val session = groupDiagnosticSession ?: return
        invalidateGroupDiagnostics()
        groupDiagnosticSession = null
        runCatching { session.client.disconnect() }
            .onFailure { Log.w(TAG, "Native diagnostic client disconnect failed") }
    }
    private var started = false
    @Volatile private var stopping = false
    private val upstreamProtectFailed = AtomicBoolean(false)

    @Synchronized
    fun start(
        profile: VlessProfile,
        fullRoute: Boolean = false,
        appRouting: AppRoutingSettings = AppRoutingSettings(),
        wsHostMode: VlessWsHostMode = VlessWsHostMode.PROFILE,
        runtimePolicy: String? = null
    ) {
        check(!started) { "sing-box уже запущен" }
        stopping = false
        upstreamProtectFailed.set(false)
        check(VpnService.prepare(vpnService) == null) { "Android VPN permission is missing" }
        val detailed = diagnosticLog.detailedNativeLogs()
        val config = NativeLogPolicy.configure(vpnService.tunnelOptions().applyTo(
            VlessSingBoxConfig.create(profile, fullRoute, appRouting, wsHostMode, runtimePolicy)
        ), detailed)
        diagnosticLog.add("sing-box: уровень журнала ${NativeLogPolicy.level(detailed)}")
        SingBoxConfigValidator.requireValid(config)
        if (profile.network == "xhttp") {
            DiagnosticsStore(vpnService).add(describeXhttpConfig(config))
        }
        setupLibbox()

        val platform = VentoPlatformInterface()
        val handler = VentoCommandServerHandler()
        val server = CommandServer(handler, platform)

        try {
            commandServer = server
            activeMonitorOwner = platform
            server.start()
            activeConfig = config
            server.startOrReloadService(config, OverrideOptions())
            started = true
            val diagnostics = DiagnosticsStore(vpnService)
            diagnostics.add(
                "sing-box: ядро запущено; VLESS TCP/${profile.security}; маршрут=${if (fullRoute) "весь трафик" else "только DNS"}"
            )
        } catch (error: Exception) {
            activeMonitorOwner = null
            commandServer = null
            activeConfig = null
            runCatching { server.close() }
            runCatching { server.closeService() }
            AndroidDefaultNetworkMonitor.stop(vpnService, platform)
            closeTun()
            throw unwrap(error)
        }
    }

    @Synchronized
    fun startProfile(
        profile: VpnProfile,
        fullRoute: Boolean = false,
        appRouting: AppRoutingSettings = AppRoutingSettings(),
        runtimePolicy: String? = null
    ) {
        check(!started) { "sing-box уже запущен" }
        stopping = false
        upstreamProtectFailed.set(false)
        check(VpnService.prepare(vpnService) == null) { "Android VPN permission is missing" }
        val detailed = diagnosticLog.detailedNativeLogs()
        val config = NativeLogPolicy.configure(vpnService.tunnelOptions().applyTo(
            ProtocolSingBoxConfig.create(profile, fullRoute, appRouting, runtimePolicy)
        ), detailed)
        diagnosticLog.add("sing-box: уровень журнала ${NativeLogPolicy.level(detailed)}")
        SingBoxConfigValidator.requireValid(config)
        setupLibbox()
        val platform = VentoPlatformInterface()
        val handler = VentoCommandServerHandler()
        val server = CommandServer(handler, platform)
        try {
            commandServer = server
            activeMonitorOwner = platform
            server.start()
            activeConfig = config
            server.startOrReloadService(config, OverrideOptions())
            started = true
            DiagnosticsStore(vpnService).add(
                "sing-box: ядро запущено; ${profile.protocol}; маршрут=${if (fullRoute) "весь трафик" else "только DNS"}"
            )
        } catch (error: Exception) {
            activeMonitorOwner = null
            commandServer = null
            activeConfig = null
            runCatching { server.close() }
            runCatching { server.closeService() }
            AndroidDefaultNetworkMonitor.stop(vpnService, platform)
            closeTun()
            throw unwrap(error)
        }
    }

    /** Isolated emulator-only next integration step. The production Android
     * APK can neither call this successfully nor publish native group status.
     * Full OS lockdown and source/generation are rechecked before/after start.
     * No single-member transport or LAN capability is granted. */
    @Synchronized
    internal fun startStagedProviderPlan(
        guard: NativeProviderStartupGuard,
        independentFixtureLockdownReadback: () -> Boolean
    ): NativeGroupDiagnostics {
        check(BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE) { "Native provider fixture disabled" }
        check(Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish")) {
            "Native provider fixture requires emulator"
        }
        check(!started && commandServer == null && VpnService.prepare(vpnService) == null)
        // Before establish(), the service's running-VPN flags can be false
        // even with a device-owner lockdown policy. The disposable fixture
        // supplies independent DPM readback (package, lockdown, empty allowlist);
        // this callback is not a production authority and is unreachable there.
        check(independentFixtureLockdownReadback()) { "Native group fixture requires independent lockdown readback" }
        return guard.startProvisional(open = { plan ->
            check(independentFixtureLockdownReadback() && vpnProxyProofPolicy(plan.config) == null)
            stopping = false
            upstreamProtectFailed.set(false)
            setupLibbox()
            val platform = VentoPlatformInterface()
            val server = CommandServer(VentoCommandServerHandler(), platform)
            // Assign before the blocking native call so failed partial startup
            // has the exact same disposal owner as successful startup.
            stagedGroupActive = true
            commandServer = server
            activeMonitorOwner = platform
            activeConfig = plan.config
            server.start()
            server.startOrReloadService(plan.config, OverrideOptions())
            started = true
            assertUpstreamSocketsProtected()
            // Android may publish the running VPN asynchronously after
            // establish; wait only for that exact VPN and active flags.
            // No app-probe payload, and no "connected" publication here.
            val deadline = SystemClock.elapsedRealtime() + 2500L
            while (currentVpnProbeNetwork() == null || !stagedLockdownCurrent()) {
                check(guard.isCurrent() && SystemClock.elapsedRealtime() < deadline)
                assertUpstreamSocketsProtected()
                Thread.sleep(50L)
            }
            check(stagedLockdownCurrent() && guard.isCurrent())
            attachGroupDiagnostics(plan, guard)
        }, dispose = { stop() })
    }

    private fun stagedLockdownCurrent(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            runCatching { vpnService.isAlwaysOn && vpnService.isLockdownEnabled }.getOrDefault(false)

    /** Capture only a generated full-route configuration with no direct route
     * or ambiguous/custom resolver. A LAN lease may not use any other engine. */
    internal fun captureLanSharingConfig():String? =
        activeConfig?.takeIf{!stagedGroupActive && !stopping && !upstreamProtectFailed.get() && lanSharingConfigSafe(it)}
    internal fun isLanSharingConfigCurrent(config:String):Boolean =
        !stagedGroupActive && activeConfig==config && !stopping && !upstreamProtectFailed.get()

    /** Effective provider + user DNS policy, used for the full-route address race. */
    fun fullRouteDnsStrategy(): String? = activeConfig?.let { config ->
        JSONObject(config).optJSONObject("dns")?.optString("strategy")?.takeIf(String::isNotBlank)
    }

    /**
     * Bind diagnostic DNS/TCP to this established VPN, not a physical default
     * during Android's asynchronous route publication or a stop/restart.
     * Only the app's active VPN containing our actual TUN link address qualifies.
     */
    fun currentVpnProbeNetwork(): Network? {
        val expected = tunProbeAddresses
        if (expected.isEmpty() || stopping) return null
        val cm = vpnService.getSystemService(ConnectivityManager::class.java)
        return runCatching {
            val network = cm.activeNetwork ?: return@runCatching null
            val caps = cm.getNetworkCapabilities(network)
            network.takeIf {
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
                    cm.getLinkProperties(network)?.linkAddresses?.map { it.address }?.containsAll(expected) == true
            }
        }.getOrNull()
    }

    /** Capture exact native generation, VPN source addresses and virtual DNS.
     * The netId alone is not a route proof on Android startup. */
    internal fun capturePinnedVpnTransport(network: Network, stillCurrent: () -> Boolean): VpnSourceTransport? {
        if (stagedGroupActive) return null
        val config=activeConfig?:return null
        val policy=vpnProxyProofPolicy(config)?:return null
        val sources=tunProbeAddresses.toList()
        val dns=tunProbeDns
        val prefixes=tunProbePrefixes
        if(sources.isEmpty()||dns.isEmpty()||prefixes.isEmpty()||currentVpnProbeNetwork()!=network)return null
        val cm=vpnService.getSystemService(ConnectivityManager::class.java)
        val links=cm.getLinkProperties(network)?:return null
        val interfaceName=links.interfaceName?:return null
        val endpoints=links.dnsServers.filter{it in dns && it !in sources && prefixes.any{p->p.contains(it)} &&
            sources.any{a->a.address.size==it.address.size}}.distinct()
        if(endpoints.isEmpty())return null
        fun valid():Boolean = stillCurrent() && !stopping && !upstreamProtectFailed.get() &&
            activeConfig==config && tunProbeAddresses==sources.toSet() && tunProbeDns==dns &&
            currentVpnProbeNetwork()==network && cm.getLinkProperties(network)?.interfaceName==interfaceName
        return runCatching{
            VpnSourceTransport(network,sources,endpoints,fullRouteDnsStrategy(),policy,vpnFlowWitnesses,::valid)
                .takeIf{it.isCurrent()}
        }.getOrNull()
    }

    fun awaitVpnProbeNetwork(cancelled: () -> Boolean): Network? {
        val deadline = SystemClock.elapsedRealtime() + 2_500L
        while (!cancelled() && !Thread.currentThread().isInterrupted) {
            currentVpnProbeNetwork()?.let { return it }
            if (SystemClock.elapsedRealtime() >= deadline) break
            try { Thread.sleep(50L) } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        }
        return null
    }

    /**
     * libbox's callback has a void return type; propagate protect() failure
     * through a latch and fail closed after each real connectivity probe.
     */
    fun hasUpstreamProtectionFailure(): Boolean = upstreamProtectFailed.get()

    fun assertUpstreamSocketsProtected() {
        check(!hasUpstreamProtectionFailure()) {
            "Android не смог исключить исходящий сокет sing-box из VPN (VpnService.protect вернул false)"
        }
    }

    @Synchronized
    fun stop() {
        stopping = true
        closeGroupDiagnostics()
        val server = commandServer
        val owner = activeMonitorOwner
        activeMonitorOwner = null
        commandServer = null
        activeConfig = null
        started = false
        if (server != null) {
            // Stop the Go service before closing the descriptor it owns.
            runCatching { server.close() }
                .onFailure { Log.w(TAG, "libbox close failed", it) }
            runCatching { server.closeService() }
                .onFailure { Log.w(TAG, "libbox closeService failed", it) }
        }
        owner?.let { AndroidDefaultNetworkMonitor.stop(vpnService, it) }
        closeTun()
        stagedGroupActive = false
    }

    /**
     * Reports the effective XHTTP transport shape without logging credentials,
     * session keys, padding keys, path contents, host names or raw extra JSON.
     */
    private fun describeXhttpConfig(config: String): String = runCatching {
        val root = JSONObject(config)
        val outbound = root.getJSONArray("outbounds").getJSONObject(0)
        val transport = outbound.optJSONObject("transport")
            ?: return@runCatching "XHTTP config: transport object MISSING"
        val keys = mutableListOf<String>()
        val iterator = transport.keys()
        while (iterator.hasNext()) keys += iterator.next()
        val safeKeys = keys.filterNot { it in setOf("path", "host", "headers") }.sorted()
        val mode = transport.optString("mode", "unspecified")
        val pathState = if (transport.has("path")) "present" else "absent"
        val hostState = if (transport.has("host")) "present" else "absent"
        "XHTTP config: type=xhttp, mode=$mode, path=$pathState, host=$hostState, fields=${safeKeys.joinToString(",")}"
    }.getOrElse { "XHTTP config: summary failed (${it.javaClass.simpleName})" }

    private fun setupLibbox() = VentoLibboxRuntime.ensure(vpnService)

    /** Strongly typed Android/libbox boundary. JNI callbacks fail safe. */
    private inner class VentoPlatformInterface : PlatformInterface {
        override fun localDNSTransport(): LocalDNSTransport? = VentoLocalDnsTransport
        override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
        override fun autoDetectInterfaceControl(fd: Int) {
            // Exclude libbox upstream sockets from this VPN, otherwise outbound
            // connections can loop back into the TUN instead of using the
            // physical network.
            val protected = runCatching { vpnService.protect(fd) }.getOrDefault(false)
            if (!protected) {
                val firstFailure = upstreamProtectFailed.compareAndSet(false, true)
                Log.e(TAG, "CRITICAL: VpnService.protect(fd=$fd) returned false; upstream socket must not be used")
                runCatching {
                    DiagnosticsStore(vpnService).add("КРИТИЧЕСКАЯ ОШИБКА: protect() вернул false для upstream-сокета; подключение запрещено")
                }
                // A manual TUN may already be visible as active while verification runs.
                // Notify the service immediately on the first failure; it releases the
                // native engine on a worker, never from this JNI callback.
                if (firstFailure) runCatching { onProtectionFailed?.invoke() }
            }
        }
        override fun openTun(options: TunOptions): Int = openTunTyped(options)
        override fun findConnectionOwner(ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int): ConnectionOwner {
            // Corroborate the exact source-bound native TUN flow before any
            // diagnostic/update/LAN socket may send its application payload.
            runCatching{vpnFlowWitnesses.observe(ipProtocol,sourceAddress,sourcePort,destinationAddress,destinationPort)}
            val uid = runCatching { if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) vpnService.getSystemService(android.net.ConnectivityManager::class.java).getConnectionOwnerUid(ipProtocol, java.net.InetSocketAddress(sourceAddress, sourcePort), java.net.InetSocketAddress(destinationAddress, destinationPort)) else Libbox.findConnectionOwner(ipProtocol, sourceAddress, sourcePort, destinationAddress, destinationPort).userId }.getOrElse { Log.w(TAG, "findConnectionOwner failed; owner unknown", it); android.os.Process.INVALID_UID }
            if (uid == android.os.Process.INVALID_UID) return ConnectionOwner().apply { userId = android.os.Process.INVALID_UID }
            val packages = runCatching { vpnService.packageManager.getPackagesForUid(uid)?.toList().orEmpty() }.getOrElse { Log.w(TAG, "getPackagesForUid failed", it); emptyList() }
            return ConnectionOwner().apply { userId = uid; userName = packages.firstOrNull() ?: ""; setAndroidPackageNames(VentoStringIterator(packages)) }
        }
        override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
            val server = commandServer ?: return
            val isCurrent = { activeMonitorOwner === this && commandServer === server && !stopping }
            AndroidDefaultNetworkMonitor.start(vpnService, this, listener, isCurrent) {
                // Capture the exact native instance. Even if retirement occurs
                // after this check, a delayed task cannot reset its replacement.
                if (isCurrent()) {
                    runCatching { server.resetNetwork() }
                        .onFailure { Log.w(TAG, "libbox resetNetwork after handover failed", it) }
                }
            }
        }
        override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
            AndroidDefaultNetworkMonitor.stop(vpnService, this)
        }
        override fun getInterfaces(): NetworkInterfaceIterator = LibboxPhysicalInterfaces.enumerate(vpnService)
        override fun underNetworkExtension(): Boolean = false
        override fun includeAllNetworks(): Boolean = false
        override fun clearDNSCache() {}
        override fun readWIFIState(): WIFIState? = runCatching {
            @Suppress("DEPRECATION")
            val info = (vpnService.applicationContext.getSystemService(android.content.Context.WIFI_SERVICE) as WifiManager).connectionInfo
            val rawSsid = info?.ssid ?: return@runCatching null
            val ssid = rawSsid.removeSurrounding("\"")
            val bssid = info.bssid.orEmpty()
            if (ssid.isBlank() || ssid == "<unknown ssid>" || bssid.isBlank() || bssid == "02:00:00:00:00:00") {
                null
            } else {
                WIFIState(ssid, bssid)
            }
        }.getOrElse {
            // Wi-Fi identity is optional; missing location/Wi-Fi permissions
            // must never crash libbox across the JNI boundary.
            Log.d(TAG, "Wi-Fi state unavailable", it)
            null
        }
        override fun registerMyInterface(name: String) {}
        override fun usePlatformShell(): Boolean = false
        override fun checkPlatformShell() {}
        override fun lookupUser(username: String): PlatformUser = PlatformUser()
        override fun lookupSFTPServer(): String = ""
        override fun readSystemSSHHostKey(): String = ""
        override fun tailscaleHostname(): String = ""
        override fun openShellSession(user: PlatformUser, command: String, env: StringIterator, termType: String, width: Int, height: Int): ShellSession = throw UnsupportedOperationException("shell not supported on Android")
        override fun startNeighborMonitor(listener: io.nekohasekai.libbox.NeighborUpdateListener) {}
        override fun closeNeighborMonitor(listener: io.nekohasekai.libbox.NeighborUpdateListener) {}
        override fun usePlatformBridge(): Boolean = false
        override fun cancelNotification(identifier: String, typeID: Int) {
            runCatching {
                vpnService.getSystemService(NotificationManager::class.java).cancel(typeID)
            }.onFailure { Log.w(TAG, "Cannot cancel libbox notification $identifier/$typeID", it) }
        }

        override fun sendNotification(notification: Notification) {
            runCatching {
                val manager = vpnService.getSystemService(NotificationManager::class.java)
                val channelId = notification.identifier.takeIf { it.isNotBlank() } ?: "vento-libbox-core"
                val channelName = notification.typeName.takeIf { it.isNotBlank() } ?: "Vento · уведомления ядра"
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    manager.createNotificationChannel(
                        NotificationChannel(channelId, channelName, NotificationManager.IMPORTANCE_HIGH)
                    )
                }

                val contentIntent = notification.openURL
                    .takeIf { it.isNotBlank() }
                    ?.let { rawUrl ->
                        runCatching {
                            val uri = Uri.parse(rawUrl)
                            val scheme = uri.scheme?.lowercase()
                            require(scheme == "https" || scheme == "http") { "Unsupported notification URL scheme" }
                            PendingIntent.getActivity(
                                vpnService,
                                notification.typeID,
                                Intent(Intent.ACTION_VIEW, uri).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                            )
                        }.onFailure { Log.w(TAG, "Invalid libbox notification link", it) }.getOrNull()
                    }

                val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    android.app.Notification.Builder(vpnService, channelId)
                } else {
                    @Suppress("DEPRECATION")
                    android.app.Notification.Builder(vpnService)
                }
                builder
                    .setSmallIcon(android.R.drawable.ic_lock_lock)
                    .setContentTitle(notification.title.orEmpty())
                    .setContentText(notification.body.orEmpty())
                    .setAutoCancel(true)
                    .setPriority(android.app.Notification.PRIORITY_HIGH)
                notification.subtitle.orEmpty().takeIf { it.isNotBlank() }?.let(builder::setSubText)
                contentIntent?.let(builder::setContentIntent)
                manager.notify(notification.typeID, builder.build())
                Log.d(TAG, "Displayed libbox notification id=${notification.typeID}")
            }.onFailure {
                // Android 13+ may deny POST_NOTIFICATIONS. Never let a UI permission
                // failure unwind through the libbox/JNI callback.
                Log.w(TAG, "Cannot display libbox notification", it)
            }
        }
        override fun createBridge(options: io.nekohasekai.libbox.BridgeOptions): io.nekohasekai.libbox.BridgeSession = throw UnsupportedOperationException("platform bridge not used on Android")
    }

    private inner class VentoCommandServerHandler : CommandServerHandler {
        override fun serviceReload() {
            if (stagedGroupActive) {
                // A native in-place reload would bypass the one-use source guard.
                invalidateGroupDiagnostics()
                if (!stopping) runCatching { onStopped() }
                return
            }
            LanSharing.stop("Ядро VPN перезапускается · раздача выключена")
            val config = activeConfig ?: return
            runCatching { commandServer?.startOrReloadService(config, OverrideOptions()) }
                .onFailure { Log.e(TAG, "libbox requested service reload failed", it) }
        }
        override fun serviceStop() {
            // This callback crosses the Go/JNI boundary: never let an app-side
            // exception unwind into libbox and abort the process.
            runCatching {
                if (stagedGroupActive) invalidateGroupDiagnostics()
                LanSharing.stop("Ядро VPN остановлено · раздача выключена")
                DiagnosticsStore(vpnService).add("sing-box: ядро запросило остановку")
                if (!stopping) {
                    onStopped()
                } else {
                    DiagnosticsStore(vpnService).add("sing-box: штатная остановка приложения; автоперезапуск не требуется")
                }
            }.onFailure { Log.e(TAG, "libbox serviceStop callback failed", it) }
        }
        override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
        override fun setSystemProxyEnabled(isEnabled: Boolean) { Log.d(TAG, "System proxy request ignored; Android VPN TUN owns routing") }
        override fun connectSSHAgent(): Int = throw UnsupportedOperationException("SSH agent not supported on Android")
        override fun triggerNativeCrash() {}
        override fun writeDebugMessage(message: String) {
            if (stagedGroupActive) return
            if (message.isBlank()) return
            val safeMessage = message
                .replace(NATIVE_VLESS_PATTERN, "vless://[скрыто]")
                .replace(
                    NATIVE_SECRET_PATTERN,
                    "$1$2<скрыто>"
                )
                .take(500)
            if (Log.isLoggable(TAG, Log.DEBUG)) Log.d(TAG, safeMessage)
            runCatching { diagnosticLog.addNative("sing-box: $safeMessage") }
        }
    }

    private class VentoStringIterator(values: List<String>) : StringIterator {
        private val iterator = values.iterator()
        private val count = values.size
        override fun hasNext(): Boolean = iterator.hasNext()
        override fun next(): String = if (iterator.hasNext()) iterator.next() else ""
        override fun len(): Int = count
    }

    /**
     * Typed libbox 1.14 TUN adapter. Keep the PFD alive while the Go service
     * owns its duplicated descriptor; replace/close it only after establish().
     */
    private fun openTunTyped(options: TunOptions): Int {
        val builder = vpnService.Builder()
            .setSession("Vento · sing-box")
            .setMtu(options.mtu)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)

        val probeAddresses = mutableSetOf<InetAddress>()
        val probePrefixes = mutableListOf<VpnSourcePrefix>()
        val probeDns = mutableSetOf<InetAddress>()
        val inet4 = options.inet4Address
        while (inet4.hasNext()) {
            val address = inet4.next()
            builder.addAddress(address.address(), address.prefix())
            val parsed=InetAddress.getByName(address.address())
            probeAddresses += parsed
            probePrefixes += VpnSourcePrefix(parsed,address.prefix())
        }
        val inet6 = options.inet6Address
        while (inet6.hasNext()) {
            val address = inet6.next()
            builder.addAddress(address.address(), address.prefix())
            val parsed=InetAddress.getByName(address.address())
            probeAddresses += parsed
            probePrefixes += VpnSourcePrefix(parsed,address.prefix())
        }

        val autoRoute = options.autoRoute
        val included = mutableListOf<String>()
        val includePackages = options.includePackage
        while (includePackages.hasNext()) included += includePackages.next()
        val excluded = mutableListOf<String>()
        val excludePackages = options.excludePackage
        while (excludePackages.hasNext()) excluded += excludePackages.next()
        NativeAppRoutingGuard.requireNativePolicy(activeConfig, autoRoute, included, excluded)
        val packageManager = vpnService.packageManager
        @Suppress("DEPRECATION")
        fun packageIdentity(name: String): NativeAppRoutingGuard.PackageIdentity {
            val info = packageManager.getPackageInfo(name, 0)
            val uid = packageManager.getPackageUid(name, 0)
            return NativeAppRoutingGuard.PackageIdentity(
                uid, info.sharedUserId != null, packageManager.getPackagesForUid(uid)?.toSet().orEmpty()
            )
        }
        val routingIdentities = NativeAppRoutingGuard.snapshot(included + excluded, ::packageIdentity)
        if (autoRoute) {
            val dnsServers = options.dnsServerAddress
            while (dnsServers.hasNext()) {
                val dns = dnsServers.next()
                if (dns.isNotBlank()) {
                    builder.addDnsServer(dns)
                    numericVpnAddress(dns)?.let{probeDns+=it}
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val routes4 = options.inet4RouteAddress
                var hasRoute4 = false
                while (routes4.hasNext()) {
                    val route = routes4.next()
                    builder.addRoute(android.net.IpPrefix(InetAddress.getByName(route.address()), route.prefix()))
                    hasRoute4 = true
                }
                if (!hasRoute4 && options.inet4Address.hasNext()) builder.addRoute("0.0.0.0", 0)

                val routes6 = options.inet6RouteAddress
                var hasRoute6 = false
                while (routes6.hasNext()) {
                    val route = routes6.next()
                    builder.addRoute(android.net.IpPrefix(InetAddress.getByName(route.address()), route.prefix()))
                    hasRoute6 = true
                }
                if (!hasRoute6 && options.inet6Address.hasNext()) builder.addRoute("::", 0)

                val excluded4 = options.inet4RouteExcludeAddress
                while (excluded4.hasNext()) {
                    val route = excluded4.next()
                    builder.excludeRoute(android.net.IpPrefix(InetAddress.getByName(route.address()), route.prefix()))
                }
                val excluded6 = options.inet6RouteExcludeAddress
                while (excluded6.hasNext()) {
                    val route = excluded6.next()
                    builder.excludeRoute(android.net.IpPrefix(InetAddress.getByName(route.address()), route.prefix()))
                }
            } else {
                val routes4 = options.inet4RouteRange
                while (routes4.hasNext()) {
                    val route = routes4.next()
                    builder.addRoute(route.address(), route.prefix())
                }
                val routes6 = options.inet6RouteRange
                while (routes6.hasNext()) {
                    val route = routes6.next()
                    builder.addRoute(route.address(), route.prefix())
                }
            }

            NativeAppRoutingGuard.configure(
                included, excluded,
                verifyInstalled = { vpnService.packageManager.getApplicationInfo(it, 0) },
                allow = { builder.addAllowedApplication(it) },
                disallow = { builder.addDisallowedApplication(it) }
            )
        }

        NativeAppRoutingGuard.requireUnchanged(routingIdentities, ::packageIdentity)
        val descriptor = builder.establish()
            ?: throw IllegalStateException("Android не создал TUN для sing-box")
        try {
            // Do not hand a descriptor with a changed app identity to the core.
            NativeAppRoutingGuard.requireUnchanged(routingIdentities, ::packageIdentity)
        } catch (e: Exception) {
            runCatching { descriptor.close() }
            throw e
        }
        val previous = tunDescriptor
        tunDescriptor = descriptor
        vpnFlowWitnesses.clear()
        tunProbeAddresses = probeAddresses.toSet()
        tunProbePrefixes = probePrefixes.toList()
        tunProbeDns = probeDns.toSet()
        if (previous !== descriptor) {
            runCatching { previous?.close() }
                .onFailure { Log.w(TAG, "Previous TUN descriptor close failed", it) }
        }
        DiagnosticsStore(vpnService).add("sing-box: Android TUN создан fd=${descriptor.fd}")
        return descriptor.fd
    }

    private fun closeTun() {
        val descriptor = tunDescriptor
        tunDescriptor = null
        tunProbeAddresses = emptySet()
        tunProbePrefixes = emptyList()
        tunProbeDns = emptySet()
        vpnFlowWitnesses.clear()
        runCatching { descriptor?.close() }
            .onFailure { Log.w(TAG, "TUN descriptor close failed", it) }
    }

    private fun invoke(target: Any, name: String, vararg args: Any?): Any? {
        val method = target.javaClass.methods.firstOrNull {
            it.name == name && it.parameterTypes.size == args.size &&
                it.parameterTypes.indices.all { index ->
                    args[index] == null || boxed(it.parameterTypes[index]).isAssignableFrom(args[index]!!.javaClass)
                }
        } ?: throw NoSuchMethodException("${target.javaClass.name}.$name")
        return method.invoke(target, *args)
    }

    private fun invokeStatic(type: Class<*>, name: String, vararg args: Any?): Any? {
        val method = type.methods.firstOrNull {
            it.name == name && java.lang.reflect.Modifier.isStatic(it.modifiers) &&
                it.parameterTypes.size == args.size &&
                it.parameterTypes.indices.all { index ->
                    args[index] == null || boxed(it.parameterTypes[index]).isAssignableFrom(args[index]!!.javaClass)
                }
        } ?: throw NoSuchMethodException("${type.name}.$name")
        return method.invoke(null, *args)
    }

    private fun setProperty(target: Any, setter: String, value: Any) {
        invoke(target, setter, value)
    }

    private fun setOptionalProperty(target: Any, setter: String, value: Any) {
        val exists = target.javaClass.methods.any {
            it.name == setter && it.parameterTypes.size == 1 &&
                boxed(it.parameterTypes[0]).isAssignableFrom(value.javaClass)
        }
        if (exists) invoke(target, setter, value)
    }

    private fun property(target: Any, getter: String): Any? =
        target.javaClass.methods.firstOrNull { it.name == getter && it.parameterTypes.isEmpty() }?.invoke(target)

    private fun numberProperty(target: Any, getter: String, fallback: Int): Int =
        (property(target, getter) as? Number)?.toInt() ?: fallback

    private fun booleanProperty(target: Any, getter: String, fallback: Boolean): Boolean =
        property(target, getter) as? Boolean ?: fallback

    private fun member(target: Any, vararg names: String): Any? =
        names.firstNotNullOfOrNull { name ->
            target.javaClass.methods.firstOrNull { it.name == name && it.parameterTypes.isEmpty() }?.invoke(target)
        }

    private fun hasNext(iterator: Any): Boolean =
        (member(iterator, "hasNext") as? Boolean) ?: false

    private fun next(iterator: Any): Any? = member(iterator, "next")

    private fun defaultObject(type: Class<*>): Any? =
        runCatching { type.getDeclaredConstructor().newInstance() }.getOrNull()

    private fun defaultValue(type: Class<*>): Any? = when (type) {
        java.lang.Boolean.TYPE -> false
        java.lang.Byte.TYPE -> 0.toByte()
        java.lang.Short.TYPE -> 0.toShort()
        java.lang.Integer.TYPE -> 0
        java.lang.Long.TYPE -> 0L
        java.lang.Float.TYPE -> 0f
        java.lang.Double.TYPE -> 0.0
        java.lang.Character.TYPE -> '\u0000'
        java.lang.Void.TYPE -> null
        else -> null
    }

    private fun boxed(type: Class<*>): Class<*> = when (type) {
        java.lang.Boolean.TYPE -> java.lang.Boolean::class.java
        java.lang.Byte.TYPE -> java.lang.Byte::class.java
        java.lang.Short.TYPE -> java.lang.Short::class.java
        java.lang.Integer.TYPE -> java.lang.Integer::class.java
        java.lang.Long.TYPE -> java.lang.Long::class.java
        java.lang.Float.TYPE -> java.lang.Float::class.java
        java.lang.Double.TYPE -> java.lang.Double::class.java
        java.lang.Character.TYPE -> java.lang.Character::class.java
        else -> type
    }

    private fun unwrap(error: Exception): Exception =
        (error as? java.lang.reflect.InvocationTargetException)?.targetException as? Exception ?: error

    companion object {
        private val groupDiagnosticGenerations = AtomicLong()
        private const val TAG = "VentoSingBox"
        private val NATIVE_VLESS_PATTERN = Regex("(?i)vless://[^\\s]+")
        private val NATIVE_SECRET_PATTERN = Regex("(?i)(uuid|password|token|public[_-]?key|private[_-]?key|session[_-]?key|seq[_-]?key|x[_-]?padding[_-]?key|authorization|cookie)([\\s:=]+)([^\\s,;\\\"}]+)")
    }
}
