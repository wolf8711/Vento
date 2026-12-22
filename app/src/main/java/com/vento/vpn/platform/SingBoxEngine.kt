package com.vento.vpn.platform

import android.net.VpnService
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
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification
import io.nekohasekai.libbox.NetworkInterface as LibboxNetworkInterface
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.net.InetAddress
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
    private val onStopped: () -> Unit
) {
    private val diagnosticLog = DiagnosticsStore(vpnService)
    private var commandServer: CommandServer? = null
    @Volatile private var activeConfig: String? = null
    private var tunDescriptor: ParcelFileDescriptor? = null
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
        val config = NativeLogPolicy.configure(VlessSingBoxConfig.create(profile, fullRoute, appRouting, wsHostMode, runtimePolicy), detailed)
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
            server.start()
            commandServer = server
            activeConfig = config
            server.startOrReloadService(config, OverrideOptions())
            started = true
            val diagnostics = DiagnosticsStore(vpnService)
            diagnostics.add(
                "sing-box: ядро запущено; VLESS TCP/${profile.security}; маршрут=${if (fullRoute) "весь трафик" else "только DNS"}"
            )
        } catch (error: Exception) {
            commandServer = null
            activeConfig = null
            runCatching { server.close() }
            runCatching { server.closeService() }
            AndroidDefaultNetworkMonitor.stop(vpnService)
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
        check(VpnService.prepare(vpnService) == null) { "Android VPN permission is missing" }
        val connectionPrefs = vpnService.getSharedPreferences("vento_connection_settings", android.content.Context.MODE_PRIVATE)
        val muxEnabled = connectionPrefs.getBoolean("mux_enabled", false)
        val tlsRecordFragment = connectionPrefs.getBoolean("tls_record_fragment_enabled", false)
        val tunMtu = connectionPrefs.getInt("tun_mtu", 1500).coerceIn(576, 9000)
        val quicProcessing = connectionPrefs.getString("quic_processing", "allow") ?: "allow"
        val dnsStrategy = connectionPrefs.getString("dns_ip_strategy", "prefer_ipv4") ?: "prefer_ipv4"
        val detailed = diagnosticLog.detailedNativeLogs()
        val config = NativeLogPolicy.configure(ProtocolSingBoxConfig.create(
            profile, fullRoute, appRouting, runtimePolicy,
            muxEnabled = muxEnabled,
            tlsRecordFragment = tlsRecordFragment,
            tunMtu = tunMtu,
            quicProcessing = quicProcessing,
            dnsStrategy = dnsStrategy
        ), detailed)
        diagnosticLog.add("sing-box: уровень журнала ${NativeLogPolicy.level(detailed)}")
        SingBoxConfigValidator.requireValid(config)
        setupLibbox()
        val platform = VentoPlatformInterface()
        val handler = VentoCommandServerHandler()
        val server = CommandServer(handler, platform)
        try {
            server.start()
            commandServer = server
            activeConfig = config
            server.startOrReloadService(config, OverrideOptions())
            started = true
            DiagnosticsStore(vpnService).add(
                "sing-box: ядро запущено; ${profile.protocol}; маршрут=${if (fullRoute) "весь трафик" else "только DNS"}"
            )
        } catch (error: Exception) {
            commandServer = null
            activeConfig = null
            runCatching { server.close() }
            runCatching { server.closeService() }
            AndroidDefaultNetworkMonitor.stop(vpnService)
            closeTun()
            throw unwrap(error)
        }
    }

    /**
     * libbox's callback has a void return type; propagate protect() failure
     * through a latch and fail closed after each real connectivity probe.
     */
    fun assertUpstreamSocketsProtected() {
        check(!upstreamProtectFailed.get()) {
            "Android не смог исключить исходящий сокет sing-box из VPN (VpnService.protect вернул false)"
        }
    }

    @Synchronized
    fun stop() {
        stopping = true
        val server = commandServer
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
        AndroidDefaultNetworkMonitor.stop(vpnService)
        closeTun()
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
                upstreamProtectFailed.set(true)
                Log.e(TAG, "CRITICAL: VpnService.protect(fd=$fd) returned false; upstream socket must not be used")
                runCatching {
                    DiagnosticsStore(vpnService).add("КРИТИЧЕСКАЯ ОШИБКА: protect() вернул false для upstream-сокета; подключение запрещено")
                }
            }
        }
        override fun openTun(options: TunOptions): Int = openTunTyped(options)
        override fun findConnectionOwner(ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int): ConnectionOwner {
            val uid = runCatching { if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) vpnService.getSystemService(android.net.ConnectivityManager::class.java).getConnectionOwnerUid(ipProtocol, java.net.InetSocketAddress(sourceAddress, sourcePort), java.net.InetSocketAddress(destinationAddress, destinationPort)) else Libbox.findConnectionOwner(ipProtocol, sourceAddress, sourcePort, destinationAddress, destinationPort).userId }.getOrElse { Log.w(TAG, "findConnectionOwner failed; owner unknown", it); android.os.Process.INVALID_UID }
            if (uid == android.os.Process.INVALID_UID) return ConnectionOwner().apply { userId = android.os.Process.INVALID_UID }
            val packages = runCatching { vpnService.packageManager.getPackagesForUid(uid)?.toList().orEmpty() }.getOrElse { Log.w(TAG, "getPackagesForUid failed", it); emptyList() }
            return ConnectionOwner().apply { userId = uid; userName = packages.firstOrNull() ?: ""; setAndroidPackageNames(VentoStringIterator(packages)) }
        }
        override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
            AndroidDefaultNetworkMonitor.start(vpnService, listener) {
                runCatching { commandServer?.resetNetwork() }
                    .onFailure { Log.w(TAG, "libbox resetNetwork after handover failed", it) }
            }
        }
        override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) { AndroidDefaultNetworkMonitor.stop(vpnService) }
        override fun getInterfaces(): NetworkInterfaceIterator = buildNetworkInterfaces()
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
            val config = activeConfig ?: return
            runCatching { commandServer?.startOrReloadService(config, OverrideOptions()) }
                .onFailure { Log.e(TAG, "libbox requested service reload failed", it) }
        }
        override fun serviceStop() {
            // This callback crosses the Go/JNI boundary: never let an app-side
            // exception unwind into libbox and abort the process.
            runCatching {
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

    private class VentoNetworkInterfaceIterator(values: List<io.nekohasekai.libbox.NetworkInterface>) : NetworkInterfaceIterator {
        private val iterator = values.iterator()
        override fun hasNext(): Boolean = iterator.hasNext()
        override fun next(): io.nekohasekai.libbox.NetworkInterface = if (iterator.hasNext()) iterator.next() else io.nekohasekai.libbox.NetworkInterface()
    }
    /**
     * Report Android's physical interfaces to libbox. Returning an empty iterator
     * here makes interface selection/network routing unreliable on Android.
     * Every JNI-facing callback is fail-safe: platform API failures return an
     * empty iterator rather than throwing across the Go/JNI boundary.
     */
    private fun buildNetworkInterfaces(): NetworkInterfaceIterator = runCatching {
        val connectivity = vpnService.getSystemService(android.net.ConnectivityManager::class.java)
        // Android's ConnectivityManager is the source of truth for networks
        // owned by the system. Do not require java.net.NetworkInterface to
        // enumerate the same device: on some Android builds that list can lag
        // behind LinkProperties during VPN startup.
        val networks = runCatching { connectivity.allNetworks.toList() }
            .getOrElse { AndroidDefaultNetworkMonitor.physicalNetworkSnapshot() }
        val entries = networks.mapNotNull { network ->
            val link = connectivity.getLinkProperties(network) ?: return@mapNotNull null
            val caps = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
            if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@mapNotNull null
            val name = link.interfaceName?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            // if_nametoindex queries the kernel directly and avoids depending
            // on NetworkInterface.getNetworkInterfaces() enumeration timing.
            val interfaceIndex = runCatching { android.system.Os.if_nametoindex(name) }.getOrDefault(0)
            if (interfaceIndex <= 0) {
                Log.w(TAG, "Skipping physical network $network: interface $name has no kernel index")
                return@mapNotNull null
            }
            LibboxNetworkInterface().apply {
                this.name = name
                dnsServer = VentoStringIterator(link.dnsServers.mapNotNull { it.hostAddress })
                type = when {
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                index = interfaceIndex
                if (link.mtu > 0) runCatching { mtu = link.mtu }
                addresses = VentoStringIterator(link.linkAddresses.mapNotNull { address ->
                    address.address?.hostAddress?.let { "$it/${address.prefixLength}" }
                })
                flags = android.system.OsConstants.IFF_UP or android.system.OsConstants.IFF_RUNNING
                metered = !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            }
        }
        Log.i(TAG, "Enumerated ${entries.size} physical Internet interface(s) for libbox: ${entries.joinToString { "${it.name}#${it.index}" }}")
        VentoNetworkInterfaceIterator(entries)
    }.getOrElse {
        Log.w(TAG, "Cannot enumerate Android network interfaces; using empty list", it)
        VentoNetworkInterfaceIterator(emptyList())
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

        val inet4 = options.inet4Address
        while (inet4.hasNext()) {
            val address = inet4.next()
            builder.addAddress(address.address(), address.prefix())
        }
        val inet6 = options.inet6Address
        while (inet6.hasNext()) {
            val address = inet6.next()
            builder.addAddress(address.address(), address.prefix())
        }

        if (options.autoRoute) {
            val dnsServers = options.dnsServerAddress
            while (dnsServers.hasNext()) {
                val dns = dnsServers.next()
                if (dns.isNotBlank()) builder.addDnsServer(dns)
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

            val includePackages = options.includePackage
            while (includePackages.hasNext()) {
                val packageName = includePackages.next()
                if (packageName.isNotBlank()) {
                    try {
                        builder.addAllowedApplication(packageName)
                    } catch (error: Exception) {
                        Log.w(TAG, "Cannot allow VPN package $packageName", error)
                    }
                }
            }
            val excludePackages = options.excludePackage
            while (excludePackages.hasNext()) {
                val packageName = excludePackages.next()
                if (packageName.isNotBlank()) {
                    try {
                        builder.addDisallowedApplication(packageName)
                    } catch (error: Exception) {
                        Log.w(TAG, "Cannot exclude VPN package $packageName", error)
                    }
                }
            }
        }

        val descriptor = builder.establish()
            ?: throw IllegalStateException("Android не создал TUN для sing-box")
        val previous = tunDescriptor
        tunDescriptor = descriptor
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
        private const val TAG = "VentoSingBox"
        private val NATIVE_VLESS_PATTERN = Regex("(?i)vless://[^\\s]+")
        private val NATIVE_SECRET_PATTERN = Regex("(?i)(uuid|password|token|public[_-]?key|private[_-]?key|session[_-]?key|seq[_-]?key|x[_-]?padding[_-]?key|authorization|cookie)([\\s:=]+)([^\\s,;\\\"}]+)")
    }
}
