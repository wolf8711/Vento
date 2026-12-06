package com.vento.vpn.platform

import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.VlessProfile
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.protocol.vless.VlessSingBoxConfig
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
    private var commandServer: CommandServer? = null
    @Volatile private var activeConfig: String? = null
    private var tunDescriptor: ParcelFileDescriptor? = null
    private var started = false

    @Synchronized
    fun start(
        profile: VlessProfile,
        fullRoute: Boolean = false,
        appRouting: AppRoutingSettings = AppRoutingSettings()
    ) {
        check(!started) { "sing-box уже запущен" }
        check(VpnService.prepare(vpnService) == null) { "Android VPN permission is missing" }
        val config = VlessSingBoxConfig.create(profile, fullRoute, appRouting)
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
    fun stop() {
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

    private fun setupLibbox() = synchronized(SETUP_LOCK) {
        if (libboxSetup) return@synchronized
        val libbox = Class.forName("io.nekohasekai.libbox.Libbox")
        val setupClass = Class.forName("io.nekohasekai.libbox.SetupOptions")
        val options = setupClass.getDeclaredConstructor().newInstance()
        val workDir = (vpnService.getExternalFilesDir(null) ?: vpnService.filesDir).apply { mkdirs() }
        setProperty(options, "setBasePath", vpnService.filesDir.absolutePath)
        setProperty(options, "setWorkingPath", workDir.absolutePath)
        setProperty(options, "setTempPath", vpnService.cacheDir.absolutePath)
        // These metadata/debug setters vary between libbox wrapper revisions.
        // They are optional; missing methods must never abort VPN startup.
        setOptionalProperty(options, "setFixAndroidStack", true)
        setOptionalProperty(options, "setDebug", false)
        setOptionalProperty(options, "setCrashReportSource", "Vento")
        setOptionalProperty(options, "setAppVersion", "1")
        setOptionalProperty(options, "setAppMarketingVersion", "0.1.0")
        invokeStatic(libbox, "setup", options)
        libboxSetup = true
    }

    /** Strongly typed Android/libbox boundary. JNI callbacks fail safe. */
    private inner class VentoPlatformInterface : PlatformInterface {
        override fun localDNSTransport(): LocalDNSTransport? = VentoLocalDnsTransport
        override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
        override fun autoDetectInterfaceControl(fd: Int) { /* libbox handles socket protection for Android TUN */ }
        override fun openTun(options: TunOptions): Int = openTun(options as Any)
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
        override fun cancelNotification(identifier: String, typeID: Int) {}
        override fun sendNotification(notification: Notification) { Log.d(TAG, "libbox notification received") }
        override fun createBridge(options: io.nekohasekai.libbox.BridgeOptions): io.nekohasekai.libbox.BridgeSession = throw UnsupportedOperationException("platform bridge not used on Android")
    }

    private inner class VentoCommandServerHandler : CommandServerHandler {
        override fun serviceReload() {
            val config = activeConfig ?: return
            runCatching { commandServer?.startOrReloadService(config, OverrideOptions()) }
                .onFailure { Log.e(TAG, "libbox requested service reload failed", it) }
        }
        override fun serviceStop() { DiagnosticsStore(vpnService).add("sing-box: ядро запросило остановку"); onStopped() }
        override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
        override fun setSystemProxyEnabled(isEnabled: Boolean) { Log.d(TAG, "System proxy request ignored; Android VPN TUN owns routing") }
        override fun connectSSHAgent(): Int = throw UnsupportedOperationException("SSH agent not supported on Android")
        override fun triggerNativeCrash() {}
        override fun writeDebugMessage(message: String) {
            if (message.isBlank()) return
            val safeMessage = message.replace(Regex("(?i)(uuid|password|token)=?[^\\s,;]+"), "$1=<скрыто>").take(500)
            Log.d(TAG, safeMessage)
            runCatching { DiagnosticsStore(vpnService).add("sing-box: $safeMessage") }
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
        val systemInterfaces = java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
        val entries = connectivity.allNetworks.mapNotNull { network ->
            val link = connectivity.getLinkProperties(network) ?: return@mapNotNull null
            val caps = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
            // Do not feed our own TUN back as an upstream interface.
            if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
            val name = link.interfaceName ?: return@mapNotNull null
            val system = systemInterfaces.firstOrNull { it.name == name } ?: return@mapNotNull null
            LibboxNetworkInterface().apply {
                this.name = name
                dnsServer = VentoStringIterator(link.dnsServers.mapNotNull { it.hostAddress })
                type = when {
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                index = system.index
                runCatching { mtu = system.mtu }
                addresses = VentoStringIterator(system.interfaceAddresses.map { "${it.address.hostAddress}/${it.networkPrefixLength}" })
                var interfaceFlags = 0
                if (caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)) interfaceFlags = android.system.OsConstants.IFF_UP or android.system.OsConstants.IFF_RUNNING
                if (system.isLoopback) interfaceFlags = interfaceFlags or android.system.OsConstants.IFF_LOOPBACK
                if (system.isPointToPoint) interfaceFlags = interfaceFlags or android.system.OsConstants.IFF_POINTOPOINT
                if (system.supportsMulticast()) interfaceFlags = interfaceFlags or android.system.OsConstants.IFF_MULTICAST
                flags = interfaceFlags
                metered = !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            }
        }
        VentoNetworkInterfaceIterator(entries)
    }.getOrElse {
        Log.w(TAG, "Cannot enumerate Android network interfaces; using empty list", it)
        VentoNetworkInterfaceIterator(emptyList())
    }
    private fun openTun(options: Any): Int {
        closeTun()
        val mtu = numberProperty(options, "getMtu", 1500)
        val builder = vpnService.Builder()
            .setSession("Vento · sing-box")
            .setMtu(mtu)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)

        addAddressIterator(builder, options, "getInet4Address")
        addAddressIterator(builder, options, "getInet6Address")
        addStringIterator(builder, options, "getDnsServerAddress", "dns")

        if (booleanProperty(options, "getAutoRoute", false)) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                addPrefixIterator(builder, options, "getInet4RouteAddress", false)
                addPrefixIterator(builder, options, "getInet6RouteAddress", false)
                addPrefixIterator(builder, options, "getInet4RouteExcludeAddress", true)
                addPrefixIterator(builder, options, "getInet6RouteExcludeAddress", true)
            } else {
                addAddressIterator(builder, options, "getInet4RouteRange", route = true)
                addAddressIterator(builder, options, "getInet6RouteRange", route = true)
            }
            addPackageIterator(builder, options, "getIncludePackage", true)
            addPackageIterator(builder, options, "getExcludePackage", false)
        }

        val descriptor = builder.establish()
            ?: throw IllegalStateException("Android не создал TUN для sing-box")
        tunDescriptor = descriptor
        DiagnosticsStore(vpnService).add("sing-box: Android TUN создан")
        return descriptor.fd
    }

    private fun addAddressIterator(builder: VpnService.Builder, options: Any, getter: String, route: Boolean = false) {
        val iterator = property(options, getter) ?: return
        while (hasNext(iterator)) {
            val item = next(iterator) ?: continue
            val address = member(item, "address", "getAddress")?.toString() ?: continue
            val prefix = (member(item, "prefix", "getPrefix") as? Number)?.toInt() ?: continue
            if (route) builder.addRoute(address, prefix) else builder.addAddress(address, prefix)
        }
    }

    private fun addPrefixIterator(builder: VpnService.Builder, options: Any, getter: String, exclude: Boolean) {
        val iterator = property(options, getter) ?: return
        while (hasNext(iterator)) {
            val item = next(iterator) ?: continue
            val address = member(item, "address", "getAddress")?.toString() ?: continue
            val prefix = (member(item, "prefix", "getPrefix") as? Number)?.toInt() ?: continue
            if (exclude) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) builder.excludeRoute(android.net.IpPrefix(InetAddress.getByName(address), prefix))
            } else {
                builder.addRoute(address, prefix)
            }
        }
    }

    private fun addStringIterator(builder: VpnService.Builder, options: Any, getter: String, kind: String) {
        val iterator = property(options, getter) ?: return
        while (hasNext(iterator)) {
            val value = next(iterator)?.toString()?.takeIf { it.isNotBlank() } ?: continue
            if (kind == "dns") builder.addDnsServer(value)
        }
    }

    private fun addPackageIterator(builder: VpnService.Builder, options: Any, getter: String, allowed: Boolean) {
        val iterator = property(options, getter) ?: return
        while (hasNext(iterator)) {
            val packageName = next(iterator)?.toString()?.takeIf { it.isNotBlank() } ?: continue
            try {
                if (allowed) builder.addAllowedApplication(packageName) else builder.addDisallowedApplication(packageName)
            } catch (error: Exception) {
                Log.w(TAG, "Cannot apply per-app VPN rule for $packageName", error)
            }
        }
    }

    private fun emptyIterator(returnType: Class<*>): Any =
        VentoNetworkInterfaceIterator(emptyList())

    private fun closeTun() {
        try {
            tunDescriptor?.close()
        } catch (error: Exception) {
            Log.w(TAG, "TUN close failed", error)
        } finally {
            tunDescriptor = null
        }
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
        private val SETUP_LOCK = Any()
        @Volatile private var libboxSetup = false
    }
}
