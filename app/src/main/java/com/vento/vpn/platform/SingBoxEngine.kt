package com.vento.vpn.platform

import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.VlessProfile
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.protocol.vless.VlessSingBoxConfig
import java.net.InetAddress
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method
import java.lang.reflect.Proxy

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
    private var commandServer: Any? = null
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

        val platformClass = Class.forName("io.nekohasekai.libbox.PlatformInterface")
        val handlerClass = Class.forName("io.nekohasekai.libbox.CommandServerHandler")
        val platform = Proxy.newProxyInstance(
            platformClass.classLoader,
            arrayOf(platformClass),
            PlatformHandler()
        )
        val handler = Proxy.newProxyInstance(
            handlerClass.classLoader,
            arrayOf(handlerClass),
            HandlerProxy()
        )

        val serverClass = Class.forName("io.nekohasekai.libbox.CommandServer")
        val server = serverClass.constructors.firstOrNull { constructor ->
            val types = constructor.parameterTypes
            types.size == 2 && types[0].isAssignableFrom(handlerClass) &&
                types[1].isAssignableFrom(platformClass)
        }?.newInstance(handler, platform)
            ?: throw IllegalStateException("Не найден конструктор libbox CommandServer")

        try {
            invoke(server, "start")
            val overrideClass = Class.forName("io.nekohasekai.libbox.OverrideOptions")
            val overrideOptions = overrideClass.getDeclaredConstructor().newInstance()
            invoke(server, "startOrReloadService", config, overrideOptions)
            commandServer = server
            started = true
            val diagnostics = DiagnosticsStore(vpnService)
            diagnostics.add(
                "sing-box: ядро запущено; VLESS TCP/${profile.security}; маршрут=${if (fullRoute) "весь трафик" else "только DNS"}"
            )
        } catch (error: Exception) {
            runCatching { invoke(server, "closeService") }
            runCatching { invoke(server, "close") }
            closeTun()
            throw unwrap(error)
        }
    }

    @Synchronized
    fun stop() {
        val server = commandServer
        commandServer = null
        started = false
        if (server != null) {
            runCatching { invoke(server, "closeService") }
                .onFailure { Log.w(TAG, "libbox closeService failed", it) }
            runCatching { invoke(server, "close") }
                .onFailure { Log.w(TAG, "libbox close failed", it) }
        }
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

    private inner class PlatformHandler : InvocationHandler {
        override fun invoke(proxy: Any, method: Method, args: Array<out Any?>?): Any? {
            val values = args ?: emptyArray()
            return when (method.name) {
                "toString" -> "VentoSingBoxPlatform"
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> proxy === values.firstOrNull()
                "usePlatformAutoDetectInterfaceControl" -> true
                "autoDetectInterfaceControl" -> {
                    val fd = (values.firstOrNull() as? Number)?.toInt()
                        ?: throw IllegalArgumentException("libbox supplied an invalid socket fd")
                    if (!vpnService.protect(fd)) throw IllegalStateException("VpnService.protect(fd) failed")
                    null
                }
                "openTun" -> openTun(values.firstOrNull()
                    ?: throw IllegalArgumentException("libbox supplied no TunOptions"))
                "startDefaultInterfaceMonitor" -> {
                    AndroidDefaultNetworkMonitor.start(vpnService, values.firstOrNull())
                    null
                }
                "closeDefaultInterfaceMonitor" -> {
                    AndroidDefaultNetworkMonitor.stop(vpnService)
                    null
                }
                "clearDNSCache", "startNeighborMonitor", "closeNeighborMonitor",
                "registerMyInterface" -> null
                "underNetworkExtension", "includeAllNetworks" -> false
                "usePlatformShell", "usePlatformBridge", "usePlatformAutoRedirect" -> false
                "findConnectionOwner" -> defaultObject(method.returnType)
                "getInterfaces" -> buildNetworkInterfaces(method.returnType)
                "readWIFIState", "localDNSTransport", "createBridge", "createAutoRedirect" -> null
                "connectSSHAgent" -> -1
                "checkPlatformShell" -> null
                "sendNotification", "cancelNotification" -> null
                else -> defaultValue(method.returnType)
            }
        }
    }

    private inner class HandlerProxy : InvocationHandler {
        override fun invoke(proxy: Any, method: Method, args: Array<out Any?>?): Any? {
            val values = args ?: emptyArray()
            return when (method.name) {
                "toString" -> "VentoSingBoxCommandHandler"
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> proxy === values.firstOrNull()
                "serviceStop" -> {
                    DiagnosticsStore(vpnService).add("sing-box: ядро запросило остановку")
                    onStopped()
                    null
                }
                "writeDebugMessage" -> {
                    val message = values.firstOrNull()?.toString().orEmpty()
                    if (message.isNotBlank()) {
                        val safeMessage = message
                            .replace(Regex("(?i)(uuid|password|token)=?[^\\s,;]+"), "$1=<скрыто>")
                            .take(500)
                        Log.d(TAG, safeMessage)
                        DiagnosticsStore(vpnService).add("sing-box: $safeMessage")
                    }
                    null
                }
                "connectSSHAgent" -> -1
                "getSystemProxyStatus" -> null
                "setSystemProxyEnabled", "serviceReload", "triggerNativeCrash" -> null
                else -> defaultValue(method.returnType)
            }
        }
    }

    /**
     * Report Android's physical interfaces to libbox. Returning an empty iterator
     * here makes interface selection/network routing unreliable on Android.
     * Every JNI-facing callback is fail-safe: platform API failures return an
     * empty iterator rather than throwing across the Go/JNI boundary.
     */
    private fun buildNetworkInterfaces(iteratorType: Class<*>): Any {
        return try {
            val connectivity = vpnService.getSystemService(android.net.ConnectivityManager::class.java)
            val systemInterfaces = java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            val interfaceClass = Class.forName("io.nekohasekai.libbox.NetworkInterface")
            val iteratorClass = iteratorType
            val entries = connectivity.allNetworks.mapNotNull { network ->
                val link = connectivity.getLinkProperties(network) ?: return@mapNotNull null
                val caps = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
                // Never advertise this VPN's own TUN interface back to sing-box:
                // doing so can select the tunnel as its own upstream and loop traffic.
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
                val name = link.interfaceName ?: return@mapNotNull null
                val system = systemInterfaces.firstOrNull { it.name == name } ?: return@mapNotNull null
                val item = interfaceClass.getDeclaredConstructor().newInstance()
                setReflective(item, "setName", name)
                setReflective(item, "setDnsServer", stringIterator(
                    Class.forName("io.nekohasekai.libbox.StringIterator"),
                    link.dnsServers.mapNotNull { it.hostAddress }
                ))
                val libbox = Class.forName("io.nekohasekai.libbox.Libbox")
                val typeName = when {
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "InterfaceTypeWIFI"
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "InterfaceTypeCellular"
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "InterfaceTypeEthernet"
                    else -> "InterfaceTypeOther"
                }
                val type = runCatching { libbox.getField(typeName).getInt(null) }.getOrDefault(0)
                setReflective(item, "setType", type)
                setReflective(item, "setIndex", system.index)
                runCatching { setReflective(item, "setMtu", system.mtu) }
                setReflective(item, "setAddresses", stringIterator(
                    Class.forName("io.nekohasekai.libbox.StringIterator"),
                    system.interfaceAddresses.map { address ->
                        "${address.address.hostAddress}/${address.networkPrefixLength}"
                    }
                ))
                var flags = 0
                if (caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    flags = android.system.OsConstants.IFF_UP or android.system.OsConstants.IFF_RUNNING
                }
                if (system.isLoopback) flags = flags or android.system.OsConstants.IFF_LOOPBACK
                if (system.isPointToPoint) flags = flags or android.system.OsConstants.IFF_POINTOPOINT
                if (system.supportsMulticast()) flags = flags or android.system.OsConstants.IFF_MULTICAST
                setReflective(item, "setFlags", flags)
                setReflective(item, "setMetered",
                    !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED))
                item
            }
            val cursor = entries.iterator()
            Proxy.newProxyInstance(iteratorClass.classLoader, arrayOf(iteratorClass)) { proxy, method, args ->
                when (method.name) {
                    "hasNext" -> cursor.hasNext()
                    "next" -> if (cursor.hasNext()) cursor.next() else interfaceClass.getDeclaredConstructor().newInstance()
                    "len" -> entries.size
                    "toString" -> "VentoNetworkInterfaceIterator"
                    "hashCode" -> System.identityHashCode(proxy)
                    "equals" -> proxy === args?.firstOrNull()
                    else -> defaultValue(method.returnType)
                }
            }
        } catch (error: Exception) {
            Log.w(TAG, "Cannot enumerate Android network interfaces", error)
            emptyIterator(iteratorType)
        }
    }

    private fun setReflective(target: Any, setter: String, value: Any) {
        val method = target.javaClass.methods.firstOrNull {
            it.name == setter && it.parameterTypes.size == 1 &&
                boxed(it.parameterTypes[0]).isAssignableFrom(value.javaClass)
        } ?: throw NoSuchMethodException("${target.javaClass.name}.$setter")
        method.invoke(target, value)
    }

    private fun stringIterator(type: Class<*>, values: List<String>): Any {
        val iterator = values.iterator()
        val size = values.size
        return Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { proxy, method, args ->
            when (method.name) {
                "hasNext" -> iterator.hasNext()
                "next" -> if (iterator.hasNext()) iterator.next() else ""
                // libbox uses Len() to size/copy iterator contents. Returning 0
                // silently discarded every DNS server passed by Android.
                "len" -> size
                "toString" -> "VentoStringIterator"
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> proxy === args?.firstOrNull()
                else -> defaultValue(method.returnType)
            }
        }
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

    private fun emptyIterator(returnType: Class<*>): Any {
        return Proxy.newProxyInstance(returnType.classLoader, arrayOf(returnType)) { proxy, method, args ->
            when (method.name) {
                "hasNext" -> false
                "len" -> 0
                "toString" -> "EmptyLibboxIterator"
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> proxy === args?.firstOrNull()
                else -> defaultValue(method.returnType)
            }
        }
    }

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
