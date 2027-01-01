package com.vento.vpn.platform

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.LinkProperties
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import com.vento.vpn.core.profile.AutoUpstream
import com.vento.vpn.core.profile.autoUpstreamFromTransports
import io.nekohasekai.libbox.InterfaceUpdateListener
import java.net.NetworkInterface
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * Tracks physical (non-VPN) Android networks for libbox and the local DNS
 * transport. A VPN network is never accepted as an upstream to avoid DNS loops.
 */
internal object AndroidDefaultNetworkMonitor {
    private const val TAG = "VentoNetwork"
    private var manager: ConnectivityManager? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var listener: InterfaceUpdateListener? = null
    @Volatile var defaultNetwork: Network? = null
        private set
    @Volatile private var publishedInterfaceName: String? = null
    @Volatile private var publishedInterfaceIndex: Int = 0

    data class PhysicalInterface(
        val network: Network,
        val name: String,
        val index: Int,
        val dnsServers: List<String>,
        val addresses: List<String>,
        val mtu: Int,
        val metered: Boolean
    ) {
        fun diagnostic(): String =
            "$name#$index, DNS=${dnsServers.joinToString(",").ifBlank { "нет" }}, MTU=$mtu, IP=${addresses.joinToString(",")}"
    }

    /**
     * Returns a physical INTERNET network, preferring Android-validated connectivity,
     * but also allowing an unvalidated mobile network. Never accepts the app's VPN.
     * Network.socketFactory created from this handle bypasses the VPN routing
     * table and is suitable for direct server latency measurements.
     */
    fun findPhysicalNetwork(context: Context): Network? {
        val cm = context.applicationContext.getSystemService(ConnectivityManager::class.java)
        val candidates = buildList {
            defaultNetwork?.let(::add)
            runCatching { cm.activeNetwork }.getOrNull()?.let { if (it !in this) add(it) }
            runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
                .filterNot { it in this }.forEach(::add)
        }
        // Prefer a network Android has actually validated for internet access.
        // If Wi-Fi is connected to a hotspot with working LTE upstream, Android
        // validates that Wi-Fi network and it remains the correct path. If Wi-Fi
        // has no internet but cellular is validated, AUTO falls back to cellular.
        val ordered = candidates.distinct().sortedByDescending { network ->
            runCatching {
                cm.getNetworkCapabilities(network)
                    ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
            }.getOrDefault(false)
        }
        return ordered.firstOrNull { network ->
            runCatching {
                val caps = cm.getNetworkCapabilities(network) ?: return@runCatching false
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            }.getOrDefault(false)
        }
    }

    /** Classify exactly the physical handle used for probing; a VPN can report both radios. */
    fun autoUpstream(context: Context, network: Network?): AutoUpstream {
        if (network == null) return AutoUpstream.UNAVAILABLE
        val cm = context.applicationContext.getSystemService(ConnectivityManager::class.java)
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
            ?: return AutoUpstream.UNAVAILABLE
        return autoUpstreamFromTransports(
            internet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
            wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
            cellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
        )
    }

    /**
     * Synchronous preflight performed before CommandServer starts. Only a
     * physical INTERNET network with LinkProperties and a live kernel index
     * qualifies; the app VPN/TUN is explicitly excluded.
     */
    fun awaitPhysicalInterface(service: VpnService, timeoutMillis: Long = 12_000L, cancelled: () -> Boolean = { false }): PhysicalInterface? {
        val cm = service.getSystemService(ConnectivityManager::class.java)
        val deadline = android.os.SystemClock.elapsedRealtime() + timeoutMillis
        do {
            if (cancelled()) return null
            val all = runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
            val active = runCatching { cm.activeNetwork }.getOrNull()
            val candidates = buildList {
                active?.let { add(it) }
                all.filterNot { it == active }.forEach(::add)
            }
            // Prefer validated connectivity, retaining Android's active-network
            // order for ties (Wi-Fi hotspot with working LTE upstream stays Wi-Fi).
            val ordered = candidates.distinct().sortedByDescending { network ->
                runCatching {
                    cm.getNetworkCapabilities(network)
                        ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                }.getOrDefault(false)
            }
            ordered.firstNotNullOfOrNull { resolvePhysicalInterface(cm, it) }?.let { found ->
                Log.i(TAG, "Preflight physical interface ready: ${found.diagnostic()}")
                return found
            }
            try { Thread.sleep(250L) } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        } while (android.os.SystemClock.elapsedRealtime() < deadline)
        Log.e(TAG, "Preflight failed: no usable physical Wi-Fi/mobile interface")
        return null
    }

    fun awaitPublishedInterface(timeoutMillis: Long = 8_000L, cancelled: () -> Boolean = { false }): Boolean {
        val deadline = android.os.SystemClock.elapsedRealtime() + timeoutMillis
        synchronized(networkChanged) {
            while (publishedInterfaceName.isNullOrBlank() || publishedInterfaceIndex <= 0) {
                val remaining = deadline - android.os.SystemClock.elapsedRealtime()
                if (remaining <= 0L || cancelled()) return false
                try { networkChanged.wait(minOf(remaining, 100L)) } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return false
                }
            }
            return !cancelled()
        }
    }

    private fun resolvePhysicalInterface(cm: ConnectivityManager, network: Network): PhysicalInterface? =
        runCatching {
            val caps = cm.getNetworkCapabilities(network) ?: return@runCatching null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@runCatching null
            val props = cm.getLinkProperties(network) ?: return@runCatching null
            val name = props.interfaceName?.takeIf { it.isNotBlank() } ?: return@runCatching null
            val index = runCatching { android.system.Os.if_nametoindex(name) }.getOrDefault(0)
            if (index <= 0) return@runCatching null
            PhysicalInterface(
                network = network,
                name = name,
                index = index,
                dnsServers = props.dnsServers.mapNotNull { it.hostAddress },
                addresses = props.linkAddresses.mapNotNull { address ->
                    address.address?.hostAddress?.let { "$it/${address.prefixLength}" }
                },
                mtu = props.mtu,
                metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            )
        }.getOrNull()
    private val physicalNetworks = CopyOnWriteArraySet<Network>()
    private val networkChanged = Object()

    fun awaitDefaultNetwork(timeoutMillis: Long = 8_000L): Network? {
        val deadline = android.os.SystemClock.elapsedRealtime() + timeoutMillis
        synchronized(networkChanged) {
            while (true) {
                defaultNetwork?.let { return it }
                val remaining = deadline - android.os.SystemClock.elapsedRealtime()
                if (remaining <= 0L) return null
                try {
                    networkChanged.wait(remaining)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return null
                }
            }
        }
    }
    private val resetScheduler = Executors.newSingleThreadScheduledExecutor { runnable -> Thread(runnable, "Vento-NetworkReset").apply { isDaemon = true } }
    private var resetTask: ScheduledFuture<*>? = null
    private var lastInterfaceName: String? = null
    private var lastNetwork: Network? = null
    private var lastLinkSignature: String? = null
    private val ownership = NetworkMonitorOwnership()

    @Synchronized
    fun start(
        service: Context,
        owner: Any,
        updateListener: InterfaceUpdateListener?,
        isCurrentOwner: () -> Boolean,
        onSwitch: (() -> Unit)? = null
    ) {
        // The native callback may arrive after its CommandServer was retired.
        if (updateListener == null || !isCurrentOwner()) return
        clearCurrent(service)
        ownership.begin(owner, onSwitch)
        listener = updateListener
        val cm = service.getSystemService(ConnectivityManager::class.java)
        manager = cm
        val observerMode = physicalObserverMode(Build.VERSION.SDK_INT)
        fun preferredCallback(network: Network): Network? = callbackPreferredPhysicalNetwork(observerMode, network)
        val networkCallback = object : ConnectivityManager.NetworkCallback() {
            // start() seeds the same fields while Android may immediately dispatch
            // callbacks. Serialize the entire publication (including the native
            // listener acknowledgment), and reject callbacks from retired starts.
            private fun ifCurrent(block: () -> Unit) {
                synchronized(this@AndroidDefaultNetworkMonitor) {
                    if (callback !== this || manager !== cm) return
                    block()
                }
            }

            override fun onAvailable(network: Network) = ifCurrent {
                if (isPhysicalInternet(cm, network)) {
                    physicalNetworks.add(network)
                    chooseAndPublish(cm, preferredCallback(network))
                }
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = ifCurrent {
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    physicalNetworks.remove(network)
                    chooseAndPublish(cm)
                } else {
                    physicalNetworks.add(network)
                    chooseAndPublish(cm, preferredCallback(network))
                }
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = ifCurrent {
                if (physicalNetworks.contains(network)) chooseAndPublish(cm, preferredCallback(network))
            }

            override fun onLost(network: Network) = ifCurrent {
                physicalNetworks.remove(network)
                chooseAndPublish(cm)
            }
        }
        callback = networkCallback
        try {
            // Seed the snapshot before libbox asks getInterfaces(). The callback
            // will then keep it current and enumerate other physical networks.
            // activeNetwork can be this app's VPN, so always validate NOT_VPN.
            val activePhysical = runCatching { cm.activeNetwork }
                .getOrNull()
                ?.takeIf { isPhysicalInternet(cm, it) }

            // During VPN startup activeNetwork may already resolve to this VPN.
            // Seed all available physical networks so libbox has an upstream
            // interface before the first asynchronous callback arrives.
            val availablePhysical = runCatching { cm.allNetworks.toList() }
                .getOrDefault(emptyList())
                .filter { isPhysicalInternet(cm, it) }
            physicalNetworks.addAll(availablePhysical)
            if (activePhysical != null) physicalNetworks.add(activePhysical)

            // Observe NOT_VPN upstreams, never the app's own VPN. On Android
            // 8–11 a passive callback only needs ACCESS_NETWORK_STATE, already
            // declared by Vento. requestNetwork needs CHANGE_NETWORK_STATE
            // and previously failed with SecurityException and no default interface.
            val request = NetworkRequest.Builder().apply {
                addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                if (Build.VERSION.SDK_INT == Build.VERSION_CODES.M) {
                    removeCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    removeCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
                }
            }.build()
            val mainHandler = Handler(Looper.getMainLooper())
            registerPhysicalNetworkObserver(
                observerMode,
                bestMatching = {
                    cm.registerBestMatchingNetworkCallback(request, networkCallback, mainHandler)
                },
                passiveWithHandler = {
                    cm.registerNetworkCallback(request, networkCallback, mainHandler)
                },
                passive = {
                    cm.registerNetworkCallback(request, networkCallback)
                }
            ).getOrThrow()
            val initial = activePhysical
                ?: availablePhysical.firstOrNull { network ->
                    runCatching {
                        cm.getNetworkCapabilities(network)
                            ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                    }.getOrDefault(false)
                }
                ?: availablePhysical.firstOrNull()
            chooseAndPublish(cm, initial)
        } catch (error: Exception) {
            Log.w(TAG, "Cannot register physical network callback", error)
            // A failed observation is not permission to use a VPN/default
            // network as upstream or report a stale physical interface.
            runCatching { cm.unregisterNetworkCallback(networkCallback) }
            callback = null
            physicalNetworks.clear()
            defaultNetwork = null
            publishUnavailable()
        }
    }

    @Synchronized
    fun stop(service: Context, owner: Any) {
        // A late close from a previous native platform must not clear a newer
        // physical monitor, or cancel that newer session's pending reset.
        if (!ownership.owns(owner)) return
        clearCurrent(service)
    }

    private fun clearCurrent(service: Context) {
        ownership.clear()
        val cm = manager ?: service.getSystemService(ConnectivityManager::class.java)
        callback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        callback = null
        manager = null
        listener = null
        resetTask?.cancel(false)
        resetTask = null
        lastInterfaceName = null
        lastNetwork = null
        lastLinkSignature = null
        defaultNetwork = null
        publishedInterfaceName = null
        publishedInterfaceIndex = 0
        synchronized(networkChanged) { networkChanged.notifyAll() }
        physicalNetworks.clear()
    }

    /** Snapshot populated by registerNetworkCallback, including currently available networks. */
    fun physicalNetworkSnapshot(): List<Network> = physicalNetworks.toList()

    private fun isPhysicalInternet(cm: ConnectivityManager, network: Network): Boolean =
        runCatching {
            val caps = cm.getNetworkCapabilities(network) ?: return@runCatching false
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }.getOrDefault(false)

    @Synchronized
    private fun chooseAndPublish(cm: ConnectivityManager, preferred: Network? = null) {
        val active = runCatching { cm.activeNetwork }.getOrNull()
        // While the VPN is active, ConnectivityManager.activeNetwork commonly
        // points to the VPN itself. Keep the last known physical upstream stable
        // instead of switching to a secondary network merely because its
        // onAvailable/onLinkPropertiesChanged callback arrived later.
        val candidates = PhysicalNetworkCandidateOrder.ordered(
            active = active,
            current = defaultNetwork,
            preferred = preferred,
            available = physicalNetworks.toList()
        ).sortedByDescending { network ->
            runCatching {
                cm.getNetworkCapabilities(network)
                    ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
            }.getOrDefault(false)
        }
        val published = candidates.firstOrNull { publish(cm, it) }
        defaultNetwork = published
        if (published == null) publishUnavailable()
        synchronized(networkChanged) { networkChanged.notifyAll() }
    }

    private fun publish(cm: ConnectivityManager, network: Network): Boolean {
        try {
            val resolved = resolvePhysicalInterface(cm, network) ?: return false
            val previousName = lastInterfaceName
            val previousNetwork = lastNetwork
            val linkSignature = buildString {
                append(resolved.dnsServers.sorted().joinToString(","))
                append('|')
                append(resolved.addresses.sorted().joinToString(","))
                append('|')
                append(resolved.mtu)
            }
            val changed = previousNetwork != null &&
                (previousNetwork != network ||
                    previousName != resolved.name ||
                    publishedInterfaceIndex != resolved.index ||
                    lastLinkSignature != linkSignature)
            val previousIndex = publishedInterfaceIndex
            if (!notifyListener(resolved.name, resolved.index, resolved.metered, false)) return false
            // Publish one acknowledged snapshot. A concurrent callback must not
            // observe lastNetwork set while the interface index is still zero.
            lastInterfaceName = resolved.name
            lastNetwork = network
            lastLinkSignature = linkSignature
            publishedInterfaceName = resolved.name
            publishedInterfaceIndex = resolved.index
            if (changed) {
                scheduleNetworkReset()
                Log.i(
                    TAG,
                    "Physical network changed: ${previousName ?: "unknown"}#$previousIndex -> " +
                        "${resolved.name}#${resolved.index}; networkChanged=${previousNetwork != network}"
                )
            }
            Log.i(TAG, "Published physical interface: ${resolved.diagnostic()}")
            synchronized(networkChanged) { networkChanged.notifyAll() }
            return true
        } catch (error: Exception) {
            Log.w(TAG, "Unable to publish default interface", error)
            return false
        }
    }

    private fun publishUnavailable() {
        val wasPublished = !publishedInterfaceName.isNullOrBlank()
        publishedInterfaceName = null
        publishedInterfaceIndex = 0
        notifyListener("", -1, false, false)
        if (wasPublished) {
            Log.w(TAG, "Physical upstream unavailable; resetting libbox network")
            scheduleNetworkReset()
        }
        synchronized(networkChanged) { networkChanged.notifyAll() }
    }

    private fun scheduleNetworkReset() {
        LanSharing.stop("Физическая сеть изменилась · раздача выключена")
        resetTask?.cancel(false)
        val reset = ownership.schedule() ?: return
        resetTask = resetScheduler.schedule({
            // Do not look up a mutable new session's callback after a delayed
            // task was queued. Cancellation alone does not stop a running task.
            val action = synchronized(this@AndroidDefaultNetworkMonitor) {
                ownership.take(reset)
            }
            // Never execute native resetNetwork under the monitor lock.
            runCatching { action?.invoke() }
                .onFailure { Log.w(TAG, "libbox resetNetwork callback failed", it) }
        }, 1200, TimeUnit.MILLISECONDS)
    }

    private fun notifyListener(name: String, index: Int, metered: Boolean, expensive: Boolean): Boolean {
        val target = listener ?: return false
        return runCatching {
            target.updateDefaultInterface(name, index, metered, expensive)
            true
        }.onFailure { Log.w(TAG, "libbox default-interface callback failed", it) }.getOrDefault(false)
    }
}
