package com.vento.vpn.platform

import android.content.Context
import android.util.Log
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.NetworkInterface as LibboxNetworkInterface
import io.nekohasekai.libbox.StringIterator

/** One physical interface inventory for both VPN and headless URLTest. */
internal object LibboxPhysicalInterfaces {
    private const val TAG = "VentoNetwork"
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
    fun enumerate(context: Context): NetworkInterfaceIterator = runCatching {
        val connectivity = context.getSystemService(android.net.ConnectivityManager::class.java)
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
}
