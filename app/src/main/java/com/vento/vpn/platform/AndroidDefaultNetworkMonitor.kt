package com.vento.vpn.platform

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.util.Log
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.net.NetworkInterface

/**
 * Bridges Android's default physical-network changes to libbox.
 * Callbacks are deliberately no-throw because they cross the Go/JNI boundary.
 */
internal object AndroidDefaultNetworkMonitor {
    private const val TAG = "VentoNetwork"
    private var manager: ConnectivityManager? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var listener: Any? = null

    @Synchronized
    fun start(service: VpnService, updateListener: Any?) {
        if (updateListener == null) return
        stop(service)
        listener = updateListener
        val cm = service.getSystemService(ConnectivityManager::class.java)
        manager = cm
        val networkCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = publish(cm, network)
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                publish(cm, network)
            override fun onLost(network: Network) {
                val current = runCatching { cm.activeNetwork }.getOrNull()
                if (current == null || current == network) publishUnavailable()
                else publish(cm, current)
            }
        }
        callback = networkCallback
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                cm.registerDefaultNetworkCallback(networkCallback)
            } else {
                @Suppress("DEPRECATION")
                cm.registerNetworkCallback(
                    android.net.NetworkRequest.Builder()
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        .build(),
                    networkCallback
                )
            }
            cm.activeNetwork?.let { publish(cm, it) } ?: publishUnavailable()
        } catch (error: Exception) {
            Log.w(TAG, "Cannot register default network callback", error)
            publishUnavailable()
        }
    }

    @Synchronized
    fun stop(service: VpnService) {
        val cm = manager ?: service.getSystemService(ConnectivityManager::class.java)
        callback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        callback = null
        manager = null
        listener = null
    }

    private fun publish(cm: ConnectivityManager, network: Network) {
        try {
            val caps = cm.getNetworkCapabilities(network) ?: return publishUnavailable()
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val props = cm.getLinkProperties(network) ?: return publishUnavailable()
            val name = props.interfaceName ?: return publishUnavailable()
            val ni = NetworkInterface.getByName(name) ?: return publishUnavailable()
            val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            notifyListener(name, ni.index, metered, false)
        } catch (error: Exception) {
            Log.w(TAG, "Unable to publish default interface", error)
            publishUnavailable()
        }
    }

    private fun publishUnavailable() = notifyListener("", -1, false, false)

    private fun notifyListener(name: String, index: Int, metered: Boolean, expensive: Boolean) {
        val target = listener ?: return
        try {
            val method = target.javaClass.methods.firstOrNull {
                it.name == "updateDefaultInterface" && it.parameterTypes.size == 4
            } ?: return
            method.invoke(target, name, index, metered, expensive)
        } catch (error: Exception) {
            Log.w(TAG, "libbox default-interface callback failed", error)
        }
    }
}
