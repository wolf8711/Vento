package com.vento.vpn.platform

import android.content.Context
import android.content.SharedPreferences
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import com.vento.vpn.core.profile.SubscriptionHttpBinding
import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean

/** Trace is GET-only (HEAD returns 404); a real HEAD-capable HTTPS
 * endpoint is required to avoid reporting a working VPN as unavailable. */
internal fun activeVpnPingUrl(method:String):String=when(method){
    "GET"->"https://www.cloudflare.com/cdn-cgi/trace"
    "HEAD"->"https://www.gstatic.com/generate_204"
    else->throw IllegalArgumentException("Only GET/HEAD are supported")
}

internal class VpnRequestLease(val network: Network, private val transport:VpnSourceTransport, private val valid: () -> Boolean) {
    val socketFactory get() = transport.socketFactory
    fun resolve(host:String):List<java.net.InetAddress>{
        check(isCurrent()) { "Активный VPN изменился" }
        return transport.resolve(host).also{check(isCurrent())}
    }
    fun isCurrent(): Boolean = runCatching { valid() && transport.isCurrent() }.getOrDefault(false)
}

/** Automatic direct TCP/ICMP (unlike an explicit user diagnostic) never
 * starts while Vento is requested/running, a handover owns the route,
 * or another VPN is visible. */
internal fun directBackgroundAllowed(state: String?, desired: Boolean, vpnVisible: Boolean, handover: Boolean = false): Boolean =
    !handover && !desired && !vpnVisible && state in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)

internal fun subscriptionRequiresVpn(state: String?, desired: Boolean, handover: Boolean = false): Boolean =
    handover || desired || state !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)

internal fun automaticDirectPingAllowed(context: Context): Boolean = runCatching {
    val prefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    val cm = context.getSystemService(ConnectivityManager::class.java)
    val active = cm.activeNetwork ?: return@runCatching false
    val currentCaps = cm.getNetworkCapabilities(active) ?: return@runCatching false
    @Suppress("DEPRECATION")
    val vpnVisible = currentCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
        cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
    directBackgroundAllowed(prefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED),
        prefs.getBoolean(VentoVpnService.KEY_DESIRED, false), vpnVisible, TransitionProtection.handoverInProgress(context))
}.getOrDefault(false)

/** Pin DNS and sockets to the same current Android Network. When Vento is
 * active/starting or handing over, only our own exact TUN lease is accepted.
 * When it is off,
 * use the current system network (which may already be another VPN). */
internal object SubscriptionNetworkBinding {
    fun capture(context: Context, refreshPermit: SubscriptionRefreshPermit? = null): SubscriptionHttpBinding {
        val app = context.applicationContext
        val prefs = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val cm = app.getSystemService(ConnectivityManager::class.java)
        fun needsVpn() = subscriptionRequiresVpn(
            prefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED),
            prefs.getBoolean(VentoVpnService.KEY_DESIRED, false), TransitionProtection.handoverInProgress(app))
        val vpnRequired = needsVpn()
        val lease = if (vpnRequired) VentoVpnService.ownVpnRequestLease(app,requireVerified=true)
            ?: throw IllegalStateException("Обновление отложено: собственный TUN ещё недоступен или Vento исключён из VPN. Прямой обход запрещён.")
            else null
        val network = lease?.network ?: cm.activeNetwork
            ?: throw IllegalStateException("Нет активной системной сети для обновления")
        fun valid(): Boolean = (refreshPermit?.isCurrent() != false) && if (vpnRequired) {
            lease?.isCurrent() == true
        } else {
            !needsVpn() && cm.activeNetwork == network
        }
        check(valid()) { "Сеть изменилась до начала загрузки" }
        return SubscriptionHttpBinding(
            socketFactory = lease?.socketFactory ?: network.socketFactory,
            resolve = { host -> if(vpnRequired)checkNotNull(lease).resolve(host) else network.getAllByName(host).toList() },
            isCurrent = ::valid,
            watch = { cancel ->
                val closed = AtomicBoolean(false)
                fun checkCurrent() {
                    if (!closed.get() && !runCatching(::valid).getOrDefault(false)) cancel()
                }
                val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> checkCurrent() }
                val callback = object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(latest: Network) {
                        if (latest != network && !closed.get()) cancel()
                        else checkCurrent()
                    }
                    override fun onLost(lost: Network) {
                        if (lost == network && !closed.get()) cancel()
                    }
                }
                val sourcePrefs = if (refreshPermit == null) null else
                    app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
                val permitWatcher = refreshPermit?.observe(cancel)
                prefs.registerOnSharedPreferenceChangeListener(listener)
                sourcePrefs?.registerOnSharedPreferenceChangeListener(listener)
                try {
                    cm.registerDefaultNetworkCallback(callback)
                } catch (error: Exception) {
                    prefs.unregisterOnSharedPreferenceChangeListener(listener)
                    sourcePrefs?.unregisterOnSharedPreferenceChangeListener(listener)
                    permitWatcher?.close()
                    throw IllegalStateException("Не удалось контролировать смену сети при обновлении", error)
                }
                checkCurrent()
                Closeable {
                    if (closed.compareAndSet(false, true)) {
                        prefs.unregisterOnSharedPreferenceChangeListener(listener)
                        sourcePrefs?.unregisterOnSharedPreferenceChangeListener(listener)
                        permitWatcher?.close()
                        runCatching { cm.unregisterNetworkCallback(callback) }
                    }
                }
            }
        )
    }
}

/** Cheap per-socket gate for the already-watched background scan. */
internal fun directBackgroundStateAllowed(prefs: SharedPreferences): Boolean =
    directBackgroundAllowed(prefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED),
        prefs.getBoolean(VentoVpnService.KEY_DESIRED, false), vpnVisible = false,
        handover = prefs.contains(TransitionProtection.HANDOVER_KEY))

internal fun watchAutomaticDirectPing(context: Context, onBlocked: () -> Unit): Closeable {
    val app = context.applicationContext
    val prefs = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    val cm = app.getSystemService(ConnectivityManager::class.java)
    val network = cm.activeNetwork
    val closed = AtomicBoolean(false)
    fun block() { if (!closed.get()) onBlocked() }
    val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, _ ->
        if (!directBackgroundStateAllowed(prefs)) block()
    }
    val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(latest: Network) {
            if (latest != network || !automaticDirectPingAllowed(app)) block()
        }
        override fun onLost(lost: Network) { if (lost == network) block() }
    }
    prefs.registerOnSharedPreferenceChangeListener(listener)
    val registered = runCatching { cm.registerDefaultNetworkCallback(callback) }.isSuccess
    if (!registered || !automaticDirectPingAllowed(app)) block()
    return Closeable {
        if (closed.compareAndSet(false, true)) {
            prefs.unregisterOnSharedPreferenceChangeListener(listener)
            if (registered) runCatching { cm.unregisterNetworkCallback(callback) }
        }
    }
}

/** Active diagnostics use the very same source- and native-flow-pinned
 * transport as active subscriptions. Network.openConnection cannot be used:
 * on API30 its DNS/socket path was observed on the physical network. */
internal fun <T> withPinnedVpnResponse(
    lease:VpnRequestLease,url:String,method:String="GET",
    connectTimeout:Int=5_000,readTimeout:Int=8_000,
    headers:Map<String,String> = emptyMap(),block:(okhttp3.Response)->T
):T{
    require(url.startsWith("https://") && method in setOf("GET","HEAD"))
    check(lease.isCurrent()){"Активный VPN изменился"}
    val client=okhttp3.OkHttpClient.Builder()
        .dns(com.vento.vpn.core.profile.PublicOnlySubscriptionDns{host->lease.resolve(host)})
        .socketFactory(lease.socketFactory).proxy(java.net.Proxy.NO_PROXY)
        .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
        .connectTimeout(connectTimeout.toLong(),java.util.concurrent.TimeUnit.MILLISECONDS)
        .readTimeout(readTimeout.toLong(),java.util.concurrent.TimeUnit.MILLISECONDS).build()
    val request=okhttp3.Request.Builder().url(url).method(method,null).apply{headers.forEach{(n,v)->header(n,v)}}.build()
    val call=client.newCall(request)
    val stopped=AtomicBoolean(false)
    val watcher=Thread({
        while(!stopped.get()){
            if(!lease.isCurrent()){call.cancel();break}
            try{Thread.sleep(150)}catch(_:InterruptedException){break}
        }
    },"Vento-pinned-http-watch").apply{isDaemon=true;start()}
    try{
        call.execute().use{response->
            check(lease.isCurrent()){"Активный VPN изменился"}
            return block(response).also{check(lease.isCurrent()){"Активный VPN изменился"}}
        }
    }finally{stopped.set(true);watcher.interrupt();call.cancel()}
}
