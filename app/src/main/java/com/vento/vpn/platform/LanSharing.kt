package com.vento.vpn.platform

import android.content.Context
import android.content.SharedPreferences
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.system.StructTimeval
import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.routing.AppRoutingStore
import java.io.FileDescriptor
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.Base64
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Inbound local listener protection is intentionally separate from VPN-bound
 * upstream socket creation. This descriptor can only accept, never connect. */
internal interface VerifiedLanRoute:LanOutboundRoute {
    fun protectInbound(fd:FileDescriptor):Boolean
}

private fun closeFd(fd:FileDescriptor){
    runCatching{Os.shutdown(fd,OsConstants.SHUT_RDWR)}
    runCatching{Os.close(fd)}
}
private fun errnoToIo(error:ErrnoException):IOException =
    if(error.errno==OsConstants.EAGAIN || error.errno==OsConstants.ETIMEDOUT)
        SocketTimeoutException() else IOException("LAN socket closed",error)

/**
 * The listener is marked through the owning VpnService BEFORE bind/listen to
 * avoid trapping SYN-ACK to the second device in the full TUN. Only this
 * inbound local descriptor (and accepted same-subnet descriptors) is protected.
 * Every remote CONNECT descriptor is instead created by the verified VPN Network.
 */
internal class AndroidLanListener(
    private val binding:LanBinding, private val route:VerifiedLanRoute, override val port:Int
):LanListener {
    private val closed=AtomicBoolean(false)
    private val fd=Os.socket(OsConstants.AF_INET,OsConstants.SOCK_STREAM,OsConstants.IPPROTO_TCP)
    init {
        try {
            check(route.isCurrent() && route.protectInbound(fd))
            // Allow immediate exclusive rebind after our accepted TCP
            // connections enter TIME_WAIT. SO_REUSEPORT is deliberately never
            // enabled: an already-live listener must retain exclusive port ownership.
            Os.setsockoptInt(fd,OsConstants.SOL_SOCKET,OsConstants.SO_REUSEADDR,1)
            Os.bind(fd,binding.address,port)
            Os.listen(fd,8)
            // fcntlInt is not exported by Android 10 libcore. Poll and a
            // bounded accept timeout use API 21 socket operations instead.
            Os.setsockoptTimeval(fd,OsConstants.SOL_SOCKET,OsConstants.SO_RCVTIMEO,StructTimeval.fromMillis(250))
            check(route.isCurrent())
        }catch(error:Exception){close();throw error}
        catch(error:LinkageError){close();throw error}
    }
    override fun accept():LanClient? {
        if(closed.get())return null
        val poll=StructPollfd().apply{fd=this@AndroidLanListener.fd;events=OsConstants.POLLIN.toShort()}
        if(Os.poll(arrayOf(poll),250)<=0 || (poll.revents.toInt() and OsConstants.POLLIN)==0)return null
        if(closed.get() || !route.isCurrent())return null
        val client=try{Os.accept(fd,null)}catch(e:ErrnoException){if(e.errno==OsConstants.EAGAIN || e.errno==OsConstants.EINTR || e.errno==OsConstants.ETIMEDOUT)return null else throw e}
        try{
            val local=(Os.getsockname(client) as InetSocketAddress).address
            val remote=(Os.getpeername(client) as InetSocketAddress).address
            if(!binding.accepts(local,remote) || !route.isCurrent() || !route.protectInbound(client)){
                closeFd(client);return null
            }
            return AndroidLanClient(client,local,remote)
        }catch(error:Exception){closeFd(client);return null}
    }
    override fun close(){if(closed.compareAndSet(false,true))closeFd(fd)}
}

private class AndroidLanClient(private val fd:FileDescriptor,
    override val local:java.net.InetAddress, override val remote:java.net.InetAddress):LanClient {
    private val closed=AtomicBoolean(false)
    override fun timeout(ms:Int) {
        Os.setsockoptTimeval(fd,OsConstants.SOL_SOCKET,OsConstants.SO_RCVTIMEO,StructTimeval.fromMillis(ms.toLong()))
        Os.setsockoptTimeval(fd,OsConstants.SOL_SOCKET,OsConstants.SO_SNDTIMEO,StructTimeval.fromMillis(4000))
    }
    override val input:InputStream=object:InputStream(){
        override fun read():Int {val a=ByteArray(1);return if(read(a,0,1)<0)-1 else a[0].toInt() and 255}
        override fun read(b:ByteArray,off:Int,len:Int):Int{
            if(len==0)return 0
            return try{Os.read(fd,b,off,len).let{if(it==0)-1 else it}}catch(e:ErrnoException){throw errnoToIo(e)}
        }
    }
    override val output:OutputStream=object:OutputStream(){
        override fun write(b:Int)=write(byteArrayOf(b.toByte()),0,1)
        override fun write(b:ByteArray,off:Int,len:Int){
            var n=0
            while(n<len){
                val count=try{Os.write(fd,b,off+n,len-n)}catch(e:ErrnoException){throw errnoToIo(e)}
                if(count<=0)throw IOException("LAN socket closed")
                n+=count
            }
        }
    }
    override fun shutdownOutput(){Os.shutdown(fd,OsConstants.SHUT_WR)}
    override fun close(){if(closed.compareAndSet(false,true))closeFd(fd)}
}

internal data class LanSharingState(
    val starting:Boolean=false,val binding:LanBinding?=null,val port:Int=0,
    val credentials:LanCredentials?=null,val message:String="Выключено"
){
    val running:Boolean get()=credentials!=null && binding!=null
}

/** Process-only owner. There is deliberately no persisted enable flag,
 * password, background receiver, auto-start, or separate exported service. */
internal object LanSharing {
    private const val PORT=10809
    private val lock=Any()
    private var epoch=0L
    private var active:LanProxyServer?=null
    private var activeRoute:VerifiedLanRoute?=null
    private var observed=false
    private var statusListener:SharedPreferences.OnSharedPreferenceChangeListener?=null
    private var routingListener:SharedPreferences.OnSharedPreferenceChangeListener?=null
    private val mutable=MutableStateFlow(LanSharingState())
    val state=mutable.asStateFlow()

    fun bindings(context:Context):List<LanBinding> = runCatching {
        val cm=context.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        val physical=cm.allNetworks.mapNotNull{network->
            val caps=cm.getNetworkCapabilities(network)?:return@mapNotNull null
            if(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                !(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)||caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)))null
            else cm.getLinkProperties(network)?.interfaceName?.let{it to network.networkHandle}
        }.toMap()
        // Android soft AP/tether interfaces may not be exposed as an Internet
        // Network. Recognize actual up WLAN/AP interfaces, never arbitrary rmnet or TUN.
        val hotspot=Regex("(?i)^(?:wlan|swlan|ap|softap|wifi|p2p)[0-9_\\-].*")
        Collections.list(NetworkInterface.getNetworkInterfaces()).flatMap { intf ->
            if(!intf.isUp || intf.isLoopback || intf.isPointToPoint || (intf.name !in physical && !hotspot.matches(intf.name)))emptyList()
            else intf.interfaceAddresses.mapNotNull{entry->
                val address=entry.address as? Inet4Address ?:return@mapNotNull null
                val prefix=entry.networkPrefixLength.toInt()
                if(!isLanPrivate(address)||prefix !in 8..30)null else LanBinding(intf.name,address,prefix,intf.index,physical[intf.name])
            }
        }.distinct().sortedWith(compareBy({it.interfaceName},{it.address.hostAddress}))
    }.getOrDefault(emptyList())

    private fun stillBound(context:Context,binding:LanBinding):Boolean = runCatching {
        binding.networkHandle?.let{handle->
            val cm=context.getSystemService(ConnectivityManager::class.java)
            val network=Network.fromNetworkHandle(handle)
            val caps=cm.getNetworkCapabilities(network)?:return@runCatching false
            if(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                !(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)||caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) ||
                cm.getLinkProperties(network)?.interfaceName!=binding.interfaceName)return@runCatching false
        }
        val intf=NetworkInterface.getByName(binding.interfaceName)?:return@runCatching false
        intf.index==binding.interfaceIndex && intf.isUp && !intf.isLoopback && !intf.isPointToPoint &&
            intf.interfaceAddresses.any{it.address==binding.address && it.networkPrefixLength.toInt()==binding.prefixLength}
    }.getOrDefault(false)

    @Synchronized private fun observe(context:Context){
        if(observed)return
        val app=context.applicationContext
        val status=SharedPreferences.OnSharedPreferenceChangeListener{_,_->
            val route=synchronized(lock){activeRoute}
            if(route!=null&&!route.isCurrent())stop("VPN изменился · раздача выключена")
        }
        val routing=SharedPreferences.OnSharedPreferenceChangeListener{_,_->stop("Маршрутизация изменилась · раздача выключена")}
        statusListener=status;routingListener=routing
        app.getSharedPreferences(VentoVpnService.STATUS_PREFS,Context.MODE_PRIVATE).registerOnSharedPreferenceChangeListener(status)
        app.getSharedPreferences("vento_app_routing",Context.MODE_PRIVATE).registerOnSharedPreferenceChangeListener(routing)
        observed=true
    }

    /** Explicit foreground user action only; call on IO dispatcher. */
    fun start(context:Context,binding:LanBinding){
        val app=context.applicationContext
        val request=synchronized(lock){
            if(active!=null || mutable.value.starting)return
            ++epoch
            mutable.value=LanSharingState(starting=true,message="Проверяю защищённый маршрут…")
            epoch
        }
        var listener:AndroidLanListener?=null
        try{
            observe(app)
            val routing=AppRoutingStore(app).load()
            check(routing.mode==AppRoutingMode.ALL && routing.directCidrs.isEmpty())
            check(binding in bindings(app))
            val lease=VentoVpnService.verifiedLanRoute(app) ?:error("Secure route unavailable")
            val route=object:VerifiedLanRoute{
                override fun isCurrent()=stillBound(app,binding) && lease.isCurrent()
                override fun resolve(host:String)=lease.resolve(host)
                override fun newSocket()=lease.newSocket()
                override fun protectInbound(fd:FileDescriptor)=isCurrent() && lease.protectInbound(fd)
            }
            check(route.isCurrent())
            val secret=ByteArray(24).also{SecureRandom().nextBytes(it)}
            val credentials=LanCredentials("vento",Base64.getUrlEncoder().withoutPadding().encodeToString(secret))
            secret.fill(0)
            val opened=AndroidLanListener(binding,route,PORT)
            listener=opened
            lateinit var server:LanProxyServer
            server=LanProxyServer(opened,binding,route,credentials,onClosed={
                synchronized(lock){
                    if(active===server){
                        active=null;activeRoute=null;epoch++
                        mutable.value=LanSharingState(message="Раздача остановлена · сеть или VPN изменились")
                    }
                }
            })
            synchronized(lock){
                check(epoch==request && route.isCurrent())
                active=server;activeRoute=route
                mutable.value=LanSharingState(binding=binding,port=server.port,credentials=credentials,message="Раздача включена")
                listener=null
                server.start()
            }
        }catch(error:Throwable){
            if(error !is Exception && error !is LinkageError)throw error
            val reason=when(error){is ErrnoException->"errno=${error.errno}";is LinkageError->"android_api";else->error.javaClass.simpleName}
            // Fixed reason only: never emit request bytes, routes, or credentials.
            android.util.Log.w("VentoLanSharing","LAN_START_FAILED $reason")
            listener?.close()
            synchronized(lock){
                if(epoch==request){
                    val old=active;active=null;activeRoute=null
                    old?.close()
                    mutable.value=LanSharingState(message=if(error is ErrnoException && error.errno==OsConstants.EADDRINUSE)
                        "Порт 10809 занят · раздача выключена" else "Не удалось включить: нужен проверенный полный VPN, доступная локальная сеть и свободный порт")
                }
            }
        }
    }

    /** Called before VPN teardown/physical change and by the explicit OFF control. */
    fun stop(reason:String="Выключено"){
        val previous=synchronized(lock){
            epoch++ // also cancels a start that is still preparing its listener
            val old=active;active=null;activeRoute=null
            if(old!=null || mutable.value.starting || reason=="Выключено")mutable.value=LanSharingState(message=reason)
            old
        }
        previous?.close()
    }
}
