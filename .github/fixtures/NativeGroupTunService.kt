package com.vento.vpn.platform

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.Network
import android.net.VpnService
import android.util.Log
import java.util.concurrent.atomic.AtomicBoolean
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.ConcurrentHashMap
import android.os.SystemClock
import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientHandler
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.ConnectionEvents
import io.nekohasekai.libbox.DnsQuery
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LogIterator
import io.nekohasekai.libbox.OutboundGroupIterator
import io.nekohasekai.libbox.OutboundGroupItemIterator
import io.nekohasekai.libbox.StatusMessage
import io.nekohasekai.libbox.StringIterator

/** Minimal UI owner for real Android VPN permission, isolated fixture only. */
class NativeGroupConsentActivity : android.app.Activity()

/** Copied into the isolated x86_64 staging build ONLY. No production entry point. */
class NativeGroupTunService : VpnService() {
    @Volatile private var engine: SingBoxEngine? = null
    private val finishing=AtomicBoolean(false)
    private val telemetry=NativeGroupFixtureTelemetry()
    private var telemetryClient:CommandClient?=null
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val config = intent?.getStringExtra("fixture-config") ?: return START_NOT_STICKY
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("fixture", "Native group fixture", NotificationManager.IMPORTANCE_LOW))
        startForeground(551, Notification.Builder(this,"fixture").setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Isolated TUN fixture").build())
        instance=this
        Thread {
            try {
                engine=SingBoxEngine(this, onProtectionFailed={error=IllegalStateException("protect failed")}, onStopped={})
                engine!!.startNativeGroupFixture(config)
                val options=CommandClientOptions().apply {
                    addCommand(Libbox.CommandConnections)
                    setStatusInterval(250_000_000L)
                }
                val client=CommandClient(telemetry,options)
                telemetryClient=client
                client.connect()
                check(telemetry.ready.await(5,TimeUnit.SECONDS)){"connection stream initial snapshot missing"}
                check(telemetry.error==null){"connection stream failed"}
            } catch(t: Throwable) { error=t }
            finally { ready.countDown() }
        }.start()
        return START_NOT_STICKY
    }
    fun network(): Network? = engine?.currentVpnProbeNetwork()
    fun protectedControl(socket: Socket): Boolean = protect(socket)
    internal fun witness(source: InetAddress, port: Int, target: InetAddress, targetPort: Int): VpnFlowWitnesses.Ticket =
        checkNotNull(engine).fixtureWitness(source,port,target,targetPort)
    internal fun closedFlow(source:InetAddress,port:Int):NativeGroupFixtureTelemetry.Final? =
        telemetry.awaitClosed("${source.hostAddress}:$port")
    fun assertProtected(){ checkNotNull(engine).assertUpstreamSocketsProtected() }
    fun finishFixture() {
        if(!finishing.compareAndSet(false,true))return
        // VPN system binding can keep the service alive after stopService.
        // Match product stop order: close engine/TUN on a worker before stopSelf.
        Thread({
            try {
                Log.i("NativeGroupTun","GROUP_TUN_STOP_BEGIN")
                telemetry.stopping=true
                runCatching { telemetryClient?.disconnect() }
                telemetryClient=null
                engine?.stop()
                Log.i("NativeGroupTun","GROUP_TUN_ENGINE_STOPPED")
            }catch(t:Throwable){stopError=t}
            finally{engine=null;stopSelf()}
        },"NativeGroupTun-stop").start()
    }
    override fun onDestroy() {
        try {
            check(engine==null){"fixture destroyed before native stop"}
        }catch(t:Throwable){stopError=t}
        finally{instance=null;stopped.countDown();super.onDestroy()}
    }
    companion object {
        @Volatile var instance: NativeGroupTunService?=null
        @Volatile var error: Throwable?=null
        @Volatile var stopError:Throwable?=null
        @Volatile var ready=CountDownLatch(1)
        @Volatile var stopped=CountDownLatch(1)
        fun reset(){check(instance==null);error=null;stopError=null;ready=CountDownLatch(1);stopped=CountDownLatch(1)}
    }
}

/** Independent observer: only CLOSED connection metadata from the pinned
 * command stream, exact fixture tuple. NEW events may report a guess before
 * the group has picked. This observer is deliberately not a production proof. */
internal class NativeGroupFixtureTelemetry : CommandClientHandler {
    data class Final(val id:String,val outbound:String,val chain:List<String>,val detour:List<String>,
                     val inbound:String,val inboundType:String,val network:String,val tx:Long,val rx:Long)
    val ready=CountDownLatch(1)
    @Volatile var stopping=false
    @Volatile var error:String?=null
    private val closed=ConcurrentHashMap<String,MutableList<Final>>()
    override fun connected(){}
    override fun disconnected(message:String){if(!stopping){error="disconnected";ready.countDown()}}
    override fun clearLogs(){}
    override fun setDefaultLogLevel(level:Int){}
    override fun initializeClashMode(modeList:StringIterator?,currentMode:String?){}
    override fun updateClashMode(newMode:String?){}
    override fun writeLogs(messageList:LogIterator?){}
    override fun writeStatus(message:StatusMessage?){}
    override fun writeGroups(groups:OutboundGroupIterator?){}
    override fun writeOutbounds(outbounds:OutboundGroupItemIterator?){}
    override fun writeDNSQuery(query:DnsQuery?){}
    private fun strings(it:StringIterator?):List<String> = buildList {
        while(it!=null&&it.hasNext())add(it.next())
    }
    override fun writeConnectionEvents(message:ConnectionEvents?){
        if(message==null||stopping)return
        try{
            if(message.getReset())ready.countDown()
            val events=message.iterator()
            while(events.hasNext()){
                val e=events.next()
                if(e.getType().toLong()!=Libbox.ConnectionEventClosed)continue
                val c=e.getConnection()?:continue
                if(c.getDestination()!="10.0.2.2:38091")continue
                val v=Final(c.getID(),c.getOutbound(),strings(c.chain()),strings(c.detour()),
                    c.getInbound(),c.getInboundType(),c.getNetwork(),c.getUplinkTotal(),c.getDownlinkTotal())
                if(v.id.isBlank()||v.id!=e.getID()||c.getClosedAt()<=0)continue
                closed.compute(c.getSource()){_,old -> (old?:mutableListOf()).apply{add(v)}}
            }
        }catch(t:Throwable){error=t.javaClass.simpleName;ready.countDown()}
    }
    fun awaitClosed(source:String):Final? {
        val deadline=SystemClock.elapsedRealtime()+2500
        while(SystemClock.elapsedRealtime()<deadline){
            if(error!=null||stopping)return null
            closed.remove(source)?.let{return it.singleOrNull()}
            SystemClock.sleep(25)
        }
        return null
    }
}
