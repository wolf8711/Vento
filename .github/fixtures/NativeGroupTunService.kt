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
import java.util.concurrent.atomic.AtomicLong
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
    private lateinit var telemetry: NativeGroupFixtureTelemetry
    private var telemetryClient:CommandClient?=null
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val config = intent?.getStringExtra("fixture-config") ?: return START_NOT_STICKY
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("fixture", "Native group fixture", NotificationManager.IMPORTANCE_LOW))
        startForeground(551, Notification.Builder(this,"fixture").setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Isolated TUN fixture").build())
        instance=this
        val generation=fixtureGeneration
        val plan=checkNotNull(fixturePlan)
        telemetry=NativeGroupFixtureTelemetry(generation, NativeProviderGroupPlan.openTerminalWitness(plan,generation))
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
    internal fun expectTerminal(source:InetAddress,port:Int,target:InetAddress,targetPort:Int):Boolean =
        telemetry.expect(NativeGroupTerminalWitness.Tuple(source,port,target,targetPort))
    internal fun closedFlow(source:InetAddress,port:Int,target:InetAddress,targetPort:Int):NativeGroupTerminalWitness.Match? =
        telemetry.awaitClosed(NativeGroupTerminalWitness.Tuple(source,port,target,targetPort))
    fun assertProtected(){ checkNotNull(engine).assertUpstreamSocketsProtected() }
    fun finishFixture() {
        if(!finishing.compareAndSet(false,true))return
        // VPN system binding can keep the service alive after stopService.
        // Match product stop order: close engine/TUN on a worker before stopSelf.
        Thread({
            try {
                Log.i("NativeGroupTun","GROUP_TUN_STOP_BEGIN")
                telemetry.stop()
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
        private val generations=AtomicLong()
        @Volatile private var fixtureGeneration=0L
        @Volatile private var fixturePlan:NativeProviderGroupPlan.Plan?=null
        internal fun reset(plan:NativeProviderGroupPlan.Plan){
            check(instance==null)
            fixturePlan=plan
            fixtureGeneration=generations.incrementAndGet()
            error=null;stopError=null;ready=CountDownLatch(1);stopped=CountDownLatch(1)
        }
    }
}

/** Isolated diagnostic bridge to the staged per-generation witness. A NEW event
 * only correlates a native ID with a pre-registered exact tuple. It never
 * authorizes payload. CLOSED is consumed after the independent TLS request. */
internal class NativeGroupFixtureTelemetry(
    private val generation:Long,
    private val witness:NativeGroupTerminalWitness
) : CommandClientHandler {
    val ready=CountDownLatch(1)
    @Volatile private var stopping=false
    @Volatile var error:String?=null
        private set
    private var initialSnapshot=false
    override fun connected(){}
    override fun disconnected(message:String){if(!stopping)failStream("disconnected")}
    private fun failStream(reason:String){
        Log.w("NativeGroupTun","GROUP_LEAF_STREAM_ERROR gen=$generation reason=$reason")
        error=reason
        witness.invalidate()
        ready.countDown()
    }
    fun stop(){stopping=true;witness.invalidate()}
    fun expect(tuple:NativeGroupTerminalWitness.Tuple):Boolean{
        val accepted=!stopping&&error==null&&ready.count==0L&&witness.expect(generation,tuple)
        Log.i("NativeGroupTun","GROUP_LEAF_EXPECT gen=$generation port=${tuple.sourcePort} accepted=$accepted")
        return accepted
    }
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
    // Only numeric host:port. This fixture registers just IPv4 TUN traffic;
    // hostname or malformed metadata cannot be re-resolved into a match.
    private fun endpoint(raw:String):Pair<InetAddress,Int>?{
        val split=raw.lastIndexOf(':')
        if(split<=0)return null
        val address=numericVpnAddress(raw.substring(0,split))?:return null
        val port=raw.substring(split+1).toIntOrNull()?.takeIf{it in 1..65535}?:return null
        return address to port
    }
    @Synchronized override fun writeConnectionEvents(message:ConnectionEvents?){
        if(message==null||stopping||error!=null)return
        try{
            if(message.getReset()){
                if(initialSnapshot){failStream("unexpected stream reset");return}
                initialSnapshot=true
                // Ignore all pre-registration snapshot events. A fresh request
                // cannot depend on an already-open connection.
                ready.countDown()
                return
            }
            if(!initialSnapshot){failStream("missing initial reset");return}
            val events=message.iterator()
            while(events.hasNext()){
                val e=events.next()
                val type=e.getType().toLong()
                if(type!=Libbox.ConnectionEventNew&&type!=Libbox.ConnectionEventClosed)continue
                val c=e.getConnection()
                if(c==null){
                    Log.i("NativeGroupTun","GROUP_LEAF_EVENT_NO_METADATA gen=$generation type=$type id=${e.getID()}")
                    continue
                }
                if(c.getDestination()!="10.0.2.2:38091")continue
                val source=endpoint(c.getSource())?:continue
                val target=endpoint(c.getDestination())?:continue
                if(source.first.address.size!=target.first.address.size)continue
                val tuple=NativeGroupTerminalWitness.Tuple(source.first,source.second,target.first,target.second)
                if(c.getID()!=e.getID()){failStream("native event ID mismatch");return}
                if(type==Libbox.ConnectionEventNew){
                    witness.observeNew(generation,tuple,c.getID(),c.getInbound(),c.getInboundType(),c.getNetwork())
                    Log.i("NativeGroupTun","GROUP_LEAF_EVENT gen=$generation port=${tuple.sourcePort} type=NEW id=${c.getID()} inbound=${c.getInbound()} kind=${c.getInboundType()} network=${c.getNetwork()} state=${witness.diagnosticState(generation,tuple)}")
                }else{
                    val chain=strings(c.chain())
                    val detour=strings(c.detour())
                    witness.observeTerminal(generation,NativeGroupTerminalWitness.Terminal(
                        c.getID(),tuple,c.getOutbound(),chain,detour,
                        c.getInbound(),c.getInboundType(),c.getNetwork(),c.getUplinkTotal(),
                        c.getDownlinkTotal(),c.getClosedAt()))
                    Log.i("NativeGroupTun","GROUP_LEAF_EVENT gen=$generation port=${tuple.sourcePort} type=CLOSED id=${c.getID()} leaf=${c.getOutbound()} chain=${chain.joinToString(",")} detour=${detour.joinToString(",")} sent=${c.getUplinkTotal()} received=${c.getDownlinkTotal()} at=${c.getClosedAt()} state=${witness.diagnosticState(generation,tuple)}")
                }
            }
        }catch(t:Throwable){failStream(t.javaClass.simpleName)}
    }
    fun awaitClosed(tuple:NativeGroupTerminalWitness.Tuple):NativeGroupTerminalWitness.Match? {
        val deadline=SystemClock.elapsedRealtime()+2500
        while(SystemClock.elapsedRealtime()<deadline){
            if(error!=null||stopping)return null
            witness.consume(generation,tuple)?.let{return it}
            SystemClock.sleep(25)
        }
        Log.w("NativeGroupTun","GROUP_LEAF_TIMEOUT gen=$generation port=${tuple.sourcePort} state=${witness.diagnosticState(generation,tuple)}")
        return null
    }
}
