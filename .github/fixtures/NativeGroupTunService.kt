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
import java.util.concurrent.atomic.AtomicLong
import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.Libbox

/** Minimal UI owner for real Android VPN permission, isolated fixture only. */
class NativeGroupConsentActivity : android.app.Activity()

/** Copied into the isolated x86_64 staging build ONLY. No production entry point. */
class NativeGroupTunService : VpnService() {
    @Volatile private var engine: SingBoxEngine? = null
    private val finishing=AtomicBoolean(false)
    private lateinit var telemetry: NativeGroupDiagnostics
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
        telemetry=NativeGroupDiagnostics(generation,plan)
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
                check(telemetry.awaitReady(5000)){"connection stream initial snapshot missing"}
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
        NativeGroupTerminalWitness.Tuple(source,port,target,targetPort).let { tuple ->
            val result = telemetry.awaitClosed(tuple)
            val state = telemetry.diagnosticState(tuple)
            if (result == null || state.contains("replay"))
                Log.i("NativeGroupTun","GROUP_LEAF_DIAG state=$state stream=${telemetry.error ?: "ok"}")
            result
        }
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


