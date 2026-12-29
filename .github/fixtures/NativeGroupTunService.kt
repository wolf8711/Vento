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

/** Minimal UI owner for real Android VPN permission, isolated fixture only. */
class NativeGroupConsentActivity : android.app.Activity()

/** Copied into the isolated x86_64 staging build ONLY. No production entry point. */
class NativeGroupTunService : VpnService() {
    @Volatile private var engine: SingBoxEngine? = null
    private val finishing=AtomicBoolean(false)
    private lateinit var telemetry: NativeGroupDiagnostics
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val plan = fixturePlan ?: return START_NOT_STICKY
        if (intent?.action != "vento.fixture.GROUP") return START_NOT_STICKY
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("fixture", "Native group fixture", NotificationManager.IMPORTANCE_LOW))
        startForeground(551, Notification.Builder(this,"fixture").setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Isolated TUN fixture").build())
        instance=this
        Thread {
            try {
                engine=SingBoxEngine(this, onProtectionFailed={error=IllegalStateException("protect failed")}, onStopped={})
                telemetry=engine!!.startNativeGroupFixture(plan)
            } catch(t: Throwable) { error=t }
            finally { ready.countDown() }
        }.start()
        return START_NOT_STICKY
    }
    internal fun noGroupAuthority(): Boolean = engine?.fixtureNoGroupAuthority() == true
    fun network(): Network? = engine?.currentVpnProbeNetwork()
    fun probeNetworkPublished(network: Network, target: InetAddress): Boolean =
        engine?.stagedGroupNetworkPublished(network,target) == true
    fun protectedControl(socket: Socket): Boolean = protect(socket)
    internal fun openProbe(network: Network, target: InetAddress, port: Int): SingBoxEngine.StagedGroupProbe =
        checkNotNull(engine).openStagedGroupProbe(network,target,port)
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
                engine?.stop()
                if (::telemetry.isInitialized) {
                    check(!telemetry.awaitReady(1)) {"stopped engine retained diagnostic readiness"}
                    val tuple = NativeGroupTerminalWitness.Tuple(InetAddress.getByName("198.18.0.1"), 54321,
                        InetAddress.getByName("10.0.2.2"), 38091)
                    check(!telemetry.expect(tuple)) {"stale engine accepted a new terminal tuple"}
                }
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
        @Volatile private var fixturePlan:NativeProviderGroupPlan.Plan?=null
        // Construct the routing settings inside the optimized app, not the
        // separately compiled instrumentation APK: R8 may remove Kotlin's
        // synthetic default constructor for AppRoutingSettings.
        internal fun directPolicyPlan(members:List<NativeProviderGroupPlan.Member>):NativeProviderGroupPlan.Plan =
            NativeProviderGroupPlan.create("fixture","AUTO",NativeProviderGroupPlan.Mode.FAILOVER,members,
                routing=com.vento.vpn.core.routing.AppRoutingSettings(directCidrs=listOf("10.0.2.2/32")))
        internal fun reset(plan:NativeProviderGroupPlan.Plan){
            check(instance==null)
            fixturePlan=plan
            error=null;stopError=null;ready=CountDownLatch(1);stopped=CountDownLatch(1)
        }
    }
}



