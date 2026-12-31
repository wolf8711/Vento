package com.vento.vpn.platform

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.Network
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class NativeProviderFixtureConsentActivity : Activity()

/** Copied into the isolated CI APK only. Never included in delivered Android builds. */
class NativeProviderFixtureService : VpnService() {
    private val cancelling=AtomicBoolean(false)
    @Volatile private var engine: SingBoxEngine?=null
    @Volatile private var telemetry: NativeGroupDiagnostics?=null

    override fun onStartCommand(intent:Intent?, flags:Int, startId:Int):Int {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("native-source-fixture","Native source fixture",NotificationManager.IMPORTANCE_LOW))
        startForeground(552,Notification.Builder(this,"native-source-fixture")
            .setSmallIcon(android.R.drawable.stat_sys_warning).setContentTitle("Isolated provider runtime").build())
        // Device owner may request an unsolicited start. Do NOT activate any
        // provider plan without the exact in-memory, one-use fixture request.
        if(intent?.action!="vento.fixture.NATIVE_PROVIDER")return START_NOT_STICKY
        val source=request ?: return START_NOT_STICKY
        check(instance==null && engine==null)
        instance=this
        request=null
        Thread({
            try {
                // Capture public VpnService policy flags before starting any
                // native engine. The device owner independently confirms
                // package, lockdown and empty exemption list; these readings
                // must not be conflated with a running TUN.
                check(source.readback()) { "Independent prestart policy missing" }
                prestartPublicPolicy=observePublicPolicy("before_establish")
                val owner=SingBoxEngine(this,onProtectionFailed={cancelling.set(true)},onStopped={cancelling.set(true)})
                engine=owner
                val stream=owner.startStagedProviderPlan(source.guard,source.readback)
                telemetry=stream
                val published=CountDownLatch(1)
                Handler(Looper.getMainLooper()).post {
                    try {
                        check(!cancelling.get() && isAlwaysOn && isLockdownEnabled &&
                            owner.currentVpnProbeNetwork()!=null && stream.isCurrent())
                        check(source.guard.publishSourceBoundOnce { sourcePublished=true })
                    } catch(t:Throwable) { error=t; cancelling.set(true) }
                    finally { published.countDown() }
                }
                check(published.await(10,TimeUnit.SECONDS))
                error?.let{throw it}
                ready.countDown()
                // An updated/deleted source is not authorization to run its
                // newly published plan. Retire this provisional runtime.
                while(!cancelling.get() && source.guard.isCurrent() &&
                    isAlwaysOn && isLockdownEnabled && stream.isCurrent())Thread.sleep(100)
                sourceRetired=!source.guard.isCurrent()
            } catch(t:Throwable){ error=t }
            finally {
                try { engine?.stop() } catch(t:Throwable){ stopError=t }
                finally {
                    telemetry=null;engine=null;ready.countDown();parked.countDown()
                }
            }
        },"NativeProviderFixture-worker").start()
        return START_NOT_STICKY
    }
    fun network():Network?=engine?.currentVpnProbeNetwork()
    fun noGroupAuthority():Boolean {
        val owner=engine?:return false
        val network=owner.currentVpnProbeNetwork()?:return false
        return owner.captureLanSharingConfig()==null && owner.capturePinnedVpnTransport(network){true}==null
    }
    internal fun probe(network:Network,target:InetAddress,port:Int)=checkNotNull(engine).openStagedGroupProbe(network,target,port)
    internal fun udpFixture(network:Network,nonce:String)=checkNotNull(engine).stagedUdpFixture(network,nonce)
    internal fun heldUdpFixture(network:Network,nonce:String,ready:(NativeGroupTerminalWitness.Tuple)->Unit)=
        checkNotNull(engine).stagedUdpFixture(network,nonce,ready)
    internal fun terminal(tuple:NativeGroupTerminalWitness.Tuple)=checkNotNull(telemetry).awaitClosed(tuple)
    fun requestStop(){cancelling.set(true)}
    override fun onDestroy(){requestStop();instance=null;super.onDestroy()}
    internal fun observePublicPolicy(phase:String):PublicPolicy {
        val observation=PublicPolicy(
            runCatching { isAlwaysOn }.getOrNull(),
            runCatching { isLockdownEnabled }.getOrNull())
        android.util.Log.i("ProviderRuntimeFixture",
            "PUBLIC_LOCKDOWN phase=$phase always_on=${observation.alwaysOn ?: "unknown"} lockdown=${observation.lockdown ?: "unknown"}")
        return observation
    }
    internal class Request(val guard:NativeProviderStartupGuard,val readback:()->Boolean)
    internal data class PublicPolicy(val alwaysOn:Boolean?,val lockdown:Boolean?)
    companion object {
        @Volatile internal var prestartPublicPolicy:PublicPolicy?=null
        @Volatile internal var request:Request?=null
        @Volatile var instance:NativeProviderFixtureService?=null
        @Volatile var sourcePublished=false
        @Volatile var sourceRetired=false
        @Volatile var error:Throwable?=null
        @Volatile var stopError:Throwable?=null
        @Volatile var ready=CountDownLatch(1)
        @Volatile var parked=CountDownLatch(1)
    }
}
