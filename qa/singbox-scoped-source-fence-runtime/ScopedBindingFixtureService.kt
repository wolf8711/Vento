package com.vento.vpn.platform

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.Network
import android.net.VpnService
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean

class ScopedBindingConsentActivity : Activity()

class ScopedBindingFixtureService : VpnService() {
    private val cancelling=AtomicBoolean(false)
    @Volatile private var owner:SingBoxEngine?=null
    @Volatile private var guard:NativeProviderStartupGuard?=null
    override fun onStartCommand(intent:Intent?,flags:Int,startId:Int):Int {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("scoped-source","Scoped source fixture",NotificationManager.IMPORTANCE_LOW))
        startForeground(574,Notification.Builder(this,"scoped-source")
            .setSmallIcon(android.R.drawable.stat_sys_warning).setContentTitle("Isolated scoped source runtime").build())
        if(intent?.action!="vento.fixture.SCOPED_NATIVE")return START_NOT_STICKY
        val req=request ?: return START_NOT_STICKY
        check(instance==null)
        instance=this;request=null;guard=req.guard
        Thread({
            var started=false
            try {
                check(req.policy() && req.guard.isCurrent())
                val engine=SingBoxEngine(this,onProtectionFailed={cancelling.set(true)},onStopped={cancelling.set(true)})
                owner=engine
                val config=engine.startScopedSourceFixture(req.guard, req.sourceKey){ !cancelling.get() && req.policy() }
                started=true
                check(engine.currentVpnProbeNetwork()!=null && isAlwaysOn && isLockdownEnabled)
                ready.countDown()
                while(!cancelling.get() && req.guard.isCurrent() && isAlwaysOn && isLockdownEnabled) {
                    engine.assertUpstreamSocketsProtected()
                    Thread.sleep(50)
                }
                sourceRetired=!req.guard.isCurrent()
                check(req.policy())
                engine.retireScopedSourceFixture(config)
                retired=true
            } catch(t:Throwable) {
                error=t
                android.util.Log.e("ScopedBindingFixture","SCOPED_SOURCE_ERROR started=$started",t)
            } finally {
                try { owner?.stop() } catch(t:Throwable){ cleanupError=t }
                try { owner?.releaseScopedSourceFenceFixture() } catch(t:Throwable) { cleanupError=t }
                finally { owner=null;ready.countDown();done.countDown() }
            }
        },"scoped-source-owner").start()
        return START_NOT_STICKY
    }
    fun network():Network?=owner?.currentVpnProbeNetwork()
    fun current():Boolean=guard?.isCurrent()==true
    // Fixture-only source publication after external TLS proof; not CONNECTED.
    fun publishFixture():Boolean=isAlwaysOn && isLockdownEnabled && network()!=null &&
        guard?.publishSourceBoundOnce{published=true}==true
    fun qaTrace(stage:String) {
        val trace=runCatching{checkNotNull(owner).scopedNativeTraceFixture()}.getOrElse {
            android.util.Log.e("ScopedBindingFixture","SCOPED_NATIVE_TRACE_MISSING stage=$stage",it);return
        }
        val lines=trace.lineSequence().filter{it.isNotBlank()}.toList()
        android.util.Log.i("ScopedBindingFixture","SCOPED_NATIVE_TRACE_BEGIN stage=$stage lines=${lines.size}")
        lines.forEach{android.util.Log.i("ScopedBindingFixture","SCOPED_NATIVE_TRACE stage=$stage $it")}
    }
    fun stopOwner(){cancelling.set(true)}
    override fun onDestroy(){stopOwner();instance=null;super.onDestroy()}
    internal data class Request(val guard:NativeProviderStartupGuard,val sourceKey:String,val policy:()->Boolean)
    companion object {
        @Volatile internal var request:Request?=null
        @Volatile var instance:ScopedBindingFixtureService?=null
        @Volatile var ready=CountDownLatch(1)
        @Volatile var done=CountDownLatch(1)
        @Volatile var error:Throwable?=null
        @Volatile var cleanupError:Throwable?=null
        @Volatile var retired=false
        @Volatile var sourceRetired=false
        @Volatile var published=false
    }
}
