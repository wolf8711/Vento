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
    override fun onStartCommand(intent:Intent?,flags:Int,startId:Int):Int {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("scoped-fixture","Scoped fixture",NotificationManager.IMPORTANCE_LOW))
        startForeground(574,Notification.Builder(this,"scoped-fixture")
            .setSmallIcon(android.R.drawable.stat_sys_warning).setContentTitle("Isolated scoped runtime").build())
        if(intent?.action!="vento.fixture.SCOPED_NATIVE")return START_NOT_STICKY
        val req=request ?: return START_NOT_STICKY
        check(instance==null)
        instance=this;request=null
        Thread({
            var started=false
            try {
                check(req.policy())
                val engine=SingBoxEngine(this,onProtectionFailed={cancelling.set(true)},onStopped={cancelling.set(true)})
                owner=engine
                engine.startScopedBindingFixture(req.config,req.plan){ !cancelling.get() && req.policy() }
                started=true
                check(engine.currentVpnProbeNetwork()!=null && isAlwaysOn && isLockdownEnabled)
                ready.countDown()
                while(!cancelling.get()) {
                    engine.assertUpstreamSocketsProtected()
                    Thread.sleep(50)
                }
                check(req.policy())
                engine.retireScopedBindingFixture(req.config)
                retired=true
            } catch(t:Throwable) {
                error=t
                android.util.Log.e("ScopedBindingFixture","SCOPED_FIXTURE_ERROR started=$started",t)
            } finally {
                try { owner?.stop() } catch(t:Throwable){ cleanupError=t }
                owner=null;ready.countDown();done.countDown()
            }
        },"scoped-fixture-owner").start()
        return START_NOT_STICKY
    }
    fun network():Network?=owner?.currentVpnProbeNetwork()
    fun autoStatus():String=checkNotNull(owner).scopedAutoStatusFixture()
    fun autoRecheck(){checkNotNull(owner).scopedAutoRecheckFixture()}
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
    data class Request(val config:String,val plan:String,val policy:()->Boolean)
    companion object {
        @Volatile var request:Request?=null
        @Volatile var instance:ScopedBindingFixtureService?=null
        @Volatile var ready=CountDownLatch(1)
        @Volatile var done=CountDownLatch(1)
        @Volatile var error:Throwable?=null
        @Volatile var cleanupError:Throwable?=null
        @Volatile var retired=false
    }
}
