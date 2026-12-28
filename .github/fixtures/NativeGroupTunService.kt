package com.vento.vpn.platform

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.Network
import android.net.VpnService
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch

/** Copied into the isolated x86_64 staging build ONLY. No production entry point. */
class NativeGroupTunService : VpnService() {
    private var engine: SingBoxEngine? = null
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
            } catch(t: Throwable) { error=t }
            finally { ready.countDown() }
        }.start()
        return START_NOT_STICKY
    }
    fun network(): Network? = engine?.currentVpnProbeNetwork()
    fun protectedControl(socket: Socket): Boolean = protect(socket)
    internal fun witness(source: InetAddress, port: Int, target: InetAddress, targetPort: Int): VpnFlowWitnesses.Ticket =
        checkNotNull(engine).fixtureWitness(source,port,target,targetPort)
    fun assertProtected(){ checkNotNull(engine).assertUpstreamSocketsProtected() }
    override fun onDestroy() {
        engine?.stop();engine=null;instance=null;stopped.countDown();super.onDestroy()
    }
    companion object {
        @Volatile var instance: NativeGroupTunService?=null
        @Volatile var error: Throwable?=null
        @Volatile var ready=CountDownLatch(1)
        @Volatile var stopped=CountDownLatch(1)
        fun reset(){check(instance==null);error=null;ready=CountDownLatch(1);stopped=CountDownLatch(1)}
    }
}
