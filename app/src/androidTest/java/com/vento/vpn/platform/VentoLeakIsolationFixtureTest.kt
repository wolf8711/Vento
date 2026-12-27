package com.vento.vpn.platform

import android.Manifest
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import java.io.FileInputStream
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * QA-only orchestration. Packets are sent by separate package/UID installed
 * alongside the exact production source. Host peer records direct and proxied
 * deliveries independently; this fixture verifies only lifecycle/preconditions.
 */
@RunWith(AndroidJUnit4::class)
class VentoLeakIsolationFixtureTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    private val status = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    private val cm = app.getSystemService(ConnectivityManager::class.java)
    private val tag = "VentoLeakPhase"

    @Suppress("DEPRECATION")
    private fun hasTun() = cm.allNetworks.any {
        cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }
    private fun await(label:String,timeout:Long,predicate:()->Boolean) {
        val end=SystemClock.elapsedRealtime()+timeout
        while(SystemClock.elapsedRealtime()<end) {
            if(predicate())return
            SystemClock.sleep(50L)
        }
        fail("$label state=${status.getString(VentoVpnService.KEY_STATE,null)} msg=${status.getString(VentoVpnService.KEY_MESSAGE,null)}")
    }
    private fun state()=status.getString(VentoVpnService.KEY_STATE,null)
    private fun ready(profile:VpnProfile?=null)=
        state() in setOf(VentoVpnService.STATUS_TUN_READY,VentoVpnService.STATUS_CONNECTED) &&
        (profile==null || status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID,null)==profile.identity)
    private fun launch() {
        app.startActivity(Intent(app,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
    }
    private fun startManual(profile:VpnProfile, store:VpnProfileStore) {
        store.select(profile)
        launch()
        val button=device.wait(Until.findObject(By.desc("Подключить VPN")),12_000)
        assertNotNull("Manual control absent",button)
        button!!.click()
        if(VpnService.prepare(app)!=null){
            val allow=device.wait(Until.findObject(By.res("android","button1").pkg("com.android.vpndialogs")),10_000)
            assertNotNull("Consent absent",allow)
            allow!!.click()
        }
        await("Manual TUN not ready",15_000){ready(profile)}
        android.util.Log.i(tag,"ACTIVE profile=${profile.protocol} state=${state()} tun=${hasTun()} ms=${SystemClock.elapsedRealtime()}")
    }
    private fun stopManual() {
        val button=device.wait(Until.findObject(By.desc("Отключить VPN")),8_000)
        assertNotNull("Manual Stop absent",button)
        button!!.click()
        await("Manual stop incomplete",12_000){!hasTun() && state()==VentoVpnService.STATUS_DISCONNECTED}
    }
    private data class Running(val worker:Thread,val error:AtomicReference<Throwable?>)
    private fun beginProbe(phase:String,port:Int,duration:Int):Running {
        val error=AtomicReference<Throwable?>(null)
        val worker=Thread({
            try {
                android.util.Log.i(tag,"BEGIN phase=$phase state=${state()} tun=${hasTun()} ms=${SystemClock.elapsedRealtime()}")
                val fd=instrumentation.uiAutomation.executeShellCommand(
                    "am broadcast -f 0x20 --receiver-foreground -n com.vento.leakprobe/.ProbeReceiver --es phase $phase --ei port $port --ei duration $duration")
                val result=FileInputStream(fd.fileDescriptor).bufferedReader().use{it.readText()}
                fd.close()
                check(result.contains("Broadcast completed")){"Probe broadcast failed: $result"}
                android.util.Log.i(tag,"END phase=$phase state=${state()} tun=${hasTun()} ms=${SystemClock.elapsedRealtime()}")
            }catch(t:Throwable){error.set(t)}
        },"Vento-QA-independent-probe").apply{isDaemon=true;start()}
        return Running(worker,error)
    }
    private fun finishProbe(running:Running){
        running.worker.join(12_000)
        assertFalse("Independent probe did not finish",running.worker.isAlive)
        assertNull("Independent probe error",running.error.get())
    }
    private fun probe(phase:String,port:Int,duration:Int=1800) = finishProbe(beginProbe(phase,port,duration))

    @Test fun independentClientTrafficAcrossManualAndTransitionStates() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("leakFixture")=="true")
        for(name in listOf("vento_profiles","vento_subscriptions","vento_home_layout","vento_navigation",
            "vento_app_routing","vento_vpn_status","vento_server_ping"))
            app.getSharedPreferences(name,Context.MODE_PRIVATE).edit().clear().commit()
        app.getSharedPreferences("vento_server_ping",Context.MODE_PRIVATE).edit().putBoolean("auto_ping_enabled",false).commit()
        if(Build.VERSION.SDK_INT>=33)
            instrumentation.uiAutomation.grantRuntimePermission(app.packageName,Manifest.permission.POST_NOTIFICATIONS)
        val store=VpnProfileStore(app)
        val socks=store.save("socks5://10.0.2.2:39080#QA%20SOCKS")
        val dead=store.save("socks5://10.0.2.2:39083#QA%20Dead")
        try {
            // Control: prove harness sees physical traffic while VPN intentionally OFF.
            launch()
            assertTrue(device.wait(Until.hasObject(By.desc("Подключить VPN")),15_000))
            probe("baseline",39100)

            startManual(socks,store)
            assertTrue(hasTun())
            probe("socks",39101)
            assertTrue(ready(socks) && hasTun())

            // Real user selection of an already saved server while a manual tunnel is active.
            // Test for direct traffic during the handover, not just once the next TUN is ready.
            val switching=beginProbe("switch",39102,5000)
            SystemClock.sleep(350)
            var row=device.findObject(By.text("QA Dead"))
            repeat(6){ if(row==null){
                device.swipe(device.displayWidth/2,device.displayHeight*3/4,device.displayWidth/2,device.displayHeight/3,25)
                row=device.findObject(By.text("QA Dead"))
            }}
            assertNotNull("Dead server row not visible for actual Home selection",row)
            row!!.click()
            await("Selected dead tunnel not active",12_000){ready(dead)&&hasTun()}
            finishProbe(switching)
            probe("dead",39103)
            assertTrue(ready(dead)&&hasTun())

            val stopping=beginProbe("cancel",39104,4200)
            SystemClock.sleep(350)
            stopManual()
            finishProbe(stopping)
            probe("off",39105)

            // Additional native upstream protocol variants. Host accepts only synthetic local
            // credentials and sends all destination data to a loopback observation sink.
            val vless=store.save("vless://11111111-2222-4333-8444-555555555555@10.0.2.2:39081?type=tcp&security=none#QA%20VLESS")
            startManual(vless,store)
            probe("vless",39109)
            assertTrue(ready(vless)&&hasTun())
            stopManual()
            val auth=android.util.Base64.encodeToString("aes-128-gcm:qa-local-password".toByteArray(),
                android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING or android.util.Base64.URL_SAFE)
            val ss=store.save("ss://$auth@10.0.2.2:39082#QA%20SS")
            startManual(ss,store)
            probe("shadowsocks",39110)
            assertTrue(ready(ss)&&hasTun())
            stopManual()

            // Excluded independent UID: packets should be allowed intentionally direct
            // even while Android's VPN transport exists. This is a separate positive control.
            val routing=app.getSharedPreferences("vento_app_routing",Context.MODE_PRIVATE)
            assertTrue(routing.edit().putString("mode","EXCLUDE").putStringSet("packages",setOf("com.vento.leakprobe")).commit())
            startManual(socks,store)
            assertTrue(hasTun())
            probe("split",39106)
            stopManual()
            assertTrue(routing.edit().clear().commit())

            // Same strict start contract as AUTO; observe independent app during unverified
            // candidate startup, then explicit cancellation. No real Internet proof expected.
            store.select(dead)
            launch()
            val strict=beginProbe("strict",39107,5000)
            SystemClock.sleep(350)
            val strictIntent=Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START)
                .putExtra(VentoVpnService.EXTRA_REQUIRE_VERIFIED,true)
            if(Build.VERSION.SDK_INT>=26)app.startForegroundService(strictIntent)else app.startService(strictIntent)
            await("Strict TUN or terminal failure absent",10_000){hasTun()||state()==VentoVpnService.STATUS_FAILED}
            SystemClock.sleep(1300)
            app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
            finishProbe(strict)
            await("Strict cancellation incomplete",12_000){!hasTun() && state() in setOf(VentoVpnService.STATUS_DISCONNECTED,VentoVpnService.STATUS_FAILED)}
            // Actual AUTO UI starting from existing manual VPN, not only from OFF.
            // No synthetic peer provides real Internet HTTPS, so AUTO cannot claim success.
            startManual(socks,store)
            val autoButton=device.wait(Until.findObject(By.desc("АВТО · WI-FI / LTE")),10_000)
            assertNotNull("AUTO control absent",autoButton)
            val actualAuto=beginProbe("auto",39108,4800)
            SystemClock.sleep(300)
            autoButton!!.click()
            SystemClock.sleep(1600)
            val cancelAuto=device.findObject(By.desc("ОТМЕНИТЬ АВТО"))
            val cancelPower=device.findObject(By.desc("Отменить подключение"))
            if(cancelAuto!=null)cancelAuto.click() else if(cancelPower!=null)cancelPower.click()
            finishProbe(actualAuto)
            await("AUTO did not cancel/finish without proof",18_000) {
                (!hasTun() && state() in setOf(VentoVpnService.STATUS_DISCONNECTED,VentoVpnService.STATUS_FAILED)) ||
                    (hasTun() && ready(socks))
            }
            assertFalse("Synthetic non-Internet AUTO cannot claim verified connection",state()==VentoVpnService.STATUS_CONNECTED)
            if(ready(socks))stopManual()
            android.util.Log.i(tag,"FIXTURE_DONE ms=${SystemClock.elapsedRealtime()}")
        }finally{
            runCatching{app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))}
        }
    }
}
