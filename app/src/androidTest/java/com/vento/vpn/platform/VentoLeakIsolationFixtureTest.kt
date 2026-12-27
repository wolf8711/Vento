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
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.StaleObjectException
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
    private fun clickFresh(selector: BySelector, label:String) {
        repeat(8) {
            val node=device.wait(Until.findObject(selector),1500)
            if(node!=null) {
                try { node.click(); return } catch(_:StaleObjectException) { SystemClock.sleep(120L) }
            }
        }
        fail("Missing clickable $label")
    }
    private fun scrollTo(selector: BySelector, label:String) {
        repeat(14) { step ->
            if(device.wait(Until.hasObject(selector),350))return
            val down=step<10
            val from=if(down)device.displayHeight*3/4 else device.displayHeight/3
            val to=if(down)device.displayHeight/3 else device.displayHeight*3/4
            device.swipe(device.displayWidth/2,from,device.displayWidth/2,to,25)
        }
        fail("Missing setting/server $label")
    }
    private fun chooseServer(label:String) {
        scrollTo(By.text(label),label)
        clickFresh(By.text(label),label)
    }
    private fun setGuardThroughUi(enabled:Boolean) {
        clickFresh(By.desc("Настройки"),"Settings")
        scrollTo(By.text("Защита при смене сервера"),"active switch protection")
        val prefs=app.getSharedPreferences("vento_connection_settings",Context.MODE_PRIVATE)
        if(prefs.getBoolean("protect_active_transitions",true)!=enabled){
            val selector=By.text("Защита при смене сервера")
            repeat(5) {
                if(prefs.getBoolean("protect_active_transitions",true)==enabled ||
                    (!enabled && device.hasObject(By.text("Разрешить"))))return@repeat
                val node=device.wait(Until.findObject(selector),2000)
                assertNotNull("Protection row disappeared",node)
                val center=node!!.visibleBounds.centerY()
                // LazyColumn can expose a clipped semantic node. Move the actual
                // row to mid-viewport before operating its click target.
                val h=device.displayHeight
                if(center>h*3/4)device.swipe(device.displayWidth/2,h*3/4,device.displayWidth/2,h/2,20)
                else if(center<h/4)device.swipe(device.displayWidth/2,h/3,device.displayWidth/2,h/2,20)
                device.waitForIdle(1500)
                val fresh=device.wait(Until.findObject(selector),2000)
                if(fresh!=null) {
                    try {
                        var target=fresh
                        for(i in 0..3) {
                            if(target.isClickable)break
                            target=target.parent?:break
                        }
                        target.click()
                    }catch(_:StaleObjectException){}
                }
                SystemClock.sleep(300)
            }
            if(!enabled)clickFresh(By.text("Разрешить"),"explicit unprotected transition confirmation")
            await("Protection switch did not persist",5000){prefs.getBoolean("protect_active_transitions",true)==enabled}
        }
        device.pressBack()
        await("Home missing after settings",5000){device.hasObject(By.desc("Добавить"))}
    }
    private fun shell(command:String):String {
        val fd=instrumentation.uiAutomation.executeShellCommand(command)
        return android.os.ParcelFileDescriptor.AutoCloseInputStream(fd).bufferedReader().use{it.readText()}.trim()
    }
    private fun enableSystemLockdown(socks:VpnProfile,store:VpnProfileStore) {
        // Only this disposable emulator. Use the actual Android settings screen,
        // never hidden API/shell writes or a Vento preference pretending to be lockdown.
        shell("am start -W -a android.settings.VPN_SETTINGS")
        val name=device.wait(Until.findObject(By.text("Vento")),10000)
        assertNotNull("Android VPN settings does not list Vento",name)
        val center=name!!.visibleBounds.centerY()
        val gears=(device.findObjects(By.res("com.android.settings","settings_button"))+
            device.findObjects(By.desc("Settings"))+
            device.findObjects(By.descContains("Settings for Vento"))).distinct()
        val gear=gears.minByOrNull{kotlin.math.abs(it.visibleBounds.centerY()-center)}
        assertNotNull("Android Vento VPN gear absent",gear)
        gear!!.click()
        fun toggle(label:String, enabled:()->Boolean) {
            repeat(5) {
                if(enabled())return
                val node=device.wait(Until.findObject(By.text(label)),10000)
                assertNotNull("Android system option absent: $label",node)
                var row=node
                var sw:androidx.test.uiautomator.UiObject2?=null
                repeat(4){
                    val candidate=row
                    if(sw==null && candidate!=null) {
                        sw=candidate.findObject(By.clazz("android.widget.Switch"))
                        row=candidate.parent
                    }
                }
                try { (sw?:node!!).click() } catch(_:StaleObjectException) { return@repeat }
                // Wait for the real Android confirmation; an immediate lookup
                // misses the dialog on slower images. Choose only the positive
                // button in the settings flow just initiated by this tap.
                val confirm=device.wait(Until.findObject(By.res("android","button1")),1200)
                if(confirm!=null)confirm.click()
                repeat(8){ if(enabled())return; SystemClock.sleep(250L) }
            }
            android.util.Log.e(tag,"LOCKDOWN_SETTING_NOT_ENABLED label=$label alwaysOn=${shell("settings get secure always_on_vpn_app")} lockdown=${shell("settings get secure always_on_vpn_lockdown")}")
            fail("Android Settings option failed to persist: $label")
        }
        toggle("Always-on VPN"){shell("settings get secure always_on_vpn_app")=="com.vento.vpn"}
        toggle("Block connections without VPN"){shell("settings get secure always_on_vpn_lockdown")=="1"}
        await("Android Settings did not enable actual always-on lockdown",8000){
            shell("settings get secure always_on_vpn_app")=="com.vento.vpn" &&
                shell("settings get secure always_on_vpn_lockdown")=="1"
        }
        shell("am start -W -n com.vento.vpn/.MainActivity")
        if(!ready(socks)) {
            if(device.wait(Until.hasObject(By.desc("Подключить VPN")),5000))startManual(socks,store)
            else await("Always-on manual route not ready",12000){ready(socks)}
        }
        // Verify the live public VpnService API through the actual Vento settings label.
        clickFresh(By.desc("Настройки"),"Settings")
        scrollTo(By.text("Android: постоянный VPN и блокировка подтверждены."),"live OS-lockdown confirmation")
        assertTrue(device.hasObject(By.text("Android: постоянный VPN и блокировка подтверждены.")))
        device.pressBack()
        await("Protected active VPN not ready",8000){ready(socks)}
        android.util.Log.i(tag,"LOCKDOWN_CONFIRMED=true")
    }
    private fun startManual(profile:VpnProfile, store:VpnProfileStore) {
        store.select(profile)
        launch()
        clickFresh(By.desc("Подключить VPN"),"Manual start")
        if(VpnService.prepare(app)!=null){
            val allow=device.wait(Until.findObject(By.res("android","button1").pkg("com.android.vpndialogs")),10_000)
            assertNotNull("Consent absent",allow)
            allow!!.click()
        }
        await("Manual TUN not ready",15_000){ready(profile)}
        android.util.Log.i(tag,"ACTIVE profile=${profile.protocol} state=${state()} tun=${hasTun()} ms=${SystemClock.elapsedRealtime()}")
    }
    private fun stopManual() {
        clickFresh(By.desc("Отключить VPN"),"Manual stop")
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
                val result=android.os.ParcelFileDescriptor.AutoCloseInputStream(fd).bufferedReader().use{it.readText()}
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
            "vento_app_routing","vento_vpn_status","vento_server_ping","vento_connection_settings"))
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
            assertTrue("Home startup protection warning absent",device.wait(Until.hasObject(By.textContains("защита при запуске и разрыве не гарантирована")),8000))
            probe("baseline",39100)

            startManual(socks,store)
            assertTrue(hasTun())
            probe("socks",39101)
            assertTrue(ready(socks) && hasTun())

            // Default-on active handover guard without actual Android lockdown: both
            // real server selection and active AUTO must preserve the previous TUN.
            val guardSwitch=beginProbe("guard-switch",39111,4200)
            SystemClock.sleep(350)
            chooseServer("QA Dead")
            finishProbe(guardSwitch)
            assertTrue("Guarded switch removed original TUN",ready(socks)&&hasTun())
            assertEquals("Guarded switch changed selected profile",socks.identity,store.selected()?.identity)
            val guardAuto=beginProbe("guard-auto",39112,4200)
            SystemClock.sleep(350)
            clickFresh(By.desc("АВТО · WI-FI / LTE"),"Active AUTO guarded")
            finishProbe(guardAuto)
            assertTrue("Guarded AUTO removed original TUN",ready(socks)&&hasTun())
            val guardService=beginProbe("guard-service",39113,3000)
            SystemClock.sleep(350)
            app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)
                .putExtra(VentoVpnService.EXTRA_PROTECTED_TRANSITION,true))
            app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START)
                .putExtra(VentoVpnService.EXTRA_PROTECTED_TRANSITION,true))
            finishProbe(guardService)
            assertTrue("Service-level guard removed original TUN",ready(socks)&&hasTun())
            android.util.Log.i(tag,"GUARD_REFUSED_ACTIVE_SWITCH_AUTO_SERVICE=true")

            // Explicit OFF stays available even with transition guard on.
            val explicitOff=beginProbe("guard-off",39118,3000)
            SystemClock.sleep(350);stopManual();finishProbe(explicitOff)
            val previousOffBinding=SubscriptionNetworkBinding.capture(app)
            previousOffBinding.requireCurrent()
            startManual(socks,store)
            // Disable guard using the actual Settings switch and explicit warning confirmation.
            setGuardThroughUi(false)
            // Mimic the old-engine verification race: accepted tagged STOP must
            // restore a missing marker ahead of desired=false, without app direct IO.
            assertFalse(TransitionProtection.handoverInProgress(app))
            app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)
                .putExtra(VentoVpnService.EXTRA_PROTECTED_TRANSITION,true))
            await("Tagged STOP did not complete",12_000){!hasTun() && state()==VentoVpnService.STATUS_DISCONNECTED}
            assertTrue("Accepted STOP lost handover marker", TransitionProtection.handoverInProgress(app))
            assertFalse("Direct automatic ping allowed through handover", automaticDirectPingAllowed(app))
            assertTrue("Provider update captured physical network through handover",runCatching{SubscriptionNetworkBinding.capture(app)}.isFailure)
            assertTrue("Old OFF physical lease reused in handover",runCatching{previousOffBinding.requireCurrent()}.isFailure)
            app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START)
                .putExtra(VentoVpnService.EXTRA_PROTECTED_TRANSITION,true))
            await("Tagged restart did not regain own TUN",12_000){ready(socks)&&hasTun()&&!TransitionProtection.handoverInProgress(app)}
            android.util.Log.i(tag,"HANDOVER_TAGGED_STOP_GAP_PROVIDER_UID_BLOCKED=true")
            val switching=beginProbe("switch",39102,5000)
            SystemClock.sleep(350)
            chooseServer("QA Dead")
            await("Explicitly allowed dead server switch did not start",12_000){ready(dead)&&hasTun()}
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
            await("Active AUTO did not acquire handover marker",5000){TransitionProtection.handoverOwnedBy(app,TransitionProtection.AUTO)}
            assertFalse("Direct auto ping allowed during AUTO handover",automaticDirectPingAllowed(app))
            SystemClock.sleep(1600)
            val cancelAuto=device.findObject(By.desc("ОТМЕНИТЬ АВТО"))
            val cancelPower=device.findObject(By.desc("Отменить подключение"))
            if(cancelAuto!=null)cancelAuto.click() else if(cancelPower!=null)cancelPower.click()
            finishProbe(actualAuto)
            await("AUTO did not cancel/finish without proof",18_000) {
                (!hasTun() && state() in setOf(VentoVpnService.STATUS_DISCONNECTED,VentoVpnService.STATUS_FAILED)) ||
                    (hasTun() && ready(socks))
            }
            await("AUTO terminal handover marker not cleared",8000){!TransitionProtection.handoverInProgress(app)}
            assertFalse("Synthetic non-Internet AUTO cannot claim verified connection",state()==VentoVpnService.STATUS_CONNECTED)
            if(ready(socks))stopManual()
            // Enable guard again and confirm *real Android lockdown* on selected representative
            // emulators. Initial/start-off remains manual; switching is allowed only after
            // the app's public OS API confirmation is visible.
            setGuardThroughUi(true)
            if(Build.VERSION.SDK_INT in setOf(29,30,32,33,36)) {
                if(!ready(socks))startManual(socks,store)
                enableSystemLockdown(socks,store)
                assertTrue("Home confirmed system lockdown status absent",device.wait(Until.hasObject(By.text("Android: системная блокировка VPN подтверждена")),8000))
                // Same independent sender continuously samples the actual OFF→ON
                // with OS lockdown present, including the first millisecond of TUN_READY.
                val oldConnectedAt=status.getLong(VentoVpnService.KEY_CONNECTED_AT,0L)
                val lockedStart=beginProbe("lockdown-start",39119,6500)
                SystemClock.sleep(350)
                clickFresh(By.desc("Отключить VPN"),"System-lockdown manual OFF")
                await("System-lockdown OFF request not observed",6000){
                    state() in setOf(VentoVpnService.STATUS_STOPPING,VentoVpnService.STATUS_DISCONNECTED,
                        VentoVpnService.STATUS_CONNECTING,VentoVpnService.STATUS_FAILED) ||
                        status.getLong(VentoVpnService.KEY_CONNECTED_AT,0L)>oldConnectedAt
                }
                if(device.wait(Until.hasObject(By.desc("Подключить VPN")),2500))
                    clickFresh(By.desc("Подключить VPN"),"System-lockdown manual restart")
                await("No new TUN start under OS-lockdown",10000){
                    ready(socks)&&hasTun()&&status.getLong(VentoVpnService.KEY_CONNECTED_AT,0L)>oldConnectedAt
                }
                android.util.Log.i(tag,"LOCKDOWN_NEW_TUN_READY ms=${SystemClock.elapsedRealtime()}")
                finishProbe(lockedStart)
                android.util.Log.i(tag,"LOCKDOWN_START_CONTINUOUS_DONE=true")
                val lockedSwitch=beginProbe("lockdown-switch",39114,5000)
                SystemClock.sleep(350)
                chooseServer("QA Dead")
                await("OS-lockdown-protected switch did not reach new TUN",12_000){ready(dead)}
                finishProbe(lockedSwitch)
                probe("lockdown-dead",39115)
                assertTrue(ready(dead))
                chooseServer("QA SOCKS")
                await("Return to working SOCKS under lockdown failed",12_000){ready(socks)}
                val lockedAuto=beginProbe("lockdown-auto",39116,5000)
                SystemClock.sleep(350)
                clickFresh(By.desc("АВТО · WI-FI / LTE"),"OS-lockdown protected AUTO")
                SystemClock.sleep(1600)
                val cancel=device.findObject(By.desc("ОТМЕНИТЬ АВТО"))
                if(cancel!=null)clickFresh(By.desc("ОТМЕНИТЬ АВТО"),"Cancel AUTO under OS lockdown")
                finishProbe(lockedAuto)
                // System may restart always-on service after explicit OFF; the
                // important invariant here is no direct independent traffic.
                if(ready()) {
                    val lockedOff=beginProbe("lockdown-off",39117,3000)
                    SystemClock.sleep(350)
                    clickFresh(By.desc("Отключить VPN"),"Explicit OFF under system lockdown")
                    finishProbe(lockedOff)
                }
                android.util.Log.i(tag,"LOCKDOWN_FIXTURE_DONE=true")
            }
            android.util.Log.i(tag,"FIXTURE_DONE ms=${SystemClock.elapsedRealtime()}")
        }finally{
            runCatching{app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))}
        }
    }
}
