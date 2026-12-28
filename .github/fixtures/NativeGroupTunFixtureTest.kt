package com.vento.vpn.platform

import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.SystemClock
import android.util.Base64
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.core.profile.SimpleProxyProfile
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.io.IOException
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.UUID
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

/** Only staged into x86 test build. Independent TLS peer identity and exact
 * source-bound native flow witness, never production app group proof. */
@RunWith(AndroidJUnit4::class)
class NativeGroupTunFixtureTest {
    private val app=InstrumentationRegistry.getInstrumentation().targetContext
    private val cm=app.getSystemService(ConnectivityManager::class.java)
    private val leafMismatches=mutableListOf<String>()
    private val host=InetAddress.getByName("10.0.2.2")
    private val tls by lazy {
        val cert=CertificateFactory.getInstance("X.509").generateCertificate(
            Base64.decode(checkNotNull(InstrumentationRegistry.getArguments().getString("fixtureCert")),Base64.DEFAULT).inputStream())
        val ks=KeyStore.getInstance(KeyStore.getDefaultType()).apply{load(null,null);setCertificateEntry("fixture",cert)}
        SSLContext.getInstance("TLS").apply { init(null,TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply{init(ks)}.trustManagers,null) }
    }
    private fun await(label:String, ms:Long=40_000, predicate:()->Boolean){
        val deadline=SystemClock.elapsedRealtime()+ms
        while(SystemClock.elapsedRealtime()<deadline){
            if(predicate())return
            SystemClock.sleep(250)
        }
        fail(label)
    }
    private fun request(mode:String,phase:String, service:NativeGroupTunService?, network:Network?):String? {
        val nonce=UUID.randomUUID().toString().replace("-","")
        try {
            Socket().use { raw ->
                raw.soTimeout=2500
                var source:InetAddress?=null
                if(service!=null && network!=null){
                    assertEquals(network,service.network())
                    val lp=checkNotNull(cm.getLinkProperties(network))
                    assertTrue(cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true)
                    source=lp.linkAddresses.map{it.address}.filterIsInstance<Inet4Address>().single()
                    network.bindSocket(raw)
                    raw.bind(InetSocketAddress(source,0))
                }
                if(source!=null)assertTrue("exact terminal tuple registration refused",
                    service!!.expectTerminal(source,raw.localPort,host,38091))
                val ticket=if(source!=null) service!!.witness(source,raw.localPort,host,38091) else null
                ticket.use {
                    raw.connect(InetSocketAddress(host,38091),2000)
                    if(ticket!=null){
                        assertTrue("unwitnessed native TUN tuple",ticket.await({service!!.network()==network},1500))
                        assertEquals(source,raw.localAddress)
                    }
                    val port=raw.localPort
                    (tls.socketFactory.createSocket(raw,"10.0.2.2",38091,true) as SSLSocket).use { s ->
                        s.sslParameters=s.sslParameters.apply{endpointIdentificationAlgorithm="HTTPS"}
                        s.startHandshake()
                        s.outputStream.write("GET /traffic/$nonce HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n".toByteArray())
                        val response=s.inputStream.bufferedReader().use{it.readText()}
                        assertTrue(response.startsWith("HTTP/1.1 200"))
                        val parts=response.substringAfter("\r\n\r\n").trim().split(":")
                        assertEquals(2,parts.size);assertEquals(nonce,parts[1])
                        val leaf=parts[0]
                        if(service!=null){assertTrue("TLS direct canary reached",leaf=="A"||leaf=="B");service.assertProtected();assertEquals(network,service.network())}
                        else assertEquals("DIRECT",leaf)
                        Log.i("NativeGroupTun","GROUP_TUN_TLS mode=$mode phase=$phase leaf=$leaf nonce=$nonce net=${network?.networkHandle ?: 0} src=${source?.hostAddress ?: "direct"} sport=$port dst=10.0.2.2:38091")
                        if(service!=null&&source!=null){
                            // Close the exact TLS flow before accepting terminal core evidence.
                            // The host's independent nonce remains the oracle, never the core label.
                            s.close()
                            val final=service.closedFlow(source,port,host,38091)
                            val expected=if(leaf=="A")"vento-member-0" else "vento-member-1"
                            val expectedIdentity=SimpleProxyProfile("socks","10.0.2.2",
                                if(leaf=="A")38081 else 38082,if(leaf=="A")"peer-38081" else "peer-38082").identity
                            val valid=final!=null&&final.memberTag==expected&&final.profileIdentity==expectedIdentity
                            // Witness returns a Match only when the raw chain exactly equals
                            // member,proxy and all terminal constraints hold.
                            Log.i("NativeGroupTun","GROUP_LEAF_TERMINAL mode=$mode phase=$phase nonce=$nonce host=$leaf port=$port actual=${final?.memberTag?:"MISSING"} chain=${final?.memberTag?.let{"$it,proxy"}?:"MISSING"} accepted=$valid")
                            if(!valid)leafMismatches.add("$mode/$phase:$leaf->${final?.memberTag?:"missing"}")
                        }
                        return leaf
                    }
                }
            }
        } catch(e:IOException) {
            Log.i("NativeGroupTun","GROUP_TUN_IO mode=$mode phase=$phase nonce=$nonce error=${e.javaClass.simpleName}")
            return null
        }
    }
    private fun control(service:NativeGroupTunService?, path:String, physical:Network){
        Socket().use{ s ->
            // This is the isolated host test-control channel only. Traffic
            // probes always use the VPN network + exact native witness.
            val cap=checkNotNull(cm.getNetworkCapabilities(physical))
            assertFalse(cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            physical.bindSocket(s)
            if(service!=null)assertTrue("test control protect failed",service.protectedControl(s))
            s.connect(InetSocketAddress(host,38089),1500);s.soTimeout=2500
            s.outputStream.write("GET $path HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n".toByteArray())
            assertTrue(s.inputStream.bufferedReader().use{it.readText()}.startsWith("HTTP/1.1 200"))
            Log.i("NativeGroupTun","GROUP_TUN_CONTROL path=$path physical=${physical.networkHandle}")
        }
    }
    private fun ensureConsent(){
        if(VpnService.prepare(app)==null)return
        val instrumentation=InstrumentationRegistry.getInstrumentation()
        val d=UiDevice.getInstance(instrumentation)
        // Minimal fixture activity; don't launch the full Compose home while
        // measuring isolated group behavior or overload a booting emulator.
        val activity=instrumentation.startActivitySync(Intent(app,NativeGroupConsentActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        try {
            d.waitForIdle()
            val consent=VpnService.prepare(activity) ?: return
            val packageName=checkNotNull(consent.component).packageName
            instrumentation.runOnMainSync { activity.startActivityForResult(consent, 912) }
            val selector=By.pkg(packageName).clazz("android.widget.Button")
                .res(java.util.regex.Pattern.compile("(android:id/button1|[^:]+:id/button_start_vpn)"))
            val deadline=SystemClock.elapsedRealtime()+45_000
            var askedToWait=false
            var clicked=false
            while(SystemClock.elapsedRealtime()<deadline){
                if(VpnService.prepare(app)==null){
                    Log.i("NativeGroupTun","GROUP_TUN_CONSENT_GRANTED clicked=$clicked")
                    return
                }
                // API36 emulator may have a System UI ANR preventing the real
                // dialog. One explicit Wait action only, never fake a grant.
                val anr=d.findObject(By.pkg("android").res("android","alertTitle")
                    .text("System UI isn't responding"))
                if(anr!=null){
                    if(!askedToWait){
                        val wait=d.findObject(By.pkg("android").res("android","aerr_wait").clazz("android.widget.Button"))
                        if(wait!=null && wait.isEnabled){
                            wait.click()
                            askedToWait=true
                            Log.i("NativeGroupTun","GROUP_TUN_EMULATOR_SYSTEM_UI_WAIT")
                        }
                    }
                    SystemClock.sleep(500)
                    continue
                }
                if(!clicked){
                    val allow=d.findObject(selector)
                    if(allow!=null && allow.isEnabled){
                        // UIAutomator's click acknowledgement can be false
                        // when the dialog vanishes; VpnService.prepare is the
                        // actual postcondition, not the click return boolean.
                        try {
                            allow.click()
                            clicked=true
                        } catch(stale: androidx.test.uiautomator.StaleObjectException) {
                            Log.i("NativeGroupTun","GROUP_TUN_CONSENT_BUTTON_GONE")
                        }
                    }
                }
                SystemClock.sleep(250)
            }
            val hierarchy=java.io.ByteArrayOutputStream().also(d::dumpWindowHierarchy)
            fail("VPN consent not granted; requested=$packageName; clicked=$clicked; waited=$askedToWait; current=${d.currentPackageName}; hierarchy=${hierarchy.toString("UTF-8").take(50000)}")
        } finally {
            instrumentation.runOnMainSync { activity.finish() }
        }
    }
    private fun exercise(mode:NativeProviderGroupPlan.Mode){
        val name=mode.name
        ensureConsent()
        // The freshly booted emulator may reconnect its Wi-Fi after the
        // VPN consent activity. Wait for the real physical default network,
        // never choose a guessed network ID or bypass the direct canary.
        await("physical default network not available after consent", 30000) {
            val current=cm.activeNetwork ?: return@await false
            val caps=cm.getNetworkCapabilities(current) ?: return@await false
            val link=cm.getLinkProperties(current) ?: return@await false
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                link.linkAddresses.any{it.address is Inet4Address}
        }
        val physical=checkNotNull(cm.activeNetwork)
        assertFalse(checkNotNull(cm.getNetworkCapabilities(physical)).hasTransport(NetworkCapabilities.TRANSPORT_VPN))
        control(null,"/A/on",physical);control(null,"/B/on",physical)
        assertEquals("DIRECT",request(name,"before",null,null))
        val members=listOf(38081,38082).map{NativeProviderGroupPlan.Member(SimpleProxyProfile("socks","10.0.2.2",it,"peer-$it"),"fixture",null)}
        val plan=NativeProviderGroupPlan.create("fixture","AUTO",mode,members)
        val cfg=JSONObject(plan.config)
        val group=cfg.getJSONArray("outbounds").getJSONObject(0)
        group.put("url","http://10.0.2.2:38090/health").put("interval","2s")
        if(mode==NativeProviderGroupPlan.Mode.FASTEST)group.put("tolerance",1)
        // Retain provider builder's TUN, DNS and route. Host peers permit only
        // the fixture health/TLS destination; do not allow external traffic.
        NativeGroupTunService.reset(plan)
        val intent=Intent(app,NativeGroupTunService::class.java).putExtra("fixture-config",cfg.toString())
        app.startForegroundService(intent)
        var primary:Throwable?=null
        try{
            assertTrue("service start timeout",NativeGroupTunService.ready.await(15,TimeUnit.SECONDS))
            NativeGroupTunService.error?.let{throw AssertionError("TUN startup",it)}
            val service=checkNotNull(NativeGroupTunService.instance)
            await("exact active VPN network absent",12000){service.network()!=null}
            val network=checkNotNull(service.network())
            fun hit(phase:String)=request(name,phase,service,network)
            if(mode==NativeProviderGroupPlan.Mode.BALANCER){
                await("initial balancer distribution"){(1..8).map{hit("initial")}.toSet()==setOf("A","B")}
                control(service,"/A/off",physical)
                await("balancer failed peer removal"){(1..3).map{hit("failover")}.all{it=="B"}}
                control(service,"/A/on",physical)
                await("balancer recovery"){(1..8).map{hit("recover")}.toSet()==setOf("A","B")}
            }else{
                val preferred=if(mode==NativeProviderGroupPlan.Mode.FAILOVER)"A" else "B"
                val reserve=if(preferred=="A")"B" else "A"
                await("initial priority"){(1..3).map{hit("initial")}.all{it==preferred}}
                control(service,"/$preferred/off",physical)
                await("reserve after failure"){(1..3).map{hit("failover")}.all{it==reserve}}
                control(service,"/$preferred/on",physical)
                await("preferred recovery"){(1..3).map{hit("recover")}.all{it==preferred}}
            }
            control(service,"/A/off",physical);control(service,"/B/off",physical)
            await("all failed"){(1..3).map{hit("all-down")}.all{it==null}}
            service.assertProtected()
            assertEquals(network,service.network())
        }catch(t:Throwable){primary=t;throw t}
        finally{
            try{
                val service=NativeGroupTunService.instance
                if(service!=null)service.finishFixture() else app.stopService(intent)
                assertTrue("fixture service stop timeout",NativeGroupTunService.stopped.await(20,TimeUnit.SECONDS))
                NativeGroupTunService.stopError?.let{throw AssertionError("fixture engine stop",it)}
                await("VPN not removed",12000){cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}!=true}
            }catch(cleanup:Throwable){
                if(primary!=null)primary.addSuppressed(cleanup) else throw cleanup
            }
        }
        assertEquals("DIRECT",request(name,"after",null,null))
        Log.i("NativeGroupTun","GROUP_TUN_PASS mode=$name")
        assertTrue("Terminal native leaf metadata differs from independent TLS peer: $leafMismatches",leafMismatches.isEmpty())
        Log.i("NativeGroupTun","GROUP_LEAF_PASS mode=$name")
    }
    @Test fun fastest()=exercise(NativeProviderGroupPlan.Mode.FASTEST)
    @Test fun failover()=exercise(NativeProviderGroupPlan.Mode.FAILOVER)
    @Test fun balancer()=exercise(NativeProviderGroupPlan.Mode.BALANCER)
}
