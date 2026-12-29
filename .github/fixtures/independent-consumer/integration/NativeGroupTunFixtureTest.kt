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
            check((service==null)==(network==null)) { "Partial VPN probe context" }
            val probe=if(service!=null) service.openProbe(checkNotNull(network),host,38091) else null
            probe.use {
                val raw=probe?.socket ?: Socket()
                raw.use {
                    raw.soTimeout=2500
                    val source=probe?.tuple?.source
                    if(probe==null) raw.connect(InetSocketAddress(host,38091),2000)
                    else {
                        probe.requireCurrent()
                        assertEquals(source,raw.localAddress)
                        assertEquals(network,service!!.network())
                        Log.i("NativeGroupTun","GROUP_PROBE_PREPAYLOAD mode=$mode phase=$phase nonce=$nonce")
                    }
                    val port=raw.localPort
                    (tls.socketFactory.createSocket(raw,"10.0.2.2",38091,true) as SSLSocket).use { s ->
                        s.sslParameters=s.sslParameters.apply{endpointIdentificationAlgorithm="HTTPS"}
                        probe?.requireCurrent()
                        s.startHandshake()
                        probe?.requireCurrent()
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
        // Fixture-only engine derives its test health URL from the sealed plan.
        // No arbitrary config is accepted through an Intent.
        NativeGroupTunService.reset(plan)
        val intent=Intent(app,NativeGroupTunService::class.java).setAction("vento.fixture.GROUP")
        app.startForegroundService(intent)
        var primary:Throwable?=null
        var heldProbe:SingBoxEngine.StagedGroupProbe?=null
        try{
            assertTrue("service start timeout",NativeGroupTunService.ready.await(15,TimeUnit.SECONDS))
            NativeGroupTunService.error?.let{throw AssertionError("TUN startup",it)}
            val service=checkNotNull(NativeGroupTunService.instance)
            await("exact active VPN network absent",12000){service.network()!=null}
            val network=checkNotNull(service.network())
            assertTrue("unverified group acquired production transport or LAN authority", service.noGroupAuthority())
            // No TCP connection is attempted with a physical Network or DNS endpoint.
            for ((candidate,port) in listOf(physical to 38091, network to 53)) {
                try { service.openProbe(candidate,host,port).close();fail("unadmitted probe accepted") }
                catch (_:IOException) {}
            }
            Log.i("NativeGroupTun","GROUP_PROBE_NEGATIVE_PASS mode=$name")
            await("VPN route publication not validated",12000){service.probeNetworkPublished(network,host)}
            Log.i("NativeGroupTun","GROUP_PROBE_ROUTE_PUBLISHED mode=$name")
            val links=checkNotNull(cm.getLinkProperties(network))
            val local=links.linkAddresses.map{it.address}.filterIsInstance<Inet4Address>()
            val dns=links.dnsServers.filterIsInstance<Inet4Address>()
            assertTrue("missing TUN IPv4 source",local.isNotEmpty())
            assertTrue("missing TUN IPv4 DNS",dns.isNotEmpty())
            for (target in (local+dns).distinct()) {
                try { service.openProbe(network,target,38091).close();fail("local/DNS destination admitted") }
                catch (_:IOException) {}
            }
            Log.i("NativeGroupTun","GROUP_PROBE_LOCAL_DNS_DENIED mode=$name")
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
            // Leave an admitted, payload-free socket open across engine stop.
            // Its capability and actual Java socket must both be revoked.
            heldProbe=service.openProbe(network,host,38091)
            heldProbe.requireCurrent()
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
                heldProbe?.let { probe ->
                    assertTrue("engine retained an admitted socket after stop",probe.socket.isClosed)
                    try { probe.requireCurrent();fail("stopped probe retained authority") }
                    catch (_:IOException) {}
                    Log.i("NativeGroupTun","GROUP_PROBE_REVOKED mode=$name")
                }
                await("VPN not removed",12000){cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}!=true}
            }catch(cleanup:Throwable){
                if(primary!=null)primary.addSuppressed(cleanup) else throw cleanup
            }finally{heldProbe?.close()}
        }
        assertEquals("DIRECT",request(name,"after",null,null))
        Log.i("NativeGroupTun","GROUP_TUN_PASS mode=$name")
        assertTrue("Terminal native leaf metadata differs from independent TLS peer: $leafMismatches",leafMismatches.isEmpty())
        Log.i("NativeGroupTun","GROUP_LEAF_PASS mode=$name")
    }
    /** Same independent host canary, now explicitly routed direct. The
     * staging probe must refuse BEFORE opening a socket even though a valid
     * VPN Network and an exact route to the host are published. */
    @Test fun explicitDirectPolicyDenied() {
        ensureConsent()
        await("physical default before direct-policy test",30000) {
            val n=cm.activeNetwork ?: return@await false
            val c=cm.getNetworkCapabilities(n) ?: return@await false
            !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
        val physical=checkNotNull(cm.activeNetwork)
        control(null,"/A/on",physical);control(null,"/B/on",physical)
        val members=listOf(38081,38082).map{NativeProviderGroupPlan.Member(SimpleProxyProfile("socks","10.0.2.2",it,"peer-$it"),"fixture",null)}
        val plan=NativeGroupTunService.directPolicyPlan(members)
        NativeGroupTunService.reset(plan)
        val intent=Intent(app,NativeGroupTunService::class.java).setAction("vento.fixture.GROUP")
        app.startForegroundService(intent)
        var primary:Throwable?=null
        try {
            assertTrue("direct-policy fixture start timeout",NativeGroupTunService.ready.await(15,TimeUnit.SECONDS))
            NativeGroupTunService.error?.let{throw AssertionError("direct-policy TUN startup",it)}
            val service=checkNotNull(NativeGroupTunService.instance)
            await("direct-policy VPN network absent",12000){service.network()!=null}
            val network=checkNotNull(service.network())
            await("direct-policy exact published route absent",12000){service.probeNetworkPublished(network,host)}
            assertTrue(service.noGroupAuthority())
            repeat(3) {
                try { service.openProbe(network,host,38091).close();fail("explicit direct destination admitted") }
                catch (e:IOException) { assertEquals("Group probe route is not admitted",e.message) }
            }
            Log.i("NativeGroupTun","GROUP_PROBE_DIRECT_POLICY_DENIED")
        } catch(t:Throwable){primary=t;throw t}
        finally{
            try {
                NativeGroupTunService.instance?.finishFixture() ?: app.stopService(intent)
                assertTrue("direct-policy service stop timeout",NativeGroupTunService.stopped.await(20,TimeUnit.SECONDS))
                NativeGroupTunService.stopError?.let{throw AssertionError("direct-policy stop",it)}
                await("direct-policy VPN not removed",12000){cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}!=true}
            }catch(cleanup:Throwable){if(primary!=null)primary.addSuppressed(cleanup) else throw cleanup}
        }
    }
    /** Independent process, separate UID. No socket binding or protect exemptions. */
    private fun independentBatch(phase:String,expected:String?) {
        val device=UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
        val kinds=listOf("TCP","UDP","DNS")
        val nonces=kinds.associateWith{UUID.randomUUID().toString().replace("-","")}
        val packageName="com.vento.fixture.consumer"
        val pkgLine=device.executeShellCommand("cmd package list packages -U $packageName").trim()
        val uid=Regex("package:com\\.vento\\.fixture\\.consumer uid:(\\d+)").find(pkgLine)?.groupValues?.get(1)?.toInt()
            ?: error("Independent UID missing: $pkgLine")
        assertTrue("consumer shares VPN UID",uid!=android.os.Process.myUid() && uid>=10000)
        val args=kinds.joinToString(" "){"-e nonce$it ${nonces.getValue(it)}"}
        val result=device.executeShellCommand("am instrument -w -r -e host 10.0.2.2 -e type BATCH $args $packageName/.CanaryInstrumentation")
        val fields=result.lineSequence().filter{it.startsWith("INSTRUMENTATION_RESULT: ")}
            .map{it.removePrefix("INSTRUMENTATION_RESULT: ").split("=",limit=2)}.filter{it.size==2}.associate{it[0] to it[1]}
        assertTrue("independent instrumentation failed: $result",result.contains("INSTRUMENTATION_CODE: -1"))
        assertEquals(uid.toString(),fields["uid"])
        assertTrue("consumer PID missing",fields["pid"]?.toIntOrNull()?.let{it>0}==true)
        for (kind in kinds) {
            val nonce=nonces.getValue(kind)
            assertEquals(uid.toString(),fields["${kind}_uid"])
            assertEquals(kind,fields["${kind}_type"])
            assertEquals(nonce,fields["${kind}_nonce"])
            assertEquals("10.0.2.2",fields["${kind}_host"])
            val status=fields["${kind}_status"] ?: error("Missing $kind status")
            val origin=fields["${kind}_origin"] ?: "NONE"
            Log.i("NativeGroupTun","INDEPENDENT_CANARY phase=$phase kind=$kind nonce=$nonce uid=$uid status=$status origin=$origin stage=${fields["${kind}_stage"]}")
            if(expected==null) {
                assertEquals("$phase $kind should fail without fallback: $result","IO_FAILED",status)
                assertEquals("$phase $kind direct/other response: $result","NONE",origin)
            } else {
                assertEquals("$phase $kind: $result","OK",status)
                assertEquals("$phase $kind: $result",expected,origin)
            }
        }
    }
    @Test fun independentFailover() {
        ensureConsent()
        await("physical default before independent canary",30000) {
            val n=cm.activeNetwork ?: return@await false
            val c=cm.getNetworkCapabilities(n) ?: return@await false
            !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
        val physical=checkNotNull(cm.activeNetwork)
        control(null,"/A/on",physical);control(null,"/B/on",physical)
        independentBatch("before","DIRECT")
        val members=listOf(38081,38082).map{NativeProviderGroupPlan.Member(SimpleProxyProfile("socks","10.0.2.2",it,"peer-$it"),"fixture",null)}
        NativeGroupTunService.reset(NativeProviderGroupPlan.create("fixture","AUTO",NativeProviderGroupPlan.Mode.FAILOVER,members))
        val intent=Intent(app,NativeGroupTunService::class.java).setAction("vento.fixture.GROUP")
        app.startForegroundService(intent)
        var primary:Throwable?=null
        try {
            assertTrue("independent fixture start timeout",NativeGroupTunService.ready.await(15,TimeUnit.SECONDS))
            NativeGroupTunService.error?.let{throw AssertionError("independent TUN startup",it)}
            val service=checkNotNull(NativeGroupTunService.instance)
            await("independent VPN network absent",12000){service.network()!=null}
            val network=checkNotNull(service.network())
            await("independent published route absent",12000){service.probeNetworkPublished(network,host)}
            assertTrue(service.noGroupAuthority())
            await("first peer ready"){(1..3).map{request("FAILOVER","independent-ready-a",service,network)}.all{it=="A"}}
            await("initial native selection not committed",15000){service.fixtureSelected()=="vento-member-0"}
            Log.i("NativeGroupTun","GROUP_SELECTION_READY phase=active-a member=vento-member-0")
            independentBatch("active-a","A")
            control(service,"/A/off",physical)
            val lostAt=SystemClock.elapsedRealtime()
            // TCP retry may use B while the group is still selecting A. Do
            // not equate one successful TCP retry with committed UDP selection.
            await("reserve TCP path not ready"){(1..3).map{request("FAILOVER","independent-ready-b",service,network)}.all{it=="B"}}
            val tcpAt=SystemClock.elapsedRealtime()
            Log.i("NativeGroupTun","GROUP_TCP_RECOVERED ms=${tcpAt-lostAt} selected=${service.fixtureSelected() ?: "unknown"}")
            await("reserve native selection not committed",15000){service.fixtureSelected()=="vento-member-1"}
            Log.i("NativeGroupTun","GROUP_SELECTION_READY phase=active-b member=vento-member-1 ms=${SystemClock.elapsedRealtime()-lostAt}")
            independentBatch("active-b","B")
            assertEquals("reserve selection changed after independent batch","vento-member-1",service.fixtureSelected())
            control(service,"/B/off",physical)
            await("both peers down"){(1..3).map{request("FAILOVER","independent-all-down",service,network)}.all{it==null}}
            independentBatch("all-down",null)
            assertEquals(network,service.network());service.assertProtected()
        } catch(t:Throwable){primary=t;throw t}
        finally {
            try {
                NativeGroupTunService.instance?.finishFixture() ?: app.stopService(intent)
                assertTrue("independent stop timeout",NativeGroupTunService.stopped.await(20,TimeUnit.SECONDS))
                NativeGroupTunService.stopError?.let{throw AssertionError("independent stop",it)}
                await("independent VPN not removed",12000){cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}!=true}
            } catch(cleanup:Throwable){if(primary!=null)primary.addSuppressed(cleanup) else throw cleanup}
        }
        independentBatch("after","DIRECT")
        assertTrue("terminal mismatch: $leafMismatches",leafMismatches.isEmpty())
        Log.i("NativeGroupTun","INDEPENDENT_CANARY_PASS")
    }
    @Test fun fastest()=exercise(NativeProviderGroupPlan.Mode.FASTEST)
    @Test fun failover()=exercise(NativeProviderGroupPlan.Mode.FAILOVER)
    @Test fun balancer()=exercise(NativeProviderGroupPlan.Mode.BALANCER)
}

