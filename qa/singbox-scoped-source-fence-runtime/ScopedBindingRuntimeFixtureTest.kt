package com.vento.vpn.platform

import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import android.util.Base64
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.VpnSubscriptionParser
import com.vento.vpn.core.protocol.TunnelOptions
import com.vento.vpn.core.routing.AppRoutingSettings
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.UUID
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

@RunWith(AndroidJUnit4::class)
class ScopedBindingRuntimeFixtureTest {
    private val instrumentation=InstrumentationRegistry.getInstrumentation()
    private val app=instrumentation.targetContext
    private val device=UiDevice.getInstance(instrumentation)
    private val cm=app.getSystemService(ConnectivityManager::class.java)
    private fun policy(mode:String):Boolean {
        val result=device.executeShellCommand("am instrument -w -r -e mode $mode com.vento.fixture.admin/.AdminInstrumentation")
        val fields=result.lineSequence().filter{it.startsWith("INSTRUMENTATION_RESULT: ")}
            .map{it.removePrefix("INSTRUMENTATION_RESULT: ").split("=",limit=2)}
            .filter{it.size==2}.associate{it[0] to it[1]}
        return result.contains("INSTRUMENTATION_CODE: -1") && fields["owner"]=="true" &&
            if(mode=="OFF") fields["vpn"]=="NONE" && fields["lockdown"]=="false"
            else fields["vpn"]==app.packageName && fields["lockdown"]=="true" && fields["allowlist"]=="0"
    }
    // Disposable emulator preflight only. No user/production network is changed.
    private fun physicalPreflight() {
        val mode=checkNotNull(InstrumentationRegistry.getArguments().getString("networkCondition"))
        assertTrue(mode=="baseline"||mode=="stable")
        fun snapshot():String? {
            val net=cm.activeNetwork ?: return null
            val caps=cm.getNetworkCapabilities(net) ?: return null
            if(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))return null
            val link=cm.getLinkProperties(net)?.interfaceName ?: return null
            return "$net:$link:wifi=${caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)}"
        }
        if(mode=="baseline"){
            Log.i("ScopedBindingFixture","SCOPED_PHYSICAL_BASELINE value=${snapshot()}")
            return
        }
        val deadline=SystemClock.elapsedRealtime()+15000
        var previous:String?=null;var stableSince=0L
        while(SystemClock.elapsedRealtime()<deadline){
            val now=SystemClock.elapsedRealtime();val current=snapshot()
            if(current!=previous || current==null){previous=current;stableSince=now}
            if(current!=null && now-stableSince>=4000){
                Log.i("ScopedBindingFixture","SCOPED_PHYSICAL_STABLE value=$current stable_ms=${now-stableSince}")
                return
            }
            SystemClock.sleep(100)
        }
        fail("disposable emulator default physical network not stable")
    }
    private fun noVpn()=cm.allNetworks.none{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true}
    private fun nonce()=UUID.randomUUID().toString().replace("-","")
    private fun socket(network:Network,tls:SSLContext,path:String):SSLSocket {
        val raw=network.socketFactory.createSocket()
        try {
            raw.connect(InetSocketAddress("10.0.2.2",38090),2500)
            raw.soTimeout=5000
            return (tls.socketFactory.createSocket(raw,"10.0.2.2",38090,true) as SSLSocket).also{ sock ->
                sock.sslParameters=sock.sslParameters.apply{endpointIdentificationAlgorithm="HTTPS"}
                sock.startHandshake()
                sock.outputStream.write("GET $path HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                sock.outputStream.flush()
            }
        } catch(t:Throwable){raw.close();throw t}
    }
    private fun request(network:Network,tls:SSLContext,nonce:String)=
        socket(network,tls,"/scope/$nonce").use{it.inputStream.bufferedReader(Charsets.US_ASCII).readText()}
    private fun exactPrefix(sock:SSLSocket, expected:String) {
        val want=expected.toByteArray(Charsets.US_ASCII);val got=ByteArray(want.size)
        var read=0
        while(read<got.size){
            val n=sock.inputStream.read(got,read,got.size-read);assertTrue(n>0);read+=n
        }
        assertArrayEquals(want,got)
    }
    @Test fun exactSourceOwnsNativeScopeAndRetiresHeldPayload() {
        assertTrue(Build.HARDWARE.contains("ranchu")||Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable",InstrumentationRegistry.getArguments().getString("fixture"))
        assertTrue(noVpn())
        physicalPreflight()
        val cert=CertificateFactory.getInstance("X.509").generateCertificate(
            Base64.decode(checkNotNull(InstrumentationRegistry.getArguments().getString("fixtureCert")),Base64.DEFAULT).inputStream())
        val ks=KeyStore.getInstance(KeyStore.getDefaultType()).apply{load(null,null);setCertificateEntry("fixture",cert)}
        val tls=SSLContext.getInstance("TLS").apply{init(null,TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply{init(ks)}.trustManagers,null)}
        val source="https://fixture.invalid/exact-source";val sibling="https://fixture.invalid/sibling-source"
        val mutation=checkNotNull(InstrumentationRegistry.getArguments().getString("fenceMutation"))
        assertTrue(mutation=="invalidate"||mutation=="profile")
        val prefs=app.getSharedPreferences("vento_subscriptions",android.content.Context.MODE_PRIVATE)
        val store=VpnProfileStore(app)
        assertTrue(prefs.getStringSet("urls",emptySet()).orEmpty().isEmpty())
        assertTrue(store.profiles().isEmpty())
        val parsed=VpnSubscriptionParser.parseDetailed("""
            {"outbounds":[
              {"type":"urltest","tag":"auto","outbounds":["a","b"],"mode":"failover","url":"https://10.0.2.2:38090/health","interval":"60s"},
              {"type":"socks","tag":"a","server":"10.0.2.2","server_port":38081},
              {"type":"socks","tag":"b","server":"10.0.2.2","server_port":38082}
            ]}
        """.trimIndent())
        val displayed=parsed.groups.single()
        val ids=parsed.entries.map{it.second.identity}.toSet()
        assertEquals(2,ids.size)
        synchronized(SubscriptionMutationLock.lock) {
            assertEquals(2,store.saveAllAndGetProfiles(parsed.entries).size)
            val edit=prefs.edit().putStringSet("urls",setOf(source,sibling))
            for(url in listOf(source,sibling)){
                val key=SubscriptionKey.stable(url)
                edit.putBoolean("subscription_key_migrated_$key",true)
                    .putInt("presentation_schema_$key",SUBSCRIPTION_PRESENTATION_SCHEMA)
                    .putStringSet("profiles_$key",ids)
                    .putString("groups_$key",SingBoxConfigImporter.encodeGroups(parsed.groups))
                    .putString("runtime_policy_$key","")
                    .putLong("updated_$key",100L).putLong("refresh_generation_$key",1L)
            }
            assertTrue(edit.commit())
        }
        val capture=NativeProviderSourceSnapshotStore(app)
        fun stage()=capture.capture(source,displayed,AppRoutingSettings(),TunnelOptions())
        fun publicationStage()=capture.captureCached(source,displayed,AppRoutingSettings(),TunnelOptions())
        val original=checkNotNull(stage())
        assertEquals(displayed.memberTags,original.plan.membersByTag.values.toList())
        val other=checkNotNull(NativeProviderSourceSnapshotStore(app).capture(sibling,displayed,AppRoutingSettings(),TunnelOptions()))
        assertFalse(original.matches(other))
        val guard=NativeProviderStartupGuard(original,1,{1},{false},::stage,::publicationStage)
        val activity=instrumentation.startActivitySync(Intent(app,ScopedBindingConsentActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        instrumentation.waitForIdleSync()
        val intent=Intent(app,ScopedBindingFixtureService::class.java).setAction("vento.fixture.SCOPED_NATIVE")
        try {
            assertTrue(policy("ON"));assertNull(VpnService.prepare(app))
            ScopedBindingFixtureService.request=ScopedBindingFixtureService.Request(guard,SubscriptionKey.stable(source)){policy("READ")}
            app.startForegroundService(intent)
            assertTrue("native source start timeout",ScopedBindingFixtureService.ready.await(25,TimeUnit.SECONDS))
            ScopedBindingFixtureService.error?.let{throw AssertionError("native source start rejected",it)}
            val service=checkNotNull(ScopedBindingFixtureService.instance)
            val net=checkNotNull(service.network())
            assertTrue(cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true)
            assertTrue(service.isAlwaysOn && service.isLockdownEnabled && policy("READ"))
            val first=nonce()
            service.qaTrace("before_first")
            val firstResponse=try{request(net,tls,first)}finally{service.qaTrace("after_first")}
            assertTrue("first provider payload did not use A",firstResponse.endsWith("A:$first"))
            assertTrue(service.publishFixture());assertTrue(ScopedBindingFixtureService.published)
            assertFalse(service.publishFixture())
            SubscriptionMutationLock.invalidate(prefs,sibling)
            // Real profile store commit for unrelated identity, not a native
            // owner mutation. Existing exact source config must stay usable.
            val unrelated=VpnSubscriptionParser.parseDetailed("socks://10.0.2.2:38999#unrelated").entries
            assertEquals(1,unrelated.size)
            assertFalse(unrelated.single().second.identity in ids)
            store.saveAllAndGetProfiles(unrelated)
            assertTrue(service.current() && service.network()==net && guard.isCurrent())
            val second=nonce()
            val secondResponse=try{request(net,tls,second)}finally{service.qaTrace("after_sibling")}
            assertTrue("sibling mutation changed selected source transport",secondResponse.endsWith("A:$second"))
            val held=nonce()
            socket(net,tls,"/held/$held").use{sock->
                exactPrefix(sock,"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: close\r\n\r\nA:$held")
                val start=SystemClock.elapsedRealtime()
                val denied=nonce()
                // Hold the real mutation lock across the commit and socket
                // witness. The owner's isCurrent polling cannot retire the
                // native service while this thread owns the catalog lock.
                synchronized(SubscriptionMutationLock.lock) {
                    if(mutation=="invalidate")SubscriptionMutationLock.invalidate(prefs,source)
                    else store.removeAll(listOf(parsed.entries.first().second))
                    assertFalse(guard.isCurrent())
                    assertEquals(1L,ScopedBindingFixtureService.done.count)
                    sock.soTimeout=2500
                    val closedBeforeOwner=runCatching{sock.inputStream.read()}.fold({it==-1},{it !is java.net.SocketTimeoutException})
                    assertTrue("native held flow not fenced before owner poll",closedBeforeOwner)
                    assertTrue("native scope admitted payload after commit",runCatching{request(net,tls,denied)}.isFailure)
                    assertEquals(1L,ScopedBindingFixtureService.done.count)
                    Log.i("ScopedBindingFixture","SCOPED_SOURCE_FENCE_BEFORE_OWNER mutation=$mutation held_closed=1 new_denied=1 owner_waiting=1")
                }
                assertTrue("source retirement timeout",ScopedBindingFixtureService.done.await(10,TimeUnit.SECONDS))
                val elapsed=SystemClock.elapsedRealtime()-start
                ScopedBindingFixtureService.error?.let{throw AssertionError("native source retirement failed",it)}
                assertNull(ScopedBindingFixtureService.cleanupError);assertTrue(ScopedBindingFixtureService.retired)
                assertTrue(ScopedBindingFixtureService.sourceRetired)
                assertTrue("source retirement too slow $elapsed",elapsed<=5000)
                assertTrue(policy("READ"))
                Log.i("ScopedBindingFixture","SCOPED_SOURCE_TUN_PASS first=$first second=$second held=$held denied=$denied retirement_ms=$elapsed sibling_preserved=1 exact_source=1 native_restart_denied=1")
            }
        } finally {
            ScopedBindingFixtureService.instance?.stopOwner()
            if(ScopedBindingFixtureService.instance!=null) ScopedBindingFixtureService.done.await(20,TimeUnit.SECONDS)
            try{assertTrue(policy("OFF"))}finally{app.stopService(intent);activity.finish()}
            val deadline=SystemClock.elapsedRealtime()+8000L
            while(!noVpn()&&SystemClock.elapsedRealtime()<deadline) SystemClock.sleep(100)
            assertTrue("TUN still present",noVpn())
            synchronized(SubscriptionMutationLock.lock) {
                store.removeAll(store.profiles())
                assertTrue(prefs.edit().clear().commit())
            }
        }
    }
}
