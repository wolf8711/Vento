package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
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
import com.vento.vpn.core.routing.AppRoutingMode
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetAddress
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.UUID
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

@RunWith(AndroidJUnit4::class)
class NativeProviderRuntimeFixtureTest {
    private val instrumentation=InstrumentationRegistry.getInstrumentation()
    private val app=instrumentation.targetContext
    private val device=UiDevice.getInstance(instrumentation)
    private val cm=app.getSystemService(ConnectivityManager::class.java)
    private fun policy(mode:String):Boolean {
        val result=device.executeShellCommand("am instrument -w -r -e mode $mode com.vento.fixture.admin/.AdminInstrumentation")
        val fields=result.lineSequence().filter{it.startsWith("INSTRUMENTATION_RESULT: ")}
            .map{it.removePrefix("INSTRUMENTATION_RESULT: ").split("=",limit=2)}
            .filter{it.size==2}.associate{it[0] to it[1]}
        val valid=result.contains("INSTRUMENTATION_CODE: -1") && fields["owner"]=="true" &&
            if(mode=="OFF") fields["vpn"]=="NONE" && fields["lockdown"]=="false"
            else fields["vpn"]==app.packageName && fields["lockdown"]=="true" && fields["allowlist"]=="0"
        Log.i("ProviderRuntimeFixture","LOCKDOWN_READBACK mode=$mode valid=$valid")
        return valid
    }
    private fun await(label:String,ms:Long=15000,condition:()->Boolean) {
        val end=SystemClock.elapsedRealtime()+ms
        while(SystemClock.elapsedRealtime()<end){if(condition())return;SystemClock.sleep(100)}
        fail(label)
    }
    private fun noVpn()=cm.allNetworks.none{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true}

    private fun splitPolicy(mode:String):Map<String,String> {
        val result=device.executeShellCommand("am instrument -w -r -e mode $mode com.vento.fixture.admin/.AdminInstrumentation")
        check(result.contains("INSTRUMENTATION_CODE: -1")) { result }
        return result.lineSequence().filter{it.startsWith("INSTRUMENTATION_RESULT: ")}
            .map{it.removePrefix("INSTRUMENTATION_RESULT: ").split("=",limit=2)}
            .filter{it.size==2}.associate{it[0] to it[1]}
    }
    private fun isSplitPolicy(mode:String):Boolean {
        val fields=splitPolicy(mode)
        return fields["owner"]=="true" && fields["vpn"]==app.packageName && fields["lockdown"]=="false"
    }
    @Test fun splitIncludeSelf() = actualTwoAppRouting(AppRoutingMode.INCLUDE, true)
    @Test fun splitExcludeSelf() = actualTwoAppRouting(AppRoutingMode.EXCLUDE, true)
    @Test fun splitIncludePeer() = actualTwoAppRouting(AppRoutingMode.INCLUDE, false)
    @Test fun splitExcludePeer() = actualTwoAppRouting(AppRoutingMode.EXCLUDE, false)
    private fun actualTwoAppRouting(mode:AppRoutingMode,selectSelf:Boolean) {
        assertTrue(Build.HARDWARE.contains("ranchu")||Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable",InstrumentationRegistry.getArguments().getString("fixture"))
        assertTrue(noVpn())
        val activity=instrumentation.startActivitySync(Intent(app,NativeProviderFixtureConsentActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        instrumentation.waitForIdleSync()
        val intent=Intent(app,NativeProviderFixtureService::class.java).setAction("vento.fixture.SPLIT_ROUTING")
        try {
            run {
                val case=mode.name+if(selectSelf) "_SELF" else "_PEER"
                val selectedPackage=if(selectSelf) app.packageName else "com.vento.fixture.admin"
                Log.i("ProviderRuntimeFixture","NATIVE_SPLIT_TUN_START case=$case")
                assertTrue(isSplitPolicy("SPLIT"));assertNull(android.net.VpnService.prepare(app))
                NativeProviderFixtureService.ready=java.util.concurrent.CountDownLatch(1)
                NativeProviderFixtureService.parked=java.util.concurrent.CountDownLatch(1)
                NativeProviderFixtureService.error=null;NativeProviderFixtureService.stopError=null
                try {
                    NativeProviderFixtureService.splitRequest=NativeProviderFixtureService.SplitRequest(
                        AppRoutingSettings(mode=mode,packages=setOf(selectedPackage))){isSplitPolicy("READ")}
                    app.startForegroundService(intent)
                    assertTrue("split startup timeout",NativeProviderFixtureService.ready.await(25,TimeUnit.SECONDS))
                    NativeProviderFixtureService.error?.let{throw AssertionError("split startup failed",it)}
                    val service=checkNotNull(NativeProviderFixtureService.instance)
                    assertFalse(service.isLockdownEnabled)
                    val own=java.util.UUID.randomUUID().toString().replace("-","")
                    val peer=java.util.UUID.randomUUID().toString().replace("-","")
                    val ownProxy=(mode==AppRoutingMode.INCLUDE)==selectSelf
                    val ownExpected=if(ownProxy) "PROXY::" else "DIRECT:"
                    val otherExpected=if(ownProxy) "DIRECT" else "PROXY:"
                    assertTrue(isSplitPolicy("READ"))
                    Log.i("ProviderRuntimeFixture","NATIVE_SPLIT_OWN_BEGIN case=$case")
                    java.net.Socket().use { socket ->
                        socket.connect(java.net.InetSocketAddress("10.0.2.2",38097),4000)
                        socket.soTimeout=4000
                        socket.getOutputStream().write(("VENTO-SPLIT:"+own).toByteArray(Charsets.US_ASCII))
                        val data=ByteArray(39);java.io.DataInputStream(socket.getInputStream()).readFully(data)
                        assertEquals(ownExpected+own,String(data,Charsets.US_ASCII))
                    }
                    Log.i("ProviderRuntimeFixture","NATIVE_SPLIT_OWN_PASS case=$case")
                    val fields=splitPolicy("PROBE -e nonce $peer")
                    assertEquals(otherExpected,fields["split"])
                    assertEquals("true",fields["owner"])
                    val otherUid=checkNotNull(fields["uid"]).toInt()
                    assertTrue(otherUid>0 && otherUid!=android.os.Process.myUid())
                    Log.i("ProviderRuntimeFixture","NATIVE_SPLIT_TUN_PASS case=$case own_nonce=$own own_route=${if(ownProxy) "PROXY" else "DIRECT"} peer_nonce=$peer peer_route=${if(ownProxy) "DIRECT" else "PROXY"} distinct_uid=true")
                } finally {
                    NativeProviderFixtureService.instance?.requestStop()
                    if(NativeProviderFixtureService.instance!=null)assertTrue(NativeProviderFixtureService.parked.await(20,TimeUnit.SECONDS))
                    assertNull(NativeProviderFixtureService.error);assertNull(NativeProviderFixtureService.stopError)
                    try{assertTrue(policy("OFF"))}finally{app.stopService(intent)}
                    await("split service not destroyed"){NativeProviderFixtureService.instance==null && noVpn()}
                    NativeProviderFixtureService.splitRequest=null
                }
            }
        } finally { activity.finish();app.stopService(intent);try{policy("OFF")}catch(_:Throwable){} }
    }

    @Test fun exactSourceStartFlowAndRetire() {
        assertTrue(Build.HARDWARE.contains("ranchu")||Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable",InstrumentationRegistry.getArguments().getString("fixture"))
        assertTrue(noVpn())
        val prefs=app.getSharedPreferences("vento_subscriptions",Context.MODE_PRIVATE)
        assertTrue(prefs.getStringSet("urls",emptySet()).orEmpty().isEmpty())
        val url="https://fixture.invalid/provider"
        val key=SubscriptionKey.stable(url)
        val json="""
            {"outbounds":[
              {"type":"urltest","tag":"auto","outbounds":["a","b"],"mode":"failover","url":"https://10.0.2.2:38090/health","interval":"2s"},
              {"type":"socks","tag":"a","server":"10.0.2.2","server_port":38081},
              {"type":"socks","tag":"b","server":"10.0.2.2","server_port":38082}
            ]}
        """.trimIndent()
        val parsed=VpnSubscriptionParser.parseDetailed(json)
        val displayed=parsed.groups.single()
        val store=VpnProfileStore(app)
        synchronized(SubscriptionMutationLock.lock) {
            assertEquals(2,store.saveAllAndGetProfiles(parsed.entries).size)
            val ids=parsed.entries.map{it.second.identity}.toSet()
            assertTrue(prefs.edit().putStringSet("urls",setOf(url))
                .putBoolean("subscription_key_migrated_$key",true)
                .putInt("presentation_schema_$key",SUBSCRIPTION_PRESENTATION_SCHEMA)
                .putStringSet("profiles_$key",ids)
                .putString("groups_$key",SingBoxConfigImporter.encodeGroups(parsed.groups))
                .putString("runtime_policy_$key","")
                .putLong("updated_$key",100L).putLong("refresh_generation_$key",1L).commit())
        }
        val capture=NativeProviderSourceSnapshotStore(app)
        fun stage()=capture.capture(url,displayed,AppRoutingSettings(),TunnelOptions())
        fun publicationStage()=capture.captureCached(url,displayed,AppRoutingSettings(),TunnelOptions())
        assertNull(publicationStage())
        val original=checkNotNull(stage())
        assertSame(original,publicationStage())
        assertEquals(displayed.memberTags,original.plan.membersByTag.values.toList())
        // Exact same stored inputs must use the SAME sealed staged plan,
        // not rebuild native outbounds every 100ms during flow verification.
        val started=SystemClock.elapsedRealtimeNanos()
        repeat(100) { assertSame(original,stage()) }
        val elapsedMs=(SystemClock.elapsedRealtimeNanos()-started)/1_000_000
        Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_CACHE exact_hits=100 elapsed_ms=$elapsedMs")
        // A raw profile store write must invalidate the cache even when
        // the additional node is unrelated and the selected plan is equal.
        val extra=VpnSubscriptionParser.parseDetailed(
            (1..500).joinToString("\n") { "socks://192.0.2.3:${10000+it}#fixture-$it" })
        assertEquals(500,extra.entries.size)
        synchronized(SubscriptionMutationLock.lock) {
            assertEquals(502,store.saveAllAndGetProfiles(extra.entries).size)
        }
        assertNull(publicationStage())
        val afterRawWrite=checkNotNull(stage())
        assertSame(afterRawWrite,publicationStage())
        assertNotSame(original,afterRawWrite)
        assertTrue(original.matches(afterRawWrite))
        val largeStarted=SystemClock.elapsedRealtimeNanos()
        repeat(100) { assertSame(afterRawWrite,stage()) }
        val largeElapsedMs=(SystemClock.elapsedRealtimeNanos()-largeStarted)/1_000_000
        Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_CACHE_LARGE stored_profiles=502 exact_hits=100 elapsed_ms=$largeElapsedMs")
        val changedOptions=checkNotNull(capture.capture(url,displayed,AppRoutingSettings(),TunnelOptions(mtu=1400)))
        assertFalse(afterRawWrite.matches(changedOptions))
        assertNull(capture.capture(url,displayed,AppRoutingSettings(mode=AppRoutingMode.EXCLUDE,
            packages=setOf("example.fixture")),TunnelOptions()))
        assertNull(publicationStage())
        val snapshot=checkNotNull(stage())
        assertTrue(original.matches(snapshot))
        assertSame(snapshot,stage())
        // Change source raw policy even without incrementing its revision.
        synchronized(SubscriptionMutationLock.lock) {
            assertTrue(prefs.edit().putString("runtime_policy_$key","""{"route":{}}""").commit())
        }
        assertNull(publicationStage())
        assertNull(stage())
        synchronized(SubscriptionMutationLock.lock) {
            assertTrue(prefs.edit().putString("runtime_policy_$key","").commit())
        }
        assertNull(publicationStage())
        val restored=checkNotNull(stage())
        assertNotSame(snapshot,restored)
        assertTrue(snapshot.matches(restored))
        assertSame(restored,stage())
        Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_CACHE_INVALIDATION raw_profiles=true options=true routing=true raw_source=true")
        assertSame(restored,publicationStage())
        Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_PUBLICATION_CACHE cold_miss=true raw_profiles_miss=true raw_policy_miss=true restored_hit=true")
        // The second catalog has the same provider group and member tags,
        // but distinct source identity and endpoints. No sibling traffic is
        // ever authorized. Seed it before opening the active native TUN.
        val siblingUrl="https://fixture.invalid/sibling"
        val siblingKey=SubscriptionKey.stable(siblingUrl)
        fun siblingCatalog(revision:Long, firstPort:Int) {
            val sibling=VpnSubscriptionParser.parseDetailed(json.replace("38081",firstPort.toString())
                .replace("38082","38182"))
            assertEquals(displayed.tag,sibling.groups.single().tag)
            val ids=sibling.entries.map{it.second.identity}.toSet()
            assertEquals(2,ids.size)
            assertTrue(ids.intersect(displayed.memberTags.toSet()).isEmpty())
            synchronized(SubscriptionMutationLock.lock) {
                val stored=store.saveAllAndGetProfiles(sibling.entries).map{it.identity}.toSet()
                assertTrue(stored.containsAll(ids))
                assertTrue(prefs.edit().putStringSet("urls",setOf(url,siblingUrl))
                    .putBoolean("subscription_key_migrated_$siblingKey",true)
                    .putInt("presentation_schema_$siblingKey",SUBSCRIPTION_PRESENTATION_SCHEMA)
                    .putStringSet("profiles_$siblingKey",ids)
                    .putString("groups_$siblingKey",SingBoxConfigImporter.encodeGroups(sibling.groups))
                    .putString("runtime_policy_$siblingKey","")
                    .putLong("updated_$siblingKey",100L+revision)
                    .putLong("refresh_generation_$siblingKey",revision).commit())
            }
        }
        siblingCatalog(1L,38181)
        assertTrue(snapshot.matches(stage()))
        assertNotNull(publicationStage())
        val intent=Intent(app,NativeProviderFixtureService::class.java).setAction("vento.fixture.NATIVE_PROVIDER")
        val cert=CertificateFactory.getInstance("X.509").generateCertificate(
            Base64.decode(checkNotNull(InstrumentationRegistry.getArguments().getString("fixtureCert")),Base64.DEFAULT).inputStream())
        val system=KeyStore.getInstance("AndroidCAStore").apply{load(null)}
        val anchors=java.util.Collections.list(system.aliases()).filter{ alias ->
            system.getCertificate(alias)?.encoded?.contentEquals(cert.encoded)==true
        }
        assertEquals(1,anchors.size)
        assertTrue(anchors.single().startsWith("system:"))
        Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_CA_PRESENT")
        val ks=KeyStore.getInstance(KeyStore.getDefaultType()).apply{load(null,null);setCertificateEntry("fixture",cert)}
        val tls=SSLContext.getInstance("TLS").apply{init(null,TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply{init(ks)}.trustManagers,null)}
        val activity=instrumentation.startActivitySync(Intent(app,NativeProviderFixtureConsentActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        instrumentation.waitForIdleSync()
        try {
            // Retire the exact source at two real startup boundaries before
            // any application traffic or publication. This is a disposable
            // device-owner fixture; no production VpnService authority.
            fun cancelAt(boundary:String, revision:Long) {
                val current=checkNotNull(stage())
                val cancelledGuard=NativeProviderStartupGuard(current,1,{1},{false},::stage,::publicationStage)
                val reached=java.util.concurrent.CountDownLatch(1)
                val release=java.util.concurrent.CountDownLatch(1)
                NativeProviderFixtureService.ready=java.util.concurrent.CountDownLatch(1)
                NativeProviderFixtureService.parked=java.util.concurrent.CountDownLatch(1)
                NativeProviderFixtureService.error=null
                NativeProviderFixtureService.stopError=null
                NativeProviderFixtureService.sourcePublished=false
                NativeProviderFixtureService.sourceRetired=false
                assertTrue(policy("ON"))
                assertTrue(noVpn())
                try {
                    NativeProviderFixtureService.request=NativeProviderFixtureService.Request(
                        cancelledGuard,"cancel_"+boundary+"_", { phase ->
                            if(phase==boundary) {
                                reached.countDown()
                                check(release.await(10,TimeUnit.SECONDS)) { "Cancellation fixture rendezvous expired" }
                            }
                        }) { policy("READ") }
                    app.startForegroundService(intent)
                    val deadline=SystemClock.elapsedRealtime()+25000L
                    while(reached.count>0 && SystemClock.elapsedRealtime()<deadline){
                        NativeProviderFixtureService.error?.let{throw AssertionError("Fixture failed before $boundary",it)}
                        reached.await(100,TimeUnit.MILLISECONDS)
                    }
                    assertEquals("startup boundary not reached: $boundary",0L,reached.count)
                    val service=checkNotNull(NativeProviderFixtureService.instance)
                    assertTrue(service.isAlwaysOn && service.isLockdownEnabled)
                    assertFalse(noVpn())
                    assertEquals(boundary=="replacement",service.network()!=null)
                    assertFalse(NativeProviderFixtureService.sourcePublished)
                    assertTrue(cancelledGuard.isCurrent())
                    val t=SystemClock.elapsedRealtime()
                    synchronized(SubscriptionMutationLock.lock) {
                        assertTrue(prefs.edit().putLong("updated_$key",100L+revision)
                            .putLong("refresh_generation_$key",1L+revision).commit())
                    }
                    assertFalse(cancelledGuard.isCurrent())
                    release.countDown()
                    assertTrue("cancelled startup did not retire",NativeProviderFixtureService.parked.await(20,TimeUnit.SECONDS))
                    val failure=NativeProviderFixtureService.error
                    assertTrue("unexpected startup result: $failure",
                        failure is IllegalStateException && failure.message=="Parked handover authorization retired")
                    assertNull(NativeProviderFixtureService.stopError)
                    assertFalse(NativeProviderFixtureService.sourcePublished)
                    assertNull(service.network())
                    await("cancelled VPN not removed"){noVpn()}
                    assertTrue(policy("READ"))
                    assertFalse(cancelledGuard.publishSourceBoundOnce { fail("retired startup publication") })
                    Log.i("ProviderRuntimeFixture","PROVIDER_START_CANCEL_PASS boundary=$boundary revision=$revision no_publication=true no_route=true lockdown_readback=true elapsed_ms=" +
                        (SystemClock.elapsedRealtime()-t))
                } finally {
                    release.countDown()
                    NativeProviderFixtureService.instance?.requestStop()
                    if(NativeProviderFixtureService.instance!=null)
                        assertTrue(NativeProviderFixtureService.parked.await(20,TimeUnit.SECONDS))
                    try {assertTrue(policy("OFF"))} finally {app.stopService(intent)}
                    await("cancelled service not destroyed"){NativeProviderFixtureService.instance==null && noVpn()}
                    NativeProviderFixtureService.request=null
                }
            }
            cancelAt("parked",1L)
            cancelAt("replacement",2L)
            NativeProviderFixtureService.ready=java.util.concurrent.CountDownLatch(1)
            NativeProviderFixtureService.parked=java.util.concurrent.CountDownLatch(1)
            NativeProviderFixtureService.error=null
            NativeProviderFixtureService.stopError=null
            NativeProviderFixtureService.sourcePublished=false
            NativeProviderFixtureService.sourceRetired=false
            val guard=NativeProviderStartupGuard(checkNotNull(stage()),1,{1},{false},::stage,::publicationStage)
            assertTrue(policy("ON"))
            assertTrue(noVpn())
            assertNull(android.net.VpnService.prepare(app))
            NativeProviderFixtureService.request=NativeProviderFixtureService.Request(guard){policy("READ")}
            app.startForegroundService(intent)
            assertTrue("fixture start timeout",NativeProviderFixtureService.ready.await(25,TimeUnit.SECONDS))
            NativeProviderFixtureService.error?.let{throw AssertionError("native provider start failed",it)}
            val service=checkNotNull(NativeProviderFixtureService.instance)
            assertTrue(NativeProviderFixtureService.sourcePublished)
            assertTrue(service.isAlwaysOn && service.isLockdownEnabled && service.noGroupAuthority())
            assertNotNull("Public prestart flags must be sampled before native start",NativeProviderFixtureService.prestartPublicPolicy)
            service.observePublicPolicy("active")
            val network=checkNotNull(service.network())
            assertTrue(guard.isCurrent())
            Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_ACTIVE source_exact=true no_single_authority=true")
            val target=InetAddress.getByName("10.0.2.2")
            await("VPN route publication") {
                val caps=cm.getNetworkCapabilities(network)
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) && service.network()==network
            }
            // The real core has time for its source-declared HTTPS health test.
            SystemClock.sleep(2500)
            fun verifyPayload(expectedLeaf:String) {
                val nonce=UUID.randomUUID().toString().replace("-","")
                // No fallback, even if Android cannot publish a valid VPN route.
                val probe=service.probe(network,target,38091)
                probe.use {
                    val raw=it.socket
                    raw.soTimeout=5000
                    it.requireCurrent()
                    // The raw TCP socket is connected, but not a single TLS or
                    // application byte has been written. Freeze the diagnostic
                    // stream before creating the TLS wrapper. This observation
                    // cannot authorize payload: the isolated peer, exact route,
                    // source guard and lockdown are separately checked.
                    SystemClock.sleep(1200)
                    it.requireCurrent()
                    assertTrue(guard.isCurrent() && service.network()==network && service.isLockdownEnabled)
                    val expectedTag=if(expectedLeaf=="A")"vento-member-0" else "vento-member-1"
                    val live=service.freezeLive(it.tuple,expectedTag)
                    assertEquals(6,live.size)
                    assertTrue(live[0]>=live[1] && live[1]>=0)
                    val leaf=(tls.socketFactory.createSocket(raw,"10.0.2.2",38091,true) as SSLSocket).use{s->
                        s.sslParameters=s.sslParameters.apply{endpointIdentificationAlgorithm="HTTPS"}
                        it.requireCurrent();s.startHandshake();it.requireCurrent()
                        s.outputStream.write("GET /traffic/$nonce HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n".toByteArray())
                        val response=s.inputStream.bufferedReader().use{r->r.readText()}
                        assertTrue(response.startsWith("HTTP/1.1 200"))
                        val parts=response.substringAfter("\r\n\r\n").trim().split(":")
                        assertEquals(2,parts.size);assertEquals(nonce,parts[1]);assertEquals(expectedLeaf,parts[0])
                        parts[0]
                    }
                    val match=checkNotNull(service.terminal(it.tuple)){"No terminal native leaf witness"}
                    val expected=if(leaf=="A")"vento-member-0" else "vento-member-1"
                    assertEquals(expected,match.memberTag)
                    assertEquals(snapshot.plan.membersByTag.getValue(expected),match.profileIdentity)
                    // Absence of a live resolved leaf is a valid negative result,
                    // never success or permission. A live contradictory leaf is
                    // a real failure; compare it to the independent terminal peer.
                    assertEquals("Contradictory zero-byte live member",0,live[4])
                    assertEquals("Contradictory live member",0,live[5])
                    Log.i("ProviderRuntimeFixture","PROVIDER_PREPAYLOAD_OBSERVATION peer=$leaf events=${live[0]} zero_byte_events=${live[1]} exact_zero=${live[2]>0} exact_nonzero=${live[3]>0} terminal_matches=true fixture_only=true")
                    Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_PAYLOAD nonce=$nonce peer=$leaf exact_terminal=true")
                }
            }
            fun verifyUdpPayload(expectedLeaf:String) : NativeGroupTerminalWitness.Tuple {
                val nonce=UUID.randomUUID().toString().replace("-","")
                val (leaf,tuple)=service.udpFixture(network,nonce)
                assertEquals(expectedLeaf,leaf)
                assertEquals(NativeGroupTerminalWitness.Network.UDP,tuple.network)
                val match=checkNotNull(service.terminal(tuple)){"No terminal native UDP leaf witness"}
                val expected=if(leaf=="A")"vento-member-0" else "vento-member-1"
                assertEquals(expected,match.memberTag)
                assertEquals(snapshot.plan.membersByTag.getValue(expected),match.profileIdentity)
                // A consumed tuple cannot authorize a second/late closure.
                assertNull(service.terminal(tuple))
                Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_UDP nonce=$nonce peer=$leaf exact_terminal=true closed=true")
                return tuple
            }
            val udpFirst=verifyUdpPayload("A")
            // The first successful fixture payload disables A and enables B
            // on the independent host. No application re-start or retry of
            // that payload. Wait for the source-declared health interval;
            // the host verifier requires a fresh B health hit before payload.
            verifyPayload("A")
            SystemClock.sleep(12000)
            assertTrue(service.network()==network && guard.isCurrent())
            verifyPayload("B")
            val udpSecond=verifyUdpPayload("B")
            assertNotEquals(udpFirst,udpSecond)
            // Retire the source with a real, independently observed live UDP
            // association. The socket receives one synthetic echo and then
            // blocks awaiting a second datagram that no peer ever sends.
            val heldNonce=UUID.randomUUID().toString().replace("-","")
            val udpReady=java.util.concurrent.CountDownLatch(1)
            val udpDone=java.util.concurrent.CountDownLatch(1)
            val heldTuple=java.util.concurrent.atomic.AtomicReference<NativeGroupTerminalWitness.Tuple>()
            val heldResult=java.util.concurrent.atomic.AtomicReference<Pair<String,NativeGroupTerminalWitness.Tuple>>()
            val heldError=java.util.concurrent.atomic.AtomicReference<Throwable>()
            val heldWorker=Thread({
                try { heldResult.set(service.heldUdpFixture(network,heldNonce){tuple->
                    heldTuple.set(tuple);udpReady.countDown()
                }) } catch(error:Throwable) { heldError.set(error) }
                finally { udpDone.countDown() }
            },"NativeProvider-held-UDP")
            // Hold an authenticated TCP/TLS response concurrently with UDP.
            // The peer sends only a nonce-bearing prefix and never closes
            // normally. Observe local owner closure before use{} cleanup.
            val tcpNonce=UUID.randomUUID().toString().replace("-","")
            val tcpReady=java.util.concurrent.CountDownLatch(1)
            val tcpDone=java.util.concurrent.CountDownLatch(1)
            val tcpTuple=java.util.concurrent.atomic.AtomicReference<NativeGroupTerminalWitness.Tuple>()
            val tcpError=java.util.concurrent.atomic.AtomicReference<Throwable>()
            val tcpWorker=Thread({
                try {
                    service.probe(network,target,38091).use { probe ->
                        val raw=probe.socket
                        tcpTuple.set(probe.tuple)
                        raw.soTimeout=5000
                        probe.requireCurrent()
                        (tls.socketFactory.createSocket(raw,"10.0.2.2",38091,true) as SSLSocket).use { s ->
                            s.sslParameters=s.sslParameters.apply{endpointIdentificationAlgorithm="HTTPS"}
                            probe.requireCurrent();s.startHandshake();probe.requireCurrent()
                            s.outputStream.write("GET /held-tcp/$tcpNonce HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n".toByteArray())
                            s.outputStream.flush()
                            val input=s.inputStream
                            val expected=("HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: close\r\n\r\nB:"+tcpNonce).toByteArray()
                            val actual=ByteArray(expected.size)
                            var read=0
                            while(read<actual.size){
                                val count=input.read(actual,read,actual.size-read)
                                check(count>0) { "Held TCP prefix truncated" }
                                read+=count
                            }
                            check(actual.contentEquals(expected)) { "Wrong held TCP peer or prefix" }
                            probe.requireCurrent()
                            check(!raw.isClosed)
                            tcpReady.countDown()
                            s.soTimeout=5000
                            val release=try {
                                check(input.read()==-1) { "Unexpected post-prefix TCP payload" }
                                "eof"
                            } catch(error:java.io.IOException) { "io_closed" }
                            // Neither a peer EOF nor a timeout alone proves
                            // local retirement. Check the original raw socket
                            // before this TLS wrapper or probe closes it.
                            check(raw.isClosed && !guard.isCurrent()) { "TCP owner was not retired" }
                            check(runCatching { probe.requireCurrent() }.isFailure)
                            Log.i("ProviderRuntimeFixture","TCP_HELD_READ_RELEASE mode=$release")
                        }
                    }
                } catch(error:Throwable) { tcpError.set(error) }
                finally { tcpDone.countDown() }
            },"NativeProvider-held-TCP")
            heldWorker.start()
            tcpWorker.start()
            assertTrue("live UDP association not established",udpReady.await(8,TimeUnit.SECONDS))
            assertTrue("live TCP response prefix not established",tcpReady.await(8,TimeUnit.SECONDS))
            assertFalse("held UDP finished before source retirement",udpDone.await(250,TimeUnit.MILLISECONDS))
            assertFalse("held TCP finished before source retirement",tcpDone.count==0L)
            assertTrue(guard.isCurrent() && service.network()==network)
            // Hold a third, payload-free TCP socket through sibling refresh
            // and then retirement. No TLS wrapper nor write is ever created.
            // The independent SOCKS peer will require zero bytes in both
            // directions and client-side closure, not just a local flag.
            val zeroProbe=service.probe(network,target,38091)
            zeroProbe.requireCurrent()
            SystemClock.sleep(1200)
            zeroProbe.requireCurrent()
            assertTrue(guard.isCurrent() && service.network()==network && service.isLockdownEnabled)
            val zero=service.freezeLive(zeroProbe.tuple,"vento-member-1")
            assertEquals(6,zero.size)
            assertTrue(zero[0]>=zero[1] && zero[1]>0)
            assertEquals("Exact zero-byte B witness missing",1,zero[2])
            assertEquals(0,zero[3]);assertEquals(0,zero[4]);assertEquals(0,zero[5])
            Log.i("ProviderRuntimeFixture","PROVIDER_ZERO_TCP_READY peer=B exact_zero=true events=${zero[0]} no_tls=true")
            // Mutate the other source (including its stored profile IDs) while
            // both exact active sessions are blocked in real network reads.
            // Global raw profile cache changes are not active-source retirement.
            // The initial cache snapshot predates both intentional startup
            // revision cancellations. Compare with the LIVE attempt instead.
            val activeBeforeSibling=checkNotNull(stage())
            val activeGenerationBefore=prefs.getLong("refresh_generation_$key",-1)
            assertEquals(3L,activeGenerationBefore)
            val siblingBefore=prefs.getStringSet("profiles_$siblingKey",emptySet()).orEmpty().toSet()
            siblingCatalog(2L,38183)
            val siblingAfter=prefs.getStringSet("profiles_$siblingKey",emptySet()).orEmpty().toSet()
            assertEquals(2,siblingBefore.size)
            assertEquals(2,siblingAfter.size)
            assertNotEquals(siblingBefore,siblingAfter)
            assertEquals("sibling refresh changed active revision",activeGenerationBefore,
                prefs.getLong("refresh_generation_$key",-1))
            assertTrue("sibling refresh invalidated the active guard",guard.isCurrent())
            assertTrue("sibling refresh changed active fingerprint",activeBeforeSibling.matches(stage()))
            assertFalse("sibling refresh cancelled active UDP",udpDone.await(350,TimeUnit.MILLISECONDS))
            assertFalse("sibling refresh cancelled active TCP",tcpDone.count==0L)
            assertTrue(service.network()==network && NativeProviderFixtureService.sourcePublished)
            assertFalse(NativeProviderFixtureService.sourceRetired)
            assertFalse(zeroProbe.socket.isClosed)
            zeroProbe.requireCurrent()
            Log.i("ProviderRuntimeFixture","PROVIDER_ZERO_TCP_SIBLING_RETAINED exact_source=true local_open=true no_tls=true")
            Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_SIBLING_RETAINED changed_ids=true exact_source=true tcp_held=true udp_held=true same_network=true")
            val heldStart=SystemClock.elapsedRealtime()
            synchronized(SubscriptionMutationLock.lock) {
                assertTrue(prefs.edit().putLong("updated_$key",103L).putLong("refresh_generation_$key",4L).commit())
            }
            assertFalse(guard.isCurrent())
            assertTrue("held UDP not cancelled by source retirement",udpDone.await(5,TimeUnit.SECONDS))
            assertTrue("held TCP not cancelled by source retirement",tcpDone.await(5,TimeUnit.SECONDS))
            assertTrue("zero-byte TCP still admitted",runCatching { zeroProbe.requireCurrent() }.isFailure)
            await("zero-byte TCP socket not retired") { zeroProbe.socket.isClosed }
            val heldElapsed=SystemClock.elapsedRealtime()-heldStart
            assertTrue("zero-byte TCP retirement exceeded bound",heldElapsed<=5000L)
            Log.i("ProviderRuntimeFixture","PROVIDER_ZERO_TCP_RETIRED peer=B local_closed=true stale_rejected=true no_tls=true elapsed_ms=$heldElapsed")
            zeroProbe.close()
            heldWorker.join(1000)
            tcpWorker.join(1000)
            heldError.get()?.let{throw AssertionError("held UDP retirement failed",it)}
            tcpError.get()?.let{throw AssertionError("held TCP retirement failed",it)}
            assertNotNull(tcpTuple.get())
            assertTrue("held TCP and UDP retirement exceeded bound",heldElapsed<=5000L)
            assertEquals("B",heldResult.get()?.first)
            assertEquals(heldTuple.get(),heldResult.get()?.second)
            assertNotEquals(udpSecond,heldTuple.get())
            Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_UDP_HELD_RETIRED nonce=$heldNonce peer=B local_closed=true elapsed_ms=$heldElapsed")
            Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_TCP_HELD_RETIRED nonce=$tcpNonce peer=B local_closed=true stale_rejected=true elapsed_ms=$heldElapsed")
            assertTrue("source refresh did not retire TUN",NativeProviderFixtureService.parked.await(20,TimeUnit.SECONDS))
            NativeProviderFixtureService.stopError?.let{throw AssertionError("retire failed",it)}
            assertTrue(NativeProviderFixtureService.sourceRetired)
            await("VPN not removed"){noVpn()}
            assertTrue(policy("READ"))
            assertNull(service.network())
            assertTrue(runCatching { service.udpFixture(network,UUID.randomUUID().toString().replace("-","")) }.isFailure)
            assertTrue(runCatching { service.terminal(udpSecond) }.getOrNull()==null)
            assertTrue(runCatching { service.terminal(checkNotNull(heldTuple.get())) }.getOrNull()==null)
            assertTrue(runCatching { service.terminal(checkNotNull(tcpTuple.get())) }.getOrNull()==null)
            val staleTcp=runCatching { service.probe(network,target,38091) }.getOrNull()
            staleTcp?.close()
            assertNull("stale TCP probe opened",staleTcp)
            Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_UDP_RETIRED stale_blocked=true")
            // The same attached service remains alive after the exact TUN
            // has been removed. The independent policy is still ON.
            // Observe rather than assume that Android's public booleans
            // diagnose the pre-establish / detached interval.
            service.observePublicPolicy("after_park")
            assertFalse(guard.publishSourceBoundOnce { fail("stale publication") })
            Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_RETIRED refresh=true lockdown=true no_fallback=true")
        } finally {
            NativeProviderFixtureService.instance?.requestStop()
            if(NativeProviderFixtureService.instance!=null)
                assertTrue("fixture cleanup timeout",NativeProviderFixtureService.parked.await(20,TimeUnit.SECONDS))
            try { assertTrue(policy("OFF")) } finally {app.stopService(intent); instrumentation.runOnMainSync { activity.finish() }}
        }
        Log.i("ProviderRuntimeFixture","PROVIDER_RUNTIME_PASS")
    }
}
