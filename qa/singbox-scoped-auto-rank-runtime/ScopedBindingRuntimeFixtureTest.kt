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
import io.nekohasekai.libbox.Libbox
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.util.UUID
import java.util.concurrent.CountDownLatch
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
    // Stable disposable emulator physical network before TUN. Not LTE proof.
    private fun physicalPreflight() {
        val mode=checkNotNull(InstrumentationRegistry.getArguments().getString("networkCondition"))
        assertTrue(mode=="wifi_on"||mode=="wifi_off")
        val deadline=SystemClock.elapsedRealtime()+25000L
        var last:String?=null
        var since=0L
        while(SystemClock.elapsedRealtime()<deadline){
            val net=cm.activeNetwork
            val caps=net?.let{cm.getNetworkCapabilities(it)}
            val link=net?.let{cm.getLinkProperties(it)?.interfaceName}
            val wifi=caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)==true
            val current=if(caps!=null && link!=null&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&wifi==(mode=="wifi_on")) "$net:$link:wifi=$wifi" else null
            val now=SystemClock.elapsedRealtime()
            if(current!=last||current==null){last=current;since=now}
            if(current!=null&&now-since>=4000L){
                Log.i("ScopedBindingFixture","SCOPED_PHYSICAL_STABLE mode=$mode value=$current stable_ms=${now-since}")
                return
            }
            SystemClock.sleep(100)
        }
        fail("no stable requested emulator physical transport")
    }
    private fun noVpn()=cm.allNetworks.none{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true}
    private fun config()=Libbox.getVentoQAMobileAutoConfig()
    private fun plan(config:String):String {
        val digest=MessageDigest.getInstance("SHA-256").digest(config.toByteArray(Charsets.UTF_8)).joinToString(""){ "%02x".format(it.toInt() and 255) }
        check(digest == "9bd99f5a42c81fafec57bfd06656690206686a7dae14d79aa140630d4ae0e738")
        return """{"version":1,"sha256":"$digest","paths":[[{"tag":"auto","type":"urltest","allowDirect":false},{"tag":"peer-a","type":"vless","allowDirect":false}],[{"tag":"auto","type":"urltest","allowDirect":false},{"tag":"peer-b","type":"vless","allowDirect":false}]]}"""
    }
    private fun request(network:Network,tls:SSLContext,port:Int,nonce:String):String {
        network.socketFactory.createSocket().use { raw ->
            raw.connect(InetSocketAddress("10.0.2.2",port),2500)
            raw.soTimeout=2500
            (tls.socketFactory.createSocket(raw,"10.0.2.2",port,true) as SSLSocket).use { sock ->
                sock.sslParameters=sock.sslParameters.apply{endpointIdentificationAlgorithm="HTTPS"}
                sock.startHandshake()
                sock.outputStream.write("GET /scope/$nonce HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                sock.outputStream.flush()
                return sock.inputStream.bufferedReader(Charsets.US_ASCII).readText()
            }
        }
    }

    // The pinned declaration order is B then A, tolerance=1 ms.
    // The separated-delay cases retain the original strict A assertion.
    // The distinct Wi-Fi 250-ms case tests measured-rank/tie semantics,
    // since an independent direct socket control exposed emulator quantization.
    private fun awaitStatus(service:ScopedBindingFixtureService,rankMode:String,stage:String,retired:String?=null):String {
        val deadline=SystemClock.elapsedRealtime()+9500
        fun expected(state:String):String? {
            val f=state.split(":")
            if(f.size!=7)return null
            val a=f[4].toIntOrNull()?:return null;val b=f[5].toIntOrNull()?:return null
            if(f[6]!="-1"||f[3]!="false")return null
            if(stage=="start") {
                if(a<0||b<0||f[1]!="true"||f[2]!="true")return null
                if(rankMode=="strict")return if(a+1<b)"A" else null
                return if(a+1<b)"A" else "B"
            }
            return when(retired){
                "A"->if(a==-1&&b>=0&&f[1]=="false"&&f[2]=="true")"B" else null
                "B"->if(b==-1&&a>=0&&f[2]=="false"&&f[1]=="true")"A" else null
                else->null
            }
        }
        fun matches(state:String)=expected(state)?.let{"peer-"+it.lowercase()==state.substringBefore(":")}==true
        var state=service.autoStatus()
        while(!matches(state)&&SystemClock.elapsedRealtime()<deadline){
            SystemClock.sleep(50);state=service.autoStatus()
        }
        Log.i("ScopedBindingFixture","SCOPED_AUTO_METRICS stage=$stage value=$state")
        service.qaTrace(stage)
        assertTrue("native selection disagrees with $rankMode measured rank or retirement: $state",matches(state))
        return checkNotNull(expected(state))
    }

    @Test fun realNativeScopeTUN() {
        assertTrue(Build.HARDWARE.contains("ranchu")||Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable",InstrumentationRegistry.getArguments().getString("fixture"))
        assertTrue(noVpn())
        physicalPreflight()
        val rankMode=checkNotNull(InstrumentationRegistry.getArguments().getString("rankMode"))
        assertTrue(rankMode=="strict"||rankMode=="measured")
        val cert=CertificateFactory.getInstance("X.509").generateCertificate(
            Base64.decode(checkNotNull(InstrumentationRegistry.getArguments().getString("fixtureCert")),Base64.DEFAULT).inputStream())
        val ks=KeyStore.getInstance(KeyStore.getDefaultType()).apply{load(null,null);setCertificateEntry("fixture",cert)}
        val tls=SSLContext.getInstance("TLS").apply{init(null,TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply{init(ks)}.trustManagers,null)}
        val activity=instrumentation.startActivitySync(Intent(app,ScopedBindingConsentActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        instrumentation.waitForIdleSync()
        val intent=Intent(app,ScopedBindingFixtureService::class.java).setAction("vento.fixture.SCOPED_NATIVE")
        val config=config()
        try {
            assertTrue(policy("ON"));assertNull(VpnService.prepare(app))
            ScopedBindingFixtureService.ready=CountDownLatch(1)
            ScopedBindingFixtureService.done=CountDownLatch(1)
            ScopedBindingFixtureService.request=ScopedBindingFixtureService.Request(config,plan(config)){policy("READ")}
            app.startForegroundService(intent)
            assertTrue("native start timeout",ScopedBindingFixtureService.ready.await(25,TimeUnit.SECONDS))
            ScopedBindingFixtureService.error?.let{throw AssertionError("native start rejected",it)}
            val service=checkNotNull(ScopedBindingFixtureService.instance)
            val net=checkNotNull(service.network())
            assertTrue(cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true)
            assertTrue(service.isAlwaysOn && service.isLockdownEnabled && policy("READ"))
            val firstLeaf=awaitStatus(service,rankMode,"start")
            val nonce=UUID.randomUUID().toString().replace("-","")
            val denied=UUID.randomUUID().toString().replace("-","")
            val reply=request(net,tls,38090,nonce)
            assertTrue(reply.startsWith("HTTP/1.1 200 OK\r\n"))
            assertTrue(reply.endsWith("$firstLeaf:$nonce"))
            val blocked=runCatching{request(net,tls,38091,denied)}
            assertTrue("denied member returned payload: "+blocked.getOrNull(),blocked.isFailure)
            assertTrue(service.network()==net && policy("READ"))
            // The first authenticated TLS response was sent only after the
            // host closed that exact listener. The native root must remeasure.
            service.autoRecheck()
            val nextLeaf=awaitStatus(service,rankMode,"recheck",firstLeaf)
            assertNotEquals(firstLeaf,nextLeaf)
            val again=UUID.randomUUID().toString().replace("-","")
            val reply2=request(net,tls,38090,again)
            assertTrue(reply2.startsWith("HTTP/1.1 200 OK\r\n") && reply2.endsWith("$nextLeaf:$again"))
            val denied2=UUID.randomUUID().toString().replace("-","")
            assertTrue(runCatching{request(net,tls,38091,denied2)}.isFailure)
            assertTrue(service.network()==net && policy("READ"))
            service.stopOwner()
            assertTrue("native retirement timeout",ScopedBindingFixtureService.done.await(15,TimeUnit.SECONDS))
            ScopedBindingFixtureService.error?.let{throw AssertionError("native retirement failed",it)}
            assertNull(ScopedBindingFixtureService.cleanupError);assertTrue(ScopedBindingFixtureService.retired)
            assertTrue(policy("READ"))
            Log.i("ScopedBindingFixture","SCOPED_AUTO_RANK_TUN_PASS mode=$rankMode firstLeaf=$firstLeaf first=$nonce nextLeaf=$nextLeaf next=$again denied1=$denied denied2=$denied2 retired=1 exact_vpn=1 ordinary_denied=1 health=2_then_1")
        } finally {
            ScopedBindingFixtureService.instance?.stopOwner()
            if(ScopedBindingFixtureService.instance!=null) ScopedBindingFixtureService.done.await(20,TimeUnit.SECONDS)
            try{assertTrue(policy("OFF"))}finally{app.stopService(intent);activity.finish()}
            val deadline=SystemClock.elapsedRealtime()+8000L
            while(!noVpn()&&SystemClock.elapsedRealtime()<deadline) SystemClock.sleep(100)
            assertTrue("TUN still present",noVpn())
        }
    }
}
