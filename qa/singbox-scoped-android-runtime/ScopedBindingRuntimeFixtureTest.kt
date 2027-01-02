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
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.io.IOException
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
    private fun noVpn()=cm.allNetworks.none{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true}
    private fun config()="""{"log":{"level":"warn"},"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"mtu":1500,"auto_route":true,"strict_route":true,"stack":"gvisor"}],"outbounds":[{"type":"selector","tag":"auto","outbounds":["peer-a","peer-b"],"default":"peer-a"},{"type":"socks","tag":"peer-a","server":"10.0.2.2","server_port":38081},{"type":"socks","tag":"peer-b","server":"10.0.2.2","server_port":38082}],"route":{"auto_detect_interface":true,"rules":[{"ip_cidr":["10.0.2.2/32"],"port":[38090],"action":"route","outbound":"auto"},{"ip_cidr":["10.0.2.2/32"],"port":[38091],"action":"route","outbound":"peer-b"},{"action":"reject"}],"final":"auto"}}"""
    private fun plan(config:String):String {
        val digest=MessageDigest.getInstance("SHA-256").digest(config.toByteArray(Charsets.UTF_8)).joinToString(""){ "%02x".format(it.toInt() and 255) }
        return """{"version":1,"sha256":"$digest","paths":[[{"tag":"auto","type":"selector","allowDirect":false},{"tag":"peer-a","type":"socks","allowDirect":false}]]}"""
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

    @Test fun realNativeScopeTUN() {
        assertTrue(Build.HARDWARE.contains("ranchu")||Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable",InstrumentationRegistry.getArguments().getString("fixture"))
        assertTrue(noVpn())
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
            val nonce=UUID.randomUUID().toString().replace("-","")
            val denied=UUID.randomUUID().toString().replace("-","")
            val reply=request(net,tls,38090,nonce)
            assertTrue(reply.startsWith("HTTP/1.1 200 OK\r\n"))
            assertTrue(reply.endsWith("A:$nonce"))
            val blocked=runCatching{request(net,tls,38091,denied)}
            assertTrue("denied member returned payload: "+blocked.getOrNull(),blocked.isFailure)
            assertTrue(service.network()==net && policy("READ"))
            val again=UUID.randomUUID().toString().replace("-","")
            val reply2=request(net,tls,38090,again)
            assertTrue(reply2.startsWith("HTTP/1.1 200 OK\r\n") && reply2.endsWith("A:$again"))
            // Keep a third authenticated TLS stream open across the native
            // scope retirement. The host deliberately never closes first.
            val hold=UUID.randomUUID().toString().replace("-","")
            val heldRaw=net.socketFactory.createSocket()
            heldRaw.connect(InetSocketAddress("10.0.2.2",38090),2500)
            heldRaw.soTimeout=2500
            val held=(tls.socketFactory.createSocket(heldRaw,"10.0.2.2",38090,true) as SSLSocket)
            try {
                held.sslParameters=held.sslParameters.apply{endpointIdentificationAlgorithm="HTTPS"}
                held.startHandshake()
                held.outputStream.write("GET /hold/$hold HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                held.outputStream.flush()
                val prefix="HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\nH:$hold".toByteArray(Charsets.US_ASCII)
                for(expected in prefix) assertEquals(expected.toInt() and 255,held.inputStream.read())
                assertTrue(service.network()==net && policy("READ"))
                service.stopOwner()
                assertTrue("native retirement timeout",ScopedBindingFixtureService.done.await(15,TimeUnit.SECONDS))
                ScopedBindingFixtureService.error?.let{throw AssertionError("native retirement failed",it)}
                assertNull(ScopedBindingFixtureService.cleanupError);assertTrue(ScopedBindingFixtureService.retired)
                assertTrue(policy("READ"))
                val closure=runCatching{held.inputStream.read()}
                assertTrue("retired socket produced payload or merely timed out: $closure",
                    closure.getOrNull()==-1 || (closure.exceptionOrNull() is IOException && closure.exceptionOrNull() !is SocketTimeoutException))
                // Do not close this client socket for 15 seconds. The host
                // must independently see the native close in under 12 seconds.
                SystemClock.sleep(15000)
                Log.i("ScopedBindingFixture","SCOPED_ANDROID_HELD_TUN_PASS allowed1=$nonce allowed2=$again denied=$denied held=$hold retired=1 held_closed=1 exact_vpn=1")
            } finally { runCatching{held.close()};runCatching{heldRaw.close()} }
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
