package com.vento.vpn.platform

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetSocketAddress
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Disposable virtual-network control. No VPN, no core, no public destination. */
@RunWith(AndroidJUnit4::class)
class ScopedNetworkControlFixtureTest {
    private val app=InstrumentationRegistry.getInstrumentation().targetContext
    private val cm=app.getSystemService(ConnectivityManager::class.java)
    private val mode=checkNotNull(InstrumentationRegistry.getArguments().getString("networkCondition"))
    private fun noVpn()=cm.allNetworks.none{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true}
    private fun matching(n:Network):Boolean {
        val c=cm.getNetworkCapabilities(n)?:return false
        if(c.hasTransport(NetworkCapabilities.TRANSPORT_VPN))return false
        val wifi=c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        return when(mode) {
            "wifi_on"->wifi
            "wifi_off"->!wifi
            else->false
        }
    }
    private fun stableNetwork():Network {
        val deadline=SystemClock.elapsedRealtime()+25000L
        var last:Network?=null
        var since=0L
        while(SystemClock.elapsedRealtime()<deadline){
            val n=cm.activeNetwork
            if(n!=null && matching(n) && cm.getLinkProperties(n)?.interfaceName!=null) {
                val now=SystemClock.elapsedRealtime()
                if(n!=last){last=n;since=now}
                if(now-since>=3000L){
                    Log.i("ScopedNetControl","NET_CONTROL_PHYSICAL mode=$mode interface=${cm.getLinkProperties(n)?.interfaceName}")
                    return n
                }
            }else {last=null;since=0}
            SystemClock.sleep(100)
        }
        throw AssertionError("no stable requested emulator network")
    }
    private data class Result(val first:Long,val complete:Long,val connect:Long)
    private fun one(n:Network,leaf:String,pattern:String,nonce:String,go:CountDownLatch):Result {
        val port=if(leaf=="A")38101 else 38102
        assertTrue(go.await(3,TimeUnit.SECONDS))
        val before=System.nanoTime()
        n.socketFactory.createSocket().use { s ->
            s.connect(InetSocketAddress("10.0.2.2",port),3000)
            s.soTimeout=4000
            val connected=System.nanoTime()
            val out=s.getOutputStream()
            out.write("HEAD /control/$nonce/$pattern HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
            out.flush()
            val sent=System.nanoTime()
            val input=s.getInputStream()
            val first=input.read()
            val firstAt=System.nanoTime()
            assertEquals(0,first)
            assertEquals(0,input.read())
            val expected="HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII)
            val actual=ByteArray(expected.size)
            var got=0
            while(got<actual.size){
                val count=input.read(actual,got,actual.size-got)
                assertTrue("premature EOF",count>0);got+=count
            }
            val completed=System.nanoTime()
            assertArrayEquals(expected,actual)
            assertEquals(-1,input.read())
            return Result((firstAt-sent)/1_000_000L,(completed-sent)/1_000_000L,(connected-before)/1_000_000L)
        }
    }
    @Test fun directNetworkControl(){
        assertTrue(Build.HARDWARE.contains("ranchu")||Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable",InstrumentationRegistry.getArguments().getString("fixture"))
        assertTrue(mode=="wifi_on"||mode=="wifi_off")
        assertTrue(noVpn())
        val net=stableNetwork()
        val pool=Executors.newFixedThreadPool(2)
        try {
            for(pattern in listOf("split","joined","split_nd","joined_nd")) {
                repeat(4){i->
                    assertTrue("physical network changed before pair",cm.activeNetwork==net && matching(net)&&noVpn())
                    val a=UUID.randomUUID().toString().replace("-","")
                    val b=UUID.randomUUID().toString().replace("-","")
                    val start=CountDownLatch(1)
                    val fa=pool.submit<Result>{one(net,"A",pattern,a,start)}
                    val fb=pool.submit<Result>{one(net,"B",pattern,b,start)}
                    start.countDown()
                    val ra=fa.get(10,TimeUnit.SECONDS)
                    val rb=fb.get(10,TimeUnit.SECONDS)
                    assertTrue("physical network changed during pair",cm.activeNetwork==net && matching(net)&&noVpn())
                    Log.i("ScopedNetControl","NET_CONTROL_PAIR pattern=$pattern idx=$i A=$a B=$b A_connect=${ra.connect} B_connect=${rb.connect} A_first=${ra.first} B_first=${rb.first} A_complete=${ra.complete} B_complete=${rb.complete}")
                }
            }
            Log.i("ScopedNetControl","NET_CONTROL_PASS mode=$mode pairs=16 exact=32 no_vpn=1")
        }finally {pool.shutdownNow()}
    }
}
