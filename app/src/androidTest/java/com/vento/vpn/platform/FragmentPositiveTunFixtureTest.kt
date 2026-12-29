package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import com.vento.vpn.MainActivity
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Controlled peer, fresh emulator only; exact saved profile and production VPN service. */
@RunWith(AndroidJUnit4::class)
class FragmentPositiveTunFixtureTest {
    private val instrumentation=InstrumentationRegistry.getInstrumentation()
    private val app=instrumentation.targetContext
    private val manager=app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val prefs=app.getSharedPreferences(VentoVpnService.STATUS_PREFS,Context.MODE_PRIVATE)
    private val settings=app.getSharedPreferences("vento_connection_settings",Context.MODE_PRIVATE)
    private val store=VpnProfileStore(app)
    private fun await(label:String, ms:Long=20_000, yes:()->Boolean) {
        val deadline=SystemClock.elapsedRealtime()+ms
        while(SystemClock.elapsedRealtime()<deadline){ if(yes())return;SystemClock.sleep(100) }
        fail("$label state=${prefs.getString(VentoVpnService.KEY_STATE,null)}")
    }
    private fun vpn(): Network? = manager.allNetworks.singleOrNull {
        manager.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true
    }
    private fun link(protocol:String,port:Int,sni:String):String {
        val uuid="123e4567-e89b-12d3-a456-426614174000"
        return when(protocol) {
            "VLESS" -> "vless://$uuid@10.0.2.2:$port?security=tls&sni=$sni#Fixture"
            "VMess" -> "vmess://"+Base64.getEncoder().withoutPadding().encodeToString(JSONObject()
                .put("v","2").put("ps","Fixture").put("add","10.0.2.2").put("port",port)
                .put("id",uuid).put("aid","0").put("scy","auto").put("net","tcp")
                .put("tls","tls").put("sni",sni).toString().toByteArray())
            "Trojan" -> "trojan://synthetic-token@10.0.2.2:$port?security=tls&sni=$sni#Fixture"
            "HTTPS" -> "https-proxy://synthetic:synthetic-token@10.0.2.2:$port?sni=$sni#Fixture"
            else -> error("unknown")
        }
    }
    private fun stop(){
        app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
        await("VPN teardown"){vpn()==null && prefs.getString(VentoVpnService.KEY_STATE,null)==VentoVpnService.STATUS_DISCONNECTED}
    }
    private fun start(profile:String,enabled:Boolean):Network {
        assertTrue(settings.edit().putBoolean("tls_record_fragment_enabled",enabled).commit())
        assertEquals(enabled,app.tunnelOptions().fragmentTls)
        val saved=store.save(profile);store.select(saved)
        assertEquals(saved.identity,store.selected()?.identity)
        app.startForegroundService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START)
            .putExtra(VentoVpnService.EXTRA_REQUIRE_VERIFIED,false))
        var ready: Network?=null
        await("Native TUN and netd socket binding not ready"){
            val candidate=vpn()
            if(candidate==null || prefs.getString(VentoVpnService.KEY_STATE,null) !in
                setOf(VentoVpnService.STATUS_TUN_READY,VentoVpnService.STATUS_CONNECTED)) false
            else {
                // Android may advertise a VPN Network before netd grants the app
                // access to its network ID. Check local binding only: this emits
                // no traffic and never falls back to the physical network.
                val source=manager.getLinkProperties(candidate)?.linkAddresses
                    ?.map{it.address}?.singleOrNull{it is java.net.Inet4Address && !it.isLoopbackAddress}
                if(source==null) false
                else try {
                    candidate.socketFactory.createSocket().use { socket ->
                        socket.bind(InetSocketAddress(source,0))
                        assertEquals("Unexpected local bind",source,socket.localAddress)
                    }
                    if(candidate==vpn() && manager.getLinkProperties(candidate)?.linkAddresses?.any{it.address==source}==true){
                        ready=candidate
                        true
                    }else false
                } catch (_:java.net.SocketException) { false }
            }
        }
        return checkNotNull(ready)
    }
    private fun request(net:Network,nonce:String):String {
        val addresses=checkNotNull(manager.getLinkProperties(net)).linkAddresses.map{it.address}
        val source=addresses.singleOrNull { it is java.net.Inet4Address && !it.isLoopbackAddress }
            ?: error("No unique IPv4 TUN address")
        net.socketFactory.createSocket().use { socket ->
            socket.soTimeout=10_000
            // Explicitly pin the fixture socket to the advertised TUN source. API30
            // can otherwise assign a physical source even to a Network socket.
            socket.bind(InetSocketAddress(source,0))
            assertEquals("Unexpected local bind",source,socket.localAddress)
            socket.connect(InetSocketAddress("192.0.2.1",18080),10_000)
            assertEquals("Unexpected connected source",source,socket.localAddress)
            assertEquals(net,vpn())
            assertTrue("TUN address changed",manager.getLinkProperties(net)?.linkAddresses?.any { it.address==source }==true)
            socket.getOutputStream().write("GET /fixture/$nonce HTTP/1.0\r\nHost: fixture.test\r\nConnection: close\r\n\r\n".toByteArray())
            socket.getOutputStream().flush()
            return socket.getInputStream().bufferedReader().use{it.readText()}
        }
    }
    @Test fun exactTlsPositiveAndWrongHostname() {
        val args=InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("positiveFragmentFixture")=="true")
        val expected=checkNotNull(args.getString("fixtureCaSha256")).lowercase()
        val trust=KeyStore.getInstance("AndroidCAStore").apply{load(null)}
        val sha=MessageDigest.getInstance("SHA-256")
        val matching=java.util.Collections.list(trust.aliases()).filter { alias ->
            val cert=trust.getCertificate(alias) ?: return@filter false
            sha.digest(cert.encoded).joinToString(""){"%02x".format(it.toInt() and 255)}==expected
        }
        assertEquals("Fixture CA not present exactly once in AndroidCAStore",1,matching.size)
        assertTrue("Fixture CA must be a system trust anchor, not a user CA",matching.single().startsWith("system:"))
        android.util.Log.i("VentoFixture","FRAGMENT_CA_PRESENT sha256=$expected")
        assertNull("Disposable CI VPN consent not granted",VpnService.prepare(app))
        assertNull("Unexpected existing VPN",vpn())
        app.startActivity(Intent(app,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        await("MainActivity not RESUMED",25_000) {
            var resumed=false
            instrumentation.runOnMainSync {
                resumed=ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED)
                    .any { it is MainActivity && it.hasWindowFocus() }
            }
            resumed
        }
        val old=settings.all["tls_record_fragment_enabled"]
        val journal=DiagnosticsStore(app)
        val oldDetails=journal.detailedNativeLogs()
        journal.setDetailedNativeLogs(true)
        try {
            for ((mode,enabled) in listOf(false,true).withIndex()){
                for ((i,protocol) in listOf("VLESS","VMess","Trojan","HTTPS").withIndex()){
                    val nonce=UUID.randomUUID().toString().replace("-","")
                    val port=18464+mode*4+i
                    val net=start(link(protocol,port,"fragment.fixture.test"),enabled)
                    try {
                        android.util.Log.i("VentoFixture","FRAGMENT_ATTEMPT protocol=$protocol enabled=$enabled port=$port")
                        val response=request(net,nonce)
                        assertTrue(response.startsWith("HTTP/1."))
                        assertTrue(response.substringBefore("\r\n").contains(" 200 "))
                        assertEquals("VENTO_TLS_TUN:$nonce",response.substringAfter("\r\n\r\n").trim())
                        android.util.Log.i("VentoFixture","FRAGMENT_POSITIVE protocol=$protocol enabled=$enabled port=$port nonce=$nonce")
                    } catch (error: Throwable) {
                        journal.read().lineSequence().filter{it.isNotBlank()}.forEach{android.util.Log.i("VentoFixtureJournal",it)}
                        throw error
                    } finally { stop() }
                }
            }
            val nonce=UUID.randomUUID().toString().replace("-","")
            val net=start(link("HTTPS",18471,"wrong.fixture.test"),true)
            try {
                var response:String?=null
                try{ response=request(net,nonce) }catch(_:java.io.IOException){}
                assertFalse(response?.contains("VENTO_TLS_TUN:$nonce")==true)
                android.util.Log.i("VentoFixture","FRAGMENT_WRONG_HOST_BLOCKED nonce=$nonce")
            }finally{stop()}
        }finally{
            if(vpn()!=null)stop()
            journal.setDetailedNativeLogs(oldDetails)
            settings.edit().apply{if(old is Boolean)putBoolean("tls_record_fragment_enabled",old) else remove("tls_record_fragment_enabled")}.commit()
        }
    }
}
