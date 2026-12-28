package com.vento.vpn.platform

import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.vento.vpn.core.profile.SimpleProxyProfile
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.Closeable
import java.io.DataInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/** Staging-only, actual pinned JNI outbound group. Not Android TUN or a
 * per-flow native event proof. All peers and canary are disposable loopback. */
@RunWith(AndroidJUnit4::class)
class NativeGroupJniFixtureTest {
    private val loop = InetAddress.getByName("127.0.0.1")
    private val app = InstrumentationRegistry.getInstrumentation().targetContext
    private val serial = AtomicInteger()

    private class Endpoint(val name: String, val delay: Long, val proxy: Boolean) : Closeable {
        private val server = ServerSocket(0, 20, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val live = AtomicBoolean(true)
        val health = AtomicInteger()
        val traffic = ConcurrentHashMap.newKeySet<String>()
        val rejects = AtomicInteger()
        private val closed = AtomicBoolean()
        private val sockets = ConcurrentHashMap.newKeySet<Socket>()
        private val acceptor = thread(isDaemon = true, name = "native-group-$name") {
            while (!closed.get()) {
                val s = runCatching { server.accept() }.getOrNull() ?: break
                sockets.add(s)
                thread(isDaemon = true) {
                    try { handle(s) } catch (_: Exception) { } finally {
                        sockets.remove(s)
                        runCatching { s.close() }
                    }
                }
            }
        }
        private fun handle(s: Socket) {
            s.soTimeout = 4000
            val input = DataInputStream(s.getInputStream())
            val output = s.getOutputStream()
            if (proxy) {
                check(input.readUnsignedByte() == 5)
                input.readFully(ByteArray(input.readUnsignedByte()))
                output.write(byteArrayOf(5, 0));output.flush()
                check(input.readUnsignedByte() == 5 && input.readUnsignedByte() == 1)
                input.readUnsignedByte()
                val n = when(input.readUnsignedByte()) {
                    1 -> 4; 4 -> 16; 3 -> input.readUnsignedByte(); else -> error("address")
                }
                input.readFully(ByteArray(n+2))
                if (!live.get()) {
                    rejects.incrementAndGet()
                    output.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0));output.flush()
                    return
                }
                output.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0));output.flush()
            }
            // Read only a bounded HTTP header, exactly identify a request nonce.
            val header = StringBuilder()
            while (header.length < 8192) {
                val c = input.readUnsignedByte().toChar()
                header.append(c)
                if (header.endsWith("\r\n\r\n")) break
            }
            val path = header.toString().lineSequence().first().split(" ").getOrNull(1) ?: return
            if (path.contains("/health")) {
                health.incrementAndGet()
                Thread.sleep(delay)
                if (live.get()) output.write("HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".toByteArray())
            } else if (path.contains("/traffic/")) {
                val marker = path.substringAfter("/traffic/")
                if (!live.get()) return
                check(marker.matches(Regex("[0-9]+")))
                traffic.add(marker)
                val body = "$name:$marker"
                output.write("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: ${body.length}\r\n\r\n$body".toByteArray())
            }
            output.flush()
        }
        override fun close() {
            closed.set(true);runCatching { server.close() }
            sockets.forEach { runCatching { it.close() } }
            acceptor.join(1500)
        }
    }

    private fun request(port: Int, canaryPort: Int, throughProxy: Boolean): Pair<String,String>? {
        val marker = serial.incrementAndGet().toString()
        return runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(loop, port), 1200)
                socket.soTimeout=2500
                val path=if(throughProxy) "http://127.0.0.1:$canaryPort/traffic/$marker" else "/traffic/$marker"
                socket.getOutputStream().write("GET $path HTTP/1.1\r\nHost: 127.0.0.1:$canaryPort\r\nConnection: close\r\n\r\n".toByteArray())
                val data=socket.getInputStream().bufferedReader().use { it.readText() }
                if (!data.startsWith("HTTP/1.1 200") && !data.startsWith("HTTP/1.0 200")) return null
                val body=data.substringAfter("\r\n\r\n","").trim()
                val parts=body.split(":")
                check(parts.size==2 && parts[1]==marker)
                parts[0] to marker
            }
        }.getOrNull()
    }

    private fun await(label: String, time: Long = 35_000, predicate: () -> Boolean) {
        val end=SystemClock.elapsedRealtime()+time
        while(SystemClock.elapsedRealtime()<end) {
            if(predicate()) return
            SystemClock.sleep(200)
        }
        fail(label)
    }

    private fun exercise(mode: NativeProviderGroupPlan.Mode) {
        VentoProbeSession.stop()
        Endpoint("A",180,true).use { a -> Endpoint("B",15,true).use { b -> Endpoint("DIRECT",0,false).use { canary ->
            val control=request(canary.port,canary.port,false)
            assertEquals("DIRECT",control?.first)
            val directBefore=canary.traffic.toSet()
            val plan=NativeProviderGroupPlan.create("fixture", "AUTO",mode,listOf(a,b).map{
                NativeProviderGroupPlan.Member(SimpleProxyProfile("socks","127.0.0.1",it.port,it.name),"fixture",null)
            })
            // Keep the generated group's exact membership and policy. Replace
            // TUN with a private test-only HTTP ingress, and use numerical
            // controlled health target and route final. No public health URL.
            val cfg=JSONObject(plan.config)
            val group=cfg.getJSONArray("outbounds").getJSONObject(0)
            group.put("url","http://127.0.0.1:${canary.port}/health").put("interval","2s")
            if(mode==NativeProviderGroupPlan.Mode.FASTEST)group.put("tolerance",1)
            val port=ServerSocket(0,1,loop).use{it.localPort}
            cfg.put("inbounds",JSONArray().put(JSONObject().put("type","http").put("tag","fixture-in")
                .put("listen","127.0.0.1").put("listen_port",port)))
            cfg.remove("dns")
            cfg.put("route",JSONObject().put("final","proxy"))
            // Use the real exclusive headless JNI owner, not a second core;
            // this reflection is retained only in the staging smoke build.
            val owner=VentoProbeSession
            val lockField=owner.javaClass.getDeclaredField("lock").apply{isAccessible=true}
            val lock=checkNotNull(lockField.get(owner))
            val open=owner.javaClass.declaredMethods.single{it.name=="openConfig"}.apply{isAccessible=true}
            val id=synchronized(lock){(open.invoke(owner,app,cfg.toString(),emptyList<Any>()) as Number).toLong()}
            try {
                fun hit(): String? {
                    val result=request(port,canary.port,true) ?: return null
                    val (leaf,marker)=result
                    assertTrue("unrecognized or direct leaf",leaf=="A"||leaf=="B")
                    assertTrue("request not observed by reported peer",marker in (if(leaf=="A")a.traffic else b.traffic))
                    assertFalse("request observed at direct canary",marker in canary.traffic)
                    return leaf
                }
                hit()
                await("native health check missing") { a.health.get()>0 && (mode==NativeProviderGroupPlan.Mode.FAILOVER||b.health.get()>0) }
                if(mode==NativeProviderGroupPlan.Mode.BALANCER) {
                    await("initial balancer distribution") { (1..8).map{hit()}.toSet()==setOf("A","B") }
                    a.live.set(false)
                    await("balancer failed peer removal") { (1..3).map{hit()}==listOf("B","B","B") }
                    a.live.set(true)
                    await("balancer recovery") { (1..8).map{hit()}.toSet()==setOf("A","B") }
                } else {
                    val preferred=if(mode==NativeProviderGroupPlan.Mode.FAILOVER)a else b
                    val reserve=if(preferred===a)b else a
                    await("initial priority") { (1..3).map{hit()}.all{it==preferred.name} }
                    preferred.live.set(false)
                    await("reserve after failure") { (1..3).map{hit()}.all{it==reserve.name} }
                    preferred.live.set(true)
                    await("preferred recovery") { (1..3).map{hit()}.all{it==preferred.name} }
                }
                a.live.set(false);b.live.set(false)
                await("all failed") { (1..3).map{hit()}.all{it==null} }
                assertEquals("direct bypass detected",directBefore,canary.traffic.toSet())
                assertEquals("direct positive control", "DIRECT",request(canary.port,canary.port,false)?.first)
                assertTrue(VentoProbeSession.owns(id))
                android.util.Log.i("NativeGroupFixture","GROUP_JNI_PASS mode=$mode direct=0 a=${a.traffic.size} b=${b.traffic.size}")
            } finally { VentoProbeSession.stop(id) }
        } } }
    }
    @Test fun fastest() = exercise(NativeProviderGroupPlan.Mode.FASTEST)
    @Test fun failover() = exercise(NativeProviderGroupPlan.Mode.FAILOVER)
    @Test fun balancer() = exercise(NativeProviderGroupPlan.Mode.BALANCER)
}
