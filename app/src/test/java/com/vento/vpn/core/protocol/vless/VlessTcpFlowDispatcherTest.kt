package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.packet.TcpFlowKey
import com.vento.vpn.core.profile.VlessProfile
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class VlessTcpFlowDispatcherTest {
    private val profile = VlessProfile(
        id = "00000000-0000-0000-0000-000000000001",
        server = "vpn.example",
        port = 443,
        name = "test",
        network = "tcp",
        security = "tls",
        flow = null,
        serverName = "vpn.example",
        fingerprint = null,
        publicKey = null,
        shortId = null,
        spiderX = null,
        path = null,
        hostHeader = null,
        serviceName = null,
        alpn = emptyList(),
        allowInsecure = false
    )

    @Test fun opensIndependentConnectionAndDeliversRemoteBytes() {
        val key = TcpFlowKey("10.77.0.2", 51000, "1.1.1.1", 443)
        val connected = CountDownLatch(1)
        val received = CountDownLatch(1)
        val closed = CountDownLatch(1)
        val opens = AtomicInteger()
        var delivered = byteArrayOf()
        var destination = ""
        val dispatcher = VlessTcpFlowDispatcher(
            profileProvider = { profile },
            connectionFactory = VlessConnectionFactory { _, host, port ->
                opens.incrementAndGet()
                destination = "$host:$port"
                connected.countDown()
                object : VlessDuplexConnection {
                    private var emitted = false
                    override fun read(buffer: ByteArray): Int {
                        if (emitted) return -1
                        emitted = true
                        val response = "reply".toByteArray()
                        response.copyInto(buffer)
                        return response.size
                    }
                    override fun write(bytes: ByteArray) = Unit
                    override fun close() = Unit
                }
            },
            onData = { _, bytes ->
                delivered = bytes
                received.countDown()
            },
            onClosed = { _, _ -> closed.countDown() }
        )
        try {
            assertTrue(dispatcher.open(key))
            assertTrue(connected.await(2, TimeUnit.SECONDS))
            assertTrue(received.await(2, TimeUnit.SECONDS))
            assertTrue(closed.await(2, TimeUnit.SECONDS))
            assertEquals(1, opens.get())
            assertEquals("1.1.1.1:443", destination)
            assertArrayEquals("reply".toByteArray(), delivered)
            assertEquals(0, dispatcher.activeFlowCount())
        } finally {
            dispatcher.close()
        }
    }

    @Test fun rejectsDuplicateAndExcessFlows() {
        val first = TcpFlowKey("10.77.0.2", 51000, "1.1.1.1", 443)
        val second = TcpFlowKey("10.77.0.2", 51001, "1.0.0.1", 443)
        val factoryEntered = CountDownLatch(1)
        val releaseFactory = CountDownLatch(1)
        val dispatcher = VlessTcpFlowDispatcher(
            profileProvider = { profile },
            connectionFactory = VlessConnectionFactory { _, _, _ ->
                factoryEntered.countDown()
                releaseFactory.await(2, TimeUnit.SECONDS)
                throw IOException("test connection failure")
            },
            onData = { _, _ -> },
            maxFlows = 1
        )
        try {
            assertTrue(dispatcher.open(first))
            assertTrue("first flow should occupy the only slot", factoryEntered.await(2, TimeUnit.SECONDS))
            assertFalse("duplicate flow must be rejected", dispatcher.open(first))
            assertFalse("excess flow must be rejected while first is active", dispatcher.open(second))
        } finally {
            releaseFactory.countDown()
            dispatcher.close()
        }
    }
}
