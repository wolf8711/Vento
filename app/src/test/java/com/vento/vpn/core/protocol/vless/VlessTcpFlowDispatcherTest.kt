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
    @Test fun closeRacingFactoryCompletionRetiresExactlyOnceAndClosesLateSocket() {
        val key = TcpFlowKey("10.77.0.2", 51002, "1.1.1.1", 443)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val socketClosed = CountDownLatch(1)
        val closed = AtomicInteger()
        val ready = AtomicInteger()
        val reads = AtomicInteger()
        val socketCloses = AtomicInteger()
        val dispatcher = VlessTcpFlowDispatcher(
            profileProvider = { profile },
            connectionFactory = VlessConnectionFactory { _, _, _ ->
                entered.countDown()
                // Simulate a blocking transport factory that completes despite
                // shutdownNow interrupting the worker.
                try { release.await(2, TimeUnit.SECONDS) }
                catch (_: InterruptedException) { release.await(2, TimeUnit.SECONDS) }
                object : VlessDuplexConnection {
                    override fun read(buffer: ByteArray): Int { reads.incrementAndGet(); return -1 }
                    override fun write(bytes: ByteArray) = Unit
                    override fun close() { socketCloses.incrementAndGet(); socketClosed.countDown() }
                }
            },
            onData = { _, _ -> fail("Retired flow delivered data") },
            onClosed = { _, _ -> closed.incrementAndGet() },
            onReady = { ready.incrementAndGet() }
        )
        try {
            assertTrue(dispatcher.open(key))
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            dispatcher.close()
            assertFalse(dispatcher.open(key))
            release.countDown()
            assertTrue(socketClosed.await(2, TimeUnit.SECONDS))
            assertEquals(1, closed.get())
            assertEquals(1, socketCloses.get())
            assertEquals(0, ready.get())
            assertEquals(0, reads.get())
            assertEquals(0, dispatcher.activeFlowCount())
        } finally {
            release.countDown()
            dispatcher.close()
        }
    }

    @Test fun repeatedCloseRacingWorkerEofDoesNotLoseCleanupOrThrow() {
        repeat(64) { index ->
            val key = TcpFlowKey("10.77.0.2", 52000 + index, "1.1.1.1", 443)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val finished = CountDownLatch(1)
            val closeCount = AtomicInteger()
            val dispatcher = VlessTcpFlowDispatcher(
                profileProvider = { profile },
                connectionFactory = VlessConnectionFactory { _, _, _ ->
                    object : VlessDuplexConnection {
                        override fun read(buffer: ByteArray): Int {
                            entered.countDown()
                            release.await(2, TimeUnit.SECONDS)
                            return -1
                        }
                        override fun write(bytes: ByteArray) = Unit
                        override fun close() { release.countDown() }
                    }
                },
                onData = { _, _ -> },
                onClosed = { _, _ -> closeCount.incrementAndGet(); finished.countDown() }
            )
            try {
                assertTrue(dispatcher.open(key))
                assertTrue(entered.await(2, TimeUnit.SECONDS))
                release.countDown()
                dispatcher.close()
                assertTrue(finished.await(2, TimeUnit.SECONDS))
                assertEquals(1, closeCount.get())
                assertEquals(0, dispatcher.activeFlowCount())
            } finally {
                release.countDown()
                dispatcher.close()
            }
        }
    }
}
