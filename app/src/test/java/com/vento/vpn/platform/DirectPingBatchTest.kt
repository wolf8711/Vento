package com.vento.vpn.platform

import java.net.InetAddress
import java.net.Socket
import java.net.SocketAddress
import java.io.IOException
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class DirectPingBatchTest {
    private val address = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

    @Test fun fiveHundredPublishedRowsReuseTwentyFiveEndpointsAndFiveDnsResults() {
        val targets = (0 until 500).map {
            DirectPingTarget("id-$it", "host${it % 5}.example", 2000 + it % 25)
        }
        val endpoints = directPingEndpoints(targets)
        assertEquals(25, endpoints.size)
        assertEquals(targets.map { it.identity }.toSet(), endpoints.flatMap { it.identities }.toSet())
        val dnsCalls = AtomicInteger()
        val connects = AtomicInteger()
        val pool = Executors.newFixedThreadPool(16)
        try {
            DirectPingBatch(700, { dnsCalls.incrementAndGet(); listOf(address) }, {
                object : Socket() {
                    override fun connect(endpoint: SocketAddress, timeout: Int) { connects.incrementAndGet() }
                }
            }).use { batch ->
                val start = System.nanoTime()
                val results = pool.invokeAll(endpoints.map { ep -> Callable { batch.measure(ep) } })
                    .map { it.get() }
                assertTrue(results.all { it.endsWith(" мс · TCP") })
                assertEquals(25, connects.get())
                assertEquals(5, dnsCalls.get())
                println("500 rows: 25 endpoint connects, 5 DNS requests, grouped wall ms=" +
                    TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start))
            }
        } finally { pool.shutdownNow() }
    }

    @Test fun icmpGroupsByAddressAndTcpSeparatesPorts() {
        val targets = listOf(DirectPingTarget("a", "HOST.example", 443),
            DirectPingTarget("b", "host.example", 1443))
        assertEquals(2, directPingEndpoints(targets).size)
        val icmp = directPingEndpoints(targets, icmp = true)
        assertEquals(listOf("a", "b"), icmp.single().identities)
        assertEquals(0, icmp.single().port)
    }

    @Test fun slowDnsCannotConsumeConnectWorkerIndefinitely() {
        val never = CountDownLatch(1)
        val started = System.nanoTime()
        DirectPingBatch(700, { never.await(10, TimeUnit.SECONDS); listOf(address) },
            { error("must not connect after DNS timeout") }, dnsTimeoutMillis = 50L).use { batch ->
            assertEquals("Нет ответа · DNS",
                batch.measure(DirectPingEndpoint("dns-test.example", 443, listOf("a"))))
        }
        assertTrue("bounded DNS wait", TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 2000L)
    }

    @Test fun nextResolvedAddressCanSucceedWithoutChangingTheEndpointIdentity() {
        val other = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 2))
        val calls = AtomicInteger()
        DirectPingBatch(700, { listOf(address, other) }, {
            object : Socket() {
                override fun connect(endpoint: SocketAddress, timeout: Int) {
                    if (calls.incrementAndGet() == 1) throw IOException("first address unavailable")
                }
            }
        }).use { batch ->
            assertTrue(batch.measure(DirectPingEndpoint("same.example", 443, listOf("same"))).endsWith("мс · TCP"))
            assertEquals(2, calls.get())
        }
    }

    @Test fun closingScanClosesPendingSocketAndRejectsLateSuccess() {
        val entered = CountDownLatch(1)
        val socketClosed = CountDownLatch(1)
        val pool = Executors.newSingleThreadExecutor()
        val batch = DirectPingBatch(700, { listOf(address) }, {
            object : Socket() {
                override fun connect(endpoint: SocketAddress, timeout: Int) {
                    entered.countDown()
                    socketClosed.await(5, TimeUnit.SECONDS)
                }
                override fun close() { socketClosed.countDown(); super.close() }
            }
        })
        try {
            val future = pool.submit<String> { batch.measure(DirectPingEndpoint("cancel.example", 443, listOf("a"))) }
            assertTrue(entered.await(3, TimeUnit.SECONDS))
            batch.close()
            assertTrue(socketClosed.await(1, TimeUnit.SECONDS))
            assertEquals("Отменено", future.get(1, TimeUnit.SECONDS))
        } finally { batch.close(); pool.shutdownNow() }
    }
}
