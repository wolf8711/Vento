package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test
import java.io.Closeable
import java.io.IOException
import java.io.InterruptedIOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class FullRouteTcpRaceTest {
    private class FakeConnection : Closeable {
        val closed = CountDownLatch(1)
        val closes = AtomicInteger()
        override fun close() { closes.incrementAndGet(); closed.countDown() }
        fun awaitClose() {
            if (!closed.await(3, TimeUnit.SECONDS)) throw IOException("test connection not closed")
            throw IOException("closed")
        }
    }

    @Test fun alternateAddressWinsAndActivelyConnectingLoserIsClosed() {
        val opened = CopyOnWriteArrayList<FakeConnection>()
        val firstEntered = CountDownLatch(1)
        val start = System.nanoTime()
        val winner = connectFullRouteAddresses(listOf("slow", "fast"), 3000, 40,
            open = { FakeConnection().also(opened::add) },
            connect = { connection, address, _ ->
                if (address == "slow") { firstEntered.countDown(); connection.awaitClose() }
                else assertTrue(firstEntered.await(1, TimeUnit.SECONDS))
            })
        val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
        assertTrue("race waited ${elapsed}ms instead of using alternate", elapsed < 1000)
        assertEquals(2, opened.size)
        assertEquals(1, opened.single { it !== winner }.closes.get())
        assertEquals(0, winner.closes.get())
        winner.close()
        assertTrue(opened.all { it.closes.get() == 1 })
    }

    @Test fun cancellationClosesEveryActiveSocketAndNeverReturnsWinner() {
        val opened = CopyOnWriteArrayList<FakeConnection>()
        val bothEntered = CountDownLatch(2)
        val cancelled = AtomicBoolean(false)
        val trigger = Thread { if (bothEntered.await(2, TimeUnit.SECONDS)) cancelled.set(true) }
        trigger.start()
        try {
            val start = System.nanoTime()
            try {
                connectFullRouteAddresses(listOf(1, 2), 3000, 20, cancelled::get,
                    open = { FakeConnection().also(opened::add) },
                    connect = { connection, _, _ -> bothEntered.countDown(); connection.awaitClose() })
                fail("cancelled connection returned a winner")
            } catch (_: InterruptedIOException) { }
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 1500)
            assertEquals(2, opened.size)
            assertTrue(opened.all { it.closes.get() == 1 })
        } finally { trigger.join(3000) }
    }

    @Test fun allFailedAddressesAreClosedAndFailurePropagates() {
        val opened = CopyOnWriteArrayList<FakeConnection>()
        try {
            connectFullRouteAddresses(listOf(1, 2, 3), 1000,
                open = { FakeConnection().also(opened::add) },
                connect = { _, _, _ -> throw IOException("unreachable") })
            fail("all failed addresses returned a winner")
        } catch (_: IOException) { }
        assertEquals(3, opened.size)
        assertTrue(opened.all { it.closes.get() == 1 })
    }

    @Test fun preCancelledDoesNotOpenAnyResource() {
        val opened = AtomicInteger()
        try {
            connectFullRouteAddresses(listOf(1), 1000, cancelled = { true },
                open = { opened.incrementAndGet(); FakeConnection() },
                connect = { _, _, _ -> })
            fail("cancelled operation returned a winner")
        } catch (_: InterruptedIOException) { }
        assertEquals(0, opened.get())
    }

    @Test fun sameHostResolvedFamiliesOnlyAreInterleaved() {
        val v6a = InetAddress.getByName("::1")
        val v6b = InetAddress.getByName("::2")
        val v4a = InetAddress.getByName("127.0.0.1")
        val v4b = InetAddress.getByName("127.0.0.2")
        assertEquals(listOf(v6a,v4a,v6b,v4b), interleaveFullRouteAddresses(listOf(v6a,v6b,v4a,v4b)))
        assertEquals(listOf(v4a,v6a,v4b,v6b), interleaveFullRouteAddresses(listOf(v4a,v4b,v6a,v6b)))
        assertEquals(listOf(v4a,v4b), interleaveFullRouteAddresses(listOf(v4a,v4b)))
    }

    @Test fun preCancelledFullRouteCheckCannotAcceptOrResolveAHost() {
        val result = FullRouteConnectivityCheck.run(
            resolve = { throw AssertionError("Cancelled probe resolved a host") },
            openSocket = { throw AssertionError("Cancelled probe opened a socket") }
        ) { true }
        assertFalse(result.passed)
        assertFalse(result.dnsPassed)
        assertEquals("CANCELLED", result.failedStage)
    }

    @Test fun tcpSuccessAloneStillCannotAcceptFullRoute() {
        val good = FullRouteConnectivityCheck.Result(true, true, true, 200, 1)
        assertTrue(good.passed)
        assertFalse(good.copy(dnsPassed = false).passed)
        assertFalse(good.copy(tcpPassed = false).passed)
        assertFalse(good.copy(tlsPassed = false).passed)
        assertFalse(good.copy(httpStatus = 403).passed)
        assertFalse(good.copy(httpStatus = null).passed)
        assertFalse(good.copy(responseBytes = 0).passed)
    }

    @Test fun returnedRealLoopbackSocketRemainsOwnedByCaller() {
        ServerSocket(0, 2, InetAddress.getLoopbackAddress()).use { server ->
            val accepted = Thread { server.accept().use { it.getOutputStream().write(65); it.getOutputStream().flush() } }
            accepted.start()
            try {
                connectFullRouteAddresses(listOf(server.inetAddress), 1000,
                    open = { Socket() },
                    connect = { socket, address, timeout -> socket.connect(InetSocketAddress(address, server.localPort), timeout) }
                ).use { winner ->
                    winner.soTimeout = 1000
                    assertFalse(winner.isClosed)
                    assertEquals(65, winner.getInputStream().read())
                }
            } finally { accepted.join(2000) }
        }
    }

    @Test fun fastestTcpWithStalledTlsCannotBlockVerifiedAlternate() {
        val opened = CopyOnWriteArrayList<FakeConnection>()
        val firstEnteredTls = CountDownLatch(1)
        val v6 = InetAddress.getByName("::1")
        val v4 = InetAddress.getByName("127.0.0.1")
        val start = System.nanoTime()
        val proof = FullRouteConnectivityCheck.verifyResolvedAddresses(listOf(v6, v4), 4000, 40,
            open = { FakeConnection().also(opened::add) },
            verify = { resource, address, _ ->
                if (address == v6) {
                    firstEnteredTls.countDown()
                    resource.awaitClose() // TCP reached, but TLS waiting until cancellation
                }
                assertTrue(firstEnteredTls.await(1, TimeUnit.SECONDS))
                FullRouteConnectivityCheck.Result(true, true, true, 200, 1)
            })
        val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
        println("verified_address_race_ms=$elapsed old_stalled_tls_budget_ms=4000")
        assertTrue(proof.passed)
        assertTrue("verified alternate waited $elapsed ms", elapsed < 1000)
        assertEquals(2, opened.size)
        assertTrue(opened.all { it.closes.get() == 1 })
    }

    @Test fun partialTcpOnlyAttemptCannotWinFullRouteRace() {
        val v6 = InetAddress.getByName("::1")
        val v4 = InetAddress.getByName("127.0.0.1")
        val proof = FullRouteConnectivityCheck.verifyResolvedAddresses(listOf(v6, v4), 1000,
            open = { FakeConnection() },
            verify = { _, address, _ ->
                if (address == v6) FullRouteConnectivityCheck.Result(true, true, false, null, 0)
                else FullRouteConnectivityCheck.Result(true, true, true, 200, 13)
            })
        assertTrue(proof.passed)
        assertEquals(13, proof.responseBytes)
    }

    @Test fun terminalCertificateTrustErrorDoesNotGetReplacedByAnotherAddress() {
        val opened = CopyOnWriteArrayList<FakeConnection>()
        val v6 = InetAddress.getByName("::1")
        val v4 = InetAddress.getByName("127.0.0.1")
        try {
            FullRouteConnectivityCheck.verifyResolvedAddresses(listOf(v6, v4), 1000, 250,
                open = { FakeConnection().also(opened::add) },
                verify = { _, address, _ ->
                    if (address == v6) throw java.security.cert.CertPathValidatorException("trust anchor rejected")
                    FullRouteConnectivityCheck.Result(true, true, true, 200, 1)
                })
            fail("Certificate trust failure was ignored")
        } catch (error: Exception) {
            assertTrue(TlsTrustFailure.isTrustChainFailure(error))
        }
        assertEquals(1, opened.size)
        assertEquals(1, opened.single().closes.get())
    }

    @Test fun explicitIpOnlyFiltersOtherFamilyBeforeOpeningAnySocket() {
        val v6 = InetAddress.getByName("::1")
        val v4 = InetAddress.getByName("127.0.0.1")
        val addresses = listOf(v6, v4)
        assertEquals(listOf(v4), orderFullRouteAddresses(addresses, "ipv4_only"))
        assertEquals(listOf(v6), orderFullRouteAddresses(addresses, "ipv6_only"))
        assertEquals(listOf(v4, v6), orderFullRouteAddresses(addresses, "prefer_ipv4"))
        assertEquals(listOf(v6, v4), orderFullRouteAddresses(addresses, "prefer_ipv6"))
        assertTrue(orderFullRouteAddresses(listOf(v6), "ipv4_only").isEmpty())
    }
}
