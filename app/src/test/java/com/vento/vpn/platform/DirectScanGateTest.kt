package com.vento.vpn.platform

import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class DirectScanGateTest {
    @Test fun explicitStopRetainsAcceptedRowsButDoesNotReleaseUntilJoin() {
        val gate = DirectScanGate()
        val lease = gate.begin()!!
        val saved = mutableListOf<String>()
        assertTrue(lease.accept { saved += "measured" })
        lease.stop()
        assertFalse(lease.running())
        assertNull(gate.begin())
        assertFalse(lease.accept { saved += "late" })
        assertTrue(lease.flushCommitted { assertEquals(listOf("measured"), saved) })
        assertEquals(DirectScanGate.End.STOPPED, lease.finish())
        val next = gate.begin()!!
        assertNull(lease.finish())
        assertFalse(lease.accept { fail("retired generation wrote a result") })
        assertNull(gate.begin())
        assertTrue(next.running())
        assertEquals(DirectScanGate.End.COMPLETED, next.finish())
    }

    @Test fun screenRetirementSuppressesBufferedCommitEvenAfterExplicitStop() {
        val gate = DirectScanGate()
        val lease = gate.begin()!!
        lease.stop()
        lease.retire()
        assertNull(gate.begin())
        assertFalse(lease.accept { fail("late write") })
        assertFalse(lease.flushCommitted { fail("retired flush") })
        assertEquals(DirectScanGate.End.RETIRED, lease.finish())
        val next = gate.begin()!!
        lease.retire()
        assertTrue(next.running())
        assertEquals(DirectScanGate.End.COMPLETED, next.finish())
    }

    @Test fun realTcpRowAndParkedDnsCancellationJoinBeforeNextScan() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val gate = DirectScanGate()
        val lease = gate.begin()!!
        val parked = CountDownLatch(1)
        val dnsExit = CountDownLatch(1)
        val workers = Executors.newFixedThreadPool(3)
        val results = linkedMapOf<String, String>()
        ServerSocket(0, 1, loopback).use { server ->
            server.soTimeout = 3000
            val accepted = workers.submit<Boolean> { server.accept().use { true } }
            val batch = DirectPingBatch(700, { name ->
                if (name == "held.example") {
                    parked.countDown()
                    try { dnsExit.await(5, TimeUnit.SECONDS) } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                }
                listOf(loopback)
            }, { Socket() }, isCancelled = { !lease.running() }, dnsTimeoutMillis = 5000L)
            try {
                val fast = workers.submit<String> {
                    batch.measure(DirectPingEndpoint("ok.example", server.localPort, listOf("ok")))
                        .also { result -> lease.accept { results["ok"] = result } }
                }
                val held = workers.submit<String> {
                    batch.measure(DirectPingEndpoint("held.example", server.localPort, listOf("held")))
                        .also { result -> lease.accept { results["held"] = result } }
                }
                assertTrue(parked.await(3, TimeUnit.SECONDS))
                assertTrue(fast.get(3, TimeUnit.SECONDS).endsWith("мс · TCP"))
                assertTrue(accepted.get(3, TimeUnit.SECONDS))
                lease.stop()
                assertNull(gate.begin())
                batch.close()
                assertEquals("Отменено", held.get(3, TimeUnit.SECONDS))
                workers.shutdown()
                assertTrue(workers.awaitTermination(3, TimeUnit.SECONDS))
                assertTrue(lease.flushCommitted { assertEquals(setOf("ok"), results.keys) })
                assertEquals(DirectScanGate.End.STOPPED, lease.finish())
                assertNotNull(gate.begin()?.also { it.finish() })
                println("DIAGNOSTIC_TCP_STOP_PASS real_tcp=1 held_dns=1 partial=1 late=0 joined=1")
            } finally {
                dnsExit.countDown()
                batch.close()
                workers.shutdownNow()
            }
        }
    }

    @Test fun duplicateFinishAndLateRetireCannotReleaseNextLease() {
        val gate = DirectScanGate()
        val a = gate.begin()!!
        assertEquals(DirectScanGate.End.COMPLETED, a.finish())
        val b = gate.begin()!!
        assertNull(a.finish())
        a.stop()
        a.retire()
        assertTrue(b.running())
        assertFalse(a.flushCommitted { fail("stale flush") })
        assertNull(gate.begin())
        assertEquals(DirectScanGate.End.COMPLETED, b.finish())
    }
}
