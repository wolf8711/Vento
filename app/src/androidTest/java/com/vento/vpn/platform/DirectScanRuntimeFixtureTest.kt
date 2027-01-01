package com.vento.vpn.platform

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Real Android socket and exact process-wide diagnostics lane, no physical user device. */
@RunWith(AndroidJUnit4::class)
class DirectScanRuntimeFixtureTest {
    @Test fun stopJoinsActualWorkerAndReopenCannotPublishLateRows() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        assertTrue(Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable", InstrumentationRegistry.getArguments().getString("fixture"))
        val cm = instrumentation.targetContext.getSystemService(ConnectivityManager::class.java)
        fun noVpn() = cm.allNetworks.none {
            cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
        assertTrue(noVpn())
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val lease = diagnosticDirectScanGate.begin()!!
        val held = CountDownLatch(1)
        val exit = CountDownLatch(1)
        val results = linkedMapOf<String,String>()
        val pool = Executors.newFixedThreadPool(3)
        ServerSocket(0, 1, loopback).use { server ->
            server.soTimeout = 4000
            val accepted = pool.submit<Boolean> { server.accept().use { true } }
            val batch = DirectPingBatch(700, { name ->
                if (name == "held.fixture") {
                    held.countDown()
                    try { exit.await(8, TimeUnit.SECONDS) } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                }
                listOf(loopback)
            }, { Socket() }, isCancelled = { !lease.running() }, dnsTimeoutMillis = 8000L)
            try {
                val complete = pool.submit<String> {
                    batch.measure(DirectPingEndpoint("ok.fixture", server.localPort, listOf("ok")))
                        .also { result -> lease.accept { results["ok"] = result } }
                }
                val unfinished = pool.submit<String> {
                    batch.measure(DirectPingEndpoint("held.fixture", server.localPort, listOf("held")))
                        .also { result -> lease.accept { results["held"] = result } }
                }
                assertTrue(held.await(4, TimeUnit.SECONDS))
                assertTrue(complete.get(4, TimeUnit.SECONDS).endsWith("мс · TCP"))
                assertTrue(accepted.get(4, TimeUnit.SECONDS))
                lease.stop()
                assertFalse(lease.running())
                assertNull(diagnosticDirectScanGate.begin())
                batch.close()
                assertEquals("Отменено", unfinished.get(4, TimeUnit.SECONDS))
                pool.shutdown()
                assertTrue(pool.awaitTermination(4, TimeUnit.SECONDS))
                assertTrue(lease.flushCommitted { assertEquals(setOf("ok"), results.keys) })
                assertEquals(DirectScanGate.End.STOPPED, lease.finish())
                val reopened = diagnosticDirectScanGate.begin()!!
                try {
                    assertFalse(lease.accept { fail("old generation wrote to the new scan") })
                    assertNull(lease.finish())
                    assertTrue(reopened.running())
                    reopened.retire()
                    assertFalse(reopened.flushCommitted { fail("disposed screen flushed results") })
                    assertNull(diagnosticDirectScanGate.begin())
                    assertEquals(DirectScanGate.End.RETIRED, reopened.finish())
                } finally { reopened.finish() }
                assertTrue(noVpn())
                Log.i("DirectScanRuntimeFixture", "DIAGNOSTIC_TCP_ANDROID_PASS real_tcp=1 held_dns=1 partial=1 late=0 joined=1 reopen=1 vpn_started=0")
            } finally {
                exit.countDown()
                batch.close()
                pool.shutdownNow()
                lease.retire()
                lease.finish()
            }
        }
    }
}
