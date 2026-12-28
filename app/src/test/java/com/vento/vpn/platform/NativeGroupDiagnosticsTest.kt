package com.vento.vpn.platform

import com.vento.vpn.core.profile.SimpleProxyProfile
import org.junit.Assert.*
import org.junit.Test

class NativeGroupDiagnosticsTest {
    private val members = listOf("192.0.2.1", "192.0.2.2").map {
        NativeProviderGroupPlan.Member(SimpleProxyProfile("socks", it, 1080, it), "source", null)
    }
    private val plan = NativeProviderGroupPlan.create("source", "AUTO", NativeProviderGroupPlan.Mode.FAILOVER, members)
    private fun session() = NativeGroupDiagnostics(17L, plan)
    private fun tuple(port: Int = 35401) =
        checkNotNull(NativeGroupDiagnostics.parseTuple("198.18.47.1:$port", "198.51.100.1:443"))

    @Test fun onlyNumericIpv4EndpointsAndExactPorts() {
        assertEquals(35401, tuple().sourcePort)
        assertEquals(443, tuple().targetPort)
        for (invalid in listOf("localhost:443", "192.0.2.1%eth0:443", "192.0.2.1:0",
            "192.0.2.1:65536", "192.0.2.1:+443", "192.0.2.1:0443", "192.00.2.1:443",
            "192.0.2.1: 443", "[2001:db8::1]:443", "2001:db8::1:443", "192.0.2.1")) {
            assertNull(invalid, NativeGroupDiagnostics.parseTuple(invalid, "198.51.100.1:443"))
            assertNull(invalid, NativeGroupDiagnostics.parseTuple("198.18.47.1:35401", invalid))
        }
    }

    @Test fun readinessAndGenerationInvalidation() {
        val s = session()
        assertFalse(s.expect(tuple()))
        assertFalse(s.awaitReady(1))
        assertFalse(s.acceptBatch(true))
        assertTrue(s.awaitReady(1))
        assertTrue(s.expect(tuple()))
        assertFalse(s.expect(tuple()))
        assertTrue(s.acceptBatch(false))
        assertFalse(s.acceptBatch(true))
        assertEquals("unexpected stream reset", s.error)
        assertFalse(s.expect(tuple(35402)))
        assertNull(s.awaitClosed(tuple()))
        assertFalse(s.awaitReady(1))
    }

    @Test fun streamOrderAndDisconnectHaveNoRecoveryWithinGeneration() {
        val s = session()
        assertFalse(s.acceptBatch(false))
        assertEquals("missing initial reset", s.error)
        assertFalse(s.acceptBatch(true))
        assertFalse(s.awaitReady(1))
        val next = session()
        next.acceptBatch(true)
        assertTrue(next.expect(tuple()))
        next.disconnected("private native error")
        assertEquals("disconnected", next.error)
        assertFalse(next.expect(tuple(35402)))
        assertNull(next.awaitClosed(tuple()))
        assertFalse(next.awaitReady(1))
    }

    @Test fun stopBeforeSnapshotReleasesWaiterButNeverBecomesReady() {
        val s = session()
        s.stop()
        assertFalse(s.awaitReady(1))
        assertFalse(s.acceptBatch(true))
        assertFalse(s.expect(tuple()))
        s.disconnected("ignored")
        assertNull(s.error)
        assertNull(s.awaitClosed(tuple()))
    }
}
