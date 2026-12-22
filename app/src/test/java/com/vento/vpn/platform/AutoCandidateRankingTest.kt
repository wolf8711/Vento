package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class AutoCandidateRankingTest {
    private val manual = AutoCandidateEvidence("old-manual", false, 150, 40, true, 30)
    private val faster = AutoCandidateEvidence("new-fast", false, 30, null, false, null)
    private val udp = AutoCandidateEvidence("udp", true, null, null, false, null)

    @Test fun previousManualCacheDoesNotOverrideCurrentUrlTest() {
        val candidates = listOf(manual, faster, udp)
        assertEquals(listOf("new-fast", "udp", "old-manual"),
            autoProbeShortlist(candidates, 3).map { it.identity })
        val order = autoAttemptOrder(candidates, mapOf("old-manual" to 140L, "new-fast" to 45L, "udp" to 55L))
        assertEquals(listOf("new-fast", "udp", "old-manual"), order)
    }

    @Test fun sameServerMayWinOnlyIfItsFreshTestIsBest() {
        assertEquals("old-manual",
            autoAttemptOrder(listOf(faster, manual), mapOf("old-manual" to 20L, "new-fast" to 60L)).first())
    }

    @Test fun failedOrUnavailableHeadlessTestNeverDeletesCandidate() {
        val result = autoAttemptOrder(listOf(manual, faster, udp), mapOf("old-manual" to null))
        assertEquals(setOf(manual.identity, faster.identity, udp.identity), result.toSet())
        assertEquals("old-manual", result.last())
    }

    @Test fun udpIsNotTreatedAsTcpFailure() {
        assertTrue(isUdpAutoProtocol("Hysteria+"))
        assertTrue(isUdpAutoProtocol("Hysteria2"))
        assertTrue(isUdpAutoProtocol("WireGuard"))
        assertFalse(isUdpAutoProtocol("VLESS"))
        assertTrue(autoProbeShortlist(listOf(manual, faster, udp), 2).any { it.udp })
    }
}
