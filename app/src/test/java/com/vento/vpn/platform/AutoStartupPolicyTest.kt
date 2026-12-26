package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class AutoStartupPolicyTest {
    @Test fun fastStopsOnlyAfterVerifiedProxySuccessAndExactContinues() {
        assertFalse(shouldFinishAutoProbeSearch(true, null))
        assertFalse(shouldFinishAutoProbeSearch(true, 0))
        assertTrue(shouldFinishAutoProbeSearch(true, 15))
        assertFalse(shouldFinishAutoProbeSearch(false, 15))
    }

    @Test fun largeSubscriptionFirstWaveCoversWholeSourceAndRetainsEveryCandidate() {
        val candidates = (0 until 500).toList()
        val spread = spreadAutoTcpCandidates(candidates, 32, 0)
        assertEquals(candidates, spread.sorted())
        val firstWave = spread.take(32)
        assertTrue(firstWave.any { it < 32 })
        assertTrue(firstWave.any { it > 450 })
        val rotated = spreadAutoTcpCandidates(candidates, 32, 15)
        assertEquals(candidates, rotated.sorted())
        assertNotEquals(firstWave, rotated.take(32))
    }

    @Test fun quickEvidenceIsReturnedWithoutWaitingForBlockedDns() {
        val blocked = CountDownLatch(1)
        try {
            val start = System.nanoTime()
            val evidence = collectAutoTcpEvidence(listOf(1, 2), 2, 200, { false }) { candidate, _ ->
                if (candidate == 1) 42 else { blocked.await(5, TimeUnit.SECONDS); null }
            }
            val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
            assertEquals(listOf(42), evidence)
            assertTrue("bounded scan took ${elapsed}ms", elapsed < 1500)
        } finally { blocked.countDown() }
    }

    @Test fun cancellingScanDoesNotWaitForFullBudget() {
        val entered = CountDownLatch(1)
        val blocked = CountDownLatch(1)
        val cancelled = AtomicBoolean(false)
        val canceller = Thread {
            entered.await(2, TimeUnit.SECONDS)
            cancelled.set(true)
        }
        canceller.start()
        try {
            val start = System.nanoTime()
            val result = collectAutoTcpEvidence(listOf(1), 1, 5000, cancelled::get) { _: Int, _ ->
                entered.countDown()
                blocked.await(5, TimeUnit.SECONDS)
                1
            }
            assertTrue(result.isEmpty())
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 1500)
        } finally {
            blocked.countDown()
            canceller.join(2000)
        }
    }

    @Test fun allCompletedCandidatesRemainAvailableToRanking() {
        val candidates = (0 until 128).toList()
        val result = collectAutoTcpEvidence(candidates, 8, 2000, { false }) { candidate, _ -> candidate }
        assertEquals(candidates, result.sorted())
    }
}
