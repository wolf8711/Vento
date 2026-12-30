package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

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
            val evidence = collectAutoTcpEvidence(listOf(1, 2), 2, 750, { false }) { candidate, _ ->
                if (candidate == 1) 42 else { blocked.await(5, TimeUnit.SECONDS); null }
            }
            val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
            assertEquals(listOf(42), evidence)
            assertTrue("bounded scan took ${elapsed}ms", elapsed < 2500)
        } finally { blocked.countDown() }
    }

    @Test fun completedEvidenceSurvivesCollectorSchedulingDelayButLateResultsDoNot() {
        val now = AtomicLong(0)
        val collector = Thread.currentThread()
        val calls = AtomicInteger()
        val secondEntered = CountDownLatch(1)
        val blocked = CountDownLatch(1)
        try {
            val evidence = collectAutoTcpEvidence(listOf(1, 2), 1, 100, {
                // Initial check, two submissions, then the collector loop.
                // One worker entering candidate 2 proves the first result is queued.
                if (Thread.currentThread() === collector && calls.incrementAndGet() == 4) {
                    check(secondEntered.await(5, TimeUnit.SECONDS))
                    now.set(TimeUnit.MILLISECONDS.toNanos(101))
                }
                false
            }, now::get) { candidate, _ ->
                if (candidate == 1) 42 else {
                    secondEntered.countDown()
                    blocked.await(5, TimeUnit.SECONDS)
                    99
                }
            }
            assertEquals(listOf(42), evidence)
        } finally { blocked.countDown() }

        now.set(0)
        val late = collectAutoTcpEvidence(listOf(1), 1, 100, { false }, now::get) { _, _ ->
            now.set(TimeUnit.MILLISECONDS.toNanos(101))
            99
        }
        assertTrue(late.isEmpty())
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

