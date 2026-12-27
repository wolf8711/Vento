package com.vento.vpn.platform

import org.junit.Assert.assertEquals
import org.junit.Test

class SubscriptionIntervalsTest {
    @Test fun providerModeFollowsUpdatesAndCanBeRestored() {
        assertEquals(6L, refreshIntervalHours(null, false, 24))
        assertEquals(2L, refreshIntervalHours(2, false, 24))
        assertEquals(24L, refreshIntervalHours(2, true, 24))
        assertEquals(720L, refreshIntervalHours(1000, false, 24))
        assertEquals(6L, refreshIntervalHours(0, false, 24))
    }
    @Test fun noImmediateDownloadAfterFreshImportOrManualRefresh() {
        val now = 100_000_000L
        assertEquals(6L * 3_600_000L, refreshDelayMillis(now, now, 6))
        assertEquals(3_600_000L, refreshDelayMillis(now, now - 3_600_000L, 2))
        assertEquals(0L, refreshDelayMillis(now, now - 2 * 3_600_000L, 2))
        assertEquals(0L, refreshDelayMillis(now, 0L, 2))
        assertEquals(0L, refreshDelayMillis(now, now + 10_000L, 2))
    }
}
