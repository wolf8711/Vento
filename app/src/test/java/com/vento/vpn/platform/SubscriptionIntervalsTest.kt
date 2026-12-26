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
}
