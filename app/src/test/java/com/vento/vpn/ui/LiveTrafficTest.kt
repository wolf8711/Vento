package com.vento.vpn.ui

import org.junit.Assert.*
import org.junit.Test

class LiveTrafficTest {
    @Test fun usesElapsedTimeAndDiscardsStaleOrIncomparableReadings() {
        val a = TrafficSample("tun0", 10_000, 30_000, 2000)
        val b = TrafficSample("tun0", 13_000, 36_000, 3500)
        assertEquals(2000L to 4000L, rateSince(a,b))
        assertEquals(0L to 0L, rateSince(a,a.copy(time = 3500)))
        assertNull(rateSince(null,b))
        assertNull(rateSince(a,b.copy(name = "Android UID 1000")))
        assertNull(rateSince(a,b.copy(rx = 0)))
        assertNull(rateSince(a,b.copy(time = 9000)))
        assertNull(rateSince(a,a))
    }
}
