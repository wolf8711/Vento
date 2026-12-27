package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test

class ProfileSnapshotCacheTest {
    @Test fun samePayloadIsParsedOnceAndEveryChangedPayloadInvalidates() {
        val cache = ProfileSnapshotCache<List<String>>()
        var reads = 0
        fun get(payload: String) = cache.getOrRead(payload) { reads++; payload.split(",") }
        assertNull(cache.peek("a,b"))
        assertEquals(listOf("a", "b"), get("a,b"))
        assertEquals(listOf("a", "b"), get("a,b"))
        assertEquals(1, reads)
        assertNull(cache.peek("b,a"))
        assertEquals(listOf("b", "a"), get("b,a"))
        assertEquals(2, reads)
        assertEquals(listOf("b", "a"), cache.peek("b,a"))
        assertEquals(listOf("a", "b"), get("a,b"))
        assertEquals(3, reads)
    }
}
