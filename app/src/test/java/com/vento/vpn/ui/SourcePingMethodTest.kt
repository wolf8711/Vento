package com.vento.vpn.ui

import org.junit.Assert.*
import org.junit.Test

class SourcePingMethodTest {
    @Test fun inheritLegacyAndLocalGroupsWithoutChangingGlobal() {
        for (global in SourcePingMethodPrefs.methods) {
            assertEquals(global, SourcePingMethodPrefs.resolve(global, null, true))
            assertEquals(global, SourcePingMethodPrefs.resolve(global, "invalid", true))
            assertEquals(global, SourcePingMethodPrefs.resolve(global, "proxy_head", false))
            assertEquals("proxy_head", SourcePingMethodPrefs.resolve(global, "proxy_head", true))
        }
        assertEquals("tcp", SourcePingMethodPrefs.resolve("bad", null, true))
        assertEquals("icmp", SourcePingMethodPrefs.resolve("tcp", "icmp", true))
    }

    @Test fun distinctProviderKeysDoNotExposeSubscriptionTokens() {
        val a = SourcePingMethodPrefs.key("https://fixture.invalid/sub/Aa")
        val b = SourcePingMethodPrefs.key("https://fixture.invalid/sub/BB")
        assertNotEquals(a, b)
        assertTrue(a.matches(Regex("source_ping_method_[a-f0-9]{32}")))
        assertTrue(b.matches(Regex("source_ping_method_[a-f0-9]{32}")))
    }

    @Test fun sameIdentityRetainsExactMethodMeasurementsWithoutAliasing() {
        val tcp = ListPingHistory().withMeasurements("tcp", mapOf("same" to "50 мс · TCP"), mapOf("same" to 10L))
        val head = tcp.withMeasurements("proxy_head", mapOf("same" to "80 мс · HEAD"), mapOf("same" to 20L))
        val get = head.withMeasurements("proxy_get", mapOf("same" to "70 мс · GET"), mapOf("same" to 30L))
        assertEquals("50 мс · TCP", get.labels["tcp"]?.get("same"))
        assertEquals("80 мс · HEAD", get.labels["proxy_head"]?.get("same"))
        assertEquals("70 мс · GET", get.labels["proxy_get"]?.get("same"))
        assertNull(get.labels["icmp"])
        assertEquals(20L, get.times["proxy_head"]?.get("same"))
        assertNull(head.labels["proxy_get"])
        assertThrows(IllegalArgumentException::class.java) {
            get.withMeasurements("tcp", mapOf("wrong" to "1 мс"), emptyMap())
        }
    }
}
