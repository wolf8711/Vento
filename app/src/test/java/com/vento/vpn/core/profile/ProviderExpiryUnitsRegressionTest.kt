package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test

class ProviderExpiryUnitsRegressionTest {
    private val client = VlessSubscriptionClient()

    @Test fun secondsAndMillisecondsHaveSameExpiry() {
        for (raw in listOf("1800000000", "1800000000000", "1800000000999")) {
            val info = client.parseUserInfo("upload=1;download=2;total=100;expire=$raw")
            assertEquals(1800000000L, info["expire"])
            assertEquals(1L, info["upload"])
            assertEquals(2L, info["download"])
            assertEquals(100L, info["total"])
        }
        assertEquals(1800000000L, client.parseUserInfo("expire=1800000000;expire=1800000000000")["expire"])
        assertTrue(client.parseUserInfo("0").isEmpty())
    }

    @Test fun conflictingOrOutOfRangeExpiryIsUnknownButQuotaRemains() {
        for (raw in listOf(
            "expire=1800000000;expire=1900000000",
            "expire=1800000000;expire=invalid",
            "expire=invalid;expire=1800000000",
            "expire=0;expire=1800000000",
            "expire=9223372036854775807",
            "expire=18446744073709551615",
            "expire=-1"
        )) {
            val info = client.parseUserInfo("upload=3;total=100;$raw")
            assertNull(raw, info["expire"])
            assertEquals(3L, info["upload"])
            assertEquals(100L, info["total"])
        }
    }
}
