package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class SubscriptionRefreshFormatRegressionTest {
    @Test fun ordinaryRefreshReusesNativeWinnerAndNeverReusesOldImpersonatedClient() {
        val automatic = SubscriptionRequestIdentity.refreshCandidates("@auto", "@json", explicitMode = false)
        assertEquals("@json", automatic.first().value)
        val explicit = SubscriptionRequestIdentity.refreshCandidates("@auto", "@json", explicitMode = true)
        assertEquals("@vento", explicit.first().value)
        listOf("Happ/4.13.0", "INCY/4.0.8/android", "sing-box/1.14.7", "unknown").forEach { old ->
            assertEquals(explicit, SubscriptionRequestIdentity.refreshCandidates("@auto", old, explicitMode = false))
            assertEquals("@auto", SubscriptionRequestIdentity.normalizeMode(old))
        }
        assertEquals("@auto", SubscriptionRequestIdentity.normalizeMode("@compare"))
        assertEquals("@vento", SubscriptionRequestIdentity.normalizeMode("@vento"))
    }
    @Test fun ordinaryRefreshDoesNotRediscoverEveryFormatUnlessCatalogNeedsMigration() {
        val schema = com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA
        assertFalse(SubscriptionRequestIdentity.requiresFormatDiscovery(null, schema))
        assertTrue(SubscriptionRequestIdentity.requiresFormatDiscovery(null, schema - 1))
        assertTrue(SubscriptionRequestIdentity.requiresFormatDiscovery("@auto", schema))
        assertTrue(SubscriptionRequestIdentity.requiresFormatDiscovery("@json", schema))
    }
}
