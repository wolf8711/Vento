package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class SubscriptionRefreshFormatRegressionTest {
    @Test fun ordinaryRefreshReusesKnownPreviousWinnerButExplicitModeDoesNot() {
        val known = SubscriptionRequestIdentity.userAgentOptions().first { it.label.startsWith("Happ") }
        val automatic = SubscriptionRequestIdentity.refreshCandidates("@auto", known.value, explicitMode = false)
        assertEquals(known.value, automatic.first().value)
        val explicit = SubscriptionRequestIdentity.refreshCandidates("@auto", known.value, explicitMode = true)
        assertFalse(explicit.any { it.value == known.value })
        val unknown = SubscriptionRequestIdentity.refreshCandidates("@auto", "unknown", explicitMode = false)
        assertEquals(explicit, unknown)
    }
}
