package com.vento.vpn.platform

import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionRequestIdentityTest {
    @Test
    fun offersCurrentProviderCompatibleUserAgents() {
        val values = SubscriptionRequestIdentity.userAgentOptions().map { it.value }

        assertTrue(values.contains("INCY/4.0.8/android"))
        assertTrue(values.contains("mihomo/1.19.35"))
    }
}
