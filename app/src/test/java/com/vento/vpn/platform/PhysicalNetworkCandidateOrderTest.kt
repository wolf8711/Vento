package com.vento.vpn.platform

import org.junit.Assert.assertEquals
import org.junit.Test

class PhysicalNetworkCandidateOrderTest {
    @Test
    fun activePhysicalNetworkTakesPriority() {
        assertEquals(
            listOf("wifi", "cellular"),
            PhysicalNetworkCandidateOrder.ordered(
                active = "wifi",
                current = "cellular",
                preferred = "cellular",
                available = listOf("cellular", "wifi")
            )
        )
    }

    @Test
    fun bestMatchingPhysicalCallbackSwitchesAwayFromStaleCurrentWhenVpnIsActive() {
        assertEquals(
            listOf("cellular", "wifi"),
            PhysicalNetworkCandidateOrder.ordered(
                active = "vpn",
                current = "wifi",
                preferred = "cellular",
                available = listOf("wifi", "cellular")
            )
        )
    }

    @Test
    fun keepsCurrentUpstreamWhenCallbackHasNoNewPhysicalCandidate() {
        assertEquals(
            listOf("wifi", "cellular"),
            PhysicalNetworkCandidateOrder.ordered(
                active = "vpn",
                current = "wifi",
                preferred = null,
                available = listOf("wifi", "cellular")
            )
        )
    }

    @Test
    fun lostCurrentNetworkIsNotSelectedAgain() {
        assertEquals(
            listOf("cellular"),
            PhysicalNetworkCandidateOrder.ordered(
                active = "vpn",
                current = "wifi",
                preferred = "cellular",
                available = listOf("cellular")
            )
        )
    }

    @Test
    fun preferredNetworkIsUsedWhenThereIsNoCurrentUpstream() {
        assertEquals(
            listOf("cellular", "wifi"),
            PhysicalNetworkCandidateOrder.ordered(
                active = "vpn",
                current = null,
                preferred = "cellular",
                available = listOf("wifi", "cellular")
            )
        )
    }
}
