package com.vento.vpn.platform

import org.junit.Assert.*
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

    @Test fun oldAndroidRegistersPassiveObserverWithoutRequestNetworkPermission() {
        for (api in 24..36) {
            val called = mutableListOf<String>()
            val mode = physicalObserverMode(api)
            val result = registerPhysicalNetworkObserver(mode,
                bestMatching = { called += "best" },
                passiveWithHandler = { called += "passive-handler" },
                passive = { called += "passive" })
            assertTrue(result.isSuccess)
            assertEquals(listOf(when {
                api >= 31 -> "best"
                api >= 26 -> "passive-handler"
                else -> "passive"
            }), called)
        }
    }

    @Test fun registrationFailureDoesNotFallBackToDifferentOrActiveRequest() {
        val expected = SecurityException("observer denied")
        val called = mutableListOf<String>()
        val result = registerPhysicalNetworkObserver(physicalObserverMode(30),
            bestMatching = { called += "best" },
            passiveWithHandler = { called += "passive-handler"; throw expected },
            passive = { called += "passive" })
        assertSame(expected, result.exceptionOrNull())
        assertEquals(listOf("passive-handler"), called)
    }

    @Test fun passiveRadioCallbackKeepsCurrentPhysicalDefaultAndRecoversAfterLoss() {
        val mode = physicalObserverMode(30)
        val preferred = callbackPreferredPhysicalNetwork(mode, "cellular")
        assertNull(preferred)
        assertEquals(listOf("wifi", "cellular"), PhysicalNetworkCandidateOrder.ordered(
            active = "vpn", current = "wifi", preferred = preferred,
            available = listOf("wifi", "cellular")))
        assertEquals(listOf("cellular"), PhysicalNetworkCandidateOrder.ordered(
            active = "vpn", current = "wifi", preferred = preferred,
            available = listOf("cellular")))
        assertEquals(listOf("cellular", "wifi"), PhysicalNetworkCandidateOrder.ordered(
            active = "cellular", current = "wifi", preferred = preferred,
            available = listOf("wifi", "cellular")))
        assertEquals("cellular", callbackPreferredPhysicalNetwork(physicalObserverMode(31), "cellular"))
    }
}
