package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class VpnRequestNetworkPolicyTest {
    @Test fun backgroundDirectPingRequiresTerminalStateNoIntentAndNoVpn() {
        val terminal = listOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)
        val active = listOf(VentoVpnService.STATUS_CONNECTING, VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_TUN_READY, VentoVpnService.STATUS_STOPPING, null)
        terminal.forEach { state ->
            assertTrue(directBackgroundAllowed(state, false, false))
            assertFalse(directBackgroundAllowed(state, true, false))
            assertFalse(directBackgroundAllowed(state, false, true))
        }
        active.forEach { state -> assertFalse(directBackgroundAllowed(state, false, false)) }
    }

    @Test fun disconnectedHandoverKeepsBackgroundTrafficFailClosedEvenWithNoVisibleVpn() {
        // Android lockdown protects ordinary client UIDs, but the VPN provider
        // UID can still have physical network access while the old TUN is gone.
        // An explicit protected handover is therefore not a normal OFF state.
        listOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED).forEach { state ->
            assertFalse(directBackgroundAllowed(state, false, false, handover = true))
            assertTrue(subscriptionRequiresVpn(state, false, handover = true))
            // Terminal handover cleanup restores the normal OFF policy.
            assertTrue(directBackgroundAllowed(state, false, false, handover = false))
            assertFalse(subscriptionRequiresVpn(state, false, handover = false))
        }
    }

    @Test fun subscriptionMustUseOwnVpnFromStartIntentUntilStopped() {
        listOf(VentoVpnService.STATUS_CONNECTING, VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_TUN_READY, VentoVpnService.STATUS_STOPPING, null)
            .forEach { state -> assertTrue(subscriptionRequiresVpn(state, false)) }
        listOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED).forEach { state ->
            assertFalse(subscriptionRequiresVpn(state, false))
            assertTrue(subscriptionRequiresVpn(state, true))
        }
    }
}
