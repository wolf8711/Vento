package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class VpnStatusRecoveryTest {
    @Test fun failedAttemptDoesNotReserveProbeCore() {
        assertEquals(RecoveredVpnState("failed", false), recoverVpnState("failed", true, true))
        assertFalse(vpnBlocksHeadlessProbe("failed", true, true))
        assertFalse(vpnBlocksHeadlessProbe("failed", true, false))
    }

    @Test fun deadServiceCannotBlockActionsAfterUpgrade() {
        for (state in listOf("connecting", "connected", "stopping")) {
            assertEquals(RecoveredVpnState("disconnected", false), recoverVpnState(state, true, false))
            assertFalse(vpnBlocksHeadlessProbe(state, true, false))
            assertTrue(vpnBlocksHeadlessProbe(state, true, true))
        }
    }

    @Test fun activeManualTransitionStillOwnsTheCore() {
        assertTrue(vpnBlocksHeadlessProbe("disconnected", true, true))
        assertFalse(vpnBlocksHeadlessProbe("disconnected", true, false))
        assertFalse(vpnBlocksHeadlessProbe("disconnected", false, true))
    }
}
