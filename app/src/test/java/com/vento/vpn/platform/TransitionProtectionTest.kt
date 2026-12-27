package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class TransitionProtectionTest {
    @Test fun defaultGuardBlocksActiveSwitchWhenSystemLockdownIsNotConfirmed() {
        assertTrue(TransitionProtection.DEFAULT_ENABLED)
        assertTrue(TransitionProtection.shouldBlock(true, true, false))
        assertFalse(TransitionProtection.shouldBlock(true, true, true))
        assertFalse(TransitionProtection.shouldBlock(true, false, false))
    }

    @Test fun pendingStartAndActiveUnverifiedTunnelAreProtectedFromImplicitStopStart() {
        listOf("connecting", "connected", "tun_ready", "stopping").forEach { state ->
            assertTrue(state, TransitionProtection.activeOrPending(state))
            assertTrue(TransitionProtection.shouldBlock(TransitionProtection.activeOrPending(state), true, false))
        }
    }

    @Test fun firstManualAndAutoFromOffOrFailureAreNotProhibitedByTransitionGuard() {
        listOf(null, "disconnected", "failed").forEach { state ->
            assertFalse(TransitionProtection.activeOrPending(state))
            assertFalse(TransitionProtection.shouldBlock(TransitionProtection.activeOrPending(state), true, false))
        }
    }
}
