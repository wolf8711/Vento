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

    @Test fun rejectedUndispatchedCommandCannotOverwriteLiveOrDesiredSession() {
        for (state in listOf("disconnected", "failed", "connecting", "connected", "tun_ready", "stopping")) {
            for (desired in listOf(false, true)) for (live in listOf(false, true)) {
                assertEquals(!desired && !live && state in setOf("disconnected", "failed"),
                    canRecordUnstartedCommandFailure(state, desired, live))
            }
        }
        assertFalse(canRecordUnstartedCommandFailure("unknown", false, false))
    }

    @Test fun delayedDuplicateStatusDoesNotOverrideOptimisticUiOrTerminalStop() {
        val observer = VpnUiStatusObserver()
        val disconnected = PersistedVpnUiStatus("disconnected", "VPN остановлен", 1)
        val connecting = PersistedVpnUiStatus("connecting", "Подключение", 2)
        val stopping = PersistedVpnUiStatus("stopping", "Отключение", 3)
        val stopped = PersistedVpnUiStatus("disconnected", "VPN остановлен", 4)
        assertEquals(disconnected, observer.accept(disconnected))
        // UI has just requested CONNECTING: the delayed same old event must
        // not reset it before the service publishes a new persisted snapshot.
        assertNull(observer.accept(disconnected))
        assertEquals(connecting, observer.accept(connecting))
        // User then requests STOPPING; ignore duplicates of CONNECTING.
        assertNull(observer.accept(connecting))
        assertEquals(stopping, observer.accept(stopping))
        assertEquals(stopped, observer.accept(stopped))
        // Even a delayed STOPPING broadcast is only a wake-up hint: its
        // handler reads the current stopped snapshot, which is a duplicate.
        assertNull(observer.accept(stopped))
    }
}
