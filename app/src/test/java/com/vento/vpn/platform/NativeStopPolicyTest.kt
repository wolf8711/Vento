package com.vento.vpn.platform

import org.junit.Assert.assertEquals
import org.junit.Test

class NativeStopPolicyTest {
    @Test fun manualStopOverridesQueuedStart() {
        assertEquals(NativeStopNext.STOP, nativeStopNext(true, true, false))
    }
    @Test fun manualStartOverridesReconnectAndProbeFailure() {
        assertEquals(NativeStopNext.RESTART_MANUAL, nativeStopNext(false, true, true))
        assertEquals(NativeStopNext.RESTART_MANUAL, nativeStopNext(false, true, false))
    }
    @Test fun temporaryProbeNeverReconnectsItself() {
        assertEquals(NativeStopNext.PROBE_FAILED, nativeStopNext(false, false, true))
    }
    @Test fun ordinaryUnexpectedStopCanReconnectAfterCleanup() {
        assertEquals(NativeStopNext.RECONNECT, nativeStopNext(false, false, false))
    }

    @Test fun failedSocketProtectionNeverReconnectsAutomatically() {
        assertEquals(NativeStopNext.PROTECTION_FAILED, nativeStopNext(false, false, false, true))
        assertEquals(NativeStopNext.PROTECTION_FAILED, nativeStopNext(false, false, true, true))
        assertEquals(NativeStopNext.STOP, nativeStopNext(true, false, false, true))
        assertEquals(NativeStopNext.RESTART_MANUAL, nativeStopNext(false, true, false, true))
    }
    @Test fun startupFailureDoesNotReconnectAndHonorsExplicitCommands() {
        for (probe in listOf(false, true)) {
            assertEquals(NativeStopNext.STARTUP_FAILED, nativeStopNext(false, false, probe, startupFailed = true))
            assertEquals(NativeStopNext.STOP, nativeStopNext(true, true, probe, startupFailed = true))
            assertEquals(NativeStopNext.RESTART_MANUAL, nativeStopNext(false, true, probe, startupFailed = true))
        }
        assertEquals(NativeStopNext.PROTECTION_FAILED,
            nativeStopNext(false, false, false, protectionFailed = true, startupFailed = true))
    }
}
