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
}
