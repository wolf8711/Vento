package com.vento.vpn.platform

import com.vento.vpn.core.routing.AppRoutingMode
import org.junit.Assert.*
import org.junit.Test

class StartupVerificationPolicyTest {
    @Test fun manualRetainsTunWithoutInternetButAutoRequiresProof() {
        assertTrue(acceptStartedTun(requireVerified = false, verified = false))
        assertTrue(acceptStartedTun(requireVerified = false, verified = true))
        assertFalse(acceptStartedTun(requireVerified = true, verified = false))
        assertTrue(acceptStartedTun(requireVerified = true, verified = true))
    }

    @Test fun perAppExclusionDoesNotChangeRoutingOrPermitDirectVerification() {
        val own = "com.vento.vpn"
        assertFalse(probeAppExcluded(AppRoutingMode.ALL, emptySet(), own))
        assertTrue(probeAppExcluded(AppRoutingMode.INCLUDE, setOf("browser"), own))
        assertFalse(probeAppExcluded(AppRoutingMode.INCLUDE, setOf(own, "browser"), own))
        assertTrue(probeAppExcluded(AppRoutingMode.EXCLUDE, setOf(own), own))
        assertFalse(probeAppExcluded(AppRoutingMode.EXCLUDE, setOf("browser"), own))
    }

    @Test fun unverifiedActiveTunBlocksHeadlessProbesAndRecoversAfterProcessDeath() {
        assertTrue(vpnBlocksHeadlessProbe("tun_ready", true, true))
        assertEquals(RecoveredVpnState("tun_ready", true), recoverVpnState("tun_ready", true, true))
        assertEquals(RecoveredVpnState("disconnected", false), recoverVpnState("tun_ready", true, false))
        assertFalse(vpnBlocksHeadlessProbe("tun_ready", true, false))
    }
}
