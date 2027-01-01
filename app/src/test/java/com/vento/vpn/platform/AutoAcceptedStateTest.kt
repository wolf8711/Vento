package com.vento.vpn.platform

import com.vento.vpn.core.profile.ProviderAutoGroupTarget
import org.junit.Assert.*
import org.junit.Test

class AutoAcceptedStateTest {
    private val group = ProviderAutoGroupTarget("auto", "fingerprint")
    private fun accepted(group: ProviderAutoGroupTarget? = null): Map<String, Any> = buildMap {
        put(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_CONNECTED)
        put(VentoVpnService.KEY_DESIRED, true)
        put(VentoVpnService.KEY_ACTIVE_PROFILE_ID, "server")
        put(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, "source")
        put(VentoVpnService.KEY_DESIRED_PROFILE_ID, "server")
        put(VentoVpnService.KEY_DESIRED_SOURCE_KEY, "source")
        if (group != null) {
            put(VentoVpnService.KEY_DESIRED_GROUP_TAG, group.tag)
            put(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT, group.fingerprint)
        }
    }

    @Test fun exactVerifiedGroupAndLeaf() {
        assertEquals(VentoVpnService.STATUS_CONNECTED, autoAcceptedState(accepted(), "server", "source", null, false))
        assertEquals(VentoVpnService.STATUS_CONNECTED, autoAcceptedState(accepted(group), "server", "source", group, false))
        assertNull(autoAcceptedState(accepted(group), "server", "source", null, false))
        assertNull(autoAcceptedState(accepted(), "server", "source", group, false))
    }

    @Test fun rejectMismatchedOrIncompleteAcceptedPublication() {
        val correct = accepted(group)
        val invalid = listOf(
            VentoVpnService.KEY_STATE to VentoVpnService.STATUS_FAILED,
            VentoVpnService.KEY_DESIRED to false,
            VentoVpnService.KEY_ACTIVE_PROFILE_ID to "other",
            VentoVpnService.KEY_ACTIVE_SOURCE_KEY to "other",
            VentoVpnService.KEY_DESIRED_PROFILE_ID to "other",
            VentoVpnService.KEY_DESIRED_SOURCE_KEY to "other",
            VentoVpnService.KEY_DESIRED_GROUP_TAG to "other",
            VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT to "other",
            VentoVpnService.KEY_ACTIVE_PROBE_SESSION_ID to "probe"
        )
        for ((key, value) in invalid) {
            assertNull(key, autoAcceptedState(correct + (key to value), "server", "source", group, false))
            if (key in correct) assertNull(key, autoAcceptedState(correct - key, "server", "source", group, false))
        }
        assertNull(autoAcceptedState(correct, null, "source", group, false))
        assertNull(autoAcceptedState(correct, "", "source", group, false))
    }

    @Test fun manualRollbackMustPreserveExactLogicalBinding() {
        val token = "binding"
        val manual = accepted() + mapOf(
            VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR to token,
            VentoVpnService.KEY_DESIRED_MANUAL_SELECTOR to token)
        assertEquals(VentoVpnService.STATUS_CONNECTED, autoAcceptedState(manual, "server", "source", null, false, token))
        assertNull(autoAcceptedState(manual, "server", "source", null, false))
        assertNull(autoAcceptedState(manual - VentoVpnService.KEY_DESIRED_MANUAL_SELECTOR, "server", "source", null, false, token))
        assertNull(autoAcceptedState(manual + (VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR to "other"), "server", "source", null, false, token))
        assertNull(autoAcceptedState(accepted(group) + manual, "server", "source", group, false, token))
    }

    @Test fun tunReadyOnlyForPreviouslyUnverifiedRollback() {
        val ready = accepted(group) + (VentoVpnService.KEY_STATE to VentoVpnService.STATUS_TUN_READY)
        assertNull(autoAcceptedState(ready, "server", "source", group, false))
        assertEquals(VentoVpnService.STATUS_TUN_READY, autoAcceptedState(ready, "server", "source", group, true))
        assertNull(autoAcceptedState(ready, "server", "other", group, true))
        assertEquals(VentoVpnService.STATUS_CONNECTED, autoAcceptedState(accepted(group), "server", "source", group, true))
    }
}
