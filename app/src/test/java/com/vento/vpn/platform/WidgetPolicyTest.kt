package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class WidgetPolicyTest {
    @Test fun exactRenderedClickAllowed() {
        assertTrue(widgetClickAllowed("capability", "capability", "stamp", "stamp", true))
    }
    @Test fun noForgedOrReplay() {
        assertFalse(widgetClickAllowed("capability", "forged", "stamp", "stamp", true))
        assertFalse(widgetClickAllowed(null, "capability", "stamp", "stamp", true))
        assertFalse(widgetClickAllowed("", "", "stamp", "stamp", true))
    }
    @Test fun staleSelectionOrGenerationAndLockedScreenReject() {
        assertFalse(widgetClickAllowed("capability", "capability", "old-stamp", "new-stamp", true))
        assertFalse(widgetClickAllowed("capability", "capability", "stamp", "stamp", false))
    }
    @Test fun exactSelectedPayloadAndLiveIncarnationBindTheClick() {
        val fields = listOf("tun_ready", 5L, "same-profile-identity")
        val first = widgetFingerprint(true, "epoch-A", "raw-config-A", QuickTileAction.STOP, fields)
        assertEquals(first, widgetFingerprint(true, "epoch-A", "raw-config-A", QuickTileAction.STOP, fields))
        assertNotEquals(first, widgetFingerprint(true, "epoch-A", "raw-config-B", QuickTileAction.STOP, fields))
        assertNotEquals(first, widgetFingerprint(true, "epoch-B", "raw-config-A", QuickTileAction.STOP, fields))
        assertNotEquals(first, widgetFingerprint(true, "epoch-A", "raw-config-A", QuickTileAction.START, fields))
        assertNotEquals(first, widgetFingerprint(true, "epoch-A", "raw-config-A", QuickTileAction.STOP, listOf("tun_ready", 6L, "same-profile-identity")))
    }
    @Test fun unverifiedIsNotVerifiedAndTransitionCannotToggle() {
        val ready = quickTileState("tun_ready", true, true, false)
        assertEquals("Туннель, без проверки", ready.label)
        assertEquals(QuickTileAction.STOP, ready.action)
        assertEquals(QuickTileAction.OPEN, quickTileState("stopping", true, false, false).action)
        assertEquals(QuickTileAction.OPEN, quickTileState("connected", true, true, true).action)
        assertEquals("Отключено", quickTileState("connected", false, false, false).label)
    }
}
