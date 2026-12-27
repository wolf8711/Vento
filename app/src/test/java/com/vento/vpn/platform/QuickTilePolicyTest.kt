package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class QuickTilePolicyTest {
    @Test fun activeManualTunnelCanStopButProbeCannot() {
        assertEquals(QuickTileAction.STOP, quickTileState("connected", true, true, false).action)
        assertTrue(quickTileState("tun_ready", true, true, false).active)
        assertEquals(QuickTileAction.OPEN, quickTileState("connected", true, true, true).action)
        assertFalse(quickTileState("connected", true, true, true).active)
    }
    @Test fun staleStatusAndTransitionsNeverClaimConnectedOrReverseAction() {
        assertFalse(quickTileState("connected", false, false, false).active)
        assertEquals(QuickTileAction.START, quickTileState("disconnected", false, false, false).action)
        assertEquals(QuickTileAction.OPEN, quickTileState("connecting", false, true, false).action)
        assertEquals(QuickTileAction.OPEN, quickTileState("connecting", true, true, false).action)
        assertEquals(QuickTileAction.OPEN, quickTileState("stopping", true, false, false).action)
        assertEquals(QuickTileAction.OPEN, quickTileState("connected", true, false, false).action)
    }
    @Test fun serviceDestroyRefreshesListeningTileWithoutPreferenceChange() {
        val observers = QuickTileLifecycleObservers()
        var live = true
        var latest = quickTileState("disconnected", live, false, false)
        val observe: () -> Unit = { latest = quickTileState("disconnected", live, false, false) }
        val failing: () -> Unit = { error("SystemUI went away") }
        observers.add(failing)
        observers.add(observe)
        assertEquals(QuickTileAction.OPEN, latest.action)
        live = false
        observers.changed()
        assertEquals("Отключено", latest.label)
        assertEquals(QuickTileAction.START, latest.action)
        assertFalse(latest.active)
        observers.remove(observe)
        live = true
        observers.changed()
        assertEquals(QuickTileAction.START, latest.action)
    }
    @Test fun ticketRejectsExternalAndRepeatedIntents() {
        val gate = QuickTileTicketGate({ 100L }) { "internal" }
        assertNull(gate.consume("internal"))
        val ticket = gate.issue(QuickTileAction.STOP)
        assertNull(gate.consume("forged"))
        assertEquals(QuickTileAction.STOP, gate.consume(ticket))
        assertNull(gate.consume(ticket))
    }
    @Test fun lateTicketAndSupersededTicketCannotChangeVpn() {
        var time = 0L
        var token = 0
        val gate = QuickTileTicketGate({ time }) { (++token).toString() }
        val old = gate.issue(QuickTileAction.START)
        val current = gate.issue(QuickTileAction.STOP)
        assertNull(gate.consume(old))
        assertEquals(QuickTileAction.STOP, gate.consume(current))
        val expired = gate.issue(QuickTileAction.START)
        time = 30_001L
        assertNull(gate.consume(expired))
    }
}
