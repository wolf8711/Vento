package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class NetworkMonitorOwnershipTest {
    @Test fun obsoleteResetCannotUseReplacementAction() {
        val gate = NetworkMonitorOwnership()
        val old = Any()
        val current = Any()
        val calls = mutableListOf<String>()
        gate.begin(old) { calls += "old" }
        val ticket = gate.schedule()!!
        gate.begin(current) { calls += "new" }
        assertFalse(gate.owns(old))
        assertTrue(gate.owns(current))
        assertNull(gate.take(ticket))
        gate.take(gate.schedule()!!)!!.invoke()
        assertEquals(listOf("new"), calls)
    }

    @Test fun debouncedResetIsOneUseAndObsoleteTicketCannotConsumeNewOne() {
        val gate = NetworkMonitorOwnership()
        var calls = 0
        gate.begin(Any()) { calls++ }
        val first = gate.schedule()!!
        val second = gate.schedule()!!
        assertNull(gate.take(first))
        gate.take(second)!!.invoke()
        assertNull(gate.take(second))
        assertEquals(1, calls)
    }

    @Test fun delayedCloseDoesNotClearReplacementAndClaimedActionStaysBound() {
        val gate = NetworkMonitorOwnership()
        val old = Any()
        val current = Any()
        val calls = mutableListOf<String>()
        gate.begin(old) { calls += "old" }
        val claimed = gate.take(gate.schedule()!!)!!
        gate.begin(current) { calls += "new" }
        val ticket = gate.schedule()!!
        if (gate.owns(old)) gate.clear()
        claimed()
        gate.take(ticket)!!.invoke()
        assertEquals(listOf("old", "new"), calls)
        if (gate.owns(current)) gate.clear()
        assertNull(gate.schedule())
    }

    @Test fun retiredOrActionlessMonitorCannotDispatchReset() {
        val gate = NetworkMonitorOwnership()
        val owner = Any()
        gate.begin(owner) { error("retired") }
        val retired = gate.schedule()!!
        gate.clear()
        assertNull(gate.take(retired))
        gate.begin(owner, null)
        assertTrue(gate.owns(owner))
        assertNull(gate.schedule())
    }
}
