package com.vento.vpn.platform

import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.*
import org.junit.Test

class AutoRunRegistryTest {
    @Test fun onlyOneProcessOwnerAndStaleCommandsCannotAffectNextOwner() {
        val registry = AutoRunRegistry()
        val firstFlag = AtomicBoolean(false)
        val first = requireNotNull(registry.acquire(firstFlag, scoped = true))
        assertTrue(registry.state.value.busy)
        assertTrue(registry.state.value.scoped)
        assertNull(registry.acquire(AtomicBoolean(false), scoped = false))
        assertFalse(firstFlag.get())
        assertTrue(registry.mayStart(first.id))
        assertTrue(registry.mayStop(first.id))
        registry.revoke()
        assertTrue(firstFlag.get())
        assertTrue(registry.state.value.busy)
        assertFalse(registry.mayStart(first.id))
        assertFalse(registry.mayStop(first.id))
        assertNull(registry.acquire(AtomicBoolean(false), scoped = false))
        assertTrue(registry.release(first, "old"))
        val second = requireNotNull(registry.acquire(AtomicBoolean(false), scoped = false))
        assertFalse(registry.mayStart(first.id))
        assertFalse(registry.mayStop(first.id))
        registry.release(first, "stale")
        assertTrue(registry.mayStart(second.id))
        assertTrue(registry.mayStop(second.id))
        assertFalse(registry.state.value.scoped)
    }

    @Test fun cancellationClosesStartButRetainsOwnedCleanupAndLateWinnerFence() {
        val registry = AutoRunRegistry()
        val lease = requireNotNull(registry.acquire(AtomicBoolean(false), scoped = false))
        registry.progress(lease, "checking")
        assertEquals("checking", registry.state.value.message)
        assertTrue(registry.cancel("cancelled"))
        assertFalse(registry.mayStart(lease.id))
        assertTrue(registry.mayStop(lease.id))
        registry.progress(lease, "stale progress")
        assertEquals("cancelled", registry.state.value.message)
        assertFalse(registry.release(lease, "winner", successRequiresCleanup = true))
        assertTrue(registry.busy())
        assertTrue(registry.mayStop(lease.id))
        assertTrue(registry.release(lease, "stopped"))
        assertFalse(registry.busy())
        assertEquals("stopped", registry.state.value.message)
        assertFalse(registry.mayStop(lease.id))
        assertFalse(registry.cancel("late"))
    }
    @Test fun winnerMetadataCannotRunUnderRevokedOrReleasedAuthority() {
        val registry = AutoRunRegistry()
        val lease = requireNotNull(registry.acquire(AtomicBoolean(false), scoped = true))
        var persisted = 0
        assertTrue(registry.withStartAuthority(lease) { persisted++; true })
        assertEquals(1, persisted)
        registry.revoke()
        assertFalse(registry.withStartAuthority(lease) { persisted++; true })
        assertTrue(registry.release(lease, "revoked"))
        val next = requireNotNull(registry.acquire(AtomicBoolean(false), scoped = false))
        assertFalse(registry.withStartAuthority(lease) { persisted++; true })
        assertTrue(registry.cancel("cancelled"))
        assertFalse(registry.withStartAuthority(next) { persisted++; true })
        assertEquals(1, persisted)
    }
}
