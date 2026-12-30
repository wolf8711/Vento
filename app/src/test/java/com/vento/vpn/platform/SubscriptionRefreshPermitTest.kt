package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class SubscriptionRefreshPermitTest {
    @Test fun pauseIsStickyEvenWhenSourceIsEnabledAgain() {
        val enabled = AtomicBoolean(true)
        val calls = AtomicInteger()
        val p = SubscriptionRefreshPermit { enabled.get() }
        p.observe { calls.incrementAndGet() }.use {
            assertTrue(p.isCurrent())
            enabled.set(false)
            assertFalse(p.isCurrent())
            assertEquals(1, calls.get())
            enabled.set(true)
            assertFalse(p.isCurrent())
            p.retire()
            assertEquals(1, calls.get())
        }
    }

    @Test fun stoppedWorkerCancelsOwnedCallAndCannotAdmitAnother() {
        val calls = AtomicInteger()
        val p = SubscriptionRefreshPermit { true }
        p.observe { calls.incrementAndGet() }.use {
            p.retire()
            assertFalse(p.isCurrent())
            assertEquals(1, calls.get())
        }
        p.observe { calls.incrementAndGet() }.use {
            assertEquals(2, calls.get())
            assertFalse(p.isCurrent())
        }
    }

    @Test fun staleCloseCannotRemoveNextCallWatcher() {
        val first = AtomicInteger()
        val second = AtomicInteger()
        val p = SubscriptionRefreshPermit { true }
        val old = p.observe { first.incrementAndGet() }
        old.close()
        p.observe { second.incrementAndGet() }.use {
            old.close()
            p.retire()
            assertEquals(0, first.get())
            assertEquals(1, second.get())
        }
    }

    @Test fun sourceStateErrorDeniesRequest() {
        val p = SubscriptionRefreshPermit { error("preferences unavailable") }
        var cancelled = false
        p.observe { cancelled = true }.use {
            assertTrue(cancelled)
            assertFalse(p.isCurrent())
        }
    }
}
