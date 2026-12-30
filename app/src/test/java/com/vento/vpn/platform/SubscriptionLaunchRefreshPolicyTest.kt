package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class SubscriptionLaunchRefreshPolicyTest {
    private val now = 50_000_000L
    private val interval = 6L
    private val policy = SubscriptionLaunchRefreshPolicy

    @Test fun startupRefreshRunsForStaleButNotYetDueSource() {
        assertTrue(policy.eligible(now,now-policy.MIN_AGE_MS,0L,interval))
        assertFalse(policy.eligible(now,now-policy.MIN_AGE_MS+1,0L,interval))
    }
    @Test fun periodicDueSourceIsNotDuplicated() {
        assertFalse(policy.eligible(now,now-6*3600_000L,0L,interval))
        assertFalse(policy.eligible(now,0L,0L,interval))
        assertTrue(policy.eligible(now,now-6*3600_000L+1,0L,interval))
    }
    @Test fun failedStartupAttemptStillThrottles() {
        val updated = now-3600_000L
        assertFalse(policy.eligible(now,updated,now-policy.MIN_AGE_MS+1,interval))
        assertTrue(policy.eligible(now,updated,now-policy.MIN_AGE_MS,interval))
    }
    @Test fun clockRollbackAndCorruptTimestampsDoNotContactProvider() {
        assertFalse(policy.eligible(now,now+1L,0L,interval))
        assertFalse(policy.eligible(now,now-3600_000L,now+1L,interval))
        assertFalse(policy.eligible(now,now-3600_000L,-1L,interval))
        assertFalse(policy.eligible(now,-1L,0L,interval))
    }
    @Test fun oldQueuedLaunchIsNotRevived() {
        assertTrue(policy.freshRequest(now,now-policy.MAX_PENDING_MS))
        assertFalse(policy.freshRequest(now,now-policy.MAX_PENDING_MS-1))
        assertFalse(policy.freshRequest(now,now+1L))
        assertFalse(policy.freshRequest(now,0L))
    }
}
