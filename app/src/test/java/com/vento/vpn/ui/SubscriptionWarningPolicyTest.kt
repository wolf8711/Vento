package com.vento.vpn.ui

import org.junit.Assert.*
import org.junit.Test

class SubscriptionWarningPolicyTest {
    @Test fun warningThresholdAndExpiredBoundary() {
        val now=1_000_000L
        val day=86_400L
        assertFalse(SubscriptionWarningPolicy.evaluate(now,now+day+1,0,0,0,1).present)
        assertEquals(day,SubscriptionWarningPolicy.evaluate(now,now+day,0,0,0,1).remainingSeconds)
        assertTrue(SubscriptionWarningPolicy.evaluate(now,now,0,0,0,1).expired)
        assertFalse(SubscriptionWarningPolicy.evaluate(now,0,0,0,0,1).present)
        assertEquals(7,SubscriptionWarningPolicy.days(8))
        assertEquals(5,SubscriptionWarningPolicy.days(5))
    }
    @Test fun trafficCannotOverflowAndUnknownIsNotExhausted() {
        assertTrue(SubscriptionWarningPolicy.evaluate(1,0,Long.MAX_VALUE,Long.MAX_VALUE-1,2,7).quotaExhausted)
        assertTrue(SubscriptionWarningPolicy.evaluate(1,0,100,60,30,7).quotaLow)
        assertFalse(SubscriptionWarningPolicy.evaluate(1,0,100,-1,-1,7).present)
        assertFalse(SubscriptionWarningPolicy.evaluate(1,0,0,Long.MAX_VALUE,Long.MAX_VALUE,7).present)
        assertFalse(SubscriptionWarningPolicy.evaluate(1,0,100,60,29,7).present)
    }
    @Test fun expiryAndQuotaWarningsBothSurvive() {
        val warning=SubscriptionWarningPolicy.evaluate(100,101,100,80,20,3)
        assertEquals(1L,warning.remainingSeconds)
        assertTrue(warning.quotaExhausted)
        assertFalse(warning.quotaLow)
    }
}
