package com.vento.vpn.platform

import java.io.Closeable
import org.junit.Assert.*
import org.junit.Test

class NativeProviderParkedOwnerTest {
    private class Descriptor : Closeable {
        var closes = 0
        override fun close() { closes++ }
    }

    @Test fun descriptorRemainsOwnedUntilVerifiedReplacement() {
        val d = Descriptor()
        val order = mutableListOf<String>()
        val result = NativeProviderParkedOwner.handover({ true }, { true },
            { order += "acquire"; d },
            { assertSame(d,it); assertEquals(0,d.closes); order += "verify" },
            { assertEquals(0,d.closes); order += "replace"; "active" })
        assertEquals("active",result)
        assertEquals(listOf("acquire","verify","replace"),order)
        assertEquals(1,d.closes)
    }

    @Test fun retiredSourceOrPolicyDoesNotAcquire() {
        for ((source,policy) in listOf(false to true,true to false)) {
            var acquired = false
            assertRetired {
                NativeProviderParkedOwner.handover({source},{policy},
                    { acquired = true; Descriptor() }, {}, { Unit })
            }
            assertFalse(acquired)
        }
    }

    @Test fun cancellationInsideAcquireClosesWithoutVerificationOrReplacement() {
        val d = Descriptor()
        var current = true
        assertRetired {
            NativeProviderParkedOwner.handover({current},{true},
                { current = false; d }, { fail("unexpected verification") },
                { fail("unexpected replacement") })
        }
        assertEquals(1,d.closes)
    }

    @Test fun cancelledAfterParkVerificationClosesAndNeverReplaces() {
        val d = Descriptor()
        var policy = true
        assertRetired {
            NativeProviderParkedOwner.handover({true},{policy},
                {d}, { policy = false }, { fail("unexpected replacement") })
        }
        assertEquals(1,d.closes)
    }

    @Test fun cancelledDuringReplacementClosesAndNeverReturnsResult() {
        val d = Descriptor()
        var current = true
        assertRetired {
            NativeProviderParkedOwner.handover({current},{true},
                {d}, {}, { current = false; "stale" })
        }
        assertEquals(1,d.closes)
    }

    @Test fun verifierOrReplacementExceptionClosesExactlyOnce() {
        for (failVerification in listOf(true,false)) {
            val d = Descriptor()
            val expected = IllegalArgumentException("fixture failure")
            try {
                NativeProviderParkedOwner.handover({true},{true},{d},
                    { if(failVerification) throw expected },
                    { if(failVerification) fail("unexpected replacement"); throw expected })
                fail("expected exception")
            } catch (actual: IllegalArgumentException) {
                assertSame(expected,actual)
            }
            assertEquals(1,d.closes)
        }
    }

    @Test fun policyReadCannotAuthorizeAConcurrentSourceRetirement() {
        var current = true
        var acquired = false
        assertRetired {
            NativeProviderParkedOwner.handover({current},{current=false;true},
                { acquired=true; Descriptor() }, {}, { Unit })
        }
        assertFalse(acquired)
    }

    @Test fun closeFailureDoesNotPublishResult() {
        val expected = IllegalStateException("close error")
        val d = Closeable { throw expected }
        try {
            NativeProviderParkedOwner.handover({true},{true},{d},{},{ "active" })
            fail("close error was swallowed")
        } catch(actual:IllegalStateException) {
            assertSame(expected,actual)
        }
    }

    private fun assertRetired(block: () -> Unit) {
        try {
            block()
            fail("expected retirement")
        } catch (_: IllegalStateException) {}
    }
}
