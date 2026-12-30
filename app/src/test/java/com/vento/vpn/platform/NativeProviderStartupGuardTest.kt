package com.vento.vpn.platform

import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA
import com.vento.vpn.core.profile.VpnSubscriptionParser
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class NativeProviderStartupGuardTest {
    private val url = "https://one.example/sub"
    private val other = "https://two.example/sub"
    private val parsed = VpnSubscriptionParser.parseDetailed("""
        {"outbounds":[
          {"type":"urltest","tag":"auto","outbounds":["b","a"],"mode":"failover"},
          {"type":"socks","tag":"a","server":"192.0.2.1","server_port":1080},
          {"type":"socks","tag":"b","server":"192.0.2.2","server_port":1080}
        ]}
    """.trimIndent())
    private fun snapshot(source: String = url, revision: Long = 1L): NativeProviderSourceSnapshot.Staged {
        val key = SubscriptionKey.stable(source)
        val profiles = parsed.entries.map { it.second }
        return checkNotNull(NativeProviderSourceSnapshot.create(source, parsed.groups.single(), mapOf(
            "urls" to setOf(source),
            "subscription_key_migrated_$key" to true,
            "presentation_schema_$key" to SUBSCRIPTION_PRESENTATION_SCHEMA,
            "runtime_policy_$key" to "",
            "updated_$key" to 123L,
            "refresh_generation_$key" to revision,
            "profiles_$key" to profiles.map { it.identity }.toSet(),
            "groups_$key" to SingBoxConfigImporter.encodeGroups(parsed.groups)
        ), profiles))
    }
    private val initial = snapshot()
    private var current: NativeProviderSourceSnapshot.Staged? = initial
    private var generation = 11L
    private var cancelled = false
    private fun guard(recapture: () -> NativeProviderSourceSnapshot.Staged? = { current }) =
        NativeProviderStartupGuard(initial, 11L, { generation }, { cancelled }, recapture, { current })
    private fun rejected(action: () -> Unit): Throwable = try {
        action()
        throw AssertionError("Unexpected successful start")
    } catch (e: IllegalStateException) { e }

    @Test fun exactOriginalPlanOneShotAndFreshPublicationCheck() {
        val gate = guard()
        current = snapshot()
        val result = gate.startProvisional({ plan -> assertSame(initial.plan, plan); "TUN" },
            { fail("Unexpected cleanup") })
        assertEquals("TUN", result)
        assertTrue(gate.isCurrent())
        rejected { gate.startProvisional({ fail("Duplicate engine start") }, { fail("Unowned cleanup") }) }
        current = snapshot(revision=2)
        assertFalse(gate.isCurrent())
    }

    @Test fun refreshDeletionOtherSourceAndCancellationBeforeStartNeverOpen() {
        val stale = listOf(snapshot(revision=2), null, snapshot(other))
        for (replacement in stale) {
            current = replacement
            val gate = guard()
            rejected { gate.startProvisional({ fail("Stale provider start") }, { fail("Unowned cleanup") }) }
        }
        current = initial
        cancelled = true
        rejected { guard().startProvisional({ fail("Cancelled start") }, { fail("Unowned cleanup") }) }
    }

    @Test fun recaptureExceptionOrGenerationChangeDuringReadRejected() {
        rejected { guard { error("Unavailable") }.startProvisional({ fail("Unsafe start") }, { fail("Unowned cleanup") }) }
        val gate = guard { generation++; initial }
        rejected { gate.startProvisional({ fail("Stale generation") }, { fail("Unowned cleanup") }) }
    }

    @Test fun refreshOrStopDuringNativeStartDisposesOnceWithoutPublishing() {
        for (invalidate in listOf<() -> Unit>({ current = snapshot(revision=2) },
            { generation++ }, { cancelled = true }, { current = null })) {
            generation=11L; cancelled=false; current=initial
            var opened=0; var disposed=0
            val gate=guard()
            rejected { gate.startProvisional({ plan -> assertSame(initial.plan,plan); opened++; invalidate(); "TUN" }, { disposed++ }) }
            assertEquals(1,opened); assertEquals(1,disposed)
            assertFalse(gate.isCurrent())
        }
    }

    @Test fun partialStartFailurePreservesPrimaryAndCleanupError() {
        val failure=IllegalStateException("start")
        val cleanup=IllegalStateException("cleanup")
        var count=0
        val error=rejected { guard().startProvisional({ throw failure }, { count++; throw cleanup }) }
        assertSame(failure,error)
        assertArrayEquals(arrayOf<Throwable>(cleanup),error.suppressed)
        assertEquals(1,count)
    }

    @Test fun concurrentAttemptCannotOpenOrDisposeFirstAttempt() {
        val entered=CountDownLatch(1)
        val release=CountDownLatch(1)
        val exited=CountDownLatch(1)
        val gate=guard()
        val firstFailure=AtomicReference<Throwable?>()
        val first=thread {
            try {
                gate.startProvisional({ entered.countDown(); check(release.await(4,TimeUnit.SECONDS)) },
                    { fail("First attempt cleanup") })
            } catch (failure: Throwable) { firstFailure.set(failure) }
            finally { exited.countDown() }
        }
        try {
            assertTrue(entered.await(4,TimeUnit.SECONDS))
            rejected { gate.startProvisional({ fail("Concurrent open") }, { fail("Concurrent dispose") }) }
        } finally { release.countDown(); first.join(5000) }
        assertTrue(exited.await(1,TimeUnit.SECONDS))
        assertFalse(first.isAlive)
        assertNull(firstFailure.get())
    }

    @Test fun publicationRequiresActualSuccessfulProvisionalOpenAndIsOneShot() {
        val gate=guard()
        assertFalse(gate.publishSourceBoundOnce { fail("Published before open") })
        gate.startProvisional({ "TUN" }, { fail("Unexpected dispose") })
        var published=0
        assertTrue(gate.publishSourceBoundOnce {
            assertTrue(Thread.holdsLock(SubscriptionMutationLock.lock))
            published++
        })
        assertFalse(gate.publishSourceBoundOnce { fail("Duplicate publication") })
        assertEquals(1,published)
    }

    @Test fun publicationAfterExactSourceOrLifecycleInvalidationCannotPublish() {
        for (invalidate in listOf<() -> Unit>({ current=snapshot(revision=2) },
            { current=snapshot(other) }, { current=null }, { generation++ }, { cancelled=true })) {
            generation=11L; cancelled=false; current=initial
            val gate=guard()
            gate.startProvisional({ "TUN" }, { fail("Unexpected dispose") })
            invalidate()
            assertFalse(gate.publishSourceBoundOnce { fail("Stale publication") })
            generation=11L; cancelled=false; current=initial
            assertFalse(gate.publishSourceBoundOnce { fail("Reused rejected publication") })
        }
    }

    @Test fun publicationCannotRaceSourceRefreshWithinSharedMutationLock() {
        val gate=guard {
            // The final recapture must observe the same serialization lock as
            // profile/subscription mutations, not only a later status read.
            current
        }
        gate.startProvisional({ "TUN" }, { fail("Unexpected dispose") })
        val started=CountDownLatch(1)
        val finished=CountDownLatch(1)
        lateinit var refresh: Thread
        assertTrue(gate.publishSourceBoundOnce {
            refresh=thread {
                started.countDown()
                synchronized(SubscriptionMutationLock.lock) {
                    current=snapshot(revision=2)
                }
                finished.countDown()
            }
            assertTrue(started.await(4,TimeUnit.SECONDS))
            assertEquals(1L,finished.count)
            assertTrue(gate.isCurrent())
        })
        refresh.join(5000)
        assertFalse(refresh.isAlive)
        assertEquals(0L,finished.count)
        assertFalse(gate.isCurrent())
    }

    @Test fun publicationCacheMissDoesNotRebuildAndConsumesClaim() {
        var workerReads = 0
        var cachedReads = 0
        var cached: NativeProviderSourceSnapshot.Staged? = null
        val gate = NativeProviderStartupGuard(initial, 11L, { generation }, { cancelled },
            { workerReads++; initial }, { cachedReads++; cached })
        gate.startProvisional({ "TUN" }, { fail("Unexpected cleanup") })
        val before = workerReads
        assertFalse(gate.publishSourceBoundOnce { fail("Cold cache published") })
        assertEquals(before, workerReads)
        assertEquals(1, cachedReads)
        cached = initial
        assertFalse(gate.publishSourceBoundOnce { fail("Retried rejected publication") })
        assertEquals(1, cachedReads)
    }

    @Test fun failedPublicationCannotBeRetried() {
        val gate=guard()
        gate.startProvisional({ "TUN" }, { fail("Unexpected dispose") })
        val error=IllegalStateException("publication")
        assertSame(error,rejected { gate.publishSourceBoundOnce { throw error } })
        assertFalse(gate.publishSourceBoundOnce { fail("Retried failed publication") })
        val failed=guard()
        rejected { failed.startProvisional({ throw error }, {}) }
        assertFalse(failed.publishSourceBoundOnce { fail("Published failed startup") })
    }
}

