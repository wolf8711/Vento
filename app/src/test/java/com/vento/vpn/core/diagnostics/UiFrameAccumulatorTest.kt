package com.vento.vpn.core.diagnostics

import org.junit.Assert.*
import org.junit.Test

class UiFrameAccumulatorTest {
    @Test fun reportsMeasuredJankAndTimingBreakdown() {
        val samples = UiFrameAccumulator()
        repeat(18) { samples.record(12_000_000L, 3_000_000L, 2_000_000L, 1_000_000L, 0L, 0) }
        samples.record(40_000_000L, 8_000_000L, 4_000_000L, 15_000_000L, 0L, 2)
        samples.record(150_000_000L, 30_000_000L, 5_000_000L, 100_000_000L, 0L, 1)
        val report = samples.report(15000)
        assertTrue(report.contains("frames=20"))
        assertTrue(report.contains("lost=3"))
        assertTrue(report.contains("p95_ms=40"))
        assertTrue(report.contains("max_ms=150"))
        assertTrue(report.contains("slow32=2"))
        assertTrue(report.contains("slow100=1"))
    }

    @Test fun sampleMemoryRemainsBoundedWhileAllSlowFramesAreCounted() {
        val samples = UiFrameAccumulator(maxSamples = 2)
        repeat(10) { samples.record(40_000_000L, -1, -1, -1, -1, 0) }
        val report = samples.report(15000)
        assertTrue(report.contains("frames=10 sampled=2"))
        assertTrue(report.contains("slow32=10"))
        assertTrue(report.contains("layout_p95_ms=-1"))
    }

    @Test fun slowFramesCanBeAssociatedWithTheVisibleScreen() {
        val samples = UiFrameAccumulator()
        samples.record(10_000_000L, 3_000_000L, 2_000_000L, 1_000_000L, 0L, 0, "HOME_OPEN")
        samples.record(150_000_000L, 30_000_000L, 5_000_000L, 100_000_000L, 0L, 0, "MORE")
        val reports = samples.screenReports()
        assertTrue(reports.any { it.contains("screen=HOME_OPEN frames=1 p95_ms=10") && it.contains("slow32=0") })
        assertTrue(reports.any { it.contains("screen=MORE frames=1 p95_ms=150") && it.contains("slow32=1") })
    }
}
