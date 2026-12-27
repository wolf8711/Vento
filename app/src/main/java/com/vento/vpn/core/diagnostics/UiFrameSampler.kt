package com.vento.vpn.core.diagnostics

import android.app.Activity
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.SystemClock
import android.view.FrameMetrics
import android.view.Window
import android.widget.Toast
import com.vento.vpn.BuildConfig
import kotlin.math.ceil

/** Primitive timing values only; no screenshots, input events or network/profile data. */
internal class UiFrameAccumulator(private val maxSamples: Int = 2048) {
    init { require(maxSamples > 0) }
    private val total = ArrayList<Long>()
    private val layout = ArrayList<Long>()
    private val draw = ArrayList<Long>()
    private val mainWait = ArrayList<Long>()
    private val animation = ArrayList<Long>()
    private var frameCount = 0
    private var slow32 = 0
    private var slow100 = 0
    private var maxNs = 0L
    private var lostReports = 0L
    private class ScreenStats {
        var count = 0
        var slow32 = 0
        var maxNs = 0L
        val samples = ArrayList<Long>()
    }
    private val byScreen = linkedMapOf<String, ScreenStats>()

    fun record(totalNs: Long, layoutNs: Long, drawNs: Long, waitNs: Long, animationNs: Long, dropped: Int, screen: String = "OTHER") {
        lostReports += dropped.coerceAtLeast(0)
        if (totalNs < 0L) return
        frameCount++
        if (totalNs > 32_000_000L) slow32++
        if (totalNs > 100_000_000L) slow100++
        maxNs = maxOf(maxNs, totalNs)
        val page = byScreen.getOrPut(screen) { ScreenStats() }
        page.count++
        if (totalNs > 32_000_000L) page.slow32++
        page.maxNs = maxOf(page.maxNs, totalNs)
        if (total.size < maxSamples) {
            page.samples.add(totalNs)
            total.add(totalNs)
            if (layoutNs >= 0L) layout.add(layoutNs)
            if (drawNs >= 0L) draw.add(drawNs)
            if (waitNs >= 0L) mainWait.add(waitNs)
            if (animationNs >= 0L) animation.add(animationNs)
        }
    }

    private fun p95(values: List<Long>): Long {
        if (values.isEmpty()) return -1
        val sorted = values.sorted()
        val index = (ceil(sorted.size * 0.95).toInt() - 1).coerceIn(sorted.indices)
        return sorted[index] / 1_000_000L
    }

    fun report(elapsedMs: Long): String =
        "UI_FRAME elapsed_ms=$elapsedMs frames=$frameCount sampled=${total.size} lost=$lostReports " +
            "p95_ms=${p95(total)} max_ms=${maxNs / 1_000_000L} slow32=$slow32 slow100=$slow100 " +
            "wait_p95_ms=${p95(mainWait)} layout_p95_ms=${p95(layout)} draw_p95_ms=${p95(draw)} anim_p95_ms=${p95(animation)}"

    // These are approximate screen groups (frame reports are asynchronous), not user content.
    fun screenReports(): List<String> = byScreen.map { (name, stats) ->
        "UI_FRAME_SCREEN screen=$name frames=${stats.count} p95_ms=${p95(stats.samples)} max_ms=${stats.maxNs / 1_000_000L} slow32=${stats.slow32}"
    }
}

/** A one-shot, user-initiated 15-second UI sample. No listener or polling remains afterwards. */
internal object UiFrameSampler {
    @Volatile private var running = false
    @Volatile private var visibleScreen = "OTHER"
    private val screens = setOf("HOME", "HOME_OPEN", "HOME_CLOSED", "SERVERS", "PING", "MORE", "ROUTING", "DIAGNOSTICS", "UPDATES", "PROFILES")

    fun markScreen(screen: String) {
        visibleScreen = if (screen in screens) screen else "OTHER"
    }

    fun start(activity: Activity): Boolean {
        if (Build.VERSION.SDK_INT < 24 || Looper.myLooper() != Looper.getMainLooper() || running) return false
        val app = activity.applicationContext
        val window = activity.window
        val worker = HandlerThread("Vento-frame-metrics").apply { start() }
        val background = Handler(worker.looper)
        val main = Handler(Looper.getMainLooper())
        val accumulator = UiFrameAccumulator()
        val vpnPrefs = app.getSharedPreferences("vento_vpn_status", android.content.Context.MODE_PRIVATE)
        val stateAtStart = vpnPrefs.getString("state", "?")
        val detailedAtStart = DiagnosticsStore(app).detailedNativeLogs()
        val started = SystemClock.elapsedRealtime()
        val listener = Window.OnFrameMetricsAvailableListener { _, metrics, dropped ->
            // The object is reused by Android; extract primitive values during the callback.
            accumulator.record(
                metrics.getMetric(FrameMetrics.TOTAL_DURATION),
                metrics.getMetric(FrameMetrics.LAYOUT_MEASURE_DURATION),
                metrics.getMetric(FrameMetrics.DRAW_DURATION),
                metrics.getMetric(FrameMetrics.UNKNOWN_DELAY_DURATION),
                metrics.getMetric(FrameMetrics.ANIMATION_DURATION),
                dropped,
                visibleScreen
            )
        }
        try {
            window.addOnFrameMetricsAvailableListener(listener, background)
        } catch (error: Exception) {
            worker.quitSafely()
            DiagnosticsStore(app).add("UI_FRAME unavailable: ${error.javaClass.simpleName}")
            return false
        }
        running = true
        main.postDelayed({
            runCatching { window.removeOnFrameMetricsAvailableListener(listener) }
            val elapsed = SystemClock.elapsedRealtime() - started
            background.post {
                try {
                    val stateAtEnd = vpnPrefs.getString("state", "?")
                    val store = DiagnosticsStore(app)
                    store.add(accumulator.report(elapsed) + " build=${BuildConfig.CI_RUN_NUMBER}/${BuildConfig.BUILD_TYPE} vpn=$stateAtStart/$stateAtEnd log=$detailedAtStart")
                    accumulator.screenReports().forEach(store::add)
                } finally {
                    running = false
                    worker.quitSafely()
                    main.post { Toast.makeText(app, "Замер плавности сохранён в журнале", Toast.LENGTH_SHORT).show() }
                }
            }
        }, 15_000L)
        return true
    }
}
