package com.vento.vpn.platform

import java.util.concurrent.Callable
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** The fast mode makes one verified choice; exact mode continues its shortlist. */
internal fun shouldFinishAutoProbeSearch(fast: Boolean, verifiedDelayMillis: Long?): Boolean =
    fast && verifiedDelayMillis != null && verifiedDelayMillis > 0L

/**
 * Spread the first wave across the complete source rather than repeatedly checking
 * only the beginning of a large subscription. Rotation varies the first wave
 * across attempts. No profiles are removed from the eventual connection ranking.
 */
internal fun <T> spreadAutoTcpCandidates(candidates: List<T>, workers: Int, rotation: Int): List<T> {
    require(workers > 0)
    if (candidates.size <= workers) return candidates
    val size = candidates.size
    val offset = Math.floorMod(rotation, size)
    val rotated = candidates.drop(offset) + candidates.take(offset)
    val columns = minOf(workers, size)
    val base = size / columns
    val extra = size % columns
    return buildList(size) {
        for (row in 0..base) {
            for (column in 0 until columns) {
                val length = base + if (column < extra) 1 else 0
                if (row < length) {
                    val start = column * base + minOf(column, extra)
                    add(rotated[start + row])
                }
            }
        }
    }
}

/**
 * Collect completed ranking evidence within one monotonic budget. Unlike
 * invokeAll, observe user cancellation while DNS workers are still running.
 * The probe receives a deadline check to prevent a late DNS answer starting
 * another socket after the scan has already ended.
 */
internal fun <T, R : Any> collectAutoTcpEvidence(
    candidates: List<T>,
    workerCount: Int,
    budgetMillis: Long,
    cancelled: () -> Boolean,
    nanoTime: () -> Long = System::nanoTime,
    probe: (T, expired: () -> Boolean) -> R?
): List<R> {
    require(workerCount > 0)
    require(budgetMillis > 0)
    if (candidates.isEmpty() || cancelled()) return emptyList()
    val workers = Executors.newFixedThreadPool(minOf(workerCount, candidates.size)) { task ->
        Thread(task, "Vento-auto-tcp").apply { isDaemon = true }
    }
    val deadline = nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMillis)
    val expired = { cancelled() || nanoTime() >= deadline || Thread.currentThread().isInterrupted }
    val completion = ExecutorCompletionService<R?>(workers)
    val futures = mutableListOf<java.util.concurrent.Future<R?>>()
    return try {
        for (candidate in candidates) {
            if (expired()) break
            futures += completion.submit(Callable {
                if (expired()) null else {
                    val evidence = probe(candidate, expired)
                    // A worker must return evidence inside the common budget.
                    // A late DNS/connect answer is not useful for this scan.
                    if (expired()) null else evidence
                }
            })
        }
        val results = ArrayList<R>()
        var remaining = futures.size
        while (remaining > 0 && !expired()) {
            val left = deadline - nanoTime()
            if (left <= 0L) break
            val completed = completion.poll(minOf(left, TimeUnit.MILLISECONDS.toNanos(50L)), TimeUnit.NANOSECONDS) ?: continue
            remaining--
            runCatching { completed.get() }.getOrNull()?.let(results::add)
        }
        // The collector may be descheduled at the deadline even though a
        // worker has already completed. Drain only queued, budget-checked
        // results without waiting for any still-running DNS workers.
        while (remaining > 0 && !cancelled() && !Thread.currentThread().isInterrupted) {
            val completed = completion.poll() ?: break
            remaining--
            runCatching { completed.get() }.getOrNull()?.let(results::add)
        }
        if (cancelled() || Thread.currentThread().isInterrupted) emptyList() else results
    } finally {
        futures.forEach { it.cancel(true) }
        workers.shutdownNow()
    }
}

