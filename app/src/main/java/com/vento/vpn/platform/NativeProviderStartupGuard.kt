package com.vento.vpn.platform

import java.util.concurrent.atomic.AtomicBoolean

/**
 * One attempt at the exact displayed provider plan, restricted to the
 * staging runtime. Never derive a replacement plan from a refreshed row,
 * current global selection or another subscription.
 *
 * The caller owns the provisional engine and its lifecycle lock. Generation
 * and source are checked before and after the potentially blocking start.
 * A failed start must dispose the provisional engine even when creation
 * succeeded only partially. No status or network authority is issued here:
 * the live route/lockdown/terminal gates remain independently required.
 */
internal class NativeProviderStartupGuard(
    private val request: NativeProviderSourceSnapshot.Staged,
    private val generation: Long,
    private val currentGeneration: () -> Long,
    private val cancelled: () -> Boolean,
    private val recapture: () -> NativeProviderSourceSnapshot.Staged?,
    private val publicationRecaptureCached: () -> NativeProviderSourceSnapshot.Staged?
) {
    private val used = AtomicBoolean(false)
    private val opened = AtomicBoolean(false)
    private val publicationClaimed = AtomicBoolean(false)

    init { require(generation > 0) }

    fun isCurrent(): Boolean = currentUsing(recapture)

    private fun currentUsing(read: () -> NativeProviderSourceSnapshot.Staged?): Boolean = try {
        !Thread.currentThread().isInterrupted && !cancelled() && currentGeneration() == generation &&
            request.matches(read()) &&
            !Thread.currentThread().isInterrupted && !cancelled() && currentGeneration() == generation
    } catch (_: Exception) {
        false
    }

    /**
     * Start only the originally captured plan. A successful return is not
     * an admission permit for application payload or CONNECTED. The owner
     * must still recheck isCurrent immediately before any publication.
     */
    fun <T> startProvisional(
        open: (NativeProviderCatalogPlan.Plan) -> T,
        dispose: () -> Unit
    ): T {
        check(used.compareAndSet(false, true)) { "Provider start already consumed" }
        check(isCurrent()) { "Provider selection changed before start" }
        try {
            val result = open(request.plan)
            check(isCurrent()) { "Provider selection changed during start" }
            opened.set(true)
            return result
        } catch (failure: Throwable) {
            try {
                dispose()
            } catch (cleanup: Throwable) {
                if (cleanup !== failure) failure.addSuppressed(cleanup)
            }
            throw failure
        }
    }

    /**
     * Final SOURCE-ONLY publication fence. A successful provisional start is
     * necessary but never sufficient for reporting a verified connection.
     *
     * Run on the lifecycle owner's serialized command/publication path, with
     * the owner's separate current transport and lockdown checks already
     * satisfied. The short callback may publish state, never open a socket,
     * start/stop an engine, wait for a worker or obtain another lifecycle lock.
     * Source/profile mutations cannot interleave with this final recapture and
     * status update. A callback failure consumes the claim: caller rolls back
     * the provisional owner, not a second start or publication retry.
     */
    fun publishSourceBoundOnce(publish: () -> Unit): Boolean {
        if (!opened.get() || !publicationClaimed.compareAndSet(false, true)) return false
        return synchronized(SubscriptionMutationLock.lock) {
            // Never call the worker rebuild path under the lifecycle lock.
            if (!currentUsing(publicationRecaptureCached)) false
            else {
                publish()
                true
            }
        }
    }
}
