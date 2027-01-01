package com.vento.vpn.platform

/**
 * Single owner for the diagnostics TCP scan, including the time spent closing
 * sockets and joining workers. A screen can be destroyed while the worker is
 * winding down; a new screen must not acquire the lane before cleanup.
 * Stop preserves only results accepted before it; retirement suppresses
 * publication and does not permit any late result or cache write.
 */
internal class DirectScanGate {
    internal enum class End { COMPLETED, STOPPED, RETIRED }

    private var active: Lease? = null

    @Synchronized fun begin(): Lease? {
        if (active != null) return null
        return Lease().also { active = it }
    }

    internal inner class Lease {
        @Volatile private var end: End? = null

        fun running(): Boolean = end == null

        fun accept(write: () -> Unit): Boolean = synchronized(this@DirectScanGate) {
            if (active !== this || end != null) return@synchronized false
            write()
            true
        }

        fun stop() = synchronized(this@DirectScanGate) {
            if (active === this && end == null) end = End.STOPPED
        }

        fun retire() = synchronized(this@DirectScanGate) {
            if (active === this) end = End.RETIRED
        }

        // Flush only already accepted results, after all worker tasks leave.
        fun flushCommitted(write: () -> Unit): Boolean = synchronized(this@DirectScanGate) {
            if (active !== this || end == End.RETIRED) return@synchronized false
            write()
            true
        }

        // Called after cleanup. Even a retired lease continues to own the lane
        // until this exact call. A stale completion cannot release its successor.
        fun finish(): End? = synchronized(this@DirectScanGate) {
            if (active !== this) return@synchronized null
            val result = end ?: End.COMPLETED
            end = result
            active = null
            result
        }
    }
}

internal val diagnosticDirectScanGate = DirectScanGate()
