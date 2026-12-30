package com.vento.vpn.platform

import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * One background subscription transaction. Retirement is sticky: re-enabling
 * the source, or a late response from a cancelled call, cannot revive it.
 * A watcher belongs to exactly one sequential HTTP request.
 */
internal class SubscriptionRefreshPermit(private val sourceCurrent: () -> Boolean) {
    private val retired = AtomicBoolean(false)
    private val watcher = AtomicReference<(() -> Unit)?>(null)

    fun isCurrent(): Boolean {
        if (retired.get()) return false
        if (!runCatching(sourceCurrent).getOrDefault(false)) retire()
        return !retired.get()
    }

    fun retire() {
        if (retired.compareAndSet(false, true)) watcher.get()?.invoke()
    }

    fun observe(cancel: () -> Unit): Closeable {
        val fired = AtomicBoolean(false)
        val callback: () -> Unit = { if (fired.compareAndSet(false, true)) cancel() }
        check(watcher.compareAndSet(null, callback)) { "Concurrent subscription request" }
        if (!isCurrent()) callback()
        return Closeable { watcher.compareAndSet(callback, null) }
    }
}
