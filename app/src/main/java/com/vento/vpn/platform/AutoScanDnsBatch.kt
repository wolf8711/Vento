package com.vento.vpn.platform

import java.io.Closeable
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/** Constructing the request must not perform DNS. Closing before start is
 * valid; the platform adapter must cancel/discard that request. */
internal interface AutoScanDnsRequest : Closeable {
    fun start(answer: (List<InetAddress>) -> Unit)
}

/** One source/network-scoped pre-scan. Never shares results between scans. */
internal class AutoScanDnsBatch(private val create: (String) -> AutoScanDnsRequest) : Closeable {
    private class Entry(val request: AutoScanDnsRequest) {
        val started = AtomicBoolean(false)
        val stopped = AtomicBoolean(false)
        val result = CompletableFuture<List<InetAddress>>()
        // A concurrent batch close must not return before the winning
        // deadline/cancellation path has actually retired the platform request.
        @Synchronized fun stop() {
            if (stopped.compareAndSet(false, true)) {
                try { runCatching { request.close() } }
                finally { result.complete(emptyList()) }
            }
        }
    }

    private val closed = AtomicBoolean(false)
    private val entries = ConcurrentHashMap<String, Entry>()

    fun resolve(host: String, expired: () -> Boolean): List<InetAddress> {
        fun invalid() = closed.get() || expired() || Thread.currentThread().isInterrupted
        if (invalid()) return emptyList()
        val entry = entries.computeIfAbsent(host.lowercase(Locale.ROOT)) { Entry(create(host)) }
        if (invalid()) { entry.stop(); return emptyList() }
        if (entry.started.compareAndSet(false, true)) {
            try {
                if (invalid()) entry.stop()
                else entry.request.start { addresses ->
                    if (!closed.get() && !entry.stopped.get()) entry.result.complete(addresses.toList())
                }
            } catch (_: Exception) { entry.stop() }
        }
        try {
            while (!invalid()) {
                try {
                    val result = entry.result.get(25, TimeUnit.MILLISECONDS)
                    return if (invalid() || entry.stopped.get()) emptyList() else result
                } catch (_: TimeoutException) { /* cancellation/deadline checked above */ }
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        entry.stop()
        return emptyList()
    }

    @Synchronized override fun close() {
        if (closed.compareAndSet(false, true)) entries.values.forEach { it.stop() }
    }
}
