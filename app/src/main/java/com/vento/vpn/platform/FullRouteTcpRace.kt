package com.vento.vpn.platform

import java.io.Closeable
import java.io.IOException
import java.io.InterruptedIOException
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Keep Android DNS results, preferring the other address family for the second attempt. */
internal fun interleaveFullRouteAddresses(addresses: List<InetAddress>): List<InetAddress> {
    if (addresses.size < 2) return addresses
    val firstIsV6 = addresses.first() is Inet6Address
    val preferred = addresses.filter { (it is Inet6Address) == firstIsV6 }.iterator()
    val alternate = addresses.filter { (it is Inet6Address) != firstIsV6 }.iterator()
    return buildList(addresses.size) {
        while (preferred.hasNext() || alternate.hasNext()) {
            if (preferred.hasNext()) add(preferred.next())
            if (alternate.hasNext()) add(alternate.next())
        }
    }
}

/**
 * Stagger up to two TCP connections to addresses already resolved for ONE host.
 * No DNS or routing changes. Only the winning resource is transferred to the
 * caller, which must still perform hostname-verified TLS and HTTPS. Failed,
 * cancelled and losing resources are closed, including an active connect.
 */
internal fun <A, R : Closeable> connectFullRouteAddresses(
    addresses: List<A>,
    timeoutMillis: Int,
    staggerMillis: Long = 250L,
    cancelled: () -> Boolean = { false },
    open: () -> R,
    connect: (R, A, Int) -> Unit
): R {
    require(addresses.isNotEmpty())
    require(timeoutMillis > 0)
    require(staggerMillis >= 0L)
    val workers = Executors.newFixedThreadPool(minOf(2, addresses.size)) { task ->
        Thread(task, "Vento-full-route-connect").apply { isDaemon = true }
    }
    val completion = ExecutorCompletionService<R>(workers)
    val resources = mutableListOf<R>()
    val lock = Any()
    var stopped = false
    var winner: R? = null
    var next = 0
    var running = 0
    var lastFailure: Throwable? = null
    var nextLaunchAt = System.nanoTime()
    // Never exceed the original serial per-address timeout budget (plus stagger).
    val budgetMillis = addresses.size.toLong() * timeoutMillis + staggerMillis
    val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMillis)

    fun closeResource(resource: R) {
        runCatching { resource.close() }
    }

    fun launchNext() {
        val address = addresses[next++]
        running++
        completion.submit(Callable {
            if (cancelled()) throw InterruptedIOException("VPN connection cancelled")
            val resource = open()
            val registered = synchronized(lock) {
                if (stopped) false else { resources.add(resource); true }
            }
            if (!registered) {
                closeResource(resource)
                throw InterruptedIOException("VPN connection already completed")
            }
            try {
                if (cancelled()) throw InterruptedIOException("VPN connection cancelled")
                connect(resource, address, timeoutMillis)
                resource
            } catch (error: Throwable) {
                // Whoever removes the resource from the registry owns its close.
                val owned = synchronized(lock) { resources.removeAll { it === resource } }
                if (owned) closeResource(resource)
                throw error
            }
        })
        nextLaunchAt = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(staggerMillis)
    }

    try {
        while (running > 0 || next < addresses.size) {
            if (cancelled() || Thread.currentThread().isInterrupted) {
                throw InterruptedIOException("VPN connection cancelled")
            }
            val now = System.nanoTime()
            if (now >= deadline) break
            if (next < addresses.size && running < 2 && (running == 0 || now >= nextLaunchAt)) {
                launchNext()
                continue
            }
            val untilDeadline = deadline - now
            val untilLaunch = if (next < addresses.size && running < 2) (nextLaunchAt - now).coerceAtLeast(1L) else Long.MAX_VALUE
            val done = completion.poll(
                minOf(untilDeadline, untilLaunch, TimeUnit.MILLISECONDS.toNanos(50L)),
                TimeUnit.NANOSECONDS
            ) ?: continue
            running--
            try {
                val connected = done.get()
                if (cancelled() || Thread.currentThread().isInterrupted) {
                    throw InterruptedIOException("VPN connection cancelled")
                }
                winner = connected
                return connected
            } catch (error: java.util.concurrent.ExecutionException) {
                lastFailure = error.cause ?: error
                // Fast failure should immediately permit the next address.
                nextLaunchAt = System.nanoTime()
            }
        }
        throw IOException("TCP connect failed for all resolved addresses", lastFailure)
    } catch (error: InterruptedException) {
        Thread.currentThread().interrupt()
        throw InterruptedIOException("VPN connection cancelled").apply { initCause(error) }
    } finally {
        val losingResources = synchronized(lock) {
            stopped = true
            resources.filterNot { it === winner }.also { resources.clear() }
        }
        losingResources.forEach(::closeResource)
        workers.shutdownNow()
    }
}
