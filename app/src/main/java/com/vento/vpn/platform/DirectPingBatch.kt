package com.vento.vpn.platform

import java.io.Closeable
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Locale
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Future
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Direct endpoint latency only. This deliberately does not authenticate any
 * proxy or certify that a provider AUTO group can access the Internet. */
internal data class DirectPingTarget(val identity: String, val server: String, val port: Int)

internal data class DirectPingEndpoint(val server: String, val port: Int, val identities: List<String>)

internal fun directPingEndpoints(targets: List<DirectPingTarget>, icmp: Boolean = false): List<DirectPingEndpoint> =
    targets.groupBy { it.server.lowercase(Locale.ROOT) to if (icmp) 0 else it.port }
        .map { (endpoint, rows) -> DirectPingEndpoint(rows.first().server, endpoint.second, rows.map { it.identity }.distinct()) }

/** Android DNS can outlive a timeout even when interrupted. Use one bounded
 * process-wide pool, never one unbounded pool per Home/Ping scan. A single
 * scan reuses DNS for all ports/identities on a host, but not across networks
 * or scans. */
private val listDns = ThreadPoolExecutor(16, 16, 20L, TimeUnit.SECONDS,
    ArrayBlockingQueue<Runnable>(32),
    { runnable -> Thread(runnable, "Vento-list-ping-dns").apply { isDaemon = true } },
    ThreadPoolExecutor.AbortPolicy()).apply { allowCoreThreadTimeOut(true) }

internal class DirectPingBatch(
    private val timeoutMillis: Int,
    private val resolve: (String) -> List<InetAddress>,
    private val openSocket: () -> Socket,
    private val icmpDelay: ((InetAddress, Int) -> Long)? = null,
    private val isCancelled: () -> Boolean = { false },
    private val dnsTimeoutMillis: Long = 1500L
) : Closeable {
    private val closed = AtomicBoolean(false)
    private val dns = ConcurrentHashMap<String, Future<List<InetAddress>>>()
    private val sockets = mutableSetOf<Socket>()
    private val socketLock = Any()

    private fun cancelled(): Boolean = closed.get() || isCancelled() || Thread.currentThread().isInterrupted

    fun measure(endpoint: DirectPingEndpoint): String {
        if (cancelled()) return "Отменено"
        val addresses = try {
            val key = endpoint.server.lowercase(Locale.ROOT)
            val future = dns.computeIfAbsent(key) {
                listDns.submit<List<InetAddress>> {
                    // A queued DNS task must not start after the scan/VPN state
                    // changed while it was waiting for a worker.
                    if (cancelled()) throw java.io.InterruptedIOException("Проверка отменена")
                    resolve(endpoint.server)
                }
            }
            // One DNS result (including failures) shared across this batch.
            if (cancelled()) {
                future.cancel(true)
                listDns.remove(future as Runnable)
                return "Отменено"
            }
            try {
                future.get(dnsTimeoutMillis, TimeUnit.MILLISECONDS)
            } catch (error: Exception) {
                future.cancel(true)
                listDns.remove(future as Runnable)
                if (error is InterruptedException) Thread.currentThread().interrupt()
                throw error
            }
        } catch (_: Exception) {
            return if (cancelled()) "Отменено" else "Нет ответа · DNS"
        }
        if (addresses.isEmpty()) return "Нет ответа · DNS"
        val method = if (icmpDelay == null) "TCP" else "ICMP"
        // Try the DNS-preferred address and alternate family with a total
        // endpoint budget. A timeout on one address must not multiply by four.
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(2L * timeoutMillis)
        for (address in interleaveFullRouteAddresses(addresses.distinct()).take(4)) {
            if (cancelled()) return "Отменено"
            val remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
            if (remaining <= 0L) break
            val budget = minOf(timeoutMillis.toLong(), remaining).coerceAtLeast(1L).toInt()
            val latency = runCatching {
                if (icmpDelay != null) icmpDelay.invoke(address, budget)
                else {
                    val socket = openSocket()
                    val registered = synchronized(socketLock) {
                        if (cancelled()) false else sockets.add(socket)
                    }
                    if (!registered) {
                        socket.close()
                        error("cancelled")
                    }
                    try {
                        val started = System.nanoTime()
                        socket.connect(InetSocketAddress(address, endpoint.port), budget)
                        ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
                    } finally {
                        synchronized(socketLock) { sockets.remove(socket) }
                        runCatching { socket.close() }
                    }
                }
            }.getOrNull()
            if (cancelled()) return "Отменено"
            if (latency != null) return "${latency.coerceAtLeast(1L)} мс · $method"
        }
        return "Нет ответа · $method"
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        dns.values.forEach { future ->
            future.cancel(true)
            listDns.remove(future as Runnable)
        }
        val active = synchronized(socketLock) { sockets.toList().also { sockets.clear() } }
        active.forEach { runCatching { it.close() } }
    }
}
