package com.vento.vpn.platform

import android.net.Network
import android.net.DnsResolver
import android.net.InetAddresses
import android.os.Build
import android.os.CancellationSignal
import androidx.annotation.RequiresApi
import java.net.InetAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.FutureTask
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** API 24–28 do not offer cancelled network DNS. Keep a single bounded
 * process-wide pool so interrupted scans cannot accumulate resolver threads. */
private val legacyAutoDns = ThreadPoolExecutor(8, 8, 20L, TimeUnit.SECONDS,
    ArrayBlockingQueue<Runnable>(32),
    { runnable -> Thread(runnable, "Vento-auto-legacy-dns").apply { isDaemon = true } },
    ThreadPoolExecutor.AbortPolicy()).apply { allowCoreThreadTimeOut(true) }

internal fun androidAutoScanDns(network: Network): AutoScanDnsBatch =
    AutoScanDnsBatch { host ->
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) Api29AutoDns(network, host)
        else LegacyAutoDns(network, host)
    }

@RequiresApi(29)
internal class Api29AutoDns(
    private val network: Network,
    private val host: String,
    private val query: (Network, String, CancellationSignal, (List<InetAddress>) -> Unit) -> Unit = ::queryAutoDns
) : AutoScanDnsRequest {
    private val cancellation = CancellationSignal()
    override fun start(answer: (List<InetAddress>) -> Unit) {
        if (cancellation.isCanceled) return
        if (InetAddresses.isNumericAddress(host)) {
            if (!cancellation.isCanceled) answer(listOf(InetAddresses.parseNumericAddress(host)))
            return
        }
        query(network, host, cancellation) { addresses ->
            if (!cancellation.isCanceled) answer(addresses)
        }
    }
    override fun close() = cancellation.cancel()
}

@RequiresApi(29)
private fun queryAutoDns(
    network: Network, host: String, cancellation: CancellationSignal,
    answer: (List<InetAddress>) -> Unit
) {
    DnsResolver.getInstance().query(network, host,
        DnsResolver.FLAG_NO_CACHE_LOOKUP or DnsResolver.FLAG_NO_CACHE_STORE,
        { runnable -> runnable.run() }, cancellation,
        object : DnsResolver.Callback<List<InetAddress>> {
            override fun onAnswer(value: List<InetAddress>, rcode: Int) {
                if (!cancellation.isCanceled) answer(if (rcode == 0) value else emptyList())
            }
            override fun onError(error: DnsResolver.DnsException) {
                if (!cancellation.isCanceled) answer(emptyList())
            }
        })
}

private class LegacyAutoDns(private val network: Network, private val host: String) : AutoScanDnsRequest {
    private val stopped = AtomicBoolean(false)
    private val task = AtomicReference<FutureTask<Unit>?>(null)
    override fun start(answer: (List<InetAddress>) -> Unit) {
        val future = FutureTask<Unit>(java.util.concurrent.Callable {
            if (!stopped.get() && !Thread.currentThread().isInterrupted) {
                val result = runCatching { network.getAllByName(host).toList() }.getOrDefault(emptyList())
                if (!stopped.get() && !Thread.currentThread().isInterrupted) answer(result)
            }
            Unit
        })
        check(task.compareAndSet(null, future))
        if (stopped.get()) { future.cancel(true); return }
        try { legacyAutoDns.execute(future) } catch (_: Exception) { future.cancel(true); answer(emptyList()) }
        if (stopped.get()) { future.cancel(true); legacyAutoDns.remove(future) }
    }
    override fun close() {
        stopped.set(true)
        task.get()?.let { it.cancel(true); legacyAutoDns.remove(it) }
    }
}
