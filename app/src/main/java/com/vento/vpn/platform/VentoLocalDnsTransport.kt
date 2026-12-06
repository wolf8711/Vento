package com.vento.vpn.platform

import android.net.DnsResolver
import android.os.Build
import android.os.CancellationSignal
import android.system.ErrnoException
import android.util.Log
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.LocalDNSTransport
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Resolves DNS against the physical network underneath Vento's VPN.
 * This avoids sending the resolver's own query back through the TUN.
 */
internal object VentoLocalDnsTransport : LocalDNSTransport {
    private const val TAG = "VentoLocalDNS"
    private const val RCODE_NXDOMAIN = 3
    private const val RCODE_SERVFAIL = 2
    private const val TIMEOUT_SECONDS = 8L
    private val executor = Executors.newCachedThreadPool { runnable ->
        Thread(runnable, "Vento-DNS").apply { isDaemon = true }
    }

    override fun raw(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q

    override fun exchange(ctx: ExchangeContext, message: ByteArray) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            ctx.errorCode(RCODE_SERVFAIL)
            return
        }
        val network = AndroidDefaultNetworkMonitor.awaitDefaultNetwork()
        if (network == null) {
            Log.w(TAG, "Raw DNS bootstrap failed: no physical Android network became available")
            ctx.errorCode(RCODE_SERVFAIL)
            return
        }
        val signal = CancellationSignal()
        val completed = CountDownLatch(1)
        val finished = AtomicBoolean(false)
        ctx.onCancel { signal.cancel() }
        try {
            DnsResolver.getInstance().rawQuery(
                network, message, DnsResolver.FLAG_NO_RETRY, executor, signal,
                object : DnsResolver.Callback<ByteArray> {
                    override fun onAnswer(answer: ByteArray, rcode: Int) {
                        if (finished.compareAndSet(false, true)) {
                            runCatching {
                                if (rcode == 0) ctx.rawSuccess(answer) else ctx.errorCode(rcode)
                            }
                            completed.countDown()
                        }
                    }

                    override fun onError(error: DnsResolver.DnsException) {
                        if (finished.compareAndSet(false, true)) {
                            reportError(ctx, error)
                            completed.countDown()
                        }
                    }
                }
            )
            if (!completed.await(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                signal.cancel()
                if (finished.compareAndSet(false, true)) ctx.errorCode(RCODE_SERVFAIL)
            }
        } catch (error: Exception) {
            Log.w(TAG, "Raw DNS exchange failed", error)
            if (finished.compareAndSet(false, true)) ctx.errorCode(RCODE_SERVFAIL)
        }
    }

    override fun lookup(ctx: ExchangeContext, network: String, domain: String) {
        val upstream = AndroidDefaultNetworkMonitor.awaitDefaultNetwork()
        if (upstream == null) {
            Log.w(TAG, "DNS lookup failed: no physical Android network became available")
            ctx.errorCode(RCODE_SERVFAIL)
            return
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            try {
                ctx.success(upstream.getAllByName(domain).joinToString("\n") { it.hostAddress ?: "" })
            } catch (_: UnknownHostException) {
                ctx.errorCode(RCODE_NXDOMAIN)
            } catch (error: Exception) {
                Log.w(TAG, "DNS lookup failed", error)
                ctx.errorCode(RCODE_SERVFAIL)
            }
            return
        }

        val signal = CancellationSignal()
        val completed = CountDownLatch(1)
        val finished = AtomicBoolean(false)
        ctx.onCancel { signal.cancel() }
        val callback = object : DnsResolver.Callback<Collection<InetAddress>> {
            override fun onAnswer(answer: Collection<InetAddress>, rcode: Int) {
                if (finished.compareAndSet(false, true)) {
                    runCatching {
                        if (rcode == 0) {
                            ctx.success(answer.mapNotNull { it.hostAddress }.joinToString("\n"))
                        } else {
                            ctx.errorCode(rcode)
                        }
                    }
                    completed.countDown()
                }
            }

            override fun onError(error: DnsResolver.DnsException) {
                if (finished.compareAndSet(false, true)) {
                    reportError(ctx, error)
                    completed.countDown()
                }
            }
        }
        try {
            val type = when {
                network.endsWith("4") -> DnsResolver.TYPE_A
                network.endsWith("6") -> DnsResolver.TYPE_AAAA
                else -> null
            }
            if (type == null) {
                DnsResolver.getInstance().query(
                    upstream, domain, DnsResolver.FLAG_NO_RETRY, executor, signal, callback
                )
            } else {
                DnsResolver.getInstance().query(
                    upstream, domain, type, DnsResolver.FLAG_NO_RETRY, executor, signal, callback
                )
            }
            if (!completed.await(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                signal.cancel()
                if (finished.compareAndSet(false, true)) ctx.errorCode(RCODE_SERVFAIL)
            }
        } catch (error: Exception) {
            Log.w(TAG, "DNS lookup failed", error)
            if (finished.compareAndSet(false, true)) ctx.errorCode(RCODE_SERVFAIL)
        }
    }

    private fun reportError(ctx: ExchangeContext, error: DnsResolver.DnsException) {
        val cause = error.cause
        if (cause is ErrnoException) {
            runCatching { ctx.errnoCode(cause.errno) }
        } else {
            runCatching { ctx.errorCode(RCODE_SERVFAIL) }
        }
    }
}
