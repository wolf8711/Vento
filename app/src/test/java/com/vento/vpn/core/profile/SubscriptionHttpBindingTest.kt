package com.vento.vpn.core.profile

import org.junit.Assert.*
import com.vento.vpn.platform.withPinnedUpdateResponse
import org.junit.Test
import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.SocketFactory

class SubscriptionHttpBindingTest {
    @Test fun invalidatedBindingNeverFallsBackEvenIfOriginalNetworkReturns() {
        val valid = AtomicBoolean(true)
        val callback = AtomicReference<() -> Unit>()
        val lookups = AtomicInteger()
        val binding = SubscriptionHttpBinding(
            SocketFactory.getDefault(), { lookups.incrementAndGet(); error("unexpected DNS") }, valid::get,
            { cancel -> callback.set(cancel); Closeable {} })
        binding.observe {}.use {
            valid.set(false)
            callback.get().invoke()
            valid.set(true)
            assertTrue(runCatching { VlessSubscriptionClient(binding).download("https://fixture.invalid/sub") }.isFailure)
            assertEquals(0, lookups.get())
        }
    }

    @Test fun nestedProvidersUseCallerOwnedDownloaderAndKeepDeviceIdentityOut() {
        val root = """
            proxy-providers:
              example:
                type: http
                url: https://provider.invalid/nodes.yml
            proxy-groups:
              - name: AUTO
                type: select
                use: [example]
        """.trimIndent()
        val body = """
            proxies:
              - name: Fixture
                type: socks5
                server: 192.0.2.1
                port: 1080
        """.trimIndent()
        val requests = mutableListOf<String>()
        val parsed = SubscriptionImportPipeline.parseDetailed(root, "https://root.invalid/sub",
            mapOf("User-Agent" to "Vento/test", "X-HWID" to "private-fixture")) { url, headers ->
            requests += url
            assertEquals(mapOf("User-Agent" to "Vento/test"), headers)
            SubscriptionFetchResult(body, null, null, null, null, null, null, null, null, null, null)
        }
        assertEquals(listOf("https://provider.invalid/nodes.yml"), requests)
        assertTrue(parsed.entries.isNotEmpty())
        assertTrue(runCatching { SubscriptionImportPipeline.parseDetailed(root, "https://root.invalid/sub") }.isFailure)
    }

    @Test fun subscriptionUsesOnlyInjectedDnsAndSocketAndCancelsOnRouteLoss() = verifyPinnedClient(false)
    @Test fun updaterUsesOnlyInjectedDnsAndSocketAndCancelsOnRouteLoss() = verifyPinnedClient(true)

    private fun verifyPinnedClient(updater: Boolean) {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val requested = InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))
        val lookups = AtomicInteger()
        val connects = AtomicInteger()
        val valid = AtomicBoolean(true)
        val cancel = AtomicReference<() -> Unit>()
        val accepted = CountDownLatch(1)
        val release = CountDownLatch(1)
        val workers = Executors.newFixedThreadPool(2)
        ServerSocket(0, 1, loopback).use { server ->
            try {
                val peer = workers.submit {
                    server.accept().use { socket ->
                        socket.soTimeout = 5000
                        check(socket.getInputStream().read() == 22) // TLS ClientHello, no plaintext request
                        accepted.countDown()
                        release.await(5, TimeUnit.SECONDS)
                    }
                }
                val factory = object : SocketFactory() {
                    override fun createSocket(): Socket = object : Socket() {
                        override fun connect(endpoint: SocketAddress, timeout: Int) {
                            check(endpoint == InetSocketAddress(requested, 443))
                            connects.incrementAndGet()
                            // The public-looking DNS address is ONLY a sentinel: every actual
                            // connection in this fixture is redirected to the owned loopback peer.
                            super.connect(InetSocketAddress(loopback, server.localPort), timeout)
                        }
                    }
                    override fun createSocket(host: String, port: Int): Socket = error("unexpected DNS")
                    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket = error("unexpected DNS")
                    override fun createSocket(host: InetAddress, port: Int): Socket = error("unexpected socket")
                    override fun createSocket(host: InetAddress, port: Int, localHost: InetAddress, localPort: Int): Socket = error("unexpected socket")
                }
                val binding = SubscriptionHttpBinding(factory, { host ->
                    check(host == "fixture.invalid")
                    lookups.incrementAndGet()
                    listOf(requested)
                }, valid::get, { callback ->
                    cancel.set(callback)
                    Closeable {}
                })
                val future = workers.submit<Boolean> {
                    runCatching {
                        if (updater) withPinnedUpdateResponse(binding, "https://fixture.invalid/sub") { it.code }
                        else VlessSubscriptionClient(binding).download("https://fixture.invalid/sub")
                    }.isFailure
                }
                assertTrue("local TLS peer must receive hello", accepted.await(5, TimeUnit.SECONDS))
                valid.set(false)
                cancel.get().invoke()
                assertTrue("route loss cancels blocked TLS without fallback", future.get(3, TimeUnit.SECONDS))
                assertEquals(1, lookups.get())
                assertEquals(1, connects.get())
                release.countDown()
                peer.get(3, TimeUnit.SECONDS)
            } finally {
                release.countDown()
                workers.shutdownNow()
            }
        }
    }
}
