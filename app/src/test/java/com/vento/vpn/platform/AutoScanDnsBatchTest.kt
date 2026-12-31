package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class AutoScanDnsBatchTest {
    private val address = InetAddress.getByAddress(byteArrayOf(127,0,0,1))
    @Test fun sameHostSharesOneAnswerOnlyInsideTheBatch() {
        val creates = AtomicInteger()
        val factory: (String) -> AutoScanDnsRequest = {
            creates.incrementAndGet()
            object : AutoScanDnsRequest {
                override fun start(answer: (List<InetAddress>) -> Unit) = answer(listOf(address))
                override fun close() {}
            }
        }
        AutoScanDnsBatch(factory).use { batch ->
            assertEquals(listOf(address), batch.resolve("host.example") { false })
            assertEquals(listOf(address), batch.resolve("HOST.EXAMPLE") { false })
        }
        assertEquals(1, creates.get())
        AutoScanDnsBatch(factory).use { batch ->
            assertEquals(listOf(address), batch.resolve("host.example") { false })
        }
        assertEquals(2, creates.get())
    }

    @Test fun closeCancelsPendingQueryAndRejectsLateAnswer() {
        val entered = CountDownLatch(1)
        val closed = AtomicInteger()
        val callback = AtomicReference<((List<InetAddress>) -> Unit)?>(null)
        val batch = AutoScanDnsBatch {
            object : AutoScanDnsRequest {
                override fun start(answer: (List<InetAddress>) -> Unit) {
                    callback.set(answer)
                    entered.countDown()
                }
                override fun close() { closed.incrementAndGet() }
            }
        }
        val executor = Executors.newSingleThreadExecutor()
        try {
            val result = executor.submit<List<InetAddress>> { batch.resolve("host.example") { false } }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            batch.close()
            callback.get()!!.invoke(listOf(address))
            assertTrue(result.get(2, TimeUnit.SECONDS).isEmpty())
            assertTrue(batch.resolve("host.example") { false }.isEmpty())
            assertEquals(1, closed.get())
        } finally { batch.close(); executor.shutdownNow() }
    }

    @Test fun batchCloseWaitsForConcurrentDeadlineToRetirePlatformRequest() {
        val started = CountDownLatch(1)
        val expiry = AtomicBoolean(false)
        val retiring = CountDownLatch(1)
        val releaseRetirement = CountDownLatch(1)
        val retired = AtomicBoolean(false)
        val calls = AtomicInteger()
        val batch = AutoScanDnsBatch {
            object : AutoScanDnsRequest {
                override fun start(answer: (List<InetAddress>) -> Unit) {
                    started.countDown()
                }
                override fun close() {
                    calls.incrementAndGet()
                    retiring.countDown()
                    check(releaseRetirement.await(5, TimeUnit.SECONDS))
                    retired.set(true)
                }
            }
        }
        val executor = Executors.newFixedThreadPool(2)
        try {
            val result = executor.submit<List<InetAddress>> {
                batch.resolve("host.example") { expiry.get() }
            }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            expiry.set(true)
            assertTrue(retiring.await(5, TimeUnit.SECONDS))
            val closing = CountDownLatch(1)
            val close = executor.submit {
                closing.countDown()
                batch.close()
                assertTrue("platform request must be retired on return", retired.get())
            }
            assertTrue(closing.await(5, TimeUnit.SECONDS))
            try {
                close.get(200, TimeUnit.MILLISECONDS)
                fail("batch close returned while platform cancellation was pending")
            } catch (_: TimeoutException) { }
            releaseRetirement.countDown()
            close.get(2, TimeUnit.SECONDS)
            assertTrue(result.get(2, TimeUnit.SECONDS).isEmpty())
            assertEquals(1, calls.get())
        } finally {
            releaseRetirement.countDown()
            batch.close()
            executor.shutdownNow()
        }
    }

    @Test fun expiredBeforeQueryDoesNotConstructOrStartRequest() {
        val creates = AtomicInteger()
        AutoScanDnsBatch {
            creates.incrementAndGet()
            error("expired")
        }.use { assertTrue(it.resolve("host.example") { true }.isEmpty()) }
        assertEquals(0, creates.get())
    }
}
