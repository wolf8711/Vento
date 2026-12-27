package com.vento.vpn.platform

import android.Manifest
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.SimpleProxyProfile
import com.vento.vpn.core.profile.VpnProfileStore
import java.io.Closeable
import java.io.DataInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * QA-only native owner regression. No remote proxy, external forwarding, live subscription,
 * or production source changes. The first SOCKS peer receives a request then withholds
 * HTTP data until manual VPN startup cancels the real libbox URLTest.
 */
@RunWith(AndroidJUnit4::class)
class VentoHeadlessTakeoverFixtureTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)

    private class SocksPeer(private val holdResponse: Boolean) : Closeable {
        private val socket = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = socket.localPort
        val requestReceived = CountDownLatch(1)
        val peerReleased = CountDownLatch(1)
        val failure = AtomicReference<Throwable?>(null)
        @Volatile private var accepted: Socket? = null
        private val worker = Thread({
            try {
                socket.soTimeout = 12_000
                socket.accept().use { connection ->
                    accepted = connection
                    connection.soTimeout = 15_000
                    val input = DataInputStream(connection.getInputStream())
                    val output = connection.getOutputStream()
                    check(input.readUnsignedByte() == 5)
                    input.readFully(ByteArray(input.readUnsignedByte()))
                    output.write(byteArrayOf(5, 0)); output.flush()
                    check(input.readUnsignedByte() == 5)
                    check(input.readUnsignedByte() == 1)
                    input.readUnsignedByte()
                    val addressLength = when (input.readUnsignedByte()) {
                        1 -> 4
                        3 -> input.readUnsignedByte()
                        4 -> 16
                        else -> error("Invalid SOCKS address")
                    }
                    input.readFully(ByteArray(addressLength + 2))
                    output.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0)); output.flush()
                    var matched = 0
                    val end = byteArrayOf(13, 10, 13, 10)
                    repeat(8192) {
                        val value = input.readByte()
                        matched = if (value == end[matched]) matched + 1 else if (value == 13.toByte()) 1 else 0
                        if (matched == 4) {
                            requestReceived.countDown()
                            if (holdResponse) {
                                // Only an EOF/reset counts as native cancellation. A timeout does not.
                                try { check(input.read() == -1) { "Unexpected extra HTTP data" } }
                                catch (_: SocketException) { /* remote socket reset */ }
                            } else {
                                output.write("HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".toByteArray())
                                output.flush()
                            }
                            peerReleased.countDown()
                            return@use
                        }
                    }
                    error("Incomplete HTTP request")
                }
            } catch (error: Throwable) {
                failure.set(error)
            }
        }, "Vento-QA-SOCKS-peer").apply { isDaemon = true; start() }
        override fun close() {
            runCatching { accepted?.close() }
            runCatching { socket.close() }
            worker.join(1_000)
        }
    }

    private fun await(label: String, timeoutMillis: Long, predicate: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + timeoutMillis
        while (SystemClock.elapsedRealtime() < deadline) {
            if (predicate()) return
            SystemClock.sleep(50L)
        }
        fail(label)
    }

    @Test fun manualStartTakesOwnershipFromActualInFlightHeadlessProbe() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("headlessTakeoverFixture") == "true")
        val journal = DiagnosticsStore(app)
        val status = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val cm = app.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        fun hasTun(): Boolean = cm.allNetworks.any {
            cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
        for (name in listOf("vento_subscriptions", "vento_profiles", "vento_navigation",
            "vento_home_layout", "vento_app_routing", VentoVpnService.STATUS_PREFS)) {
            app.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
        }
        app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE).edit().clear()
            .putBoolean("auto_ping_enabled", false).commit()
        journal.clear()
        if (Build.VERSION.SDK_INT >= 33) {
            instrumentation.uiAutomation.grantRuntimePermission(app.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        // A separate local non-forwarding endpoint is used for the manual tunnel.
        ServerSocket(0, 20, InetAddress.getByName("127.0.0.1")).use { manual ->
            SocksPeer(holdResponse = true).use { waiting ->
                val selected = VpnProfileStore(app).save("socks5://127.0.0.1:${manual.localPort}#QA%20manual")
                app.startActivity(Intent(app, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
                assertTrue(device.wait(Until.hasObject(By.desc("Подключить VPN")), 12_000))
                // Consent must be launched by the real foreground Activity, not an
                // instrumentation-context background start. Warm up one local unverified
                // manual TUN, then stop it before initiating the in-flight native URLTest.
                if (VpnService.prepare(app) != null) {
                    device.findObject(By.desc("Подключить VPN")).click()
                    val allow = device.wait(Until.findObject(By.res("android", "button1").pkg("com.android.vpndialogs")), 12_000)
                    if (allow == null) {
                        val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
                        fail("VPN consent absent after real foreground click: ${hierarchy.toString("UTF-8").take(6000)}")
                    }
                    allow!!.click()
                    await("Warm-up TUN not ready", 12_000) {
                        status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY && hasTun()
                    }
                    val warmStop = device.wait(Until.findObject(By.desc("Отключить VPN")), 6_000)
                    assertNotNull(warmStop)
                    warmStop!!.click()
                    await("Warm-up native TUN not released", 12_000) {
                        status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_DISCONNECTED && !hasTun()
                    }
                    assertTrue(device.wait(Until.hasObject(By.desc("Подключить VPN")), 8_000))
                    assertNull("VPN permission must already be granted", VpnService.prepare(app))
                    journal.clear()
                }
                val probe = SimpleProxyProfile("socks", "127.0.0.1", waiting.port, "QA blocked URLTest")
                val runId = VentoProbeSession.start(app, probe)
                val result = AtomicReference<VentoProbeSession.Result?>(null)
                val finished = CountDownLatch(1)
                val worker = Thread({
                    try {
                        result.set(VentoProbeSession.test(runId, url = "http://192.0.2.1/generate_204", timeoutMillis = 12_000))
                    } finally { finished.countDown() }
                }, "Vento-QA-inflight-URLTest").apply { isDaemon = true; start() }
                try {
                    assertTrue("Real native URLTest did not reach local peer; failure=${waiting.failure.get()}",
                        waiting.requestReceived.await(5, TimeUnit.SECONDS))
                    assertTrue("Headless probe must own the native core before click", VentoProbeSession.owns(runId))
                    assertEquals("Headless test finished before takeover", 1L, finished.count)

                    val button = device.findObject(By.desc("Подключить VPN"))
                    assertNotNull(button)
                    val before = SystemClock.elapsedRealtime()
                    button!!.click()
                    await("Manual TUN_READY missing; journal=${journal.read().takeLast(2000)}", 8_000) {
                        status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                            status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) == selected.identity && hasTun()
                    }
                    val readyMs = SystemClock.elapsedRealtime() - before
                    assertFalse("Headless owner survived manual tunnel activation", VentoProbeSession.owns(runId))
                    assertTrue("Old native client did not finish in bounded time", finished.await(2, TimeUnit.SECONDS))
                    assertTrue("Old peer never saw EOF/reset after takeover; failure=${waiting.failure.get()}",
                        waiting.peerReleased.await(2, TimeUnit.SECONDS))
                    assertNull("Local fixture peer error", waiting.failure.get())
                    assertTrue("Cancelled probe must not report successful latency",
                        result.get()?.let { it.error.isNotBlank() || it.delayMillis <= 0L } == true)
                    assertNull("Headless probe cannot replace an active unverified VPN", VentoProbeSession.startIfIdle(app, probe))
                    val releasedMs = Regex("stage=probe_released ms=(\\d+)").findAll(journal.read()).lastOrNull()
                        ?.groupValues?.get(1)?.toLongOrNull()
                    assertNotNull("Missing real service cleanup timing", releasedMs)
                    android.util.Log.i("VentoFixture", "headless_takeover_ready_ms=$readyMs probe_released_ms=$releasedMs old_peer_closed=true")

                    val stop = device.wait(Until.findObject(By.desc("Отключить VPN")), 6_000)
                    assertNotNull(stop)
                    stop!!.click()
                    await("Manual tunnel not released", 12_000) {
                        !hasTun() && status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_DISCONNECTED
                    }

                    // A fresh successful native URLTest proves the process-global command.sock
                    // and its monitor are usable after headless -> manual -> stopped.
                    SocksPeer(holdResponse = false).use { healthy ->
                        val next = VentoProbeSession.start(app,
                            SimpleProxyProfile("socks", "127.0.0.1", healthy.port, "QA healthy URLTest"))
                        try {
                            val proof = VentoProbeSession.test(next, url = "http://192.0.2.1/generate_204", timeoutMillis = 6_000)
                            assertTrue("Native probe could not restart: ${proof.error}", proof.error.isBlank() && proof.delayMillis > 0L)
                            assertTrue(healthy.requestReceived.await(1, TimeUnit.SECONDS))
                            assertNull(healthy.failure.get())
                            android.util.Log.i("VentoFixture", "headless_takeover_cleanup_retest_ms=${proof.delayMillis}")
                        } finally { VentoProbeSession.stop(next) }
                    }
                } finally {
                    VentoProbeSession.stop(runId)
                    runCatching { app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)) }
                    worker.join(2_000)
                }
            }
        }
    }
}
