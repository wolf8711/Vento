package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Build
import android.Manifest
import com.vento.vpn.MainActivity
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Real Home import -> list ping -> cancel -> retry -> displayed/saved result.
 * TestOnly: run exclusively on a disposable emulator with explicit fixture flag.
 * All network traffic is loopback. 500 different proxy credentials share one
 * TCP endpoint; the second endpoint has a deliberately saturated accept queue.
 */
@RunWith(AndroidJUnit4::class)
class VentoBulkPingFixtureTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    private val loop = InetAddress.getByName("127.0.0.1")

    private fun startHome() {
        device.wakeUp()
        if (Build.VERSION.SDK_INT >= 33) device.executeShellCommand("wm dismiss-keyguard")
        app.startActivity(Intent(app, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        if (!device.wait(Until.hasObject(By.desc("Добавить")), 25_000)) {
            val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
            android.os.ParcelFileDescriptor.AutoCloseInputStream(
                instrumentation.uiAutomation.executeShellCommand("screencap -p /data/local/tmp/vento-bulk-ping-start-failure.png")
            ).use { it.readBytes() }
            fail("Actual Home Add unavailable; hierarchy=" + hierarchy.toString("UTF-8").take(15000))
        }
    }

    private fun tap(selector: BySelector, idle: Boolean = true) {
        repeat(13) { step ->
            val item = device.wait(Until.findObject(selector), 500)
            if (item != null && item.visibleBounds.height() > 0) {
                item.click()
                if (idle) device.waitForIdle()
                return
            }
            val top = device.displayHeight / 3
            val bottom = device.displayHeight * 4 / 5
            device.swipe(device.displayWidth / 2, if (step < 8) bottom else top,
                device.displayWidth / 2, if (step < 8) top else bottom, 32)
        }
        val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
        fail("Missing UI control: $selector; ${hierarchy.toString("UTF-8").take(10000)}")
    }

    private fun waitFor(label: String, timeout: Long = 15_000, predicate: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + timeout
        while (SystemClock.elapsedRealtime() < deadline) {
            if (predicate()) return
            SystemClock.sleep(40)
        }
        fail(label)
    }

    private fun status(message: String) {
        android.util.Log.i("VentoBulkPingFixture", message)
        instrumentation.sendStatus(2, Bundle().apply { putString("stream", "\n$message\n") })
    }

    private fun acceptUntilClosed(server: ServerSocket, count: AtomicInteger): Thread =
        Thread({
            while (!server.isClosed) {
                runCatching { server.accept().use { count.incrementAndGet() } }
                    .onFailure { if (!server.isClosed) SystemClock.sleep(10) }
            }
        }, "qa-local-accept").apply { isDaemon = true; start() }

    @Test fun fiveHundredAliasesMeasuredViaRealHomeAndCancelledSocketDoesNotPublish() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("bulkPingFixture") == "true")
        val subscriptions = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        val pings = app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE)
        for (name in listOf("vento_subscriptions", "vento_profiles", "vento_navigation", "vento_home_layout", "vento_vpn_status")) {
            assertTrue(app.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit())
        }
        assertTrue(pings.edit().clear().putBoolean("auto_ping_enabled", false)
            .putBoolean("ping_on_import", false).putInt("list_timeout_ms", 3000)
            .putString("ping_method", "tcp").commit())
        if (Build.VERSION.SDK_INT >= 33)
            instrumentation.uiAutomation.grantRuntimePermission(app.packageName, Manifest.permission.POST_NOTIFICATIONS)
        val goodConnections = AtomicInteger(0)
        val stalledConnections = AtomicInteger(0)
        val good = ServerSocket(0, 64, loop)
        val stalled = ServerSocket(0, 1, loop)
        val goodThread = acceptUntilClosed(good, goodConnections)
        var stalledThread: Thread? = null
        val fillers = mutableListOf<Socket>()
        try {
            // Linux's small pending accept queue eventually drops SYNs. Prove a
            // real local connect times out before testing cancellation (not fake delay).
            var saturated = false
            repeat(16) {
                if (saturated) return@repeat
                val fill = Socket()
                try {
                    fill.connect(InetSocketAddress(loop, stalled.localPort), 120)
                    fillers += fill
                } catch (_: SocketTimeoutException) {
                    fill.close()
                    saturated = true
                } catch (error: Exception) {
                    fill.close()
                    throw error
                }
            }
            assertTrue("Local pending accept queue did not become saturated", saturated)

            startHome()
            tap(By.desc("Добавить"))
            tap(By.text("Ручной ввод"))
            val input = checkNotNull(device.wait(Until.findObject(By.clazz("android.widget.EditText")), 8_000))
            input.click()
            val payload = (0 until 500).map { i ->
                "socks5://good$i:qa@127.0.0.1:${good.localPort}#QA%20node%20" + String.format(Locale.ROOT, "%03d", i)
            } + (0 until 5).map { i ->
                "socks5://blocked$i:qa@127.0.0.1:${stalled.localPort}#QA%20blocked%20$i"
            } + listOf("unknownfixture://unused@127.0.0.1:9#QA%20marker")
            input.text = payload.joinToString("\n")
            device.pressBack()
            assertTrue(device.wait(Until.hasObject(By.text("Добавить подписку")), 5_000))
            tap(By.text("Добавить"))
            waitFor("Real Home import did not publish local catalog", 25_000) {
                subscriptions.getStringSet("urls", emptySet()).orEmpty().size == 1
            }
            val source = subscriptions.getStringSet("urls", emptySet()).orEmpty().single()
            assertTrue(source.startsWith("vento-file://"))
            val key = MessageDigest.getInstance("SHA-256").digest(source.toByteArray(Charsets.UTF_8))
                .take(16).joinToString("") { "%02x".format(it.toInt() and 0xff) }
            val ids = subscriptions.getStringSet("profiles_$key", emptySet()).orEmpty().toSet()
            assertEquals(505, ids.size)
            val names = JSONObject(checkNotNull(subscriptions.getString("profile_names_$key", null)))
            val goodIds = ids.filter { names.optString(it).startsWith("QA node ") }
            val blockedIds = ids - goodIds.toSet()
            assertEquals(500, goodIds.size)
            assertEquals(5, blockedIds.size)
            fun measured(id: String): Boolean = pings.getString(id, null)?.let {
                it.endsWith(" мс · TCP") && (it.substringBefore(' ').toLongOrNull() ?: 0L) > 0L
            } == true
            val scanSelector = By.desc("Проверить пинг этой подписки")
            val cancelSelector = By.desc("Остановить пинг")
            // Do not wait for UI idle after starting; a real scan is in flight.
            val start = SystemClock.elapsedRealtime()
            tap(scanSelector, idle = false)
            waitFor("500 UI-initiated TCP measurements were not published before cancellation", 2_500) {
                goodIds.all(::measured)
            }
            val groupedElapsed = SystemClock.elapsedRealtime() - start
            assertEquals("500 identities must share one real direct endpoint measurement", 1, goodConnections.get())
            val cancel = device.wait(Until.findObject(cancelSelector), 800)
            assertNotNull("Stalled local socket was not still in flight", cancel)
            val cancelAt = SystemClock.elapsedRealtime()
            cancel!!.click()
            waitFor("List ping cancel did not restore the UI control", 1800) {
                device.hasObject(scanSelector) && !device.hasObject(cancelSelector)
            }
            val cancelElapsed = SystemClock.elapsedRealtime() - cancelAt
            SystemClock.sleep(3200)
            assertTrue("Cancelled endpoint must not publish stale failure/success", blockedIds.all { !pings.contains(it) })
            assertEquals(1, goodConnections.get())
            status("bulk_ping_rows=500 endpoint_accepts=1 first_saved_ms=$groupedElapsed cancel_control_ms=$cancelElapsed stale_blocked_results=0")

            // Release the local backlog and retry using the same real UI button.
            fillers.forEach { it.close() }
            fillers.clear()
            stalledThread = acceptUntilClosed(stalled, stalledConnections)
            SystemClock.sleep(180)
            val checkedAt = goodIds.maxOf { pings.getLong("${it}:checked_at", 0L) }
            tap(scanSelector, idle = false)
            waitFor("Retry did not persist every one of the 505 measured rows", 10_000) {
                ids.all(::measured) && goodIds.all { pings.getLong("${it}:checked_at", 0L) > checkedAt } &&
                    device.hasObject(scanSelector)
            }
            assertEquals("Retry must consume just one extra good-endpoint connection", 2, goodConnections.get())
            status("bulk_ping_retry_saved=505 good_endpoint_accepts_total=2")

            // Recreate the actual Home task and verify one saved result is
            // rendered on the independent Servers list, not only in prefs.
            startHome()
            tap(By.text("Все серверы"))
            val search = checkNotNull(device.wait(Until.findObject(By.clazz("android.widget.EditText")), 8_000))
            search.click()
            search.text = "QA node 000"
            waitFor("Server query did not locate the imported row", 8_000) {
                device.hasObject(By.text("QA node 000"))
            }
            device.pressBack()
            val identity = goodIds.single { names.optString(it) == "QA node 000" }
            val saved = checkNotNull(pings.getString(identity, null))
            assertTrue(device.wait(Until.hasObject(By.text(saved.substringBefore(" · "))), 8_000))
            assertTrue(device.wait(Until.hasObject(By.text("TCP")), 8_000))
            android.os.ParcelFileDescriptor.AutoCloseInputStream(
                instrumentation.uiAutomation.executeShellCommand("screencap -p /data/local/tmp/vento-bulk-ping-qa.png")
            ).use { it.readBytes() }
            status("bulk_ping_visible_saved=true")
        } finally {
            fillers.forEach { runCatching { it.close() } }
            runCatching { good.close() }
            runCatching { stalled.close() }
            goodThread.join(1000)
            stalledThread?.join(1000)
        }
    }
}
