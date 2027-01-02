package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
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
import java.io.DataInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VpnReleaseSmokeTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)

    @Test fun quickTileDeclarationAndForgedLauncherIntent() {
        val component = android.content.ComponentName(app, VentoQuickSettingsTile::class.java)
        @Suppress("DEPRECATION")
        val info = app.packageManager.getServiceInfo(component, 0)
        assertTrue(info.exported)
        assertEquals("android.permission.BIND_QUICK_SETTINGS_TILE", info.permission)
        val prefs = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val before = prefs.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, 0L)
        app.startActivity(Intent(app, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            .putExtra(QuickTileCommands.EXTRA_TICKET, "untrusted-external-intent"))
        assertTrue(device.wait(Until.hasObject(By.pkg(app.packageName)), 8_000))
        instrumentation.waitForIdleSync()
        SystemClock.sleep(300)
        assertEquals("An external launcher intent must not send a VPN command",
            before, prefs.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, 0L))
    }

    /** Exercise the exact minified JNI + URLTest code used by AUTO, with no live subscription. */
    @Test fun failedStateDoesNotBlockRealNativeUrlTest() = exerciseProbe(null)
    @Test fun proxyGetTraversesSelectedOutbound() = exerciseProbe("GET")
    @Test fun proxyHeadTraversesSelectedOutbound() = exerciseProbe("HEAD")
    // Production ICMP requires an explicit physical Network; the old
    // unbound loopback smoke test no longer exercises a supported path.
    // The exact native-provider runtime fixture separately requires a real
    // positive network-bound echo at its controlled emulator endpoint.
    @Test fun icmpEchoRejectsUnboundAndCancelledRequests() {
        val cm = app.getSystemService(android.net.ConnectivityManager::class.java)
        val address = InetAddress.getByName("127.0.0.1")
        val missing = PhysicalIcmpEcho.measure(cm, null, address, 1500) { true }
        assertEquals(PhysicalIcmpEcho.Status.CANCELLED, missing.status)
        assertEquals(0, missing.ms)
        val physical = AndroidDefaultNetworkMonitor.findPhysicalNetwork(app)
        val cancelled = PhysicalIcmpEcho.measure(cm, physical, address, 1500) { false }
        assertEquals(PhysicalIcmpEcho.Status.CANCELLED, cancelled.status)
        assertEquals(0, cancelled.ms)
    }

    private fun exerciseProbe(method: String?) {
        val prefs = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        prefs.edit().putString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_FAILED)
            .putBoolean(VentoVpnService.KEY_DESIRED, true).commit()
        val accepted = AtomicBoolean(false)
        val witnessStage = java.util.concurrent.atomic.AtomicReference("waiting")
        val witnessError = java.util.concurrent.atomic.AtomicReference("")
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { listener ->
            listener.soTimeout = 12_000
            val endpoint = Thread {
                runCatching {
                    listener.accept().use { socket ->
                        witnessStage.set("accepted")
                        socket.soTimeout = 6_000
                        val input = DataInputStream(socket.getInputStream())
                        val output = socket.getOutputStream()
                        check(input.readUnsignedByte() == 5)
                        val methods = ByteArray(input.readUnsignedByte())
                        input.readFully(methods)
                        output.write(byteArrayOf(5, 0)); output.flush()
                        witnessStage.set("negotiated")
                        check(input.readUnsignedByte() == 5)
                        check(input.readUnsignedByte() == 1)
                        input.readUnsignedByte() // RSV
                        val addressLength = when (input.readUnsignedByte()) {
                            1 -> 4
                            3 -> input.readUnsignedByte()
                            4 -> 16
                            else -> error("Invalid SOCKS address")
                        }
                        input.readFully(ByteArray(addressLength + 2))
                        output.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0)); output.flush()
                        witnessStage.set("connected")
                        // The reserved documentation IP is only a target inside the local
                        // SOCKS handshake; no outside network is contacted.
                        if (method != null) {
                            val start = ByteArray(method.length + 1)
                            input.readFully(start)
                            check(String(start) == "$method ")
                        }
                        var end = 0
                        val separator = byteArrayOf(13, 10, 13, 10)
                        repeat(8192) {
                            val b = input.readByte()
                            end = if (b == separator[end]) end + 1 else if (b == separator[0]) 1 else 0
                            if (end == separator.size) {
                                Thread.sleep(25)
                                // Mark the complete request before writing, then join
                                // the endpoint to verify the response was actually sent.
                                accepted.set(true)
                                witnessStage.set("request_complete")
                                output.write("HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".toByteArray())
                                output.flush()
                                witnessStage.set("responded")
                                return@use
                            }
                        }
                    }
                }.onFailure { witnessError.set(it.javaClass.simpleName) }
            }.apply { isDaemon = true; start() }
            val profile = SimpleProxyProfile("socks", "127.0.0.1", listener.localPort, "CI URLTest")
            if (method != null) {
                try {
                    assertTrue(VentoProbeSession.measureHttp(app, profile, method, localFixture = true) > 0)
                    endpoint.join(2_000)
                    assertTrue("Proxy witness must finish", !endpoint.isAlive)
                    assertTrue("Exact request missing: ${witnessStage.get()} ${witnessError.get()}", accepted.get())
                    assertEquals("responded", witnessStage.get())
                    assertEquals("", witnessError.get())
                } finally {
                    prefs.edit().clear().commit()
                    endpoint.join(1_000)
                }
                return
            }
            val runId = VentoProbeSession.start(app, profile)
            try {
                assertNull("A list check must not replace the active native session", VentoProbeSession.startIfIdle(app, profile))
                assertTrue(VentoProbeSession.owns(runId))
                assertFalse("Failed VPN left desired=true", prefs.getBoolean(VentoVpnService.KEY_DESIRED, true))
                val result = VentoProbeSession.test(runId, url = "http://192.0.2.1/generate_204", timeoutMillis = 6_000)
                assertEquals("Native URLTest error", "", result.error)
                // A native return can win scheduling against the Java peer's
                // post-write state. Wait for the real peer, not arbitrary sleep.
                endpoint.join(2_000)
                assertTrue("Native witness must finish", !endpoint.isAlive)
                assertTrue("No complete request reached local SOCKS; stage=${witnessStage.get()} error=${witnessError.get()} delay=${result.delayMillis}", accepted.get())
                assertEquals("responded", witnessStage.get())
                assertEquals("", witnessError.get())
                assertTrue("Expected a positive measured latency", result.delayMillis > 0L)
            } finally {
                VentoProbeSession.stop(runId)
                listener.close()
                endpoint.join(1_000)
                prefs.edit().clear().commit()
            }
        }
    }


    /**
     * Real native SOCKS peers, not mocks of the HTTP results. The barrier
     * proves that distinct proxy requests are simultaneously in flight.
     */
    private class BatchPeer(
        private val expectedHost: String,
        private val method: String?,
        private val barrier: java.util.concurrent.CountDownLatch,
        private val response: String?
    ) : java.io.Closeable {
        private val listener = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = listener.localPort
        val received = AtomicBoolean(false)
        val closedByClient = AtomicBoolean(false)
        val failure = java.util.concurrent.atomic.AtomicReference<Throwable?>(null)
        private val active = java.util.concurrent.atomic.AtomicReference<java.net.Socket?>(null)
        private val worker = Thread {
            try {
                listener.soTimeout = 12_000
                listener.accept().use { socket ->
                    active.set(socket)
                    socket.soTimeout = 12_000
                    val input = DataInputStream(socket.getInputStream())
                    val output = socket.getOutputStream()
                    check(input.readUnsignedByte() == 5)
                    input.readFully(ByteArray(input.readUnsignedByte()))
                    output.write(byteArrayOf(5, 0)); output.flush()
                    check(input.readUnsignedByte() == 5)
                    check(input.readUnsignedByte() == 1)
                    input.readUnsignedByte()
                    val address = when (input.readUnsignedByte()) {
                        1 -> InetAddress.getByAddress(ByteArray(4).also(input::readFully)).hostAddress
                        3 -> String(ByteArray(input.readUnsignedByte()).also(input::readFully), Charsets.US_ASCII)
                        4 -> InetAddress.getByAddress(ByteArray(16).also(input::readFully)).hostAddress
                        else -> error("Invalid SOCKS address")
                    }
                    val port = input.readUnsignedShort()
                    check(address == expectedHost && port == 443) { "Unexpected proxy target: $address:$port" }
                    output.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0)); output.flush()
                    if (method == null) {
                        // This is the actual production Home test, not the
                        // plaintext localFixture helper. A TLS ClientHello
                        // must reach this peer; deliberately don't forward it.
                        check(input.readUnsignedByte() == 22) { "Expected TLS handshake" }
                    } else {
                        val bytes = java.io.ByteArrayOutputStream()
                        var tail = 0
                        do {
                            val b = input.readUnsignedByte()
                            bytes.write(b)
                            tail = (tail shl 8) or b
                            check(bytes.size() <= 8192)
                        } while (tail != 0x0d0a0d0a)
                        check(bytes.toString("US-ASCII").startsWith("$method /generate_204 HTTP/1.1\r\n"))
                    }
                    received.set(true)
                    barrier.countDown()
                    check(barrier.await(3, java.util.concurrent.TimeUnit.SECONDS)) { "Requests were not parallel" }
                    if (response != null) {
                        output.write(response.toByteArray(Charsets.US_ASCII)); output.flush()
                    } else if (method != null) {
                        // Hold the real tunneled socket until cancellation.
                        // Closing the native stream can yield TCP EOF or reset.
                        closedByClient.set(try { input.read() == -1 } catch (_: java.net.SocketException) { true })
                    }
                }
            } catch (error: Throwable) {
                failure.set(error)
            }
        }.apply { isDaemon = true; start() }
        fun awaitDone() {
            worker.join(3000)
            assertFalse("Peer still running", worker.isAlive)
            assertNull("Peer error", failure.get())
            assertTrue("No request reached this particular peer", received.get())
        }
        override fun close() {
            runCatching { active.getAndSet(null)?.close() }
            runCatching { listener.close() }
            worker.join(1000)
        }
    }

    private fun resetHeadlessFixture() {
        VentoProbeSession.stop()
        app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE).edit()
            .clear().putString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
            .putBoolean(VentoVpnService.KEY_DESIRED, false).commit()
    }

    @Test fun proxyMethodsBatchThroughDistinctNativePeers() {
        resetHeadlessFixture()
        for (verb in listOf("GET", "HEAD")) {
            val barrier = java.util.concurrent.CountDownLatch(3)
            val ok = "HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            val denied = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            val peers = listOf(BatchPeer("proxy-probe.invalid", verb, barrier, ok),
                BatchPeer("proxy-probe.invalid", verb, barrier, ok),
                BatchPeer("proxy-probe.invalid", verb, barrier, denied))
            try {
                val deadPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
                val profiles = (peers.map { it.port } + deadPort).mapIndexed { index, port ->
                    SimpleProxyProfile("socks", "127.0.0.1", port, "method-$index")
                }
                val started = SystemClock.elapsedRealtime()
                val results = checkNotNull(VentoProbeSession.measureHttpChunk(app, profiles, verb,
                    cancelled = { false }, localFixture = true))
                assertEquals(4, results.size)
                profiles.take(2).forEach {
                    val result = checkNotNull(results[it.identity])
                    assertTrue("Positive peer not measured", result.delayMillis > 0 && result.error.isBlank())
                }
                profiles.drop(2).forEach {
                    val result = checkNotNull(results[it.identity])
                    assertFalse("HTTP 403 or dead peer cannot pass", result.delayMillis > 0 && result.error.isBlank())
                }
                peers.forEach { it.awaitDone() }
                android.util.Log.i("VentoFixture", "METHOD_BATCH verb=$verb peers=3 dead=1 ok=2 elapsed_ms=${SystemClock.elapsedRealtime()-started}")
            } finally { peers.forEach { it.close() }; VentoProbeSession.stop() }
        }
    }

    @Test fun methodBatchCancellationAndNativeTakeoverCloseEverySocket() {
        resetHeadlessFixture()
        for (takeover in listOf(false, true)) {
            val barrier = java.util.concurrent.CountDownLatch(2)
            val peers = List(2) { BatchPeer("proxy-probe.invalid", "GET", barrier, null) }
            val cancel = AtomicBoolean(false)
            val pool = java.util.concurrent.Executors.newSingleThreadExecutor()
            try {
                val profiles = peers.mapIndexed { index, peer ->
                    SimpleProxyProfile("socks", "127.0.0.1", peer.port, "hold-$index")
                }
                val future = pool.submit(java.util.concurrent.Callable {
                    VentoProbeSession.measureHttpChunk(app, profiles, "GET", cancel::get, localFixture = true)
                })
                assertTrue("Both native peers must be active", barrier.await(10, java.util.concurrent.TimeUnit.SECONDS))
                val started = SystemClock.elapsedRealtime()
                // This is the exact exclusive stop used by VentoVpnService
                // immediately before creating a production native server.
                if (takeover) VentoProbeSession.stop() else cancel.set(true)
                assertNull("Cancelled results cannot be persisted", future.get(5, java.util.concurrent.TimeUnit.SECONDS))
                peers.forEach {
                    it.awaitDone()
                    assertTrue("Native peer was not closed", it.closedByClient.get())
                }
                android.util.Log.i("VentoFixture", "METHOD_CANCEL takeover=$takeover elapsed_ms=${SystemClock.elapsedRealtime()-started}")
            } finally {
                cancel.set(true)
                VentoProbeSession.stop()
                pool.shutdownNow()
                peers.forEach { it.close() }
            }
            // Fresh exclusive owner must still start and pass after teardown.
            exerciseProbe("GET")
        }
    }

    @Test fun homeProxyListUsesParallelTlsAndDoesNotPersistFalseSuccess() {
        resetHeadlessFixture()
        val barrier = java.util.concurrent.CountDownLatch(2)
        val peers = List(2) { BatchPeer("www.gstatic.com", null, barrier, null) }
        val source = "https://127.0.0.1:9/ci-method-batch"
        val prefs = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        val history = app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE)
        val journal = DiagnosticsStore(app)
        try {
            for (name in listOf("vento_subscriptions", "vento_profiles", "vento_navigation", "vento_home_layout"))
                app.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
            history.edit().clear().putBoolean("auto_ping_enabled", false).putString("ping_method", "proxy_get").commit()
            journal.clear()
            val store = VpnProfileStore(app)
            val profiles = peers.mapIndexed { index, peer ->
                store.save("socks5://127.0.0.1:${peer.port}#Method%20$index")
            }
            store.select(profiles.first())
            val key = SubscriptionKey.key(prefs, source)
            prefs.edit().putStringSet("urls", setOf(source))
                .putStringSet("profiles_$key", profiles.mapTo(linkedSetOf()) { it.identity })
                .putString("custom_title_$key", "Method fixture")
                .putString("home_expanded_subscription", source)
                .putBoolean("home_all_subscriptions_collapsed", false)
                .putBoolean("auto_refresh_$key", false)
                .putInt("presentation_schema_$key", com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA).commit()
            app.startActivity(Intent(app, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
            val label = By.desc("Проверить пинг этой подписки")
            repeat(8) {
                if (!device.hasObject(label)) {
                    device.swipe(device.displayWidth / 2, device.displayHeight * 3 / 4,
                        device.displayWidth / 2, device.displayHeight / 3, 25)
                    device.waitForIdle()
                }
            }
            val button = device.wait(Until.findObject(label), 8000)
            assertNotNull("Manual subscription ping action missing", button)
            button!!.click()
            assertTrue("Actual TLS from both candidate inlets missing", barrier.await(15, java.util.concurrent.TimeUnit.SECONDS))
            peers.forEach { it.awaitDone() }
            val deadline = SystemClock.elapsedRealtime() + 12000
            while (SystemClock.elapsedRealtime() < deadline &&
                profiles.any { history.getLong("${it.identity}:list:proxy_get:at", 0) <= 0 })
                SystemClock.sleep(80)
            profiles.forEach {
                assertTrue("Actual manual result not persisted", history.getLong("${it.identity}:list:proxy_get:at", 0) > 0)
                assertEquals("Нет ответа · GET", history.getString("${it.identity}:list:proxy_get", null))
            }
            android.util.Log.i("VentoFixture", "METHOD_HOME_TLS_PARALLEL=true no_false_success=true")
        } finally {
            VentoProbeSession.stop()
            peers.forEach { it.close() }
            history.edit().clear().commit()
            prefs.edit().clear().commit()
        }
    }

    /** Exercise actual optimized Compose click dispatch, not just pure data helpers. */
    @Test fun homeSubscriptionButtonsDispatchActions() {
        val source = "https://127.0.0.1:9/ci-smoke"
        val prefs = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        app.getSharedPreferences("vento_profiles", Context.MODE_PRIVATE).edit().clear().commit()
        app.getSharedPreferences("vento_navigation", Context.MODE_PRIVATE).edit().clear().commit()
        app.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE).edit().clear().commit()
        app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE).edit()
            .clear().putBoolean("auto_ping_enabled", false).commit()
        app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE).edit()
            .clear().putString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_CONNECTING)
            .putBoolean(VentoVpnService.KEY_DESIRED, true).commit()
        val journal = DiagnosticsStore(app)
        journal.clear()
        val store = VpnProfileStore(app)
        val a = store.save("socks://127.0.0.1:9#CI%20node%20A")
        val b = store.save("socks://127.0.0.1:10#CI%20node%20B")
        store.select(a)
        val key = SubscriptionKey.key(prefs, source)
        prefs.edit().putStringSet("urls", setOf(source))
            .putStringSet("profiles_$key", setOf(a.identity, b.identity))
            .putString("custom_title_$key", "CI fixture")
            .putString("home_expanded_subscription", source)
            .putBoolean("home_all_subscriptions_collapsed", false)
            .putBoolean("auto_refresh_$key", false)
            .putInt("presentation_schema_$key", com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA).commit()

        app.startActivity(Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        assertTrue(device.wait(Until.hasObject(By.desc("АВТО · ЭТА ПОДПИСКА")), 15_000))
        fun awaitLog(marker: String, timeout: Long = 15_000) {
            val end = SystemClock.elapsedRealtime() + timeout
            while (SystemClock.elapsedRealtime() < end) {
                if (journal.read().contains(marker)) return
                SystemClock.sleep(150)
            }
            fail("No action in journal: $marker")
        }
        fun scrollToDescription(description: String) {
            repeat(10) { step ->
                if (device.wait(Until.hasObject(By.desc(description)), 300)) return
                val from = if (step < 5) device.displayHeight * 3 / 4 else device.displayHeight / 2
                val to = if (step < 5) device.displayHeight / 2 else device.displayHeight * 3 / 4
                device.swipe(device.displayWidth / 2, from, device.displayWidth / 2, to, 30)
                device.waitForIdle()
            }
            val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
            assertTrue("Missing action: $description; ${hierarchy.toString("UTF-8").take(12000)}",
                device.hasObject(By.desc(description)))
        }
        fun dismissVpnPermission() {
            // Android's VPN confirmation is an AlertActivity and may ignore Back.
            // Wait for the actual negative button rather than tapping during launch.
            val cancel = By.res("android", "button2").pkg("com.android.vpndialogs")
            assertTrue("VPN permission dialog did not show Cancel",
                device.wait(Until.hasObject(cancel), 10_000))
            device.findObject(cancel).click()
            assertTrue("VPN permission dialog did not close",
                device.wait(Until.gone(By.pkg("com.android.vpndialogs")), 10_000))
            device.waitForIdle()
        }
        // Opening Home must recover the stale "connecting" status from a killed process.
        awaitLog("recover state=connecting -> disconnected")
        awaitLog("catalog_ready sources=1")
        device.findObject(By.desc("АВТО · ЭТА ПОДПИСКА")).click()
        awaitLog("auto_click ready=true")
        awaitLog("auto mode=FAST count=2")
        dismissVpnPermission()
        scrollToDescription("Проверить пинг этой подписки")
        device.findObject(By.desc("Проверить пинг этой подписки")).click()
        awaitLog("request count=2")
        awaitLog("finish checked=", 20_000)
        scrollToDescription("Обновить подписку")
        device.findObject(By.desc("Обновить подписку")).click()
        awaitLog("HOME_REFRESH start")
        // Refresh of the deliberately blocked local URL must not erase the existing list.
        repeat(5) {
            if (!device.hasObject(By.text("CI node B"))) {
                device.swipe(device.displayWidth / 2, device.displayHeight * 3 / 4,
                    device.displayWidth / 2, device.displayHeight / 3, 25)
                device.waitForIdle()
            }
        }
        assertTrue("Manual server row missing", device.hasObject(By.text("CI node B")))
        device.findObject(By.text("CI node B")).click()
        awaitLog("server_click protocol=SOCKS5")
        awaitLog("select protocol=SOCKS5")
        assertEquals(b.identity, store.selected()?.identity)
        dismissVpnPermission()

        fun clickText(label: String) {
            val item = device.wait(Until.findObject(By.text(label)), 8_000)
            assertNotNull("Missing text: $label", item)
            item!!.click()
            device.waitForIdle()
        }
        fun clickDescription(label: String) {
            scrollToDescription(label)
            device.findObject(By.desc(label)).click()
            device.waitForIdle()
        }
        // Verify state across navigation, not just the presence of the buttons.
        scrollToDescription("Настройки")
        clickText("Все серверы")
        clickDescription("В избранное")
        val layout = app.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE)
        assertEquals(1, layout.getStringSet("starred_rows", emptySet())?.size)
        clickDescription("Только избранные")
        assertTrue(device.wait(Until.hasObject(By.text("1 из 2")), 8_000))
        clickDescription("Удалить из избранного")
        assertTrue(device.wait(Until.hasObject(By.text("Нет совпадений")), 8_000))
        clickText("Сбросить фильтры")
        assertTrue(device.wait(Until.hasObject(By.text("2 из 2")), 8_000))
        assertEquals(b.identity, store.selected()?.identity)
        clickDescription("Управление подписками")
        if (!device.hasObject(By.desc("Свернуть серверы"))) clickDescription("Развернуть серверы")
        scrollToDescription("Проверить пинг подписки")
        device.pressBack()
        assertTrue(device.wait(Until.hasObject(By.desc("Только избранные")), 8_000))
        clickDescription("Назад")

        clickDescription("Настройки")
        assertTrue(device.wait(Until.hasObject(By.text("6 · Нижний сектор")), 8000))
        val themes = listOf("1 · Мягкое свечение", "2 · Двойное кольцо", "3 · Щит",
            "4 · Встроенная кнопка", "5 · Авто и вручную", "6 · Нижний сектор")
        themes.forEachIndexed { index, title ->
            clickText("Тема кнопки VPN")
            clickText(title)
            assertTrue(device.wait(Until.gone(By.text(themes[(index + 1) % themes.size])), 3000))
            assertEquals(index + 1, layout.getInt("power_theme", -1))
        }
        assertTrue(device.wait(Until.hasObject(By.text("Вода с пузырьками")), 5000))
        val effects = listOf("Спокойная волна", "Двойная волна", "Вода с пузырьками", "Неоновая волна")
        effects.forEachIndexed { index, effect ->
            clickText("Эффект воды")
            clickText(effect)
            assertTrue(device.wait(Until.gone(By.text(effects[(index + 1) % effects.size])), 3000))
            assertEquals(index + 1, layout.getInt("power_water_style", -1))
        }
        clickDescription("Повторить анимацию")
        fun revealSetting(label: String, reverse: Boolean = false) {
            val x = device.displayWidth / 3
            val top = device.displayHeight / 3
            val bottom = device.displayHeight * 2 / 3
            repeat(32) { step ->
                val height = device.displayHeight
                val bounds = device.findObject(By.text(label))?.visibleBounds
                // The fixed Settings header legitimately lives in the top
                // tenth of the screen; the Back action is verified separately.
                val topLimit = if (label == "Настройки") 1 else height / 10
                if (bounds != null && bounds.centerY() in topLimit..(height * 4 / 5)) return
                // After a theme change Android versions can restore a different
                // scroll offset. Sweep both ways; don't repeatedly swipe at the
                // same list edge when the actual control is above the viewport.
                val upward = when {
                    bounds != null && bounds.centerY() < height / 10 -> true
                    bounds != null && bounds.centerY() > height * 4 / 5 -> false
                    step >= 16 -> !reverse
                    else -> reverse
                }
                device.swipe(x, if (upward) top else bottom, x, if (upward) bottom else top, 32)
                device.waitForIdle()
                SystemClock.sleep(90)
            }
            val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
            fail("Missing inline setting: $label; ${hierarchy.toString("UTF-8").take(15000)}")
        }
        revealSetting("Скорость на главной")
        fun setLiveTraffic(expected: Boolean) {
            // The real Material switch must expose a checked state and accept a
            // physical tap inside its own visible control, not the wide text row.
            val label = "Скорость на главной"
            fun findSwitch(): androidx.test.uiautomator.UiObject2? {
                device.findObject(By.descContains(label).checkable(true))?.let { return it }
                // Compose can expose the content description on a separate
                // semantics child. Select only that exact checkable ancestor.
                var node = device.findObject(By.desc(label))
                repeat(4) {
                    if (node?.isCheckable == true) return node
                    node = node?.parent
                }
                // If the label is represented separately from the control,
                // look within the actual labelled row, never a global switch.
                val row = device.findObject(By.text(label))?.parent ?: return null
                val switches = row.findObjects(By.checkable(true))
                return switches.singleOrNull()
            }
            // Wait for the vertical list's actual control to settle after a
            // swipe. Accessibility can expose an in-flight LazyColumn node;
            // the first touch during a fling merely stops scrolling.
            val findDeadline = SystemClock.elapsedRealtime() + 8_000
            var previousBounds: android.graphics.Rect? = null
            var stableSince = 0L
            var switchNode: androidx.test.uiautomator.UiObject2? = null
            while (SystemClock.elapsedRealtime() < findDeadline) {
                val candidate = findSwitch()
                val rect = candidate?.visibleBounds
                val safe = rect != null && rect.width() > 0 && rect.height() > 0 &&
                    rect.centerY() in (device.displayHeight / 10)..(device.displayHeight * 4 / 5)
                if (safe && rect == previousBounds) {
                    if (SystemClock.elapsedRealtime() - stableSince >= 700) {
                        switchNode = candidate
                        break
                    }
                } else {
                    stableSince = SystemClock.elapsedRealtime()
                    previousBounds = if (safe) rect else null
                }
                SystemClock.sleep(150)
            }
            val item = switchNode ?: run {
                val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
                fail("Missing settled checkable live-traffic switch; " + hierarchy.toString("UTF-8").take(22000))
                error("unreachable")
            }
            assertTrue("Unexpected switch state before clicking", item.isChecked == !expected)
            assertEquals(!expected, layout.getBoolean("live_traffic", !expected))
            assertTrue("Actual switch must be enabled and clickable", item.isEnabled && item.isClickable)
            val bounds = item.visibleBounds
            android.util.Log.i("VentoUiSmoke", "LIVE_TRAFFIC_TAP target=$bounds expected=$expected package=${device.currentPackageName}")
            // UiObject2.click injects a physical gesture at the validated
            // control. No semantic action, preference write, or silent retry.
            item.click()
            device.waitForIdle()
            val deadline = SystemClock.elapsedRealtime() + 5000
            while (layout.getBoolean("live_traffic", !expected) != expected &&
                SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(100)
            if (layout.getBoolean("live_traffic", !expected) != expected) {
                val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
                fail("Live-traffic switch did not persist $expected; " + hierarchy.toString("UTF-8").take(15000))
            }
            val checkDeadline = SystemClock.elapsedRealtime() + 5000
            while (findSwitch()?.isChecked != expected && SystemClock.elapsedRealtime() < checkDeadline)
                SystemClock.sleep(100)
            assertEquals("Switch must expose the new checked state", expected, findSwitch()?.isChecked)
        }
        setLiveTraffic(false)
        setLiveTraffic(true)
        listOf("Океан", "Изумруд", "Северное сияние", "Классика").forEachIndexed { index, name ->
            val option = "Стиль · $name"
            // Menu opening after recomposition is asynchronous on API 33.
            // Re-find the actual control and retry only if the expected menu
            // item is not available; selecting the theme is still mandatory.
            for (attempt in 0 until 3) {
                if (device.hasObject(By.text(option))) break
                revealSetting("Готовая тема")
                clickText("Готовая тема")
                if (device.wait(Until.hasObject(By.text(option)), 2_500)) break
            }
            clickText(option)
            val id = (index + 1) % 4
            assertEquals(id, layout.getInt("home_background", -1))
            assertEquals(id, layout.getInt("home_servers", -1))
            assertEquals(6 + id, layout.getInt("power_theme", -1))
        }
        revealSetting("Предпочтительный IP")
        val connection = app.getSharedPreferences("vento_connection_settings", Context.MODE_PRIVATE)
        fun selectMtu(value: Int) {
            val selector = By.desc("MTU $value")
            repeat(32) { step ->
                val bounds = try { device.findObject(selector)?.visibleBounds }
                    catch (_: androidx.test.uiautomator.StaleObjectException) { null }
                val height = device.displayHeight
                if (bounds != null && bounds.centerY() in (height / 5)..(height * 4 / 5)) {
                    device.waitForIdle()
                    val preset = device.wait(Until.findObject(selector), 3000) ?: return@repeat
                    preset.click()
                    val deadline = SystemClock.elapsedRealtime() + 5000
                    while (connection.getInt("tun_mtu", -1) != value && SystemClock.elapsedRealtime() < deadline) {
                        SystemClock.sleep(100)
                    }
                    if (connection.getInt("tun_mtu", -1) != value) {
                        device.waitForIdle()
                        device.findObject(selector)?.click()
                        device.waitForIdle()
                    }
                    assertEquals(value, connection.getInt("tun_mtu", -1))
                    device.waitForIdle()
                    return
                }
                val delta = when {
                    bounds != null && bounds.centerY() < height / 5 -> height / 4
                    bounds != null && bounds.centerY() > height * 4 / 5 -> -height / 4
                    step >= 16 -> height / 4
                    else -> -height / 4
                }
                device.swipe(device.displayWidth / 3, height / 2, device.displayWidth / 3, height / 2 + delta, 40)
                device.waitForIdle()
            }
            val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
            fail("Missing visible MTU preset: $value; ${hierarchy.toString("UTF-8").take(15000)}")
        }
        selectMtu(1380)
        selectMtu(1500)
        revealSetting("Подробная проверка пинга")
        device.waitForIdle()
        clickText("Подробная проверка пинга")
        if (!device.wait(Until.gone(By.text("Подробная проверка пинга")), 3000)) {
            clickText("Подробная проверка пинга")
        }
        assertTrue(device.wait(Until.hasObject(By.textContains("Серверов: 2 · Замеров")), 8_000))
        clickText("Перечитать")
        assertTrue(device.wait(Until.hasObject(By.text("ГОТОВО")), 8_000))
        device.pressBack()
        assertTrue(device.wait(Until.hasObject(By.text("Скорость на главной")), 2000) ||
            device.hasObject(By.text("Подробная проверка пинга")))
        revealSetting("Настройки", reverse = true)
        clickDescription("Назад")
        assertTrue(device.wait(Until.hasObject(By.desc("Настройки")), 8_000))
    }
}
