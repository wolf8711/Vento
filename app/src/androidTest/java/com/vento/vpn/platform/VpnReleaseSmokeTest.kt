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

    /** Exercise the exact minified JNI + URLTest code used by AUTO, with no live subscription. */
    @Test fun failedStateDoesNotBlockRealNativeUrlTest() = exerciseProbe(null)
    @Test fun proxyGetTraversesSelectedOutbound() = exerciseProbe("GET")
    @Test fun proxyHeadTraversesSelectedOutbound() = exerciseProbe("HEAD")
    @Test fun icmpEchoMeasuresLoopback() {
        assertTrue(VentoProbeSession.icmpDelay(InetAddress.getByName("127.0.0.1"), null, 1500) > 0)
    }

    private fun exerciseProbe(method: String?) {
        val prefs = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        prefs.edit().putString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_FAILED)
            .putBoolean(VentoVpnService.KEY_DESIRED, true).commit()
        val accepted = AtomicBoolean(false)
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { listener ->
            listener.soTimeout = 12_000
            val endpoint = Thread {
                runCatching {
                    listener.accept().use { socket ->
                        socket.soTimeout = 6_000
                        val input = DataInputStream(socket.getInputStream())
                        val output = socket.getOutputStream()
                        check(input.readUnsignedByte() == 5)
                        val methods = ByteArray(input.readUnsignedByte())
                        input.readFully(methods)
                        output.write(byteArrayOf(5, 0)); output.flush()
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
                                output.write("HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".toByteArray())
                                accepted.set(true)
                                output.flush()
                                return@use
                            }
                        }
                    }
                }
            }.apply { isDaemon = true; start() }
            val profile = SimpleProxyProfile("socks", "127.0.0.1", listener.localPort, "CI URLTest")
            if (method != null) {
                try {
                    assertTrue(VentoProbeSession.measureHttp(app, profile, method, localFixture = true) > 0)
                    assertTrue(accepted.get())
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
                assertTrue("No request reached the local SOCKS endpoint", accepted.get())
                assertTrue("Expected a positive measured latency", result.delayMillis > 0L)
            } finally {
                VentoProbeSession.stop(runId)
                listener.close()
                endpoint.join(1_000)
                prefs.edit().clear().commit()
            }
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
            .putInt("presentation_schema_$key", 4).commit()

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
        clickText("Скорость на главной")
        assertFalse(layout.getBoolean("live_traffic", true))
        clickText("Скорость на главной")
        assertTrue(layout.getBoolean("live_traffic", false))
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
            repeat(18) {
                val bounds = device.findObject(selector)?.visibleBounds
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
                val delta = if (bounds != null && bounds.centerY() < height / 5) height / 4 else -height / 4
                device.swipe(device.displayWidth / 3, height / 2, device.displayWidth / 3, height / 2 + delta, 40)
                device.waitForIdle()
            }
            fail("Missing visible MTU preset: $value")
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
