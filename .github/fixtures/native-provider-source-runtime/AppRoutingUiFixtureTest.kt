package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.routing.AppRoutingStore
import java.io.ByteArrayOutputStream
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Real settings screen, using the same UI controls as a user. Disposable emulator only. */
@RunWith(AndroidJUnit4::class)
class AppRoutingUiFixtureTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    private val cm = app.getSystemService(ConnectivityManager::class.java)
    private val warning = "Сохранённые правила повреждены. VPN не применит их автоматически."
    private val confirm = "Сбросить выбор приложений и CIDR-правила?"
    private val normal = "Режим маршрутизации"

    private fun noVpn() = cm.allNetworks.none {
        cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }

    private fun click(selector: BySelector) {
        val node = device.wait(Until.findObject(selector), 7500L)
        assertNotNull("Missing control: $selector", node)
        node!!.click()
    }

    private fun dumpUi(reason: String) {
        val xml = ByteArrayOutputStream()
        device.dumpWindowHierarchy(xml)
        xml.toString("UTF-8").replace("\n", " ").replace("\r", " ").chunked(2000).forEachIndexed { index, part ->
            Log.i("AppRoutingUiFixture", "UI_DIAGNOSTIC $reason $index $part")
        }
    }

    private fun visible(text: String) {
        val found = device.wait(Until.hasObject(By.textContains(text)), 7500L)
        if (!found) dumpUi("missing-text")
        assertTrue("Missing visible text: $text", found)
    }

    private fun enterRouting(expectedText: String = "Правила требуют проверки") {
        val target = "Маршрутизация приложений"
        val title = By.pkg(app.packageName).text("Настройки")
        val row = By.pkg(app.packageName).textContains(target)
        val rowDescription = By.pkg(app.packageName).descContains(target)
        val w = device.displayWidth
        val h = device.displayHeight
        // Settings places Routing immediately below its title. After the system
        // Back navigation, Android can briefly expose the old Compose virtual
        // node or no current scroll container. Swiping then scrolled the new
        // Settings page into Appearance; an old node's touch opened a different
        // dropdown (observed on API33/36). Wait for the actual destination and
        // a fresh stable visible row, without any gesture during transition.
        fun settingsVisible(): Boolean = device.currentPackageName == app.packageName &&
            device.hasObject(title) &&
            (device.hasObject(row) || device.hasObject(rowDescription)) &&
            !device.hasObject(By.textContains(warning)) &&
            !device.hasObject(By.textContains(normal))
        var previous: android.graphics.Rect? = null
        var clicked = false
        for (step in 0 until 40) {
            device.waitForIdle(1000L)
            if (!settingsVisible()) {
                previous = null
                SystemClock.sleep(250L)
                continue
            }
            try {
                val fresh = device.findObject(row) ?: device.findObject(rowDescription)
                val bounds = fresh?.visibleBounds
                if (fresh == null || bounds == null || bounds.isEmpty ||
                    bounds.centerX() !in 1 until w || bounds.centerY() !in 1 until h) {
                    previous = null
                    SystemClock.sleep(250L)
                    continue
                }
                if (previous != bounds) {
                    previous = android.graphics.Rect(bounds)
                    SystemClock.sleep(250L)
                    continue
                }
                if (!settingsVisible()) {
                    previous = null
                    continue
                }
                // UiObject2.click targets this live visible row. No stale
                // AccessibilityNodeInfo bounds, guessed coordinate or swipe.
                fresh.click()
                clicked = true
                Log.i("AppRoutingUiFixture", "ROUTING_STABLE_SETTINGS_TOUCH step=$step bounds=$bounds")
                break
            } catch (_: androidx.test.uiautomator.StaleObjectException) {
                previous = null
                SystemClock.sleep(250L)
            }
        }
        if (!clicked) {
            dumpUi("routing-stable-settings-unreachable")
            fail("Routing row not reachable in actual stable Settings")
        }
        if (device.wait(Until.hasObject(By.textContains(expectedText)), 7500L)) return
        // A re-opened valid routing page restores its previous scroll position.
        // Only scroll after confirming a marker unique to the actual routing
        // screen; never send a gesture while the Settings page is still active.
        if (expectedText == normal && device.hasObject(By.textContains("Маршрутизация по IP / CIDR"))) {
            Log.i("AppRoutingUiFixture", "ROUTING_VALID_PAGE_RESTORED_SCROLL")
            repeat(16) {
                device.swipe(w / 2, h * 30 / 100, w / 2, h * 76 / 100, 100)
                device.waitForIdle(1000L)
                if (device.hasObject(By.textContains(expectedText))) return
            }
        }
        dumpUi("routing-action-no-warning")
        fail("Routing row touch did not open expected screen")
    }

    private fun routingControl(label: String, click: Boolean = true): Boolean {
        val w = device.displayWidth
        val h = device.displayHeight
        val selector = By.pkg(app.packageName).text(label)
        fun routingVisible() = device.currentPackageName == app.packageName &&
            (device.hasObject(By.pkg(app.packageName).textContains(normal)) ||
                device.hasObject(By.pkg(app.packageName).textContains("Маршрутизация по IP / CIDR")) ||
                device.hasObject(By.pkg(app.packageName).text("Сохранить правила")))
        data class Target(val rect: android.graphics.Rect, val enabled: Boolean, val clickable: Boolean)
        var previous: Target? = null
        // API36 sometimes exposes a visible, enabled Compose button in the
        // multi-window UiDevice hierarchy while rootInActiveWindow's virtual
        // ACTION_CLICK is unavailable. Use the actual fresh UiObject2 for the
        // exact app control, with two stable visible observations. Do not
        // scroll a visible control away on an accessibility action failure.
        repeat(40) { step ->
            device.waitForIdle(1000L)
            if (!routingVisible()) {
                previous = null
                SystemClock.sleep(250L)
                return@repeat
            }
            try {
                var node = device.findObject(selector)
                var climbed = 0
                while (node != null && node.isEnabled && !node.isClickable && climbed++ < 4) {
                    node = node.parent
                }
                if (node != null && (node.isClickable || !node.isEnabled)) {
                    val bounds = node.visibleBounds
                    if (!bounds.isEmpty && bounds.centerX() in 1 until w && bounds.centerY() in 1 until h) {
                        val target = Target(android.graphics.Rect(bounds), node.isEnabled, node.isClickable)
                        if (target == previous && routingVisible()) {
                            Log.i("AppRoutingUiFixture","ROUTING_STABLE_CONTROL label=$label enabled=${target.enabled} bounds=${target.rect}")
                            if (!click) return target.enabled
                            if (target.enabled && target.clickable) {
                                node.click()
                                return true
                            }
                        }
                        previous = target
                        SystemClock.sleep(250L)
                        return@repeat
                    }
                }
            } catch (_: androidx.test.uiautomator.StaleObjectException) {
                previous = null
                SystemClock.sleep(250L)
                return@repeat
            }
            previous = null
            // Only a missing control on the confirmed routing screen is a
            // reason to scroll. Subsequent persisted-policy assertions remain
            // mandatory, so a misplaced click cannot produce a pass.
            if (routingVisible()) {
                val forward = step < 20
                device.swipe(w / 2, if (forward) h * 70 / 100 else h * 30 / 100,
                    w / 2, if (forward) h * 30 / 100 else h * 70 / 100, 100)
            }
            SystemClock.sleep(300L)
        }
        dumpUi("missing-routing-control")
        throw AssertionError("Routing control unavailable: $label")
    }

    @Test fun corruptRulesCancelResetAndPreserveRestoredPolicy() {
        assertTrue(Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable", InstrumentationRegistry.getArguments().getString("fixture"))
        assertTrue(noVpn())
        val prefs = app.getSharedPreferences("vento_app_routing", Context.MODE_PRIVATE)
        val store = AppRoutingStore(app)
        val old = prefs.all.toMap()
        val key = "fixture_unrelated"
        fun corrupt() {
            assertTrue(prefs.edit().putString("mode", "invalid-mode")
                .putStringSet("packages", setOf("fixture.example"))
                .putString("direct_cidrs", "invalid-cidr").putInt("proxy_cidrs", 7)
                .putString(key, "untouched").commit())
            assertFalse(store.load().valid)
        }
        corrupt()
        val activity = instrumentation.startActivitySync(Intent(app, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        try {
            click(By.desc("Настройки"))
            // Routing is a primary VPN control, visible without scrolling past appearance panels.
            visible("Маршрутизация приложений")
            Log.i("AppRoutingUiFixture", "ROUTING_SETTINGS_INITIAL_VISIBLE")
            enterRouting()
            visible(warning)
            val bad = prefs.all.toMap()
            click(By.text("Сброс правил"))
            visible(confirm)
            assertEquals(bad, prefs.all)
            click(By.text("Отмена"))
            visible(warning)
            visible("Сброс правил")
            assertFalse(device.hasObject(By.text(confirm)))
            assertEquals(bad, prefs.all)
            assertTrue(noVpn())

            device.pressBack()
            enterRouting()
            visible(warning)
            assertEquals(bad, prefs.all)
            click(By.text("Сброс правил"))
            visible(confirm)
            click(By.text("Сбросить"))
            visible(normal)
            assertEquals(AppRoutingSettings(), store.load())
            assertEquals("untouched", prefs.getString(key, null))
            assertTrue(noVpn())

            device.pressBack()
            corrupt()
            enterRouting()
            visible(warning)
            click(By.text("Сброс правил"))
            visible(confirm)
            // While confirmation is visible, another valid policy is restored.
            val restored = AppRoutingSettings(AppRoutingMode.EXCLUDE, setOf("fixture.example"),
                directCidrs = listOf("192.0.2.0/24"), proxyCidrs = listOf("198.51.100.0/24"))
            store.save(restored)
            assertEquals(restored, store.load())
            val before = prefs.all.toMap()
            click(By.text("Сбросить"))
            visible(normal)
            visible("Через VPN идут все приложения, кроме отмеченных.")
            assertEquals(restored, store.load())
            assertEquals(before, prefs.all)
            assertTrue(noVpn())
            Log.i("AppRoutingUiFixture", "ROUTING_CORRUPT_UI_PASS cancel=1 persisted=1 reset=1 restored=1 unrelated=1 vpn_started=0")

            // Normal edits are one complete draft: no automatic mutation of the
            // persisted policy, no partial invalid INCLUDE, and no stale restore.
            routingControl("Все")
            assertEquals(restored, store.load())
            routingControl("Сохранить правила")
            assertTrue(device.wait(Until.hasObject(By.textContains("Сохранено.")), 7500L))
            val saved = restored.copy(mode = AppRoutingMode.ALL)
            assertEquals(saved, store.load())
            routingControl("Чёрный список")
            assertEquals(saved, store.load())
            val newer = restored.copy(mode = AppRoutingMode.INCLUDE)
            store.save(newer)
            val newerRaw = prefs.all.toMap()
            routingControl("Сохранить правила")
            assertTrue(device.wait(Until.hasObject(By.textContains("Правила изменились.")), 7500L))
            assertEquals(newerRaw, prefs.all)
            assertEquals(newer, store.load())
            routingControl("Все")
            routingControl("Отмена")
            assertEquals(newer, store.load())
            assertFalse(store.replaceIfCurrent(saved, restored))
            assertEquals(newer, store.load())
            // The previous API 36 run lost the active app window during the
            // final hardware-back/scroll sequence. Establish the visible draft
            // cancellation and use the fixed in-app navigation control here.
            // Earlier cycles still exercise actual hardware Back.
            visible("Изменения отменены.")
            assertEquals(app.packageName, device.currentPackageName)
            store.save(AppRoutingSettings())
            click(By.desc("Назад"))
            assertTrue("In-app back did not return to Vento", device.wait(Until.hasObject(By.pkg(app.packageName)), 7500L))
            Log.i("AppRoutingUiFixture", "ROUTING_DRAFT_IN_APP_BACK_VISIBLE")
            enterRouting(normal)
            routingControl("Белый список")
            assertFalse(routingControl("Сохранить правила", click = false))
            assertEquals(AppRoutingSettings(), store.load())
            routingControl("Отмена")
            assertEquals(AppRoutingSettings(), store.load())
            assertEquals("untouched", prefs.getString(key, null))
            assertTrue(noVpn())
            Log.i("AppRoutingUiFixture", "ROUTING_DRAFT_UI_PASS edit_deferred=1 saved=1 stale_ui=1 stale_store=1 cancel=1 empty_include=1 unrelated=1 vpn_started=0")
        } finally {
            instrumentation.runOnMainSync { activity.finish() }
            val editor = prefs.edit().clear()
            old.forEach { (k, v) ->
                when (v) {
                    is String -> editor.putString(k, v)
                    is Int -> editor.putInt(k, v)
                    is Long -> editor.putLong(k, v)
                    is Float -> editor.putFloat(k, v)
                    is Boolean -> editor.putBoolean(k, v)
                    is Set<*> -> editor.putStringSet(k, v.map { it as String }.toSet())
                    else -> error("Unknown fixture preference type")
                }
            }
            assertTrue(editor.commit())
            assertTrue(noVpn())
        }
    }
}
