package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.SystemClock
import android.util.Log
import android.view.accessibility.AccessibilityNodeInfo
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
        val w = device.displayWidth
        val h = device.displayHeight
        // API 33 exposed the real scrollable Settings container but a
        // coordinate sweep ended back at the top without finding the row.
        // Scroll the actual Compose accessibility container instead of
        // sending gestures across nested settings controls. No navigation
        // state is injected and the real clickable row is still required.
        fun collect(node: AccessibilityNodeInfo?, result: MutableList<AccessibilityNodeInfo>, scrolls: MutableList<AccessibilityNodeInfo>) {
            if (node == null) return
            if (node.text?.toString()?.contains(target) == true || node.contentDescription?.toString()?.contains(target) == true) result.add(node)
            if (node.packageName?.toString() == app.packageName && node.isVisibleToUser && node.isScrollable) scrolls.add(node)
            for (index in 0 until node.childCount) collect(node.getChild(index), result, scrolls)
        }
        repeat(60) { step ->
            device.waitForIdle(1000L)
            val nodes = mutableListOf<AccessibilityNodeInfo>()
            val scrolls = mutableListOf<AccessibilityNodeInfo>()
            collect(instrumentation.uiAutomation.rootInActiveWindow, nodes, scrolls)
            if (nodes.isNotEmpty()) {
                // A UiObject2 obtained separately is a stale snapshot during Compose
                // recomposition (API 33 failure was diagnostic getVisibleBounds).
                // Only report the same virtual accessibility nodes used for the action.
                Log.i("AppRoutingUiFixture", "ROUTING_ROW_SEEN step=$step accessibility=${nodes.size}")
            }
            for (node in nodes) {
                var action: AccessibilityNodeInfo? = node
                while (action != null && !action.isClickable) action = action.parent
                if (action == null || !action.isVisibleToUser) continue
                var clicked = action.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                // API36 can expose the row after Back while its virtual click action
                // returns false. Use a fresh, visible node from the same package and
                // perform a real touch on that exact label, not a guessed coordinate.
                if (!clicked && device.currentPackageName == app.packageName) {
                    try {
                        // The merged Compose node may contain extra caption text or
                        // expose a content description instead of an exact-text node.
                        // Reacquire the actual visible label and use its screen bounds;
                        // never guess coordinates or bypass the actual Settings row.
                        val fresh = device.findObject(By.pkg(app.packageName).textContains(target))
                            ?: device.findObject(By.pkg(app.packageName).descContains(target))
                        val bounds = fresh?.visibleBounds ?: android.graphics.Rect().also {
                            if (node.isVisibleToUser && node.packageName?.toString() == app.packageName) {
                                node.getBoundsInScreen(it)
                            }
                        }
                        if (!bounds.isEmpty && bounds.centerX() in 1 until w && bounds.centerY() in 1 until h) {
                            clicked = device.click(bounds.centerX(), bounds.centerY())
                        }
                        Log.i("AppRoutingUiFixture", "ROUTING_REAL_TOUCH result=$clicked step=$step bounds=$bounds")
                    } catch (_: androidx.test.uiautomator.StaleObjectException) {
                        // Compose replaced the node: the next iteration reacquires it.
                    }
                }
                Log.i("AppRoutingUiFixture", "ROUTING_ACCESSIBILITY_ACTION result=$clicked step=$step")
                if (!clicked) continue
                if (device.wait(Until.hasObject(By.textContains(expectedText)), 7500L)) return
                // A re-opened valid routing page restores its previous scroll
                // position. API29 reached the actual CIDR section, not the top
                // mode heading. Confirm a unique routing-page marker, then
                // scroll back to the required heading without bypassing it.
                if (expectedText == normal && device.hasObject(By.textContains("Маршрутизация по IP / CIDR"))) {
                    Log.i("AppRoutingUiFixture", "ROUTING_VALID_PAGE_RESTORED_SCROLL")
                    repeat(16) {
                        device.swipe(w / 2, h * 30 / 100, w / 2, h * 76 / 100, 100)
                        device.waitForIdle(1000L)
                        if (device.hasObject(By.textContains(expectedText))) return
                    }
                }
                dumpUi("routing-action-no-warning")
                fail("Routing accessibility action succeeded but expected screen did not appear")
            }
            val forward = step < 30
            val scrollAction = if (forward) AccessibilityNodeInfo.ACTION_SCROLL_FORWARD else AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD
            // The outermost visible scrollable node is the settings list.
            val scroll = scrolls.firstOrNull { it.actionList.any { action -> action.id == scrollAction } }
            val moved = scroll?.performAction(scrollAction) == true
            Log.i("AppRoutingUiFixture", "ROUTING_SETTINGS_SCROLL step=$step forward=$forward accessibility=$moved containers=${scrolls.size}")
            if (!moved && scrolls.isEmpty()) {
                // Older platform fallback only when no scrollable semantics
                // were exposed, still using the actual visible screen.
                val upper = h * 32 / 100
                val lower = h * 76 / 100
                device.swipe(w / 2, if (forward) lower else upper, w / 2, if (forward) upper else lower, 100)
            }
            SystemClock.sleep(450L)
        }
        dumpUi("routing-unreachable")
        fail("Routing row not reachable in actual Settings")
    }

    private fun routingControl(label: String, click: Boolean = true): Boolean {
        val w = device.displayWidth
        val h = device.displayHeight
        fun find(node: AccessibilityNodeInfo?): AccessibilityNodeInfo? {
            if (node == null) return null
            if (node.text?.toString() == label && node.isVisibleToUser) {
                var action: AccessibilityNodeInfo? = node
                while (action != null && action.isEnabled && !action.isClickable && action.parent != null) action = action.parent
                return action
            }
            for (index in 0 until node.childCount) find(node.getChild(index))?.let { return it }
            return null
        }
        repeat(24) { step ->
            device.waitForIdle(1000L)
            val actual = find(instrumentation.uiAutomation.rootInActiveWindow)
            if (actual != null) {
                if (!click) return actual.isEnabled
                if (actual.isEnabled && actual.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return true
            }
            val forward = step < 12
            device.swipe(w / 2, if (forward) h * 70 / 100 else h * 30 / 100,
                w / 2, if (forward) h * 30 / 100 else h * 70 / 100, 100)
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
