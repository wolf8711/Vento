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
        xml.toString("UTF-8").chunked(2500).forEachIndexed { index, part ->
            Log.i("AppRoutingUiFixture", "UI_DIAGNOSTIC $reason $index $part")
        }
    }

    private fun visible(text: String) {
        val found = device.wait(Until.hasObject(By.textContains(text)), 7500L)
        if (!found) dumpUi("missing-text")
        assertTrue("Missing visible text: $text", found)
    }

    private fun enterRouting() {
        val target = By.textContains("Маршрутизация приложений")
        repeat(18) {
            val node = device.wait(Until.findObject(target), 350L)
            if (node != null) {
                device.waitForIdle(1000L)
                val fresh = device.findObject(target)
                if (fresh != null) {
                    var clickable = fresh
                    while (!clickable.isClickable && clickable.parent != null) clickable = clickable.parent
                    val bounds = clickable.visibleBounds
                    if (bounds.height() >= 26 && bounds.centerY() in 1 until device.displayHeight) {
                        clickable.click()
                        if (device.wait(Until.hasObject(By.textContains("Правила требуют проверки")), 4000L)) return
                        if (device.wait(Until.hasObject(By.text(normal)), 1000L)) {
                            dumpUi("unexpected-normal-routing")
                            fail("Routing opened but persisted invalid rules not displayed")
                        }
                    }
                }
            }
            val w = device.displayWidth
            val h = device.displayHeight
            device.swipe(w / 2, h * 80 / 100, w / 2, h * 27 / 100, 25)
            SystemClock.sleep(250L)
        }
        dumpUi("routing-unreachable")
        fail("Routing row not reachable in actual Settings")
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
