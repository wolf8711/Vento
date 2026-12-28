package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Real Home import -> storage -> Servers UI -> settings, with no paid/network source. */
@RunWith(AndroidJUnit4::class)
class VentoCatalogFeatureSmokeTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    private fun startHome() {
        app.startActivity(Intent(app, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        assertTrue(device.wait(Until.hasObject(By.desc("Добавить")), 15_000))
    }
    private fun tap(selector: BySelector) {
        repeat(13) { step ->
            val item = device.wait(Until.findObject(selector), 500)
            try {
                if (item != null && item.visibleBounds.height() > 0) {
                    item.click()
                    device.waitForIdle()
                    return
                }
            } catch (_: androidx.test.uiautomator.StaleObjectException) {
                // Compose replaced this node between lookup and tap. Re-query,
                // without scrolling away from the newly rendered control.
                device.waitForIdle()
                return@repeat
            }
            val top = device.displayHeight / 3
            val bottom = device.displayHeight * 4 / 5
            device.swipe(device.displayWidth / 2, if (step < 8) bottom else top,
                device.displayWidth / 2, if (step < 8) top else bottom, 32)
            device.waitForIdle()
        }
        val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
        fail("Missing UI control: $selector; ${hierarchy.toString("UTF-8").take(13000)}")
    }
    private fun waitFor(label: String, timeout: Long = 15_000, predicate: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + timeout
        while (SystemClock.elapsedRealtime() < deadline) {
            if (predicate()) return
            SystemClock.sleep(120)
        }
        fail(label)
    }

    @Test fun manualImportSearchSortAndDeletePersistedCatalog() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("catalogFixture") == "true")
        val prefs = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        val layout = app.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE)
        val store = VpnProfileStore(app)
        for (name in listOf("vento_subscriptions", "vento_profiles", "vento_navigation", "vento_home_layout",
            VentoVpnService.STATUS_PREFS)) app.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
        app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE).edit().clear()
            .putBoolean("auto_ping_enabled", false).commit()
        val journal = DiagnosticsStore(app)
        journal.clear()
        startHome()
        tap(By.desc("Добавить"))
        assertTrue(device.wait(Until.hasObject(By.text("QR-код")), 5_000))
        assertTrue(device.hasObject(By.text("Из файла")))
        tap(By.text("Ручной ввод"))
        val input = device.wait(Until.findObject(By.clazz("android.widget.EditText")), 8_000)
        assertNotNull(input)
        input!!.click()
        input.text = "socks5://127.0.0.1:9#Zulu%20fixture\nsocks5://127.0.0.1:10#Alpha%20fixture\nunknownfixture://unused@127.0.0.1:11#Unavailable%20fixture"
        device.pressBack() // close IME; dialog must remain open
        assertTrue(device.wait(Until.hasObject(By.text("Добавить подписку")), 5_000))
        tap(By.text("Добавить"))
        waitFor("Real Home manual import did not complete") { journal.read().contains("HOME_IMPORT ui_applied") }
        val source = prefs.getStringSet("urls", emptySet()).orEmpty().single()
        assertTrue(source.startsWith("vento-file://"))
        val key = SubscriptionKey.key(prefs, source)
        assertEquals(2, store.profiles().size)
        assertEquals(2, prefs.getStringSet("profiles_$key", emptySet()).orEmpty().size)
        val unavailable = SingBoxConfigImporter.decodeGroups(prefs.getString("groups_$key", null)).single()
        assertEquals("Unavailable fixture", unavailable.name)
        assertTrue(unavailable.memberTags.isEmpty())
        assertFalse(prefs.getBoolean("auto_refresh_$key", true))
        // Recreate the task: the stored catalog must be used rather than the old in-memory list.
        startHome()
        tap(By.text("Все серверы"))
        assertTrue(device.wait(Until.hasObject(By.text("3 из 3")), 8_000))
        val query = device.wait(Until.findObject(By.clazz("android.widget.EditText")), 8_000)
        assertNotNull(query)
        query!!.click()
        query.text = "Zulu"
        waitFor("Search did not filter the saved catalog") { device.hasObject(By.text("1 из 3")) }
        device.pressBack() // dismiss keyboard before catalog controls
        assertTrue(device.wait(Until.hasObject(By.text("Zulu fixture")), 5_000))
        tap(By.desc("Очистить поиск"))
        assertTrue(device.wait(Until.hasObject(By.text("3 из 3")), 8_000))
        // Verify sorting state and protocol filter, not just menu existence.
        tap(By.desc("Сортировка"))
        tap(By.text("По имени"))
        waitFor("Sort setting did not persist") { layout.getInt("all_servers_sort", -1) == 1 }
        tap(By.text("Протокол"))
        tap(By.text("Недоступные"))
        assertTrue(device.wait(Until.hasObject(By.text("1 из 3")), 8_000))
        assertTrue(device.wait(Until.hasObject(By.text("Unavailable fixture")), 8_000))
        assertTrue(device.wait(Until.hasObject(By.text("Не поддерживается")), 8_000))
        tap(By.text("Недоступные"))
        tap(By.text("Все протоколы"))
        assertTrue(device.wait(Until.hasObject(By.text("3 из 3")), 8_000))
        tap(By.desc("Назад"))
        tap(By.desc("Настройки подписки"))
        tap(By.text("Диагностика"))
        assertTrue(device.wait(Until.hasObject(By.text("Диагностика подписки")), 8_000))
        tap(By.text("Закрыть"))
        tap(By.desc("Настройки подписки"))
        tap(By.text("Удалить подписку"))
        assertTrue(device.wait(Until.hasObject(By.text("Удалить подписку?")), 8_000))
        tap(By.text("Удалить"))
        waitFor("Delete did not persist") { prefs.getStringSet("urls", emptySet()).orEmpty().isEmpty() && store.profiles().isEmpty() }
        assertNull(prefs.getString("groups_$key", null))
        assertTrue(journal.read().contains("HOME_IMPORT"))
    }
}
