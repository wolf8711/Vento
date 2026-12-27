package com.vento.vpn.platform

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.provider.MediaStore
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Real system document picker with a local synthetic file (no camera or network). */
@RunWith(AndroidJUnit4::class)
class VentoFileImportSmokeTest {
    @Test fun importLocalTextThroughSystemPicker() {
        assumeTrue(Build.VERSION.SDK_INT >= 29)
        assumeTrue(InstrumentationRegistry.getArguments().getString("fileFixture") == "true")
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val app = instrumentation.targetContext
        val device = UiDevice.getInstance(instrumentation)
        val journal = DiagnosticsStore(app)
        for (name in listOf("vento_subscriptions", "vento_profiles", "vento_navigation", "vento_home_layout",
            VentoVpnService.STATUS_PREFS)) app.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
        app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE).edit().clear()
            .putBoolean("auto_ping_enabled", false).commit()
        journal.clear()
        val name = "vento-ci-fixture.txt"
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, name)
            put(MediaStore.Downloads.MIME_TYPE, "text/plain")
        }
        val uri = requireNotNull(app.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values))
        try {
            app.contentResolver.openOutputStream(uri)!!.use { it.write("socks5://127.0.0.1:9#File%20fixture\n".toByteArray()) }
            app.startActivity(Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
            device.wait(Until.findObject(By.desc("Добавить")), 15_000)!!.click()
            device.wait(Until.findObject(By.text("Из файла")), 8_000)!!.click()
            var file = device.wait(Until.findObject(By.text(name)), 5_000)
            if (file == null) {
                val roots = device.wait(Until.findObject(By.desc("Show roots")), 1500)
                    ?: device.wait(Until.findObject(By.desc("Open navigation drawer")), 1500)
                    ?: device.wait(Until.findObject(By.desc("Показать корневые папки")), 1500)
                roots?.click()
                val downloads = device.wait(Until.findObject(By.text("Downloads")), 3000)
                    ?: device.wait(Until.findObject(By.text("Загрузки")), 3000)
                downloads?.click()
                file = device.wait(Until.findObject(By.text(name)), 8_000)
            }
            if (file == null) {
                val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
                fail("System file picker did not expose fixture: ${hierarchy.toString("UTF-8").take(13000)}")
            }
            file!!.click()
            assertTrue(device.wait(Until.hasObject(By.text("Добавить подписку")), 10_000))
            device.wait(Until.findObject(By.text("Добавить")), 8_000)!!.click()
            val until = SystemClock.elapsedRealtime() + 15_000
            val store = VpnProfileStore(app)
            while (SystemClock.elapsedRealtime() < until && !store.profiles().any { it.name == "File fixture" }) {
                SystemClock.sleep(120)
            }
            assertEquals(listOf("File fixture"), store.profiles().map { it.name })
        } finally {
            app.contentResolver.delete(uri, null, null)
        }
    }
}
