package com.vento.vpn.platform

import android.appwidget.AppWidgetManager
import android.content.ComponentName
import android.content.Intent
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WidgetLauncherTest {
    @Test fun requestCompact() = request(VentoCompactWidget::class.java)
    @Test fun requestStatus() = request(VentoStatusWidget::class.java)

    private fun request(provider: Class<*>) {
        // Only the dedicated launcher matrix answers the OS pin confirmation.
        assumeTrue(InstrumentationRegistry.getArguments().getString("widgetPin") == "true")
        assumeTrue(Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val app = instrumentation.targetContext
        val device = UiDevice.getInstance(instrumentation)
        app.startActivity(Intent(app, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP))
        assertTrue(device.wait(Until.hasObject(By.pkg(app.packageName)), 10_000))
        instrumentation.waitForIdleSync()
        val component = ComponentName(app, provider)
        @Suppress("DEPRECATION")
        assertFalse("Provider must not accept arbitrary external broadcasts",
            app.packageManager.getReceiverInfo(component, 0).exported)
        val manager = AppWidgetManager.getInstance(app)
        assertTrue("This launcher does not support widget pinning", manager.isRequestPinAppWidgetSupported)
        assertTrue("Launcher rejected requestPinAppWidget", manager.requestPinAppWidget(component, null, null))
    }
}
