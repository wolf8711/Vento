package com.vento.vpn.platform

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VentoSubscriptionIdentitySmokeTest {
    @Test fun migratedFormatsSendOneStableDeviceIdAndOnlyVentoUserAgent() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val prefs = app.getSharedPreferences("vento_subscription_identity", Context.MODE_PRIVATE)
        val hwid = "f051dee8-7fec-4e8d-a68b-2032e3b82a1d"
        prefs.edit().putString("hwid", hwid).putString("user_agent", "Happ/4.13.0")
            .putBoolean("send_hwid", true).commit()
        try {
            val modes = listOf("@vento", "@json", "@singbox", "@mihomo", "@compare",
                "Happ/4.13.0", "INCY/4.0.8/android")
            val agents = modes.map { mode ->
                val headers = SubscriptionRequestIdentity.headers(app, mode)
                assertEquals(hwid, headers["x-hwid"])
                assertEquals("android", headers["x-device-os"])
                assertFalse(headers.keys.any { it.equals("x-client", true) || it.equals("X-Device-ID", true) })
                headers["User-Agent"]
            }.toSet()
            assertEquals(1, agents.size)
            assertTrue(agents.single()!!.startsWith("Vento/"))
            prefs.edit().putBoolean("send_hwid", false).commit()
            val privateHeaders = SubscriptionRequestIdentity.headers(app, "@json")
            assertFalse(privateHeaders.keys.any { it.startsWith("x-", true) })
            assertEquals(agents.single(), privateHeaders["User-Agent"])
        } finally {
            prefs.edit().clear().commit()
        }
    }
}
