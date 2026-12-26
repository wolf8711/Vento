package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Real Android VPN permission, TUN establishment, cancel and repeat, only on disposable CI devices. */
@RunWith(AndroidJUnit4::class)
class VentoVpnLifecycleFixtureTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    @Test fun cancelAndRestartRealTunWithoutExternalPeer() {
        // This fixture grants the emulator VPN permission; keep it separate
        // from the normal UI test which deliberately cancels that permission.
        assumeTrue(InstrumentationRegistry.getArguments().getString("lifecycleFixture") == "true")
        val status = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val journal = DiagnosticsStore(app)
        val manager = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        @Suppress("DEPRECATION")
        fun hasTun(): Boolean = manager.allNetworks.any { manager.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
        fun await(label: String, timeout: Long, predicate: () -> Boolean) {
            val end = SystemClock.elapsedRealtime() + timeout
            while (SystemClock.elapsedRealtime() < end) {
                if (predicate()) return
                SystemClock.sleep(80)
            }
            fail("$label; state=${status.getString(VentoVpnService.KEY_STATE, null)}")
        }
        // Local listener accepts and deliberately never forwards any bytes.
        // This holds the full-route validation in startup until the user cancels,
        // with no live VPN subscription, DNS, HTTP or other outside traffic from the peer.
        ServerSocket(0, 32, InetAddress.getByName("127.0.0.1")).use { listener ->
            val running = AtomicBoolean(true)
            val sockets = CopyOnWriteArrayList<java.net.Socket>()
            val worker = Thread {
                while (running.get()) {
                    try { sockets.add(listener.accept()) } catch (_: Exception) { break }
                }
            }.apply { isDaemon = true; start() }
            try {
                for (name in listOf("vento_subscriptions", "vento_profiles", "vento_navigation", "vento_home_layout",
                    VentoVpnService.STATUS_PREFS)) app.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
                app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE).edit().clear()
                    .putBoolean("auto_ping_enabled", false).commit()
                journal.clear()
                val store = VpnProfileStore(app)
                store.select(store.save("socks5://127.0.0.1:${listener.localPort}#Lifecycle%20fixture"))
                app.startActivity(Intent(app, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
                repeat(2) { attempt ->
                    val button = device.wait(Until.findObject(By.desc("Подключить VPN")), 15_000)
                    assertNotNull(button)
                    val before = SystemClock.elapsedRealtime()
                    button!!.click()
                    // Android 13+ asks for notification permission before it
                    // opens the VPN consent Activity. Exercise the real system
                    // dialog instead of silently pre-granting it with adb.
                    if (android.os.Build.VERSION.SDK_INT >= 33 &&
                        app.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
                            android.content.pm.PackageManager.PERMISSION_GRANTED) {
                        val notificationAllow = device.wait(Until.findObject(
                            By.res("com.android.permissioncontroller", "permission_allow_button")), 5_000)
                            ?: device.findObject(By.res("com.google.android.permissioncontroller", "permission_allow_button"))
                        notificationAllow?.let {
                            it.click()
                            device.waitForIdle()
                        }
                    }
                    if (VpnService.prepare(app) != null) {
                        val allow = device.wait(Until.findObject(By.res("android", "button1").pkg("com.android.vpndialogs")), 10_000)
                        assertNotNull("System VPN permission dialog missing", allow)
                        allow!!.click()
                    }
                    await("Production action not dispatched", 10_000) {
                        status.getBoolean(VentoVpnService.KEY_DESIRED, false)
                    }
                    await("Actual Android VPN transport not established", 15_000) { hasTun() }
                    android.util.Log.i("VentoFixture", "attempt=${attempt + 1} TUN_established_ms=${SystemClock.elapsedRealtime() - before}")
                    val cancel = device.wait(Until.findObject(By.desc("Отменить подключение")), 6_000)
                    assertNotNull("Cancel must remain responsive during validation", cancel)
                    cancel!!.click()
                    await("Cancel must clear desired state", 5_000) { !status.getBoolean(VentoVpnService.KEY_DESIRED, true) }
                    await("TUN not released after cancel", 12_000) {
                        !hasTun() && status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_DISCONNECTED
                    }
                    if (!device.wait(Until.hasObject(By.desc("Подключить VPN")), 8_000)) {
                        val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
                        fail("TUN stopped but Connect control did not return; state=${status.getString(VentoVpnService.KEY_STATE, null)}; ${hierarchy.toString("UTF-8").take(15000)}")
                    }
                }
                assertTrue(journal.read().contains("START_TUN"))
                assertTrue(journal.read().contains("STOP_TUN"))
            } finally {
                runCatching { app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)) }
                running.set(false)
                listener.close()
                sockets.forEach { runCatching { it.close() } }
                worker.join(1_000)
            }
        }
    }
}
