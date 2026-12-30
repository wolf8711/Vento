package com.vento.vpn.platform

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleCallback
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.VpnProfileStore
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Fresh disposable emulator, actual consent Activity result, no provider account/peer.
 * A granted result delivered to a recreated composition must not become a manual
 * connection or restart an AUTO whose in-memory candidate scope has been lost. */
@RunWith(AndroidJUnit4::class)
class AutoConsentRecreationFixtureTest {
    @Test fun grantedAutoConsentAfterActivityRecreationIsDiscarded() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        assumeTrue(InstrumentationRegistry.getArguments().getString("autoConsentRecreationFixture") == "true")
        val app = instrumentation.targetContext
        val device = UiDevice.getInstance(instrumentation)
        val journal = DiagnosticsStore(app)
        val prefs = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val connectivity = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        @Suppress("DEPRECATION")
        fun hasTun() = connectivity.allNetworks.any {
            connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
        fun await(label: String, timeout: Long, predicate: () -> Boolean) {
            val until = SystemClock.elapsedRealtime() + timeout
            while (SystemClock.elapsedRealtime() < until) {
                if (predicate()) return
                SystemClock.sleep(80)
            }
            journal.read().lineSequence().filter { it.isNotBlank() }.forEach {
                android.util.Log.i("VentoConsentJournal", it)
            }
            fail("$label; state=${prefs.getString(VentoVpnService.KEY_STATE, null)}")
        }
        val created = CopyOnWriteArrayList<Activity>()
        val destroyed = CopyOnWriteArrayList<Activity>()
        val monitor = ActivityLifecycleMonitorRegistry.getInstance()
        val callback = ActivityLifecycleCallback { activity, stage ->
            if (activity is MainActivity) {
                if (stage == Stage.CREATED) created.add(activity)
                if (stage == Stage.DESTROYED) destroyed.add(activity)
            }
        }
        instrumentation.runOnMainSync { monitor.addLifecycleCallback(callback) }
        ServerSocket(0, 16, InetAddress.getByName("127.0.0.1")).use { deadPeer ->
            val running = AtomicBoolean(true)
            val sockets = CopyOnWriteArrayList<Socket>()
            val worker = Thread {
                while (running.get()) {
                    try { sockets.add(deadPeer.accept()) } catch (_: Exception) { break }
                }
            }.apply { isDaemon = true; start() }
            try {
                for (name in listOf("vento_subscriptions", "vento_profiles", "vento_navigation",
                    "vento_home_layout", VentoVpnService.STATUS_PREFS)) {
                    assertTrue(app.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit())
                }
                app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE).edit().clear()
                    .putBoolean("auto_ping_enabled", false).commit()
                journal.clear()
                val store = VpnProfileStore(app)
                val profile = store.save("socks5://127.0.0.1:${deadPeer.localPort}#Consent%20fixture")
                store.select(profile)
                assertNotNull("Expected a fresh OS VPN permission", VpnService.prepare(app))
                app.startActivity(Intent(app, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
                await("Initial activity and catalog not ready", 15_000) {
                    created.isNotEmpty() && journal.read().contains("catalog_ready sources=0")
                }
                val original = created.last()
                val auto = device.wait(Until.findObject(By.desc("АВТО · WI-FI / LTE")), 10_000)
                assertNotNull("AUTO control missing", auto)
                auto!!.click()
                val allowBefore = device.wait(Until.findObject(By.res("android", "button1").pkg("com.android.vpndialogs")), 10_000)
                assertNotNull("Actual VPN consent dialog missing", allowBefore)
                assertFalse(hasTun())
                assertFalse(prefs.getBoolean(VentoVpnService.KEY_DESIRED, false))
                // Explicitly recreate Android's real, paused Activity, not a
                // recomposition or a model of its saved-state registry.
                instrumentation.runOnMainSync { original.recreate() }
                await("Activity instance was not recreated under consent dialog", 15_000) {
                    original in destroyed && created.any { it !== original }
                }
                assertFalse(hasTun())
                assertFalse(prefs.getBoolean(VentoVpnService.KEY_DESIRED, false))
                val allowAfter = device.wait(Until.findObject(By.res("android", "button1").pkg("com.android.vpndialogs")), 10_000)
                assertNotNull("System permission dialog lost during actual recreation", allowAfter)
                allowAfter!!.click()
                await("Granted result must be discarded by restored AUTO stage", 12_000) {
                    journal.read().contains("UI_ACTION vpn_permission_discarded") && VpnService.prepare(app) == null
                }
                // Observe for a full interval: the lost AUTO scope cannot launch
                // a late candidate or be interpreted as a manual request.
                repeat(25) {
                    assertFalse("Restored AUTO launched a VPN", hasTun())
                    assertFalse(VentoVpnService.serviceLive)
                    assertFalse(prefs.getBoolean(VentoVpnService.KEY_DESIRED, false))
                    assertTrue("Unexpected peer dial", sockets.isEmpty())
                    SystemClock.sleep(80)
                }
                assertEquals(profile.identity, store.selected()?.identity)
                assertFalse(journal.read().contains("stage=auto_full_tun_request"))
                assertFalse(journal.read().contains("stage=ui_start_dispatch"))
                assertTrue(device.wait(Until.hasObject(By.desc("Подключить VPN")), 8_000))
                android.util.Log.i("VentoConsentFixture", "granted_recreated_auto_discarded=true")

                // The user can still make a NEW explicit manual connection
                // using the permission just granted. A dead synthetic peer
                // proves launch, not internet reachability.
                device.findObject(By.desc("Подключить VPN")).click()
                if (android.os.Build.VERSION.SDK_INT >= 33 &&
                    app.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                    val notificationAllow = device.wait(Until.findObject(
                        By.res("com.android.permissioncontroller", "permission_allow_button")), 5_000)
                        ?: device.findObject(By.res("com.google.android.permissioncontroller", "permission_allow_button"))
                    notificationAllow?.click()
                }
                await("Fresh manual connect not accepted", 15_000) {
                    hasTun() && prefs.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                        prefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) == profile.identity
                }
                assertTrue(prefs.getBoolean(VentoVpnService.KEY_DESIRED, false))
                device.wait(Until.findObject(By.desc("Отключить VPN")), 6_000)?.click()
                    ?: fail("Stop control unavailable")
                await("Fresh manual stop did not restore OFF", 12_000) {
                    !hasTun() && !prefs.getBoolean(VentoVpnService.KEY_DESIRED, true) &&
                        prefs.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_DISCONNECTED
                }
                android.util.Log.i("VentoConsentFixture", "fresh_manual_connect_stop_after_discard=true")
            } finally {
                if (VentoVpnService.serviceLive || hasTun()) {
                    app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
                }
                running.set(false)
                deadPeer.close()
                sockets.forEach { runCatching { it.close() } }
                worker.join(1_000)
                instrumentation.runOnMainSync { monitor.removeLifecycleCallback(callback) }
            }
        }
    }
}
