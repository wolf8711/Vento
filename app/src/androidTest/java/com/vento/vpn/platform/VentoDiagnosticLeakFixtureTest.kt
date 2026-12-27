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
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/** Disposable emulator only. Both endpoint listeners are owned, loopback-only.
 * The selected SOCKS peer never forwards to the Internet. */
@RunWith(AndroidJUnit4::class)
class VentoDiagnosticLeakFixtureTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    private fun await(label: String, timeout: Long = 12000, predicate: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + timeout
        while (SystemClock.elapsedRealtime() < deadline) {
            if (predicate()) return
            SystemClock.sleep(80)
        }
        fail(label)
    }
    private fun tap(selector: BySelector) {
        repeat(10) { step ->
            val item = device.wait(Until.findObject(selector), 500)
            if (item != null && item.visibleBounds.height() > 0) {
                try { item.click(); device.waitForIdle(); return } catch (_: androidx.test.uiautomator.StaleObjectException) {}
            }
            val top = device.displayHeight / 3
            val bottom = device.displayHeight * 4 / 5
            device.swipe(device.displayWidth / 2, if (step < 7) bottom else top,
                device.displayWidth / 2, if (step < 7) top else bottom, 24)
            device.waitForIdle()
        }
        val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
        fail("Missing UI control: $selector; ${hierarchy.toString("UTF-8").take(12000)}")
    }
    private fun startHome() {
        device.wakeUp()
        if (android.os.Build.VERSION.SDK_INT >= 33) device.executeShellCommand("wm dismiss-keyguard")
        app.startActivity(Intent(app, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        if (!device.wait(Until.hasObject(By.desc("Добавить")), 25000)) {
            val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
            fail("Actual Home Add unavailable; hierarchy=" + hierarchy.toString("UTF-8").take(15000))
        }
    }

    @Test fun activeTunBlocksImportAutoPingButAllowsExplicitDirectDiagnostic() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("diagnosticLeakFixture") == "true")
        val status = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val pings = app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE)
        val routes = app.getSharedPreferences("vento_app_routing", Context.MODE_PRIVATE)
        val diag = DiagnosticsStore(app)
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val loopback = InetAddress.getByName("127.0.0.1")
        ServerSocket(0, 32, loopback).use { vpnPeer ->
            ServerSocket(0, 32, loopback).use { pingPeer ->
                val accepted = AtomicInteger()
                val holding = CopyOnWriteArrayList<Socket>()
                val vpnThread = Thread {
                    while (!vpnPeer.isClosed) {
                        try { holding.add(vpnPeer.accept()) } catch (_: Exception) { break }
                    }
                }.apply { isDaemon = true; start() }
                val pingThread = Thread {
                    while (!pingPeer.isClosed) {
                        try { pingPeer.accept().use { accepted.incrementAndGet() } } catch (_: Exception) { break }
                    }
                }.apply { isDaemon = true; start() }
                try {
                    listOf("vento_subscriptions", "vento_profiles", "vento_navigation", "vento_home_layout",
                        VentoVpnService.STATUS_PREFS, "vento_app_routing").forEach {
                        app.getSharedPreferences(it, Context.MODE_PRIVATE).edit().clear().commit()
                    }
                    pings.edit().clear().putBoolean("auto_ping_enabled", false).putString("ping_method", "tcp").commit()
                    diag.clear()
                    val store = VpnProfileStore(app)
                    store.select(store.save("socks5://127.0.0.1:${vpnPeer.localPort}#Active%20TUN"))
                    startHome()
                    tap(By.desc("Подключить VPN"))
                    if (android.os.Build.VERSION.SDK_INT >= 33 &&
                        app.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                        (device.wait(Until.findObject(By.res("com.android.permissioncontroller", "permission_allow_button")), 5000)
                            ?: device.findObject(By.res("com.google.android.permissioncontroller", "permission_allow_button")))?.click()
                    }
                    if (VpnService.prepare(app) != null) {
                        val allow = device.wait(Until.findObject(By.res("android", "button1").pkg("com.android.vpndialogs")), 10000)
                        assertNotNull(allow); allow!!.click()
                    }
                    await("Manual TUN must be active") { status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY }
                    await("Own VPN lease must bind exact Android VPN") {
                        VentoVpnService.ownVpnRequestLease(app)?.let { lease ->
                            lease.isCurrent() && cm.getNetworkCapabilities(lease.network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                        } == true
                    }
                    assertFalse(automaticDirectPingAllowed(app))
                    val binding = SubscriptionNetworkBinding.capture(app)
                    binding.requireCurrent()
                    // Real Home import while active, with immediate after-import ping enabled.
                    pings.edit().putBoolean("auto_ping_enabled", true).putBoolean("ping_on_import", true).commit()
                    tap(By.desc("Добавить"))
                    tap(By.text("Ручной ввод"))
                    val input = device.wait(Until.findObject(By.clazz("android.widget.EditText")), 8000)
                    assertNotNull(input)
                    input!!.click()
                    input.text = "socks5://127.0.0.1:${pingPeer.localPort}#Direct%20ping%20fixture\nsocks5://127.0.0.1:9#Unused%20fixture\nunknownfixture://unused@127.0.0.1:9#QA%20unavailable%20marker"
                    device.pressBack()
                    assertTrue(device.wait(Until.hasObject(By.text("Добавить подписку")), 5000))
                    tap(By.text("Добавить"))
                    val subscriptions = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
                    await("Actual Home import completed and saved published source") {
                        diag.read().contains("HOME_IMPORT ui_applied") && subscriptions.getStringSet("urls", emptySet()).orEmpty().size == 1
                    }
                    val source = subscriptions.getStringSet("urls", emptySet()).orEmpty().single()
                    val sourceKey = SubscriptionKey.key(subscriptions, source)
                    assertEquals(2, subscriptions.getStringSet("profiles_$sourceKey", emptySet()).orEmpty().size)
                    val target = store.profiles().first { it.port == pingPeer.localPort }
                    assertTrue("Background ping setting must actually be on", pings.getBoolean("auto_ping_enabled", false))
                    // Exercise the same persisted pending-import flag a remote import
                    // sets; the document itself is entirely local and uses no provider.
                    val pendingKey = "initial_ping_pending_$sourceKey"
                    subscriptions.edit().putBoolean(pendingKey, true).commit()
                    startHome()
                    SystemClock.sleep(1500)
                    assertTrue("Pending automatic import check must remain deferred", subscriptions.getBoolean(pendingKey, false))
                    assertFalse("No automatic result may be stored while TUN active", pings.contains(target.identity))
                    assertEquals("Auto import ping must not reach direct endpoint", 0, accepted.get())
                    assertEquals(VentoVpnService.STATUS_TUN_READY, status.getString(VentoVpnService.KEY_STATE, null))
                    instrumentation.sendStatus(2, android.os.Bundle().apply {
                        putString("stream", "\nactive_tun_lease=true import_saved=true pending_auto_deferred=true automatic_direct_contacts=0 automatic_result_absent=true\n")
                    })
                    // Open the actual management page; Home may keep active
                    // standalone selection visible instead of the subscription toolbar.
                    tap(By.text("Управление"))
                    tap(By.desc("Проверить пинг подписки"))
                    await("Explicit direct manual ping should reach owned peer and persist measurement") {
                        accepted.get() > 0 && pings.getString(target.identity, "").orEmpty().endsWith(" мс · TCP")
                    }
                    android.util.Log.i("VentoFixture", "import_auto_direct_contacts=0 explicit_direct_contacts=${accepted.get()} own_vpn_lease=true")
                    pings.edit().putBoolean("auto_ping_enabled", false).putBoolean("ping_on_import", false).commit()
                    subscriptions.edit().remove(pendingKey).commit()
                    startHome()
                    tap(By.desc("Отключить VPN"))
                    await("TUN stopped") { status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_DISCONNECTED }
                    assertTrue("Previous binding cannot be reused after VPN stop", runCatching { binding.requireCurrent() }.isFailure)
                    pings.edit().putBoolean("auto_ping_enabled", false).commit()
                    routes.edit().putString("mode", "EXCLUDE").putStringSet("packages", setOf(app.packageName)).commit()
                    store.select(store.profiles().first { it.port == vpnPeer.localPort })
                    app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START))
                    await("Excluded own-package manual TUN active") { status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY }
                    assertNull("Excluded app must not discover any own VPN lease", VentoVpnService.ownVpnRequestLease(app))
                    assertTrue("Subscription refuses physical fallback when Vento excluded", runCatching { SubscriptionNetworkBinding.capture(app) }.isFailure)
                    android.util.Log.i("VentoFixture", "old_subscription_lease_rejected=true excluded_subscription_route_rejected=true")
                    instrumentation.sendStatus(2, android.os.Bundle().apply {
                        putString("stream", "\nexplicit_direct_contacts=${accepted.get()} old_subscription_lease_rejected=true excluded_subscription_route_rejected=true\n")
                    })
                } finally {
                    runCatching { app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)) }
                    routes.edit().clear().commit()
                    vpnPeer.close()
                    pingPeer.close()
                    holding.forEach { runCatching { it.close() } }
                    vpnThread.join(1000)
                    pingThread.join(1000)
                }
            }
        }
    }
}
