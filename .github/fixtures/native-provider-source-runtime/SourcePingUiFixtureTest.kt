package com.vento.vpn.platform

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.graphics.Rect
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.SystemClock
import android.util.Log
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import com.vento.vpn.core.profile.VpnProfileStore
import java.io.ByteArrayOutputStream
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Real Home popup and TCP scan against an isolated, independently witnessed peer. */
@RunWith(AndroidJUnit4::class)
class SourcePingUiFixtureTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    private val cm = app.getSystemService(ConnectivityManager::class.java)
    private fun prefs(name: String) = app.getSharedPreferences(name, Context.MODE_PRIVATE)
    private fun noVpn() = cm.allNetworks.none {
        cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }
    private fun dump(reason: String) {
        val xml = ByteArrayOutputStream()
        device.dumpWindowHierarchy(xml)
        xml.toString("UTF-8").replace("\n", " ").chunked(1800).forEachIndexed { index, part ->
            Log.i("SourcePingUiFixture", "UI_DIAGNOSTIC $reason $index $part")
        }
    }
    private fun click(text: String) {
        val node = device.wait(Until.findObject(By.text(text)), 7500L)
        if (node == null) dump("missing-$text")
        assertNotNull("Missing control: $text", node)
        node!!.click()
    }
    private fun waitFor(label: String, timeout: Long = 12000L, predicate: () -> Boolean) {
        val end = SystemClock.elapsedRealtime() + timeout
        while (!predicate() && SystemClock.elapsedRealtime() < end) SystemClock.sleep(120L)
        if (!predicate()) dump(label)
        assertTrue(label, predicate())
    }
    private fun bounds(node: AccessibilityNodeInfo) = Rect().also { node.getBoundsInScreen(it) }
    private fun collect(node: AccessibilityNodeInfo?, text: String, desc: String,
        titles: MutableList<AccessibilityNodeInfo>, controls: MutableList<AccessibilityNodeInfo>) {
        if (node == null) return
        if (node.isVisibleToUser && node.packageName?.toString() == app.packageName) {
            if (node.text?.toString() == text) titles.add(node)
            if (node.contentDescription?.toString() == desc) controls.add(node)
        }
        for (i in 0 until node.childCount) collect(node.getChild(i), text, desc, titles, controls)
    }
    private fun sourceControl(title: String, desc: String) {
        val w = device.displayWidth
        val h = device.displayHeight
        repeat(30) { step ->
            device.waitForIdle(1000L)
            val titles = mutableListOf<AccessibilityNodeInfo>()
            val controls = mutableListOf<AccessibilityNodeInfo>()
            collect(instrumentation.uiAutomation.rootInActiveWindow, title, desc, titles, controls)
            val matching = titles.flatMap { name ->
                controls.map { control -> Triple(kotlin.math.abs(bounds(name).centerY() - bounds(control).centerY()), name, control) }
            }.minByOrNull { it.first }
            if (matching != null && matching.first < h / 20) {
                val control = matching.third
                var action: AccessibilityNodeInfo? = control
                while (action != null && !action.isClickable) action = action.parent
                if (action != null && action.isVisibleToUser && action.isEnabled &&
                    action.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return
                if (control.isEnabled) {
                    val b = bounds(control)
                    if (!b.isEmpty && device.click(b.centerX(), b.centerY())) return
                }
            }
            val forward = step < 15
            device.swipe(w / 2, if (forward) h * 80 / 100 else h * 31 / 100,
                w / 2, if (forward) h * 31 / 100 else h * 80 / 100, 260)
            SystemClock.sleep(300L)
        }
        dump("source-control")
        throw AssertionError("Missing $desc for $title")
    }
    private fun openMethod(title: String) {
        sourceControl(title, "Настройки подписки")
        click("Метод пинга")
        waitFor("Source ping dialog") { device.hasObject(By.text("Метод пинга подписки")) }
    }
    private fun openHome(): Activity {
        // The preceding routing fixture deliberately leaves last_tab=ROUTING.
        // Set the disposable fixture's normal persisted launch tab, and start a
        // new task so Android cannot restore the preceding Activity's state.
        assertTrue(prefs("vento_navigation").edit().putString("last_tab", "HOME").commit())
        val activity = instrumentation.startActivitySync(Intent(app, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        waitFor("Home navigation") {
            prefs("vento_navigation").getString("last_tab", null) == "HOME" &&
                device.hasObject(By.desc("Настройки"))
        }
        Log.i("SourcePingUiFixture", "SOURCE_PING_HOME_READY")
        return activity
    }
    private fun close(activity: Activity) {
        instrumentation.runOnMainSync { activity.finish() }
        val end = SystemClock.elapsedRealtime() + 5000
        while (!activity.isDestroyed && SystemClock.elapsedRealtime() < end) SystemClock.sleep(100)
        assertTrue(activity.isDestroyed)
    }
    private fun restore(prefs: SharedPreferences, old: Map<String, *>) {
        val editor = prefs.edit().clear()
        old.forEach { (key, value) ->
            when (value) {
                is String -> editor.putString(key, value)
                is Boolean -> editor.putBoolean(key, value)
                is Int -> editor.putInt(key, value)
                is Long -> editor.putLong(key, value)
                is Float -> editor.putFloat(key, value)
                is Set<*> -> editor.putStringSet(key, value.filterIsInstance<String>().toSet())
                else -> error("Unexpected preference type")
            }
        }
        assertTrue(editor.commit())
    }

    @Test fun sourceMethodCancelPersistStaleAndExactTcp() {
        assertTrue(Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable", InstrumentationRegistry.getArguments().getString("fixture"))
        assertTrue(noVpn())
        val sources = prefs("vento_subscriptions")
        val storedProfiles = prefs("vento_profiles")
        val pings = prefs("vento_server_ping")
        val layout = prefs("vento_home_layout")
        val navigation = prefs("vento_navigation")
        val old = listOf(sources, storedProfiles, pings, layout, navigation).associateWith { it.all.toMap() }
        val a = "https://fixture.invalid/ping-a"
        val b = "https://fixture.invalid/ping-b"
        val ka = SubscriptionKey.stable(a)
        val kb = SubscriptionKey.stable(b)
        val prefA = "source_ping_method_$ka"
        val prefB = "source_ping_method_$kb"
        var activity: Activity? = null
        try {
            val store = VpnProfileStore(app)
            val pa = store.save("vless://11111111-2222-4333-8444-555555555555@10.0.2.2:38098?encryption=none&security=none&type=tcp#Ping-A")
            val pb = store.save("vless://11111111-2222-4333-8444-555555555555@10.0.2.2:38099?encryption=none&security=none&type=tcp#Ping-B")
            assertNotEquals(pa.identity, pb.identity)
            assertTrue(sources.edit().putStringSet("urls", setOf(a,b))
                .putString("title_$ka","Ping Source A").putString("custom_title_$ka","Ping Source A")
                .putString("title_$kb","Ping Source B").putString("custom_title_$kb","Ping Source B")
                .putStringSet("profiles_$ka",setOf(pa.identity)).putStringSet("profiles_$kb",setOf(pb.identity))
                .putBoolean("auto_refresh_$ka",false).putBoolean("auto_refresh_$kb",false)
                .remove("initial_ping_pending_$ka").remove("initial_ping_pending_$kb")
                .remove(prefA).remove(prefB).remove("home_expanded_subscription")
                .putBoolean("home_all_subscriptions_collapsed",true)
                .putBoolean(SubscriptionAutoRefresh.LAUNCH_ENABLED,false).commit())
            assertTrue(pings.edit().putString("ping_method","proxy_head").putBoolean("auto_ping_enabled",false)
                .putBoolean("ping_on_import",false).remove(pa.identity).remove(pb.identity)
                .remove("${pa.identity}:list:proxy_head").remove("${pb.identity}:list:proxy_head").commit())
            assertTrue(layout.edit().putInt("home_servers",0).putBoolean("separate_subscription_scroll",false).commit())
            activity = openHome()
            openMethod("Ping Source A")
            click("TCP · напрямую")
            click("Отмена")
            assertFalse(sources.contains(prefA))
            openMethod("Ping Source A")
            click("TCP · напрямую")
            click("Сохранить")
            waitFor("Persisted source TCP") { sources.getString(prefA,null) == "tcp" }
            assertFalse(sources.contains(prefB))
            assertEquals("proxy_head", pings.getString("ping_method",null))
            assertNull(pings.getString(pa.identity,null))
            openMethod("Ping Source B")
            click("TCP · напрямую")
            SubscriptionMutationLock.invalidate(sources,b)
            click("Сохранить")
            waitFor("Stale dialog closed") { !device.hasObject(By.text("Метод пинга подписки")) }
            // Let the actual asynchronous writer observe the invalid generation.
            SystemClock.sleep(850)
            assertFalse(sources.contains(prefB))
            assertEquals("tcp",sources.getString(prefA,null))
            assertNull(pings.getString(pa.identity,null))
            close(requireNotNull(activity))
            activity = null
            activity = openHome()
            assertEquals("tcp",sources.getString(prefA,null))
            assertEquals("proxy_head",pings.getString("ping_method",null))
            sourceControl("Ping Source A","Проверить пинг этой подписки")
            waitFor("Exact source TCP result",20000L) {
                pings.getString(pa.identity,null)?.let {
                    it.endsWith(" · TCP") && it.substringBefore(' ').toLongOrNull()?.let { ms -> ms > 0 } == true
                } == true
            }
            assertNull(pings.getString(pb.identity,null))
            assertNull(pings.getString("${pa.identity}:list:proxy_head",null))
            assertNull(pings.getString("${pb.identity}:list:proxy_head",null))
            assertEquals("proxy_head",pings.getString("ping_method",null))
            assertTrue(noVpn())
            Log.i("SourcePingUiFixture","SOURCE_PING_UI_PASS cancel=1 persisted=1 stale=1 global_unchanged=1 peer_a=1 peer_b=0 vpn_started=0")
            val tcpA = pings.getString(pa.identity,null)
            val echoA = "${pa.identity}:list:icmp"
            val echoB = "${pb.identity}:list:icmp"
            assertTrue(pings.edit().remove(echoA).remove(echoB).commit())
            // The second scan must use the actual ICMP choice and preserve the
            // independent TCP cache, source B and global Proxy HEAD setting.
            close(requireNotNull(activity))
            activity = null
            activity = openHome()
            openMethod("Ping Source A")
            click("ICMP · напрямую")
            click("Сохранить")
            waitFor("Persisted source ICMP") { sources.getString(prefA,null) == "icmp" }
            sourceControl("Ping Source A","Проверить пинг этой подписки")
            try {
                waitFor("Real source ICMP result",20000L) {
                    pings.getString(echoA,null)?.let {
                        it.endsWith(" · ICMP") && it.substringBefore(' ').toLongOrNull()?.let { ms -> ms > 0 } == true
                    } == true
                }
            } catch (failure: AssertionError) {
                Log.i("SourcePingUiFixture","SOURCE_ICMP_DIAGNOSTIC cache=" + pings.getString(echoA,null))
                val physical = AndroidDefaultNetworkMonitor.findPhysicalNetwork(app)
                val proof = PhysicalIcmpEcho.measure(cm, physical, java.net.InetAddress.getByName("10.0.2.2"), 1000) { true }
                Log.i("SourcePingUiFixture","SOURCE_ICMP_DIAGNOSTIC native=" + proof.status + " stage=" + proof.stage)
                throw failure
            }
            assertEquals(tcpA,pings.getString(pa.identity,null))
            assertNull(pings.getString(pb.identity,null))
            assertNull(pings.getString(echoB,null))
            assertFalse(sources.contains(prefB))
            assertEquals("proxy_head",pings.getString("ping_method",null))
            close(requireNotNull(activity))
            activity = null
            activity = openHome()
            assertEquals("icmp", sources.getString(prefA,null))
            assertNotNull(pings.getString(echoA,null))
            val address = java.net.InetAddress.getByName("10.0.2.2")
            val denied = PhysicalIcmpEcho.measure(cm,null,address,700) { true }
            assertEquals(PhysicalIcmpEcho.Status.CANCELLED, denied.status)
            val network = AndroidDefaultNetworkMonitor.findPhysicalNetwork(app)
            assertNotNull(network)
            val cancelled = PhysicalIcmpEcho.measure(cm,network,address,700) { false }
            assertEquals(PhysicalIcmpEcho.Status.CANCELLED, cancelled.status)
            assertTrue(noVpn())
            Log.i("SourcePingUiFixture","SOURCE_ICMP_UI_PASS exact=1 method_isolation=1 persisted=1 no_binding_rejected=1 cancelled_rejected=1 vpn_started=0")
        } finally {
            activity?.let { close(it) }
            old.forEach { (prefs, snapshot) -> restore(prefs,snapshot) }
        }
    }
    /** Check actual Home and actual sockets, not fake endpoint timings.
     * 250 distinct identities share each port; the other source must not be touched. */
    @Test fun largeSourceTcpScanDoesNotDuplicateSocketsOrLoseRows() {
        assertTrue(Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable", InstrumentationRegistry.getArguments().getString("fixture"))
        assertTrue(noVpn())
        val sources = prefs("vento_subscriptions")
        val storedProfiles = prefs("vento_profiles")
        val pings = prefs("vento_server_ping")
        val layout = prefs("vento_home_layout")
        val navigation = prefs("vento_navigation")
        val old = listOf(sources, storedProfiles, pings, layout, navigation).associateWith { it.all.toMap() }
        val a = "https://fixture.invalid/ping-large-a"
        val b = "https://fixture.invalid/ping-large-b"
        val ka = SubscriptionKey.stable(a)
        val kb = SubscriptionKey.stable(b)
        val prefA = "source_ping_method_$ka"
        val prefB = "source_ping_method_$kb"
        var activity: Activity? = null
        try {
            val ids = SourcePingLargeFixtureBridge.seed(app)
            val group = ids.take(500)
            val sibling = ids.last()
            assertEquals(501, ids.toSet().size)
            assertTrue(sources.edit().putStringSet("urls",setOf(a,b))
                .putString("title_$ka","Large Ping A").putString("custom_title_$ka","Large Ping A")
                .putString("title_$kb","Large Ping B").putString("custom_title_$kb","Large Ping B")
                .putStringSet("profiles_$ka",group.toSet()).putStringSet("profiles_$kb",setOf(sibling))
                .putBoolean("auto_refresh_$ka",false).putBoolean("auto_refresh_$kb",false)
                .remove("initial_ping_pending_$ka").remove("initial_ping_pending_$kb")
                .putString(prefA,"tcp").remove(prefB).remove("home_expanded_subscription")
                .putBoolean("home_all_subscriptions_collapsed",true)
                .putBoolean(SubscriptionAutoRefresh.LAUNCH_ENABLED,false).commit())
            val clearPing = pings.edit().putString("ping_method","proxy_head")
                .putBoolean("auto_ping_enabled",false).putBoolean("ping_on_import",false)
            ids.forEach { id ->
                clearPing.remove(id).remove("${id}:checked_at").remove("${id}:list:proxy_head")
            }
            assertTrue(clearPing.commit())
            assertTrue(layout.edit().putInt("home_servers",0).putBoolean("separate_subscription_scroll",false).commit())
            activity = openHome()
            val started = SystemClock.elapsedRealtime()
            sourceControl("Large Ping A","Проверить пинг этой подписки")
            waitFor("500 exact positive alias results",30000L) {
                val snapshot = pings.all
                group.all { id ->
                    (snapshot[id] as? String)?.let { it.endsWith(" · TCP") &&
                        (it.substringBefore(' ').toLongOrNull() ?: 0L) > 0L } == true
                }
            }
            val elapsed = SystemClock.elapsedRealtime() - started
            val checked = pings.all
            val measured = group.associateWith { checked[it] as String }
            assertTrue(group.all { (checked["${it}:checked_at"] as? Long ?: 0L) > 0L })
            assertEquals(1,group.filterIndexed { idx, _ -> idx % 2 == 0 }.map { measured[it] }.toSet().size)
            assertEquals(1,group.filterIndexed { idx, _ -> idx % 2 == 1 }.map { measured[it] }.toSet().size)
            assertNull(checked[sibling])
            assertTrue(ids.none { checked.containsKey("${it}:list:proxy_head") })
            assertEquals("proxy_head",pings.getString("ping_method",null))
            assertEquals("tcp",sources.getString(prefA,null))
            assertFalse(sources.contains(prefB))
            assertTrue(noVpn())
            close(requireNotNull(activity))
            activity = null
            activity = openHome()
            // Ensure the actual reopened source is visible, without re-pinging.
            openMethod("Large Ping A")
            click("Отмена")
            val restored = pings.all
            assertTrue(group.all { restored[it] == measured[it] && restored["${it}:checked_at"] == checked["${it}:checked_at"] })
            assertNull(restored[sibling])
            assertTrue(noVpn())
            Log.i("SourcePingUiFixture","SOURCE_LARGE_PING_UI_PASS rows=500 endpoints=2 sibling=0 persisted=1 global_unchanged=1 vpn_started=0 elapsed_ms=$elapsed")
        } finally {
            activity?.let { close(it) }
            old.forEach { (prefs,snapshot) -> restore(prefs,snapshot) }
        }
    }

}

