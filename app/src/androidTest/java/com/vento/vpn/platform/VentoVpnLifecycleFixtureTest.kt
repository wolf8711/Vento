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
import com.vento.vpn.core.profile.SingBoxConfigImporter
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
    private fun String.countOccurrences(fragment: String) = Regex(Regex.escape(fragment)).findAll(this).count()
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
            // Capture the exact synthetic fixture journal before finally sends a STOP;
            // distinguish a stale service shutdown from a later test cleanup.
            journal.read().lineSequence().filter { it.isNotBlank() }.forEach {
                android.util.Log.i("VentoFixtureJournal", it)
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
                val originalManualProfile = store.save("socks5://127.0.0.1:${listener.localPort}#Lifecycle%20fixture")
                store.select(originalManualProfile)
                app.startActivity(Intent(app, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
                // Exercise AUTO consent separately from the later manual request.
                // No provider traffic can be started while permission is outstanding.
                await("Initial catalog ready for AUTO", 15_000) {
                    journal.read().contains("catalog_ready sources=0")
                }
                val autoButton = device.wait(Until.findObject(By.desc("АВТО · WI-FI / LTE")), 10_000)
                assertNotNull("AUTO control missing", autoButton)
                assertNotNull("Disposable device must begin without VPN permission", VpnService.prepare(app))
                autoButton!!.click()
                val deny = device.wait(Until.findObject(By.res("android", "button2").pkg("com.android.vpndialogs")), 10_000)
                assertNotNull("Actual AUTO VPN consent dialog missing", deny)
                assertFalse("AUTO cannot start TUN before consent", hasTun())
                assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED, false))
                deny!!.click()
                await("Denied AUTO result must be consumed by AUTO only", 8_000) {
                    journal.read().contains("UI_ACTION vpn_permission_denied") &&
                        !hasTun() && !VentoVpnService.serviceLive &&
                        !status.getBoolean(VentoVpnService.KEY_DESIRED, false)
                }
                assertNotNull("Denied AUTO must not grant consent", VpnService.prepare(app))
                assertTrue(device.wait(Until.hasObject(By.desc("Подключить VPN")), 8_000))
                android.util.Log.i("VentoFixture", "auto_permission_denied_no_manual_fallback=true")

                repeat(2) { attempt ->
                    val button = device.wait(Until.findObject(By.desc("Подключить VPN")), 15_000)
                    assertNotNull(button)
                    val boundBefore = journal.read().countOccurrences("stage=probe_network_bound")
                    var before = SystemClock.elapsedRealtime()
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
                        if (attempt == 0) {
                            // Permission is still pending. Change the persisted UI selection
                            // without touching the service, simulating a stale dialog return.
                            val changed = store.save("socks5://127.0.0.3:${listener.localPort}#Changed%20during%20permission")
                            store.select(changed)
                            assertEquals(changed.identity, store.selected()?.identity)
                            val serviceBefore = journal.read().countOccurrences("stage=service_accepted")
                            allow!!.click()
                            await("Stale permission must not start another server", 12_000) {
                                !hasTun() && !VentoVpnService.serviceLive &&
                                    status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_FAILED &&
                                    status.getString(VentoVpnService.KEY_MESSAGE, "").orEmpty().contains("Выбранный сервер изменился")
                            }
                            assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED, true))
                            assertEquals("Stale UI command must not dispatch service", serviceBefore,
                                journal.read().countOccurrences("stage=service_accepted"))
                            assertNull(status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null))
                            assertEquals(changed.identity, store.selected()?.identity)
                            android.util.Log.i("VentoFixture", "permission_stale_manual_target_rejected=true")
                            android.util.Log.i("VentoFixture", "pre_dispatch_failure_persisted=true")
                            store.select(originalManualProfile)
                            val retryButton = device.wait(Until.findObject(By.desc("Подключить VPN")), 6_000)
                            assertNotNull("Connect must return after stale permission", retryButton)
                            before = SystemClock.elapsedRealtime()
                            retryButton!!.click()
                        } else allow!!.click()
                    }
                    await("Production action not dispatched", 10_000) {
                        status.getBoolean(VentoVpnService.KEY_DESIRED, false)
                    }
                    await("Actual Android VPN transport not established", 15_000) { hasTun() }
                    android.util.Log.i("VentoFixture", "attempt=${attempt + 1} TUN_established_ms=${SystemClock.elapsedRealtime() - before}")
                    await("Manual tunnel active independently of unreachable endpoint", 4_000) {
                        status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY
                    }
                    android.util.Log.i("VentoFixture", "attempt=${attempt + 1} TUN_READY_ms=${SystemClock.elapsedRealtime() - before}")
                    assertTrue(status.getBoolean(VentoVpnService.KEY_DESIRED, false))
                    assertNotNull(status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null))
                    // An unreachable local fixture cannot acquire a green internet proof.
                    SystemClock.sleep(500)
                    assertEquals(VentoVpnService.STATUS_TUN_READY, status.getString(VentoVpnService.KEY_STATE, null))
                    assertTrue(hasTun())
                    await("Verification must use the current Android VPN Network", 5_000) {
                        journal.read().countOccurrences("stage=probe_network_bound") > boundBefore
                    }
                    if (attempt == 0) {
                        val activeId = status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null)
                        val activeSince = status.getLong(VentoVpnService.KEY_CONNECTED_AT, 0)
                        assertFalse("UI command failure must never overwrite active service",
                            VentoVpnService.recordUnstartedCommandFailure(app, "fixture refused"))
                        assertEquals(activeId, status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null))
                        assertEquals(activeSince, status.getLong(VentoVpnService.KEY_CONNECTED_AT, 0))
                        assertTrue(status.getBoolean(VentoVpnService.KEY_DESIRED, false))
                        assertTrue(hasTun())
                        android.util.Log.i("VentoFixture", "pre_dispatch_failure_live_preserved=true")
                        val info = device.wait(Until.findObject(By.descContains("Состояние VPN · HTTPS не подтверждён")), 6_000)
                        assertNotNull("Unverified TUN status must remain available in the header", info)
                        assertFalse(device.hasObject(By.text("Туннель активен · доступ в интернет не подтверждён")))
                        assertFalse(device.hasObject(By.textContains("защита при запуске и разрыве не гарантирована")))
                        info!!.click()
                        assertTrue(device.wait(Until.hasObject(By.text("Состояние подключения")), 5_000))
                        assertTrue(device.hasObject(By.text("Туннель активен · доступ в интернет не подтверждён")))
                        assertTrue(device.hasObject(By.textContains("Android: блокировка без VPN не подтверждена")))
                        assertTrue(device.hasObject(By.text("Настройки VPN")))
                        device.findObject(By.text("Закрыть")).click()
                        assertTrue(device.wait(Until.gone(By.text("Состояние подключения")), 5_000))
                        assertTrue("Reading status must not stop the TUN", hasTun())
                        android.util.Log.i("VentoFixture", "compact_home_status_real_tun_pass")
                    }
                    val cancel = device.wait(Until.findObject(By.desc("Отключить VPN")), 6_000)
                    assertNotNull("Stop must remain responsive while HTTPS is pending", cancel)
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
                // A manual split-routing tunnel must also stay active if verification is explicitly
                // unavailable. Do not send a diagnostic on the excluded physical route.
                val routingStore = com.vento.vpn.core.routing.AppRoutingStore(app)
                val previousRouting = routingStore.load()
                try {
                    routingStore.save(com.vento.vpn.core.routing.AppRoutingSettings(
                        mode = com.vento.vpn.core.routing.AppRoutingMode.EXCLUDE,
                        packages = setOf(app.packageName)))
                    // Do not compare a lifetime count in the 300-line rolling journal:
                    // a longer fixture evicts valid earlier records. A retained phase
                    // sentinel proves the current phase has not wrapped before we
                    // assert zero excluded-route binding events.
                    var phase = 0
                    fun beginNoBindingPhase() {
                        journal.clear()
                        phase++
                        journal.add("fixture_no_bound_phase=$phase")
                    }
                    fun assertNoBinding() {
                        val log = journal.read()
                        assertTrue("Excluded-route phase journal overflowed", log.contains("fixture_no_bound_phase=$phase"))
                        assertEquals("Excluded Vento must not bind a physical diagnostic", 0,
                            log.countOccurrences("stage=probe_network_bound"))
                    }
                    fun nextNoBindingPhase() {
                        assertNoBinding()
                        beginNoBindingPhase()
                    }
                    beginNoBindingPhase()
                    fun start(requireVerified: Boolean) {
                        val intent = Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START)
                            .putExtra(VentoVpnService.EXTRA_REQUIRE_VERIFIED, requireVerified)
                        if (android.os.Build.VERSION.SDK_INT >= 26) app.startForegroundService(intent)
                        else app.startService(intent)
                    }
                    start(false)
                    await("Manual exclusion must report unverified active TUN, not physical HTTPS", 8_000) {
                        status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                            status.getString(VentoVpnService.KEY_MESSAGE, "").orEmpty().contains("Vento исключён")
                    }
                    assertTrue(status.getBoolean(VentoVpnService.KEY_DESIRED, false))
                    assertNoBinding()
                    val acceptedProfile = checkNotNull(store.selected())
                    val acceptedId = acceptedProfile.identity
                    val acceptedSource = status.getString(VentoVpnService.KEY_DESIRED_SOURCE_KEY, "")
                    val currentManualGeneration = status.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, -1L)
                    assertEquals(acceptedId, status.getString(VentoVpnService.KEY_DESIRED_PROFILE_ID, null))
                    val browsedProfile = store.save("socks5://127.0.0.2:${listener.localPort}#Other%20fixture")
                    assertNotEquals(acceptedId, browsedProfile.identity)
                    store.select(browsedProfile)
                    val duplicate = Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START)
                        .putExtra(VentoVpnService.EXTRA_EXPECTED_PROFILE_ID, browsedProfile.identity)
                        .putExtra(VentoVpnService.EXTRA_POLICY_SOURCE_KEY, "different-source-fixture")
                        .putExtra(VentoVpnService.EXTRA_REQUIRE_VERIFIED, true)
                    val ignoredBefore = journal.read().countOccurrences("ignored_duplicate_start")
                    app.startService(duplicate)
                    await("Duplicate START delivered", 6_000) {
                        journal.read().countOccurrences("ignored_duplicate_start") > ignoredBefore
                    }
                    assertTrue(hasTun())
                    assertEquals(acceptedId, status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null))
                    assertEquals(acceptedId, status.getString(VentoVpnService.KEY_DESIRED_PROFILE_ID, null))
                    assertEquals(acceptedSource, status.getString(VentoVpnService.KEY_DESIRED_SOURCE_KEY, ""))
                    assertEquals(currentManualGeneration, status.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, -1L))
                    android.util.Log.i("VentoFixture", "duplicate_start_preserved_active_pair=true")

                    fun stopAndWait() {
                        app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
                        await("Manual TUN must stop and release service", 12_000) {
                            !hasTun() && !VentoVpnService.serviceLive &&
                                status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_DISCONNECTED
                        }
                        nextNoBindingPhase()
                    }
                    stopAndWait()
                    // Restore only the exact accepted pair into the persisted restart
                    // state to exercise the real ACTION_RECONNECT entry point of a
                    // new service. This does not claim process-death/reboot delivery.
                    fun reconnectFixture(profileId: String, source: String, groupTag: String? = null,
                                         groupFingerprint: String? = null) {
                        check(status.edit().putBoolean(VentoVpnService.KEY_DESIRED, true)
                            .putString(VentoVpnService.KEY_DESIRED_PROFILE_ID, profileId)
                            .putString(VentoVpnService.KEY_DESIRED_SOURCE_KEY, source)
                            .putString(VentoVpnService.KEY_DESIRED_GROUP_TAG, groupTag)
                            .putString(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT, groupFingerprint).commit())
                        val intent = Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_RECONNECT)
                        if (android.os.Build.VERSION.SDK_INT >= 26) app.startForegroundService(intent)
                        else app.startService(intent)
                    }
                    assertEquals(browsedProfile.identity, store.selected()?.identity)
                    reconnectFixture(acceptedId, acceptedSource.orEmpty())
                    await("Reconnect must restore accepted profile rather than UI selection", 12_000) {
                        hasTun() && status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                            status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) == acceptedId
                    }
                    assertEquals(acceptedSource, status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, ""))
                    assertEquals(browsedProfile.identity, store.selected()?.identity)
                    android.util.Log.i("VentoFixture", "reconnect_pinned_profile_not_browsed=true")
                    stopAndWait()
                    reconnectFixture(acceptedId, "missing-source-fixture")
                    await("Reconnect must not silently drop disappeared source", 12_000) {
                        !hasTun() && !VentoVpnService.serviceLive &&
                            status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_FAILED &&
                            status.getString(VentoVpnService.KEY_MESSAGE, "").orEmpty().contains("исходной подписке")
                    }
                    assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED, true))
                    android.util.Log.i("VentoFixture", "reconnect_missing_source_rejected=true")
                    nextNoBindingPhase()
                    // The same server can occur in two providers with different policies.
                    // Exercise an actual scoped TUN, then restore its persisted pair while
                    // the UI selection and selected subscription refer to the other provider.
                    val subscriptions = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
                    val urlA = "https://127.0.0.1:${listener.localPort}/fixture-a"
                    val urlB = "https://127.0.0.1:${listener.localPort}/fixture-b"
                    val keyA = SubscriptionKey.stable(urlA)
                    val keyB = SubscriptionKey.stable(urlB)
                    assertNotEquals(keyA, keyB)
                    val warningA = "fixture_source_a_policy"
                    val warningB = "fixture_source_b_policy"
                    try {
                        check(subscriptions.edit().putStringSet("urls", setOf(urlA, urlB))
                            .putBoolean("subscription_key_migrated_$keyA", true)
                            .putBoolean("subscription_key_migrated_$keyB", true)
                            .putStringSet("profiles_$keyA", setOf(acceptedId))
                            .putStringSet("profiles_$keyB", setOf(acceptedId, browsedProfile.identity))
                            .putString("runtime_policy_$keyA", """{"warnings":["$warningA"]}""")
                            .putString("runtime_policy_$keyB", """{"warnings":["$warningB"]}""")
                            .putString("home_last_selected_subscription", urlA).commit())
                        store.select(acceptedProfile)
                        val beforeA = journal.read().countOccurrences(warningA)
                        val beforeB = journal.read().countOccurrences(warningB)
                        val scopedStart = Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START)
                            .putExtra(VentoVpnService.EXTRA_EXPECTED_PROFILE_ID, acceptedId)
                            .putExtra(VentoVpnService.EXTRA_POLICY_SOURCE_KEY, keyA)
                            .putExtra(VentoVpnService.EXTRA_REQUIRE_VERIFIED, false)
                        app.startForegroundService(scopedStart)
                        await("Scoped start must use provider A", 12_000) {
                            hasTun() && status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                                status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null) == keyA &&
                                status.getString(VentoVpnService.KEY_DESIRED_PROFILE_ID, null) == acceptedId &&
                                status.getString(VentoVpnService.KEY_DESIRED_SOURCE_KEY, null) == keyA
                        }
                        assertTrue(journal.read().countOccurrences(warningA) > beforeA)
                        assertEquals(beforeB, journal.read().countOccurrences(warningB))
                        stopAndWait()
                        store.select(browsedProfile)
                        check(subscriptions.edit().putString("home_last_selected_subscription", urlB).commit())
                        val reconnectBeforeA = journal.read().countOccurrences(warningA)
                        reconnectFixture(acceptedId, keyA)
                        await("Scoped reconnect must retain provider A and its server", 12_000) {
                            hasTun() && status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                                status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null) == keyA &&
                                status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) == acceptedId
                        }
                        assertEquals(browsedProfile.identity, store.selected()?.identity)
                        assertEquals(urlB, subscriptions.getString("home_last_selected_subscription", null))
                        assertTrue(journal.read().countOccurrences(warningA) > reconnectBeforeA)
                        assertEquals(beforeB, journal.read().countOccurrences(warningB))
                        android.util.Log.i("VentoFixture", "reconnect_scoped_source_policy_preserved=true")
                        stopAndWait()
                        // The source itself still exists and B still contains the
                        // same identity. Removing A membership must not silently
                        // route through B, even when the profile remains stored.
                        check(subscriptions.edit().putStringSet("profiles_$keyA", emptySet()).commit())
                        reconnectFixture(acceptedId, keyA)
                        await("Reconnect must reject removed membership in existing source", 12_000) {
                            !hasTun() && !VentoVpnService.serviceLive &&
                                status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_FAILED &&
                                status.getString(VentoVpnService.KEY_MESSAGE, "").orEmpty().contains("исходной подписке")
                        }
                        assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED, true))
                        assertEquals(beforeB, journal.read().countOccurrences(warningB))
                        android.util.Log.i("VentoFixture", "reconnect_removed_membership_no_fallback=true")
                        nextNoBindingPhase()
                        // Actual service start with a logical AUTO row independent
                        // of its selected leaf. Two sources publish the exact same
                        // declaration, then A changes order without losing either leaf.
                        val group = SingBoxConfigImporter.Group("fixture-auto", "AUTO fixture", "fallback:ordered",
                            listOf(acceptedId, browsedProfile.identity), acceptedId)
                        val declaration = SingBoxConfigImporter.encodeGroups(listOf(group))
                        val fingerprint = java.security.MessageDigest.getInstance("SHA-256")
                            .digest(declaration.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it.toInt() and 255) }
                        check(subscriptions.edit().putStringSet("profiles_$keyA", setOf(acceptedId, browsedProfile.identity))
                            .putString("groups_$keyA", declaration).putString("groups_$keyB", declaration).commit())
                        store.select(acceptedProfile)
                        val groupStart = Intent(scopedStart)
                            .putExtra(VentoVpnService.EXTRA_PROVIDER_GROUP_TAG, group.tag)
                            .putExtra(VentoVpnService.EXTRA_PROVIDER_GROUP_FINGERPRINT, fingerprint)
                        app.startForegroundService(groupStart)
                        await("Exact logical AUTO group must pin the accepted row", 12_000) {
                            hasTun() && status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                                status.getString(VentoVpnService.KEY_DESIRED_GROUP_TAG, null) == group.tag &&
                                status.getString(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT, null) == fingerprint &&
                                status.getString(VentoVpnService.KEY_DESIRED_SOURCE_KEY, null) == keyA &&
                                status.getString(VentoVpnService.KEY_DESIRED_PROFILE_ID, null) == acceptedId
                        }
                        android.util.Log.i("VentoFixture", "provider_group_exact_target_pinned=true")
                        stopAndWait()
                        assertFalse(status.contains(VentoVpnService.KEY_DESIRED_GROUP_TAG))
                        assertFalse(status.contains(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT))
                        store.select(browsedProfile)
                        reconnectFixture(acceptedId, keyA, group.tag, fingerprint)
                        await("Unchanged group reconnect must retain source and leaf", 12_000) {
                            hasTun() && status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                                status.getString(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT, null) == fingerprint &&
                                status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null) == keyA &&
                                status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) == acceptedId
                        }
                        assertEquals(browsedProfile.identity, store.selected()?.identity)
                        android.util.Log.i("VentoFixture", "provider_group_exact_reconnect_pinned=true")
                        // Run the actual coordinator and its fallback START rather than
                        // synthesizing a reconnect. Only this disposable fixture opts out of
                        // the transition guard, and Vento is excluded from TUN validation:
                        // the controlled candidate fails strict HTTPS without an outside probe.
                        val changed = SingBoxConfigImporter.encodeGroups(listOf(group.copy(memberTags = group.memberTags.reversed())))
                        val transitionSettings = app.getSharedPreferences("vento_connection_settings", Context.MODE_PRIVATE)
                        val hadSetting = transitionSettings.contains("protect_active_transitions")
                        val oldSetting = transitionSettings.getBoolean("protect_active_transitions", true)
                        check(transitionSettings.edit().putBoolean("protect_active_transitions", false).commit())
                        try {
                            fun failAutoAndWait(refreshOriginal: Boolean): String {
                                val completed = java.util.concurrent.atomic.AtomicReference<Pair<Boolean, String>?>(null)
                                val candidateAttempted = AtomicBoolean(false)
                                val expectedBrowse = store.selected()?.identity
                                val witness = if (refreshOriginal) "fixture_auto_exact_b_stale_rollback" else "fixture_auto_exact_b_rollback"
                                check(subscriptions.edit().putString("runtime_policy_$keyB", """{"warnings":["$witness"]}""").commit())
                                val candidateScope = com.vento.vpn.core.profile.AutoCandidateScope(
                                    candidates = mapOf(browsedProfile.identity to
                                        com.vento.vpn.core.profile.AutoCandidateChoice(urlB, "Fixture B")),
                                    subscriptionUrl = urlB, filterByUpstream = false, orderedFallback = true)
                                val cancel = AutoConnectCoordinator.start(app, scope = candidateScope,
                                    switchFromActive = true, onProgress = { message ->
                                        if (message.contains("подключаю") && candidateAttempted.compareAndSet(false, true) && refreshOriginal) {
                                            check(subscriptions.edit().putString("groups_$keyA", changed).commit())
                                        }
                                    }, onFinished = { success, message, _ -> completed.set(success to message) })
                                try {
                                    await("Actual AUTO must finish the failed candidate and consider rollback", 55_000) {
                                        assertEquals("AUTO attempts must not select the candidate in the UI store", expectedBrowse, store.selected()?.identity)
                                        completed.get() != null
                                    }
                                    assertEquals(expectedBrowse, store.selected()?.identity)
                                    assertTrue("Service must load the candidate's actual source B policy", journal.read().contains(witness))
                                    assertTrue("Actual strict candidate must have been attempted", candidateAttempted.get())
                                    val result = checkNotNull(completed.get())
                                    assertFalse("Excluded Vento candidate must not verify internet", result.first)
                                    return result.second
                                } finally { cancel.set(true) }
                            }
                            nextNoBindingPhase()
                            val rollbackResult = failAutoAndWait(refreshOriginal = false)
                            assertTrue("Actual rollback outcome: $rollbackResult", rollbackResult.contains("Прежний туннель восстановлен"))
                            assertTrue(hasTun())
                            assertEquals(VentoVpnService.STATUS_TUN_READY, status.getString(VentoVpnService.KEY_STATE, null))
                            assertEquals(acceptedId, status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null))
                            assertEquals(keyA, status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null))
                            assertEquals(group.tag, status.getString(VentoVpnService.KEY_DESIRED_GROUP_TAG, null))
                            assertEquals(fingerprint, status.getString(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT, null))
                            android.util.Log.i("VentoFixture", "auto_rollback_exact_group_retained=true")
                            stopAndWait()

                            store.select(acceptedProfile)
                            app.startForegroundService(groupStart)
                            await("Restore group before stale rollback case", 12_000) {
                                hasTun() && status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                                    status.getString(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT, null) == fingerprint
                            }
                            nextNoBindingPhase()
                            val staleRollbackResult = failAutoAndWait(refreshOriginal = true)
                            assertTrue("Expected explicit stale rollback refusal: $staleRollbackResult",
                                staleRollbackResult.contains("Исходная группа изменилась; восстановление отменено"))
                            await("No stale logical group or ordinary leaf may be restarted", 12_000) {
                                !hasTun() && !VentoVpnService.serviceLive &&
                                    !status.getBoolean(VentoVpnService.KEY_DESIRED, true)
                            }
                            assertFalse(status.contains(VentoVpnService.KEY_DESIRED_GROUP_TAG))
                            assertFalse(status.contains(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT))
                            android.util.Log.i("VentoFixture", "auto_rollback_stale_group_refused=true")
                            assertEquals(acceptedId, store.selected()?.identity)
                            android.util.Log.i("VentoFixture", "auto_pinned_candidate_preserves_browse=true")
                            nextNoBindingPhase()
                        } finally {
                            val edit = transitionSettings.edit()
                            if (hadSetting) edit.putBoolean("protect_active_transitions", oldSetting)
                            else edit.remove("protect_active_transitions")
                            check(edit.commit())
                        }
                        check(subscriptions.edit().putString("groups_$keyA", changed).commit())
                        store.select(acceptedProfile)
                        app.startForegroundService(groupStart)
                        await("Changed group must reject obsolete start, even with same leaves", 12_000) {
                            !hasTun() && !VentoVpnService.serviceLive &&
                                status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_FAILED &&
                                status.getString(VentoVpnService.KEY_MESSAGE, "").orEmpty().contains("Группа AUTO изменилась")
                        }
                        assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED, true))
                        assertFalse(status.contains(VentoVpnService.KEY_DESIRED_GROUP_TAG))
                        android.util.Log.i("VentoFixture", "provider_group_stale_start_rejected=true")
                        nextNoBindingPhase()
                        store.select(browsedProfile)
                        val staleStartStamp = status.getLong(VentoVpnService.KEY_UPDATED_AT, 0)
                        reconnectFixture(acceptedId, keyA, group.tag, fingerprint)
                        await("Changed group must reject reconnect, not select other source", 12_000) {
                            status.getLong(VentoVpnService.KEY_UPDATED_AT, 0) > staleStartStamp &&
                                !status.getBoolean(VentoVpnService.KEY_DESIRED, true) &&
                                !hasTun() && !VentoVpnService.serviceLive &&
                                status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_FAILED &&
                                status.getString(VentoVpnService.KEY_MESSAGE, "").orEmpty().contains("Группа AUTO изменилась")
                        }
                        assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED, true))
                        assertFalse(status.contains(VentoVpnService.KEY_DESIRED_GROUP_TAG))
                        android.util.Log.i("VentoFixture", "provider_group_stale_reconnect_rejected=true")
                        nextNoBindingPhase()

                        // Remove the candidate from its original source after ranking but
                        // before dispatch. It remains saved in another provider. A source
                        // mismatch must fail before engine startup, never borrow another source.
                        store.select(acceptedProfile)
                        val removedDone = java.util.concurrent.atomic.AtomicReference<Pair<Boolean, String>?>(null)
                        val removedOnce = AtomicBoolean(false)
                        val removedScope = com.vento.vpn.core.profile.AutoCandidateScope(
                            candidates = mapOf(browsedProfile.identity to
                                com.vento.vpn.core.profile.AutoCandidateChoice(urlB, "Removed B")),
                            subscriptionUrl = urlB, filterByUpstream = false, orderedFallback = true)
                        val removedCancel = AutoConnectCoordinator.start(app, scope = removedScope,
                            onProgress = { message ->
                                if (message.contains("подключаю") && removedOnce.compareAndSet(false, true)) {
                                    check(subscriptions.edit().putStringSet("profiles_$keyB", setOf(acceptedId)).commit())
                                }
                            }, onFinished = { success, message, _ -> removedDone.set(success to message) })
                        try {
                            await("AUTO must finish after source membership was removed", 45_000) {
                                assertEquals(acceptedId, store.selected()?.identity)
                                assertFalse("Removed source candidate must not establish a TUN", hasTun())
                                removedDone.get() != null
                            }
                            assertTrue(removedOnce.get())
                            assertEquals(false, removedDone.get()?.first)
                            assertTrue("Actual service refused original membership", journal.read().contains("auto_source_membership_missing"))
                            assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED, true))
                            assertFalse(hasTun())
                            android.util.Log.i("VentoFixture", "auto_removed_source_no_tun=true")
                        } finally {
                            removedCancel.set(true)
                            check(subscriptions.edit().putStringSet("profiles_$keyB", setOf(acceptedId, browsedProfile.identity)).commit())
                        }
                        nextNoBindingPhase()

                        // Start a real AUTO worker from OFF and hold it at the
                        // last progress callback before candidate dispatch.
                        // The callback is a controlled barrier, not a network peer.
                        val oldAtCandidate = java.util.concurrent.CountDownLatch(1)
                        val releaseOld = java.util.concurrent.CountDownLatch(1)
                        val oldDone = java.util.concurrent.atomic.AtomicReference<Pair<Boolean, String>?>(null)
                        val oldScope = com.vento.vpn.core.profile.AutoCandidateScope(
                            candidates = mapOf(browsedProfile.identity to
                                com.vento.vpn.core.profile.AutoCandidateChoice(urlB, "Fixture B")),
                            subscriptionUrl = urlB, filterByUpstream = false, orderedFallback = true)
                        val oldCancel = AutoConnectCoordinator.start(app, scope = oldScope,
                            switchFromActive = true, onProgress = { message ->
                                if (message.contains("подключаю")) {
                                    oldAtCandidate.countDown()
                                    check(releaseOld.await(25, java.util.concurrent.TimeUnit.SECONDS))
                                }
                            }, onFinished = { success, message, _ -> oldDone.set(success to message) })
                        try {
                            assertTrue("Actual AUTO worker must reach candidate barrier",
                                oldAtCandidate.await(15, java.util.concurrent.TimeUnit.SECONDS))
                            val secondDone = java.util.concurrent.atomic.AtomicReference<Pair<Boolean, String>?>(null)
                            val second = AutoConnectCoordinator.start(app, scope = oldScope,
                                switchFromActive = true, onProgress = { fail("Second AUTO worker must not start") },
                                onFinished = { success, message, _ -> secondDone.set(success to message) })
                            assertTrue("Duplicate AUTO request must return canceled", second.get())
                            assertEquals(false, secondDone.get()?.first)
                            assertTrue(secondDone.get()?.second.orEmpty().contains("AUTO уже выполняется"))
                            assertFalse("Duplicate must not cancel the original worker", oldCancel.get())
                            android.util.Log.i("VentoFixture", "auto_second_worker_rejected=true")

                            val offStamp = status.getLong(VentoVpnService.KEY_UPDATED_AT, 0)
                            app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
                            await("External OFF must revoke AUTO while no candidate TUN exists", 12_000) {
                                oldCancel.get() && !hasTun() && !VentoVpnService.serviceLive &&
                                    !status.getBoolean(VentoVpnService.KEY_DESIRED, true) &&
                                    status.getLong(VentoVpnService.KEY_UPDATED_AT, 0) > offStamp
                            }
                            store.select(acceptedProfile)
                            app.startForegroundService(scopedStart)
                            await("New manual connection must be accepted while old AUTO is draining", 12_000) {
                                hasTun() && status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                                    status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) == acceptedId &&
                                    status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null) == keyA
                            }
                            val manualGeneration = status.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, -1L)
                            releaseOld.countDown()
                            await("Revoked old AUTO must finish without resurrecting its candidate", 12_000) { oldDone.get() != null }
                            assertEquals(false, oldDone.get()?.first)
                            assertTrue(hasTun())
                            assertEquals(acceptedId, store.selected()?.identity)
                            assertEquals(acceptedId, status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null))
                            assertEquals(keyA, status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null))
                            assertEquals(manualGeneration, status.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, -1L))
                            assertTrue(status.getBoolean(VentoVpnService.KEY_DESIRED, false))
                            android.util.Log.i("VentoFixture", "auto_external_off_no_resurrection=true")

                            // Deliver two deliberately obsolete command tokens to
                            // the actual service after a new manual pair is live.
                            // read() intentionally repeats recent VPN_ACTION entries
                            // in the short action journal and in the rolling native
                            // journal. Count only the action journal, which also
                            // survives native-buffer churn, and identify each command.
                            fun staleActionCounts(): Pair<Int, Int> {
                                val actions = journal.read()
                                    .substringAfter("=== Действия подключения, пинга и обновления APK ===\n", "")
                                    .substringBefore("\n===")
                                return actions.countOccurrences("ignored_stale_auto_command action=START_TUN") to
                                    actions.countOccurrences("ignored_stale_auto_command action=STOP_TUN")
                            }
                            val staleBefore = staleActionCounts()
                            app.startService(Intent(scopedStart).putExtra("auto_run_id", "released-fixture-token"))
                            app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)
                                .putExtra("auto_run_id", "released-fixture-token"))
                            await("Both distinct stale AUTO service commands must be rejected exactly once", 6_000) {
                                staleActionCounts() == (staleBefore.first + 1 to staleBefore.second + 1)
                            }
                            assertTrue(hasTun())
                            assertEquals(acceptedId, status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null))
                            assertEquals(keyA, status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null))
                            assertEquals(manualGeneration, status.getLong(VentoVpnService.KEY_MANUAL_COMMAND_GENERATION, -1L))
                            assertTrue(status.getBoolean(VentoVpnService.KEY_DESIRED, false))
                            android.util.Log.i("VentoFixture", "auto_stale_commands_preserve_manual_pair=true")
                            stopAndWait()
                        } finally {
                            releaseOld.countDown()
                            oldCancel.set(true)
                        }

                    } finally {
                        check(subscriptions.edit().clear().commit())
                        store.select(acceptedProfile)
                    }

                    // Explicit stop followed by a manual START must retain the
                    // exact requested profile, even when the previous core is
                    // still shutting down. The stale ID is deliberately invalid.
                    start(false)
                    await("Restart identity fixture TUN", 12_000) {
                        hasTun() && status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY
                    }
                    val staleRequested = AtomicBoolean(false)
                    val staleReceiver = object : android.content.BroadcastReceiver() {
                        override fun onReceive(context: Context, intent: Intent) {
                            if (intent.getStringExtra(VentoVpnService.EXTRA_STATE) == VentoVpnService.STATUS_STOPPING &&
                                intent.getStringExtra(VentoVpnService.EXTRA_MESSAGE).orEmpty().startsWith("Отключение VPN") &&
                                staleRequested.compareAndSet(false,true)) {
                                val stale = Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_START)
                                    .putExtra(VentoVpnService.EXTRA_EXPECTED_PROFILE_ID,"fixture-stale-profile-not-selected")
                                if (android.os.Build.VERSION.SDK_INT >= 26) app.startForegroundService(stale)
                                else app.startService(stale)
                            }
                        }
                    }
                    val stopFilter = android.content.IntentFilter(VentoVpnService.ACTION_STATUS)
                    @Suppress("DEPRECATION")
                    if (android.os.Build.VERSION.SDK_INT >= 33)
                        app.registerReceiver(staleReceiver, stopFilter, Context.RECEIVER_NOT_EXPORTED)
                    else app.registerReceiver(staleReceiver, stopFilter)
                    try {
                        app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
                        await("Stale explicit restart dispatched", 6_000) { staleRequested.get() }
                        await("Stale restart must fail without opening selected TUN", 12_000) {
                            !hasTun() && status.getString(VentoVpnService.KEY_STATE,null) == VentoVpnService.STATUS_FAILED &&
                                status.getString(VentoVpnService.KEY_MESSAGE,"").orEmpty().contains("Выбранный сервер изменился")
                        }
                        assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED,true))
                        android.util.Log.i("VentoFixture","explicit_restart_preserved_expected_profile=true")
                        nextNoBindingPhase()
                    } finally {
                        app.unregisterReceiver(staleReceiver)
                    }
                    // One real ON/OFF/ON/OFF burst; the final delivered OFF
                    // must not be superseded by an internally queued START.
                    start(false)
                    await("Burst fixture TUN", 12_000) { hasTun() &&
                        status.getString(VentoVpnService.KEY_STATE,null) == VentoVpnService.STATUS_TUN_READY }
                    val burstIssued=AtomicBoolean(false)
                    val burstReceiver=object: android.content.BroadcastReceiver(){
                        override fun onReceive(context:Context,intent:Intent){
                            if(intent.getStringExtra(VentoVpnService.EXTRA_STATE)==VentoVpnService.STATUS_STOPPING &&
                                intent.getStringExtra(VentoVpnService.EXTRA_MESSAGE).orEmpty().startsWith("Отключение VPN") &&
                                burstIssued.compareAndSet(false,true)){
                                start(false)
                                app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
                            }
                        }
                    }
                    @Suppress("DEPRECATION")
                    if(android.os.Build.VERSION.SDK_INT>=33)app.registerReceiver(burstReceiver,stopFilter,Context.RECEIVER_NOT_EXPORTED)
                    else app.registerReceiver(burstReceiver,stopFilter)
                    try{
                        app.startService(Intent(app,VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
                        await("Burst commands dispatched",6_000){burstIssued.get()}
                        await("Final OFF did not settle",15_000){!hasTun() &&
                            !status.getBoolean(VentoVpnService.KEY_DESIRED,true) &&
                            status.getString(VentoVpnService.KEY_STATE,null)==VentoVpnService.STATUS_DISCONNECTED}
                        SystemClock.sleep(1200)
                        assertFalse("A delayed internal START revived the TUN",hasTun())
                        assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED,true))
                        assertEquals(VentoVpnService.STATUS_DISCONNECTED,status.getString(VentoVpnService.KEY_STATE,null))
                        android.util.Log.i("VentoFixture","explicit_final_off_retained=true")
                        nextNoBindingPhase()
                    }finally{app.unregisterReceiver(burstReceiver)}

                    start(true)
                    await("Strict AUTO-style attempt cannot accept an unverified route", 12_000) {
                        status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_FAILED
                    }
                    assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED, true))
                    assertNoBinding()
                    android.util.Log.i("VentoFixture", "manual_unverified_retained=true strict_unverified_rejected=true")
                    // Strict failure must finish owned cleanup, and a fresh manual
                    // command must win over the old failure. The STOPPING broadcast
                    // is produced by the real service on its Main thread, not a mock.
                    await("Strict failure must release TUN", 12_000) { !hasTun() && !VentoVpnService.serviceLive }
                    nextNoBindingPhase()
                    val restartIssued = AtomicBoolean(false)
                    val receiver = object : android.content.BroadcastReceiver() {
                        override fun onReceive(context: Context, intent: Intent) {
                            if (intent.getStringExtra(VentoVpnService.EXTRA_STATE) ==
                                VentoVpnService.STATUS_STOPPING &&
                                intent.getStringExtra(VentoVpnService.EXTRA_MESSAGE)
                                    .orEmpty().startsWith("Ошибка запуска ·") &&
                                restartIssued.compareAndSet(false, true)) {
                                android.util.Log.i("VentoFixture",
                                    "startup_failure_restart_dispatch_state=${status.getString(VentoVpnService.KEY_STATE, null)}")
                                start(false)
                            }
                        }
                    }
                    val filter = android.content.IntentFilter(VentoVpnService.ACTION_STATUS)
                    @Suppress("DEPRECATION")
                    if (android.os.Build.VERSION.SDK_INT >= 33)
                        app.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
                    else app.registerReceiver(receiver, filter)
                    try {
                        start(true)
                        await("Manual restart was not dispatched during failure cleanup", 12_000) {
                            restartIssued.get()
                        }
                        await("Late strict failure erased the next manual TUN", 15_000) {
                            status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_TUN_READY &&
                                status.getBoolean(VentoVpnService.KEY_DESIRED, false) && hasTun()
                        }
                        SystemClock.sleep(800)
                        assertTrue(hasTun())
                        assertEquals(VentoVpnService.STATUS_TUN_READY, status.getString(VentoVpnService.KEY_STATE, null))
                        assertTrue(status.getBoolean(VentoVpnService.KEY_DESIRED, false))
                        assertNoBinding()
                        journal.read().lineSequence().filter { "VPN_ACTION" in it }.forEach {
                            android.util.Log.i("VentoFixtureJournal", it)
                        }
                        android.util.Log.i("VentoFixture", "startup_failure_manual_restart_retained=true")
                    } finally {
                        app.unregisterReceiver(receiver)
                        app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
                        await("Manual restart cleanup must release TUN", 12_000) { !hasTun() &&
                            status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_DISCONNECTED }
                    }
                    assertNoBinding()

                } finally {
                    routingStore.save(previousRouting)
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
