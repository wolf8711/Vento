package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.vento.vpn.MainActivity
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.SubscriptionImportPipeline
import com.vento.vpn.core.profile.SingBoxConfigImporter
import java.util.regex.Pattern
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * This transaction is run by an external adb harness, not a single instrumentation
 * process: Android terminates the old process when replacing its APK.
 */
@RunWith(AndroidJUnit4::class)
class VentoUpgradeTransactionTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    private val marker = app.getSharedPreferences("ci_upgrade_transaction", Context.MODE_PRIVATE)
    private val subscription = "https://upgrade-fixture.invalid/subscription"

    @Suppress("DEPRECATION")
    private fun packageInfo() = app.packageManager.getPackageInfo(app.packageName, 0)
    private fun versionCode(): Long = packageInfo().longVersionCode

    @Test fun upgradePhase() {
        val args = InstrumentationRegistry.getArguments()
        val phase = args.getString("upgradePhase")
        assumeTrue("Only the external upgrade harness runs this test", phase != null)
        when (phase) {
            "seed" -> seed()
            "layout" -> layoutFixture()
            "walkthrough" -> {
                layoutFixture()
                walkthrough()
            }
            "commit" -> commit(args.getString("apkBytes")!!.toLong())
            "verify" -> verify(args.getString("expectedVersion")!!.toLong(),
                args.getString("confirmationRequired") == "true")
            else -> fail("Unknown upgrade phase: $phase")
        }
    }

    private fun seed() {
        val profileStore = VpnProfileStore(app)
        val profile = profileStore.save("socks://127.0.0.1:9#Upgrade%20fixture")
        profileStore.select(profile)
        val subscriptionPrefs = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        val key = SubscriptionKey.key(subscriptionPrefs, subscription)
        assertTrue(subscriptionPrefs.edit().putStringSet("urls", setOf(subscription))
            .putStringSet("profiles_$key", setOf(profile.identity))
            .putString("custom_title_$key", "CI Upgrade Fixture")
            .putString("groups_$key", org.json.JSONArray().put(org.json.JSONObject()
                .put("tag", "legacy-auto-fixture").put("name", "Legacy AUTO Fixture")
                .put("type", "xray-config:auto").put("members", org.json.JSONArray(listOf(profile.identity)))
                .put("default", profile.identity)).toString())
            .putString("provider_order_$key", org.json.JSONArray(listOf("@group:legacy-auto-fixture")).toString())
            .putBoolean("auto_refresh_$key", false)
            .putBoolean("home_all_subscriptions_collapsed", true)
            .putInt("presentation_schema_$key", 4).commit())
        val info = packageInfo()
        assertTrue(marker.edit().clear().putLong("version", versionCode())
            .putLong("firstInstall", info.firstInstallTime)
            .putLong("lastUpdate", info.lastUpdateTime)
            .putInt("uid", app.applicationInfo.uid)
            .putString("profile", profile.identity).putString("sentinel", "preserve-settings")
            .putBoolean("confirmationSeen", false).commit())
    }

    /** Sanitized provider-style fixture: no private subscription or actual VPN connection. */
    private fun layoutFixture() {
        val prefs = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        app.getSharedPreferences("vento_profiles", Context.MODE_PRIVATE).edit().clear().commit()
        app.getSharedPreferences("vento_navigation", Context.MODE_PRIVATE).edit().clear().commit()
        app.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE).edit().clear().commit()
        app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE).edit().clear()
            .putBoolean("auto_ping_enabled", false).commit()
        val store = VpnProfileStore(app)
        fun save(link: String, title: String) = store.save(link + "#" +
            java.net.URLEncoder.encode(title, "UTF-8").replace("+", "%20"))
        val uuid = "123e4567-e89b-12d3-a456-426614174000"
        val auto = save("hysteria2://fixture@192.0.2.1:443", "🇪🇺 🚀 Автовыбор · Самый быстрый")
        val fi = save("hysteria2://fixture@192.0.2.2:443", "🇫🇮 Финляндия #2")
        val lte = save("vless://$uuid@192.0.2.3:443?security=tls&type=ws", "🇪🇪 Обход LTE · Эстония")
        val pl = save("vless://$uuid@192.0.2.4:443?security=tls&type=tcp", "🇵🇱 Польша #2")
        val de = save("hysteria2://fixture@192.0.2.5:443", "🇩🇪 Германия #1")
        val hidden = save("vless://$uuid@192.0.2.6:443?security=tls&type=ws", "Технический узел fixture")
        val groups = org.json.JSONArray()
        val order = org.json.JSONArray()
        fun document(tag: String, title: String, type: String, ids: List<String>, description: String? = null) {
            val row = org.json.JSONObject().put("tag", tag).put("name", title).put("type", type)
                .put("members", org.json.JSONArray(ids)).put("default", ids.firstOrNull() ?: org.json.JSONObject.NULL)
            description?.let { row.put("description", it) }
            groups.put(row)
            order.put("@group:$tag")
        }
        // Mirror the provider sample with LTE between its two section markers.
        document("auto", auto.name, "xray-config:auto", listOf(auto.identity))
        document("auto-lte", "🇪🇺 АВТО-[LTE]📈[X1-8]", "xray-balancer:leastPing", listOf(lte.identity, hidden.identity),
            "Приоритет меньшего расхода")
        document("auto-games", "🇪🇺 АВТО-Игры 🎮", "xray-balancer:leastPing", listOf(auto.identity, hidden.identity),
            "Игровые серверы")
        document("fi", fi.name, "xray-config:single", listOf(fi.identity))
        document("pl", pl.name, "xray-config:single", listOf(pl.identity))
        document("de", de.name, "xray-config:single", listOf(de.identity))
        document("mobile-start", "▼ Белые списки ▼", "xray-config:header", emptyList())
        document("lte", lte.name, "xray-config:single", listOf(lte.identity))
        document("mobile-end", "▲ Только мобильный интернет ▲", "xray-config:header", emptyList())
        // Exercise the real production YAML import, then the actual saved catalog
        // decoder and UI. These are isolated RFC 5737 endpoints, no network fetch.
        val imported = SubscriptionImportPipeline.parseDetailed("""
            proxies:
              - {name: "Отдельный узел CI", type: socks5, server: 192.0.2.7, port: 1080}
              - {name: "Недоступный узел CI", type: snell, server: 192.0.2.8, port: 443}
            proxy-groups:
              - {name: "Неполная группа CI", type: select, proxies: ["Отдельный узел CI", "Отсутствующий участник"]}
        """.trimIndent())
        assertEquals(1, imported.entries.size)
        assertEquals(2, imported.groups.size)
        store.saveAll(imported.entries)
        // Place the imported fixture rows after the existing provider layout so
        // the earlier rendered AUTO screenshots remain comparable.
        val savedGroups = org.json.JSONArray(SingBoxConfigImporter.encodeGroups(imported.groups))
        for (i in 0 until savedGroups.length()) groups.put(savedGroups.getJSONObject(i))
        imported.providerOrder.forEach { order.put(it) }
        val source = "https://layout-fixture.invalid/sub"
        val key = SubscriptionKey.key(prefs, source)
        assertTrue(prefs.edit().putStringSet("urls", setOf(source))
            .putStringSet("profiles_$key", setOf(auto.identity, fi.identity, lte.identity, pl.identity, de.identity, hidden.identity) + imported.entries.map { it.second.identity })
            .putString("custom_title_$key", "Provider · CI")
            .putString("groups_$key", groups.toString())
            .putString("provider_order_$key", order.toString())
            .putString("description_$key", "Не работает — обновите подписку и смените сервер\nМобильный не грузит — вниз «Обход LTE»")
            .putLong("download_$key", 64L * 1024L * 1024L * 1024L)
            .putLong("total_$key", 0L)
            .putLong("expire_$key", System.currentTimeMillis() / 1000L + 28L * 86400L)
            .putLong("updated_$key", System.currentTimeMillis())
            .putLong("interval_hours_$key", 1L)
            .putBoolean("auto_refresh_$key", false)
            .putString("home_expanded_subscription", source)
            .putBoolean("home_all_subscriptions_collapsed", false)
            .putInt("presentation_schema_$key", 100).commit())
        app.startActivity(Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        assertTrue(device.wait(Until.hasObject(By.desc("Настройки")), 15_000))
        fun capture(path: String) {
            val fd = instrumentation.uiAutomation.executeShellCommand("screencap -p /data/local/tmp/$path")
            ParcelFileDescriptor.AutoCloseInputStream(fd).use { it.readBytes() }
        }
        fun scrollUntil(label: String) {
            repeat(18) { step ->
                if (device.wait(Until.hasObject(By.text(label)), 500)) return
                val direction = if (step < 13) androidx.test.uiautomator.Direction.DOWN else androidx.test.uiautomator.Direction.UP
                val scroller = device.findObjects(By.scrollable(true)).maxByOrNull {
                    val bounds = it.visibleBounds
                    bounds.width() * bounds.height()
                }
                val scrolled = scroller?.let { runCatching { it.scroll(direction, 0.55f) }.getOrDefault(false) } == true
                if (!scrolled) {
                    val from = if (step < 13) device.displayHeight * 4 / 5 else device.displayHeight / 3
                    val to = if (step < 13) device.displayHeight / 3 else device.displayHeight * 4 / 5
                    device.swipe(device.displayWidth / 2, from, device.displayWidth / 2, to, 30)
                }
                device.waitForIdle()
            }
            capture("vento-provider-failure.png")
            val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
            fail("Provider row missing: $label; ${hierarchy.toString("UTF-8").take(18000)}")
        }
        // AOSP API 33 UiAutomator can return stale accessibility bounds for
        // lazy Compose rows after a swipe. Verify unique exact logical titles
        // in the actual hierarchy, and capture real Android pixels at several
        // short scroll positions. The host test independently reads both exact
        // descriptions from the same real screenshot with Russian OCR.
        assertTrue("Hidden technical title leaked into the central label", device.wait(Until.hasObject(By.text("🇪🇺 АВТО-[LTE]📈[X1-8]")), 10_000))
        capture("vento-provider-before-scroll.png")
        val autoLteTitle = "АВТО-[LTE]📈[X1-8]"
        val autoGamesTitle = "АВТО-Игры 🎮"
        var sawLte = false
        var sawGames = false
        repeat(8) { frame ->
            val lteRows = device.findObjects(By.text(autoLteTitle))
            val gamesRows = device.findObjects(By.text(autoGamesTitle))
            assertTrue("LTE logical publication duplicated", lteRows.size <= 1)
            assertTrue("Games logical publication duplicated", gamesRows.size <= 1)
            sawLte = sawLte || lteRows.size == 1
            sawGames = sawGames || gamesRows.size == 1
            assertFalse("Hidden member exposed as a row", device.hasObject(By.text("Технический узел fixture")))
            capture("vento-provider-auto-frame-$frame.png")
            if (frame < 7) {
                val down = frame < 4
                val from = if (down) device.displayHeight * 82 / 100 else device.displayHeight * 64 / 100
                val to = if (down) device.displayHeight * 64 / 100 else device.displayHeight * 82 / 100
                device.swipe(device.displayWidth * 2 / 3, from, device.displayWidth * 2 / 3, to, 36)
                device.waitForIdle()
                SystemClock.sleep(300)
            }
        }
        assertTrue("Missing unique AUTO-LTE row in actual accessibility hierarchy", sawLte)
        assertTrue("Missing unique AUTO Games row in actual accessibility hierarchy", sawGames)
        assertFalse("Hidden member leaked into logical list", device.hasObject(By.text("Технический узел fixture")))
        scrollUntil("Финляндия #2")
        assertTrue("Actual JSON protocol caption missing", device.hasObject(By.text("HYSTERIA2 / QUIC / TLS / JSON")))
        assertFalse("Nested network tab unexpectedly shown", device.hasObject(By.text("Обычные")))
        // Capture the source header and several rows rather than the power button when possible.
        // Optional framing only; actual logical-row and pixel assertions below remain mandatory.
        val headerTop = try { device.findObject(By.text("Provider · CI"))?.visibleBounds?.top }
            catch (_: androidx.test.uiautomator.StaleObjectException) { null }
        if (headerTop != null && headerTop > device.displayHeight / 3) {
            device.swipe(device.displayWidth / 2, device.displayHeight * 3 / 4,
                device.displayWidth / 2, device.displayHeight / 3, 25)
            device.waitForIdle()
        }
        capture("vento-provider-layout.png")
        scrollUntil("Обход LTE · Эстония")
        val mobile = device.findObject(By.text("Обход LTE · Эстония"))
        val ordinary = device.findObject(By.text("Германия #1"))
        if (ordinary != null) assertTrue(ordinary.visibleBounds.top < mobile.visibleBounds.top)
        val start = device.findObject(By.text("▼ Белые списки ▼"))
        val end = device.findObject(By.text("▲ Только мобильный интернет ▲"))
        if (start != null) assertTrue(start.visibleBounds.top < mobile.visibleBounds.top)
        if (end != null) assertTrue(mobile.visibleBounds.top < end.visibleBounds.top)
        capture("vento-provider-lte.png")
        scrollUntil("Недоступный узел CI")
        // A lazy row title may be visible just above the bottom navigation bar
        // while its subtitle is clipped. Scroll the rest of the actual list
        // into view rather than weakening the unavailable-status assertion.
        for (step in 0 until 8) {
            if (device.hasObject(By.text("Недоступный узел CI")) &&
                device.hasObject(By.text("Неполная группа CI"))) {
                // Both titles may be available via accessibility before the
                // last subtitle is on screen. One final physical scroll.
                device.swipe(device.displayWidth * 2 / 3, device.displayHeight * 82 / 100,
                    device.displayWidth * 2 / 3, device.displayHeight * 56 / 100, 36)
                device.waitForIdle()
                SystemClock.sleep(250)
                break
            }
            device.swipe(device.displayWidth * 2 / 3, device.displayHeight * 82 / 100,
                device.displayWidth * 2 / 3, device.displayHeight * 56 / 100, 36)
            device.waitForIdle()
            SystemClock.sleep(250)
        }
        capture("vento-provider-unavailable.png")
        // UiAutomator on some APIs reports one of two identical status
        // text nodes despite both rendered rows being visible. This exact
        // screenshot is independently checked by pinned Russian OCR on the
        // host for BOTH statuses in the correct row order. Keep the strict
        // disabled/uniqueness/selection assertions in the emulator.
        assertEquals(1, device.findObjects(By.text("Недоступный узел CI")).size)
        val unsupported = device.findObject(By.text("Недоступный узел CI"))
        assertNotNull(unsupported)
        // Compose accessibility exposes the disabled combinedClickable parent,
        // not necessarily its text child. Never rely on stale screen bounds.
        assertTrue("Unsupported publication is not explicitly disabled",
            generateSequence(unsupported) { it.parent }.take(8).any { !it.isEnabled })
        capture("vento-provider-unavailable.png")
        assertTrue("Unavailable status missing", device.wait(Until.hasObject(By.text("Не поддерживается")), 5_000))
        val selectedBefore = store.selected()?.identity
        unsupported.click()
        device.waitForIdle()
        assertEquals("Unsupported publication changed the selected profile", selectedBefore, store.selected()?.identity)
        scrollUntil("Неполная группа CI")
        val partial = device.findObject(By.text("Неполная группа CI"))
        assertNotNull(partial)
        assertTrue("Incomplete provider selector is not disabled",
            generateSequence(partial) { it.parent }.take(8).any { !it.isEnabled })
        partial.click()
        device.waitForIdle()
        assertEquals("Incomplete group changed the selected profile", selectedBefore, store.selected()?.identity)
        val restored = SingBoxConfigImporter.decodeGroups(prefs.getString("groups_$key", null))
        assertTrue(imported.groups.all { it in restored })
    }

    /** A slow, real UI walkthrough intended for human review, not a rendered mockup. */
    private fun walkthrough() {
        fun pause() = SystemClock.sleep(1800L)
        fun tap(label: String, description: Boolean = false, upward: Boolean = false) {
            val selector = if (description) By.desc(label) else By.text(label)
            repeat(10) { step ->
                val node = device.wait(Until.findObject(selector), 500)
                if (node != null) {
                    node.click()
                    device.waitForIdle()
                    pause()
                    return
                }
                val top = device.displayHeight / 3
                val bottom = device.displayHeight * 4 / 5
                val up = upward && step < 7
                device.swipe(device.displayWidth / 2, if (up) top else bottom, device.displayWidth / 2,
                    if (up) bottom else top, 30)
                device.waitForIdle()
            }
            val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
            fail("Walkthrough action absent: $label; ${hierarchy.toString("UTF-8").take(12000)}")
        }
        // Start on the opened provider list, with its LTE section visible.
        pause()
        repeat(2) {
            device.swipe(device.displayWidth / 2, device.displayHeight / 4,
                device.displayWidth / 2, device.displayHeight * 4 / 5, 35)
            device.waitForIdle()
        }
        pause()
        tap("Настройки", description = true, upward = true)
        pause()
        for (setting in listOf("Предпочтительный IP", "TUN MTU", "Подробная проверка пинга")) {
            for (step in 0 until 16) {
                if (device.hasObject(By.text(setting))) break
                device.swipe(device.displayWidth / 3, device.displayHeight * 3 / 4,
                    device.displayWidth / 3, device.displayHeight / 3, 32)
                device.waitForIdle()
            }
            assertTrue("Missing inline setting: $setting", device.hasObject(By.text(setting)))
            pause()
        }
        device.pressBack()
        device.waitForIdle()
        pause()
        tap("Все серверы")
        tap("LTE")
        pause()
        tap("Вся сеть")
        tap("Управление подписками", description = true)
        if (device.hasObject(By.desc("Развернуть серверы"))) tap("Развернуть серверы", description = true)
        pause()
        pause()
    }

    private fun scrollToText(label: String) {
        repeat(32) { step ->
            val item = device.wait(Until.findObject(By.text(label)), 500)
            val h = device.displayHeight
            val bounds = item?.visibleBounds
            if (item != null && bounds != null && bounds.height() > 0 &&
                bounds.centerY() in (h / 10)..(h * 85 / 100)) {
                item.click()
                device.waitForIdle()
                return
            }
            val up = bounds?.centerY()?.let { it < h / 10 } ?: (step >= 24)
            device.swipe(device.displayWidth / 2, if (up) h / 3 else h * 4 / 5,
                device.displayWidth / 2, if (up) h * 4 / 5 else h / 3, 30)
            device.waitForIdle()
            SystemClock.sleep(120)
        }
        val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
        fail("Missing $label: ${hierarchy.toString("UTF-8").take(15000)}")
    }

    private fun commit(bytes: Long) {
        assertTrue("System must allow Vento as APK source", app.packageManager.canRequestPackageInstalls())
        assertEquals("preserve-settings", marker.getString("sentinel", null))
        // Stream the shell fixture through the real private cache and signature validator.
        // No broad file permission is granted to Vento.
        val pipe = instrumentation.uiAutomation.executeShellCommand("cat /data/local/tmp/vento-upgrade.apk")
        val cached = ParcelFileDescriptor.AutoCloseInputStream(pipe).use {
            VentoApkInstaller.cache(app, it, bytes)
        }
        assertEquals(bytes, cached.length())

        app.startActivity(Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        if (!device.wait(Until.hasObject(By.text("Установить скачанный APK")), 2_000)) {
            val settings = device.wait(Until.findObject(By.desc("Настройки")), 15_000)
            assertNotNull("Home settings entry missing", settings)
            settings!!.click()
            // The installed baseline still uses the nested settings menu.
            device.waitForIdle()
            if (device.wait(Until.hasObject(By.text("Основные")), 3000)) {
                scrollToText("Дополнительно")
            }
            // Some Android versions return stale accessibility bounds after
            // scrolling. Verify that we actually opened UpdatesHub before
            // looking for its cached APK button.
            for (attempt in 0 until 3) {
                if (device.hasObject(By.text("Текущая версия"))) break
                scrollToText("Обновление приложения")
                if (device.wait(Until.hasObject(By.text("Текущая версия")), 3_000)) break
            }
            assertTrue("Updates page not opened", device.wait(Until.hasObject(By.text("Текущая версия")), 5_000))
        }
        scrollToText("Установить скачанный APK")

        // The confirmation is the real PackageInstaller Activity, not a mocked result.
        val action = By.text(Pattern.compile("(?i)^(update|install|обновить|установить)$"))
        val deadline = SystemClock.elapsedRealtime() + 40_000L
        while (SystemClock.elapsedRealtime() < deadline) {
            val button = device.wait(Until.findObject(action), 500)
            if (button != null && button.applicationPackage != app.packageName) {
                assertTrue(marker.edit().putBoolean("confirmationSeen", true).commit())
                button.click()
                // The old application may be terminated right here. The harness
                // checks the installed version and starts a fresh instrumentation.
                return
            }
        }
        val hierarchy = java.io.ByteArrayOutputStream().also(device::dumpWindowHierarchy)
        fail("Android installer confirmation missing: ${hierarchy.toString("UTF-8").take(15000)}")
    }

    private fun verify(expectedVersion: Long, confirmationRequired: Boolean) {
        val info = packageInfo()
        assertEquals("Android did not install the candidate", expectedVersion, versionCode())
        assertEquals("App was uninstalled/reinstalled instead of replaced", marker.getLong("firstInstall", -1), info.firstInstallTime)
        assertTrue("Android did not perform a new installation transaction", info.lastUpdateTime > marker.getLong("lastUpdate", Long.MAX_VALUE))
        assertEquals("Application UID changed", marker.getInt("uid", -1), app.applicationInfo.uid)
        assertEquals("preserve-settings", marker.getString("sentinel", null))
        if (confirmationRequired) assertTrue("System confirmation was not observed", marker.getBoolean("confirmationSeen", false))
        val profileId = checkNotNull(marker.getString("profile", null))
        val store = VpnProfileStore(app)
        assertTrue(store.profiles().any { it.identity == profileId })
        assertEquals(profileId, store.selected()?.identity)
        val prefs = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        val key = SubscriptionKey.key(prefs, subscription)
        assertTrue(subscription in prefs.getStringSet("urls", emptySet()).orEmpty())
        assertTrue(profileId in prefs.getStringSet("profiles_$key", emptySet()).orEmpty())
        assertEquals("CI Upgrade Fixture", prefs.getString("custom_title_$key", null))
        val legacy = SingBoxConfigImporter.decodeGroups(prefs.getString("groups_$key", null)).single()
        assertEquals("Legacy AUTO Fixture", legacy.name)
        assertEquals(listOf(profileId), legacy.memberTags)
        assertEquals(org.json.JSONArray(listOf("@group:legacy-auto-fixture")).toString(),
            prefs.getString("provider_order_$key", null))
    }
}
