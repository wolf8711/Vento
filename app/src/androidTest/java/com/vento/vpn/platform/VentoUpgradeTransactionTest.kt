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

    private fun scrollToText(label: String) {
        repeat(8) {
            val item = device.wait(Until.findObject(By.text(label)), 500)
            if (item != null) {
                item.click()
                return
            }
            device.swipe(device.displayWidth / 2, device.displayHeight * 4 / 5,
                device.displayWidth / 2, device.displayHeight / 3, 25)
            device.waitForIdle()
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
            scrollToText("Дополнительно")
            scrollToText("Обновление приложения")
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
    }
}
