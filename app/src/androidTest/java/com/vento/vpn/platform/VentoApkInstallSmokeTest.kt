package com.vento.vpn.platform

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.ByteArrayInputStream
import java.io.File
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VentoApkInstallSmokeTest {
    @Test fun signedInstalledApkCanBeStagedForReplacementWithoutDeletingData() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val app = instrumentation.targetContext
        val installed = File(app.applicationInfo.sourceDir)
        val marker = app.getSharedPreferences("ci_update_marker", 0)
        marker.edit().putString("value", "preserve").commit()
        val installer = app.packageManager.packageInstaller
        var sessionId: Int? = null
        try {
            // Validate and stage the minified APK in the same Code path as local-file updates.
            // App replacement itself terminates instrumentation, so intentionally do not commit.
            val cached = installed.inputStream().use { VentoApkInstaller.cache(app, it, installed.length()) }
            assertEquals(installed.length(), cached.length())
            try {
                ByteArrayInputStream(byteArrayOf(1, 2, 3)).use { VentoApkInstaller.cache(app, it, 4) }
                fail("Partial APK accepted")
            } catch (_: IllegalStateException) {}
            assertEquals(installed.length(), cached.length())
            val id = VentoApkInstaller.createStagedSession(app, cached)
            sessionId = id
            val info = installer.getSessionInfo(id)
            assertNotNull(info)
            assertEquals(app.packageName, info?.appPackageName)
            assertEquals("preserve", marker.getString("value", null))
        } finally {
            sessionId?.let { installer.abandonSession(it) }
            VentoApkInstaller.cachedApk(app).delete()
            marker.edit().clear().commit()
        }
    }
}
