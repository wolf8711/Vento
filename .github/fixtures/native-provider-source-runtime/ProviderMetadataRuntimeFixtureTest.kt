package com.vento.vpn.platform

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.vento.vpn.core.profile.VlessSubscriptionClient
import okhttp3.Headers
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.Proxy
import java.util.concurrent.TimeUnit
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.io.IOException
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

/** Actual Android SharedPreferences transaction, not a mock editor. No network. */
@RunWith(AndroidJUnit4::class)
class ProviderMetadataRuntimeFixtureTest {
    @Test fun scheduledWarningRunsLocallyAndDeduplicates() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        assertEquals("isolated-disposable", InstrumentationRegistry.getArguments().getString("fixture"))
        val context = instrumentation.targetContext
        val scheduler = SubscriptionWarningScheduler
        val manager = checkNotNull(context.getSystemService(android.app.NotificationManager::class.java))
        val wm = androidx.work.WorkManager.getInstance(context)
        val prefs = context.getSharedPreferences("vento_subscriptions",Context.MODE_PRIVATE)
        val oldUrls = prefs.getStringSet("urls",null)?.toSet()
        val url = "https://warning-fixture.example.invalid/"+UUID.randomUUID()
        val key = SubscriptionKey.stable(url)
        val id=7411
        fun runWorker() {
            val work = androidx.work.OneTimeWorkRequestBuilder<SubscriptionWarningWorker>().build()
            wm.enqueue(work).result.get(10,TimeUnit.SECONDS)
            val deadline=android.os.SystemClock.elapsedRealtime()+20_000
            var state=wm.getWorkInfoById(work.id).get(5,TimeUnit.SECONDS)?.state
            while(state?.isFinished!=true && android.os.SystemClock.elapsedRealtime()<deadline){
                Thread.sleep(100)
                state=wm.getWorkInfoById(work.id).get(5,TimeUnit.SECONDS)?.state
            }
            assertEquals(androidx.work.WorkInfo.State.SUCCEEDED,state)
        }
        fun awaitNotice(expected: Boolean) {
            val deadline=android.os.SystemClock.elapsedRealtime()+4000
            while(manager.activeNotifications.any{it.id==id}!=expected && android.os.SystemClock.elapsedRealtime()<deadline) Thread.sleep(100)
            assertEquals(expected,manager.activeNotifications.any{it.id==id})
        }
        assertFalse(scheduler.enabled(context))
        try {
            assertTrue(prefs.edit().putStringSet("urls",setOf(url))
                .putLong("expire_$key",System.currentTimeMillis()/1000L+3600)
                .putLong("total_$key",100).putLong("upload_$key",91).commit())
            assertTrue(scheduler.setEnabled(context,true))
            assertTrue(wm.getWorkInfosForUniqueWork(scheduler.WORK).get(10,TimeUnit.SECONDS).any{!it.state.isFinished})
            runWorker();awaitNotice(true)
            val notice=manager.activeNotifications.first{it.id==id}.notification
            assertEquals(android.app.Notification.VISIBILITY_PRIVATE,notice.visibility)
            val message=notice.extras.getCharSequence(android.app.Notification.EXTRA_TEXT).toString()
            assertTrue(message.contains("1"));assertFalse(message.contains(url))
            manager.cancel(id);awaitNotice(false)
            runWorker();awaitNotice(false)
            assertTrue(prefs.edit().putLong("upload_$key",100).commit())
            runWorker();awaitNotice(true)
            assertTrue(scheduler.setEnabled(context,false));awaitNotice(false)
            wm.cancelUniqueWork(scheduler.WORK).result.get(10,TimeUnit.SECONDS)
            assertTrue(wm.getWorkInfosForUniqueWork(scheduler.WORK).get(10,TimeUnit.SECONDS).all{it.state.isFinished})
            runWorker();awaitNotice(false)
            android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_SCHEDULED_WARNING_WORKER_PASS")
        } finally {
            scheduler.setEnabled(context,false)
            manager.cancel(id)
            assertTrue(prefs.edit().remove("expire_$key").remove("total_$key").remove("upload_$key")
                .remove("subscription_key_migrated_$key").apply {
                    if(oldUrls==null)remove("urls") else putStringSet("urls",oldUrls)
                }.commit())
        }
    }
    @Test fun expiryThresholdPersistsAndQuotaRefreshIsFresh() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        assertEquals("isolated-disposable", InstrumentationRegistry.getArguments().getString("fixture"))
        val context = instrumentation.targetContext
        val name = "warning_policy_${UUID.randomUUID()}"
        val prefs = context.getSharedPreferences(name, Context.MODE_PRIVATE)
        val policy = com.vento.vpn.ui.SubscriptionWarningPolicy
        val now = 1_000_000L
        fun warning() = policy.evaluate(now, prefs.getLong("expire",0), prefs.getLong("total",0),
            prefs.getLong("upload",0),prefs.getLong("download",0),
            prefs.getInt(policy.KEY,policy.DEFAULT_DAYS))
        try {
            assertTrue(prefs.edit().putInt(policy.KEY,1).putLong("expire",now+2*86400L)
                .putLong("total",Long.MAX_VALUE).putLong("upload",Long.MAX_VALUE-2).putLong("download",0).commit())
            assertNull(warning().remainingSeconds)
            assertTrue(warning().quotaLow)
            val change = CountDownLatch(1)
            val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
                if(key == policy.KEY)change.countDown()
            }
            prefs.registerOnSharedPreferenceChangeListener(listener)
            try {
                assertTrue(prefs.edit().putInt(policy.KEY,3).putLong("download",10).commit())
                assertTrue(change.await(3,TimeUnit.SECONDS))
                assertEquals(3,context.getSharedPreferences(name,Context.MODE_PRIVATE).getInt(policy.KEY,0))
                assertEquals(2*86400L,warning().remainingSeconds)
                assertTrue(warning().quotaExhausted)
                android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_WARNING_POLICY_PERSIST_PASS")
            } finally { prefs.unregisterOnSharedPreferenceChangeListener(listener) }
        } finally { assertTrue(context.deleteSharedPreferences(name)) }
    }
    @Test fun subscriptionNotificationUsesPrivateLockscreenSummary() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        assertEquals("isolated-disposable", InstrumentationRegistry.getArguments().getString("fixture"))
        val context = instrumentation.targetContext
        val manager = checkNotNull(context.getSystemService(android.app.NotificationManager::class.java))
        val notifier = com.vento.vpn.ui.SubscriptionAlertNotifier
        val secret = "Disposable provider test detail"
        val id = 7410
        try {
            assertTrue(notifier.canPost(context))
            assertTrue(manager.areNotificationsEnabled())
            assertTrue(notifier.post(context, "Vento: private test", secret))
            val deadline = android.os.SystemClock.elapsedRealtime() + 4000L
            var posted = manager.activeNotifications.firstOrNull { it.id == id }?.notification
            while (posted == null && android.os.SystemClock.elapsedRealtime() < deadline) {
                Thread.sleep(100)
                posted = manager.activeNotifications.firstOrNull { it.id == id }?.notification
            }
            val notification = checkNotNull(posted)
            assertEquals(android.app.Notification.VISIBILITY_PRIVATE, notification.visibility)
            assertEquals(secret, notification.extras.getCharSequence(android.app.Notification.EXTRA_TEXT).toString())
            val publicSummary = checkNotNull(notification.publicVersion)
            assertFalse(publicSummary.extras.getCharSequence(android.app.Notification.EXTRA_TEXT).toString().contains(secret))
            assertEquals("Vento", publicSummary.extras.getCharSequence(android.app.Notification.EXTRA_TITLE).toString())
            android.util.Log.i("ProviderMetadataFixture", "SUBSCRIPTION_NOTIFICATION_PRIVATE_PASS")
        } finally { manager.cancel(id) }
    }
    @Test fun replacementIsAtomicAndDoesNotOverrideOtherSubscriptions() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        assertEquals("isolated-disposable", InstrumentationRegistry.getArguments().getString("fixture"))
        val context = instrumentation.targetContext
        val name = "provider_metadata_fixture_${UUID.randomUUID()}"
        val prefs = context.getSharedPreferences(name, Context.MODE_PRIVATE)
        val link = "vless://11111111-1111-4111-8111-111111111111@example.invalid:443?security=tls#AUTO"
        val client = VlessSubscriptionClient()
        try {
            assertTrue(prefs.edit().putString("custom_title_A", "User title")
                .putLong("custom_interval_hours_A", 12L)
                .putString("source_A", "https://source.example.invalid")
                .putString("selected_profile_A", "old-id")
                .putString("title_B", "Provider B")
                .putString("support_B", "https://another.example.invalid").commit())
            val base = prefs.all.toMap()
            val old = client.metadataFromPayload("#profile-title: body\n#support-url: https://support.example.invalid\n$link",
                Headers.Builder().add("profile-title", "Provider A").add("subscription-userinfo", "upload=3; download=4; total=100")
                    .add("sub-expire", "0").build())
            val first = prefs.edit().putStringSet("profiles_A", setOf("old-id"))
            writeProviderMetadata(first, "A", old)
            assertEquals(base, prefs.all)
            assertTrue(first.commit())
            assertEquals("Provider A", prefs.getString("title_A", null))
            assertEquals("https://support.example.invalid", prefs.getString("support_A", null))
            assertEquals(3L, prefs.getLong("upload_A", -1L))
            assertFalse(prefs.getBoolean("sub_expire_A", true))
            val saved = prefs.all.toMap()
            val fresh = client.metadataFromPayload(link)
            // The product caller may abandon an unaccepted/stale editor.
            val abandoned = prefs.edit().putStringSet("profiles_A", setOf("rejected"))
            writeProviderMetadata(abandoned, "A", fresh)
            assertEquals(saved, prefs.all)
            // A different accepted editor must replace catalog and metadata together.
            val next = prefs.edit().putStringSet("profiles_A", setOf("new-id"))
            writeProviderMetadata(next, "A", fresh)
            assertEquals(saved, prefs.all)
            assertTrue(next.commit())
            val expected = base.toMutableMap().apply { put("profiles_A", setOf("new-id")) }
            assertEquals(expected, prefs.all)
            assertEquals(expected, context.getSharedPreferences(name, Context.MODE_PRIVATE).all)
            android.util.Log.i("ProviderMetadataFixture", "METADATA_SHARED_PREFS_TRANSACTION_PASS")
            // Exercise the product network binding with actual Android
            // preference callbacks. No DNS/socket/HTTP request is performed.
            val sourcePrefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
            val gateKey = "fixture_refresh_gate_$name"
            val cancelled = java.util.concurrent.CountDownLatch(1)
            assertFalse(sourcePrefs.contains(gateKey))
            assertTrue(sourcePrefs.edit().putBoolean(gateKey, true).commit())
            try {
                val permit = SubscriptionRefreshPermit { sourcePrefs.getBoolean(gateKey, false) }
                val binding = SubscriptionNetworkBinding.capture(context, permit)
                binding.requireCurrent()
                binding.observe { cancelled.countDown() }.use {
                    assertTrue(sourcePrefs.edit().putBoolean(gateKey, false).commit())
                    assertTrue("Actual preference listener did not cancel guarded request",
                        cancelled.await(5, java.util.concurrent.TimeUnit.SECONDS))
                    assertTrue(sourcePrefs.edit().putBoolean(gateKey, true).commit())
                    assertFalse(permit.isCurrent())
                    assertTrue(runCatching { binding.requireCurrent() }.isFailure)
                }
                android.util.Log.i("ProviderMetadataFixture", "SUBSCRIPTION_PAUSE_PREFS_CANCEL_PASS")
                // A fresh permit can start a *new* guarded request. Exercise the
                // actual binding and OkHttp cancellation against a disposable
                // local TLS peer, without changing production public-only DNS.
                val freshPermit = SubscriptionRefreshPermit { sourcePrefs.getBoolean(gateKey, false) }
                val guarded = SubscriptionNetworkBinding.capture(context, freshPermit)
                val nonce = UUID.randomUUID().toString().replace("-", "")
                val http = OkHttpClient.Builder().socketFactory(guarded.socketFactory)
                    .proxy(Proxy.NO_PROXY).followRedirects(false).followSslRedirects(false)
                    .retryOnConnectionFailure(false).connectTimeout(5, TimeUnit.SECONDS)
                    .readTimeout(20, TimeUnit.SECONDS).build()
                val call = http.newCall(Request.Builder()
                    .url("https://10.0.2.2:38094/refresh-cancel/$nonce").build())
                val reader = Executors.newSingleThreadExecutor()
                try {
                    guarded.observe(call::cancel).use {
                        call.execute().use { response ->
                            assertEquals(200, response.code)
                            val stream = checkNotNull(response.body).byteStream()
                            assertEquals('X'.code, stream.read())
                            val waiting = CountDownLatch(1)
                            val read = reader.submit<Boolean> {
                                try { waiting.countDown(); stream.read(); false }
                                catch (_: IOException) { true }
                            }
                            assertTrue(waiting.await(3, TimeUnit.SECONDS))
                            Thread.sleep(200)
                            assertFalse("Peer body must still be stalled", read.isDone)
                            val started = android.os.SystemClock.elapsedRealtime()
                            assertTrue(sourcePrefs.edit().putBoolean(gateKey, false).commit())
                            assertTrue("Active HTTPS body must fail after source pause", read.get(5, TimeUnit.SECONDS))
                            assertTrue(call.isCanceled())
                            assertTrue(sourcePrefs.edit().putBoolean(gateKey, true).commit())
                            assertFalse(freshPermit.isCurrent())
                            assertTrue(runCatching { guarded.requireCurrent() }.isFailure)
                            android.util.Log.i("ProviderMetadataFixture",
                                "SUBSCRIPTION_PAUSE_HTTPS_CANCEL_PASS nonce=$nonce ms=${android.os.SystemClock.elapsedRealtime()-started}")
                        }
                    }
                } finally {
                    call.cancel()
                    reader.shutdownNow()
                }
            } finally {
                assertTrue(sourcePrefs.edit().remove(gateKey).commit())
            }
        } finally {
            assertTrue(context.deleteSharedPreferences(name))
        }
    }
}
