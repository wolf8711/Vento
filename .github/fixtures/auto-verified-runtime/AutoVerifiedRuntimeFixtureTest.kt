package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import android.util.Base64
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.vento.vpn.MainActivity
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.AutoCandidateChoice
import com.vento.vpn.core.profile.AutoCandidateScope
import com.vento.vpn.core.profile.AutoUpstream
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.ProviderAutoGroupTarget
import com.vento.vpn.core.profile.SubscriptionImportPipeline
import com.vento.vpn.core.profile.isUnavailable
import com.vento.vpn.core.profile.isAutomatic
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Real AUTO coordinator, unmodified VPN service and strict platform TLS.
 * Only the test destination and deterministic after-proof rendezvous differ in this disposable CI build. */
@RunWith(AndroidJUnit4::class)
class AutoVerifiedRuntimeFixtureTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val status = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    private val journal = DiagnosticsStore(app)
    private val cm = app.getSystemService(ConnectivityManager::class.java)
    private fun hasTun() = cm.allNetworks.any {
        cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }
    private fun hasPhysicalCellular(): Boolean = cm.allNetworks.any {
        val caps = cm.getNetworkCapabilities(it) ?: return@any false
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
    }
    private fun await(label: String, timeout: Long = 15000, predicate: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + timeout
        while (SystemClock.elapsedRealtime() < deadline) {
            if (predicate()) return
            SystemClock.sleep(80)
        }
        journal.read().lineSequence().filter { it.isNotBlank() }.forEach { Log.i("AutoVerifiedJournal", it) }
        fail("$label state=${status.getString(VentoVpnService.KEY_STATE, null)}")
    }
    private fun shell(command: String) {
        android.os.ParcelFileDescriptor.AutoCloseInputStream(
            instrumentation.uiAutomation.executeShellCommand(command)).use { it.readBytes() }
    }
    private fun fullyStopped() = !hasTun() && !VentoVpnService.serviceLive &&
        !status.getBoolean(VentoVpnService.KEY_DESIRED, false) &&
        status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_DISCONNECTED

    private fun stop() {
        // A retired winner has already completed its own STOP and destroyed
        // the service. Sending another STOP to an idle service queues a new
        // lifecycle that can cancel the following AUTO attempt.
        if (fullyStopped()) return
        app.startService(Intent(app, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP))
        await("Stop confirmed") { fullyStopped() }
    }

    @Test fun verifiedWinnerRetainsCorrectSourceAndNewBrowse() {
        assertTrue(Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish"))
        assertEquals("isolated-disposable", InstrumentationRegistry.getArguments().getString("fixture"))
        assertFalse(hasTun())
        assertNull("Fixture must have OS VPN permission", VpnService.prepare(app))
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(
            Base64.decode(checkNotNull(InstrumentationRegistry.getArguments().getString("fixtureCert")), Base64.DEFAULT).inputStream())
        val system = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val anchors = java.util.Collections.list(system.aliases()).filter {
            system.getCertificate(it)?.encoded?.contentEquals(cert.encoded) == true
        }
        assertEquals(1, anchors.size)
        assertTrue(anchors.single().startsWith("system:"))
        Log.i("AutoVerifiedFixture", "CA_PRESENT")
        val activity = instrumentation.startActivitySync(Intent(app, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        instrumentation.waitForIdleSync()
        try {
            await("Empty home catalog") { journal.read().contains("catalog_ready sources=0") }
            val prefs = app.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
            assertTrue(prefs.getStringSet("urls", emptySet()).orEmpty().isEmpty())
            app.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE).edit()
                .putBoolean("auto_ping_enabled", false).commit()
            val store = VpnProfileStore(app)
            val a = store.save("socks5://10.0.2.2:38082#Fixture-A")
            val b = store.save("socks5://10.0.2.2:38081#Fixture-B")
            val c = store.save("socks5://10.0.2.2:38083#Fixture-C")
            val urlA = "https://fixture.vento.invalid/a"
            val urlB = "https://fixture.vento.invalid/b"
            val urlC = "https://fixture.vento.invalid/c"
            val keyA = SubscriptionKey.stable(urlA)
            val keyB = SubscriptionKey.stable(urlB)
            val keyC = SubscriptionKey.stable(urlC)
            val distinct = setOf(a.identity, b.identity, c.identity)
            assertEquals(3, distinct.size)
            synchronized(SubscriptionMutationLock.lock) {
                val e = prefs.edit().putStringSet("urls", setOf(urlA, urlB, urlC))
                for ((key, id) in listOf(keyA to a.identity, keyB to b.identity, keyC to c.identity)) {
                    e.putBoolean("subscription_key_migrated_$key", true)
                        .putStringSet("profiles_$key", setOf(id))
                        .putLong("updated_$key", System.currentTimeMillis())
                }
                check(e.putString("runtime_policy_$keyB", """{"dns":{"servers":[{"type":"tcp","tag":"fixture-dns","server":"10.0.2.2","server_port":38053,"detour":"proxy"}],"final":"fixture-dns","strategy":"ipv4_only"}}""").commit())
            }
            // Inspect the exact framework handles, not just command exit codes.
            // API29 previously lost Wi-Fi after an airplane-mode toggle; retain
            // diagnostics and permit one isolated pre-test radio repair only.
            fun wifiSnapshot(label: String) {
                Log.i("AutoVerifiedFixture", "WIFI_PREFLIGHT $label active=${cm.activeNetwork} physical=${AndroidDefaultNetworkMonitor.findPhysicalNetwork(app)} cellular=${hasPhysicalCellular()} all=${cm.allNetworks.joinToString { n -> "$n:${cm.getNetworkCapabilities(n)}" }}")
            }
            fun stableWifi(timeout: Long): Boolean {
                val deadline = SystemClock.elapsedRealtime() + timeout
                var previous: android.net.Network? = null
                var since = 0L
                while (SystemClock.elapsedRealtime() < deadline) {
                    val candidate = AndroidDefaultNetworkMonitor.findPhysicalNetwork(app)
                    val now = SystemClock.elapsedRealtime()
                    val ready = candidate != null && candidate == cm.activeNetwork &&
                        AndroidDefaultNetworkMonitor.autoUpstream(app, candidate) == AutoUpstream.WIFI &&
                        (Build.VERSION.SDK_INT != 29 || !hasPhysicalCellular())
                    if (ready) {
                        if (candidate != previous) { previous = candidate; since = now }
                        else if (now - since >= 2500) return true
                    } else { previous = null; since = 0L }
                    SystemClock.sleep(150)
                }
                return false
            }
            wifiSnapshot("before")
            var wifiReady = stableWifi(if (Build.VERSION.SDK_INT == 29) 30000 else 60000)
            if (!wifiReady && Build.VERSION.SDK_INT == 29) {
                wifiSnapshot("before_repair")
                assertFalse("No TUN before isolated Wi-Fi retry", hasTun())
                shell("svc wifi disable")
                try {
                    await("Preflight old Wi-Fi disappeared", 20000) {
                        cm.allNetworks.none { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true }
                    }
                } finally { shell("svc wifi enable") }
                wifiReady = stableWifi(60000)
            }
            wifiSnapshot("after")
            assertTrue("Controlled physical Wi-Fi default before AUTO", wifiReady)
            Log.i("AutoVerifiedFixture", "PHYSICAL_WIFI_STABLE_BEFORE_AUTO")
            if (Build.VERSION.SDK_INT == 29) Log.i("AutoVerifiedFixture", "API29_CELLULAR_ABSENT_BEFORE_AUTO")
            // Reparse both real subscription formats in the product. A stale
            // AUTO command or an attempted binding to the new unavailable row
            // must fail before a candidate, DNS scan or TUN is started.
            val unsupportedJson = """{"outbounds":[
                {"type":"socks","tag":"a","server":"10.0.2.2","server_port":38082},
                {"type":"socks","tag":"b","server":"10.0.2.2","server_port":38081},
                {"type":"selector","tag":"Blocked","outbounds":["a","b"],"interrupt_exist_connections":true},
                {"type":"urltest","tag":"Parent","outbounds":["Blocked"]}
            ]}"""
            val unsupportedYaml = """
                proxies:
                  - {name: A, type: socks5, server: 10.0.2.2, port: 38082}
                  - {name: B, type: socks5, server: 10.0.2.2, port: 38081}
                proxy-groups:
                  - {name: Blocked, type: select, proxies: [A, B], disable-udp: true}
                  - {name: Parent, type: url-test, proxies: [Blocked]}
            """.trimIndent()
            val unsupportedModeJson = unsupportedJson.replace(
                """"type":"selector","tag":"Blocked","outbounds":["a","b"],"interrupt_exist_connections":true""",
                """"type":"urltest","tag":"Blocked","outbounds":["a","b"],"mode":"balancer","balancer":{"pool":2}""")
            val unsupportedModeYaml = unsupportedYaml.replace("type: select, proxies: [A, B], disable-udp: true",
                "type: url-test, proxies: [A, B], disable-udp: true")
            val unknownSelectorJson=unsupportedJson.replace("\"interrupt_exist_connections\":true", "\"detour\":\"a\"")
            // The non-string reference actually matches the textual tag of
            // our second live fixture server. It must not reach the core.
            val malformedJson=unsupportedJson.replace("\"tag\":\"b\"", "\"tag\":\"2\"")
                .replace("\"a\",\"b\"", "\"a\",2").replace(",\"interrupt_exist_connections\":true", "")
            val duplicateGroupJson=unsupportedJson.replace(
                """"type":"selector","tag":"Blocked","outbounds":["a","b"],"interrupt_exist_connections":true""",
                """"type":"selector","tag":"Blocked","remarks":"Duplicate A","outbounds":["a","b"]},{"type":"selector","tag":"Blocked","remarks":"Duplicate B","outbounds":["b","a"]""")
            val duplicateLeafJson=unsupportedJson.replace("\"tag\":\"a\"", "\"tag\":\"b\"")
                .replace("\"a\",\"b\"", "\"b\",\"b\"").replace(",\"interrupt_exist_connections\":true", "")
            val labelJson=unsupportedJson.replace("\"interrupt_exist_connections\":true",
                "\"remarks\":\"🌍 Игры\",\"meta\":{\"serverDescription\":\"Provider choice\"},\"default\":\"b\"")
            val labeled=SubscriptionImportPipeline.parseDetailed(labelJson,null,emptyMap(),null)
            val labeledSelector=labeled.groups.first()
            assertEquals("🌍 Игры",labeledSelector.name)
            assertEquals("Provider choice",labeledSelector.description)
            assertTrue(labeledSelector.manualSelector)
            assertFalse(labeledSelector.isAutomatic())
            assertEquals(labeled.entries.single{it.second.port==38081}.second.identity,labeledSelector.defaultTag)
            assertEquals(labeled.groups,SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(labeled.groups)))
            Log.i("AutoVerifiedFixture","SELECTOR_LABEL_IMPORT_PASS manual=1 default=1 names=1 persisted=1")
            val xraySource = """{"remarks":"Blocked Xray","outbounds":[
                {"protocol":"socks","tag":"proxy-a","settings":{"servers":[{"address":"10.0.2.2","port":38082}]}},
                {"protocol":"socks","tag":"proxy-b","settings":{"servers":[{"address":"10.0.2.2","port":38081}]}}
                ],"routing":{"balancers":[{"tag":"bal","selector":["proxy"],"strategy":{"type":"leastPing"}}]}}"""
            val xrayBlockedSources = listOf(
                xraySource.replace("proxy-b","proxy-a"),
                xraySource.replace("""["proxy"]""","""["proxy",123]"""),
                xraySource.replace(""""tag":"bal","selector"""",""""tag":"bal","fallbackTag":"missing","selector""""),
                xraySource.replace(""""tag":"bal","selector"""",""""tag":"bal","fallbackTag":123,"selector"""")
            )
            val serviceBlockedSources = listOf("direct","block","dns").map { service ->
                unsupportedJson.replace(
                    """{"type":"selector","tag":"Blocked","outbounds":["a","b"],"interrupt_exist_connections":true}""",
                    """{"type":"$service","tag":"policy-service"},{"type":"selector","tag":"Blocked","outbounds":["a","b","policy-service"],"default":"policy-service"}""")
            }
            val syntheticTagSource = unsupportedJson.replace(
                """{"type":"selector","tag":"Blocked","outbounds":["a","b"],"interrupt_exist_connections":true}""",
                """{"type":"selector","remarks":"Anonymous display","outbounds":["a","b"]},{"type":"selector","tag":"Blocked","outbounds":["a","b","selector-3"]}""")
            val selfCycleSource=unsupportedJson.replace(
                """{"type":"selector","tag":"Blocked","outbounds":["a","b"],"interrupt_exist_connections":true}""",
                """{"type":"selector","tag":"Blocked","outbounds":["a","b","Blocked"],"default":"a"}""")
            val mutualCycleSource=unsupportedJson.replace(
                """{"type":"selector","tag":"Blocked","outbounds":["a","b"],"interrupt_exist_connections":true}""",
                """{"type":"selector","tag":"Blocked","outbounds":["a","Loop"]},{"type":"urltest","tag":"Loop","outbounds":["b","Blocked"]}""")
            var blockedCommands = 0
            try {
                for (raw in listOf(unsupportedJson,unsupportedYaml,unsupportedModeJson,unsupportedModeYaml,unknownSelectorJson,malformedJson,duplicateGroupJson,duplicateLeafJson) + xrayBlockedSources + serviceBlockedSources + syntheticTagSource + selfCycleSource + mutualCycleSource) {
                    val parsed = SubscriptionImportPipeline.parseDetailed(raw,null,emptyMap(),null)
                    assertEquals(2,parsed.entries.size)
                    if (raw in xrayBlockedSources) {
                        val group=parsed.groups.single()
                        assertEquals("Blocked Xray",group.name)
                        assertTrue(group.isUnavailable())
                        assertEquals(2,group.memberTags.size)
                        assertNull(group.defaultTag)
                    } else if (raw == duplicateGroupJson) {
                        assertEquals(listOf("Duplicate A","Duplicate B","Parent"),parsed.groups.map{it.name})
                        assertEquals(3,parsed.groups.map{it.tag}.toSet().size)
                        assertTrue(parsed.groups.all{it.isUnavailable()})
                    } else if (raw == mutualCycleSource) {
                        assertEquals(listOf("Blocked","Loop","Parent"),parsed.groups.map{it.name})
                        assertTrue(parsed.groups.all{it.isUnavailable() && it.memberTags.size==2 && it.defaultTag==null})
                    } else if (raw == syntheticTagSource) {
                        assertEquals(listOf("Anonymous display","Blocked","Parent"),parsed.groups.map{it.name})
                        assertFalse(parsed.groups.first().isUnavailable())
                        assertTrue(parsed.groups.drop(1).all{it.isUnavailable() && it.memberTags.size==2})
                    } else {
                        assertEquals(listOf("Blocked","Parent"),parsed.groups.map{it.name})
                        assertTrue(parsed.groups.all{it.isUnavailable() && it.memberTags.size==2})
                    }
                    if (raw == unsupportedModeJson) {
                        assertNotNull(parsed.groups.first().nativeUrlTest)
                        assertEquals("urltest", parsed.groups.first().type)
                    }
                    val ids=parsed.entries.map{it.second.identity}.toSet()
                    synchronized(SubscriptionMutationLock.lock) {
                        check(prefs.edit().putStringSet("profiles_$keyA",ids)
                            .putString("groups_$keyA",SingBoxConfigImporter.encodeGroups(parsed.groups))
                            .putString("home_last_selected_subscription",urlA).commit())
                        store.select(a)
                    }
                    val candidate=parsed.entries.first().second.identity
                    for (group in parsed.groups.filter { it.isUnavailable() }) {
                        val legacy=group.copy(type="selector",unavailableReason=null)
                        for (requested in listOf(legacy,group)) {
                            val encoded=SingBoxConfigImporter.encodeGroups(listOf(requested))
                            val fingerprint=java.security.MessageDigest.getInstance("SHA-256")
                                .digest(encoded.toByteArray(Charsets.UTF_8)).joinToString(""){"%02x".format(it.toInt() and 255)}
                            val blockedScope=AutoCandidateScope(mapOf(candidate to AutoCandidateChoice(urlA,group.name)),
                                subscriptionUrl=urlA,filterByUpstream=false,orderedFallback=true,
                                providerGroup=ProviderAutoGroupTarget(group.tag,fingerprint))
                            val result=AtomicReference<Pair<Boolean,String>?>(null)
                            val attempted=AtomicBoolean(false)
                            val cancel=AutoConnectCoordinator.start(app,scope=blockedScope,
                                onProgress={if(it.contains("подключаю"))attempted.set(true)},
                                onFinished={ok,message,winner->assertNull(winner);result.set(ok to message)})
                            try {
                                await("Unsupported selector action denied"){result.get()!=null}
                                val actual=checkNotNull(result.get())
                                assertFalse(actual.first)
                                assertTrue(actual.second,actual.second.contains("Группа AUTO изменилась"))
                                assertFalse(attempted.get())
                                assertFalse(hasTun())
                                assertFalse(VentoVpnService.serviceLive)
                                assertFalse(status.getBoolean(VentoVpnService.KEY_DESIRED,false))
                                assertEquals(a.identity,store.selected()?.identity)
                                assertEquals(urlA,prefs.getString("home_last_selected_subscription",null))
                                await("Unsupported selector lease released"){!autoRuns.busy()}
                                blockedCommands++
                            } finally {cancel.set(true);if(hasTun()||VentoVpnService.serviceLive)stop()}
                        }
                    }
                }
            } finally {
                synchronized(SubscriptionMutationLock.lock) {
                    check(prefs.edit().putStringSet("profiles_$keyA",setOf(a.identity))
                        .remove("groups_$keyA").commit())
                }
            }
            assertEquals(68,blockedCommands)
            Log.i("AutoVerifiedFixture","UNSUPPORTED_SELECTOR_POLICY_PASS formats=2 blocked=8 no_tun=1 no_candidate=1 browse_preserved=1")
            Log.i("AutoVerifiedFixture","UNSUPPORTED_URLTEST_POLICY_PASS formats=2 blocked=8 no_tun=1 no_candidate=1 browse_preserved=1")
            Log.i("AutoVerifiedFixture","MALFORMED_SELECTOR_POLICY_PASS variants=2 blocked=8 no_tun=1 no_candidate=1 browse_preserved=1")
            Log.i("AutoVerifiedFixture","AMBIGUOUS_SOURCE_TAG_PASS variants=2 blocked=10 no_tun=1 no_candidate=1 browse_preserved=1")
            Log.i("AutoVerifiedFixture","AMBIGUOUS_XRAY_SOURCE_TAG_PASS variants=4 blocked=8 no_tun=1 no_candidate=1 browse_preserved=1")
            Log.i("AutoVerifiedFixture","SERVICE_SYNTHETIC_SOURCE_TAG_PASS variants=4 blocked=16 no_tun=1 no_candidate=1 browse_preserved=1")
            Log.i("AutoVerifiedFixture","CYCLIC_SOURCE_GROUP_PASS variants=2 blocked=10 no_tun=1 no_candidate=1 browse_preserved=1")
            repeat(4) { iteration ->
                synchronized(SubscriptionMutationLock.lock) {
                    store.select(a)
                    check(prefs.edit().putString("home_last_selected_subscription", urlA).commit())
                }
                val done = AtomicReference<Pair<Boolean, String>?>(null)
                val choice = AtomicReference<AutoCandidateChoice?>(null)
                val attempted = AtomicBoolean(false)
                val retiredAfterProof = AtomicBoolean(false)
                val networkReplacedAfterProof = AtomicBoolean(false)
                if (iteration == 3) {
                    // Restore fixture membership (retired by the prior case).
                    synchronized(SubscriptionMutationLock.lock) {
                        check(prefs.edit().putStringSet("profiles_$keyB", setOf(b.identity)).commit())
                    }
                    val originalPhysical = checkNotNull(AndroidDefaultNetworkMonitor.findPhysicalNetwork(app))
                    assertEquals(AutoUpstream.WIFI, AndroidDefaultNetworkMonitor.autoUpstream(app, originalPhysical))
                    AutoVerifiedRuntimeBoundary.onVerified = {
                        // Only disposable CI emulator. Real proof happened before
                        // this replacement, and the next physical network is Wi-Fi
                        // again, but with a genuinely different Network handle.
                        check(hasTun())
                        check(status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_CONNECTED)
                        check(AndroidDefaultNetworkMonitor.findPhysicalNetwork(app) == originalPhysical)
                        shell("svc wifi disable")
                        try {
                            await("Old physical Wi-Fi disappeared", 20000) {
                                cm.getNetworkCapabilities(originalPhysical) == null &&
                                    (Build.VERSION.SDK_INT != 29 || !hasPhysicalCellular())
                            }
                        } finally { shell("svc wifi enable") }
                        await("New Wi-Fi handle", 30000) {
                            val current = AndroidDefaultNetworkMonitor.findPhysicalNetwork(app)
                            current != null && current != originalPhysical &&
                                AndroidDefaultNetworkMonitor.autoUpstream(app, current) == AutoUpstream.WIFI &&
                                (Build.VERSION.SDK_INT != 29 || !hasPhysicalCellular())
                        }
                        if (Build.VERSION.SDK_INT == 29) Log.i("AutoVerifiedFixture", "API29_CELLULAR_ABSENT_AFTER_REPLACEMENT")
                        networkReplacedAfterProof.set(true)
                        Log.i("AutoVerifiedFixture", "SAME_TRANSPORT_REPLACED_AFTER_REAL_PROOF")
                    }
                }
                if (iteration == 2) {
                    AutoVerifiedRuntimeBoundary.onVerified = {
                        synchronized(SubscriptionMutationLock.lock) {
                            check(hasTun())
                            check(status.getString(VentoVpnService.KEY_STATE, null) == VentoVpnService.STATUS_CONNECTED)
                            check(status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) == b.identity)
                            check(status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null) == keyB)
                            check(status.getBoolean(VentoVpnService.KEY_DESIRED, false))
                            check(store.selected()?.identity == a.identity)
                            check(prefs.getString("home_last_selected_subscription", null) == urlA)
                            check(prefs.edit().putStringSet("profiles_$keyB", emptySet()).commit())
                            retiredAfterProof.set(true)
                            Log.i("AutoVerifiedFixture", "RETIRED_AFTER_REAL_PROOF")
                        }
                    }
                }
                val scope = AutoCandidateScope(candidates = mapOf(b.identity to AutoCandidateChoice(urlB, "Fixture B")),
                    subscriptionUrl = urlB, filterByUpstream = false, orderedFallback = true)
                val cancelled = AutoConnectCoordinator.start(app, scope = scope,
                    onProgress = { message ->
                        if (message.contains("подключаю") && attempted.compareAndSet(false, true) && iteration == 1) {
                            synchronized(SubscriptionMutationLock.lock) {
                                store.select(c)
                                check(prefs.edit().putString("home_last_selected_subscription", urlC).commit())
                            }
                        }
                    },
                    onFinished = { success, message, winner -> choice.set(winner); done.set(success to message) })
                try {
                    await("AUTO verified result", 110000) { done.get() != null }
                    assertTrue("Actual candidate attempted", attempted.get())
                    val result = checkNotNull(done.get())
                    if (iteration == 2) {
                        assertTrue("Real post-proof retirement performed", retiredAfterProof.get())
                        assertFalse("Stale winner must be rejected", result.first)
                        assertNull(choice.get())
                        assertTrue(prefs.getStringSet("profiles_$keyB", emptySet()).orEmpty().isEmpty())
                        assertEquals(a.identity, store.selected()?.identity)
                        assertEquals(urlA, prefs.getString("home_last_selected_subscription", null))
                        await("Retired source stopped") {
                            !hasTun() && !VentoVpnService.serviceLive &&
                                !status.getBoolean(VentoVpnService.KEY_DESIRED, false)
                        }
                        await("AUTO lease released") { !autoRuns.busy() }
                        Log.i("AutoVerifiedFixture", "STALE_WINNER_REJECTED_STOPPED_BROWSE_A")
                    } else if (iteration == 3) {
                        assertTrue("Same-transport physical replacement performed", networkReplacedAfterProof.get())
                        assertFalse("Stale physical winner must be rejected", result.first)
                        assertNull(choice.get())
                        assertEquals(a.identity, store.selected()?.identity)
                        assertEquals(urlA, prefs.getString("home_last_selected_subscription", null))
                        await("Replaced network winner stopped") {
                            !hasTun() && !VentoVpnService.serviceLive && !status.getBoolean(VentoVpnService.KEY_DESIRED, false)
                        }
                        await("AUTO lease released") { !autoRuns.busy() }
                        assertTrue(journal.read().contains("AUTO_NETWORK_CHANGED_BEFORE_PUBLICATION"))
                        Log.i("AutoVerifiedFixture", "STALE_NETWORK_WINNER_REJECTED_STOPPED_BROWSE_A")
                    } else {
                    assertTrue("Actual strict proof expected: ${result.second}", result.first)
                    assertEquals(urlB, choice.get()?.sourceUrl)
                    assertTrue(hasTun())
                    assertEquals(VentoVpnService.STATUS_CONNECTED, status.getString(VentoVpnService.KEY_STATE, null))
                    assertEquals(b.identity, status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null))
                    assertEquals(keyB, status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null))
                    assertTrue(status.getBoolean(VentoVpnService.KEY_DESIRED, false))
                    assertEquals(if (iteration == 0) b.identity else c.identity, store.selected()?.identity)
                    assertEquals(if (iteration == 0) urlB else urlC, prefs.getString("home_last_selected_subscription", null))
                    Log.i("AutoVerifiedFixture", "VERIFIED_WINNER iteration=$iteration browse=${if (iteration == 0) "B" else "C"}")
                    // The coordinator releases its lease after delivering the callback.
                    await("AUTO lease released") { !autoRuns.busy() }
                    }
                } finally {
                    AutoVerifiedRuntimeBoundary.onVerified = null
                    cancelled.set(true)
                    stop()
                }
            }
            // The previous scenario deliberately removed/recreated Wi-Fi.
            // Isolate the next rollback from that external network change:
            // require an unchanged real physical Wi-Fi handle and Android's
            // physical default after VPN teardown for an entire observation window.
            var stableWifi: android.net.Network? = null
            var stableSince = 0L
            await("Stable physical Wi-Fi after deliberate replacement", 60000) {
                val current = AndroidDefaultNetworkMonitor.findPhysicalNetwork(app)
                val eligible = fullyStopped() && current != null && cm.activeNetwork == current &&
                    AndroidDefaultNetworkMonitor.autoUpstream(app, current) == AutoUpstream.WIFI &&
                    (Build.VERSION.SDK_INT != 29 || !hasPhysicalCellular())
                val now = SystemClock.elapsedRealtime()
                if (!eligible || stableWifi != current) {
                    stableWifi = if (eligible) current else null
                    stableSince = now
                }
                eligible && now - stableSince >= 2500L
            }
            Log.i("AutoVerifiedFixture", "PHYSICAL_WIFI_STABLE_AFTER_REPLACEMENT")
            // True verified-to-verified rollback through an exact logical provider
            // group, not a TUN_READY-only restoration. This emulator deliberately
            // opts out of Android-lockdown-required switching; no real user
            // device settings are touched and no lockdown claim is made.
            val group = SingBoxConfigImporter.Group("fixture-verified-group", "AUTO Fixture", "fallback:ordered",
                listOf(b.identity, a.identity), b.identity)
            val declaration = SingBoxConfigImporter.encodeGroups(listOf(group))
            val target = ProviderAutoGroupTarget(group.tag, java.security.MessageDigest.getInstance("SHA-256")
                .digest(declaration.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it.toInt() and 255) })
            synchronized(SubscriptionMutationLock.lock) {
                check(prefs.edit().putStringSet("profiles_$keyB", setOf(a.identity, b.identity))
                    .putString("groups_$keyB", declaration)
                    .putString("runtime_policy_$keyA", """{"dns":{"servers":[{"type":"tcp","tag":"fixture-dns","server":"10.0.2.2","server_port":38053,"detour":"proxy"}],"final":"fixture-dns","strategy":"ipv4_only"}}""").commit())
                store.select(a)
                check(prefs.edit().putString("home_last_selected_subscription", urlA).commit())
            }
            val verifiedGroupScope = AutoCandidateScope(mapOf(b.identity to AutoCandidateChoice(urlB, "Fixture B logical group")),
                subscriptionUrl = urlB, filterByUpstream = false, orderedFallback = true, providerGroup = target)
            val established = AtomicReference<Pair<Boolean, String>?>(null)
            val start = AutoConnectCoordinator.start(app, scope = verifiedGroupScope, onProgress = {},
                onFinished = { success, message, _ -> established.set(success to message) })
            try {
                await("Strict original provider group verified", 110000) { established.get() != null }
                assertTrue(checkNotNull(established.get()).second, checkNotNull(established.get()).first)
                await("Original AUTO lease released") { !autoRuns.busy() }
                assertEquals(VentoVpnService.STATUS_CONNECTED, status.getString(VentoVpnService.KEY_STATE, null))
                assertEquals(b.identity, status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null))
                assertEquals(keyB, status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null))
                assertEquals(target.tag, status.getString(VentoVpnService.KEY_DESIRED_GROUP_TAG, null))
                assertEquals(target.fingerprint, status.getString(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT, null))
                assertTrue(hasTun())
                Log.i("AutoVerifiedFixture", "VERIFIED_GROUP_ORIGINAL")
            } finally { start.set(true) }
            synchronized(SubscriptionMutationLock.lock) {
                store.select(c)
                check(prefs.edit().putString("home_last_selected_subscription", urlC).commit())
            }
            val protection = app.getSharedPreferences("vento_connection_settings", Context.MODE_PRIVATE)
            val existing = protection.contains("protect_active_transitions")
            val old = protection.getBoolean("protect_active_transitions", true)
            check(protection.edit().putBoolean("protect_active_transitions", false).commit())
            try {
                val returned = AtomicReference<Pair<Boolean, String>?>(null)
                val attempted = AtomicBoolean(false)
                val scope = AutoCandidateScope(mapOf(a.identity to AutoCandidateChoice(urlA, "Rejected A")),
                    subscriptionUrl = urlA, filterByUpstream = false, orderedFallback = true)
                val cancel = AutoConnectCoordinator.start(app, scope = scope, switchFromActive = true,
                    onProgress = { if (it.contains("подключаю")) attempted.set(true) },
                    onFinished = { success, message, winner -> assertNull(winner); returned.set(success to message) })
                try {
                    await("Failed candidate and verified exact rollback", 110000) { returned.get() != null }
                    val result = checkNotNull(returned.get())
                    assertTrue("Actual failed candidate was attempted", attempted.get())
                    assertFalse(result.first)
                    assertTrue("Rollback must be genuinely verified: ${result.second}", result.second.contains("Прежнее соединение восстановлено"))
                    assertTrue(hasTun())
                    assertEquals(VentoVpnService.STATUS_CONNECTED, status.getString(VentoVpnService.KEY_STATE, null))
                    assertEquals(b.identity, status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null))
                    assertEquals(keyB, status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, null))
                    assertEquals(b.identity, status.getString(VentoVpnService.KEY_DESIRED_PROFILE_ID, null))
                    assertEquals(keyB, status.getString(VentoVpnService.KEY_DESIRED_SOURCE_KEY, null))
                    assertEquals(target.tag, status.getString(VentoVpnService.KEY_DESIRED_GROUP_TAG, null))
                    assertEquals(target.fingerprint, status.getString(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT, null))
                    assertEquals(c.identity, store.selected()?.identity)
                    assertEquals(urlC, prefs.getString("home_last_selected_subscription", null))
                    await("Rollback AUTO lease released") { !autoRuns.busy() }
                    Log.i("AutoVerifiedFixture", "VERIFIED_GROUP_ROLLBACK_RETAINED_BROWSE_C")
                } finally { cancel.set(true); stop() }
            } finally {
                val edit = protection.edit()
                if (existing) edit.putBoolean("protect_active_transitions", old) else edit.remove("protect_active_transitions")
                check(edit.commit())
            }
            // Resolve the actual HTTPS-published nested group through the same
            // source refresh, source-local presentation and ordered scope as Home.
            val nestedNonce=java.util.UUID.randomUUID().toString()
            val nestedUrl="https://1.1.1.1:38094/nested-auto/$nestedNonce/root"
            val nestedKey=SubscriptionKey.stable(nestedUrl)
            val nestedScope=NestedAutoRuntimeBridge.importScope(app,nestedUrl)
            assertEquals(listOf(a.identity,b.identity),nestedScope.identities.toList())
            assertFalse(hasTun())
            val nestedDone=AtomicReference<Pair<Boolean,String>?>(null)
            val nestedWinner=AtomicReference<AutoCandidateChoice?>(null)
            val nestedAttempts=java.util.concurrent.atomic.AtomicInteger()
            val nestedStart=AutoConnectCoordinator.start(app,scope=nestedScope,
                onProgress={if(it.contains("подключаю"))nestedAttempts.incrementAndGet()},
                onFinished={success,message,winner->nestedWinner.set(winner);nestedDone.set(success to message)})
            try {
                await("Fetched nested fallback must verify second leaf",110000){nestedDone.get()!=null}
                val finished=checkNotNull(nestedDone.get())
                assertTrue(finished.second,finished.first)
                assertEquals(2,nestedAttempts.get())
                assertEquals(nestedUrl,nestedWinner.get()?.sourceUrl)
                assertEquals(b.identity,status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID,null))
                assertEquals(nestedKey,status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY,null))
                assertEquals(nestedScope.providerGroup?.tag,status.getString(VentoVpnService.KEY_DESIRED_GROUP_TAG,null))
                assertEquals(nestedScope.providerGroup?.fingerprint,status.getString(VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT,null))
                assertEquals(VentoVpnService.STATUS_CONNECTED,status.getString(VentoVpnService.KEY_STATE,null))
                assertTrue(hasTun())
                await("Nested AUTO released"){!autoRuns.busy()}
                Log.i("AutoVerifiedFixture","NESTED_AUTO_ACTUAL_PASS nonce=$nestedNonce imported=2 ordered=1 rejected_first=1 verified_second=1 exact_source=1 fixture_dns=1 include_all_sorted=1")
            } finally {nestedStart.set(true);stop()}

            // Actual Home row: explicit provider default must select the exact
            // published leaf without launching the AUTO scan or probing the bad sibling.
            val manualNonce=java.util.UUID.randomUUID().toString()
            val manualUrl="https://1.1.1.1:38094/manual-default/$manualNonce/root"
            val manualKey=SubscriptionKey.stable(manualUrl)
            val manualIdentity=NestedAutoRuntimeBridge.importDefault(app,manualUrl)
            assertEquals(b.identity,manualIdentity)
            store.select(a)
            assertFalse(hasTun())
            // Disposable fixture: pre-grant notification permission so a real
            // row click does not open a system dialog on API 33+.
            if (Build.VERSION.SDK_INT >= 33) shell("pm grant ${app.packageName} android.permission.POST_NOTIFICATIONS")
            instrumentation.runOnMainSync { activity.finish() }
            instrumentation.waitForIdleSync()
            val manualActivity=instrumentation.startActivitySync(Intent(app,MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            try {
                instrumentation.waitForIdleSync()
                val label="Manual Nested Default"
                val ui=instrumentation.uiAutomation
                var clicked=false
                fun exactTitle(text: CharSequence?): Boolean {
                    val raw=text?.toString()?.trim().orEmpty()
                    return raw==label || raw.startsWith("$label\n") || raw.startsWith("$label, ")
                }
                fun dumpVisibleTree(node: android.view.accessibility.AccessibilityNodeInfo?, depth: Int=0) {
                    if (node==null || depth>15 || node.packageName?.toString()!=app.packageName) return
                    if (node.isVisibleToUser) {
                        val rect=android.graphics.Rect().also(node::getBoundsInScreen)
                        Log.i("DefaultRowUI", "depth=$depth text=${node.text} desc=${node.contentDescription} click=${node.isClickable} enabled=${node.isEnabled} bounds=$rect")
                    }
                    for (i in 0 until node.childCount) dumpVisibleTree(node.getChild(i),depth+1)
                }
                repeat(18) { attempt ->
                    if (!clicked) {
                        instrumentation.waitForIdleSync()
                        val root=ui.rootInActiveWindow
                        // API 33's actual tree shows the exact visible title,
                        // but findAccessibilityNodeInfosByText returned no
                        // usable match for this Compose virtual hierarchy.
                        val matches=mutableListOf<Pair<android.view.accessibility.AccessibilityNodeInfo,android.view.accessibility.AccessibilityNodeInfo>>()
                        fun findExact(node: android.view.accessibility.AccessibilityNodeInfo?, ancestor: android.view.accessibility.AccessibilityNodeInfo?=null, depth: Int=0) {
                            if (node==null || depth>25) return
                            val own=node.packageName?.toString()==app.packageName && node.isVisibleToUser
                            val clickable=if (own && node.isClickable && node.isEnabled) node else ancestor
                            if (own && clickable!=null && (exactTitle(node.text) || exactTitle(node.contentDescription))) matches.add(node to clickable)
                            for (i in 0 until node.childCount) findExact(node.getChild(i),clickable,depth+1)
                        }
                        findExact(root)
                        Log.i("DefaultRowUI", "attempt=$attempt exactTitleMatches=${matches.size}")
                        if (attempt==0 || attempt==5 || attempt==17) dumpVisibleTree(root)
                        val targets=matches.distinctBy { android.graphics.Rect().also(it.second::getBoundsInScreen).toShortString() }
                        if (targets.size==1) {
                            val (titleNode,target)=targets.single()
                            val rect=android.graphics.Rect().also(titleNode::getBoundsInScreen)
                            assertTrue("Real row bounds",!rect.isEmpty)
                            val rowBounds=android.graphics.Rect().also(target::getBoundsInScreen)
                            assertTrue("Title inside clickable row",rowBounds.contains(rect.centerX(),rect.centerY()))
                            shell("input tap ${rect.centerX()} ${rect.centerY()}")
                            clicked=true
                        }
                        if (!clicked) {
                            val dm=app.resources.displayMetrics
                            shell("input swipe ${dm.widthPixels/2} ${dm.heightPixels*4/5} ${dm.widthPixels/2} ${dm.heightPixels/2} 350")
                            SystemClock.sleep(350)
                        }
                    }
                }
                assertTrue("Exact enabled manual group row was clicked",clicked)
                await("Manual exact default verified through product TUN",110000) {
                    status.getString(VentoVpnService.KEY_STATE,null)==VentoVpnService.STATUS_CONNECTED &&
                        status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID,null)==manualIdentity &&
                        status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY,null)==manualKey
                }
                assertTrue(hasTun())
                assertEquals(manualIdentity,store.selected()?.identity)
                assertEquals(manualUrl,prefs.getString("home_last_selected_subscription",null))
                assertEquals(label,prefs.getString("selected_row_title",null))
                assertFalse(autoRuns.busy())
                Log.i("AutoVerifiedFixture","DEFAULT_SELECTED_ACTUAL_PASS nonce=$manualNonce clicked=1 selected=1 exact_source=1 real_tun=1 no_auto=1")
                val defaultBinding=checkNotNull(status.getString(VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR,null))
                assertEquals(defaultBinding,status.getString(VentoVpnService.KEY_DESIRED_MANUAL_SELECTOR,null))
                // Same source, explicit member override: use the actual small
                // selector button, not a stored-profile shortcut.
                val alternative=store.profiles().single{it.port==38084}
                fun clickVisible(label: String, description: Boolean=false) {
                    var tapped=false
                    repeat(24) {
                        if (!tapped) {
                            instrumentation.waitForIdleSync()
                            val matches=mutableListOf<android.graphics.Rect>()
                            fun walk(node: android.view.accessibility.AccessibilityNodeInfo?,depth:Int=0) {
                                if (node==null || depth>25) return
                                val value=(if(description) node.contentDescription else node.text)?.toString()?.trim().orEmpty()
                                if (node.packageName?.toString()==app.packageName && node.isVisibleToUser && node.isEnabled &&
                                    (value==label || value.startsWith("$label\n") || value.startsWith("$label, "))) {
                                    android.graphics.Rect().also(node::getBoundsInScreen).takeUnless{it.isEmpty}?.let(matches::add)
                                }
                                for(i in 0 until node.childCount)walk(node.getChild(i),depth+1)
                            }
                            walk(ui.rootInActiveWindow)
                            val exact=matches.distinctBy{it.toShortString()}
                            if (exact.size==1) {
                                val rect=exact.single()
                                shell("input tap ${rect.centerX()} ${rect.centerY()}")
                                tapped=true
                            } else SystemClock.sleep(350)
                        }
                    }
                    assertTrue("Actual selector UI target: $label",tapped)
                }
                stop()
                clickVisible("Выбрать сервер группы",true)
                clickVisible("Nested Alternative")
                clickVisible("Выбрать и подключить")
                await("Explicit alternative verified through actual TUN",110000) {
                    status.getString(VentoVpnService.KEY_STATE,null)==VentoVpnService.STATUS_CONNECTED &&
                        status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID,null)==alternative.identity &&
                        status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY,null)==manualKey
                }
                val alternativeBinding=checkNotNull(status.getString(VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR,null))
                assertNotEquals(defaultBinding,alternativeBinding)
                assertEquals(alternativeBinding,status.getString(VentoVpnService.KEY_DESIRED_MANUAL_SELECTOR,null))
                val connectedAt=status.getLong(VentoVpnService.KEY_CONNECTED_AT,0)
                assertTrue(connectedAt>0 && hasTun())
                assertEquals(alternative.identity,store.selected()?.identity)
                // Only the origin's next publication shrinks. No simulated product
                // status or store write is used to retire the explicit member.
                assertEquals(manualIdentity,NestedAutoRuntimeBridge.shrinkDefault(app,manualUrl))
                assertNull(store.selected())
                assertEquals(alternative.identity,status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID,null))
                assertEquals(alternativeBinding,status.getString(VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR,null))
                assertEquals(connectedAt,status.getLong(VentoVpnService.KEY_CONNECTED_AT,0))
                assertEquals(VentoVpnService.STATUS_CONNECTED,status.getString(VentoVpnService.KEY_STATE,null))
                assertTrue(hasTun())
                stop()
                // Reload actual product UI after refresh. A sole remaining
                // default must still require user choice, not silently connect.
                instrumentation.runOnMainSync { manualActivity.finish() }
                instrumentation.waitForIdleSync()
                val shrunkActivity=instrumentation.startActivitySync(Intent(app,MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                try {
                    clickVisible(label)
                    assertFalse(hasTun())
                    assertNull(store.selected())
                    clickVisible("Nested Working")
                    clickVisible("Выбрать и подключить")
                    await("Explicit sole replacement verified",110000) {
                        status.getString(VentoVpnService.KEY_STATE,null)==VentoVpnService.STATUS_CONNECTED &&
                            status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID,null)==manualIdentity &&
                            status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY,null)==manualKey
                    }
                    val replacementBinding=checkNotNull(status.getString(VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR,null))
                    assertNotEquals(defaultBinding,replacementBinding)
                    assertNotEquals(alternativeBinding,replacementBinding)
                    assertEquals(manualIdentity,store.selected()?.identity)
                    assertFalse(autoRuns.busy())
                    assertTrue(hasTun())
                    Log.i("AutoVerifiedFixture","MANUAL_SELECTOR_SHRINK_PASS nonce=$manualNonce override=1 exact_tun=3 active_preserved=1 pending=1 explicit_single=1 no_auto=1")
                    assertFalse("Earlier default generation must stay retired after reselecting B",
                        store.validatesManualBinding(defaultBinding,manualIdentity,manualKey,requireSelected=false))
                    assertFalse("Removed alternative must stay retired",
                        store.validatesManualBinding(alternativeBinding,alternative.identity,manualKey,requireSelected=false))
                    assertTrue("New exact selection generation must be authorized",
                        store.validatesManualBinding(replacementBinding,manualIdentity,manualKey,requireSelected=true))
                    Log.i("AutoVerifiedFixture","MANUAL_SELECTOR_NONCE_RETIRE_PASS previous_default=0 previous_alternative=0 replacement=1")
                    // A failed AUTO from an active explicit selector must restore the
                    // same accepted group/source/member, not the currently browsed row.
                    // Initial Home fixture showed only the manual source; restore
                    // the earlier isolated A/C fixture subscriptions for this case.
                    val rejected=store.save("socks5://10.0.2.2:38082#Fixture-A")
                    val browsed=store.save("socks5://10.0.2.2:38083#Fixture-C")
                    assertEquals(a.identity,rejected.identity)
                    assertEquals(c.identity,browsed.identity)
                    synchronized(SubscriptionMutationLock.lock) {
                        check(prefs.edit().putStringSet("urls",setOf(manualUrl,urlA,urlC))
                            .putStringSet("profiles_$keyA",setOf(rejected.identity))
                            .putStringSet("profiles_$keyC",setOf(browsed.identity))
                            .putString("runtime_policy_$keyA","""{"dns":{"servers":[{"type":"tcp","tag":"fixture-dns","server":"10.0.2.2","server_port":38053,"detour":"proxy"}],"final":"fixture-dns","strategy":"ipv4_only"}}""")
                            .putString("home_last_selected_subscription",urlC).commit())
                        store.select(browsed)
                    }
                    assertTrue(store.validatesManualBinding(replacementBinding,manualIdentity,manualKey,requireSelected=false))
                    assertNull(store.currentManualBinding())
                    val previousProtection=protection.getBoolean("protect_active_transitions",true)
                    val hadProtection=protection.contains("protect_active_transitions")
                    check(protection.edit().putBoolean("protect_active_transitions",false).commit())
                    try {
                        val failed=AtomicReference<Pair<Boolean,String>?>(null)
                        val attempts=java.util.concurrent.atomic.AtomicInteger()
                        val rejectedScope=AutoCandidateScope(mapOf(rejected.identity to AutoCandidateChoice(urlA,"Rejected A")),
                            subscriptionUrl=urlA,filterByUpstream=false,orderedFallback=true)
                        val rollback=AutoConnectCoordinator.start(app,scope=rejectedScope,switchFromActive=true,
                            onProgress={if(it.contains("подключаю"))attempts.incrementAndGet()},
                            onFinished={success,message,winner->assertNull(winner);failed.set(success to message)})
                        try {
                            await("Exact selector rollback after failed AUTO",110000){failed.get()!=null}
                            val result=checkNotNull(failed.get())
                            assertFalse(result.first)
                            assertTrue(result.second,result.second.contains("Прежнее соединение восстановлено"))
                            assertEquals(1,attempts.get())
                            await("Selector rollback lease released"){!autoRuns.busy()}
                            assertTrue(hasTun())
                            assertEquals(VentoVpnService.STATUS_CONNECTED,status.getString(VentoVpnService.KEY_STATE,null))
                            assertEquals(manualIdentity,status.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID,null))
                            assertEquals(manualKey,status.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY,null))
                            assertEquals(manualIdentity,status.getString(VentoVpnService.KEY_DESIRED_PROFILE_ID,null))
                            assertEquals(manualKey,status.getString(VentoVpnService.KEY_DESIRED_SOURCE_KEY,null))
                            assertEquals(replacementBinding,status.getString(VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR,null))
                            assertEquals(replacementBinding,status.getString(VentoVpnService.KEY_DESIRED_MANUAL_SELECTOR,null))
                            assertEquals(browsed.identity,store.selected()?.identity)
                            assertEquals(urlC,prefs.getString("home_last_selected_subscription",null))
                            assertNull(store.currentManualBinding())
                            Log.i("AutoVerifiedFixture","MANUAL_SELECTOR_ROLLBACK_PASS exact_tun=1 rejected=1 binding=1 browse_preserved=1")
                        } finally {rollback.set(true)}
                    } finally {
                        val e=protection.edit()
                        if(hadProtection)e.putBoolean("protect_active_transitions",previousProtection)
                        else e.remove("protect_active_transitions")
                        check(e.commit())
                    }
                } finally {
                    stop()
                    instrumentation.runOnMainSync { shrunkActivity.finish() }
                }
            } finally {
                stop()
                instrumentation.runOnMainSync { manualActivity.finish() }
            }
        } finally {
            if (hasTun() || VentoVpnService.serviceLive) stop()
            instrumentation.runOnMainSync { activity.finish() }
            journal.read().lineSequence().filter { it.isNotBlank() }.forEach { Log.i("AutoVerifiedJournal", it) }
        }
    }
}
