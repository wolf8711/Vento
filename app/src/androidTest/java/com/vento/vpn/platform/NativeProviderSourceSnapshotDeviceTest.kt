package com.vento.vpn.platform

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.VpnSubscriptionParser
import com.vento.vpn.core.protocol.TunnelOptions
import com.vento.vpn.core.routing.AppRoutingSettings
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Fresh CI-only data. No production APK, network request, tunnel or real subscription. */
@RunWith(AndroidJUnit4::class)
class NativeProviderSourceSnapshotDeviceTest {
    @Test fun exactStoredPublicationReadOnlyAndRefreshInvalidation() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val args = InstrumentationRegistry.getArguments()
        assertEquals("isolated-disposable",args.getString("fixture"))
        assertTrue(Build.FINGERPRINT.contains("generic") || Build.HARDWARE.contains("ranchu") ||
            Build.HARDWARE.contains("goldfish"))
        val prefs = app.getSharedPreferences("vento_subscriptions",Context.MODE_PRIVATE)
        val profilePrefs = app.getSharedPreferences("vento_profiles",Context.MODE_PRIVATE)
        assertTrue(prefs.getStringSet("urls",emptySet()).orEmpty().isEmpty())
        assertTrue(profilePrefs.getString("profiles","").isNullOrEmpty())
        val cm=app.getSystemService(ConnectivityManager::class.java)
        fun noVpn() = cm.allNetworks.none { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true }
        assertTrue(noVpn())

        val url="https://first.example/test"
        val other="https://second.example/test"
        val key=SubscriptionKey.stable(url)
        val otherKey=SubscriptionKey.stable(other)
        val json="""
            {"outbounds":[
              {"type":"urltest","tag":"auto","outbounds":["b","a"],"mode":"failover"},
              {"type":"socks","tag":"a","server":"192.0.2.1","server_port":1080},
              {"type":"socks","tag":"b","server":"192.0.2.2","server_port":1080}
            ]}
        """.trimIndent()
        val parsed=VpnSubscriptionParser.parseDetailed(json)
        val displayed=parsed.groups.single()
        val store=VpnProfileStore(app)
        synchronized(SubscriptionMutationLock.lock) {
            assertEquals(2,store.saveAllAndGetProfiles(parsed.entries).size)
            val ids=parsed.entries.map{it.second.identity}.toSet()
            val editor=prefs.edit().putStringSet("urls",setOf(url,other))
                .putString("home_last_selected_subscription",other)
            for(k in listOf(key,otherKey)) {
                editor.putBoolean("subscription_key_migrated_$k",true)
                    .putInt("presentation_schema_$k",SUBSCRIPTION_PRESENTATION_SCHEMA)
                    .putStringSet("profiles_$k",ids)
                    .putString("groups_$k",SingBoxConfigImporter.encodeGroups(parsed.groups))
                    .putString("runtime_policy_$k","")
                    .putLong("updated_$k",100L)
                    .putLong("refresh_generation_$k",1L)
            }
            assertTrue(editor.commit())
            store.select(parsed.entries.last().second)
        }
        val capture=NativeProviderSourceSnapshotStore(app)
        fun stage(source:String,group:SingBoxConfigImporter.Group=displayed) =
            capture.capture(source,group,AppRoutingSettings(),TunnelOptions())
        val before=prefs.all
        val beforeProfiles=profilePrefs.all
        val initial=stage(url)!!
        assertEquals(displayed.memberTags,initial.plan.membersByTag.values.toList())
        assertTrue(initial.matches(stage(url)))
        assertFalse(initial.matches(stage(other)))
        assertEquals(before,prefs.all)
        assertEquals(beforeProfiles,profilePrefs.all)
        assertTrue(noVpn())
        Log.i("NativeSourceStage","PERSISTED_SOURCE_STAGE verified=exact_read_only api=${Build.VERSION.SDK_INT}")

        val changed=VpnSubscriptionParser.parseDetailed(json.replace("\"failover\"","\"fastest\""))
        synchronized(SubscriptionMutationLock.lock) {
            assertTrue(prefs.edit().putString("groups_$key",SingBoxConfigImporter.encodeGroups(changed.groups))
                .putLong("updated_$key",101L).putLong("refresh_generation_$key",2L).commit())
        }
        assertNull(stage(url))
        val fresh=stage(url,changed.groups.single())!!
        assertFalse(initial.matches(fresh))
        assertTrue(fresh.matches(stage(url,changed.groups.single())))
        assertNotNull(stage(other))
        Log.i("NativeSourceStage","PERSISTED_SOURCE_STAGE verified=refresh_invalidation api=${Build.VERSION.SDK_INT}")

        synchronized(SubscriptionMutationLock.lock) {
            assertTrue(prefs.edit().putStringSet("urls",setOf(other)).commit())
        }
        val after=prefs.all
        assertNull(stage(url,changed.groups.single()))
        assertNotNull(stage(other))
        assertEquals(after,prefs.all)
        assertEquals(beforeProfiles,profilePrefs.all)
        assertTrue(noVpn())
        Log.i("NativeSourceStage","PERSISTED_SOURCE_STAGE verified=deleted_without_fallback api=${Build.VERSION.SDK_INT}")
    }
}
