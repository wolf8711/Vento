package com.vento.vpn.platform

import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA
import com.vento.vpn.core.profile.VpnSubscriptionParser
import com.vento.vpn.core.protocol.TunnelOptions
import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.routing.AppRoutingSettings
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NativeProviderSourceSnapshotTest {
    private val url = "https://one.example/sub"
    private val other = "https://two.example/sub"
    private val input = """
        {"outbounds":[
          {"type":"urltest","tag":"auto","outbounds":["b","a"],"mode":"failover"},
          {"type":"socks","tag":"a","server":"192.0.2.1","server_port":1080},
          {"type":"socks","tag":"b","server":"192.0.2.2","server_port":1080}
        ]}
    """.trimIndent()
    private val result = VpnSubscriptionParser.parseDetailed(input)
    private val profiles = result.entries.map { it.second }
    private val group = result.groups.single()
    private val key = SubscriptionKey.stable(url)

    private fun values(source: String = url): Map<String, Any> {
        val k = SubscriptionKey.stable(source)
        return mapOf(
            "urls" to setOf(source),
            "subscription_key_migrated_$k" to true,
            "presentation_schema_$k" to SUBSCRIPTION_PRESENTATION_SCHEMA,
            "runtime_policy_$k" to "",
            "updated_$k" to 123L,
            "refresh_generation_$k" to 2L,
            "profiles_$k" to profiles.map { it.identity }.toSet(),
            "groups_$k" to SingBoxConfigImporter.encodeGroups(result.groups)
        )
    }

    private fun stage(values: Map<String, *> = values(), source: String = url) =
        NativeProviderSourceSnapshot.create(source,group,values,profiles)

    @Test fun exactSourceAndRowStageWithoutReferringToGlobalSelectedMember() {
        val model = values() + mapOf("home_last_selected_subscription" to other)
        val staged = stage(model)!!
        assertEquals(group.memberTags,staged.plan.membersByTag.values.toList())
        assertTrue(staged.matches(stage(model)))
        assertFalse(staged.toString().contains(url))
        assertFalse(staged.toString().contains("192.0.2"))
        assertTrue(staged.matches(NativeProviderSourceSnapshot.create(url,group,model,profiles.reversed())))
    }

    @Test fun neverBorrowOtherSourceEvenWhenItsMembersAreIdentical() {
        assertNull(stage(values(other)))
        val both = values() + values(other) + mapOf("urls" to setOf(url,other))
        val first = stage(both)!!
        val second = stage(both,other)!!
        assertFalse(first.matches(second))
        val missing = both - "groups_$key"
        assertNull(stage(missing))
        assertNotNull(stage(missing,other))
        assertNull(stage(both + mapOf("runtime_policy_$key" to "{\"route\":{}}")))
    }

    @Test fun removedOrUnmigratedSourceAndUnexpectedStorageReject() {
        assertNull(stage(values() + mapOf("urls" to setOf(other))))
        assertNull(stage(values() - "subscription_key_migrated_$key"))
        assertNull(stage(values() - "runtime_policy_$key"))
        assertNull(stage(values() + mapOf("updated_$key" to 0L)))
        assertNull(stage(values() + mapOf("refresh_generation_$key" to "2")))
        assertNull(stage(values() + mapOf("presentation_schema_$key" to -1)))
    }

    @Test fun rejectProviderRefreshBeforeStaleRowCanActivate() {
        val initial = stage()!!
        assertFalse(initial.matches(stage(values() + mapOf("updated_$key" to 124L))))
        assertFalse(initial.matches(stage(values() + mapOf("refresh_generation_$key" to 3L))))
        val replacement = VpnSubscriptionParser.parseDetailed(input.replace("\"failover\"","\"fastest\""))
        assertNull(stage(values() + mapOf("groups_$key" to SingBoxConfigImporter.encodeGroups(replacement.groups))))
        val newStage = NativeProviderSourceSnapshot.create(url,replacement.groups.single(),
            values() + mapOf("groups_$key" to SingBoxConfigImporter.encodeGroups(replacement.groups)),profiles)!!
        assertFalse(initial.matches(newStage))
    }

    @Test fun rejectMissingLeafDuplicatesAndLegacyMembership() {
        assertNull(stage(values() + mapOf("profiles_$key" to setOf(profiles.first().identity))))
        assertNull(stage(values() + mapOf("profiles_$key" to setOf("legacy-id",profiles.first().identity))))
        assertNull(NativeProviderSourceSnapshot.create(url,group,values(),profiles + profiles.first()))
        assertNull(NativeProviderSourceSnapshot.create(url,group,values(),profiles.drop(1)))
        val encoded = JSONArray(SingBoxConfigImporter.encodeGroups(listOf(group)))
        encoded.put(JSONObject().put("tag",group.tag))
        assertNull(stage(values() + mapOf("groups_$key" to encoded.toString())))
    }

    @Test fun revalidateConfigurationAndRejectUntestedSplitRoute() {
        val first=stage()!!
        val mtu = NativeProviderSourceSnapshot.create(url,group,values(),profiles,options=TunnelOptions(mtu=1400))!!
        assertFalse(first.matches(mtu))
        assertNull(NativeProviderSourceSnapshot.create(url,group,values(),profiles,
            routing=AppRoutingSettings(mode=AppRoutingMode.EXCLUDE,packages=setOf("test.app"))))
        assertNull(NativeProviderSourceSnapshot.create(url,group,values(),profiles,
            routing=AppRoutingSettings(directCidrs=listOf("192.0.2.0/24"))))
    }
}
