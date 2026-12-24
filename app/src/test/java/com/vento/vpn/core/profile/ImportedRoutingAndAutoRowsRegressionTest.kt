package com.vento.vpn.core.profile

import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import com.vento.vpn.core.protocol.SingBoxConfigValidator
import com.vento.vpn.core.protocol.vless.VlessSingBoxConfig
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ImportedRoutingAndAutoRowsRegressionTest {
    private val id = "123e4567-e89b-12d3-a456-426614174000"

    @Test fun xrayPortExpressionsAreValidSingBoxMatchers() {
        val converted = XrayRuntimePolicy.parse(JSONObject("""
            {"routing":{"rules":[
              {"type":"field","port":"53,443,1000-2000","sourcePort":"1024-65535,123","network":"tcp,udp","outboundTag":"proxy"},
              {"type":"field","port":853,"outboundTag":"direct"},
              {"type":"field","port":"70000","outboundTag":"direct"},
              {"type":"field","port":"invalid","outboundTag":"block"}
            ]}}
        """.trimIndent()))
        assertEquals(2, converted.routeRules.length())
        val rule = converted.routeRules.getJSONObject(0)
        assertEquals(listOf(53, 443), (0 until rule.getJSONArray("port").length()).map { rule.getJSONArray("port").get(it) })
        assertEquals("1000:2000", rule.getJSONArray("port_range").getString(0))
        assertEquals(123, rule.getJSONArray("source_port").get(0))
        assertEquals("1024:65535", rule.getJSONArray("source_port_range").getString(0))
        assertEquals(listOf("tcp", "udp"), (0 until rule.getJSONArray("network").length()).map { rule.getJSONArray("network").getString(it) })
        assertEquals(853, converted.routeRules.getJSONObject(1).getJSONArray("port").get(0))
        assertTrue(converted.skipped.contains("routing.invalid-port-or-network"))
    }

    @Test fun legacyCachedPolicyWorksForBothVlessAndHysteria2WithoutReimport() {
        // Old releases persisted the exact malformed type observed in diagnostics.
        val policy = """{"route_rules":[
            {"port":"80,443,1000-2000","source_port":"1024-65535","network":"tcp,udp","action":"route","outbound":"proxy"}
        ]}"""
        val vless = VlessUriParser.parse("vless://$id@node.example:443?security=tls#LTE")
        val configs = listOf(
            VlessSingBoxConfig.create(vless, runtimePolicy = policy),
            ProtocolSingBoxConfig.create(
                Hysteria2Profile("test-secret", "hy.example", 443, "HY2", null, null, null, null, false, emptyList()),
                runtimePolicy = policy
            )
        )
        configs.forEach { config ->
            val route = JSONObject(config).getJSONObject("route").getJSONArray("rules")
            val imported = (0 until route.length()).map { route.getJSONObject(it) }
                .first { it.optJSONArray("port_range")?.optString(0) == "1000:2000" }
            assertTrue(imported.getJSONArray("port").get(0) is Number)
            assertEquals("1024:65535", imported.getJSONArray("source_port_range").getString(0))
            assertTrue(SingBoxConfigValidator.validate(config).ok)
        }
    }

    @Test fun structuralValidatorRejectsStringPortBeforeNativeStart() {
        val json = """{"outbounds":[{"type":"vless","tag":"proxy"}],
            "route":{"rules":[{"port":"443","action":"route","outbound":"proxy"}]}}"""
        val result = SingBoxConfigValidator.validate(json)
        assertFalse(result.ok)
        assertTrue(result.errors.any { it.contains("route.rules[0].port") })
    }

    @Test fun wrapperLteNameAndAutoRowAreNotLostWhenSharingCandidate() {
        fun outbound(tag: String, host: String) = """{"protocol":"vless","tag":"$tag",
          "settings":{"vnext":[{"address":"$host","port":443,"users":[{"id":"$id","encryption":"none"}]}]}}"""
        val group = """{"remarks":"⚡ AUTO LTE",
            "outbounds":[${outbound("proxy-1","first.example")},${outbound("proxy-2","second.example")}],
            "routing":{"balancers":[{"tag":"bal","selector":["proxy"],"fallbackTag":"proxy-1"}]}}"""
        val standalone = """{"name":"🇩🇪 LTE Germany · Full Provider Name",
            "config":{"outbounds":[${outbound("proxy-1","first.example")}]}}"""
        val parsed = VpnSubscriptionParser.parseDetailed("[$group,$standalone]")
        assertEquals(2, parsed.entries.size)
        val first = parsed.entries.single { it.second.server == "first.example" }
        val second = parsed.entries.single { it.second.server == "second.example" }
        assertEquals("🇩🇪 LTE Germany · Full Provider Name", first.second.name)
        assertEquals(first.second.name, VpnShareLinkParser.parse(first.first).name)
        assertEquals("second.example", second.second.name)
        val auto = parsed.groups.first { it.name == "⚡ AUTO LTE" }
        assertEquals("⚡ AUTO LTE", auto.name)
        assertEquals(2, auto.memberTags.size)
        assertEquals(first.second.identity, auto.defaultTag)
        assertEquals(setOf(first.second.identity, second.second.identity), (auto.memberOnlyTags ?: auto.memberTags).toSet())

        val persisted = SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups))
        assertEquals(parsed.groups, persisted)
        val profiles = parsed.entries.map { it.second }
        val presentation = subscriptionListPresentation(profiles, persisted, grouped = true)
        val rows = logicalSubscriptionRows(profiles, presentation)
        assertEquals(2, rows.size)
        val autoRow = rows[0] as SubscriptionServerRow.Auto
        assertEquals(setOf(first.second.identity, second.second.identity), autoRow.presented.members.map { it.identity }.toSet())
        val directRow = rows[1] as SubscriptionServerRow.Auto
        assertFalse(directRow.presented.group.isAutomatic())
        assertEquals(first.second.identity, directRow.presented.primaryMember()?.identity)
        assertEquals("🇩🇪 LTE Germany · Full Provider Name", directRow.presented.group.name)
    }
}
