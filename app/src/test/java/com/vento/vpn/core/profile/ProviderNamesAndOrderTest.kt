package com.vento.vpn.core.profile

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class ProviderNamesAndOrderTest {
    private val id = "123e4567-e89b-12d3-a456-426614174000"

    @Test fun noNameIsReplacedByRealMetadataOrEndpointAcrossProtocols() {
        val label = "🇫🇮 LTE • Полное название провайдера"
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(label.toByteArray(Charsets.UTF_8))
        val vless = VpnShareLinkParser.parse("vless://$id@v.example:443#NoName?serverDescription=$encoded")
        assertEquals(label, vless.name)
        assertEquals(label, vless.description)
        val trojan = VpnShareLinkParser.parse("trojan://test-secret@t.example:443#NoName?serverDescription=$encoded")
        assertEquals(label, trojan.name)
        val hy = VpnShareLinkParser.parse("hysteria2://test-secret@h.example:443#NoName")
        assertEquals("h.example", hy.name)
        assertEquals("v.example", VpnShareLinkParser.parse("vless://$id@v.example:443#Unnamed").name)
        val vmess = JSONObject().put("v", "2").put("ps", "NoName").put("remarks", label)
            .put("add", "vm.example").put("port", 443).put("id", id).put("aid", 0).put("net", "tcp")
        val link = "vmess://" + Base64.getEncoder().encodeToString(vmess.toString().toByteArray(Charsets.UTF_8))
        assertEquals(label, VpnShareLinkParser.parse(link).name)
        // The documented JSON description is plain text, not Base64.
        vmess.remove("remarks")
        vmess.put("serverDescription", "LTE")
        val plain = "vmess://" + Base64.getEncoder().encodeToString(vmess.toString().toByteArray(Charsets.UTF_8))
        assertEquals("LTE", VpnShareLinkParser.parse(plain).name)
    }

    @Test fun wrappedLinksAndJsonMetaKeepFullProviderName() {
        val wrapped = """[{"title":"LTE Germany original","link":"vless://$id@a.example:443#NoName"},
            {"outbounds":[{"protocol":"vless","tag":"NoName","settings":{"vnext":[{"address":"b.example","port":443,"users":[{"id":"$id","encryption":"none"}]}]}}],
            "meta":{"serverDescription":"LTE Finland original"}}]"""
        val entries = VpnSubscriptionParser.parseDetailed(wrapped).entries
        assertEquals(listOf("LTE Germany original", "LTE Finland original"), entries.map { it.second.name })
        entries.forEach { (raw, profile) -> assertEquals(profile.name, VpnShareLinkParser.parse(raw).name) }
    }

    @Test fun clashDisplayNameDoesNotBreakOriginalGroupReferences() {
        val payload = """
            proxies:
              - name: NoName
                remarks: 🇩🇪 LTE Original
                type: vless
                server: node.example
                port: 443
                uuid: $id
            proxy-groups:
              - name: AUTO
                type: select
                proxies: [NoName]
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals("🇩🇪 LTE Original", parsed.entries.single().second.name)
        assertEquals(listOf(parsed.entries.single().second.identity), parsed.groups.single().memberTags)
    }

    @Test fun mixedSubscriptionRetainsExactLogicalOrderEvenWhenAutoSharesNode() {
        fun outbound(tag: String, host: String) = """{"protocol":"vless","tag":"$tag",
          "settings":{"vnext":[{"address":"$host","port":443,"users":[{"id":"$id","encryption":"none"}]}]}}"""
        val auto = """{"remarks":"AUTO LTE","outbounds":[${outbound("proxy-1","shared.example")},${outbound("proxy-2","hidden.example")}],
            "routing":{"balancers":[{"tag":"bal","selector":["proxy"]}]}}"""
        val direct = """{"remarks":"LTE Shared","outbounds":[${outbound("proxy-1","shared.example")}]}"""
        val source = """[{"link":"vless://$id@first.example:443#First"},$auto,
            {"link":"vless://$id@middle.example:443#Middle"},$direct]"""
        val parsed = VpnSubscriptionParser.parseDetailed(source)
        val encodedOrder = encodeProviderOrder(parsed.entries, parsed.providerOrder)
        val physical = inProviderOrder(parsed.entries.map { it.second }.reversed(), encodedOrder)
        val rows = logicalSubscriptionRows(physical, subscriptionListPresentation(physical, parsed.groups, true), encodedOrder)
        assertEquals(listOf("First", "AUTO LTE", "Middle", "LTE Shared"), rows.map {
            when (it) {
                is SubscriptionServerRow.Node -> it.profile.name
                is SubscriptionServerRow.Auto -> it.presented.group.name
            }
        })
        assertEquals(4, parsed.entries.size)
    }

    @Test fun providerSortValuesMatchDocumentedModes() {
        assertEquals(0, providerSortMode("without"))
        assertEquals(1, providerSortMode("alphabet"))
        assertEquals(0, providerSortMode("none"))
        assertEquals(1, providerSortMode("name"))
        assertEquals(2, providerSortMode("PING"))
        assertNull(providerSortMode("unknown"))
    }
}
