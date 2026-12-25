package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ProviderLogicalPublicationRegressionTest {
    private fun socks(tag: String, host: String) = JSONObject().put("type", "socks").put("tag", tag)
        .put("server", host).put("server_port", 1080)
    private fun group(tag: String, type: String, description: String, vararg members: String) =
        JSONObject().put("type", type).put("tag", tag).put("description", description)
            .put("outbounds", JSONArray(members.toList()))
    private fun xray(tag: String, host: String) = JSONObject().put("tag", tag).put("protocol", "socks")
        .put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().put("address", host).put("port", 1080))))
    private fun parsedRows(parsed: VpnSubscriptionParser.ParsedSubscription): List<SubscriptionServerRow> {
        val profiles = parsed.entries.map { it.second }
        return logicalSubscriptionRows(profiles, subscriptionListPresentation(profiles, parsed.groups, true),
            encodeProviderOrder(parsed.entries, parsed.providerOrder))
    }
    private fun names(rows: List<SubscriptionServerRow>) = rows.map {
        when (it) {
            is SubscriptionServerRow.Node -> it.profile.name
            is SubscriptionServerRow.Auto -> it.presented.group.name
        }
    }

    @Test fun rawSingBoxGraphKeepsThreeProviderAutoRowsBeforeOrdinaryNodesAndNoHiddenChildren() {
        val input = JSONArray()
            .put(group("АВТО-Быстрый ⚡", "urltest", "Лучший пинг", "edge1", "edge2"))
            .put(group("АВТО-[LTE]📈[X1-8]", "urltest", "Приоритет меньшего расхода", "edge3"))
            .put(group("АВТО-Игры 🎮", "selector", "Игровые серверы", "АВТО-Быстрый ⚡", "edge4"))
        for (i in 1..4) input.put(socks("edge$i", "hidden$i.example"))
        for (i in 1..496) input.put(socks("Country $i", "node$i.example"))
        val parsed = VpnSubscriptionParser.parseDetailed(input.toString())
        val rows = parsedRows(parsed)
        assertEquals(500, parsed.entries.size)
        assertEquals(listOf("АВТО-Быстрый ⚡", "АВТО-[LTE]📈[X1-8]", "АВТО-Игры 🎮"), names(rows).take(3))
        assertEquals(499, rows.size)
        assertEquals(listOf(2, 1, 3), parsed.groups.map { it.memberTags.size })
        assertEquals("Приоритет меньшего расхода", parsed.groups[1].description)
        assertTrue(names(rows).none { it.startsWith("edge") })
        assertEquals(parsed.groups, SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups)))
    }

    @Test fun independentJsonLinkAliasesAreSeparateProviderRowsButOnePhysicalProfile() {
        val payload = """[{"link":"socks5://shared.example:1080#🇪🇺%20AUTO"},
            {"link":"socks5://middle.example:1080#Austria"},
            {"link":"socks5://shared.example:1080#🇪🇺%20AUTO-Игры"}]"""
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(2, parsed.entries.size)
        assertEquals(listOf("🇪🇺 AUTO", "Austria", "🇪🇺 AUTO-Игры"), names(parsedRows(parsed)))
        assertTrue(parsed.groups.all { !it.isAutomatic() }) // aliases do not invent a balancer
    }

    @Test fun namedXrayDocumentsRetainOriginalDescriptionsAndOneRowEach() {
        fun doc(name: String, caption: String, index: Int) = JSONObject().put("remarks", name)
            .put("meta", JSONObject().put("serverDescription", caption))
            .put("outbounds", JSONArray().put(xray("proxy-a", "a$index.example")).put(xray("proxy-b", "b$index.example")))
            .put("routing", JSONObject("""{"balancers":[{"tag":"bal","selector":["proxy"],"strategy":{"type":"leastPing"}}]}"""))
        val input = JSONArray().put(doc("АВТО-Быстрый ⚡", "Подбирает лучший сервер", 1))
            .put(doc("АВТО-[LTE]📈[X1-8]", "Приоритет меньшего расхода", 2))
            .put(doc("АВТО-YouTube 🍿", "Авто-YouTube без рекламы", 3))
            .put(JSONObject().put("remarks", "Австрия").put("outbounds", JSONArray().put(xray("proxy", "at.example"))))
        val parsed = VpnSubscriptionParser.parseDetailed(input.toString())
        assertEquals(listOf("АВТО-Быстрый ⚡", "АВТО-[LTE]📈[X1-8]", "АВТО-YouTube 🍿", "Австрия"), names(parsedRows(parsed)))
        assertEquals(listOf("Подбирает лучший сервер", "Приоритет меньшего расхода", "Авто-YouTube без рекламы"),
            parsed.groups.take(3).map { it.description })
        assertEquals(listOf(2, 2, 2, 1), parsed.groups.map { it.memberTags.size })
        assertEquals(4, parsed.groups.map { it.tag }.distinct().size)
    }

    @Test fun unnamedXrayBalancerDeclarationsDoNotMergeAndNamedComplexGraphDoesNotLaunchArbitraryLeaf() {
        val input = JSONObject().put("outbounds", JSONArray().put(xray("fast-a", "a.example")).put(xray("games-b", "b.example")))
            .put("routing", JSONObject("""{"balancers":[{"tag":"AUTO Fast","selector":["fast"]},{"tag":"AUTO Games","selector":["games"]}]}"""))
        val parsed = VpnSubscriptionParser.parseDetailed(input.toString())
        assertEquals(listOf("AUTO Fast", "AUTO Games"), names(parsedRows(parsed)))
        assertEquals(listOf(1, 1), parsed.groups.map { it.memberTags.size })
        val named = VpnSubscriptionParser.parseDetailed(input.put("remarks", "AUTO Complex").toString())
        val presentation = subscriptionListPresentation(named.entries.map { it.second }, named.groups, true)
        assertEquals(listOf("AUTO Complex"), names(parsedRows(named)))
        assertTrue(named.groups.single().isUnavailable())
        assertNull(presentation.groups.single().primaryMember())
        assertTrue(selectableSubscriptionProfiles(presentation).isEmpty())
        val catalog = browserRows(parsedRows(named), "source", "fixture", "Fixture")
        assertEquals("AUTO Complex", catalog.single().profile.name)
        assertTrue(catalog.single().unavailable)
        assertTrue(catalog.single().probeIds.isEmpty())
    }
    @Test fun unsupportedClashBalanceIsVisibleButCannotLaunchOrPingArbitraryMember() {
        val input = """
            proxies:
              - {name: candidate, type: socks5, server: candidate.example, port: 1080}
            proxy-groups:
              - name: AUTO Games
                type: load-balance
                proxies: [candidate]
                description: Original provider caption
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(input)
        assertEquals(listOf("AUTO Games"), names(parsedRows(parsed)))
        val group = parsed.groups.single()
        assertEquals("Original provider caption", group.description)
        assertTrue(group.isUnavailable())
        val row = browserRows(parsedRows(parsed), "source", "fixture", "Fixture").single()
        assertTrue(row.unavailable)
        assertTrue(row.probeIds.isEmpty())
    }
}
