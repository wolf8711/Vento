package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ProviderCompleteCatalogRegressionTest {
    private fun rows(payload: String): Pair<VpnSubscriptionParser.ParsedSubscription, List<ServerBrowserEntry>> {
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        val restored = SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups))
        assertEquals(parsed.groups, restored)
        val profiles = parsed.entries.map { it.second }
        val visible = logicalSubscriptionRows(profiles, subscriptionListPresentation(profiles, restored, true),
            encodeProviderOrder(parsed.entries, parsed.providerOrder))
        return parsed to browserRows(visible, "source", "fixture", "Fixture")
    }

    @Test fun unsupportedUriAndMalformedUriAreVisibleWithoutFakeEndpoints() {
        val payload = """
            socks5://one.example:1080#North
            snell://fake-secret@unknown.example:443#Named%20Unsupported
            vless://not-a-uuid@bad.example:443#Bad%20VLESS
            socks5://one.example:1080#North%20Alias
            socks5://two.example:1080#South
        """.trimIndent()
        val (parsed, catalog) = rows(payload)
        assertEquals(2, parsed.entries.size)
        assertEquals(listOf("North", "Named Unsupported", "Bad VLESS", "North Alias", "South"), catalog.map { it.title })
        assertTrue(catalog[1].unavailable)
        assertTrue(catalog[2].unavailable)
        assertNull(catalog[1].profile)
        assertTrue(catalog[1].probeIds.isEmpty())
        assertFalse(VpnSubscriptionParser.diagnosticSkippedSummary(parsed.skippedTypes).contains("fake-secret"))
    }

    @Test fun singBoxPreservesDistinctAliasesAndUnavailableGroupInLargeCatalog() {
        val nodes = JSONArray()
        fun socks(tag: String, host: String) = JSONObject().put("type", "socks").put("tag", tag).put("server", host).put("server_port", 1080)
        nodes.put(JSONObject("""{"type":"selector","tag":"Choice A","outbounds":["internal","unknown"],"description":"Original selector caption"}"""))
        nodes.put(socks("internal", "shared.example"))
        nodes.put(JSONObject("""{"type":"unknown-protocol","tag":"unknown","display_name":"Internal unsupported"}"""))
        nodes.put(socks("Visible alias 1", "shared.example"))
        nodes.put(socks("Visible alias 2", "shared.example"))
        for (i in 1..500) nodes.put(socks("Endpoint $i", "host$i.example"))
        val (parsed, catalog) = rows(JSONObject().put("outbounds", nodes).toString())
        assertEquals(501, parsed.entries.size)
        assertEquals(503, catalog.size)
        assertEquals(listOf("Choice A", "Visible alias 1", "Visible alias 2", "Endpoint 1"), catalog.take(4).map { it.title })
        assertTrue(catalog.first().unavailable)
        assertTrue(catalog.first().probeIds.isEmpty())
        assertEquals("Original selector caption", catalog.first().logicalGroup!!.group.description)
        assertEquals("Endpoint 500", catalog.last().title)
    }

    @Test fun clashKeepsUnknownNamedProxyAndEmptyGroupBesideUsableNodes() {
        val input = """
            proxies:
              - {name: Visible A, type: socks5, server: a.example, port: 1080}
              - {name: Unsupported B, type: snell, server: b.example, port: 443}
              - {name: Broken C, type: vless, server: c.example, port: 443}
              - {name: Visible D, type: socks5, server: d.example, port: 1080}
            proxy-groups:
              - {name: Empty Choice, type: select, proxies: []}
        """.trimIndent()
        val (parsed, catalog) = rows(input)
        assertEquals(2, parsed.entries.size)
        assertEquals(listOf("Visible A", "Unsupported B", "Broken C", "Visible D", "Empty Choice"), catalog.map { it.title })
        assertEquals(3, catalog.count { it.unavailable })
        assertTrue(catalog.filter { it.unavailable }.all { it.probeIds.isEmpty() })
    }

    @Test fun namedXrayUnsupportedDocumentPreservesOneOriginalRow() {
        val input = """[
            {"remarks":"Unsupported graph","outbounds":[{"protocol":"unrecognized","tag":"secret"}]},
            {"remarks":"Valid graph","outbounds":[{"protocol":"socks","tag":"proxy","settings":{"servers":[{"address":"valid.example","port":1080}]}}]}
        ]"""
        val (parsed, catalog) = rows(input)
        assertEquals(1, parsed.entries.size)
        assertEquals(listOf("Unsupported graph", "Valid graph"), catalog.map { it.title })
        assertTrue(catalog.first().unavailable)
    }
}
