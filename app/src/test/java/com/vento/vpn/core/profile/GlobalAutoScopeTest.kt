package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test

class GlobalAutoScopeTest {
    private fun server(host: String) = VlessVpnProfile(VlessUriParser.parse(
        "vless://123e4567-e89b-12d3-a456-426614174000@$host:443?security=tls#$host"))

    @Test fun globalScopeIncludesAllSubscriptionsAndLocalProfilesWithoutSectionMarkers() {
        val a = server("manual.example")
        val b = server("other.example")
        val c = server("local.example")
        val dummy = server("header.example")
        val header = SingBoxConfigImporter.Group("header", "section", "xray-config:header",
            emptyList(), null, listOf(dummy.identity))
        val other = subscriptionListPresentation(listOf(b, dummy), listOf(header), true)
        val global = globalAutoScope(linkedMapOf(
            "source-a" to subscriptionListPresentation(listOf(a), emptyList(), true),
            "source-b" to other
        ), listOf(c))
        assertEquals(setOf(a.identity, b.identity, c.identity), global.identities)
        assertEquals("source-b", global.candidates[b.identity])
        assertTrue(global.candidates.containsKey(c.identity))
        assertNull(global.candidates[c.identity])
        assertNull(global.subscriptionUrl)
        val group = subscriptionAutoScope("source-b", setOf(b.identity))
        assertEquals(setOf(b.identity), group.identities)
        assertEquals("source-b", group.subscriptionUrl)
    }
}
