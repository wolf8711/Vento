package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test

class ProviderOrderedFallbackTest {
    private val a = """{"type":"socks","tag":"a","server":"a.example","server_port":1080}"""
    private val b = """{"type":"socks","tag":"b","server":"b.example","server_port":1080}"""
    private fun parse(vararg groups: String) = SingBoxConfigImporter.parse(
        """{"outbounds":[$a,$b,${groups.joinToString(",")}]}""")

    @Test fun orderIsFromGroupNotPublicationAndSurvivesPersistenceAndEveryScope() {
        val result = parse("""{"type":"fallback","tag":"AUTO LTE","outbounds":["b","a"]}""")
        val ids = result.entries.associate { it.second.server to it.second.identity }
        val ordered = listOf(ids.getValue("b.example"), ids.getValue("a.example"))
        val group = result.groups.single()
        assertTrue(group.isOrderedFallback())
        assertEquals(ordered, group.memberTags)
        assertEquals(ordered.first(), group.defaultTag)
        val decoded = SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(listOf(group)))
        val profiles = result.entries.map { it.second }
        val row = subscriptionListPresentation(profiles, decoded, true).groups.single()
        assertEquals(ordered, row.members.map { it.identity })
        val scope = providerGroupAutoScope("source", row)
        assertTrue(scope.orderedFallback)
        assertFalse(scope.filterByUpstream)
        for (network in listOf(AutoUpstream.WIFI, AutoUpstream.CELLULAR)) {
            assertEquals(ordered, scope.candidatesFor(network).keys.toList())
            assertTrue(scope.candidatesFor(network).values.all { it.sourceUrl == "source" && it.title == group.name })
        }
        assertTrue(scope.candidatesFor(AutoUpstream.UNAVAILABLE).isEmpty())
        assertTrue(providerGroupAutoScope("source", row.copy(members = row.members.drop(1))).identities.isEmpty())
        val old = row.copy(group = group.copy(type = "fallback"))
        assertTrue(old.group.isUnavailable())
        assertTrue(providerGroupAutoScope("source", old).identities.isEmpty())
    }

    @Test fun acceptsNestedOrderedFallbackWithoutDuplicatingLeaves() {
        val result = parse(
            """{"type":"fallback","tag":"outer","outbounds":["inner","a"]}""",
            """{"type":"fallback","tag":"inner","outbounds":["b","a"]}""")
        val outer = result.groups.single { it.tag == "outer" }
        assertTrue(outer.isOrderedFallback())
        assertEquals(listOf("b.example", "a.example"), outer.memberTags.map { id ->
            result.entries.single { it.second.identity == id }.second.server
        })
    }

    @Test fun unsupportedStrategiesDirectMissingAndCyclesNeverBecomeOrderedFallback() {
        val result = parse(
            """{"type":"direct","tag":"bypass"}""",
            """{"type":"urltest","tag":"fastest","outbounds":["a"]}""",
            """{"type":"fallback","tag":"nested","outbounds":["fastest","b"]}""",
            """{"type":"fallback","tag":"direct","outbounds":["bypass","a"]}""",
            """{"type":"fallback","tag":"missing","outbounds":["unknown","a"]}""",
            """{"type":"fallback","tag":"cycle-a","outbounds":["cycle-b","a"]}""",
            """{"type":"fallback","tag":"cycle-b","outbounds":["cycle-a","b"]}""")
        assertFalse(result.groups.single { it.tag == "fastest" }.isUnavailable())
        for (tag in listOf("nested", "direct", "missing", "cycle-a", "cycle-b"))
            assertTrue(tag, result.groups.single { it.tag == tag }.isUnavailable())
    }

    @Test fun mihomoFallbackKeepsExplicitOrderAndDoesNotSilentlyDropDirectOrNestedSelectors() {
        val yaml = """
            proxies:
              - {name: a, type: socks5, server: a.example, port: 1080}
              - {name: b, type: socks5, server: b.example, port: 1080}
            proxy-groups:
              - {name: preferred, type: fallback, proxies: [b, a]}
              - {name: unsafe, type: fallback, proxies: [a, DIRECT]}
              - {name: selector, type: select, proxies: [a]}
              - {name: nested, type: fallback, proxies: [selector, b]}
        """.trimIndent()
        val result = ClashYamlImporter.parse(yaml)
        val preferred = result.groups.single { it.name == "preferred" }
        assertTrue(preferred.isOrderedFallback())
        assertEquals(listOf("b.example", "a.example"), preferred.memberTags.map { id ->
            result.entries.single { it.second.identity == id }.second.server
        })
        assertTrue(result.groups.single { it.name == "unsafe" }.isUnavailable())
        assertTrue(result.groups.single { it.name == "nested" }.isUnavailable())
    }
}
