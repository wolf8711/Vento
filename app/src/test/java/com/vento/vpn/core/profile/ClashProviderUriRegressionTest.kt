package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class ClashProviderUriRegressionTest {
    private val id = "123e4567-e89b-12d3-a456-426614174099"
    private fun vless(host: String, name: String, path: String = "%2Fa") =
        "vless://$id@$host:443?security=tls&type=ws&path=$path&sni=front.example#$name"

    private fun root(group: String = "") = """
        proxy-providers:
          mobile:
            type: http
            url: https://provider.example/mobile
        $group
    """.trimIndent()

    private fun rows(parsed: VpnSubscriptionParser.ParsedSubscription): List<ServerBrowserEntry> {
        val groups = SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups))
        assertEquals(parsed.groups, groups)
        val profiles = parsed.entries.map { it.second }
        return browserRows(logicalSubscriptionRows(profiles,
            subscriptionListPresentation(profiles, groups, true),
            encodeProviderOrder(parsed.entries, parsed.providerOrder)), "source", "fixture", "Fixture")
    }

    @Test fun base64LargeProviderRetainsExactIdentitiesAliasesAndUnavailableRows() {
        val first = vless("shared.example", "Original")
        val alternate = vless("shared.example", "Different%20transport", "%2Fb")
        val uri = first + "\n" + vless("shared.example", "Alias") + "\n" + alternate + "\n" +
            "snell://fixture-secret@unsupported.example:443#Unavailable\n" +
            (1..500).joinToString("\n") { vless("node$it.example", "Helsinki%20VPN%20$it") }
        val payload = Base64.getUrlEncoder().withoutPadding().encodeToString(uri.toByteArray(Charsets.UTF_8))
        val parsed = VpnSubscriptionParser.parseDetailed(root(), mapOf("mobile" to payload))
        assertEquals(502, parsed.entries.size)
        val expected = VpnShareLinkParser.parse(first).identity
        assertEquals(first, parsed.entries.single { it.second.identity == expected }.first)
        assertTrue(parsed.entries.any { it.second.identity == VpnShareLinkParser.parse(alternate).identity })
        val visible = rows(parsed)
        assertEquals(504, visible.size)
        assertEquals(listOf("Original", "Alias", "Different transport", "Unavailable", "Helsinki VPN 1"), visible.take(5).map { it.title })
        assertEquals("Helsinki VPN 500", visible.last().title)
        // Persisted links must reparse to exactly the same non-placeholder labels.
        assertEquals(parsed.entries.map { it.second.name }, parsed.entries.map { VpnShareLinkParser.parse(it.first).name })
        assertTrue(visible[3].unavailable)
        assertNull(visible[3].profile)
        assertTrue(visible[3].probeIds.isEmpty())
        assertFalse(VpnSubscriptionParser.diagnosticSkippedSummary(parsed.skippedTypes).contains("fixture-secret"))
    }

    @Test fun mixedDeclaredInlineYamlUriProvidersPreserveFallbackPriorityAndExactLinks() {
        val source = """
            proxy-providers:
              first:
                type: inline
                payload:
                  - {name: Inline, type: socks5, server: inline.example, port: 1080}
              second:
                type: http
                url: https://provider.example/second
              third:
                type: http
                url: https://provider.example/third
            proxy-groups:
              - {name: AUTO, type: fallback, include-all-providers: true}
        """.trimIndent()
        val second = vless("uri.example", "URI")
        val third = "proxies:\n  - {name: YAML, type: socks5, server: yaml.example, port: 1080}"
        val parsed = VpnSubscriptionParser.parseDetailed(source, linkedMapOf("third" to third, "second" to second))
        val byId = parsed.entries.associate { it.second.identity to it.second }
        val group = parsed.groups.single { it.name == "AUTO" }
        assertEquals("fallback:ordered", group.type)
        assertEquals(listOf("inline.example", "uri.example", "yaml.example"), group.memberTags.map { byId.getValue(it).server })
        assertEquals(group.memberTags.first(), group.defaultTag)
        val entry = parsed.entries.single { it.second.server == "uri.example" }
        assertEquals(second, entry.first)
        assertEquals(VpnShareLinkParser.parse(second).identity, entry.second.identity)
        assertEquals(listOf("AUTO"), rows(parsed).map { it.title })
    }

    @Test fun includeAllProvidersOverridesUseAndSortsNamesWithoutChangingStandaloneOrder() {
        val source = """
            proxy-providers:
              z_good: {type: http, url: 'https://provider.example/good'}
              a_bad: {type: http, url: 'https://provider.example/bad'}
            proxies:
              - {name: Zulu, type: socks5, server: zulu.example, port: 1080}
              - {name: Alpha, type: socks5, server: alpha.example, port: 1080}
            proxy-groups:
              - {name: AUTO sorted, type: fallback, include-all-providers: true, use: [z_good]}
              - {name: AUTO explicit, type: fallback, use: [z_good, a_bad]}
              - {name: AUTO inline, type: fallback, include-all-proxies: true}
              - {name: AUTO both, type: fallback, include-all: true, use: [z_good]}
        """.trimIndent()
        val good = vless("good.example", "Good")
        val bad = vless("bad.example", "Bad")
        val parsed = VpnSubscriptionParser.parseDetailed(source, linkedMapOf("a_bad" to bad, "z_good" to good))
        val byId = parsed.entries.associate { it.second.identity to it.second.server }
        val groups = parsed.groups.associateBy { it.name }
        fun endpoints(name: String) = groups.getValue(name).memberTags.map(byId::getValue)
        assertEquals(listOf("bad.example", "good.example"), endpoints("AUTO sorted"))
        assertEquals(listOf("good.example", "bad.example"), endpoints("AUTO explicit"))
        assertEquals(listOf("alpha.example", "zulu.example"), endpoints("AUTO inline"))
        assertEquals(listOf("alpha.example", "zulu.example", "bad.example", "good.example"), endpoints("AUTO both"))
        assertEquals(groups.getValue("AUTO sorted").memberTags.first(), groups.getValue("AUTO sorted").defaultTag)
        val ungrouped = VpnSubscriptionParser.parseDetailed(source.substringBefore("proxy-groups:"), mapOf("a_bad" to bad, "z_good" to good))
        assertEquals(listOf("Zulu", "Alpha", "Good", "Bad"), rows(ungrouped).map { it.title })
    }

    @Test fun exactDefaultSelectedPreservesOnlyUniqueSourceLocalMember() {
        val source = """
            proxies:
              - {name: First, type: socks5, server: first.example, port: 1080}
              - {name: Second, type: socks5, server: second.example, port: 1080}
            proxy-providers:
              a: {type: http, url: 'https://provider.example/a'}
              b: {type: http, url: 'https://provider.example/b'}
            proxy-groups:
              - {name: Explicit, type: select, proxies: [First, Second], default-selected: Second}
              - {name: Scoped, type: select, use: [a], default-selected: Duplicate}
              - {name: Ambiguous, type: select, use: [a, b], default-selected: Duplicate}
              - {name: Filtered, type: select, use: [a], exclude-filter: Duplicate, default-selected: Duplicate}
              - {name: Nested, type: select, proxies: [Explicit], default-selected: Second}
              - {name: Dynamic, type: fallback, proxies: [First, Second], default-selected: Second}
        """.trimIndent()
        val a = vless("a.example", "Duplicate")
        val b = vless("b.example", "Duplicate")
        val parsed = VpnSubscriptionParser.parseDetailed(source, mapOf("a" to a, "b" to b))
        val byId = parsed.entries.associate { it.second.identity to it.second.server }
        val groups = parsed.groups.associateBy { it.name }
        assertEquals("second.example", groups.getValue("Explicit").defaultTag?.let(byId::get))
        assertEquals("a.example", groups.getValue("Scoped").defaultTag?.let(byId::get))
        assertNull(groups.getValue("Ambiguous").defaultTag)
        assertNull(groups.getValue("Filtered").defaultTag)
        assertNull(groups.getValue("Nested").defaultTag)
        assertTrue(groups.getValue("Ambiguous").isUnavailable())
        assertTrue(groups.getValue("Filtered").isUnavailable())
        assertTrue(groups.getValue("Nested").isUnavailable())
        assertFalse(groups.getValue("Explicit").isAutomatic())
        assertFalse(groups.getValue("Scoped").isAutomatic())
        assertTrue(groups.getValue("Dynamic").isAutomatic())
        assertEquals("first.example", groups.getValue("Dynamic").defaultTag?.let(byId::get))
        assertTrue(parsed.skippedTypes.contains("proxy-group-default-unresolved"))
        val restored=SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups))
        assertEquals(parsed.groups,restored)
        // The same primaryMember() helper drives ordinary group clicks in Home
        // and the Servers library. Confirm actual selected leaf, not just metadata.
        val presented=subscriptionListPresentation(parsed.entries.map { it.second },restored,true).groups.associateBy { it.group.name }
        assertEquals("second.example",presented.getValue("Explicit").primaryMember()?.server)
        assertEquals("a.example",presented.getValue("Scoped").primaryMember()?.server)
        assertNull(presented.getValue("Filtered").primaryMember())
    }

    @Test fun missingExtraAmbiguousOrMixedProviderPayloadFailsRatherThanPartialImport() {
        val source = """
            proxies:
              - {name: Inline, type: socks5, server: inline.example, port: 1080}
            proxy-providers:
              mobile: {type: http, url: 'https://provider.example/mobile'}
        """.trimIndent()
        val good = vless("node.example", "Good")
        for (payloads in listOf(
                emptyMap(),
                mapOf("mobile" to good, "alien" to good),
                mapOf("mobile" to "proxies:\n$good"),
                mapOf("mobile" to "$good\nprovider backend unavailable"),
                mapOf("mobile" to "$good ${vless("another.example", "Second")}")
            )) {
            assertThrows(VpnShareLinkParseException::class.java) {
                VpnSubscriptionParser.parseDetailed(source, payloads)
            }
        }
        val ambiguous = source + "\n  ' mobile ': {type: inline, payload: []}"
        assertThrows(VpnShareLinkParseException::class.java) { ClashYamlImporter.providerUrls(ambiguous) }
        assertThrows(VpnShareLinkParseException::class.java) { VpnSubscriptionParser.parseDetailed(ambiguous, mapOf("mobile" to good)) }
    }

    @Test fun plainUriProviderFiltersAndUnknownRowsDoNotCreateFakeEndpoints() {
        val source = """
            proxy-providers:
              mobile:
                type: http
                url: https://provider.example/mobile
                filter: Mobile
            proxy-groups:
              - {name: Auto Mobile, type: select, use: [mobile], exclude-type: trojan}
        """.trimIndent()
        val uri = listOf(
            vless("a.example", "Mobile%20One"),
            "trojan://test-pass@b.example:443?security=tls#Mobile%20Trojan",
            vless("c.example", "Other"),
            "https://provider.example:443/#Not%20a%20proxy",
            "http://provider.example:8080/#Not%20an%20HTTP%20proxy"
        ).joinToString("\n")
        val parsed = VpnSubscriptionParser.parseDetailed(source, mapOf("mobile" to uri))
        val group = parsed.groups.single { it.name == "Auto Mobile" }
        assertEquals(listOf("a.example"), group.memberTags.map { id -> parsed.entries.single { it.second.identity == id }.second.server })
        assertEquals(3, parsed.entries.size)
        assertEquals(setOf("Not a proxy", "Not an HTTP proxy"), rows(parsed).filter { it.unavailable }.map { it.title }.toSet())
    }

    @Test fun manualSelectorWitnessIncludesOnlyExactFlatYamlMembers() {
        val document = """
            proxies:
              - {name: First, type: socks5, server: first.example, port: 1080}
              - {name: Second, type: socks5, server: second.example, port: 1080}
            proxy-providers:
              z:
                type: inline
                payload:
                  - {name: Zed, type: socks5, server: z.example, port: 1080}
              a:
                type: inline
                payload:
                  - {name: Alpha, type: socks5, server: a.example, port: 1080}
            proxy-groups:
              - {name: Manual, type: select, proxies: [Second, First]}
              - {name: Scoped, type: select, use: [z, a], default-selected: Alpha}
              - {name: Included, type: select, include-all-providers: true, use: [z]}
              - {name: Nested, type: select, proxies: [Manual]}
              - {name: Service, type: select, proxies: [First, DIRECT]}
              - {name: Duplicate, type: select, proxies: [First, First]}
              - {name: UnsupportedPolicy, type: select, proxies: [First, Second], disable-udp: true}
              - {name: BadPolicyType, type: select, proxies: [First, Second], disable-udp: "false"}
              - {name: SafeUDP, type: select, proxies: [First, Second], disable-udp: false}
              - {name: InterfacePolicy, type: select, proxies: [First, Second], interface-name: fixture}
              - {name: MarkPolicy, type: select, proxies: [First, Second], routing-mark: 123}
              - {name: ParentBlocked, type: select, proxies: [UnsupportedPolicy]}
              - {name: BadDefault, type: select, proxies: [First, Second], default-selected: Missing}
              - {name: Automatic, type: fallback, proxies: [First, Second]}
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(document)
        val groups = parsed.groups.associateBy { it.name }
        val host = parsed.entries.associate { it.second.identity to it.second.server }
        assertEquals(setOf("Manual", "Scoped", "Included", "SafeUDP"), parsed.groups.filter { it.manualSelector }.map { it.name }.toSet())
        val visible = rows(parsed).associateBy { it.title }
        for (blocked in listOf("UnsupportedPolicy", "BadPolicyType", "InterfacePolicy", "MarkPolicy", "ParentBlocked", "BadDefault")) {
            val row = visible.getValue(blocked)
            assertTrue(blocked, row.unavailable)
            assertFalse(blocked, row.automatic)
            assertNull(row.profile)
            assertTrue(row.probeIds.isEmpty())
        }
        assertTrue(visible.getValue("Automatic").automatic)
        assertTrue(visible.getValue("SafeUDP").manualSelector)
        assertEquals(listOf("second.example", "first.example"), groups.getValue("Manual").memberTags.map(host::getValue))
        assertEquals(listOf("z.example", "a.example"), groups.getValue("Scoped").memberTags.map(host::getValue))
        assertEquals("a.example", groups.getValue("Scoped").defaultTag?.let(host::getValue))
        assertEquals(listOf("a.example", "z.example"), groups.getValue("Included").memberTags.map(host::getValue))
        assertEquals(parsed.groups, SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups)))
    }

    @Test fun manualSelectorWitnessRejectsJsonNestedAliasedAndUnknownPolicy() {
        val document = """{"outbounds":[
            {"type":"socks","tag":"a","server":"a.example","server_port":1080},
            {"type":"socks","tag":"b","server":"b.example","server_port":1080},
            {"type":"socks","tag":"alias","server":"a.example","server_port":1080},
            {"type":"direct","tag":"direct"},
            {"type":"selector","tag":"manual","outbounds":["b","a"]},
            {"type":"selector","tag":"explicit","outbounds":["a","b"],"default":"b"},
            {"type":"selector","tag":"nested","outbounds":["manual"]},
            {"type":"selector","tag":"same","outbounds":["a","alias"]},
            {"type":"selector","tag":"repeat","outbounds":["a","a"]},
            {"type":"selector","tag":"service","outbounds":["a","direct"]},
            {"type":"selector","tag":"unknown","outbounds":["a","b"],"default":"missing"},
            {"type":"selector","tag":"interrupt","outbounds":["a","b"],"interrupt_exist_connections":true},
            {"type":"selector","tag":"interrupt-type","outbounds":["a","b"],"interrupt_exist_connections":"false"},
            {"type":"selector","tag":"safe-interrupt","outbounds":["a","b"],"interrupt_exist_connections":false},
            {"type":"selector","tag":"blocked-parent","outbounds":["interrupt"]},
            {"type":"urltest","tag":"blocked-auto","outbounds":["unknown","b"]},
            {"type":"selector","tag":"wrong-type","outbounds":["a","b"],"default":1},
            {"type":"urltest","tag":"automatic","outbounds":["a","b"]}
        ]}"""
        val parsed = VpnSubscriptionParser.parseDetailed(document)
        val groups = parsed.groups.associateBy { it.tag }
        val host = parsed.entries.associate { it.second.identity to it.second.server }
        assertEquals(setOf("manual", "explicit", "safe-interrupt"), parsed.groups.filter { it.manualSelector }.map { it.tag }.toSet())
        val visible = rows(parsed).associateBy { it.title }
        for (blocked in listOf("unknown", "interrupt", "interrupt-type", "blocked-parent", "blocked-auto", "wrong-type")) {
            val row = visible.getValue(blocked)
            assertTrue(blocked, row.unavailable)
            assertFalse(blocked, row.automatic)
            assertNull(row.profile)
            assertTrue(row.probeIds.isEmpty())
        }
        assertTrue(visible.getValue("automatic").automatic)
        assertEquals(listOf("b.example", "a.example"), groups.getValue("manual").memberTags.map(host::getValue))
        assertEquals("b.example", groups.getValue("explicit").defaultTag?.let(host::getValue))
        assertEquals(parsed.groups, SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups)))
        val stored = org.json.JSONArray(SingBoxConfigImporter.encodeGroups(parsed.groups))
        val row = (0 until stored.length()).map(stored::getJSONObject).single { it.optString("tag") == "manual" }
        row.put("members", org.json.JSONArray(listOf("a", "a")))
        assertFalse(SingBoxConfigImporter.decodeGroups(stored.toString()).single { it.tag == "manual" }.manualSelector)
        row.put("members", org.json.JSONArray(listOf(1, 2)))
        assertFalse(SingBoxConfigImporter.decodeGroups(stored.toString()).single { it.tag == "manual" }.manualSelector)
    }

    @Test fun ambiguousSourceTagsPreserveEveryGroupWithoutChoosingAnArbitraryPeer() {
        val raw = """{"outbounds":[
            {"type":"socks","tag":"a","server":"a.example","server_port":1080},
            {"type":"socks","tag":"b","server":"b.example","server_port":1080},
            {"type":"socks","tag":"duplicate-leaf","server":"one.example","server_port":1080},
            {"type":"socks","tag":"duplicate-leaf","server":"two.example","server_port":1080},
            {"type":"selector","tag":"duplicate-group","remarks":"Group A","outbounds":["a","b"]},
            {"type":"selector","tag":"duplicate-group","remarks":"Group B","outbounds":["b","a"]},
            {"type":"selector","tag":"parent","remarks":"Parent","outbounds":["duplicate-group"]},
            {"type":"urltest","tag":"leaf-parent","remarks":"Ambiguous leaves","outbounds":["duplicate-leaf"]},
            {"type":"selector","tag":"b","remarks":"Conflicting group","outbounds":["a"]},
            {"type":"selector","tag":"collision-parent","remarks":"Collision parent","outbounds":["b"]},
            {"type":"selector","tag":123,"remarks":"Malformed group","outbounds":["a"]},
            {"type":"selector","tag":"numeric-parent","remarks":"Numeric group parent","outbounds":["123"]},
            {"type":"socks","tag":"456","server":"string.example","server_port":1080},
            {"type":"socks","tag":456,"server":"number.example","server_port":1080},
            {"type":"selector","tag":"valid","remarks":"Valid exact","outbounds":["456"]}
        ]}"""
        val parsed = VpnSubscriptionParser.parseDetailed(raw)
        val blocked = listOf("Group A","Group B","Parent","Ambiguous leaves","Conflicting group",
            "Collision parent","Malformed group","Numeric group parent")
        val providerRows = rows(parsed)
        assertEquals(blocked, providerRows.filter { it.title in blocked }.map { it.title })
        val groups = parsed.groups.filter { it.name in blocked }
        assertEquals(blocked.size, groups.map { it.tag }.toSet().size)
        assertTrue(groups.all { it.isUnavailable() && !it.isAutomatic() && !it.manualSelector && it.defaultTag == null })
        assertTrue(providerRows.filter { it.title in blocked }.all { it.unavailable && it.profile == null && it.probeIds.isEmpty() })
        val valid = parsed.groups.single { it.name == "Valid exact" }
        val stringPeer = parsed.entries.single { it.second.server == "string.example" }.second.identity
        assertTrue(valid.manualSelector)
        assertEquals(listOf(stringPeer),valid.memberTags)
        assertEquals(parsed.groups,SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups)))
    }

    @Test fun cyclicProviderGroupsStayVisibleWithoutExecutableAutoButAcyclicSharedLeafWorks() {
        val raw = """{"outbounds":[
            {"type":"socks","tag":"a","server":"a.example","server_port":1080},
            {"type":"socks","tag":"b","server":"b.example","server_port":1080},
            {"type":"selector","tag":"self","outbounds":["a","self"],"default":"a"},
            {"type":"selector","tag":"cycle-a","outbounds":["a","cycle-b"]},
            {"type":"urltest","tag":"cycle-b","outbounds":["b","cycle-a"]},
            {"type":"urltest","tag":"parent","outbounds":["cycle-a","b"]},
            {"type":"selector","tag":"left","outbounds":["a"]},
            {"type":"selector","tag":"right","outbounds":["a","b"]},
            {"type":"selector","tag":"diamond","outbounds":["left","right"]}
        ]}"""
        val parsed=VpnSubscriptionParser.parseDetailed(raw)
        assertEquals(2,parsed.entries.size)
        val g=parsed.groups.associateBy { it.tag }
        val invalid=setOf("self","cycle-a","cycle-b","parent")
        assertTrue(invalid.all { g.getValue(it).let { group ->
            group.isUnavailable() && !group.isAutomatic() && !group.manualSelector && group.defaultTag==null && group.memberTags.isNotEmpty()
        } })
        val shown=rows(parsed).associateBy { it.title }
        assertTrue(invalid.all { shown.getValue(it).let { row -> row.unavailable && row.profile==null && row.probeIds.isEmpty() } })
        assertTrue(listOf("left","right","diamond").all { !g.getValue(it).isUnavailable() })
        val host=parsed.entries.associate { it.second.identity to it.second.server }
        assertEquals(listOf("a.example","b.example"),g.getValue("diamond").memberTags.map(host::getValue))
        assertEquals(parsed.groups,SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups)))
    }

    @Test fun singBoxServiceAndSyntheticTagsNeverBecomeProxyOnlyAuto() {
        val raw = """{"outbounds":[
            {"type":"socks","tag":"a","server":"a.example","server_port":1080},
            {"type":"socks","tag":"b","server":"b.example","server_port":1080},
            {"type":"selector","remarks":"Anonymous display","outbounds":["a","b"]},
            {"type":"direct","tag":"direct"},
            {"type":"block","tag":"block"},
            {"type":"dns","tag":"dns"},
            {"type":"selector","tag":"service","outbounds":["a","direct"],"default":"direct"},
            {"type":"urltest","tag":"dns-test","outbounds":["a","dns"]},
            {"type":"selector","tag":"block-test","outbounds":["a","block"]},
            {"type":"selector","tag":"parent","outbounds":["service","b"]},
            {"type":"selector","tag":"synthetic","outbounds":["selector-3","a"]},
            {"type":"selector","tag":"valid","outbounds":["a","b"]}
        ]}"""
        val parsed = VpnSubscriptionParser.parseDetailed(raw)
        assertEquals(2,parsed.entries.size)
        val blocked = setOf("service","dns-test","block-test","parent","synthetic")
        val g = parsed.groups.associateBy { it.tag }
        assertTrue(g.keys.containsAll(blocked))
        assertTrue(blocked.all { g.getValue(it).let { group -> group.isUnavailable() && !group.isAutomatic() && !group.manualSelector && group.defaultTag == null && group.memberTags.isNotEmpty() } })
        val visible = rows(parsed).associateBy { it.title }
        assertTrue(blocked.all { visible.getValue(it).let { row -> row.unavailable && row.profile == null && row.probeIds.isEmpty() } })
        assertEquals("Anonymous display",g.getValue("selector-3").name)
        assertFalse(g.getValue("selector-3").isUnavailable())
        assertTrue(g.getValue("valid").manualSelector)
        assertEquals(parsed.groups,SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups)))
    }

    @Test fun xrayBalancerSourceReferencesMustBeExactAndUnambiguous() {
        fun leaf(tag: String, host: String) = """{"protocol":"socks","tag":$tag,
            "settings":{"servers":[{"address":"$host","port":1080}]}}"""
        fun doc(outbounds: List<String>, selector: String, fallback: String = "") = """
            {"remarks":"AUTO provider","outbounds":[${outbounds.joinToString(",")}],
            "routing":{"balancers":[{"tag":"bal","selector":$selector$fallback,
            "strategy":{"type":"leastPing"}}]}}
        """.trimIndent()
        val a = leaf("\"proxy-a\"", "a.example")
        val b = leaf("\"proxy-b\"", "b.example")
        val stringTag = leaf("\"123\"", "text.example")
        val numberTag = leaf("123", "number.example")
        val duplicate = leaf("\"proxy-a\"", "duplicate.example")
        val outside = leaf("\"outside\"", "outside.example")
        val direct = """{"protocol":"freedom","tag":"proxy-direct"}"""
        val variants = listOf(
            doc(listOf(a,b,duplicate), """["proxy"]"""),
            doc(listOf(a,b,stringTag), """["proxy",123]"""),
            doc(listOf(a,b,numberTag), """["123"]"""),
            doc(listOf(a,b), """["proxy"]""", ""","fallbackTag":"missing""""),
            doc(listOf(a,b,outside), """["proxy"]""", ""","fallbackTag":"outside""""),
            doc(listOf(a,b,direct), """["proxy"]"""),
            doc(listOf(a,b), """["proxy"]""", ""","fallbackTag":123""")
        )
        for (raw in variants) {
            val parsed = VpnSubscriptionParser.parseDetailed(raw)
            val group = parsed.groups.single()
            assertTrue(raw, group.isUnavailable())
            assertFalse(group.isAutomatic())
            assertNull(group.defaultTag)
            val row = rows(parsed).single { it.title == "AUTO provider" }
            assertTrue(row.unavailable)
            assertNull(row.profile)
            assertTrue(row.probeIds.isEmpty())
        }
        val valid = VpnSubscriptionParser.parseDetailed(doc(listOf(a,b,stringTag,numberTag), """["123"]""", ""","fallbackTag":"123""""))
        val only = valid.entries.single { it.second.server == "text.example" }.second.identity
        assertEquals(4,valid.entries.size)
        assertFalse(valid.groups.single().isUnavailable())
        assertEquals(listOf(only),valid.groups.single().memberTags)
        assertEquals(only,valid.groups.single().defaultTag)
        val duplicateBalancers = """{"outbounds":[$a,$b],"routing":{"balancers":[
            {"tag":"same","remarks":"Group A","selector":["proxy"]},
            {"tag":"same","remarks":"Group B","selector":["proxy"]}]}}"""
        val duplicateGroups = VpnSubscriptionParser.parseDetailed(duplicateBalancers)
        assertEquals(listOf("Group A","Group B"),duplicateGroups.groups.map{it.name})
        assertEquals(2,duplicateGroups.groups.map{it.tag}.toSet().size)
        assertTrue(duplicateGroups.groups.all{it.isUnavailable() && it.defaultTag==null})
        assertTrue(rows(duplicateGroups).filter{it.title in listOf("Group A","Group B")}.all{it.unavailable && it.probeIds.isEmpty()})
    }

    @Test fun jsonSelectorDisplayMetadataDoesNotTurnManualChoiceIntoAuto() {
        val raw = """{"outbounds":[
            {"type":"socks","tag":"a","server":"a.example","server_port":1080},
            {"type":"socks","tag":"b","server":"b.example","server_port":1080},
            {"type":"selector","tag":"manual","outbounds":["b","a"],"remarks":"🌍 Игры","serverDescription":"Choose a server"},
            {"type":"selector","tag":"default","outbounds":["a","b"],"default":"b","meta":{"name":"🌍 LTE","serverDescription":"Provider description"}},
            {"type":"selector","tag":"alias","outbounds":["a","b"],"displayName":"My choice","label":"Secondary"}
        ]}"""
        val parsed = VpnSubscriptionParser.parseDetailed(raw)
        val groups = parsed.groups.associateBy { it.tag }
        val endpoints = parsed.entries.associate { it.second.identity to it.second.server }
        assertEquals(2, parsed.entries.size)
        assertEquals(listOf("🌍 Игры", "🌍 LTE", "My choice"), parsed.groups.map { it.name })
        assertTrue(parsed.groups.all { it.manualSelector && !it.isUnavailable() && !it.isAutomatic() })
        assertEquals("Choose a server", groups.getValue("manual").description)
        assertEquals("Provider description", groups.getValue("default").description)
        assertNull(groups.getValue("manual").defaultTag)
        assertEquals(listOf("b.example", "a.example"), groups.getValue("manual").memberTags.map(endpoints::getValue))
        assertEquals("b.example", groups.getValue("default").defaultTag?.let(endpoints::getValue))
        assertEquals(parsed.groups, SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups)))
    }

    @Test fun malformedJsonGroupReferencesAndUnknownSelectorPolicyStayVisibleButCannotConnect() {
        // The numeric/boolean/null-looking references have real matching tags.
        // JSON string coercion must never authorize those leaves.
        val leaves = """
            {"type":"socks","tag":"a","server":"a.example","server_port":1080},
            {"type":"socks","tag":"123","server":"numeric.example","server_port":1080},
            {"type":"socks","tag":"true","server":"boolean.example","server_port":1080},
            {"type":"socks","tag":"null","server":"null.example","server_port":1080}
        """.trimIndent()
        for (type in listOf("selector", "urltest", "fallback")) {
            for (badMembers in listOf("[\"a\",123]", "[\"a\",true]", "[\"a\",null]", "[\"a\",\"\"]")) {
                val raw = """{"outbounds":[$leaves,
                    {"type":"$type","tag":"Blocked","outbounds":$badMembers},
                    {"type":"selector","tag":"Parent","outbounds":["Blocked"]}
                ]}"""
                val parsed = VpnSubscriptionParser.parseDetailed(raw)
                assertEquals(4, parsed.entries.size)
                assertEquals(listOf("Blocked", "Parent"), parsed.groups.map { it.name })
                assertTrue("$type $badMembers", parsed.groups.all { it.isUnavailable() && !it.manualSelector && !it.isAutomatic() && it.defaultTag == null })
            }
        }
        for (extra in listOf("\"detour\":\"a\"", "\"unknownPolicy\":true", "\"routing_mark\":42")) {
            val raw = """{"outbounds":[$leaves,
                {"type":"selector","tag":"Blocked","outbounds":["a","123"],$extra},
                {"type":"urltest","tag":"Parent","outbounds":["Blocked"]}
            ]}"""
            val parsed = VpnSubscriptionParser.parseDetailed(raw)
            assertEquals(4, parsed.entries.size)
            assertTrue(extra, parsed.groups.all { it.isUnavailable() && !it.manualSelector && it.defaultTag == null })
            assertTrue(rows(parsed).filter { it.title in setOf("Blocked", "Parent") }.all { it.unavailable && it.probeIds.isEmpty() && it.profile == null })
        }
        // Genuine strings are not blocked just because they look numeric.
        val valid = VpnSubscriptionParser.parseDetailed("""{"outbounds":[$leaves,
            {"type":"selector","tag":"Valid","outbounds":["a","123","true","null"]}
        ]}""")
        assertTrue(valid.groups.single().manualSelector)
        assertEquals(4, valid.groups.single().memberTags.size)
    }

    @Test fun unsupportedSelectorPolicyCannotEnterGlobalAutoFromEitherFormat() {
        val json = """{"outbounds":[
            {"type":"socks","tag":"a","server":"a.example","server_port":1080},
            {"type":"socks","tag":"b","server":"b.example","server_port":1080},
            {"type":"selector","tag":"Blocked","outbounds":["a","b"],"interrupt_exist_connections":true},
            {"type":"urltest","tag":"Parent","outbounds":["Blocked"]}
        ]}"""
        val yaml = """
            proxies:
              - {name: A, type: socks5, server: a.example, port: 1080}
              - {name: B, type: socks5, server: b.example, port: 1080}
            proxy-groups:
              - {name: Blocked, type: select, proxies: [A, B], disable-udp: true}
              - {name: Parent, type: url-test, proxies: [Blocked]}
        """.trimIndent()
        val restrictedUrlTest = yaml.replace("type: select, proxies: [A, B], disable-udp: true",
            "type: url-test, proxies: [A, B], disable-udp: true")
        val restrictedFallback = yaml.replace("type: select, proxies: [A, B], disable-udp: true",
            "type: fallback, proxies: [A, B], routing-mark: 10")
        for (raw in listOf(json, yaml, restrictedUrlTest, restrictedFallback)) {
            val parsed = VpnSubscriptionParser.parseDetailed(raw)
            assertEquals(2, parsed.entries.size)
            val shown = rows(parsed)
            assertEquals(listOf("Blocked", "Parent"), shown.map { it.title })
            assertTrue(shown.all { it.unavailable && it.probeIds.isEmpty() && it.profile == null })
            val presentation = subscriptionListPresentation(parsed.entries.map { it.second }, parsed.groups, true)
            assertTrue(selectableSubscriptionProfiles(presentation).isEmpty())
            for (group in parsed.groups) {
                val target = ProviderAutoGroupTarget.from(group)
                assertFalse(target.matches(SingBoxConfigImporter.encodeGroups(parsed.groups),
                    parsed.entries.map { it.second.identity }.toSet()))
            }
        }
    }

    @Test fun internalUriMarkerCannotCreateUsableUntrustedJsonLeaf() {
        val document = """{"outbounds":[{"type":"vento:clash-uri-leaf","tag":"fake"},{"type":"socks","tag":"real","server":"local.example","server_port":1080}]}"""
        val parsed = VpnSubscriptionParser.parseDetailed(document)
        assertEquals(listOf("real"), parsed.entries.map { it.second.name })
        assertTrue(rows(parsed).single { it.title == "fake" }.unavailable)
    }
}
