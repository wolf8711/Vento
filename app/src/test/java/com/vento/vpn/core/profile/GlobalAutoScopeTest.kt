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
            "source-a" to listOf(SubscriptionServerRow.Node(a)),
            "source-b" to logicalSubscriptionRows(listOf(b, dummy), other)
        ), listOf(c))
        assertEquals(setOf(a.identity, b.identity, c.identity), global.identities)
        assertEquals("source-b", global.candidates[b.identity]?.sourceUrl)
        assertTrue(global.candidates.containsKey(c.identity))
        assertNull(global.candidates[c.identity]?.sourceUrl)
        assertNull(global.subscriptionUrl)
        val group = subscriptionAutoScope("source-b", setOf(b.identity))
        assertEquals(setOf(b.identity), group.identities)
        assertEquals("source-b", group.subscriptionUrl)
    }

    @Test fun explicitGroupTargetRejectsChangedOrderMissingMembersAndAmbiguousTags() {
        val a = server("a.example")
        val b = server("b.example")
        val declaration = SingBoxConfigImporter.Group("auto", "AUTO", "fallback:ordered",
            listOf(a.identity, b.identity), a.identity)
        val scope = providerGroupAutoScope("source-a", PresentedSubscriptionGroup(declaration, listOf(a, b)))
        val token = requireNotNull(scope.providerGroup)
        val ids = setOf(a.identity, b.identity)
        fun encode(vararg rows: SingBoxConfigImporter.Group) = SingBoxConfigImporter.encodeGroups(rows.toList())
        assertEquals("source-a", scope.subscriptionUrl)
        assertTrue(scope.orderedFallback)
        assertTrue(token.matches(encode(declaration), ids, a.identity))
        assertTrue(token.matches(encode(declaration), ids, b.identity))
        assertFalse(token.matches(encode(declaration), ids, "other"))
        assertFalse(token.matches(encode(declaration), setOf(a.identity)))
        assertFalse(token.matches(encode(declaration.copy(memberTags = declaration.memberTags.reversed())), ids))
        assertFalse(token.matches(encode(declaration.copy(name = "AUTO Games")), ids))
        assertFalse(token.matches(encode(declaration.copy(tag = "other")), ids))
        assertFalse(token.matches(encode(declaration, declaration), ids))
        assertFalse(token.matches(null, ids))
        assertFalse(token.matches("invalid", ids))
        assertFalse(token.toString().contains(token.fingerprint))
        assertNull(subscriptionAutoScope("source-a", ids).providerGroup)
    }

    @Test fun physicalNetworkClassificationDoesNotConfuseVpnOrHotspotWithCellular() {
        assertEquals(AutoUpstream.WIFI, autoUpstreamFromTransports(true, false, true, false))
        assertEquals(AutoUpstream.CELLULAR, autoUpstreamFromTransports(true, false, false, true))
        assertEquals(AutoUpstream.WIFI, autoUpstreamFromTransports(true, false, true, true))
        assertEquals(AutoUpstream.OTHER, autoUpstreamFromTransports(true, false, false, false))
        assertEquals(AutoUpstream.UNAVAILABLE, autoUpstreamFromTransports(true, true, true, true))
        assertEquals(AutoUpstream.UNAVAILABLE, autoUpstreamFromTransports(false, false, false, true))
    }

    private fun group(tag: String, title: String, type: String, members: List<VpnProfile>) =
        SubscriptionServerRow.Auto(PresentedSubscriptionGroup(
            SingBoxConfigImporter.Group(tag, title, type, members.map { it.identity }, members.firstOrNull()?.identity),
            members
        ))

    @Test fun providerMobileSectionAndExplicitLteRowsNeverLeakIntoOrdinaryAuto() {
        val ordinary = server("normal.example").withDisplayName("🇫🇮 Финляндия #2")
        val lte = server("lte-profile.example").withDisplayName("proxy")
        val insideSection = server("section-profile.example").withDisplayName("🇪🇪 Эстония")
        val afterSection = server("after.example").withDisplayName("🇸🇪 Швеция")
        val dummy = server("dummy.example")
        val rows = listOf(
            group("auto", "Автовыбор", "xray-config:auto", listOf(ordinary, lte)),
            group("normal", "Финляндия #2", "xray-config:single", listOf(ordinary)),
            group("heading", "▼ Белые списки / когда глушат ▼", "xray-config:header", listOf(dummy)),
            group("lte", "Обход LTE · Германия", "xray-config:single", listOf(lte)),
            SubscriptionServerRow.Node(insideSection),
            group("end", "▲ Только мобильный интернет ▲", "xray-config:header", emptyList()),
            SubscriptionServerRow.Node(afterSection)
        )
        val scope = globalAutoScope(mapOf("source" to rows), emptyList())
        assertEquals(setOf(ordinary.identity, afterSection.identity), scope.candidatesFor(AutoUpstream.WIFI).keys)
        assertEquals(setOf(lte.identity, insideSection.identity), scope.candidatesFor(AutoUpstream.CELLULAR).keys)
        assertFalse(dummy.identity in scope.identities)
        assertTrue(scope.candidatesFor(AutoUpstream.UNAVAILABLE).isEmpty())
    }

    @Test fun explicitMobileSelectorDoesNotLeakItsMembersIntoGenericAuto() {
        val normal = server("normal.example")
        val mobileOne = server("node-one.example")
        val mobileTwo = server("node-two.example")
        val rows = listOf(
            group("auto", "Автовыбор", "urltest", listOf(normal, mobileOne, mobileTwo)),
            group("mobile", "LTE", "selector", listOf(mobileOne, mobileTwo))
        )
        val scope = globalAutoScope(mapOf("source" to rows), emptyList())
        assertEquals(setOf(normal.identity), scope.candidatesFor(AutoUpstream.WIFI).keys)
        assertEquals(setOf(mobileOne.identity, mobileTwo.identity), scope.candidatesFor(AutoUpstream.CELLULAR).keys)
    }

    @Test fun mixedPlainFeedRemainsSeparatedAfterSortAndSearchWithoutChangingProviderOrder() {
        val names = listOf("France", "LTE 1", "Germany", "🌐 ▼ Белые списки ▼", "Finland", "▲ Только мобильный интернет ▲", "Japan", "LTE 2")
        val payload = names.mapIndexed { i, name ->
            "socks5://node$i.example:1080#" + java.net.URLEncoder.encode(name, "UTF-8").replace("+", "%20")
        }.joinToString("\n")
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        val profiles = parsed.entries.map { it.second }
        val presentation = subscriptionListPresentation(profiles, parsed.groups, true)
        val rows = logicalSubscriptionRows(profiles, presentation, encodeProviderOrder(parsed.entries, parsed.providerOrder))
        fun title(row: SubscriptionServerRow) = when (row) {
            is SubscriptionServerRow.Node -> row.profile.name
            is SubscriptionServerRow.Auto -> row.presented.group.name
        }
        assertEquals(names, rows.map(::title))
        val separated = orderNetworkRows(rows)
        assertEquals(listOf("France", "Germany", "Japan", names[3], "LTE 1", "Finland", "LTE 2", names[5]), separated.map(::title))
        assertEquals(2, separated.count { it.isSectionMarker() })
        assertTrue(separated.filter { it.isSectionMarker() }.all { it is SubscriptionServerRow.Auto && it.presented.primaryMember() == null })
        assertEquals(6, selectableSubscriptionProfiles(presentation).size)
        val scope = globalAutoScope(mapOf("source" to rows), emptyList())
        assertEquals(setOf("node0.example", "node2.example", "node6.example"),
            profiles.filter { it.identity in scope.ordinaryCandidates }.map { it.server }.toSet())
        assertEquals(setOf("node1.example", "node4.example", "node7.example"),
            profiles.filter { it.identity in scope.cellularCandidates }.map { it.server }.toSet())
        val filtered = rows.filter { title(it) in listOf("Germany", "Finland", "LTE 2") }.reversed()
        assertEquals(listOf("Germany", "LTE 2", "Finland"), orderNetworkRows(rows, filtered).map(::title))
        assertEquals(names, rows.map(::title))
    }

    @Test fun sourceSpecificClassificationAndManualGroupIsolation() {
        val shared = server("shared.example")
        val mobile = server("mobile.example").withDisplayName("Обход БС")
        val scope = globalAutoScope(linkedMapOf(
            "ordinary-source" to listOf(group("a", "Германия", "xray-config:single", listOf(shared))),
            "lte-source" to listOf(group("b", "LTE · Германия", "xray-config:single", listOf(shared)),
                SubscriptionServerRow.Node(mobile))
        ), emptyList())
        assertEquals("ordinary-source", scope.candidatesFor(AutoUpstream.WIFI)[shared.identity]?.sourceUrl)
        assertEquals("lte-source", scope.candidatesFor(AutoUpstream.CELLULAR)[shared.identity]?.sourceUrl)
        assertEquals("LTE · Германия", scope.candidatesFor(AutoUpstream.CELLULAR)[shared.identity]?.title)
        assertEquals("Германия", scope.candidatesFor(AutoUpstream.WIFI)[shared.identity]?.title)
        assertFalse(mobile.identity in scope.candidatesFor(AutoUpstream.WIFI))
        val explicit = subscriptionAutoScope("ordinary-source", setOf(shared.identity))
        assertEquals(setOf(shared.identity), explicit.candidatesFor(AutoUpstream.CELLULAR).keys)
    }

    @Test fun noLteServersDoesNotFallbackToOrdinaryAndHostnameIsNotALabel() {
        val fallback = server("lte.example")
        val mobile = server("ordinary.example").withDisplayName("Mobile only")
        val instruction = VlessVpnProfile(VlessUriParser.parse(
            "vless://123e4567-e89b-12d3-a456-426614174000@instruction.example:443?security=tls#France"
        )).let { it.copy(value = it.value.copy(description = "Если мобильный не грузит — вниз LTE")) }
        val onlyNormal = globalAutoScope(emptyMap(), listOf(fallback, instruction))
        assertEquals(setOf(fallback.identity, instruction.identity), onlyNormal.candidatesFor(AutoUpstream.WIFI).keys)
        assertTrue(onlyNormal.candidatesFor(AutoUpstream.CELLULAR).isEmpty())
        assertEquals(onlyNormal.ordinaryCandidates, onlyNormal.copy(subscriptionUrl = "source")
            .candidatesFor(AutoUpstream.CELLULAR))
        val onlyMobile = globalAutoScope(emptyMap(), listOf(mobile))
        assertTrue(onlyMobile.candidatesFor(AutoUpstream.WIFI).isEmpty())
        assertEquals(setOf(mobile.identity), onlyMobile.candidatesFor(AutoUpstream.CELLULAR).keys)
    }

    @Test fun allLteCandidatesAcrossLargeSubscriptionsAreIncluded() {
        val first = (1..45).map { index ->
            server("a-$index.example").withDisplayName("Обход LTE · Сервер $index")
        }
        val second = (1..53).map { index ->
            server("b-$index.example").withDisplayName("Мобильная сеть · Сервер $index")
        }
        val normal = (1..7).map { index ->
            server("ordinary-$index.example").withDisplayName("Европа $index")
        }
        val standalone = server("external.example").withDisplayName("LTE запасной")
        val sources = linkedMapOf(
            "provider-a" to (first + normal).map { SubscriptionServerRow.Node(it) },
            "provider-b" to (second + first.first()).map { SubscriptionServerRow.Node(it) }
        )
        val scope = globalAutoScope(sources, listOf(standalone))
        val expectedMobile = (first + second + standalone).map { it.identity }.toSet()
        assertEquals(99, expectedMobile.size)
        assertEquals(expectedMobile, scope.candidatesFor(AutoUpstream.CELLULAR).keys)
        assertEquals(normal.map { it.identity }.toSet(), scope.candidatesFor(AutoUpstream.WIFI).keys)
        assertEquals("provider-b", scope.candidatesFor(AutoUpstream.CELLULAR)[second.last().identity]?.sourceUrl)
        assertNull(scope.candidatesFor(AutoUpstream.CELLULAR)[standalone.identity]?.sourceUrl)
    }

    @Test fun mainAutoOnlyRanksTheCurrentlyOpenedSubscriptionAndRetainsNetworkFiltering() {
        val aNormal = server("a-normal.example").withDisplayName("Германия")
        val aMobile = server("a-mobile.example").withDisplayName("Обход LTE · Германия")
        val bMobile = server("b-mobile.example").withDisplayName("Обход LTE · Финляндия")
        val local = server("local.example").withDisplayName("LTE запасной")
        val aRows = listOf(SubscriptionServerRow.Node(aNormal), SubscriptionServerRow.Node(aMobile))
        val bRows = listOf(SubscriptionServerRow.Node(bMobile))
        val a = openedHomeAutoScope("a", aRows, true, listOf(local))!!
        assertEquals("a", a.subscriptionUrl)
        assertTrue(a.filterByUpstream)
        assertEquals(setOf(aNormal.identity), a.candidatesFor(AutoUpstream.WIFI).keys)
        assertEquals(setOf(aMobile.identity), a.candidatesFor(AutoUpstream.CELLULAR).keys)
        assertFalse(bMobile.identity in a.identities)
        assertFalse(local.identity in a.identities)
        val b = openedHomeAutoScope("b", bRows, true, listOf(local))!!
        assertEquals(setOf(bMobile.identity), b.candidatesFor(AutoUpstream.CELLULAR).keys)
        assertTrue(b.candidatesFor(AutoUpstream.WIFI).isEmpty())
    }

    @Test fun collapsedSubscriptionsNeverBecomeGlobalAutoAndStandaloneOnlyStillWorks() {
        val local = server("local.example").withDisplayName("Обход LTE")
        assertNull(openedHomeAutoScope(null, null, true, listOf(local)))
        val standalone = openedHomeAutoScope(null, null, false, listOf(local))!!
        assertEquals(setOf(local.identity), standalone.candidatesFor(AutoUpstream.CELLULAR).keys)
    }
}
