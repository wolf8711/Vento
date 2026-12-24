package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ProviderJsonDocumentRowsTest {
    private val uuid = "123e4567-e89b-12d3-a456-426614174000"

    private fun vless(tag: String, host: String) = JSONObject("""
      {"protocol":"vless","tag":"$tag","settings":{"vnext":[{"address":"$host","port":443,"users":[{"id":"$uuid","encryption":"none"}]}]}}
    """.trimIndent())

    private fun hysteria(tag: String, host: String) = JSONObject("""
      {"protocol":"hysteria","tag":"$tag","settings":{"address":"$host","port":443,"version":2},
        "streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"auth":"fixture-password"}}}
    """.trimIndent())

    private fun document(name: String, vararg out: JSONObject, description: String? = null): JSONObject =
        JSONObject().put("remarks", name).put("outbounds", JSONArray(out.toList())).apply {
            description?.let { put("meta", JSONObject().put("serverDescription", it)) }
        }

    @Test fun realProviderStyleJsonArrayKeepsExactlyOneOrderedRowPerDocument() {
        // Sanitized imitation of the user's provider screenshot: names and order,
        // never the user's addresses, passwords or subscription URLs.
        val expected = listOf(
            "🇪🇺 🚀 Автовыбор · Самый быстрый", "🇫🇮 Финляндия #2", "🇫🇮 Финляндия #3", "🇵🇱 Польша #2",
            "🇩🇪 Германия #1", "🇩🇪 Германия #2", "🇩🇪 Германия #3", "🇸🇪 Швеция #1", "🇸🇪 Швеция #2",
            "🇪🇪 Эстония", "🇳🇱 Нидерланды #1", "🇳🇱 Нидерланды #2", "🇫🇷 Франция", "🇪🇸 Испания",
            "🇬🇧 Великобритания", "🇨🇭 Швейцария", "🇳🇴 Норвегия", "🇱🇻 Латвия", "🇹🇷 Турция",
            "🇺🇸 США #1", "🇺🇸 США #2", "🇨🇦 Канада", "🇰🇿 Казахстан", "🇯🇵 Япония", "🇸🇬 Сингапур",
            "🇳🇬 Нигерия", "🇷🇺 Россия · сайты РФ", "▼ Белые списки / когда глушат ▼",
            "🇪🇪 Обход LTE · Эстония", "🇩🇪 Обход LTE · Германия", "🇫🇮 Обход LTE · Финляндия",
            "🇳🇱 Обход LTE · Нидерланды", "🇷🇺 Обход LTE · сайты РФ", "▲ Только мобильный интернет ▲"
        )
        val input = JSONArray().put(document(expected.first(),
            hysteria("proxy-1", "auto-one.example"), hysteria("proxy-2", "auto-two.example"),
            vless("auto-cdn-wire-1-", "internal-one.example"), vless("auto-cdn-wire-2-", "internal-two.example"),
            description = "Подбирает лучший сервер сам"))
        expected.drop(1).forEachIndexed { index, name ->
            // Two different logical documents intentionally share one physical profile.
            val endpoint = if (index == 1) "same.example" else if (index == 0) "same.example" else "node-$index.example"
            input.put(document(name, if (name.contains("LTE") || name.contains("Польша")) vless("proxy", endpoint) else hysteria("proxy", endpoint)))
        }
        val parsed = VpnSubscriptionParser.parseDetailed(input.toString())
        val encoded = encodeProviderOrder(parsed.entries, parsed.providerOrder)
        val physical = inProviderOrder(parsed.entries.map { it.second }.reversed(), encoded)
        val presentation = subscriptionListPresentation(physical, parsed.groups, true)
        val rows = logicalSubscriptionRows(physical, presentation, encoded)
        assertEquals(expected, rows.map {
            when (it) {
                is SubscriptionServerRow.Auto -> it.presented.group.name
                is SubscriptionServerRow.Node -> it.profile.name
            }
        })
        assertEquals(rows, orderNetworkRows(rows))
        assertTrue(presentation.rootProfiles.isEmpty())
        val auto = (rows.first() as SubscriptionServerRow.Auto).presented
        assertTrue(auto.group.isAutomatic())
        assertEquals("Подбирает лучший сервер сам", auto.group.description)
        assertEquals(auto.group.description, SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups)).first().description)
        assertEquals(4, auto.members.size)
        assertEquals("Hysteria2", auto.primaryMember()?.protocol)
        assertEquals(2, presentation.groups.count { it.group.isHeader() })
        assertTrue(presentation.groups.filter { it.group.name.contains("Обход LTE") }.all { !it.group.isAutomatic() })
        assertFalse(presentation.groups.any { it.group.name.contains("Подбирает лучший") || it.group.name.startsWith("auto-cdn-wire") })
        // Main AUTO follows the provider's actual LTE section without changing row order.
        val scope = globalAutoScope(mapOf("fixture" to rows), emptyList())
        val mobileIds = presentation.groups.filter { it.group.name.contains("Обход LTE") }
            .mapNotNull { it.primaryMember()?.identity }.toSet()
        assertEquals(5, mobileIds.size)
        assertEquals(mobileIds, scope.candidatesFor(AutoUpstream.CELLULAR).keys)
        assertTrue(scope.candidatesFor(AutoUpstream.WIFI).keys.intersect(mobileIds).isEmpty())
        assertTrue(auto.members.all { it.identity in scope.candidatesFor(AutoUpstream.WIFI) })
        // Search and global catalog must keep the same logical rows, not unpack AUTO.
        val found = filterSubscriptionPresentation(presentation, "Обход LTE")
        assertEquals(5, found.groups.size)
        assertTrue(found.rootProfiles.isEmpty())
        val source = ServerBrowserSource("a", "https://fixture.example/sub", "Fixture",
            physical.map { it.identity }.toSet(), encodeSubscriptionProfileNames(parsed.entries), encoded,
            SingBoxConfigImporter.encodeGroups(parsed.groups))
        val catalog = serverBrowserEntries(physical, listOf(source))
        assertEquals(expected.filterNot(::isSectionHeaderTitle), catalog.map { it.profile.name })
    }

    @Test fun eachProviderDocumentKeepsOwnDescriptionEvenWithSharedEndpoint() {
        val first = document("France", vless("proxy", "shared.example"), description = "Инструкция\nстрока 2")
        val second = document("LTE France", vless("proxy", "shared.example"), description = "Только мобильная сеть")
        val parsed = VpnSubscriptionParser.parseDetailed(JSONArray().put(first).put(second).toString())
        assertEquals(1, parsed.entries.size)
        val groups = SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(parsed.groups))
        assertEquals(listOf("France", "LTE France"), groups.map { it.name })
        assertEquals(listOf("Инструкция\nстрока 2", "Только мобильная сеть"), groups.map { it.description })
    }

    @Test fun descriptionNeverReplacesMissingAuthoritativeTitleWithInstruction() {
        val raw = "vless://$uuid@fallback.example:443#NoName?serverDescription=" +
            java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("Подбирает лучший сервер сам".toByteArray())
        val profile = VpnShareLinkParser.parse(raw)
        assertEquals("fallback.example", profile.name)
        assertEquals("Подбирает лучший сервер сам", profile.description)
    }

    @Test fun explicitBalancerHidesServiceOutboundsThatAreNotCandidates() {
        val config = document("AUTO", hysteria("proxy-one", "one.example"), vless("auto-cdn-wire-1-", "helper.example"))
            .put("routing", JSONObject("""{"balancers":[{"tag":"bal","selector":["proxy"]}]}"""))
        val parsed = VpnSubscriptionParser.parseDetailed(config.toString())
        val physical = parsed.entries.map { it.second }
        val presentation = subscriptionListPresentation(physical, parsed.groups, true)
        assertTrue(presentation.rootProfiles.isEmpty())
        assertEquals(1, presentation.groups.single().members.size)
        assertEquals(listOf("one.example"), selectableSubscriptionProfiles(presentation).map { it.server })
    }
}
