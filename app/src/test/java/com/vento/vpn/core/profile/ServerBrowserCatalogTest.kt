package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test

class ServerBrowserCatalogTest {
    private val uuid = "123e4567-e89b-12d3-a456-426614174000"
    private val first = VpnShareLinkParser.parse("vless://$uuid@one.example:443#North%20full%20name")
    private val second = VpnShareLinkParser.parse("vless://$uuid@two.example:443#South%20full%20name")
    private val local = VpnShareLinkParser.parse("vless://$uuid@local.example:443#Local")

    @Test fun allServersRetainSourceLabelsProviderOrderAndLocalProfiles() {
        val firstEntries = listOf("" to first, "" to second)
        val otherName = first.withDisplayName("LTE from second provider")
        val secondEntries = listOf("" to otherName)
        val rows = serverBrowserEntries(
            listOf(second, otherName, local),
            listOf(
                ServerBrowserSource("a", "https://a.example/sub", "Provider A",
                    firstEntries.map { it.second.identity }.toSet(),
                    encodeSubscriptionProfileNames(firstEntries), encodeProviderOrder(firstEntries)),
                ServerBrowserSource("b", "https://b.example/sub", "Provider B",
                    setOf(first.identity), encodeSubscriptionProfileNames(secondEntries),
                    encodeProviderOrder(secondEntries))
            )
        )
        assertEquals(listOf("North full name", "South full name", "LTE from second provider", "Local"), rows.map { it.profile.name })
        assertEquals(4, rows.map { it.key }.distinct().size)
        assertEquals(3, rows.map { it.profile.identity }.distinct().size)
        assertEquals(listOf("North full name", "South full name"), filterServerBrowserEntries(rows, "a", "", 0, emptyMap()).map { it.profile.name })
        assertEquals(listOf("LTE from second provider"), filterServerBrowserEntries(rows, null, "LTE", 0, emptyMap()).map { it.profile.name })
        assertEquals(listOf("Local"), filterServerBrowserEntries(rows, LOCAL_SERVER_SOURCE, "", 0, emptyMap()).map { it.profile.name })
        assertEquals(listOf("South full name", "North full name", "Local", "LTE from second provider"),
            filterServerBrowserEntries(rows, null, "", 2, mapOf(second.identity to "15 ms")).map { it.profile.name })
        assertEquals(rows.sortedBy { it.cellular }, filterServerBrowserEntries(rows, null, "", 2, emptyMap()))
    }

    @Test fun providerOrderIsExactAndExplicitSortsKeepLteTogether() {
        val ordinaryA = first.withDisplayName("Z Germany")
        val ordinaryB = second.withDisplayName("A France")
        val mobileA = VpnShareLinkParser.parse("socks5://mobile-a.example:1080#LTE%20Belgium")
        val mobileB = VpnShareLinkParser.parse("socks5://mobile-b.example:1080#LTE%20Austria")
        val published = listOf(ordinaryA, mobileA, ordinaryB, mobileB)
        val pairs = published.map { "" to it }
        val source = ServerBrowserSource("a", "https://a.example/sub", "Provider",
            published.map { it.identity }.toSet(), encodeSubscriptionProfileNames(pairs), encodeProviderOrder(pairs))
        val rows = serverBrowserEntries(published, listOf(source))
        assertEquals(published.map { it.name }, rows.map { it.profile.name })
        assertEquals(listOf(false, true, false, true), rows.map { it.cellular })
        assertEquals(rows, filterServerBrowserEntries(rows, null, "", 0, emptyMap()))
        for (mode in listOf(3, 2)) {
            assertEquals(listOf(ordinaryA, ordinaryB, mobileA, mobileB).map { it.name },
                filterServerBrowserEntries(rows, null, "", mode, emptyMap()).map { it.profile.name })
        }
        val alpha = filterServerBrowserEntries(rows, "a", "", 1, emptyMap())
        assertEquals(listOf(ordinaryB, ordinaryA, mobileB, mobileA).map { it.name }, alpha.map { it.profile.name })
        val fastMobile = mapOf(mobileA.identity to "1 ms", ordinaryB.identity to "50 ms", ordinaryA.identity to "90 ms", mobileB.identity to "2 ms")
        val ping = filterServerBrowserEntries(rows, "a", "", 2, fastMobile)
        assertEquals(listOf(ordinaryB, ordinaryA, mobileA, mobileB).map { it.name }, ping.map { it.profile.name })
    }

    @Test fun browsingAndClosingAreIndependentOfSelectedConnection() {
        val urls = listOf("https://a.example/sub", "https://b.example/sub")
        assertEquals(urls[1], resolveExpandedSubscription(urls, urls[1], urls[0], false))
        assertNull(resolveExpandedSubscription(urls, urls[1], urls[0], true))
        assertEquals(urls[0], resolveExpandedSubscription(urls, "deleted", urls[0], false))
        assertNull(resolveExpandedSubscription(emptyList(), null, null, false))
    }

    @Test fun autoIsOneRowWithItsOwnFavoriteAndOnlyItsOwnPingTargets() {
        val group = SingBoxConfigImporter.Group("g", "AUTO", "selector", listOf(first.identity, second.identity), first.identity)
        val rows = browserRows(listOf(
            SubscriptionServerRow.Auto(PresentedSubscriptionGroup(group, listOf(first, second))),
            SubscriptionServerRow.Node(first), SubscriptionServerRow.Node(local)
        ), "source", "url", "Provider")
        assertEquals(3, rows.size)
        assertEquals(3, rows.map { it.favoriteId }.distinct().size)
        assertEquals(setOf(first.identity, second.identity), rows.first().probeIds)
        assertEquals(setOf(first.identity), rows[1].probeIds)
        assertEquals(rows[1].key, browserSelection(rows, first.identity, "url", first.name))
        assertEquals(rows.first().key, browserSelection(rows, second.identity, "url", "AUTO"))
        assertEquals(listOf(rows.first()), filterServerBrowserEntries(rows, null, "South", 0, emptyMap()))
        assertEquals(rows[1], filterServerBrowserEntries(rows, null, "", 2, mapOf(first.identity to "18 мс")).first())
    }
}
