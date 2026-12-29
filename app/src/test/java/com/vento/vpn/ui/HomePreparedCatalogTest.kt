package com.vento.vpn.ui

import com.vento.vpn.core.profile.*
import org.junit.Assert.*
import org.junit.Test

class HomePreparedCatalogTest {
    private fun profile(host: String, title: String): VpnProfile =
        VlessVpnProfile(VlessUriParser.parse("vless://123e4567-e89b-12d3-a456-426614174000@$host:443?security=tls#$title"))

    @Test fun providerSortIsDefaultButEveryExplicitLocalChoiceWins() {
        assertEquals(0, effectiveHomeSubscriptionSort(null, null))
        assertEquals(1, effectiveHomeSubscriptionSort(null, 1))
        assertEquals(2, effectiveHomeSubscriptionSort(null, 2))
        assertEquals(0, effectiveHomeSubscriptionSort(null, 0))
        assertEquals(0, effectiveHomeSubscriptionSort(null, 3))
        assertEquals(0, effectiveHomeSubscriptionSort(null, "2"))
        for (local in 0..3) for (provider in 0..2) {
            assertEquals(local, effectiveHomeSubscriptionSort(local, provider))
        }
        assertEquals(2, effectiveHomeSubscriptionSort(-1, 2))
    }

    @Test fun trafficUsesProviderZeroAsUnlimitedAndDoesNotInventMissingUsage() {
        assertEquals("нет данных провайдера", providerTrafficLabel(null, null, null))
        assertEquals("лимит: ∞", providerTrafficLabel(null, null, 0L))
        assertEquals("${formatTrafficBytes(1024L)} / ∞", providerTrafficLabel(512L, 512L, 0L))
        assertEquals("${formatTrafficBytes(1024L)} · лимит не указан", providerTrafficLabel(0L, 1024L, null))
        assertEquals("${formatTrafficBytes(1024L)} / ${formatTrafficBytes(2048L)}", providerTrafficLabel(0L, 1024L, 2048L))
    }

    @Test fun ordinaryViewReusesPreparedRowsAndFilteredViewKeepsProviderSemantics() {
        val a = profile("one.example", "Germany")
        val b = profile("two.example", "LTE-France")
        val profiles = listOf(a, b)
        val identities = profiles.mapTo(hashSetOf()) { it.identity }
        val lteGroup = SingBoxConfigImporter.Group("lte-doc", "LTE France", "xray-config:single",
            listOf(b.identity), b.identity)
        val groups = listOf(lteGroup)
        val presentation = subscriptionListPresentation(profiles, groups, true, identities)
        val order = encodeProviderOrder(listOf("fixture-a" to a, "fixture-b" to b),
            listOf(providerGroupOrderToken("lte-doc"), a.identity))
        val rows = logicalSubscriptionRows(profiles, presentation, order)
        val scope = openedHomeAutoScope("source", rows, true, emptyList())!!
        val source = HomePreparedSource("source", "key", profiles, groups, presentation, rows, order, 0,
            "Provider", emptyMap(), identities, scope)

        // The common Home path does no new Group/JSON/sort work when returning from another tab.
        assertSame(source.orderedProviderRows, homePreparedRows(source, 0, false, "", emptyMap()))
        assertEquals(listOf("group:lte-doc", "node:${a.identity}"), source.providerRows.map { it.key })
        assertEquals(listOf("group:lte-doc", "node:${a.identity}"), source.orderedProviderRows.map { it.key })
        assertEquals(2, source.logicalTotal)
        assertTrue(rows.first() is SubscriptionServerRow.Auto)
        val filtered = homePreparedRows(source, 0, false, "LTE", emptyMap())
        assertEquals(1, filtered.size)
        assertTrue(filtered.single() is SubscriptionServerRow.Auto)
        assertEquals(setOf(b.identity), source.autoScope.candidatesFor(AutoUpstream.CELLULAR).keys)
        assertEquals(setOf(a.identity), source.autoScope.candidatesFor(AutoUpstream.WIFI).keys)
        assertEquals(listOf("node:${a.identity}", "node:${b.identity}"), homePreparedRows(source, 0, true, "", emptyMap()).map { it.key })
        val fastLte = mapOf(a.identity to "180 ms", b.identity to "2 ms")
        assertEquals(listOf("node:${a.identity}", "group:lte-doc"), homePreparedRows(source, 2, false, "", fastLte).map { it.key })
    }

    @Test fun mixedFeedKeepsMobileRowsTogetherAcrossViewsAndWhilePingIsPending() {
        val profiles = listOf("France", "LTE1", "Berlin", "LTE-2", "Poland", "ЛТЕ3").mapIndexed { i, name ->
            profile("host$i.example", "node").withDisplayName(name)
        }
        val ids = profiles.mapTo(hashSetOf()) { it.identity }
        val presentation = subscriptionListPresentation(profiles, emptyList(), true, ids)
        val rows = logicalSubscriptionRows(profiles, presentation)
        val scope = openedHomeAutoScope("source", rows, true, emptyList())!!
        val source = HomePreparedSource("source", "key", profiles, emptyList(), presentation, rows,
            null, 0, "Provider", emptyMap(), ids, scope)
        assertEquals(rows, homePreparedRows(source, 0, false, "", emptyMap()))
        for (flat in listOf(false, true)) for (sort in listOf(3, 2)) {
            val result = homePreparedRows(source, sort, flat, "", emptyMap())
            assertEquals(listOf(0,2,4,1,3,5).map { rows[it].key }, result.map { it.key })
        }
        assertFalse(isCellularServerLabel("filter"))
    }

    @Test fun expiryDoesNotRoundAnExpiredSubscriptionBackToToday() {
        assertEquals("срок истёк", remainingSubscriptionTime(-1))
        assertEquals("срок истёк", remainingSubscriptionTime(0))
        assertEquals("осталось 1 мин", remainingSubscriptionTime(30))
        assertEquals("осталось 23 ч", remainingSubscriptionTime(86399))
        assertEquals("осталось 1 дн.", remainingSubscriptionTime(86400))
    }

    @Test fun sortingUsesThePublishedRowAndDoesNotChangeInternalGroupSelection() {
        val a = profile("one.example", "AAA")
        val b = profile("two.example", "BBB")
        val c = profile("three.example", "CCC")
        val profiles = listOf(a,b,c)
        val ids = profiles.mapTo(hashSetOf()) { it.identity }
        val group = SingBoxConfigImporter.Group("my-auto", "Zurich", "urltest",
            listOf(c.identity, a.identity), null)
        val groups = listOf(group)
        val presentation = subscriptionListPresentation(profiles, groups, true, ids)
        val rows = logicalSubscriptionRows(profiles, presentation)
        val scope = openedHomeAutoScope("source", rows, true, emptyList())!!
        val source = HomePreparedSource("source", "key", profiles, groups, presentation, rows,
            null, 0, "Provider", emptyMap(), ids, scope)
        val catalog = HomePreparedCatalog(HomeCatalogRequest(profiles, listOf("source"), 0, 0, true),
            mapOf("source" to source), emptyList(), null)
        assertEquals("source" to "group:my-auto", catalog.selectedPublishedRow(c.identity, "source", "Zurich"))
        assertEquals("source" to "node:${b.identity}", catalog.selectedPublishedRow(b.identity, null, null))
        assertNull(catalog.selectedPublishedRow("missing", null, null))
        for (sort in listOf(1, 2)) {
            val result = homePreparedRows(source, sort, false, "",
                mapOf(a.identity to "30 ms", b.identity to "70 ms", c.identity to "10 ms"))
            assertEquals(listOf("node:${b.identity}", "group:my-auto"), result.map { it.key })
            assertEquals(a.identity, (result.last() as SubscriptionServerRow.Auto).presented.primaryMember()?.identity)
        }
    }
    @Test fun hiddenMemberWithoutSavedSourceUsesSameLogicalTitleAsHighlightedRow() {
        val hidden = profile("hidden.example", "internal-wire-2")
        val normal = profile("normal.example", "France")
        val profiles = listOf(hidden, normal)
        val ids = profiles.mapTo(hashSetOf()) { it.identity }
        val group = SingBoxConfigImporter.Group("auto-lte", "АВТО-LTE", "urltest", listOf(hidden.identity), hidden.identity)
        val presentation = subscriptionListPresentation(profiles, listOf(group), true, ids)
        val rows = logicalSubscriptionRows(profiles, presentation)
        val source = HomePreparedSource("source", "key", profiles, listOf(group), presentation, rows,
            null, 0, "Provider", emptyMap(), ids, openedHomeAutoScope("source", rows, true, emptyList())!!)
        val catalog = HomePreparedCatalog(HomeCatalogRequest(profiles, listOf("source"), 0, 0, true),
            mapOf("source" to source), emptyList(), null)
        val selection = catalog.selectedPublishedRow(hidden.identity, null, null)
        assertEquals("source" to "group:auto-lte", selection)
        assertEquals("АВТО-LTE", catalog.publishedSelectionTitle(selection))
        assertEquals("France", catalog.publishedSelectionTitle(catalog.selectedPublishedRow(normal.identity, null, null)))
        assertNull(catalog.publishedSelectionTitle(null))
    }
}
