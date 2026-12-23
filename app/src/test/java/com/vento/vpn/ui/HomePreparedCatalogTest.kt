package com.vento.vpn.ui

import com.vento.vpn.core.profile.*
import org.junit.Assert.*
import org.junit.Test

class HomePreparedCatalogTest {
    private fun profile(host: String, title: String): VpnProfile =
        VlessVpnProfile(VlessUriParser.parse("vless://123e4567-e89b-12d3-a456-426614174000@$host:443?security=tls#$title"))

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
        assertEquals(listOf("node:${a.identity}", "group:lte-doc"), source.orderedProviderRows.map { it.key })
        assertEquals(2, source.logicalTotal)
        assertTrue(rows.first() is SubscriptionServerRow.Auto)
        val filtered = homePreparedRows(source, 0, false, "LTE", emptyMap())
        assertEquals(1, filtered.size)
        assertTrue(filtered.single() is SubscriptionServerRow.Auto)
        assertEquals(setOf(b.identity), source.autoScope.candidatesFor(AutoUpstream.CELLULAR).keys)
        assertEquals(setOf(a.identity), source.autoScope.candidatesFor(AutoUpstream.WIFI).keys)
        assertEquals(listOf("node:${a.identity}", "node:${b.identity}"), homePreparedRows(source, 0, true, "", emptyMap()).map { it.key })
        val fastLte = mapOf(a.identity to "180 ms", b.identity to "2 ms")
        assertEquals(source.orderedProviderRows.map { it.key }, homePreparedRows(source, 2, false, "", fastLte).map { it.key })
    }
}
