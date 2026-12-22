package com.vento.vpn.ui

import org.junit.Assert.*
import org.junit.Test

class HomeScrollPlanTest {
    private val source = HomeScrollSectionKeys("provider", (1..34).map { "row:$it" })
    private val collapsed = HomeScrollSectionKeys("other", emptyList())
    private val local = HomeScrollSectionKeys("standalone", (1..100).map { "row:$it" })

    @Test fun combinedModeKeepsAllProviderRowsInOrderWithSubscriptionAndLocalRows() {
        val entries = homeScrollEntries(false, listOf(source, collapsed), local)
        val nonGaps = entries.filter { it.kind != HomeScrollKind.GAP }
        assertEquals(HomeScrollKind.TOP, nonGaps[0].kind)
        assertEquals(HomeScrollKind.SUBSCRIPTIONS_HEADING, nonGaps[1].kind)
        assertEquals(HomeScrollKind.SECTION_HEADER, nonGaps[2].kind)
        assertEquals(source.rows.indices.toList(), nonGaps.filter {
            it.kind == HomeScrollKind.SERVER && it.sectionIndex == 0
        }.map { it.rowIndex })
        // A collapsed subscription follows the very last provider row, not a 32-row viewport.
        assertEquals(HomeScrollKind.SERVER, nonGaps[36].kind)
        assertEquals(33, nonGaps[36].rowIndex)
        assertEquals(HomeScrollKind.SECTION_HEADER, nonGaps[37].kind)
        assertEquals(1, nonGaps[37].sectionIndex)
        assertEquals(100, entries.count { it.kind == HomeScrollKind.SERVER && it.sectionIndex == 2 })
        assertEquals(entries.size, entries.map { it.key }.toSet().size)
        assertFalse(entries.any { it.kind == HomeScrollKind.SUBSCRIPTIONS_BLOCK })
    }

    @Test fun largeListsNeverSwitchToSeparateScrollAutomatically() {
        val large = HomeScrollSectionKeys("large", (1..1000).map { "n:$it" })
        val entries = homeScrollEntries(false, listOf(large), null)
        assertEquals(1000, entries.count { it.kind == HomeScrollKind.SERVER })
        assertEquals(999, entries.last().rowIndex)
        assertFalse(entries.any { it.kind == HomeScrollKind.SUBSCRIPTIONS_BLOCK })
    }

    @Test fun separateModeOnlyUsesBoundedBlocks() {
        val entries = homeScrollEntries(true, listOf(source, collapsed), local)
        assertEquals(1, entries.count { it.kind == HomeScrollKind.SUBSCRIPTIONS_BLOCK })
        assertEquals(1, entries.count { it.kind == HomeScrollKind.SECTION_HEADER })
        assertEquals(2, entries.first { it.kind == HomeScrollKind.SECTION_HEADER }.sectionIndex)
        assertFalse(entries.any { it.kind == HomeScrollKind.SERVER })
    }

    @Test fun standaloneOnlyAndEmptyHomeHaveValidPlans() {
        assertEquals(listOf(HomeScrollKind.TOP), homeScrollEntries(false, emptyList(), null).map { it.kind })
        val entries = homeScrollEntries(false, emptyList(), local)
        assertFalse(entries.any { it.kind == HomeScrollKind.SUBSCRIPTIONS_HEADING })
        assertEquals(100, entries.count { it.kind == HomeScrollKind.SERVER })
    }
}
