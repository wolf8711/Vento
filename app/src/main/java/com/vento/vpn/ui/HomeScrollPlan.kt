package com.vento.vpn.ui

internal data class HomeScrollSectionKeys(val id: String, val rows: List<String>)

internal enum class HomeScrollKind { TOP, SUBSCRIPTIONS_HEADING, SUBSCRIPTIONS_BLOCK, SECTION_HEADER, SERVER, GAP }

internal data class HomeScrollEntry(
    val key: String,
    val kind: HomeScrollKind,
    val sectionIndex: Int = -1,
    val rowIndex: Int = -1
)

/**
 * The user's preference alone determines the scroll topology, never the number of servers.
 * Combined mode emits each visible server as a sibling of the subscription headers.
 * Separate mode keeps the bounded, independently scrollable subscription block.
 */
internal fun homeScrollEntries(
    separate: Boolean,
    subscriptions: List<HomeScrollSectionKeys>,
    standalone: HomeScrollSectionKeys?
): List<HomeScrollEntry> = buildList {
    add(HomeScrollEntry("top", HomeScrollKind.TOP))
    if (subscriptions.isNotEmpty()) {
        add(HomeScrollEntry("gap:top", HomeScrollKind.GAP))
        if (separate) {
            add(HomeScrollEntry("subscriptions:block", HomeScrollKind.SUBSCRIPTIONS_BLOCK))
        } else {
            add(HomeScrollEntry("subscriptions:heading", HomeScrollKind.SUBSCRIPTIONS_HEADING))
        }
    }

    val sections = subscriptions + listOfNotNull(standalone)
    sections.forEachIndexed { index, section ->
        if (separate && index < subscriptions.size) return@forEachIndexed
        val prefix = "section:${section.id.length}:${section.id}"
        add(HomeScrollEntry("$prefix:gap", HomeScrollKind.GAP))
        add(HomeScrollEntry("$prefix:header", HomeScrollKind.SECTION_HEADER, index))
        if (!separate) {
            section.rows.forEachIndexed { rowIndex, rowKey ->
                add(HomeScrollEntry("$prefix:row:$rowKey", HomeScrollKind.SERVER, index, rowIndex))
            }
        }
    }
}
