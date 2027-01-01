package com.vento.vpn.core.profile

internal const val LOCAL_SERVER_SOURCE = "local"

/** A persisted subscription is a source, not a second connection identity. */
internal data class ServerBrowserSource(
    val id: String,
    val url: String,
    val title: String,
    val storedIds: Set<String>,
    val encodedNames: String?,
    val encodedOrder: String?,
    val encodedGroups: String? = null,
    val encodedManualChoices: String? = null
)

internal data class ServerBrowserEntry(
    val profile: VpnProfile?,
    val sourceId: String,
    val sourceUrl: String?,
    val sourceTitle: String,
    val logicalGroup: PresentedSubscriptionGroup? = null,
    val cellular: Boolean = false
) {
    val key: String get() = "$sourceId:" + (logicalGroup?.let { "group:${it.group.tag}" } ?: requireNotNull(profile).identity)
    val title: String get() = logicalGroup?.group?.name ?: requireNotNull(profile).name
    val protocolHint: String? get() = profile?.protocol ?: logicalGroup?.group?.protocolHint
    val favoriteId: String by lazy { sha256ProfileHex(key) }
}

/** Each subscription gets its own display name and order; unrelated local nodes are retained. */
internal fun serverBrowserEntries(
    profiles: List<VpnProfile>,
    sources: List<ServerBrowserSource>
): List<ServerBrowserEntry> {
    val current = profiles.mapTo(hashSetOf()) { it.identity }
    val seen = hashSetOf<String>()
    val entries = sources.flatMap { source ->
        val members = profilesForSubscription(profiles, source.storedIds, source.encodedNames, source.encodedOrder, current)
        seen.addAll(members.map { it.identity })
        val groups = SingBoxConfigImporter.decodeGroups(source.encodedGroups)
        val rows = logicalSubscriptionRows(members, subscriptionListPresentation(members, groups, true, current, ManualSelectorChoices.decode(source.encodedManualChoices), source.storedIds), source.encodedOrder)
        browserRows(rows, source.id, source.url, source.title)
    }
    return entries + profiles.filterNot { it.identity in seen || isSectionHeaderTitle(it.name) }
        .map { ServerBrowserEntry(it, LOCAL_SERVER_SOURCE, null, "Отдельные серверы", cellular = it.hasMobileLabel()) }

}

internal fun browserRows(rows: List<SubscriptionServerRow>, id: String, url: String, title: String): List<ServerBrowserEntry> =
    networkMarkedRows(rows).filterNot { it.row.isSectionMarker() }.mapNotNull { marked ->
            when(val row = marked.row) {
                is SubscriptionServerRow.Node -> ServerBrowserEntry(row.profile, id, url, title, cellular = marked.mobile)
                is SubscriptionServerRow.Auto -> {
                    val primary = row.presented.primaryMember()
                    if (primary == null && !row.presented.group.isUnavailable() && !row.presented.isManualSelector) null
                    else ServerBrowserEntry(primary?.withDisplayName(row.presented.group.name), id, url, title, row.presented, marked.mobile)
                }
            }
        }

internal val ServerBrowserEntry.automatic: Boolean get() = logicalGroup?.group?.isAutomatic() == true
internal val ServerBrowserEntry.manualSelector: Boolean get() = logicalGroup?.isManualSelector == true
internal val ServerBrowserEntry.unavailable: Boolean get() = logicalGroup?.group?.isUnavailable() == true
internal val ServerBrowserEntry.probeIds: Set<String> get() =
    if (unavailable) emptySet() else if (automatic || manualSelector) logicalGroup!!.members.mapTo(linkedSetOf()) { it.identity } else setOfNotNull(profile?.identity)

internal fun browserSelection(
    entries: List<ServerBrowserEntry>, id: String?, url: String?, title: String?
): String? {
    if (id == null) return null
    val candidates = entries.filter { row ->
        if (row.unavailable) false else if (row.automatic) row.logicalGroup!!.members.any { it.identity == id }
        else row.profile?.identity == id
    }
    val scoped = candidates.filter { it.sourceUrl == url }.ifEmpty { candidates }
    return (scoped.firstOrNull { it.title == title } ?: scoped.firstOrNull { !it.automatic }
        ?: scoped.firstOrNull())?.key
}

internal fun filterServerBrowserEntries(
    entries: List<ServerBrowserEntry>,
    sourceId: String?,
    query: String,
    sortMode: Int,
    pings: Map<String, String>
): List<ServerBrowserEntry> {
    val needle = query.trim()
    val filtered = entries.filter { row ->
        (sourceId == null || row.sourceId == sourceId) && (
            needle.isEmpty() || row.title.contains(needle, ignoreCase = true) ||
                row.profile?.server?.contains(needle, ignoreCase = true) == true ||
                row.protocolHint?.contains(needle, ignoreCase = true) == true ||
                row.logicalGroup?.group?.description?.contains(needle, ignoreCase = true) == true ||
                ((row.automatic || row.manualSelector) && row.logicalGroup!!.members.any { member ->
                    member.name.contains(needle, true) || member.server.contains(needle, true) || member.protocol.contains(needle, true)
                }) ||
                (row.logicalGroup == null && row.profile?.description?.contains(needle, ignoreCase = true) == true) ||
                row.sourceTitle.contains(needle, ignoreCase = true)
            )
    }
    fun latency(row: ServerBrowserEntry): Long? =
        if (row.automatic || row.unavailable) null else row.profile?.identity?.let(pings::get)?.substringBefore(" ")?.toLongOrNull()?.takeIf { it > 0 }
    return when (sortMode) {
        1 -> filtered.sortedWith(compareBy<ServerBrowserEntry> { it.cellular }.thenBy { it.title.lowercase() })
        2 -> filtered.sortedWith(compareBy<ServerBrowserEntry> { it.cellular }.thenBy { latency(it) ?: Long.MAX_VALUE })
        3 -> filtered.sortedBy { it.cellular }
        else -> filtered
    }
}

/** Browsing a folder must not select a different connection or reopen a collapsed folder. */
internal fun resolveExpandedSubscription(
    urls: List<String>,
    savedExpanded: String?,
    selectedSource: String?,
    allCollapsed: Boolean
): String? = if (allCollapsed) null else
    savedExpanded?.takeIf { it in urls } ?: selectedSource?.takeIf { it in urls } ?: urls.firstOrNull()
