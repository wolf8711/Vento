package com.vento.vpn.core.profile

internal const val LOCAL_SERVER_SOURCE = "local"

/** A persisted subscription is a source, not a second connection identity. */
internal data class ServerBrowserSource(
    val id: String,
    val url: String,
    val title: String,
    val storedIds: Set<String>,
    val encodedNames: String?,
    val encodedOrder: String?
)

internal data class ServerBrowserEntry(
    val profile: VpnProfile,
    val sourceId: String,
    val sourceUrl: String?,
    val sourceTitle: String
) {
    val key: String get() = "$sourceId:${profile.identity}"
}

/** Each subscription gets its own display name and order; unrelated local nodes are retained. */
internal fun serverBrowserEntries(
    profiles: List<VpnProfile>,
    sources: List<ServerBrowserSource>
): List<ServerBrowserEntry> {
    val current = profiles.mapTo(hashSetOf()) { it.identity }
    val seen = hashSetOf<String>()
    val entries = sources.flatMap { source ->
        profilesForSubscription(profiles, source.storedIds, source.encodedNames, source.encodedOrder, current)
            .map { profile ->
                seen.add(profile.identity)
                ServerBrowserEntry(profile, source.id, source.url, source.title)
            }
    }
    return entries + profiles.filterNot { it.identity in seen }
        .map { ServerBrowserEntry(it, LOCAL_SERVER_SOURCE, null, "Отдельные серверы") }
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
            needle.isEmpty() || row.profile.name.contains(needle, ignoreCase = true) ||
                row.profile.server.contains(needle, ignoreCase = true) ||
                row.profile.protocol.contains(needle, ignoreCase = true) ||
                row.profile.description?.contains(needle, ignoreCase = true) == true ||
                row.sourceTitle.contains(needle, ignoreCase = true)
            )
    }
    return when (sortMode) {
        1 -> filtered.sortedBy { it.profile.name.lowercase() }
        2 -> filtered.sortedBy { pings[it.profile.identity]?.substringBefore(" ")?.toLongOrNull() ?: Long.MAX_VALUE }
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
