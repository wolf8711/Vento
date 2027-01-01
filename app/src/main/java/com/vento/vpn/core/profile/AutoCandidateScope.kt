package com.vento.vpn.core.profile

/** Actual non-VPN upstream, not whether a radio happens to be enabled or metered. */
enum class AutoUpstream { WIFI, CELLULAR, OTHER, UNAVAILABLE }

internal fun autoUpstreamFromTransports(internet: Boolean, vpn: Boolean, wifi: Boolean, cellular: Boolean): AutoUpstream = when {
    !internet || vpn -> AutoUpstream.UNAVAILABLE
    wifi -> AutoUpstream.WIFI
    cellular -> AutoUpstream.CELLULAR
    else -> AutoUpstream.OTHER
}

/**
 * Snapshot of eligible logical profiles and their source-local network categories.
 * One endpoint can be published by different sources under both categories.
 * An explicitly selected provider AUTO group remains scoped to that group.
 */
data class AutoCandidateChoice(val sourceUrl: String?, val title: String?)

/** Identity of an explicit provider row, independent of the leaf tried by AUTO.
 * The source key is carried separately. The token is not permission to start
 * a native group; it only fences the existing single-leaf startup path. */
data class ProviderAutoGroupTarget(val tag: String, val fingerprint: String) {
    override fun toString() = "ProviderAutoGroupTarget(redacted)"

    internal fun matches(encoded: String?, storedIds: Set<String>, candidate: String? = null): Boolean =
        runCatching {
            require(tag.isNotBlank() && fingerprint.matches(Regex("[0-9a-f]{64}")))
            val raw = org.json.JSONArray(requireNotNull(encoded))
            // A malformed duplicate with the same tag is ambiguous too.
            require((0 until raw.length()).count { raw.optJSONObject(it)?.opt("tag") == tag } == 1)
            val group = SingBoxConfigImporter.decodeGroups(encoded).single { it.tag == tag }
            require(group.isAutomatic() && group.memberTags.isNotEmpty())
            require(group.memberTags.distinct().size == group.memberTags.size)
            require(storedIds.containsAll(group.memberTags))
            require(candidate == null || candidate in group.memberTags)
            from(group) == this
        }.getOrDefault(false)

    companion object {
        internal fun from(group: SingBoxConfigImporter.Group): ProviderAutoGroupTarget =
            ProviderAutoGroupTarget(group.tag, sha256ProfileHex(SingBoxConfigImporter.encodeGroups(listOf(group))))
    }
}


data class AutoCandidateScope(
    val candidates: Map<String, AutoCandidateChoice>,
    val subscriptionUrl: String? = null,
    val ordinaryCandidates: Map<String, AutoCandidateChoice> = candidates,
    val cellularCandidates: Map<String, AutoCandidateChoice> = emptyMap(),
    val filterByUpstream: Boolean = subscriptionUrl == null,
    /** Explicit provider fallback is sequential, not a ping ranking. */
    val orderedFallback: Boolean = false,
    val providerGroup: ProviderAutoGroupTarget? = null
) {
    val identities: Set<String> get() = candidates.keys

    fun candidatesFor(upstream: AutoUpstream): Map<String, AutoCandidateChoice> = when {
        upstream == AutoUpstream.UNAVAILABLE -> emptyMap()
        !filterByUpstream -> candidates
        upstream == AutoUpstream.CELLULAR -> cellularCandidates.ifEmpty { if (subscriptionUrl != null) ordinaryCandidates else emptyMap() }
        else -> ordinaryCandidates
    }
}

// Use provider-facing labels, not the hostname, IP address or proxy protocol.
// Word boundaries must also work for Cyrillic and labels joined by hyphens.
private val cellularLabelPattern = Regex(
    "(?iu)(?<![\\p{L}\\p{N}])(?:lte[0-9]*|лте[0-9]*|4g|5g|cellular|mobile|бс|мобильн\\p{L}*|whitelists?|white[\\s_-]*lists?|бел\\p{L}*\\s+спис\\p{L}*)(?![\\p{L}\\p{N}])"
)

internal fun isCellularServerLabel(label: String?): Boolean =
    label != null && cellularLabelPattern.containsMatchIn(label)

internal fun VpnProfile.hasMobileLabel(): Boolean {
    if (!name.equals(server, true) && !isGenericProxyLabel(name) && isCellularServerLabel(name)) return true
    val hint = description?.trim()?.takeIf { it.length <= 64 } ?: return false
    // A general provider instruction such as "если мобильный не грузит — вниз LTE"
    // is not a tag assigning an ordinary server to the cellular group.
    val normalized = hint.lowercase()
    if (listOf("если", " if ", "не грузит", "не работает", "переключ", "обновите").any { normalized.contains(it) }) return false
    if (normalized.startsWith("if ")) return false
    return isCellularServerLabel(hint)
}

/** A marker is a label, not a selectable or pingable endpoint. */
internal fun SubscriptionServerRow.isSectionMarker(): Boolean = when (this) {
    is SubscriptionServerRow.Node -> isSectionHeaderTitle(profile.name)
    is SubscriptionServerRow.Auto -> presented.group.isHeader() || isSectionHeaderTitle(presented.group.name)
}

internal enum class SubscriptionNetworkSection { ORDINARY, MOBILE_START, MOBILE, MOBILE_END }

internal data class NetworkMarkedRow(val row: SubscriptionServerRow, val section: SubscriptionNetworkSection) {
    val mobile get() = section == SubscriptionNetworkSection.MOBILE
}

/** Interpret the original provider order before any UI sorting or filtering. */
internal fun networkMarkedRows(rows: List<SubscriptionServerRow>): List<NetworkMarkedRow> = buildList {
    var mobileSection = false
    for (row in rows) {
        val title = when (row) {
            is SubscriptionServerRow.Node -> row.profile.name
            is SubscriptionServerRow.Auto -> row.presented.group.name
        }
        if (row.isSectionMarker()) {
            val closing = sectionMarkerDirection(title) == '▲'
            val role = when {
                closing && (mobileSection || isCellularServerLabel(title)) -> SubscriptionNetworkSection.MOBILE_END
                !closing && isCellularServerLabel(title) -> SubscriptionNetworkSection.MOBILE_START
                else -> SubscriptionNetworkSection.ORDINARY
            }
            mobileSection = role == SubscriptionNetworkSection.MOBILE_START
            add(NetworkMarkedRow(row, role))
            continue
        }
        val mobile = mobileSection || when (row) {
            is SubscriptionServerRow.Node -> row.profile.hasMobileLabel()
            is SubscriptionServerRow.Auto -> isCellularServerLabel(title)
        }
        add(NetworkMarkedRow(row, if (mobile) SubscriptionNetworkSection.MOBILE else SubscriptionNetworkSection.ORDINARY))
    }
}

/**
 * Keep a single contiguous mobile section, preserving relative order inside each
 * category. Classify from the unfiltered provider rows, never from ping/name sort
 * order (which can separate a section's markers from its members).
 */
internal fun orderNetworkRows(
    providerRows: List<SubscriptionServerRow>,
    visibleRows: List<SubscriptionServerRow> = providerRows,
    scope: AutoCandidateScope? = null
): List<SubscriptionServerRow> {
    val sections = networkMarkedRows(providerRows).associate { it.row.key to it.section }
    fun section(row: SubscriptionServerRow): SubscriptionNetworkSection = sections[row.key] ?: when (row) {
        is SubscriptionServerRow.Node -> if (row.profile.hasMobileLabel() ||
            (scope != null && row.profile.identity in scope.cellularCandidates &&
                row.profile.identity !in scope.ordinaryCandidates)) SubscriptionNetworkSection.MOBILE
            else SubscriptionNetworkSection.ORDINARY
        is SubscriptionServerRow.Auto -> if (isCellularServerLabel(row.presented.group.name))
            SubscriptionNetworkSection.MOBILE else SubscriptionNetworkSection.ORDINARY
    }
    return visibleRows.sortedBy { section(it).ordinal }
}

/**
 * Main AUTO gets only published logical rows. A generic AUTO group inherits an explicitly
 * published member's classification instead of exposing mobile-only nodes to Wi-Fi.
 */
internal fun globalAutoScope(
    subscriptions: Map<String, List<SubscriptionServerRow>>,
    standalone: List<VpnProfile>
): AutoCandidateScope {
    val all = linkedMapOf<String, AutoCandidateChoice>()
    val ordinary = linkedMapOf<String, AutoCandidateChoice>()
    val cellular = linkedMapOf<String, AutoCandidateChoice>()

    fun add(profile: VpnProfile, source: String?, mobile: Boolean, title: String) {
        val choice = AutoCandidateChoice(source, title)
        if (profile.identity !in all) all[profile.identity] = choice
        val target = if (mobile) cellular else ordinary
        if (profile.identity !in target) target[profile.identity] = choice
    }

    subscriptions.forEach { (url, rows) ->
        val marked = networkMarkedRows(rows).filterNot { it.row.isSectionMarker() }
        // Each separate provider publication is authoritative. Capture these before
        // expanding generic AUTO candidates, even when AUTO is first in provider order.
        val explicit = linkedMapOf<String, MutableMap<Boolean, String>>()
        marked.forEach { entry ->
            val row = entry.row
            val profiles = when (row) {
                is SubscriptionServerRow.Node -> listOf(row.profile)
                is SubscriptionServerRow.Auto -> when {
                    row.presented.isManualSelector -> emptyList()
                    !row.presented.group.isAutomatic() -> listOfNotNull(row.presented.primaryMember())
                    entry.mobile -> row.presented.members // An explicitly mobile selector is a publication too.
                    else -> emptyList()
                }
            }
            val title = when (row) {
                is SubscriptionServerRow.Node -> row.profile.name
                is SubscriptionServerRow.Auto -> row.presented.group.name
            }
            profiles.forEach { profile ->
                val titles = explicit.getOrPut(profile.identity) { linkedMapOf() }
                if (entry.mobile !in titles) titles[entry.mobile] = title
            }
        }

        marked.forEach { entry ->
            when (val row = entry.row) {
                is SubscriptionServerRow.Node -> add(row.profile, url, entry.mobile, row.profile.name)
                is SubscriptionServerRow.Auto -> {
                    val group = row.presented
                    if (group.isManualSelector) {
                        // Explicit member selection belongs to this provider row, not generic AUTO.
                    } else if (!group.group.isAutomatic()) {
                        group.primaryMember()?.let { add(it, url, entry.mobile, group.group.name) }
                    } else {
                        group.members.forEach { profile ->
                            val published = explicit[profile.identity]
                            val memberTitle = profile.name.takeIf {
                                !it.equals(profile.server, true) && !isGenericProxyLabel(it)
                            } ?: group.group.name
                            val categories = if (entry.mobile) mapOf(true to (published?.get(true) ?: group.group.name))
                                else published ?: mapOf(profile.hasMobileLabel() to memberTitle)
                            categories.forEach { (mobile, title) -> add(profile, url, mobile, title) }
                        }
                    }
                }
            }
        }
    }

    standalone.filterNot { isSectionHeaderTitle(it.name) }.forEach { profile ->
        add(profile, null, profile.hasMobileLabel(), profile.name)
    }
    return AutoCandidateScope(all, ordinaryCandidates = ordinary, cellularCandidates = cellular)
}

internal fun subscriptionAutoScope(url: String, identities: Set<String>, title: String? = null): AutoCandidateScope =
    AutoCandidateScope(identities.associateWith { AutoCandidateChoice(url, title) }, subscriptionUrl = url)

internal fun providerGroupAutoScope(url: String, group: PresentedSubscriptionGroup): AutoCandidateScope {
    if (!group.group.isAutomatic()) return subscriptionAutoScope(url, emptySet(), group.group.name)
    val ids = if (group.group.isOrderedFallback()) group.group.memberTags else group.members.map { it.identity }
    val available = group.members.mapTo(hashSetOf()) { it.identity }
    // Fail closed on a stale or ambiguous publication, rather than trying a subset.
    if (!available.containsAll(ids) || (group.group.isOrderedFallback() && ids.toSet() != available))
        return subscriptionAutoScope(url, emptySet(), group.group.name)
    return subscriptionAutoScope(url, ids.toCollection(linkedSetOf()), group.group.name)
        .copy(orderedFallback = group.group.isOrderedFallback(), providerGroup = ProviderAutoGroupTarget.from(group.group))
}

/** The main button follows the currently opened subscription, never a previously selected source. */
internal fun openedHomeAutoScope(
    openedUrl: String?,
    openedRows: List<SubscriptionServerRow>?,
    hasSubscriptions: Boolean,
    standalone: List<VpnProfile>
): AutoCandidateScope? = when {
    openedUrl != null && openedRows != null ->
        globalAutoScope(mapOf(openedUrl to openedRows), emptyList())
            .copy(subscriptionUrl = openedUrl, filterByUpstream = true)
    !hasSubscriptions -> globalAutoScope(emptyMap(), standalone)
    else -> null // A collapsed subscription list is not permission to search other providers.
}
