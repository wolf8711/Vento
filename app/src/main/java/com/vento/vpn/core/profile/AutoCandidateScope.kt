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

data class AutoCandidateScope(
    val candidates: Map<String, AutoCandidateChoice>,
    val subscriptionUrl: String? = null,
    val ordinaryCandidates: Map<String, AutoCandidateChoice> = candidates,
    val cellularCandidates: Map<String, AutoCandidateChoice> = emptyMap(),
    val filterByUpstream: Boolean = subscriptionUrl == null
) {
    val identities: Set<String> get() = candidates.keys

    fun candidatesFor(upstream: AutoUpstream): Map<String, AutoCandidateChoice> = when {
        upstream == AutoUpstream.UNAVAILABLE -> emptyMap()
        !filterByUpstream -> candidates
        upstream == AutoUpstream.CELLULAR -> cellularCandidates
        else -> ordinaryCandidates
    }
}

// Use provider-facing labels, not the hostname, IP address or proxy protocol.
// Word boundaries must also work for Cyrillic and labels joined by hyphens.
private val cellularLabelPattern = Regex(
    "(?iu)(?<![\\p{L}\\p{N}])(?:lte|4g|5g|cellular|mobile|бс|мобильн\\p{L}*|whitelists?|white[\\s_-]*lists?|бел\\p{L}*\\s+спис\\p{L}*)(?![\\p{L}\\p{N}])"
)

internal fun isCellularServerLabel(label: String?): Boolean =
    label != null && cellularLabelPattern.containsMatchIn(label)

private fun VpnProfile.hasMobileLabel(): Boolean {
    if (!name.equals(server, true) && !isGenericProxyLabel(name) && isCellularServerLabel(name)) return true
    val hint = description?.trim()?.takeIf { it.length <= 64 } ?: return false
    // A general provider instruction such as "если мобильный не грузит — вниз LTE"
    // is not a tag assigning an ordinary server to the cellular group.
    val normalized = hint.lowercase()
    if (listOf("если", " if ", "не грузит", "не работает", "переключ", "обновите").any { normalized.contains(it) }) return false
    if (normalized.startsWith("if ")) return false
    return isCellularServerLabel(hint)
}

private data class NetworkMarkedRow(val row: SubscriptionServerRow, val mobile: Boolean)

/** Interpret the provider's source order, including explicit start/end section separators. */
private fun networkMarkedRows(rows: List<SubscriptionServerRow>): List<NetworkMarkedRow> = buildList {
    var mobileSection = false
    for (row in rows) {
        val title = when (row) {
            is SubscriptionServerRow.Node -> row.profile.name
            is SubscriptionServerRow.Auto -> row.presented.group.name
        }
        val header = (row is SubscriptionServerRow.Auto && row.presented.group.isHeader()) || isSectionHeaderTitle(title)
        if (header) {
            mobileSection = !title.trim().startsWith("▲") && isCellularServerLabel(title)
            continue
        }
        val mobile = mobileSection || when (row) {
            is SubscriptionServerRow.Node -> row.profile.hasMobileLabel()
            is SubscriptionServerRow.Auto -> isCellularServerLabel(title)
        }
        add(NetworkMarkedRow(row, mobile))
    }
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
        val marked = networkMarkedRows(rows)
        // Each separate provider publication is authoritative. Capture these before
        // expanding generic AUTO candidates, even when AUTO is first in provider order.
        val explicit = linkedMapOf<String, MutableMap<Boolean, String>>()
        marked.forEach { entry ->
            val profile = when (val row = entry.row) {
                is SubscriptionServerRow.Node -> row.profile
                is SubscriptionServerRow.Auto -> if (!row.presented.group.isAutomatic()) row.presented.primaryMember() else null
            }
            if (profile != null) {
                val title = when (val row = entry.row) {
                    is SubscriptionServerRow.Node -> row.profile.name
                    is SubscriptionServerRow.Auto -> row.presented.group.name
                }
                val titles = explicit.getOrPut(profile.identity) { linkedMapOf() }
                if (entry.mobile !in titles) titles[entry.mobile] = title
            }
        }

        marked.forEach { entry ->
            when (val row = entry.row) {
                is SubscriptionServerRow.Node -> add(row.profile, url, entry.mobile, row.profile.name)
                is SubscriptionServerRow.Auto -> {
                    val group = row.presented
                    if (!group.group.isAutomatic()) {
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

internal fun subscriptionAutoScope(url: String, identities: Set<String>): AutoCandidateScope =
    AutoCandidateScope(identities.associateWith { AutoCandidateChoice(url, null) }, subscriptionUrl = url)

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
