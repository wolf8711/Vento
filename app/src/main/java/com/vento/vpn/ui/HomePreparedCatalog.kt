package com.vento.vpn.ui

import android.content.SharedPreferences
import com.vento.vpn.core.profile.*
import com.vento.vpn.platform.SubscriptionKey

/** A source model is prepared off Main and retained across navigation/scroll changes. */
internal data class HomeCatalogRequest(
    val profiles: List<VpnProfile>,
    val urls: List<String>,
    val refreshRevision: Int,
    val settingsRevision: Int,
    val loaded: Boolean
)

internal class HomePreparedSource(
    val url: String,
    val key: String,
    val profiles: List<VpnProfile>,
    val groups: List<SingBoxConfigImporter.Group>,
    val presentation: SubscriptionListPresentation,
    val providerRows: List<SubscriptionServerRow>,
    val providerOrder: String?,
    val defaultSort: Int,
    val title: String,
    val metadata: Map<String, Any?>,
    val identities: Set<String>,
    val autoScope: AutoCandidateScope
) {
    private val mobileKeys = networkMarkedRows(providerRows).filter { it.mobile }.mapTo(hashSetOf()) { it.row.key }
    fun mobile(row: SubscriptionServerRow, flat: Boolean): Boolean {
        if (!flat || row !is SubscriptionServerRow.Node) return row.key in mobileKeys
        val id = row.profile.identity
        return row.key in mobileKeys || row.profile.hasMobileLabel() ||
            (id in autoScope.cellularCandidates && id !in autoScope.ordinaryCandidates)
    }
    val orderedProviderRows = providerRows
    val connectableCount = providerRows.count { !it.isSectionMarker() }
    val logicalTotal = presentation.rootProfiles.size + presentation.groups.size
    val usedBytes = (long("upload") ?: 0L) + (long("download") ?: 0L)
    val updatedLabel = long("updated")?.takeIf { it > 0L }?.let {
        java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT).format(java.util.Date(it))
    } ?: "не обновлялась"
    val trafficLabel = providerTrafficLabel(long("upload"), long("download"), long("total"))
    val expiryLabel = long("expire")?.takeIf { it > 0L }?.let {
        java.text.DateFormat.getDateInstance(java.text.DateFormat.SHORT).format(java.util.Date(it * 1000L))
    } ?: "срок не указан"
    fun string(name: String): String? = metadata[name] as? String
    fun long(name: String): Long? = metadata[name] as? Long
    fun boolean(name: String, fallback: Boolean = false): Boolean = metadata[name] as? Boolean ?: fallback
}

internal class HomePreparedCatalog(
    val request: HomeCatalogRequest,
    val sources: Map<String, HomePreparedSource>,
    val standalone: List<VpnProfile>,
    val standaloneAutoScope: AutoCandidateScope?
) {
    val profilesByUrl = sources.mapValues { it.value.profiles }
    val presentationsByUrl = sources.mapValues { it.value.presentation }
}

private val homeMetadataFields = listOf(
    "custom_title", "title", "description", "device_limit_message", "sub_expire", "sub_expire_link",
    "sub_info_text", "sub_info_color", "sub_info_button_text", "sub_info_button_link", "support", "support_email", "announce_url", "renew",
    "webpage", "updated", "upload", "download", "total", "expire", "interval_hours", "auto_refresh"
)

/** Explicit local order (including "as received") wins over a provider default.
 * The provider may suggest only its documented values, never mutate local preferences.
 */
internal fun effectiveHomeSubscriptionSort(local: Any?, provider: Any?): Int =
    (local as? Int)?.takeIf { it in 0..3 }
        ?: (provider as? Int)?.takeIf { it in 0..2 }
        ?: 0

/** Keys and metadata are read once on a worker; row composition never acquires the prefs/migration lock. */
internal fun prepareHomeCatalog(
    request: HomeCatalogRequest,
    subscriptionPrefs: SharedPreferences,
    layoutPrefs: SharedPreferences
): HomePreparedCatalog {
    val identities = request.profiles.mapTo(hashSetOf()) { it.identity }
    val keys = request.urls.associateWith { SubscriptionKey.key(subscriptionPrefs, it) }
    val values = subscriptionPrefs.all
    val layout = layoutPrefs.all
    val sources = keys.mapValues { (url, key) ->
        val storedIds = (values["profiles_$key"] as? Set<*>)?.filterIsInstance<String>()?.toSet().orEmpty()
        val providerOrder = values["provider_order_$key"] as? String
        val members = profilesForSubscription(request.profiles, storedIds,
            values["profile_names_$key"] as? String, providerOrder, identities)
        val groups = SingBoxConfigImporter.decodeGroups(values["groups_$key"] as? String)
        val presentation = subscriptionListPresentation(members, groups, true, identities,
            ManualSelectorChoices.decode(values["manual_selector_choices_$key"]), storedIds)
        val rows = logicalSubscriptionRows(members, presentation, providerOrder)
        val metadata = homeMetadataFields.associateWith { values["${it}_$key"] }
        val title = (metadata["custom_title"] as? String)?.takeIf { it.isNotBlank() }
            ?: (metadata["title"] as? String)?.takeIf {
                it.isNotBlank() && !it.startsWith("base64:", true) && !it.startsWith("http", true)
            } ?: url.substringAfter("://").substringBefore('/').take(34)
        val sort = effectiveHomeSubscriptionSort(layout["sort_$key"], values["provider_sort_$key"])
        HomePreparedSource(url, key, members, groups, presentation, rows, providerOrder, sort, title,
            metadata, identities, checkNotNull(openedHomeAutoScope(url, rows, true, emptyList())))
    }
    val linkedIds = sources.values.flatMapTo(hashSetOf()) { source -> source.profiles.map { it.identity } }
    val standalone = request.profiles.filterNot { it.matchesAnyStoredIdentity(linkedIds, identities) }
        .sortedBy { it.hasMobileLabel() }
    return HomePreparedCatalog(request, sources, standalone,
        openedHomeAutoScope(null, null, request.urls.isNotEmpty(), standalone))
}

/**
 * The ordinary provider view uses the already prepared rows; only explicit sorting,
 * filtering, or physical-node mode needs a new, source-scoped view.
 */
internal fun homePreparedRows(
    source: HomePreparedSource,
    sortMode: Int,
    flat: Boolean,
    query: String,
    settledPings: Map<String, String>
): List<SubscriptionServerRow> {
    if (sortMode == 0 && !flat && query.isBlank()) return source.orderedProviderRows
    val presentation = if (flat) SubscriptionListPresentation(source.profiles, emptyList()) else source.presentation
    val visible = if (!flat && query.isBlank()) source.providerRows else
        logicalSubscriptionRows(source.profiles, filterSubscriptionPresentation(presentation, query),
            encodedProviderOrder = source.providerOrder)
    // Sort what is actually displayed. A private AUTO member must not rename, move or
    // change the default endpoint of its provider row.
    val sorted = when (sortMode) {
        1 -> visible.sortedBy { row ->
            when (row) {
                is SubscriptionServerRow.Node -> row.profile.name
                is SubscriptionServerRow.Auto -> row.presented.group.name
            }.lowercase()
        }
        2 -> if (settledPings.isEmpty()) visible else visible.sortedBy { row ->
            val profile = when (row) {
                is SubscriptionServerRow.Node -> row.profile
                is SubscriptionServerRow.Auto -> row.presented.takeUnless { it.group.isAutomatic() }?.primaryMember()
            }
            profile?.let { settledPings[it.identity] }?.substringBefore(" ")?.toLongOrNull()
                ?.takeIf { it > 0L } ?: Long.MAX_VALUE
        }
        3 -> visible
        else -> return visible
    }
    return orderNetworkRows(source.providerRows, sorted, source.autoScope)
}

/** A missing field is not a zero-byte value; zero total is the explicit unlimited quota. */
internal fun providerTrafficLabel(upload: Long?, download: Long?, total: Long?): String {
    val used = if (upload == null && download == null) null else
        (upload ?: 0L).coerceAtLeast(0L).let { up ->
            up + (download ?: 0L).coerceIn(0L, Long.MAX_VALUE - up)
        }
    val usedLabel = used?.let(::formatTrafficBytes)
    val limitLabel = when {
        total == null || total < 0L -> null
        total == 0L -> "∞"
        else -> formatTrafficBytes(total)
    }
    return when {
        usedLabel != null && limitLabel != null -> "$usedLabel / $limitLabel"
        usedLabel != null -> "$usedLabel · лимит не указан"
        limitLabel != null -> "лимит: $limitLabel"
        else -> "нет данных провайдера"
    }
}

internal fun remainingSubscriptionTime(seconds: Long): String = when {
    seconds <= 0L -> "срок истёк"
    seconds < 3600L -> "осталось ${(seconds + 59L) / 60L} мин"
    seconds < 86400L -> "осталось ${seconds / 3600L} ч"
    else -> "осталось ${seconds / 86400L} дн."
}

/** One identity may be listed on its own and in several AUTO groups or subscriptions. */
internal fun HomePreparedCatalog.selectedPublishedRow(
    identity: String?, source: String?, title: String?, manualBinding: String? = null
): Pair<String, String>? {
    if (identity == null) return null
    if (manualBinding != null) {
        val binding = ManualSelectorBinding.decode(manualBinding) ?: return null
        if (ManualSelectorChoices.memberDigest(identity) != binding.memberDigest) return null
        val owner = sources.values.singleOrNull { it.key == binding.sourceKey } ?: return null
        val row = owner.providerRows.filterIsInstance<SubscriptionServerRow.Auto>().singleOrNull {
            ManualSelectorChoices.tagDigest(it.presented.group.tag) == binding.tagDigest &&
                !it.presented.group.isHeader()
        } ?: return null
        // The live engine may still be connected to the retired member.
        // Never highlight a different source or leaf because its ID happens to match.
        return owner.url to row.key
    }
    val preferred = sources[source]?.takeIf { it.profiles.any { p -> p.identity == identity } }
        ?: sources.values.firstOrNull { it.profiles.any { p -> p.identity == identity } } ?: return null
    val rows = preferred.providerRows.filter { row ->
        when (row) {
            is SubscriptionServerRow.Node -> row.profile.identity == identity
            is SubscriptionServerRow.Auto -> !row.presented.group.isHeader() &&
                if (row.presented.group.isAutomatic()) row.presented.members.any { it.identity == identity }
                else row.presented.primaryMember()?.identity == identity
        }
    }
    val match = rows.firstOrNull { row ->
        when (row) {
            is SubscriptionServerRow.Node -> row.profile.name == title
            is SubscriptionServerRow.Auto -> row.presented.group.name == title
        }
    } ?: rows.firstOrNull { it is SubscriptionServerRow.Node || (it is SubscriptionServerRow.Auto && !it.presented.group.isAutomatic()) }
        ?: rows.firstOrNull() ?: return null
    return preferred.url to match.key
}

/** The central button label and row highlight must resolve the same publication,
 * including a saved hidden member with no previous source preference. */
internal fun HomePreparedCatalog.publishedSelectionTitle(selection: Pair<String, String>?): String? {
    val (source, rowKey) = selection ?: return null
    return when (val row = sources[source]?.providerRows?.firstOrNull { it.key == rowKey }) {
        is SubscriptionServerRow.Node -> row.profile.name.takeIf { it.isNotBlank() } ?: row.profile.server
        is SubscriptionServerRow.Auto -> row.presented.group.name.takeUnless { row.presented.group.isUnavailable() || row.presented.group.isHeader() }
        null -> null
    }
}
