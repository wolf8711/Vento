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
    "sub_info_text", "sub_info_color", "sub_info_button_text", "sub_info_button_link", "support", "renew",
    "webpage", "updated", "upload", "download", "total", "expire", "interval_hours", "auto_refresh"
)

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
        val presentation = subscriptionListPresentation(members, groups, true, identities)
        val rows = logicalSubscriptionRows(members, presentation, providerOrder)
        val metadata = homeMetadataFields.associateWith { values["${it}_$key"] }
        val title = (metadata["custom_title"] as? String)?.takeIf { it.isNotBlank() }
            ?: (metadata["title"] as? String)?.takeIf {
                it.isNotBlank() && !it.startsWith("base64:", true) && !it.startsWith("http", true)
            } ?: url.substringAfter("://").substringBefore('/').take(34)
        val sort = ((layout["sort_$key"] as? Int) ?: (values["provider_sort_$key"] as? Int) ?: 0).coerceIn(0, 2)
        HomePreparedSource(url, key, members, groups, presentation, rows, providerOrder, sort, title,
            metadata, identities, checkNotNull(openedHomeAutoScope(url, rows, true, emptyList())))
    }
    val linkedIds = sources.values.flatMapTo(hashSetOf()) { source -> source.profiles.map { it.identity } }
    val standalone = request.profiles.filterNot { it.matchesAnyStoredIdentity(linkedIds, identities) }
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
    val sorted = when (sortMode) {
        1 -> source.profiles.sortedBy { it.name.lowercase() }
        2 -> if (settledPings.isEmpty()) source.profiles else profilesByPing(source.profiles, settledPings)
        else -> source.profiles
    }
    val presentation = if (flat) SubscriptionListPresentation(sorted, emptyList())
        else if (sorted === source.profiles) source.presentation
        else subscriptionListPresentation(sorted, source.groups, true, source.identities)
    val visible = logicalSubscriptionRows(sorted, filterSubscriptionPresentation(presentation, query),
        encodedProviderOrder = source.providerOrder.takeIf { sortMode == 0 })
    return if (sortMode == 0) visible else orderNetworkRows(source.providerRows, visible, source.autoScope)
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
