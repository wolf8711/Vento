package com.vento.vpn.core.profile

internal const val PROVIDER_GROUP_ORDER_PREFIX = "@group:"
internal fun providerGroupOrderToken(tag: String): String = PROVIDER_GROUP_ORDER_PREFIX + tag

/** Both the main release and the test build can have persisted older identities. */
internal fun priorIdentityReplacements(profiles: List<VpnProfile>): Map<String, List<String>> =
    profiles.flatMap { profile ->
        listOfNotNull(profile.legacyIdentity, profile.previewIdentity)
            .distinct().filter { it.isNotBlank() && it != profile.identity }
            .map { it to profile.identity }
    }.groupBy({ it.first }, { it.second }).mapValues { (_, ids) -> ids.distinct() }

private fun resolvedIds(
    storedIds: Collection<String>,
    profiles: List<VpnProfile>,
    currentIdentities: Set<String>
): Set<String> {
    if (storedIds.all { it in currentIdentities }) return storedIds.toSet()
    val replacements = priorIdentityReplacements(profiles)
    return storedIds.flatMapTo(linkedSetOf()) {
        migrateLegacyIdentityReference(it, currentIdentities, replacements)
    }
}

/** Resolve one source's membership and labels before applying presentation sorting. */
internal fun profilesForSubscription(
    profiles: List<VpnProfile>,
    storedIds: Set<String>,
    encodedNames: String?,
    encodedOrder: String?,
    currentIdentities: Set<String> = profiles.mapTo(hashSetOf()) { it.identity }
): List<VpnProfile> {
    val ids = resolvedIds(storedIds, profiles, currentIdentities)
    val names = decodeSubscriptionProfileNames(encodedNames)
    val members = profiles.filter { it.identity in ids }
    return inProviderOrder(members, encodedOrder).map { profile ->
        profile.withDisplayName(names[profile.identity] ?: profile.name)
    }
}

internal data class PresentedSubscriptionGroup(
    val group: SingBoxConfigImporter.Group,
    val members: List<VpnProfile>,
    val manualChoice: ManualSelectorChoices.Decision? = null
)

internal data class SubscriptionListPresentation(
    val rootProfiles: List<VpnProfile>,
    val groups: List<PresentedSubscriptionGroup>
)

/** Group members occur only inside their group in grouped mode; other nodes stay visible. */
internal fun subscriptionListPresentation(
    profiles: List<VpnProfile>,
    groups: List<SingBoxConfigImporter.Group>,
    grouped: Boolean,
    currentIdentities: Set<String> = profiles.mapTo(hashSetOf()) { it.identity },
    manualChoices: ManualSelectorChoices = ManualSelectorChoices.decode(null),
    manualSourceIds: Set<String> = profiles.mapTo(hashSetOf()) { it.identity }
): SubscriptionListPresentation {
    if (!grouped) return SubscriptionListPresentation(profiles, emptyList())
    if (groups.isEmpty()) return SubscriptionListPresentation(profiles, emptyList())
    // Resolve only the IDs in a group. Keep source order even for unordered/legacy member lists.
    val positions = profiles.withIndex().associate { it.value.identity to it.index }
    val sourceIds = positions.keys.intersect(manualSourceIds)
    val replacements by lazy(LazyThreadSafetyMode.NONE) { priorIdentityReplacements(profiles) }
    fun resolve(ids: Collection<String>): Set<String> = ids.flatMapTo(linkedSetOf()) { id ->
        if (id in currentIdentities) listOf(id)
        else migrateLegacyIdentityReference(id, currentIdentities, replacements)
    }
    val memberIds = hashSetOf<String>()
    val presentedGroups = groups.distinctBy { it.tag }.map { group ->
        val ids = resolve(group.memberTags)
        memberIds.addAll(group.memberOnlyTags?.let(::resolve) ?: ids)
        // The provider declared fallback priority, unrelated to the order in
        // which leaf outbounds were published. Keep it through every UI entry.
        val memberPositions = ids.mapNotNull { positions[it] }.let {
            if (group.isOrderedFallback() || group.manualSelector) it else it.sorted()
        }
        val complete = memberPositions.size == group.memberTags.distinct().size
        val exact = if (group.manualSelector) exactManualSelector(group.tag, groups, sourceIds) else null
        val recorded = manualChoices.hasRecorded(group.tag)
        val invalidManual = (group.manualSelector || recorded) && exact == null
        val displayed = when {
            invalidManual -> group.copy(type = "provider-unavailable", manualSelector = false,
                unavailableReason = "Выбор группы недоступен. Обновите подписку.")
            !complete && !group.isHeader() && !group.isUnavailable() -> group.copy(
                type = "provider-unavailable", unavailableReason = "Часть серверов группы отсутствует")
            else -> group
        }
        val decision = when {
            exact != null -> manualChoices.decision(group.tag, groups, sourceIds)
            recorded -> ManualSelectorChoices.Decision.Pending
            else -> null
        }
        PresentedSubscriptionGroup(displayed, memberPositions.map { profiles[it] }, decision)
    }
    return SubscriptionListPresentation(profiles.filterNot { it.identity in memberIds }, presentedGroups)
}

/** A stable sort: failed/unmeasured rows retain provider order and ties do not reshuffle. */
internal fun profilesByPing(
    profiles: List<VpnProfile>,
    results: Map<String, String>
): List<VpnProfile> = profiles.sortedBy { profile ->
    results[profile.identity]?.substringBefore(" ")?.toLongOrNull() ?: Long.MAX_VALUE
}

/** A provider AUTO entry is a connectable server row, never a nested tab. */
internal sealed interface SubscriptionServerRow {
    val key: String
    data class Node(val profile: VpnProfile) : SubscriptionServerRow {
        override val key: String get() = "node:${profile.identity}"
    }
    data class Auto(val presented: PresentedSubscriptionGroup) : SubscriptionServerRow {
        override val key: String get() = "group:${presented.group.tag}"
    }
}

internal fun logicalSubscriptionRows(
    profilesInOrder: List<VpnProfile>,
    presentation: SubscriptionListPresentation,
    encodedProviderOrder: String? = null
): List<SubscriptionServerRow> {
    val stored = encodedProviderOrder?.let { runCatching { org.json.JSONArray(it) }.getOrNull() }
    val positions = if (stored != null && stored.length() > 0) {
        (0 until stored.length()).associate { stored.optString(it) to it }
    } else profilesInOrder.withIndex().associate { it.value.identity to it.index }
    val logical = presentation.groups.map { group ->
        val position = positions[providerGroupOrderToken(group.group.tag)]
            ?: group.members.minOfOrNull { positions[it.identity] ?: Int.MAX_VALUE } ?: Int.MAX_VALUE
        position to SubscriptionServerRow.Auto(group)
    }
    val nodes = presentation.rootProfiles.map { profile ->
        val row = if (isSectionHeaderTitle(profile.name)) {
            // Plain URI feeds can publish dummy endpoints as headings too.
            SubscriptionServerRow.Auto(PresentedSubscriptionGroup(
                SingBoxConfigImporter.Group("uri-marker:${profile.identity}", profile.name,
                    "xray-config:header", emptyList(), null), emptyList()))
        } else SubscriptionServerRow.Node(profile)
        (positions[profile.identity] ?: Int.MAX_VALUE) to row
    }
    // Stable sort preserves provider order, with AUTO before an overlapping separately published node.
    return (logical + nodes).sortedBy { it.first }.map { it.second }
}

/** Provider default, overridden by an explicit user choice in Home. */
internal fun providerSortMode(value: String?): Int? = when (value?.trim()?.lowercase()) {
    "without", "none" -> 0
    "alphabet", "name" -> 1
    "ping" -> 2
    else -> null
}

internal fun SingBoxConfigImporter.Group.isHeader(): Boolean =
    type == "xray-config:header" || isSectionHeaderTitle(name)
internal fun SingBoxConfigImporter.Group.isUnavailable(): Boolean =
    type in setOf("xray-config:unsupported", "clash-load-balance", "provider-unavailable", "fallback") ||
        // Retain valid native metadata for staging, but fail closed even if an
        // older stored catalog predates the explicit unavailable reason.
        (type == "urltest" && (unavailableReason != null || nativeUrlTest?.requiresExactNativeRuntime() == true))
internal fun SingBoxConfigImporter.Group.isOrderedFallback(): Boolean = type == "fallback:ordered"
internal fun SingBoxConfigImporter.Group.isAutomatic(): Boolean =
    !isHeader() && !isUnavailable() && !manualSelector && type !in setOf("xray-config:single", "xray-config:multi", "uri-alias:single") &&
        !(type == "selector" && sourceFormat == "YAML" && defaultTag != null && defaultTag in memberTags)

internal val PresentedSubscriptionGroup.isManualSelector: Boolean
    get() = group.manualSelector && !group.isUnavailable() && manualChoice != null

internal fun PresentedSubscriptionGroup.primaryMember(): VpnProfile? {
    if (group.isUnavailable()) return null
    return when (val choice = manualChoice) {
        is ManualSelectorChoices.Decision.Chosen -> members.singleOrNull { it.identity == choice.identity }
        ManualSelectorChoices.Decision.Pending -> null
        ManualSelectorChoices.Decision.Unchosen ->
            members.singleOrNull { it.identity == group.defaultTag } ?: members.singleOrNull()
        null -> members.firstOrNull { it.identity == group.defaultTag } ?: members.firstOrNull()
    }
}

/** Search logical entries by title; never expose internal candidates as independent rows. */
internal fun filterSubscriptionPresentation(
    presentation: SubscriptionListPresentation,
    query: String
): SubscriptionListPresentation {
    val needle = query.trim()
    if (needle.isBlank()) return presentation
    fun VpnProfile.matches(): Boolean = name.contains(needle, true) ||
        server.contains(needle, true) || protocol.contains(needle, true) ||
        description?.contains(needle, true) == true
    return SubscriptionListPresentation(
        presentation.rootProfiles.filter { it.matches() },
        presentation.groups.filter { row -> row.group.name.contains(needle, true) || row.group.description?.contains(needle, true) == true || row.members.any { it.matches() } }
    )
}

/** Global AUTO/ping must not try section-marker or service-only outbounds. */
internal fun selectableSubscriptionProfiles(presentation: SubscriptionListPresentation): List<VpnProfile> =
    (presentation.rootProfiles.filterNot { isSectionHeaderTitle(it.name) } + presentation.groups.flatMap { row ->
        when {
            row.group.isHeader() -> emptyList()
            row.group.isAutomatic() -> row.members
            else -> listOfNotNull(row.primaryMember())
        }
    }).distinctBy { it.identity }

internal const val SUBSCRIPTION_PRESENTATION_SCHEMA = 5
