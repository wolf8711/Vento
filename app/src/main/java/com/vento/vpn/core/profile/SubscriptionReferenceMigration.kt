package com.vento.vpn.core.profile

/**
 * Pure migration of saved subscription ownership, group membership and selection.
 * Only one-to-one mappings are safe: an old identity can now describe multiple
 * distinct nodes. Keep unresolvable references intact until a provider refresh
 * supplies exact membership rather than guessing ownership.
 */
internal fun migrateSubscriptionReferences(
    values: Map<String, Any?>,
    profiles: List<VpnProfile>
): Map<String, Any> {
    val urls = (values["urls"] as? Set<*>)?.filterIsInstance<String>().orEmpty()
    val current = profiles.mapTo(hashSetOf()) { it.identity }
    val replacements = profiles.mapNotNull { profile ->
        val old = profile.legacyIdentity
        val new = profile.identity
        if (old == new) null else old to new
    }.groupBy({ it.first }, { it.second }).mapValues { (_, ids) -> ids.distinct() }

    fun migrate(id: String): String =
        if (id in current) id else replacements[id]?.singleOrNull() ?: id

    val updates = linkedMapOf<String, Any>()
    for (url in urls) {
        val key = url.hashCode()
        val membershipKey = "profiles_$key"
        val members = (values[membershipKey] as? Set<*>)?.filterIsInstance<String>()?.toSet()
        if (members != null) {
            val migrated = members.mapTo(linkedSetOf(), ::migrate)
            if (migrated != members) updates[membershipKey] = migrated
        }

        val groupKey = "groups_$key"
        val encoded = values[groupKey] as? String
        val groups = SingBoxConfigImporter.decodeGroups(encoded)
        val migratedGroups = groups.map { group ->
            group.copy(
                memberTags = group.memberTags.map(::migrate).distinct(),
                defaultTag = group.defaultTag?.let(::migrate)
            )
        }
        // Preserve malformed/unknown group values and metadata unchanged.
        if (migratedGroups != groups) updates[groupKey] = SingBoxConfigImporter.encodeGroups(migratedGroups)

        val selectionKey = "selected_profile_$key"
        val selected = values[selectionKey] as? String
        if (selected != null) {
            val migrated = migrate(selected)
            if (migrated != selected) updates[selectionKey] = migrated
        }
    }
    return updates
}
