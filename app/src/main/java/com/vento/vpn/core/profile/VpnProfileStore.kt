package com.vento.vpn.core.profile

import android.content.Context
import android.util.Base64
import org.json.JSONObject
import org.json.JSONArray
import com.vento.vpn.platform.SubscriptionKey
import com.vento.vpn.platform.SubscriptionMutationLock

/**
 * Migrate only unambiguous legacy references. A legacy ID may now describe
 * multiple profiles because newer identity fields distinguish nodes that the
 * previous app merged. Without subscription-local evidence, assigning all of
 * them would silently transfer unrelated standalone nodes into a subscription.
 */
internal fun migrateLegacyIdentityReference(
    storedId: String,
    currentIdentities: Set<String>,
    replacements: Map<String, List<String>>
): List<String> {
    if (storedId in currentIdentities) return listOf(storedId)
    val candidates = replacements[storedId].orEmpty().distinct()
    return if (candidates.size == 1) candidates else listOf(storedId)
}

/**
 * Pure transformation of the persisted subscription references. Kept separate
 * from Android SharedPreferences so the exact production migration can be
 * covered by JVM tests, including encoded sing-box group membership.
 */
internal fun migrateSubscriptionReferenceValues(
    values: Map<String, Any?>,
    subscriptionKeys: Set<String>,
    currentIdentities: Set<String>,
    replacements: Map<String, List<String>>
): Map<String, Any> {
    if (subscriptionKeys.isEmpty() || replacements.isEmpty()) return emptyMap()
    val updates = linkedMapOf<String, Any>()
    values.forEach { (key, value) ->
        val subscriptionKey = when {
            key.startsWith("profiles_") -> key.removePrefix("profiles_")
            key.startsWith("groups_") -> key.removePrefix("groups_")
            key.startsWith("selected_profile_") -> key.removePrefix("selected_profile_")
            key.startsWith("profile_names_") -> key.removePrefix("profile_names_")
            key.startsWith("provider_order_") -> key.removePrefix("provider_order_")
            else -> return@forEach
        }
        if (subscriptionKey !in subscriptionKeys) return@forEach

        when {
            key.startsWith("profiles_") -> {
                val oldIds = (value as? Set<*>)?.filterIsInstance<String>()?.toSet() ?: return@forEach
                val migrated = oldIds.flatMapTo(linkedSetOf()) { id ->
                    migrateLegacyIdentityReference(id, currentIdentities, replacements)
                }
                if (migrated != oldIds) updates[key] = migrated
            }
            key.startsWith("groups_") -> {
                val encoded = value as? String ?: return@forEach
                val groups = SingBoxConfigImporter.decodeGroups(encoded)
                if (groups.isEmpty()) return@forEach
                val migrated = groups.map { group ->
                    val members = group.memberTags.flatMap { id ->
                        migrateLegacyIdentityReference(id, currentIdentities, replacements)
                    }.distinct()
                    val default = group.defaultTag?.let { id ->
                        migrateLegacyIdentityReference(id, currentIdentities, replacements).first()
                    }
                    val hidden = group.memberOnlyTags?.flatMap { id ->
                        migrateLegacyIdentityReference(id, currentIdentities, replacements)
                    }?.distinct()
                    group.copy(memberTags = members, defaultTag = default, memberOnlyTags = hidden,
                        manualSelector = group.manualSelector && members == group.memberTags && default == group.defaultTag)
                }
                if (migrated != groups) updates[key] = SingBoxConfigImporter.encodeGroups(migrated)
            }
            key.startsWith("profile_names_") -> {
                val encoded = value as? String ?: return@forEach
                val names = runCatching { JSONObject(encoded) }.getOrNull() ?: return@forEach
                val migrated = JSONObject()
                val keys = names.keys().asSequence().toList()
                // If both old and current IDs exist, retain the current source-local label.
                keys.sortedBy { it in currentIdentities }.forEach label@{ oldIdentity ->
                    val displayName = names.optString(oldIdentity).takeIf(String::isNotBlank) ?: return@label
                    migrateLegacyIdentityReference(oldIdentity, currentIdentities, replacements)
                        .forEach { newIdentity -> migrated.put(newIdentity, displayName) }
                }
                if (decodeSubscriptionProfileNames(migrated.toString()) != decodeSubscriptionProfileNames(encoded)) {
                    updates[key] = migrated.toString()
                }
            }
            key.startsWith("provider_order_") -> {
                val encoded = value as? String ?: return@forEach
                val array = runCatching { JSONArray(encoded) }.getOrNull() ?: return@forEach
                val oldOrder = (0 until array.length()).map { array.optString(it) }
                val newOrder = oldOrder.flatMap { migrateLegacyIdentityReference(it, currentIdentities, replacements) }.distinct()
                if (newOrder != oldOrder) updates[key] = JSONArray(newOrder).toString()
            }
            key.startsWith("selected_profile_") -> {
                val selected = value as? String ?: return@forEach
                val replacement = migrateLegacyIdentityReference(
                    selected, currentIdentities, replacements
                ).first().takeIf { it != selected }
                if (replacement != null) updates[key] = replacement
            }
        }
    }
    return updates
}

/** JSON-encode labels as a per-subscription map keyed by connection identity. */
internal fun encodeSubscriptionProfileNames(items: List<Pair<String, VpnProfile>>): String {
    val names = JSONObject()
    items.forEach { (_, profile) ->
        val label = profile.name.trim()
        if (label.isNotEmpty()) names.put(profile.identity, label)
    }
    return names.toString()
}

/** Read source-local labels; malformed legacy values safely fall back to profile labels. */
internal fun decodeSubscriptionProfileNames(encoded: String?): Map<String, String> {
    if (encoded.isNullOrBlank()) return emptyMap()
    val json = runCatching { JSONObject(encoded) }.getOrNull() ?: return emptyMap()
    val result = linkedMapOf<String, String>()
    val keys = json.keys()
    while (keys.hasNext()) {
        val key = keys.next()
        json.optString(key).takeIf(String::isNotBlank)?.let { result[key] = it }
    }
    return result
}

/** Exact persisted payload is the version, including writes through a legacy store. */
internal class ProfileSnapshotCache<T> {
    private var cached: Pair<String, T>? = null

    fun peek(encoded: String): T? = cached?.takeIf { it.first == encoded }?.second

    fun getOrRead(encoded: String, read: () -> T): T {
        cached?.let { if (it.first == encoded) return it.second }
        return read().also { cached = encoded to it }
    }
}

/**
 * Unified store. Uses the original VLESS preference namespace and keys so
 * previously saved VLESS profiles remain readable without migration loss.
 */
class VpnProfileStore(context: Context) {
    private val prefs = context.getSharedPreferences("vento_profiles", Context.MODE_PRIVATE)
    private val subscriptionPrefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)

    // All profile mutations and subscription commits share the same lock. This avoids
    // an upgrade racing an import or a refresh that has already captured old IDs.
    fun profiles(): List<VpnProfile> = synchronized(SubscriptionMutationLock.lock) {
        val snapshot = readProfiles()
        migrateSubscriptionReferencesLocked(subscriptionPrefs, snapshot)
        snapshot.toList()
    }

    /** Read current identities for an inert native-group stage without migrating or selecting. */
    internal fun nativePlanProfileSnapshot(): List<VpnProfile> = synchronized(SubscriptionMutationLock.lock) {
        readProfiles().toList()
    }

    private data class ParsedEntry(val raw: String, val profile: VpnProfile?)
    private data class ParsedSnapshot(val entries: List<ParsedEntry>, val profiles: List<VpnProfile>)

    // Call only under SubscriptionMutationLock. Reuse an immutable parsed snapshot
    // across screens and selection operations until the exact persisted payload changes.
    private fun readSnapshot(): ParsedSnapshot {
        val encoded = prefs.getString("profiles", "").orEmpty()
        return profileSnapshots.getOrRead(encoded) {
            val entries = rawLinks(encoded).map { raw ->
                ParsedEntry(raw, runCatching { VpnShareLinkParser.parse(raw) }.getOrNull())
            }
            ParsedSnapshot(entries, entries.mapNotNull { it.profile }.distinctBy { it.identity })
        }
    }

    private fun readProfiles(): List<VpnProfile> = readSnapshot().profiles

    private fun selectedProfile(raw: String): VpnProfile? {
        // A cold service startup needs only the selected share link, not every saved profile.
        val encoded = prefs.getString("profiles", "").orEmpty()
        return profileSnapshots.peek(encoded)?.entries?.firstOrNull { it.raw == raw }?.profile
            ?: runCatching { VpnShareLinkParser.parse(raw) }.getOrNull()
    }

    /**
     * Migrate subscription-owned profile IDs after identity rules become more
     * precise. Without this, saved subscriptions render their former nodes as
     * standalone profiles after an app update.
     */
    fun migrateSubscriptionReferences(
        subscriptionPrefs: android.content.SharedPreferences
    ): Int = synchronized(SubscriptionMutationLock.lock) {
        if (subscriptionPrefs.getBoolean(REFERENCE_SCHEMA, false)) 0
        else migrateSubscriptionReferencesLocked(subscriptionPrefs, readProfiles())
    }

    private fun migrateSubscriptionReferencesLocked(
        subscriptionPrefs: android.content.SharedPreferences,
        snapshot: List<VpnProfile>
    ): Int {
        if (subscriptionPrefs.getBoolean(REFERENCE_SCHEMA, false)) return 0
        val currentSubscriptionKeys = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()
            .mapTo(mutableSetOf()) { SubscriptionKey.key(subscriptionPrefs, it) }
        val currentIdentities = snapshot.mapTo(mutableSetOf()) { it.identity }
        val replacements = priorIdentityReplacements(snapshot)
        val updates = migrateSubscriptionReferenceValues(
            values = subscriptionPrefs.all,
            subscriptionKeys = currentSubscriptionKeys,
            currentIdentities = currentIdentities,
            replacements = replacements
        )
        val editor = subscriptionPrefs.edit()
        updates.forEach { (key, value) ->
            when (value) {
                is Set<*> -> editor.putStringSet(key, value.filterIsInstance<String>().toSet())
                is String -> editor.putString(key, value)
                else -> error("Unexpected migration value")
            }
        }
        check(editor.putBoolean(REFERENCE_SCHEMA, true).commit()) {
            "Не удалось обновить привязки серверов к подпискам"
        }
        return updates.size
    }

    private companion object {
        const val MANUAL_BINDING = "selected_manual_selector"
        const val REFERENCE_SCHEMA = "profile_reference_migration_v3"
        private val profileSnapshots = ProfileSnapshotCache<ParsedSnapshot>()
    }

    fun selected(): VpnProfile? {
        synchronized(SubscriptionMutationLock.lock) {
            migrateSubscriptionReferences(subscriptionPrefs)
            val saved = prefs.getString("selected", null)
            val selected = saved?.let(::selectedProfile)
            if (prefs.contains(MANUAL_BINDING)) {
                val marker = bindingValueLocked()
                return selected?.takeIf { marker != null && bindingMatchesLocked(marker, it.identity) }
            }
            if (selected != null) return selected
            val fallback = readSnapshot().entries.firstNotNullOfOrNull { entry ->
                entry.profile?.let { entry.raw to it }
            } ?: return null
            prefs.edit().putString("selected", fallback.first).apply()
            return fallback.second
        }
    }

    fun save(link: String): VpnProfile {
        synchronized(SubscriptionMutationLock.lock) {
            migrateSubscriptionReferences(subscriptionPrefs)
            val parsed = VpnShareLinkParser.parse(link)
            val links = readSnapshot().entries.filterNot { it.profile?.identity == parsed.identity }
                .map { it.raw } + link.trim()
            persist(links)
            check(prefs.edit().putString("selected", link.trim()).remove(MANUAL_BINDING).commit()) { "Не удалось выбрать профиль" }
            return parsed
        }
    }

    fun saveAll(items: List<Pair<String, VpnProfile>>): Int {
        synchronized(SubscriptionMutationLock.lock) {
            migrateSubscriptionReferences(subscriptionPrefs)
            saveAllInternal(items)
            return items.size
        }
    }

    /**
     * Saves an import and returns the already-parsed merged profile list.
     * This avoids parsing every stored share link a second time immediately
     * after importing a large subscription.
     */
    fun saveAllAndGetProfiles(items: List<Pair<String, VpnProfile>>): List<VpnProfile> =
        synchronized(SubscriptionMutationLock.lock) {
            migrateSubscriptionReferences(subscriptionPrefs)
            saveAllInternal(items)
        }

    private fun saveAllInternal(items: List<Pair<String, VpnProfile>>): List<VpnProfile> {
        require(items.isNotEmpty()) { "Подписка не содержит поддерживаемых профилей" }
        val byIdentity = LinkedHashMap<String, Pair<String, VpnProfile>>()
        readSnapshot().entries.forEach { entry ->
            entry.profile?.let { profile -> byIdentity[profile.identity] = entry.raw to profile }
        }
        items.forEach { (raw, profile) ->
            byIdentity[profile.identity] = raw.trim() to profile
        }

        persist(byIdentity.values.map { it.first })
        val currentSelected = prefs.getString("selected", null)
        val selectedIdentity = currentSelected?.let { selectedRaw ->
            // The import has just replaced the payload; use its already-parsed entries.
            byIdentity.values.firstOrNull { it.first == selectedRaw }?.second?.identity
                ?: runCatching { VpnShareLinkParser.parse(selectedRaw).identity }.getOrNull()
        }
        if (!prefs.contains(MANUAL_BINDING) && (selectedIdentity == null || selectedIdentity !in byIdentity.keys)) {
            check(prefs.edit().putString("selected", items.first().first.trim()).commit()) {
                "Не удалось сохранить выбранный профиль"
            }
        }
        return byIdentity.values.map { it.second }
    }

    fun select(profile: VpnProfile) {
        synchronized(SubscriptionMutationLock.lock) {
            migrateSubscriptionReferences(subscriptionPrefs)
            val raw = readSnapshot().entries.firstOrNull {
                it.profile?.identity == profile.identity
            }?.raw ?: throw IllegalStateException("Сервер уже изменён или удалён. Откройте актуальный список.")
            check(prefs.edit().putString("selected", raw).remove(MANUAL_BINDING).commit()) { "Не удалось выбрать профиль" }
        }
    }

    /** Exact raw record for compare-and-restore; never fall back to another profile. */
    internal data class SelectionRecord(val raw: String?, val manualBinding: String?) {
        override fun toString() = "SelectionRecord(redacted)"
    }

    internal fun selectionRecord(): SelectionRecord = synchronized(SubscriptionMutationLock.lock) {
        selectionRecordLocked()
    }

    private fun selectionRecordLocked() = SelectionRecord(
        prefs.getString("selected", null), if (prefs.contains(MANUAL_BINDING))
            (runCatching { prefs.getString(MANUAL_BINDING, null) }.getOrNull() ?: "!invalid") else null
    )

    private fun bindingValueLocked(): ManualSelectorBinding? =
        ManualSelectorBinding.decode(runCatching { prefs.getString(MANUAL_BINDING, null) }.getOrNull())

    private fun bindingMatchesLocked(binding: ManualSelectorBinding, identity: String): Boolean {
        val key = binding.sourceKey
        val source = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()
            .filter { SubscriptionKey.stable(it) == key }.singleOrNull() ?: return false
        if (SubscriptionKey.key(subscriptionPrefs, source) != key) return false
        return runCatching {
            val membership = subscriptionPrefs.getStringSet("profiles_$key", emptySet()).orEmpty()
            val groups = SingBoxConfigImporter.decodeGroups(subscriptionPrefs.getString("groups_$key", null))
            val choices = ManualSelectorChoices.decode(subscriptionPrefs.all["manual_selector_choices_$key"])
            binding.matches(identity, groups, membership, choices)
        }.getOrDefault(false)
    }

    internal fun currentManualBinding(): String? = synchronized(SubscriptionMutationLock.lock) {
        selectionRecordLocked().manualBinding
    }

    /** Reconnect may validate a previously admitted logical binding independently
     * of the current browsing selection. New manual starts must match both. */
    internal fun validatesManualBinding(
        encoded: String, identity: String, sourceKey: String, requireSelected: Boolean
    ): Boolean = synchronized(SubscriptionMutationLock.lock) {
        val binding = ManualSelectorBinding.decode(encoded) ?: return@synchronized false
        if (binding.sourceKey != sourceKey) return@synchronized false
        if (requireSelected && (selectionRecordLocked().manualBinding != encoded ||
                prefs.getString("selected", null)?.let(::selectedProfile)?.identity != identity))
            return@synchronized false
        bindingMatchesLocked(binding, identity)
    }

    internal fun restoreSelectionIfCurrent(expected: SelectionRecord, previous: SelectionRecord): Boolean =
        synchronized(SubscriptionMutationLock.lock) {
            if (selectionRecordLocked() != expected) return@synchronized false
            prefs.edit().putString("selected", previous.raw).putString(MANUAL_BINDING, previous.manualBinding).commit()
        }

    internal data class ManualSelectionMutation(
        val before: SelectionRecord, val after: SelectionRecord,
        val sourceKey: String, val previousChoices: String?, val nextChoices: String, val generation: Long
    ) {
        override fun toString() = "ManualSelectionMutation(redacted)"
    }

    /** Revalidate the exact source and current group at confirmation, not the stale dialog. */
    internal fun selectManualSelector(url: String, groupTag: String, profile: VpnProfile): ManualSelectionMutation =
        synchronized(SubscriptionMutationLock.lock) {
            migrateSubscriptionReferences(subscriptionPrefs)
            check(url in subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()) { "Подписка уже удалена" }
            val key = SubscriptionKey.key(subscriptionPrefs, url)
            val snapshot = readSnapshot()
            val raw = snapshot.entries.firstOrNull { it.profile?.identity == profile.identity }?.raw
                ?: error("Сервер уже удалён. Откройте актуальный список.")
            val sourceIds = subscriptionPrefs.getStringSet("profiles_$key", emptySet()).orEmpty()
                .intersect(snapshot.profiles.mapTo(hashSetOf()) { it.identity })
            val groups = SingBoxConfigImporter.decodeGroups(subscriptionPrefs.getString("groups_$key", null))
            val choiceKey = "manual_selector_choices_$key"
            val previous = subscriptionPrefs.all[choiceKey]
            val chosen = ManualSelectorChoices.decode(previous).choose(groupTag, profile.identity, groups, sourceIds)
                ?: error("Группа изменилась. Выберите сервер заново.")
            val encoded = checkNotNull(chosen.encode())
            val before = selectionRecordLocked()
            val existing = ManualSelectorBinding.decode(before.manualBinding)
            val binding = existing?.takeIf {
                it.sourceKey == key && it.tagDigest == ManualSelectorChoices.tagDigest(groupTag) &&
                    bindingMatchesLocked(it, profile.identity)
            }?.encode() ?: ManualSelectorBinding.create(key, groupTag, profile.identity).encode()
            val generation = subscriptionPrefs.getLong("refresh_generation_$key", 0L)
            check(subscriptionPrefs.edit().putString(choiceKey, encoded).commit()) { "Не удалось сохранить выбор группы" }
            if (!prefs.edit().putString("selected", raw).putString(MANUAL_BINDING, binding).commit()) {
                // Both writes are serialized; a failed second write cannot authorize a different member.
                subscriptionPrefs.edit().putString(choiceKey, previous as? String).commit()
                error("Не удалось выбрать профиль")
            }
            ManualSelectionMutation(before, selectionRecordLocked(), key, previous as? String, encoded, generation)
        }

    /** A refused transition keeps the live logical row; if it retired, selection remains
     * pending rather than manufacturing a new provider choice. */
    internal fun restoreActiveManualSelection(encoded: String, identity: String) = synchronized(SubscriptionMutationLock.lock) {
        val raw = readSnapshot().entries.firstOrNull { it.profile?.identity == identity }?.raw
        check(prefs.edit().putString("selected", raw).putString(MANUAL_BINDING, encoded).commit()) {
            "Не удалось восстановить выбор"
        }
    }

    internal fun restoreManualSelectionIfCurrent(mutation: ManualSelectionMutation): Boolean =
        synchronized(SubscriptionMutationLock.lock) {
            if (selectionRecordLocked() != mutation.after) return@synchronized false
            val key = mutation.sourceKey
            val choiceKey = "manual_selector_choices_$key"
            // Never undo a refresh's retirement or a different explicit decision.
            if (subscriptionPrefs.getLong("refresh_generation_$key", 0L) == mutation.generation &&
                subscriptionPrefs.all[choiceKey] == mutation.nextChoices) {
                if (!subscriptionPrefs.edit().putString(choiceKey, mutation.previousChoices).commit())
                    return@synchronized false
            }
            restoreSelectionIfCurrent(mutation.after, mutation.before)
        }

    fun remove(profile: VpnProfile) {
        synchronized(SubscriptionMutationLock.lock) {
            migrateSubscriptionReferences(subscriptionPrefs)
            val remaining = readSnapshot().entries.filterNot { it.profile?.identity == profile.identity }.map { it.raw }
            persist(remaining)
            val selected = prefs.getString("selected", null)
            if (selected != null && runCatching {
                    VpnShareLinkParser.parse(selected).identity == profile.identity
                }.getOrDefault(false)) {
                prefs.edit().putString("selected", if (prefs.contains(MANUAL_BINDING)) null else remaining.firstOrNull()).commit()
            }
        }
    }

    fun removeAll(profiles: Collection<VpnProfile>) {
        synchronized(SubscriptionMutationLock.lock) {
            migrateSubscriptionReferences(subscriptionPrefs)
            if (profiles.isEmpty()) return
            val identities = profiles.map { it.identity }.toSet()
            val remaining = readSnapshot().entries.filterNot { entry -> entry.profile?.identity?.let { it in identities } == true }.map { it.raw }
            persist(remaining)
            val selected = prefs.getString("selected", null)
            if (selected != null && runCatching {
                    VpnShareLinkParser.parse(selected).identity in identities
                }.getOrDefault(false)) {
                check(prefs.edit().putString("selected", if (prefs.contains(MANUAL_BINDING)) null else remaining.firstOrNull()).commit()) {
                    "Не удалось обновить выбранный профиль"
                }
            }
        }
    }

    private fun rawLinks(encoded: String): List<String> = encoded
        .lines().filter(String::isNotBlank).mapNotNull { encoded ->
            runCatching { String(Base64.decode(encoded, Base64.NO_WRAP), Charsets.UTF_8) }.getOrNull()
        }

    private fun persist(links: List<String>) {
        val encoded = links.joinToString("\n") {
            Base64.encodeToString(it.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        }
        check(prefs.edit().putString("profiles", encoded).commit()) {
            "Не удалось сохранить список профилей"
        }
    }
}

internal fun encodeProviderOrder(
    entries: List<Pair<String, VpnProfile>>,
    providerOrder: List<String> = entries.map { it.second.identity }
): String {
    val ids = entries.map { it.second.identity }.toSet()
    val order = providerOrder.filter { it in ids || it.startsWith(PROVIDER_GROUP_ORDER_PREFIX) }
    return org.json.JSONArray((order + ids).distinct()).toString()
}

internal fun inProviderOrder(profiles: List<VpnProfile>, encoded: String?): List<VpnProfile> {
    if (encoded.isNullOrBlank()) return profiles
    val ids = runCatching { org.json.JSONArray(encoded) }.getOrNull() ?: return profiles
    val positions = HashMap<String, Int>()
    for (index in 0 until ids.length()) positions[ids.optString(index)] = index
    return profiles.sortedBy { positions[it.identity] ?: Int.MAX_VALUE }
}
