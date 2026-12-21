package com.vento.vpn.core.profile

import android.content.Context
import android.util.Base64
import com.vento.vpn.platform.SubscriptionKey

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
 * Unified store. Uses the original VLESS preference namespace and keys so
 * previously saved VLESS profiles remain readable without migration loss.
 */
class VpnProfileStore(context: Context) {
    private val prefs = context.getSharedPreferences("vento_profiles", Context.MODE_PRIVATE)

    @Synchronized fun profiles(): List<VpnProfile> = rawLinks().mapNotNull { raw ->
        runCatching { VpnShareLinkParser.parse(raw) }.getOrNull()
    }.distinctBy { it.identity }

    /**
     * Migrate subscription-owned profile IDs after identity rules become more
     * precise. Without this, saved subscriptions render their former nodes as
     * standalone profiles after an app update.
     */
    @Synchronized fun migrateSubscriptionReferences(
        subscriptionPrefs: android.content.SharedPreferences
    ): Int {
        // Copy legacy hashCode-keyed preferences into collision-resistant keys first.
        // Keep the legacy keys untouched so an older APK can still read its own schema.
        val currentSubscriptionKeys = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()
            .mapTo(mutableSetOf()) { SubscriptionKey.key(subscriptionPrefs, it) }
        if (currentSubscriptionKeys.isEmpty()) return 0
        val currentIdentities = profiles().mapTo(mutableSetOf()) { it.identity }
        val replacements = profiles().mapNotNull { profile ->
            profile.legacyIdentity
                ?.takeIf { it.isNotBlank() && it != profile.identity }
                ?.let { it to profile.identity }
        }.groupBy({ it.first }, { it.second })
            .mapValues { (_, identities) -> identities.distinct() }
        if (replacements.isEmpty()) return 0

        val editor = subscriptionPrefs.edit()
        var changedKeys = 0
        subscriptionPrefs.all.keys.toList().forEach { key ->
            when {
                key.startsWith("profiles_") && key.removePrefix("profiles_") in currentSubscriptionKeys -> {
                    val oldIds = subscriptionPrefs.getStringSet(key, emptySet()).orEmpty()
                    val newIds = oldIds.flatMapTo(linkedSetOf()) { id ->
                        migrateLegacyIdentityReference(id, currentIdentities, replacements)
                    }
                    if (newIds != oldIds) {
                        editor.putStringSet(key, newIds)
                        changedKeys++
                    }
                }
                key.startsWith("groups_") && key.removePrefix("groups_") in currentSubscriptionKeys -> {
                    val encoded = subscriptionPrefs.getString(key, null) ?: return@forEach
                    val groups = SingBoxConfigImporter.decodeGroups(encoded)
                    if (groups.isEmpty()) return@forEach
                    val migrated = groups.map { group ->
                        val members = group.memberTags.flatMap { id ->
                            migrateLegacyIdentityReference(id, currentIdentities, replacements)
                        }.distinct()
                        val default = group.defaultTag?.let { id ->
                            migrateLegacyIdentityReference(id, currentIdentities, replacements).first()
                        }
                        group.copy(memberTags = members, defaultTag = default)
                    }
                    val updated = SingBoxConfigImporter.encodeGroups(migrated)
                    if (updated != encoded) {
                        editor.putString(key, updated)
                        changedKeys++
                    }
                }
                key.startsWith("selected_profile_") && key.removePrefix("selected_profile_") in currentSubscriptionKeys -> {
                    val selected = subscriptionPrefs.getString(key, null) ?: return@forEach
                    // A selected ID that is already current must never be redirected
                    // to another profile merely because it is also a legacy alias.
                    val replacement = migrateLegacyIdentityReference(
                        selected, currentIdentities, replacements
                    ).first().takeIf { it != selected }
                    if (replacement != null) {
                        editor.putString(key, replacement)
                        changedKeys++
                    }
                }
            }
        }
        if (changedKeys > 0) check(editor.commit()) { "Не удалось обновить привязки серверов к подпискам" }
        return changedKeys
    }

    @Synchronized fun selected(): VpnProfile? {
        val saved = prefs.getString("selected", null)
        val selected = saved?.let { raw ->
            runCatching { VpnShareLinkParser.parse(raw) }.getOrNull()
        }
        if (selected != null) return selected
        val fallback = rawLinks().firstNotNullOfOrNull { raw ->
            runCatching { raw to VpnShareLinkParser.parse(raw) }.getOrNull()
        } ?: return null
        prefs.edit().putString("selected", fallback.first).apply()
        return fallback.second
    }

    @Synchronized fun save(link: String): VpnProfile {
        val parsed = VpnShareLinkParser.parse(link)
        val links = rawLinks().filterNot { raw ->
            runCatching { VpnShareLinkParser.parse(raw).identity == parsed.identity }.getOrDefault(false)
        } + link.trim()
        persist(links)
        check(prefs.edit().putString("selected", link.trim()).commit()) { "Не удалось выбрать профиль" }
        return parsed
    }

    @Synchronized fun saveAll(items: List<Pair<String, VpnProfile>>): Int {
        saveAllInternal(items)
        return items.size
    }

    /**
     * Saves an import and returns the already-parsed merged profile list.
     * This avoids parsing every stored share link a second time immediately
     * after importing a large subscription.
     */
    @Synchronized fun saveAllAndGetProfiles(items: List<Pair<String, VpnProfile>>): List<VpnProfile> =
        saveAllInternal(items)

    private fun saveAllInternal(items: List<Pair<String, VpnProfile>>): List<VpnProfile> {
        require(items.isNotEmpty()) { "Подписка не содержит поддерживаемых профилей" }
        val byIdentity = LinkedHashMap<String, Pair<String, VpnProfile>>()
        rawLinks().forEach { raw ->
            runCatching {
                VpnShareLinkParser.parse(raw).let { profile ->
                    byIdentity[profile.identity] = raw to profile
                }
            }
        }
        items.forEach { (raw, profile) ->
            byIdentity[profile.identity] = raw.trim() to profile
        }

        persist(byIdentity.values.map { it.first })
        val currentSelected = prefs.getString("selected", null)
        val selectedIdentity = currentSelected?.let { selectedRaw ->
            runCatching { VpnShareLinkParser.parse(selectedRaw).identity }.getOrNull()
        }
        if (selectedIdentity == null || selectedIdentity !in byIdentity.keys) {
            check(prefs.edit().putString("selected", items.first().first.trim()).commit()) {
                "Не удалось сохранить выбранный профиль"
            }
        }
        return byIdentity.values.map { it.second }
    }

    @Synchronized fun select(profile: VpnProfile) {
        val raw = rawLinks().firstOrNull { raw ->
            runCatching { VpnShareLinkParser.parse(raw).identity == profile.identity }.getOrDefault(false)
        } ?: return
        check(prefs.edit().putString("selected", raw).commit()) { "Не удалось выбрать профиль" }
    }

    @Synchronized fun remove(profile: VpnProfile) {
        val remaining = rawLinks().filterNot { raw ->
            runCatching { VpnShareLinkParser.parse(raw).identity == profile.identity }.getOrDefault(false)
        }
        persist(remaining)
        val selected = prefs.getString("selected", null)
        if (selected != null && runCatching {
                VpnShareLinkParser.parse(selected).identity == profile.identity
            }.getOrDefault(false)) {
            prefs.edit().putString("selected", remaining.firstOrNull()).commit()
        }
    }

    @Synchronized fun removeAll(profiles: Collection<VpnProfile>) {
        if (profiles.isEmpty()) return
        val identities = profiles.map { it.identity }.toSet()
        val remaining = rawLinks().filterNot { raw ->
            runCatching { VpnShareLinkParser.parse(raw).identity in identities }.getOrDefault(false)
        }
        persist(remaining)
        val selected = prefs.getString("selected", null)
        if (selected != null && runCatching {
                VpnShareLinkParser.parse(selected).identity in identities
            }.getOrDefault(false)) {
            check(prefs.edit().putString("selected", remaining.firstOrNull()).commit()) {
                "Не удалось обновить выбранный профиль"
            }
        }
    }

    private fun rawLinks(): List<String> = prefs.getString("profiles", "").orEmpty()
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
