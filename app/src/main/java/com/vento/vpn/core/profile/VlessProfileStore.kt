package com.vento.vpn.core.profile

import android.content.Context
import android.util.Base64

/** Stores all imported raw links privately and remembers the active profile. */
class VlessProfileStore(context: Context) {
    private val preferences = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)

    @Synchronized fun save(link: String): VlessProfile {
        val profile = VlessUriParser.parse(link)
        val links = rawLinks().filterNot { sameProfile(it, profile) } + link.trim()
        persist(links)
        preferences.edit().putString(KEY_SELECTED, link.trim()).commit()
        return profile
    }

    @Synchronized fun saveAll(items: List<Pair<String, VlessProfile>>): Int {
        require(items.isNotEmpty()) { "Подписка не содержит VLESS-профилей" }
        val byKey = LinkedHashMap<String, String>()
        (rawLinks().mapNotNull { raw -> try { VlessUriParser.parse(raw).let { key(it) to raw } } catch (_: Exception) { null } } + items.map { (raw, profile) -> key(profile) to raw.trim() })
            .forEach { byKey[it.first] = it.second }
        persist(byKey.values.toList())
        preferences.edit().putString(KEY_SELECTED, items.first().first.trim()).commit()
        return items.size
    }

    @Synchronized fun profiles(): List<VlessProfile> = rawLinks().mapNotNull {
        try { VlessUriParser.parse(it) } catch (_: Exception) { null }
    }

    @Synchronized fun selected(): VlessProfile? {
        val raw = preferences.getString(KEY_SELECTED, null) ?: rawLinks().firstOrNull() ?: return null
        return try { VlessUriParser.parse(raw) } catch (_: Exception) { null }
    }

    @Synchronized fun select(profile: VlessProfile) {
        val raw = rawLinks().firstOrNull { try { key(VlessUriParser.parse(it)) == key(profile) } catch (_: Exception) { false } } ?: return
        preferences.edit().putString(KEY_SELECTED, raw).commit()
    }

    @Synchronized fun remove(profile: VlessProfile) {
        val remaining = rawLinks().filterNot {
            try { key(VlessUriParser.parse(it)) == key(profile) } catch (_: Exception) { false }
        }
        persist(remaining)
        val selected = preferences.getString(KEY_SELECTED, null)
        val selectedMatches = selected?.let { raw ->
            runCatching { key(VlessUriParser.parse(raw)) == key(profile) }.getOrDefault(false)
        } ?: false
        if (selectedMatches) {
            preferences.edit().putString(KEY_SELECTED, remaining.firstOrNull()).commit()
        }
    }

    @Synchronized fun clear() { preferences.edit().clear().commit() }

    private fun rawLinks(): List<String> = preferences.getString(KEY_PROFILES, "").orEmpty()
        .lines().filter { it.isNotBlank() }.mapNotNull {
            try { String(Base64.decode(it, Base64.NO_WRAP), Charsets.UTF_8) } catch (_: Exception) { null }
        }

    private fun persist(links: List<String>) {
        val encoded = links.joinToString("\n") { Base64.encodeToString(it.toByteArray(Charsets.UTF_8), Base64.NO_WRAP) }
        check(preferences.edit().putString(KEY_PROFILES, encoded).commit()) { "Не удалось сохранить список профилей" }
    }

    private fun sameProfile(raw: String, profile: VlessProfile): Boolean =
        try { key(VlessUriParser.parse(raw)) == key(profile) } catch (_: Exception) { false }

    private fun key(profile: VlessProfile) = "${profile.id}@${profile.server}:${profile.port}"

    companion object {
        private const val PREFERENCES = "vento_profiles"
        private const val KEY_PROFILES = "profiles"
        private const val KEY_SELECTED = "selected"
    }
}
