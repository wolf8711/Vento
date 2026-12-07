package com.vento.vpn.core.profile

import android.content.Context
import android.util.Base64

/**
 * Unified store. Uses the original VLESS preference namespace and keys so
 * previously saved VLESS profiles remain readable without migration loss.
 */
class VpnProfileStore(context: Context) {
    private val prefs = context.getSharedPreferences("vento_profiles", Context.MODE_PRIVATE)

    @Synchronized fun profiles(): List<VpnProfile> = rawLinks().mapNotNull { raw ->
        runCatching { VpnShareLinkParser.parse(raw) }.getOrNull()
    }.distinctBy { it.identity }

    @Synchronized fun selected(): VpnProfile? {
        val raw = prefs.getString("selected", null) ?: rawLinks().firstOrNull() ?: return null
        return runCatching { VpnShareLinkParser.parse(raw) }.getOrNull()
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
        require(items.isNotEmpty()) { "Подписка не содержит поддерживаемых профилей" }
        val byIdentity = LinkedHashMap<String, String>()
        (rawLinks().mapNotNull { raw ->
            runCatching { VpnShareLinkParser.parse(raw).let { it.identity to raw } }.getOrNull()
        } + items.map { (raw, profile) -> profile.identity to raw.trim() })
            .forEach { (identity, raw) -> byIdentity[identity] = raw }
        val mergedLinks = byIdentity.values.toList()
        persist(mergedLinks)
        val currentSelected = prefs.getString("selected", null)
        val selectedStillExists = currentSelected?.let { selectedRaw ->
            runCatching { VpnShareLinkParser.parse(selectedRaw).identity in byIdentity.keys }.getOrDefault(false)
        } == true
        if (!selectedStillExists) {
            check(prefs.edit().putString("selected", items.first().first.trim()).commit()) {
                "Не удалось сохранить выбранный профиль"
            }
        }
        return items.size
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
