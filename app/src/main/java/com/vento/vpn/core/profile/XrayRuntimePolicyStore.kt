package com.vento.vpn.core.profile

import android.content.Context
import com.vento.vpn.platform.SubscriptionKey

class XrayRuntimePolicyStore(context: Context) {
    private val profileStore = VpnProfileStore(context)
    private val prefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)

    /** Only the selected publication source may supply runtime policy. */
    fun selectedSourceKey(): String? {
        val binding = profileStore.currentManualBinding()
        if (binding != null) return ManualSelectorBinding.decode(binding)?.sourceKey
        return prefs.getString("home_last_selected_subscription", null)?.let(SubscriptionKey::stable)
    }

    fun forProfile(profile: VpnProfile, sourceKey: String? = selectedSourceKey()): String? {
        val currentIdentities = profileStore.profiles().mapTo(mutableSetOf()) { it.identity }
        // Migrate real subscriptions before reading the membership snapshot.
        prefs.getStringSet("urls", emptySet()).orEmpty().toSet().forEach { SubscriptionKey.key(prefs, it) }
        val snapshot = prefs.all
        val keys = snapshot.keys.filter { it.startsWith("profiles_") && it.removePrefix("profiles_").matches(Regex("[0-9a-f]{32}")) }
        val memberships = linkedMapOf<String, String?>()
        for (storageKey in keys) {
            val suffix = storageKey.removePrefix("profiles_")
            if (sourceKey != null && suffix != sourceKey) continue
            val identities = (snapshot[storageKey] as? Set<*>) ?: emptySet<Any>()
            val legacyId = profile.legacyIdentity
            val exactMatch = profile.identity in identities
            val legacyMatch = !exactMatch && legacyId != null && legacyId in identities && legacyId !in currentIdentities
            if (!exactMatch && !legacyMatch) continue
            val raw = snapshot["runtime_policy_$suffix"] as? String
            memberships[suffix] = ProviderRuntimePolicy.forIdentity(raw, profile.identity,
                legacyId?.takeIf { it !in currentIdentities })
        }
        return ProviderRuntimePolicy.resolve(sourceKey, memberships)
    }
}
