package com.vento.vpn.core.profile

import android.content.Context

/** Resolves the provider policy belonging to the currently selected subscription profile. */
class XrayRuntimePolicyStore(context: Context) {
    private val profileStore = VpnProfileStore(context)
    private val prefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)

    fun forProfile(profile: VpnProfile): String? {
        // Ignore legacy numeric hashCode keys. Current profiles and policies are
        // resolved only from the collision-resistant subscription namespace.
        val currentIdentities = profileStore.profiles().mapTo(mutableSetOf()) { it.identity }
        val keys = prefs.all.keys.filter {
            it.startsWith("profiles_") && it.removePrefix("profiles_").matches(Regex("[0-9a-f]{32}"))
        }
        var bestExactPolicy: String? = null
        var bestExactUpdated = Long.MIN_VALUE
        val legacyPolicies = linkedMapOf<String, String>()
        for (storageKey in keys) {
            val identities = prefs.getStringSet(storageKey, emptySet()).orEmpty()
            val exactMatch = profile.identity in identities
            val legacyId = profile.legacyIdentity
            val legacyMatch = !exactMatch && legacyId != null &&
                legacyId in identities && legacyId !in currentIdentities
            if (!exactMatch && !legacyMatch) continue
            val suffix = storageKey.removePrefix("profiles_")
            val policy = prefs.getString("runtime_policy_$suffix", null)?.takeIf(String::isNotBlank) ?: continue
            if (exactMatch) {
                val updated = prefs.getLong("updated_$suffix", 0L)
                if (updated >= bestExactUpdated) {
                    bestExactUpdated = updated
                    bestExactPolicy = policy
                }
            } else {
                legacyPolicies[storageKey] = policy
            }
        }
        // A legacy ID shared by multiple now-distinct profiles cannot identify
        // which source policy owns this node. Never apply an arbitrary policy;
        // an exact identity or a single legacy owner will become available after refresh.
        if (bestExactPolicy != null) return bestExactPolicy
        return legacyPolicies.values.distinct().singleOrNull()
    }
}
