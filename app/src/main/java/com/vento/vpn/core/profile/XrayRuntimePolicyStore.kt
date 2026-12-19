package com.vento.vpn.core.profile

import android.content.Context

/** Resolves the provider policy belonging to the currently selected subscription profile. */
class XrayRuntimePolicyStore(context: Context) {
    private val prefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)

    fun forProfile(profile: VpnProfile): String? {
        val keys = prefs.all.keys.filter { it.startsWith("profiles_") }
        var bestPolicy: String? = null
        var bestUpdated = Long.MIN_VALUE
        for (storageKey in keys) {
            val identities = prefs.getStringSet(storageKey, emptySet()).orEmpty()
            if (profile.identity !in identities) continue
            val suffix = storageKey.removePrefix("profiles_")
            val policy = prefs.getString("runtime_policy_$suffix", null)?.takeIf(String::isNotBlank) ?: continue
            val updated = prefs.getLong("updated_$suffix", 0L)
            if (updated >= bestUpdated) {
                bestUpdated = updated
                bestPolicy = policy
            }
        }
        return bestPolicy
    }
}
