package com.vento.vpn.core.profile

/**
 * Snapshot of eligible profiles at the moment AUTO is pressed. A global search does not
 * inherit the expanded subscription or the last manually chosen profile.
 */
data class AutoCandidateScope(
    val candidates: Map<String, String?>,
    val subscriptionUrl: String? = null
) {
    val identities: Set<String> get() = candidates.keys
}

internal fun globalAutoScope(
    subscriptions: Map<String, SubscriptionListPresentation>,
    standalone: List<VpnProfile>
): AutoCandidateScope {
    val candidates = linkedMapOf<String, String?>()
    subscriptions.forEach { (url, presentation) ->
        selectableSubscriptionProfiles(presentation).forEach { profile ->
            if (profile.identity !in candidates) candidates[profile.identity] = url
        }
    }
    standalone.forEach { profile ->
        if (profile.identity !in candidates) candidates[profile.identity] = null
    }
    return AutoCandidateScope(candidates)
}

internal fun subscriptionAutoScope(url: String, identities: Set<String>): AutoCandidateScope =
    AutoCandidateScope(identities.associateWith { url }, subscriptionUrl = url)
