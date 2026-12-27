package com.vento.vpn.platform

/**
 * Selects the current physical upstream.
 *
 * Android's activeNetwork can be Vento's own VPN while the tunnel is running.
 * In that case the best-matching NOT_VPN callback is the authoritative signal
 * for an upstream switch and must win over the previously selected network.
 */
internal object PhysicalNetworkCandidateOrder {
    fun <T> ordered(
        active: T?,
        current: T?,
        preferred: T?,
        available: Collection<T>
    ): List<T> {
        val candidates = LinkedHashSet<T>()
        active?.takeIf { it in available }?.let(candidates::add)
        preferred?.takeIf { it in available }?.let(candidates::add)
        current?.takeIf { it in available }?.let(candidates::add)
        available.forEach(candidates::add)
        return candidates.toList()
    }
}

/** Observe available NOT_VPN networks on older Android without requesting
 * an active network (which requires a permission Vento does not possess). */
internal enum class PhysicalNetworkObserverMode { BEST_MATCHING, PASSIVE_WITH_HANDLER, PASSIVE }

internal fun physicalObserverMode(sdk: Int): PhysicalNetworkObserverMode = when {
    sdk >= 31 -> PhysicalNetworkObserverMode.BEST_MATCHING
    sdk >= 26 -> PhysicalNetworkObserverMode.PASSIVE_WITH_HANDLER
    else -> PhysicalNetworkObserverMode.PASSIVE
}

internal fun registerPhysicalNetworkObserver(
    mode: PhysicalNetworkObserverMode,
    bestMatching: () -> Unit,
    passiveWithHandler: () -> Unit,
    passive: () -> Unit
): Result<Unit> = runCatching {
    when (mode) {
        PhysicalNetworkObserverMode.BEST_MATCHING -> bestMatching()
        PhysicalNetworkObserverMode.PASSIVE_WITH_HANDLER -> passiveWithHandler()
        PhysicalNetworkObserverMode.PASSIVE -> passive()
    }
}

/** A best-matching callback is an upstream preference. Passive callbacks
 * announce every available radio, so do not replace a still-valid physical
 * default merely because a different network refreshed its link properties. */
internal fun <T> callbackPreferredPhysicalNetwork(mode: PhysicalNetworkObserverMode, network: T): T? =
    network.takeIf { mode == PhysicalNetworkObserverMode.BEST_MATCHING }
