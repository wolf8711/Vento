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
