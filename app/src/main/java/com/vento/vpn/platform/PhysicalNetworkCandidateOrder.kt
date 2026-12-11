package com.vento.vpn.platform

/**
 * Keeps the currently selected physical upstream stable while Android reports
 * newly available networks. A known physical active network wins; otherwise
 * keep the previous upstream until it is lost, then use the callback candidate.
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
        current?.takeIf { it in available }?.let(candidates::add)
        preferred?.takeIf { it in available }?.let(candidates::add)
        available.forEach(candidates::add)
        return candidates.toList()
    }
}
