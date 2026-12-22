package com.vento.vpn.platform

/** A TCP port handshake is not evidence that a UDP-based VPN protocol works. */
internal fun isUdpAutoProtocol(protocol: String): Boolean =
    protocol.lowercase() in setOf("hysteria", "hysteria+", "hysteria2", "tuic", "wireguard", "amneziawg")

internal data class AutoCandidateEvidence(
    val identity: String,
    val udp: Boolean,
    val tcpMillis: Long?,
    val cachedProxyMillis: Long?,
    val cachedHttpsOk: Boolean,
    val cachedTcpMillis: Long?
)

private val preliminaryOrder =
    compareBy<AutoCandidateEvidence> { if (it.udp) it.cachedProxyMillis ?: Long.MAX_VALUE else it.tcpMillis ?: Long.MAX_VALUE }
        .thenBy { it.cachedProxyMillis ?: Long.MAX_VALUE }
        .thenByDescending { it.cachedHttpsOk }
        .thenBy { if (it.udp) Long.MAX_VALUE else it.cachedTcpMillis ?: Long.MAX_VALUE }

/** Check both transport families even if all UDP endpoints fail a TCP handshake. */
internal fun autoProbeShortlist(candidates: List<AutoCandidateEvidence>, limit: Int): List<AutoCandidateEvidence> {
    if (limit <= 0) return emptyList()
    val tcp = candidates.filterNot { it.udp }.sortedWith(preliminaryOrder).iterator()
    val udp = candidates.filter { it.udp }.sortedWith(preliminaryOrder).iterator()
    return buildList {
        while (size < limit && (tcp.hasNext() || udp.hasNext())) {
            if (tcp.hasNext()) add(tcp.next())
            if (size < limit && udp.hasNext()) add(udp.next())
        }
    }
}

/**
 * A successful URL test from this AUTO run outranks all cached results. Failed headless
 * checks are retained as last-resort candidates because full TUN is still authoritative.
 * No previous manually selected identity participates in ordering.
 */
internal fun autoAttemptOrder(
    candidates: List<AutoCandidateEvidence>,
    freshProxyMillis: Map<String, Long?>
): List<String> = candidates.sortedWith(
    compareBy<AutoCandidateEvidence> {
        when {
            freshProxyMillis[it.identity] != null -> 0
            it.identity in freshProxyMillis -> 4
            it.cachedProxyMillis != null -> 1
            it.tcpMillis != null || it.cachedHttpsOk -> 2
            else -> 3
        }
    }.thenBy {
        freshProxyMillis[it.identity] ?: it.cachedProxyMillis ?: it.tcpMillis ?:
            it.cachedTcpMillis?.takeUnless { _ -> it.udp } ?: Long.MAX_VALUE
    }
).map { it.identity }
