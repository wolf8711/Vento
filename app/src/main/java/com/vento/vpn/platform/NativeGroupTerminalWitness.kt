package com.vento.vpn.platform

import java.net.InetAddress

/**
 * Staging-only per-generation diagnostic correlation. A NEW event associates
 * an exact tuple with a native ID but never proves which member was used.
 * Only terminal evidence establishes the selected leaf, after the flow.
 * A transport/session reset invalidates all pending observations.
 */
internal class NativeGroupTerminalWitness(
    private val generation: Long,
    members: Map<String, String>,
    private val allowsTarget: (InetAddress) -> Boolean
) {
    internal enum class Network(val wire: String) { TCP("tcp"), UDP("udp") }
    internal data class Tuple(val source: InetAddress, val sourcePort: Int,
                              val target: InetAddress, val targetPort: Int, val network: Network = Network.TCP) {
        init {
            require(sourcePort in 1..65535 && targetPort in 1..65535)
            require(source.address.size == target.address.size)
        }
    }
    internal data class Terminal(
        val id: String, val tuple: Tuple, val outbound: String,
        val chain: List<String>, val detour: List<String>,
        val inbound: String, val inboundType: String, val network: String,
        val sent: Long, val received: Long, val closedAt: Long
    )
    internal data class Match(val memberTag: String, val profileIdentity: String)
    private data class Pending(var id: String? = null, var terminal: Match? = null, var terminalRecord: Terminal? = null,
                               var duplicateTerminal: Boolean = false,
                               var invalid: Boolean = false, var consumed: Boolean = false, var udpCloseClaimed: Boolean = false)
    private val memberIds = members.toMap()
    private val records = mutableMapOf<Tuple, Pending>()
    private val nativeIds = mutableMapOf<String, Tuple>()
    private var valid = true

    init {
        require(generation > 0 && memberIds.size in 2..32)
        require(memberIds.values.distinct().size == memberIds.size)
        require(memberIds.keys.all { it.matches(Regex("vento-member-[0-9]+")) })
    }

    // No tuple reuse during a session: a delayed native event cannot be
    // attributed to a later socket with the same ephemeral port.
    @Synchronized fun expect(currentGeneration: Long, tuple: Tuple): Boolean {
        if (!valid || generation != currentGeneration || !allowsTarget(tuple.target) ||
            tuple in records || records.size >= 4096) return false
        records[tuple] = Pending()
        return true
    }

    @Synchronized fun observeNew(currentGeneration: Long, tuple: Tuple, id: String,
                                 inbound: String, inboundType: String, network: String) {
        if (!valid || generation != currentGeneration) return
        val candidate = records[tuple] ?: return
        if (candidate.consumed || candidate.invalid) return
        if (id.isBlank() || inbound != "vento-tun" ||
            inboundType != "tun" || network != tuple.network.wire || candidate.terminal != null) {
            candidate.invalid = true
            return
        }
        // The pinned libbox stream re-announces NEW when SPEC 138 updates
        // live metadata with the actual selected member. Only an identical
        // tuple/native ID association is idempotent, before terminal closure.
        // Never accept a different ID or a reused native ID on another tuple.
        if (candidate.id != null) {
            if (candidate.id != id || nativeIds[id] != tuple) candidate.invalid = true
            return
        }
        val previous = nativeIds[id]
        if (previous != null) {
            records[previous]?.invalid = true
            candidate.invalid = true
            return
        }
        candidate.id = id
        nativeIds[id] = tuple
    }

    @Synchronized fun observeTerminal(currentGeneration: Long, terminal: Terminal) {
        if (!valid || generation != currentGeneration) return
        val candidate = records[terminal.tuple] ?: return
        if (candidate.invalid) return
        // The native service can emit the same CLOSED metadata twice: the
        // ticker sees the closed history before leave() publishes its event.
        // Match every field, including ID, byte totals, timestamp and chain.
        // Never reinterpret a conflicting replay as a successful flow.
        val prior = candidate.terminalRecord
        if (prior != null) {
            if (prior != terminal) candidate.invalid = true
            else candidate.duplicateTerminal = true
            return
        }
        if (candidate.consumed) return
        val identity = memberIds[terminal.outbound]
        if (candidate.id == null || candidate.id != terminal.id ||
            candidate.terminal != null || identity == null ||
            terminal.chain != listOf(terminal.outbound, "proxy") ||
            terminal.detour.isNotEmpty() || terminal.inbound != "vento-tun" ||
            terminal.inboundType != "tun" || terminal.network != terminal.tuple.network.wire ||
            terminal.sent <= 0 || terminal.received <= 0 || terminal.closedAt <= 0) {
            candidate.invalid = true
            return
        }
        candidate.terminalRecord = terminal.copy(chain = terminal.chain.toList(), detour = terminal.detour.toList())
        candidate.terminal = Match(terminal.outbound, identity)
    }

    /** Only an already observed, exact UDP fixture tuple may request its
     * own retirement. This ID is not a leaf proof or permission to send.
     * A native ID cannot be reused or claimed twice, even if close fails. */
    @Synchronized fun claimUdpCloseId(currentGeneration: Long, tuple: Tuple): String? {
        if (!valid || generation != currentGeneration || tuple.network != Network.UDP) return null
        val candidate = records[tuple] ?: return null
        val id = candidate.id ?: return null
        if (candidate.invalid || candidate.consumed || candidate.terminal != null ||
            candidate.udpCloseClaimed || nativeIds[id] != tuple) return null
        candidate.udpCloseClaimed = true
        return id
    }

    /** Consume at most once. A missing match is never interpreted as success. */
    @Synchronized fun consume(currentGeneration: Long, tuple: Tuple): Match? {
        if (!valid || generation != currentGeneration) return null
        val candidate = records[tuple] ?: return null
        if (candidate.invalid || candidate.consumed) return null
        return candidate.terminal?.also { candidate.consumed = true }
    }

    // Staging diagnostic reason for missing terminal evidence. Does not
    // grant any access or expose profile identities, addresses or native IDs.
    @Synchronized fun diagnosticState(currentGeneration: Long, tuple: Tuple): String {
        if (!valid || generation != currentGeneration) return "inactive"
        val candidate = records[tuple] ?: return "unregistered"
        return when {
            candidate.invalid -> "invalid"
            candidate.duplicateTerminal -> if (candidate.consumed) "consumed-identical-replay" else "terminal-identical-replay"
            candidate.consumed -> "consumed"
            candidate.terminal != null -> "terminal"
            candidate.id != null -> "new-only"
            else -> "expected-only"
        }
    }

    @Synchronized fun invalidate() {
        valid = false
        records.clear()
        nativeIds.clear()
    }
}
