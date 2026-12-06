package com.vento.vpn.core.packet

/**
 * Per-flow TCP lifecycle model. Sequence numbers are unsigned 32-bit values.
 * This class validates transitions; it is not a complete TCP implementation:
 * congestion control, retransmission timers, out-of-order queues and window scaling
 * must be provided by the stream engine before production use.
 */
enum class TcpConnectionState {
    SYN_RECEIVED, ESTABLISHED, CLOSE_WAIT, FIN_WAIT, LAST_ACK, CLOSED, RESET
}

data class TcpFlowKey(
    val localAddress: String,
    val localPort: Int,
    val remoteAddress: String,
    val remotePort: Int
)

class TcpFlowState(
    val key: TcpFlowKey,
    clientInitialSequence: Long,
    serverInitialSequence: Long
) {
    var state: TcpConnectionState = TcpConnectionState.SYN_RECEIVED
        private set
    var nextClientSequence: Long = add32(clientInitialSequence, 1)
        private set
    var nextServerSequence: Long = add32(serverInitialSequence, 1)
        private set
    var lastClientAcknowledgment: Long = 0
        private set

    @Synchronized
    fun acceptClientSegment(segment: TcpPacket): TcpConnectionState {
        require(segment.sourcePort == key.localPort && segment.destinationPort == key.remotePort)
        require(segment.sourceAddress.contentEquals(parseIpv4(key.localAddress)))
        require(segment.destinationAddress.contentEquals(parseIpv4(key.remoteAddress)))
        if (state == TcpConnectionState.CLOSED || state == TcpConnectionState.RESET) return state
        if (segment.rst) {
            state = TcpConnectionState.RESET
            return state
        }
        if (segment.sequenceNumber != nextClientSequence) {
            throw TcpPacketException("Out-of-order client TCP segment")
        }
        if (segment.ack && segment.acknowledgmentNumber != nextServerSequence) {
            throw TcpPacketException("Unexpected client TCP acknowledgment")
        }
        nextClientSequence = add32(nextClientSequence, segment.payload.size.toLong() +
            (if (segment.syn) 1 else 0) + (if (segment.fin) 1 else 0))
        if (segment.ack) lastClientAcknowledgment = segment.acknowledgmentNumber

        state = when (state) {
            TcpConnectionState.SYN_RECEIVED -> if (segment.ack) TcpConnectionState.ESTABLISHED else state
            TcpConnectionState.ESTABLISHED -> if (segment.fin) TcpConnectionState.CLOSE_WAIT else state
            TcpConnectionState.FIN_WAIT -> if (segment.ack) TcpConnectionState.CLOSED else state
            TcpConnectionState.LAST_ACK -> if (segment.ack) TcpConnectionState.CLOSED else state
            TcpConnectionState.CLOSE_WAIT -> state
            else -> state
        }
        return state
    }

    @Synchronized
    fun recordServerBytes(byteCount: Int, fin: Boolean = false) {
        require(byteCount >= 0)
        if (state == TcpConnectionState.CLOSED || state == TcpConnectionState.RESET) return
        nextServerSequence = add32(nextServerSequence, byteCount.toLong() + if (fin) 1 else 0)
        if (fin) state = TcpConnectionState.FIN_WAIT
    }

    companion object {
        fun add32(value: Long, delta: Long): Long = (value + delta) and 0xFFFF_FFFFL
        private fun parseIpv4(value: String): ByteArray {
            val parts = value.split('.')
            require(parts.size == 4) { "TCP flow keys must use IPv4 addresses" }
            return ByteArray(4) { i ->
                val part = parts[i].toIntOrNull() ?: throw IllegalArgumentException("Invalid IPv4 address")
                require(part in 0..255)
                part.toByte()
            }
        }
    }
}

/** Thread-safe bounded flow registry; callers must remove terminal flows. */
class TcpFlowTable(private val maxFlows: Int = 256) {
    private val flows = LinkedHashMap<TcpFlowKey, TcpFlowState>()
    init { require(maxFlows > 0) }

    @Synchronized
    fun getOrCreate(key: TcpFlowKey, clientIsn: Long, serverIsn: Long): TcpFlowState {
        require(clientIsn in 0..0xFFFF_FFFFL && serverIsn in 0..0xFFFF_FFFFL)
        flows[key]?.let { return it }
        check(flows.size < maxFlows) { "TCP flow table capacity reached" }
        return TcpFlowState(key, clientIsn, serverIsn).also { flows[key] = it }
    }

    @Synchronized fun get(key: TcpFlowKey): TcpFlowState? = flows[key]
    @Synchronized fun remove(key: TcpFlowKey): TcpFlowState? = flows.remove(key)
    @Synchronized fun size(): Int = flows.size
}
