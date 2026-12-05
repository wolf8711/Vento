package com.vento.vpn.core.packet

import java.io.Closeable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Minimal IPv4/TCP-to-stream bridge for Vento's first VLESS contour.
 *
 * Scope is deliberately narrow: unfragmented IPv4 TCP, one in-order byte stream,
 * no TCP options, retransmission, congestion control, SACK, or IPv6. It is suitable
 * for deterministic integration tests and an isolated test route, not yet a
 * general-purpose production TCP stack.
 */
class VlessTcpPacketBridge(
    private val openUpstream: (TcpFlowKey) -> Boolean,
    private val writeUpstream: (TcpFlowKey, ByteArray) -> Boolean,
    private val closeUpstream: (TcpFlowKey) -> Unit,
    private val emitPacket: (ByteArray) -> Unit,
    private val maxFlows: Int = 128,
    private val maxQueuedBytesPerFlow: Int = 256 * 1024
) : Closeable {
    private data class Flow(
        val key: TcpFlowKey,
        val clientAddress: ByteArray,
        val remoteAddress: ByteArray,
        val clientPort: Int,
        val remotePort: Int,
        val clientIsn: Long,
        val serverIsn: Long,
        var clientNext: Long,
        var serverNext: Long,
        var established: Boolean = false,
        var upstreamReady: Boolean = false,
        var clientFin: Boolean = false,
        var queuedBytes: Int = 0,
        val pending: ArrayDeque<ByteArray> = ArrayDeque()
    )

    private val flows = ConcurrentHashMap<TcpFlowKey, Flow>()
    private val nextIsn = AtomicLong(0x1357_0000L)
    @Volatile private var closed = false

    init {
        require(maxFlows > 0)
        require(maxQueuedBytesPerFlow > 0)
    }

    /** Consumes one packet read from TUN. Non-IPv4/TCP traffic is ignored. */
    fun onPacket(raw: ByteArray) {
        if (closed) return
        val packet = try { Ipv4TcpCodec.parse(raw) } catch (_: IllegalArgumentException) { return }
        if (packet.syn && !packet.ack) {
            handleSyn(packet)
            return
        }
        val key = keyOf(packet)
        val flow = flows[key] ?: return
        synchronized(flow) {
            if (flow.clientFin) return
            if (packet.rst) {
                remove(flow, sendReset = false)
                return
            }
            if (packet.ack && !flow.established) {
                if (packet.acknowledgmentNumber != flow.serverNext ||
                    packet.sequenceNumber != flow.clientNext) {
                    return
                }
                flow.established = true
            }
            if (packet.payload.isNotEmpty()) {
                if (packet.sequenceNumber != flow.clientNext) {
                    sendAck(flow)
                    return
                }
                flow.clientNext = add32(flow.clientNext, packet.payload.size.toLong())
                if (flow.upstreamReady) {
                    if (!writeUpstream(flow.key, packet.payload.copyOf())) {
                        remove(flow, sendReset = true)
                        return
                    }
                } else {
                    if (flow.queuedBytes + packet.payload.size > maxQueuedBytesPerFlow) {
                        remove(flow, sendReset = true)
                        return
                    }
                    flow.pending.addLast(packet.payload.copyOf())
                    flow.queuedBytes += packet.payload.size
                }
                sendAck(flow)
            }
            if (packet.fin) {
                if (packet.sequenceNumber + packet.payload.size.toLong() != flow.clientNext) {
                    sendAck(flow)
                    return
                }
                flow.clientNext = add32(flow.clientNext, 1)
                flow.clientFin = true
                sendAck(flow)
                closeUpstream(flow.key)
            }
        }
    }

    /** Called only after the VLESS TLS handshake and request header are complete. */
    fun onUpstreamReady(key: TcpFlowKey) {
        val flow = flows[key] ?: return
        synchronized(flow) {
            if (closed || flow.upstreamReady) return
            flow.upstreamReady = true
            emit(flow, TcpPacket.FLAG_SYN or TcpPacket.FLAG_ACK, sequenceOverride = flow.serverIsn)
            while (flow.pending.isNotEmpty()) {
                val bytes = flow.pending.removeFirst()
                flow.queuedBytes -= bytes.size
                if (!writeUpstream(flow.key, bytes)) {
                    remove(flow, sendReset = true)
                    return
                }
            }
        }
    }

    /** Sends bytes read from the VLESS stream back as TCP segments into TUN. */
    fun onUpstreamData(key: TcpFlowKey, bytes: ByteArray) {
        if (bytes.isEmpty()) return
        val flow = flows[key] ?: return
        synchronized(flow) {
            if (closed || !flow.established || flow.clientFin) return
            var offset = 0
            while (offset < bytes.size) {
                val count = minOf(MAX_SEGMENT, bytes.size - offset)
                val part = bytes.copyOfRange(offset, offset + count)
                emit(flow, TcpPacket.FLAG_ACK or TcpPacket.FLAG_PSH, part)
                flow.serverNext = add32(flow.serverNext, count.toLong())
                offset += count
            }
        }
    }

    /** Called when the VLESS stream reaches EOF or fails. */
    fun onUpstreamClosed(key: TcpFlowKey, error: Throwable?) {
        val flow = flows[key] ?: return
        synchronized(flow) {
            if (error != null) {
                remove(flow, sendReset = true)
            } else {
                if (flow.established && !flow.clientFin) {
                    emit(flow, TcpPacket.FLAG_FIN or TcpPacket.FLAG_ACK)
                    flow.serverNext = add32(flow.serverNext, 1)
                }
                flows.remove(key, flow)
            }
        }
    }

    fun activeFlowCount(): Int = flows.size

    private fun handleSyn(packet: TcpPacket) {
        val key = keyOf(packet)
        val existing = flows[key]
        if (existing != null) {
            synchronized(existing) {
                if (existing.upstreamReady) emit(existing, TcpPacket.FLAG_SYN or TcpPacket.FLAG_ACK)
            }
            return
        }
        if (closed || flows.size >= maxFlows) {
            emitReset(packet)
            return
        }
        val serverIsn = nextIsn.getAndAdd(0x101L) and 0xFFFF_FFFFL
        val flow = Flow(
            key, packet.sourceAddress.copyOf(), packet.destinationAddress.copyOf(),
            packet.sourcePort, packet.destinationPort, packet.sequenceNumber, serverIsn,
            add32(packet.sequenceNumber, 1), add32(serverIsn, 1)
        )
        if (flows.putIfAbsent(key, flow) != null) return
        if (!openUpstream(key)) remove(flow, sendReset = true)
    }

    private fun sendAck(flow: Flow) = emit(flow, TcpPacket.FLAG_ACK)

    private fun emit(flow: Flow, flags: Int, payload: ByteArray = byteArrayOf(), sequenceOverride: Long = flow.serverNext) {
        emitPacket(
            Ipv4TcpCodec.build(
                sourceAddress = flow.remoteAddress,
                destinationAddress = flow.clientAddress,
                sourcePort = flow.remotePort,
                destinationPort = flow.clientPort,
                sequenceNumber = sequenceOverride,
                acknowledgmentNumber = flow.clientNext,
                flags = flags,
                payload = payload
            )
        )
    }

    private fun emitReset(packet: TcpPacket) {
        val consumes = packet.payload.size + (if (packet.syn) 1 else 0) + (if (packet.fin) 1 else 0)
        emitPacket(
            Ipv4TcpCodec.build(
                packet.destinationAddress, packet.sourceAddress,
                packet.destinationPort, packet.sourcePort,
                0, add32(packet.sequenceNumber, consumes.toLong()),
                TcpPacket.FLAG_RST or TcpPacket.FLAG_ACK
            )
        )
    }

    private fun remove(flow: Flow, sendReset: Boolean) {
        if (!flows.remove(flow.key, flow)) return
        if (sendReset) {
            emit(flow, TcpPacket.FLAG_RST or TcpPacket.FLAG_ACK)
        }
        closeUpstream(flow.key)
    }

    private fun keyOf(packet: TcpPacket) = TcpFlowKey(
        ipv4(packet.sourceAddress), packet.sourcePort,
        ipv4(packet.destinationAddress), packet.destinationPort
    )

    private fun ipv4(bytes: ByteArray) = bytes.joinToString(".") { (it.toInt() and 0xff).toString() }

    override fun close() {
        if (closed) return
        closed = true
        flows.values.toList().forEach { flow ->
            synchronized(flow) { remove(flow, sendReset = false) }
        }
    }

    companion object {
        private const val MAX_SEGMENT = 1200
        private fun add32(value: Long, delta: Long) = (value + delta) and 0xFFFF_FFFFL
    }
}
