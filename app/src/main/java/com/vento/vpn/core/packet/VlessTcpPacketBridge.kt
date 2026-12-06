package com.vento.vpn.core.packet

import java.io.Closeable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * IPv4 TCP stream adapter for the first VLESS contour.
 *
 * Implements cumulative ACK processing, duplicate/out-of-order client segment
 * handling, bounded receive/send queues, peer-window flow control, retransmission
 * of SYN/data/FIN, and idle/ retransmission timeouts. This remains a deliberately
 * limited TCP endpoint: no IPv6, IP reassembly, TCP options/window scaling, SACK,
 * congestion control, fast retransmit, or full RFC state machine.
 */
class VlessTcpPacketBridge(
    private val openUpstream: (TcpFlowKey) -> Boolean,
    private val writeUpstream: (TcpFlowKey, ByteArray) -> Boolean,
    private val closeUpstream: (TcpFlowKey) -> Unit,
    private val emitPacket: (ByteArray) -> Unit,
    private val halfCloseUpstream: (TcpFlowKey) -> Unit = closeUpstream,
    private val maxFlows: Int = 128,
    private val maxQueuedBytesPerFlow: Int = 256 * 1024,
    private val retransmitMillis: Long = 500,
    private val idleTimeoutMillis: Long = 120_000,
    private val maxRetransmissions: Int = 6,
    private val scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { task ->
        Thread(task, "Vento-TCP-timers").apply { isDaemon = true }
    }
) : Closeable {
    private data class Outstanding(
        val sequence: Long,
        val endSequence: Long,
        val packet: ByteArray,
        var retries: Int = 0,
        var sentAtNanos: Long = System.nanoTime()
    )

    private data class Flow(
        val key: TcpFlowKey,
        val clientAddress: ByteArray,
        val remoteAddress: ByteArray,
        val clientPort: Int,
        val remotePort: Int,
        val serverIsn: Long,
        var clientNext: Long,
        var serverNext: Long,
        var clientWindow: Int,
        var established: Boolean = false,
        var upstreamReady: Boolean = false,
        var clientFin: Boolean = false,
        var serverFin: Boolean = false,
        var queuedBytes: Int = 0,
        var pendingServerBytes: Int = 0,
        var lastActivityNanos: Long = System.nanoTime(),
        val pending: ArrayDeque<ByteArray> = ArrayDeque(),
        val pendingServer: ArrayDeque<ByteArray> = ArrayDeque(),
        val outstanding: ArrayDeque<Outstanding> = ArrayDeque()
    )

    private val flows = ConcurrentHashMap<TcpFlowKey, Flow>()
    private val nextIsn = AtomicLong(0x1357_0000L)
    @Volatile private var closed = false

    init {
        require(maxFlows > 0 && maxQueuedBytesPerFlow > 0)
        require(retransmitMillis > 0 && idleTimeoutMillis > 0 && maxRetransmissions > 0)
        scheduler.scheduleAtFixedRate(::onTimer, retransmitMillis, retransmitMillis, TimeUnit.MILLISECONDS)
    }

    /** Consumes one packet read from TUN. Non-IPv4/TCP traffic is ignored. */
    fun onPacket(raw: ByteArray) {
        if (closed) return
        val packet = try { Ipv4TcpCodec.parse(raw) } catch (_: IllegalArgumentException) { return }
        if (packet.syn && !packet.ack) {
            handleSyn(packet)
            return
        }
        val flow = flows[keyOf(packet)] ?: return
        synchronized(flow) {
            if (closed || !flows.containsKey(flow.key)) return
            flow.lastActivityNanos = System.nanoTime()
            if (packet.rst) {
                remove(flow, sendReset = false)
                return
            }
            flow.clientWindow = packet.windowSize
            if (packet.ack) acknowledge(flow, packet.acknowledgmentNumber)
            if (!flow.established) {
                if (!packet.ack || packet.acknowledgmentNumber != flow.serverNext ||
                    packet.sequenceNumber != flow.clientNext) return
                flow.established = true
            }
            if (packet.payload.isNotEmpty()) {
                val seq = packet.sequenceNumber
                if (seq != flow.clientNext) {
                    // Duplicate or out-of-order data is not delivered twice.
                    sendAck(flow)
                    return
                }
                if (flow.queuedBytes + packet.payload.size > maxQueuedBytesPerFlow) {
                    // Zero receive window; retain the sequence and let the peer retry.
                    sendAck(flow)
                    return
                }
                flow.clientNext = add32(flow.clientNext, packet.payload.size.toLong())
                val bytes = packet.payload.copyOf()
                if (flow.upstreamReady) {
                    if (!writeUpstream(flow.key, bytes)) {
                        remove(flow, sendReset = true)
                        return
                    }
                } else {
                    flow.pending.addLast(bytes)
                    flow.queuedBytes += bytes.size
                }
                sendAck(flow)
            }
            if (packet.fin && !flow.clientFin) {
                val finSequence = add32(packet.sequenceNumber, packet.payload.size.toLong())
                if (finSequence != flow.clientNext) {
                    sendAck(flow)
                    return
                }
                flow.clientNext = add32(flow.clientNext, 1)
                flow.clientFin = true
                sendAck(flow)
                // Preserve the response direction after the client sends FIN.
                halfCloseUpstream(flow.key)
                maybeFinish(flow)
            }
            flushServer(flow)
        }
    }

    /** Called only after the VLESS TLS handshake and request header are complete. */
    fun onUpstreamReady(key: TcpFlowKey) {
        val flow = flows[key] ?: return
        synchronized(flow) {
            if (closed || flow.upstreamReady || !flows.containsKey(key)) return
            flow.upstreamReady = true
            while (flow.pending.isNotEmpty()) {
                val bytes = flow.pending.removeFirst()
                flow.queuedBytes -= bytes.size
                if (!writeUpstream(flow.key, bytes)) {
                    remove(flow, sendReset = true)
                    return
                }
            }
            sendAck(flow) // advertise newly available receive-window space
        }
    }

    /** Queues remote stream bytes and emits only data covered by the peer's advertised window. */
    fun onUpstreamData(key: TcpFlowKey, bytes: ByteArray) {
        if (bytes.isEmpty()) return
        val flow = flows[key] ?: return
        synchronized(flow) {
            if (closed || !flow.established || !flows.containsKey(key)) return
            if (flow.pendingServerBytes + bytes.size > maxQueuedBytesPerFlow) {
                remove(flow, sendReset = true)
                return
            }
            var offset = 0
            while (offset < bytes.size) {
                val count = minOf(MAX_SEGMENT, bytes.size - offset)
                flow.pendingServer.addLast(bytes.copyOfRange(offset, offset + count))
                flow.pendingServerBytes += count
                offset += count
            }
            flushServer(flow)
        }
    }

    /** Called when the VLESS stream reaches EOF or fails. */
    fun onUpstreamClosed(key: TcpFlowKey, error: Throwable?) {
        val flow = flows[key] ?: return
        synchronized(flow) {
            if (!flows.containsKey(key)) return
            if (error != null) {
                remove(flow, sendReset = true)
            } else {
                flow.upstreamReady = false
                flow.pending.clear()
                flow.queuedBytes = 0
                flow.serverFin = true
                if (flow.established && !hasOutstandingFin(flow)) {
                    emitTracked(flow, TcpPacket.FLAG_FIN or TcpPacket.FLAG_ACK)
                    flow.serverNext = add32(flow.serverNext, 1)
                }
                flushServer(flow)
                maybeFinish(flow)
            }
        }
    }

    fun activeFlowCount(): Int = flows.size

    private fun handleSyn(packet: TcpPacket) {
        val key = keyOf(packet)
        val existing = flows[key]
        if (existing != null) {
            synchronized(existing) {
                existing.lastActivityNanos = System.nanoTime()
                existing.outstanding.firstOrNull { it.packet.isSynAck() }?.let { emitPacket(it.packet.copyOf()) }
            }
            return
        }
        if (closed || flows.size >= maxFlows) {
            emitReset(packet)
            return
        }
        val serverIsn = nextIsn.getAndAdd(0x101L) and MASK
        val flow = Flow(
            key, packet.sourceAddress.copyOf(), packet.destinationAddress.copyOf(),
            packet.sourcePort, packet.destinationPort, serverIsn,
            add32(packet.sequenceNumber, 1), add32(serverIsn, 1), packet.windowSize
        )
        if (flows.putIfAbsent(key, flow) != null) return
        emitTracked(flow, TcpPacket.FLAG_SYN or TcpPacket.FLAG_ACK, sequenceOverride = serverIsn)
        if (!openUpstream(key)) remove(flow, sendReset = true)
    }

    private fun acknowledge(flow: Flow, acknowledgment: Long) {
        if (!isBetween(acknowledgment, flow.serverIsn, flow.serverNext)) return
        while (flow.outstanding.isNotEmpty()) {
            val first = flow.outstanding.first()
            if (!seqAtOrBefore(first.endSequence, acknowledgment)) break
            flow.outstanding.removeFirst()
        }
        flow.lastActivityNanos = System.nanoTime()
        maybeFinish(flow)
    }

    private fun flushServer(flow: Flow) {
        if (!flow.established || !flows.containsKey(flow.key)) return
        var inFlight = bytesInFlight(flow)
        while (flow.pendingServer.isNotEmpty()) {
            val next = flow.pendingServer.first()
            val allowance = flow.clientWindow - inFlight
            if (allowance <= 0) break
            val count = minOf(next.size, allowance, MAX_SEGMENT)
            val payload = next.copyOfRange(0, count)
            if (count == next.size) flow.pendingServer.removeFirst()
            else {
                flow.pendingServer.removeFirst()
                flow.pendingServer.addFirst(next.copyOfRange(count, next.size))
            }
            flow.pendingServerBytes -= count
            emitTracked(flow, TcpPacket.FLAG_ACK or TcpPacket.FLAG_PSH, payload)
            flow.serverNext = add32(flow.serverNext, count.toLong())
            inFlight += count
        }
        if (flow.serverFin && flow.pendingServer.isEmpty() && !hasOutstandingFin(flow)) {
            emitTracked(flow, TcpPacket.FLAG_FIN or TcpPacket.FLAG_ACK)
            flow.serverNext = add32(flow.serverNext, 1)
        }
    }

    private fun bytesInFlight(flow: Flow): Int =
        flow.outstanding.sumOf { seqDistance(it.sequence, it.endSequence).toInt() }

    private fun hasOutstandingFin(flow: Flow): Boolean =
        flow.outstanding.any { it.packet.isFin() }

    private fun maybeFinish(flow: Flow) {
        if (flow.clientFin && flow.serverFin && flow.outstanding.isEmpty()) remove(flow, sendReset = false)
    }

    private fun sendAck(flow: Flow) {
        val available = (maxQueuedBytesPerFlow - flow.queuedBytes).coerceIn(0, 65535)
        emit(flow, TcpPacket.FLAG_ACK, windowSize = available)
    }

    private fun emitTracked(
        flow: Flow,
        flags: Int,
        payload: ByteArray = byteArrayOf(),
        sequenceOverride: Long = flow.serverNext
    ) {
        val window = (maxQueuedBytesPerFlow - flow.queuedBytes).coerceIn(0, 65535)
        val packet = buildPacket(flow, sequenceOverride, flags, payload, window)
        val consumes = payload.size + (if (flags and TcpPacket.FLAG_SYN != 0) 1 else 0) +
            (if (flags and TcpPacket.FLAG_FIN != 0) 1 else 0)
        flow.outstanding.addLast(Outstanding(sequenceOverride, add32(sequenceOverride, consumes.toLong()), packet))
        flow.lastActivityNanos = System.nanoTime()
        emitPacket(packet.copyOf())
    }

    private fun emit(
        flow: Flow,
        flags: Int,
        payload: ByteArray = byteArrayOf(),
        sequenceOverride: Long = flow.serverNext,
        windowSize: Int = (maxQueuedBytesPerFlow - flow.queuedBytes).coerceIn(0, 65535)
    ) = emitPacket(buildPacket(flow, sequenceOverride, flags, payload, windowSize))

    private fun buildPacket(flow: Flow, seq: Long, flags: Int, payload: ByteArray, window: Int) =
        Ipv4TcpCodec.build(
            sourceAddress = flow.remoteAddress,
            destinationAddress = flow.clientAddress,
            sourcePort = flow.remotePort,
            destinationPort = flow.clientPort,
            sequenceNumber = seq,
            acknowledgmentNumber = flow.clientNext,
            flags = flags,
            windowSize = window,
            payload = payload
        )

    private fun onTimer() {
        if (closed) return
        val now = System.nanoTime()
        flows.values.toList().forEach { flow ->
            synchronized(flow) {
                if (!flows.containsKey(flow.key)) return@synchronized
                if (now - flow.lastActivityNanos >= TimeUnit.MILLISECONDS.toNanos(idleTimeoutMillis)) {
                    remove(flow, sendReset = true)
                    return@synchronized
                }
                val first = flow.outstanding.firstOrNull() ?: return@synchronized
                // One retransmission timer per flow, driven by the oldest unacknowledged segment.
                if (flow.outstanding.isNotEmpty() &&
                    now - first.sentAtNanos >= TimeUnit.MILLISECONDS.toNanos(retransmitMillis)) {
                    if (first.retries >= maxRetransmissions) {
                        remove(flow, sendReset = true)
                    } else {
                        first.retries++
                        first.sentAtNanos = now
                        first.packet.let { emitPacket(it.copyOf()) }
                        flow.lastActivityNanos = now
                    }
                }
            }
        }
    }

    private fun emitReset(packet: TcpPacket) {
        val consumes = packet.payload.size + (if (packet.syn) 1 else 0) + (if (packet.fin) 1 else 0)
        emitPacket(Ipv4TcpCodec.build(
            packet.destinationAddress, packet.sourceAddress, packet.destinationPort, packet.sourcePort,
            0, add32(packet.sequenceNumber, consumes.toLong()), TcpPacket.FLAG_RST or TcpPacket.FLAG_ACK
        ))
    }

    private fun remove(flow: Flow, sendReset: Boolean) {
        if (!flows.remove(flow.key, flow)) return
        if (sendReset) emit(flow, TcpPacket.FLAG_RST or TcpPacket.FLAG_ACK)
        closeUpstream(flow.key)
    }

    private fun keyOf(packet: TcpPacket) = TcpFlowKey(
        ipv4(packet.sourceAddress), packet.sourcePort, ipv4(packet.destinationAddress), packet.destinationPort
    )

    private fun ipv4(bytes: ByteArray) = bytes.joinToString(".") { (it.toInt() and 0xff).toString() }

    override fun close() {
        if (closed) return
        closed = true
        flows.values.toList().forEach { flow -> synchronized(flow) { remove(flow, sendReset = false) } }
        scheduler.shutdownNow()
    }

    private fun seqDistance(start: Long, end: Long): Long = (end - start) and MASK
    private fun seqAtOrBefore(a: Long, b: Long): Boolean = seqDistance(a, b) < HALF_SPACE
    private fun isBetween(value: Long, start: Long, end: Long): Boolean =
        seqDistance(start, value) <= seqDistance(start, end)

    companion object {
        private const val MAX_SEGMENT = 1200
        private const val MASK = 0xFFFF_FFFFL
        private const val HALF_SPACE = 0x8000_0000L
        private fun add32(value: Long, delta: Long) = (value + delta) and MASK
    }
}

private fun ByteArray.isSynAck(): Boolean = size >= 34 &&
    (this[33].toInt() and (TcpPacket.FLAG_SYN or TcpPacket.FLAG_ACK)) ==
    (TcpPacket.FLAG_SYN or TcpPacket.FLAG_ACK)

private fun ByteArray.isFin(): Boolean = size >= 34 && (this[33].toInt() and TcpPacket.FLAG_FIN) != 0
