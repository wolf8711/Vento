package com.vento.vpn.core.packet

import org.junit.Assert.*
import org.junit.Test

class VlessTcpPacketBridgeTest {
    private val client = byteArrayOf(10, 77, 0, 2)
    private val remote = byteArrayOf(1, 1, 1, 1)
    private val key = TcpFlowKey("10.77.0.2", 51000, "1.1.1.1", 443)

    @Test fun completesHandshakeAndBridgesBothDirections() {
        val sentUpstream = mutableListOf<ByteArray>()
        val emitted = mutableListOf<TcpPacket>()
        var opened = 0
        var closed = 0
        val bridge = VlessTcpPacketBridge(
            openUpstream = { opened++; true },
            writeUpstream = { _, bytes -> sentUpstream += bytes.copyOf(); true },
            closeUpstream = { closed++ },
            emitPacket = { emitted += Ipv4TcpCodec.parse(it) }
        )
        try {
            bridge.onPacket(packet(100, 0, TcpPacket.FLAG_SYN))
            assertEquals(1, opened)
            assertEquals(1, emitted.size)
            val synAck = emitted.single()
            assertTrue(synAck.syn && synAck.ack)

            bridge.onUpstreamReady(key)
            assertTrue(synAck.syn && synAck.ack)
            assertEquals(101L, synAck.acknowledgmentNumber)
            val clientAck = synAck.sequenceNumber + 1
            bridge.onPacket(packet(101, clientAck, TcpPacket.FLAG_ACK))
            bridge.onPacket(packet(101, clientAck, TcpPacket.FLAG_ACK or TcpPacket.FLAG_PSH, "hello".toByteArray()))
            assertEquals(1, sentUpstream.size)
            assertArrayEquals("hello".toByteArray(), sentUpstream.single())
            assertEquals(106L, emitted.last().acknowledgmentNumber)

            bridge.onUpstreamData(key, "world".toByteArray())
            val downstream = emitted.last()
            assertArrayEquals("world".toByteArray(), downstream.payload)
            assertEquals(TcpPacket.FLAG_ACK or TcpPacket.FLAG_PSH, downstream.flags)
            assertEquals((synAck.sequenceNumber + 1) and 0xFFFF_FFFFL, downstream.sequenceNumber)
            assertEquals(106L, downstream.acknowledgmentNumber)
        } finally {
            bridge.close()
        }
        assertEquals(1, closed)
        assertEquals(0, bridge.activeFlowCount())
    }

    @Test fun queuesClientPayloadUntilVlessHandshakeCompletes() {
        val sent = mutableListOf<ByteArray>()
        val emitted = mutableListOf<TcpPacket>()
        val bridge = VlessTcpPacketBridge(
            openUpstream = { true },
            writeUpstream = { _, bytes -> sent += bytes.copyOf(); true },
            closeUpstream = {},
            emitPacket = { emitted += Ipv4TcpCodec.parse(it) }
        )
        try {
            bridge.onPacket(packet(7, 0, TcpPacket.FLAG_SYN))
            bridge.onPacket(packet(8, 0x13570001L, TcpPacket.FLAG_ACK or TcpPacket.FLAG_PSH, byteArrayOf(1, 2, 3)))
            assertTrue(sent.isEmpty())
            bridge.onUpstreamReady(key)
            assertEquals(1, sent.size)
            assertArrayEquals(byteArrayOf(1, 2, 3), sent.single())
            assertTrue(emitted.first().syn && emitted.first().ack)
        } finally {
            bridge.close()
        }
    }

    @Test fun rejectsNewFlowWhenCapacityIsReached() {
        var resetCount = 0
        val bridge = VlessTcpPacketBridge(
            openUpstream = { true },
            writeUpstream = { _, _ -> true },
            closeUpstream = {},
            emitPacket = {
                val parsed = Ipv4TcpCodec.parse(it)
                if (parsed.rst) resetCount++
            },
            maxFlows = 1
        )
        try {
            bridge.onPacket(packet(1, 0, TcpPacket.FLAG_SYN))
            val second = Ipv4TcpCodec.build(client, remote, 51001, 443, 5, 0, TcpPacket.FLAG_SYN)
            bridge.onPacket(second)
            assertEquals(1, bridge.activeFlowCount())
            assertEquals(1, resetCount)
        } finally {
            bridge.close()
        }
    }


    @Test fun duplicateClientPayloadIsAcknowledgedButNotForwardedTwice() {
        val sent = mutableListOf<ByteArray>()
        val emitted = mutableListOf<TcpPacket>()
        val bridge = VlessTcpPacketBridge(
            openUpstream = { true },
            writeUpstream = { _, bytes -> sent += bytes.copyOf(); true },
            closeUpstream = {},
            emitPacket = { emitted += Ipv4TcpCodec.parse(it) }
        )
        try {
            bridge.onPacket(packet(30, 0, TcpPacket.FLAG_SYN))
            val synAck = emitted.single()
            bridge.onPacket(packet(31, synAck.sequenceNumber + 1, TcpPacket.FLAG_ACK))
            bridge.onUpstreamReady(key)
            val data = packet(31, synAck.sequenceNumber + 1, TcpPacket.FLAG_ACK or TcpPacket.FLAG_PSH, byteArrayOf(4, 5, 6))
            bridge.onPacket(data)
            bridge.onPacket(data)
            assertEquals(1, sent.size)
            assertArrayEquals(byteArrayOf(4, 5, 6), sent.single())
            assertEquals(34L, emitted.last().acknowledgmentNumber)
        } finally {
            bridge.close()
        }
    }

    @Test fun remoteDataWaitsForAdvertisedClientWindow() {
        val emitted = mutableListOf<TcpPacket>()
        val bridge = VlessTcpPacketBridge(
            openUpstream = { true },
            writeUpstream = { _, _ -> true },
            closeUpstream = {},
            emitPacket = { emitted += Ipv4TcpCodec.parse(it) }
        )
        try {
            bridge.onPacket(packet(40, 0, TcpPacket.FLAG_SYN))
            val synAck = emitted.single()
            val handshakeAck = Ipv4TcpCodec.build(
                client, remote, 51000, 443, 41, synAck.sequenceNumber + 1,
                TcpPacket.FLAG_ACK, windowSize = 0
            )
            bridge.onPacket(handshakeAck)
            bridge.onUpstreamReady(key)
            val before = emitted.size
            bridge.onUpstreamData(key, byteArrayOf(1, 2, 3, 4))
            assertEquals(before, emitted.size)

            val windowUpdate = Ipv4TcpCodec.build(
                client, remote, 51000, 443, 41, synAck.sequenceNumber + 1,
                TcpPacket.FLAG_ACK, windowSize = 2
            )
            bridge.onPacket(windowUpdate)
            assertEquals(1, emitted.size - before)
            assertArrayEquals(byteArrayOf(1, 2), emitted.last().payload)
        } finally {
            bridge.close()
        }
    }

    @Test fun clientFinHalfClosesRequestButStillAllowsServerResponse() {
        val emitted = mutableListOf<TcpPacket>()
        var halfClosed = 0
        val bridge = VlessTcpPacketBridge(
            openUpstream = { true },
            writeUpstream = { _, _ -> true },
            closeUpstream = {},
            emitPacket = { emitted += Ipv4TcpCodec.parse(it) },
            halfCloseUpstream = { halfClosed++ }
        )
        try {
            bridge.onPacket(packet(70, 0, TcpPacket.FLAG_SYN))
            val synAck = emitted.single()
            val serverAck = synAck.sequenceNumber + 1
            bridge.onPacket(packet(71, serverAck, TcpPacket.FLAG_ACK))
            bridge.onUpstreamReady(key)
            bridge.onPacket(packet(71, serverAck, TcpPacket.FLAG_FIN or TcpPacket.FLAG_ACK))
            assertEquals(1, halfClosed)
            bridge.onUpstreamData(key, "response".toByteArray())
            assertArrayEquals("response".toByteArray(), emitted.last().payload)
            assertTrue(emitted.last().ack)
            assertEquals(72L, emitted.last().acknowledgmentNumber)
        } finally {
            bridge.close()
        }
    }

    private fun packet(seq: Long, ack: Long, flags: Int, payload: ByteArray = byteArrayOf()) =
        Ipv4TcpCodec.build(client, remote, 51000, 443, seq, ack, flags, payload = payload)
}
