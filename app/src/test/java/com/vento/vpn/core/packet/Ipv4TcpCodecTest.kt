package com.vento.vpn.core.packet

import org.junit.Assert.*
import org.junit.Test

class Ipv4TcpCodecTest {
    private val client = byteArrayOf(10, 0, 0, 2)
    private val server = byteArrayOf(1, 1, 1, 1)

    @Test fun buildsAndParsesTcpPacketWithPayloadAndChecksums() {
        val payload = "hello".toByteArray()
        val bytes = Ipv4TcpCodec.build(client, server, 53000, 443, 100, 200,
            TcpPacket.FLAG_ACK or TcpPacket.FLAG_PSH, payload = payload)
        val parsed = Ipv4TcpCodec.parse(bytes)
        assertEquals(53000, parsed.sourcePort)
        assertEquals(443, parsed.destinationPort)
        assertEquals(100L, parsed.sequenceNumber)
        assertEquals(200L, parsed.acknowledgmentNumber)
        assertArrayEquals(payload, parsed.payload)
        assertTrue(parsed.ack)
    }

    @Test fun rejectsCorruptedIpv4Header() {
        val bytes = Ipv4TcpCodec.build(client, server, 53000, 443, 1, 1, TcpPacket.FLAG_ACK)
        bytes[8] = 1
        assertThrows(TcpPacketException::class.java) { Ipv4TcpCodec.parse(bytes) }
    }

    @Test fun rejectsCorruptedTcpPayload() {
        val bytes = Ipv4TcpCodec.build(client, server, 53000, 443, 1, 1,
            TcpPacket.FLAG_ACK, payload = byteArrayOf(1, 2, 3))
        bytes[40] = 9
        assertThrows(TcpPacketException::class.java) { Ipv4TcpCodec.parse(bytes) }
    }

    @Test fun flowTableEnforcesCapacityAndSequenceProgression() {
        val key = TcpFlowKey("10.0.0.2", 53000, "1.1.1.1", 443)
        val table = TcpFlowTable(1)
        val flow = table.getOrCreate(key, 100, 200)
        assertEquals(101L, flow.nextClientSequence)
        assertEquals(201L, flow.nextServerSequence)
        flow.recordServerBytes(5)
        assertEquals(206L, flow.nextServerSequence)
        assertEquals(1, table.size())
        assertThrows(IllegalStateException::class.java) {
            table.getOrCreate(TcpFlowKey("10.0.0.2", 53001, "1.1.1.1", 443), 1, 1)
        }
    }

    @Test fun sequenceNumbersWrapAtUnsigned32BitBoundary() {
        assertEquals(0L, TcpFlowState.add32(0xFFFF_FFFFL, 1))
    }

    @Test fun tcpHandshakeAndClientFinAdvanceFlowState() {
        val key = TcpFlowKey("10.0.0.2", 53000, "1.1.1.1", 443)
        val flow = TcpFlowState(key, 100, 200)
        val ack = TcpPacket(client, server, 53000, 443, 101, 201,
            TcpPacket.FLAG_ACK, 65535, byteArrayOf(), 1, 64)
        assertEquals(TcpConnectionState.ESTABLISHED, flow.acceptClientSegment(ack))
        val fin = TcpPacket(client, server, 53000, 443, 101, 201,
            TcpPacket.FLAG_ACK or TcpPacket.FLAG_FIN, 65535, byteArrayOf(), 2, 64)
        assertEquals(TcpConnectionState.CLOSE_WAIT, flow.acceptClientSegment(fin))
        assertEquals(102L, flow.nextClientSequence)
    }
}
