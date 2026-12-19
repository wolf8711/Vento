package com.vento.vpn.core.packet

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class Ipv4UdpCodecTest {
    @Test
    fun buildsAndParsesChecksummedUdpPacket() {
        val source = byteArrayOf(10, 77, 0, 2)
        val destination = byteArrayOf(1, 1, 1, 1)
        val payload = byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01)
        val encoded = Ipv4UdpCodec.build(source, destination, 53000, 53, payload, identification = 77)
        val parsed = Ipv4UdpCodec.parse(encoded)

        assertArrayEquals(source, parsed.sourceAddress)
        assertArrayEquals(destination, parsed.destinationAddress)
        assertEquals(53000, parsed.sourcePort)
        assertEquals(53, parsed.destinationPort)
        assertEquals(77, parsed.identification)
        assertArrayEquals(payload, parsed.payload)
    }

    @Test
    fun rejectsNonUdpPackets() {
        val packet = Ipv4UdpCodec.build(
            byteArrayOf(10, 0, 0, 1), byteArrayOf(1, 1, 1, 1),
            53000, 53, byteArrayOf(1, 2, 3)
        )
        packet[9] = 6
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
            Ipv4UdpCodec.parse(packet)
        }
    }
}
