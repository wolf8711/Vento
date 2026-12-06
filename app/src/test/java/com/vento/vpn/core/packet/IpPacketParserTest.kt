package com.vento.vpn.core.packet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class IpPacketParserTest {
    @Test
    fun parsesIpv4Header() {
        val packet = ByteArray(20)
        packet[0] = 0x45
        packet[2] = 0
        packet[3] = 20
        packet[9] = 6
        packet[12] = 10
        packet[15] = 1
        packet[16] = 8
        packet[17] = 8
        packet[18] = 8
        packet[19] = 8

        val parsed = IpPacketParser.parse(packet)

        assertEquals(4, parsed.version)
        assertEquals("10.0.0.1", parsed.sourceAddress)
        assertEquals("8.8.8.8", parsed.destinationAddress)
        assertEquals(6, parsed.protocol)
        assertEquals(20, parsed.headerLength)
        assertEquals(20, parsed.packetLength)
    }

    @Test
    fun parsesIpv6Header() {
        val packet = ByteArray(44)
        packet[0] = 0x60
        packet[4] = 0
        packet[5] = 4
        packet[6] = 17
        packet[8] = 0x20
        packet[9] = 0x01
        packet[23] = 1
        packet[24] = 0x20
        packet[25] = 0x01
        packet[39] = 2

        val parsed = IpPacketParser.parse(packet)

        assertEquals(6, parsed.version)
        assertEquals(17, parsed.protocol)
        assertEquals(40, parsed.headerLength)
        assertEquals(44, parsed.packetLength)
    }

    @Test
    fun rejectsTruncatedAndMalformedPackets() {
        assertThrows(IpPacketParseException::class.java) {
            IpPacketParser.parse(byteArrayOf(0x45))
        }
        val malformed = ByteArray(20)
        malformed[0] = 0x44
        assertThrows(IpPacketParseException::class.java) {
            IpPacketParser.parse(malformed)
        }
    }

    @Test
    fun rejectsIpv6JumbogramUntilExplicitlyImplemented() {
        val packet = ByteArray(40)
        packet[0] = 0x60
        assertThrows(IpPacketParseException::class.java) {
            IpPacketParser.parse(packet)
        }
    }
}
