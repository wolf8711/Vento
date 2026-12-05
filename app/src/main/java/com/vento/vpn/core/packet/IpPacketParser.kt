package com.vento.vpn.core.packet

import java.net.InetAddress

/**
 * Validated metadata for one IP packet read from Android's TUN interface.
 * This parser intentionally does not forward, modify, or claim to tunnel packets.
 */
data class IpPacketInfo(
    val version: Int,
    val sourceAddress: String,
    val destinationAddress: String,
    val protocol: Int,
    val headerLength: Int,
    val packetLength: Int
)

class IpPacketParseException(message: String) : IllegalArgumentException(message)

object IpPacketParser {
    fun parse(packet: ByteArray, length: Int = packet.size): IpPacketInfo {
        if (length !in 1..packet.size) {
            throw IpPacketParseException("Invalid packet buffer length")
        }
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4(packet, length)
            6 -> parseIpv6(packet, length)
            else -> throw IpPacketParseException("Unsupported IP version: $version")
        }
    }

    private fun parseIpv4(packet: ByteArray, length: Int): IpPacketInfo {
        if (length < 20) throw IpPacketParseException("Truncated IPv4 header")
        val headerLength = (packet[0].toInt() and 0x0F) * 4
        if (headerLength < 20 || headerLength > length) {
            throw IpPacketParseException("Invalid IPv4 header length")
        }
        val packetLength = unsignedShort(packet, 2)
        if (packetLength < headerLength || packetLength > length) {
            throw IpPacketParseException("Invalid IPv4 total length")
        }
        val source = InetAddress.getByAddress(packet.copyOfRange(12, 16)).hostAddress
        val destination = InetAddress.getByAddress(packet.copyOfRange(16, 20)).hostAddress
        return IpPacketInfo(
            version = 4,
            sourceAddress = source,
            destinationAddress = destination,
            protocol = packet[9].toInt() and 0xFF,
            headerLength = headerLength,
            packetLength = packetLength
        )
    }

    private fun parseIpv6(packet: ByteArray, length: Int): IpPacketInfo {
        if (length < 40) throw IpPacketParseException("Truncated IPv6 header")
        val payloadLength = unsignedShort(packet, 4)
        if (payloadLength == 0) {
            throw IpPacketParseException("IPv6 jumbograms are not supported yet")
        }
        val packetLength = 40 + payloadLength
        if (packetLength > length) throw IpPacketParseException("Truncated IPv6 payload")
        val source = InetAddress.getByAddress(packet.copyOfRange(8, 24)).hostAddress
        val destination = InetAddress.getByAddress(packet.copyOfRange(24, 40)).hostAddress
        return IpPacketInfo(
            version = 6,
            sourceAddress = source,
            destinationAddress = destination,
            protocol = packet[6].toInt() and 0xFF,
            headerLength = 40,
            packetLength = packetLength
        )
    }

    private fun unsignedShort(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)
}
