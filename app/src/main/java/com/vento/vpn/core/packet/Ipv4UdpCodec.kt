package com.vento.vpn.core.packet

/**
 * Minimal validated IPv4/UDP codec used only for DNS packets on the restricted
 * resolver route. IPv4 fragments and malformed checksums are rejected.
 */
data class UdpPacket(
    val sourceAddress: ByteArray,
    val destinationAddress: ByteArray,
    val sourcePort: Int,
    val destinationPort: Int,
    val payload: ByteArray,
    val identification: Int,
    val ttl: Int
)

object Ipv4UdpCodec {
    fun parse(packet: ByteArray, length: Int = packet.size): UdpPacket {
        require(length in 28..packet.size) { "IPv4/UDP packet is truncated" }
        require((packet[0].toInt() ushr 4 and 0x0F) == 4) { "Only IPv4 is supported" }
        val ipHeaderLength = (packet[0].toInt() and 0x0F) * 4
        require(ipHeaderLength >= 20 && ipHeaderLength + 8 <= length) { "Invalid IPv4 header length" }
        val totalLength = u16(packet, 2)
        require(totalLength in (ipHeaderLength + 8)..length) { "Invalid IPv4 total length" }
        require((packet[9].toInt() and 0xFF) == 17) { "IPv4 packet is not UDP" }
        require(u16(packet, 6) and 0x3FFF == 0) { "Fragmented IPv4 packets are not supported" }
        require(checksum(packet, 0, ipHeaderLength) == 0) { "Invalid IPv4 checksum" }

        val udpOffset = ipHeaderLength
        val udpLength = u16(packet, udpOffset + 4)
        require(udpLength >= 8 && udpOffset + udpLength == totalLength) { "Invalid UDP length" }
        val source = packet.copyOfRange(12, 16)
        val destination = packet.copyOfRange(16, 20)
        val udpChecksum = u16(packet, udpOffset + 6)
        if (udpChecksum != 0) {
            require(udpChecksum(source, destination, packet, udpOffset, udpLength) == 0) {
                "Invalid UDP checksum"
            }
        }
        return UdpPacket(
            sourceAddress = source,
            destinationAddress = destination,
            sourcePort = u16(packet, udpOffset),
            destinationPort = u16(packet, udpOffset + 2),
            payload = packet.copyOfRange(udpOffset + 8, udpOffset + udpLength),
            identification = u16(packet, 4),
            ttl = packet[8].toInt() and 0xFF
        )
    }

    fun build(
        sourceAddress: ByteArray,
        destinationAddress: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray,
        identification: Int = 0,
        ttl: Int = 64
    ): ByteArray {
        require(sourceAddress.size == 4 && destinationAddress.size == 4)
        require(sourcePort in 1..65535 && destinationPort in 1..65535)
        require(payload.size <= 65507)
        require(identification in 0..65535 && ttl in 1..255)
        val result = ByteArray(28 + payload.size)
        result[0] = 0x45
        put16(result, 2, result.size)
        put16(result, 4, identification)
        result[8] = ttl.toByte()
        result[9] = 17
        sourceAddress.copyInto(result, 12)
        destinationAddress.copyInto(result, 16)
        put16(result, 10, checksum(result, 0, 20))
        put16(result, 20, sourcePort)
        put16(result, 22, destinationPort)
        put16(result, 24, 8 + payload.size)
        payload.copyInto(result, 28)
        var value = udpChecksum(sourceAddress, destinationAddress, result, 20, 8 + payload.size)
        if (value == 0) value = 0xFFFF
        put16(result, 26, value)
        return result
    }

    private fun udpChecksum(src: ByteArray, dst: ByteArray, data: ByteArray, offset: Int, length: Int): Int {
        val pseudo = ByteArray(12 + length)
        src.copyInto(pseudo, 0)
        dst.copyInto(pseudo, 4)
        pseudo[9] = 17
        put16(pseudo, 10, length)
        data.copyInto(pseudo, 12, offset, offset + length)
        return checksum(pseudo, 0, pseudo.size)
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 255) shl 8) or (b[o + 1].toInt() and 255)
    private fun put16(b: ByteArray, o: Int, v: Int) { b[o] = (v ushr 8).toByte(); b[o + 1] = v.toByte() }
}
