package com.vento.vpn.core.packet

/**
 * Strict IPv4/TCP codec for packets read from Android TUN.
 *
 * Fragmented IPv4 packets are rejected: reassembly must happen before this codec.
 * The codec validates both IPv4 and TCP checksums and creates checksummed IPv4/TCP
 * packets for writing back to TUN. It does not implement retransmission or sockets.
 */
data class TcpPacket(
    val sourceAddress: ByteArray,
    val destinationAddress: ByteArray,
    val sourcePort: Int,
    val destinationPort: Int,
    val sequenceNumber: Long,
    val acknowledgmentNumber: Long,
    val flags: Int,
    val windowSize: Int,
    val payload: ByteArray,
    val ipIdentification: Int,
    val ttl: Int
) {
    val syn: Boolean get() = flags and FLAG_SYN != 0
    val ack: Boolean get() = flags and FLAG_ACK != 0
    val fin: Boolean get() = flags and FLAG_FIN != 0
    val rst: Boolean get() = flags and FLAG_RST != 0

    companion object {
        const val FLAG_FIN = 0x01
        const val FLAG_SYN = 0x02
        const val FLAG_RST = 0x04
        const val FLAG_PSH = 0x08
        const val FLAG_ACK = 0x10
        const val FLAG_URG = 0x20
    }
}

class TcpPacketException(message: String) : IllegalArgumentException(message)

object Ipv4TcpCodec {
    fun parse(packet: ByteArray, length: Int = packet.size, verifyChecksums: Boolean = true): TcpPacket {
        if (length !in 40..packet.size) throw TcpPacketException("IPv4/TCP packet is truncated")
        if ((packet[0].toInt() ushr 4 and 0x0F) != 4) throw TcpPacketException("Only IPv4 is supported")
        val ipHeaderLength = (packet[0].toInt() and 0x0F) * 4
        if (ipHeaderLength < 20 || ipHeaderLength + 20 > length) throw TcpPacketException("Invalid IPv4 header length")
        val totalLength = u16(packet, 2)
        if (totalLength < ipHeaderLength + 20 || totalLength > length) throw TcpPacketException("Invalid IPv4 total length")
        if ((packet[9].toInt() and 0xFF) != 6) throw TcpPacketException("IPv4 packet is not TCP")
        val fragment = u16(packet, 6)
        if (fragment and 0x3FFF != 0) throw TcpPacketException("Fragmented IPv4 packets are not supported")
        if (verifyChecksums && checksum(packet, 0, ipHeaderLength) != 0) {
            throw TcpPacketException("Invalid IPv4 header checksum")
        }

        val tcpOffset = ipHeaderLength
        val tcpLength = totalLength - ipHeaderLength
        val tcpHeaderLength = ((packet[tcpOffset + 12].toInt() ushr 4) and 0x0F) * 4
        if (tcpHeaderLength < 20 || tcpHeaderLength > tcpLength) throw TcpPacketException("Invalid TCP header length")

        val source = packet.copyOfRange(12, 16)
        val destination = packet.copyOfRange(16, 20)
        if (verifyChecksums && tcpChecksum(source, destination, packet, tcpOffset, tcpLength) != 0) {
            throw TcpPacketException("Invalid TCP checksum")
        }
        val flags = packet[tcpOffset + 13].toInt() and 0xFF
        return TcpPacket(
            sourceAddress = source,
            destinationAddress = destination,
            sourcePort = u16(packet, tcpOffset),
            destinationPort = u16(packet, tcpOffset + 2),
            sequenceNumber = u32(packet, tcpOffset + 4),
            acknowledgmentNumber = u32(packet, tcpOffset + 8),
            flags = flags,
            windowSize = u16(packet, tcpOffset + 14),
            payload = packet.copyOfRange(tcpOffset + tcpHeaderLength, totalLength),
            ipIdentification = u16(packet, 4),
            ttl = packet[8].toInt() and 0xFF
        )
    }

    fun build(
        sourceAddress: ByteArray,
        destinationAddress: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        sequenceNumber: Long,
        acknowledgmentNumber: Long,
        flags: Int,
        windowSize: Int = 65535,
        payload: ByteArray = byteArrayOf(),
        identification: Int = 0,
        ttl: Int = 64
    ): ByteArray {
        require(sourceAddress.size == 4 && destinationAddress.size == 4) { "IPv4 addresses must be 4 bytes" }
        require(sourcePort in 1..65535 && destinationPort in 1..65535)
        require(sequenceNumber in 0..0xFFFF_FFFFL && acknowledgmentNumber in 0..0xFFFF_FFFFL)
        require(windowSize in 0..65535 && identification in 0..65535 && ttl in 1..255)
        require(payload.size <= 65535 - 40) { "TCP payload is too large for IPv4" }

        val result = ByteArray(40 + payload.size)
        result[0] = 0x45
        put16(result, 2, result.size)
        put16(result, 4, identification)
        result[8] = ttl.toByte()
        result[9] = 6
        sourceAddress.copyInto(result, 12)
        destinationAddress.copyInto(result, 16)
        put16(result, 10, checksum(result, 0, 20))

        put16(result, 20, sourcePort)
        put16(result, 22, destinationPort)
        put32(result, 24, sequenceNumber)
        put32(result, 28, acknowledgmentNumber)
        result[32] = 0x50
        result[33] = flags.toByte()
        put16(result, 34, windowSize)
        payload.copyInto(result, 40)
        put16(result, 36, tcpChecksum(sourceAddress, destinationAddress, result, 20, 20 + payload.size))
        return result
    }

    private fun tcpChecksum(src: ByteArray, dst: ByteArray, data: ByteArray, offset: Int, length: Int): Int {
        val pseudo = ByteArray(12 + length)
        src.copyInto(pseudo, 0)
        dst.copyInto(pseudo, 4)
        pseudo[9] = 6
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
    private fun u32(b: ByteArray, o: Int) =
        ((b[o].toLong() and 255) shl 24) or ((b[o + 1].toLong() and 255) shl 16) or
            ((b[o + 2].toLong() and 255) shl 8) or (b[o + 3].toLong() and 255)
    private fun put16(b: ByteArray, o: Int, v: Int) {
        b[o] = (v ushr 8).toByte(); b[o + 1] = v.toByte()
    }
    private fun put32(b: ByteArray, o: Int, v: Long) {
        b[o] = (v ushr 24).toByte(); b[o + 1] = (v ushr 16).toByte()
        b[o + 2] = (v ushr 8).toByte(); b[o + 3] = v.toByte()
    }
}
