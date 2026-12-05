package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.profile.VlessProfile
import java.net.IDN
import java.util.UUID

/**
 * Encodes the VLESS request header for a TCP destination.
 * Literal IPv4 destinations use address type 1; hostnames use type 2.
 */
object VlessRequestEncoder {
    private const val VERSION = 0
    private const val COMMAND_TCP = 1
    private const val ADDRESS_IPV4 = 1
    private const val ADDRESS_DOMAIN = 2

    fun encode(profile: VlessProfile, destinationHost: String, destinationPort: Int): ByteArray {
        require(destinationPort in 1..65535) { "Некорректный порт назначения" }
        val uuid = UUID.fromString(profile.id)
        val ipv4 = parseIpv4(destinationHost)
        val domain = if (ipv4 == null) {
            IDN.toASCII(destinationHost.trim()).toByteArray(Charsets.US_ASCII).also {
                require(it.isNotEmpty() && it.size <= 255) { "Некорректное доменное имя назначения" }
            }
        } else {
            byteArrayOf()
        }
        val addressLength = if (ipv4 != null) ipv4.size else 1 + domain.size
        val output = ByteArray(1 + 16 + 1 + 1 + 2 + 1 + addressLength)
        var offset = 0
        output[offset++] = VERSION.toByte()
        val most = uuid.mostSignificantBits
        val least = uuid.leastSignificantBits
        for (shift in 56 downTo 0 step 8) output[offset++] = (most ushr shift).toByte()
        for (shift in 56 downTo 0 step 8) output[offset++] = (least ushr shift).toByte()
        output[offset++] = 0 // addons length
        output[offset++] = COMMAND_TCP.toByte()
        output[offset++] = (destinationPort ushr 8).toByte()
        output[offset++] = destinationPort.toByte()
        if (ipv4 != null) {
            output[offset++] = ADDRESS_IPV4.toByte()
            ipv4.copyInto(output, offset)
        } else {
            output[offset++] = ADDRESS_DOMAIN.toByte()
            output[offset++] = domain.size.toByte()
            domain.copyInto(output, offset)
        }
        return output
    }

    /** Parses dotted-decimal IPv4 without DNS lookup; returns null for hostnames. */
    private fun parseIpv4(value: String): ByteArray? {
        val parts = value.trim().split('.')
        if (parts.size != 4) return null
        val octets = parts.map { part ->
            if (part.isEmpty() || (part.length > 1 && part[0] == '0')) return null
            part.toIntOrNull()?.takeIf { it in 0..255 } ?: return null
        }
        return ByteArray(4) { octets[it].toByte() }
    }
}
