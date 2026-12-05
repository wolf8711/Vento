package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.profile.VlessProfile
import java.net.IDN
import java.util.UUID

/**
 * Encodes the VLESS request header for a TCP destination.
 * This is protocol framing only; it does not forward application packets.
 */
object VlessRequestEncoder {
    private const val VERSION = 0
    private const val COMMAND_TCP = 1
    private const val ADDRESS_DOMAIN = 2

    fun encode(profile: VlessProfile, destinationHost: String, destinationPort: Int): ByteArray {
        require(destinationPort in 1..65535) { "Некорректный порт назначения" }
        val uuid = UUID.fromString(profile.id)
        val domain = IDN.toASCII(destinationHost.trim()).toByteArray(Charsets.US_ASCII)
        require(domain.isNotEmpty() && domain.size <= 255) { "Некорректное доменное имя назначения" }

        val output = ByteArray(1 + 16 + 1 + 1 + 2 + 1 + 1 + domain.size)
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
        output[offset++] = ADDRESS_DOMAIN.toByte()
        output[offset++] = domain.size.toByte()
        domain.copyInto(output, offset)
        return output
    }
}
