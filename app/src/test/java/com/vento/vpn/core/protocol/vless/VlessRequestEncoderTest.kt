package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.profile.VlessProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class VlessRequestEncoderTest {
    private val profile = VlessProfile(
        id = "00112233-4455-6677-8899-aabbccddeeff",
        server = "vpn.example.com", port = 443, name = "test",
        network = "tcp", security = "tls", flow = null,
        serverName = "vpn.example.com", fingerprint = null,
        publicKey = null, shortId = null, spiderX = null,
        path = null, hostHeader = null, serviceName = null,
        alpn = listOf("h2"), allowInsecure = false
    )

    @Test
    fun encodesVlessTcpDomainRequest() {
        val bytes = VlessRequestEncoder.encode(profile, "example.org", 443)
        assertEquals(0, bytes[0].toInt() and 0xFF)
        assertEquals(0, bytes[17].toInt() and 0xFF)
        assertEquals(1, bytes[18].toInt() and 0xFF)
        assertEquals(1, bytes[19].toInt() and 0xFF)
        assertEquals(187, bytes[20].toInt() and 0xFF)
        assertEquals(2, bytes[21].toInt() and 0xFF)
        assertEquals(11, bytes[22].toInt() and 0xFF)
        assertEquals("example.org", bytes.copyOfRange(23, bytes.size).toString(Charsets.US_ASCII))
    }

    @Test
    fun encodesLiteralIpv4RequestWithoutDomainLength() {
        val bytes = VlessRequestEncoder.encode(profile, "1.1.1.1", 443)
        assertEquals(1, bytes[21].toInt() and 0xFF)
        assertEquals(1, bytes[22].toInt() and 0xFF)
        assertEquals(1, bytes[23].toInt() and 0xFF)
        assertEquals(1, bytes[24].toInt() and 0xFF)
        assertEquals(1, bytes[25].toInt() and 0xFF)
    }

    @Test
    fun rejectsInvalidDestinationPort() {
        assertThrows(IllegalArgumentException::class.java) {
            VlessRequestEncoder.encode(profile, "example.org", 0)
        }
    }
}
