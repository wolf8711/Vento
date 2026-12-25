package com.vento.vpn.core.profile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.Base64

class VlessSubscriptionParserTest {
    private val id = "123e4567-e89b-12d3-a456-426614174000"
    private val first = "vless://$id@one.example:443?security=tls#One"
    private val second = "vless://$id@two.example:8443?security=tls#Two"

    @Test fun parsesMultiplePlainTextProfiles() {
        val result = VlessSubscriptionParser.parse("# subscription\n$first\n$second\n")
        assertEquals(listOf("one.example", "two.example"), result.map { it.server })
    }

    @Test fun parsesBase64Subscription() {
        val encoded = Base64.getEncoder().encodeToString("$first\n$second".toByteArray())
        assertEquals(2, VlessSubscriptionParser.parse(encoded).size)
    }

    @Test fun rejectsEmptyOrUnsupportedSubscription() {
        assertThrows(VlessParseException::class.java) { VlessSubscriptionParser.parse("vmess://not-supported") }
    }

    @Test fun subscriptionDnsAllowsPublicAddressesAndRejectsPrivateOrReservedRanges() {
        val publicAddresses = listOf(
            "8.8.8.8",
            "1.1.1.1",
            "2001:4860:4860::8888"
        )
        publicAddresses.forEach { host ->
            assertEquals(true, isPublicInternetAddress(java.net.InetAddress.getByName(host)))
        }

        val blockedAddresses = listOf(
            "127.0.0.1",
            "10.0.0.8",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.1",
            "192.0.2.1",
            "2001:db8::1",
            "fc00::1",
            "fe80::1",
            "::1"
        )
        blockedAddresses.forEach { host ->
            assertEquals(false, isPublicInternetAddress(java.net.InetAddress.getByName(host)))
        }
    }
}
