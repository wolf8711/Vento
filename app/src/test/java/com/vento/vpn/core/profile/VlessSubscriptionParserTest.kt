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

    @Test fun keepsSameVlessEndpointWhenTransportOrRealityParametersDiffer() {
        val id = "123e4567-e89b-12d3-a456-426614174000"
        val payload = """
            vless://$id@same.example:443?type=ws&security=tls&path=%2Fone#WS
            vless://$id@same.example:443?type=grpc&security=tls&serviceName=two#GRPC
            vless://$id@same.example:443?type=tcp&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd#Reality
        """.trimIndent()
        val entries = VlessSubscriptionParser.parseEntries(payload)
        assertEquals(3, entries.size)
        assertEquals(setOf("WS", "GRPC", "Reality"), entries.map { it.second.name }.toSet())
    }

}
