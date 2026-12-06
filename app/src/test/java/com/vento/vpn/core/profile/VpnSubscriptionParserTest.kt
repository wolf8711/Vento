package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class VpnSubscriptionParserTest {
    @Test fun importsMixedPlainTextSubscription() {
        val vmess = "vmess://" + Base64.getEncoder().withoutPadding().encodeToString(
            """{"ps":"v","add":"v.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"net":"tcp"}""".toByteArray()
        )
        val payload = """
            vless://123e4567-e89b-12d3-a456-426614174001@vless.example:443?security=tls#VLESS
            $vmess
            trojan://pw@trojan.example:443#Trojan
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(3, entries.size)
        assertEquals(setOf("VLESS", "VMess", "Trojan"), entries.map { it.second.protocol }.toSet())
    }

    @Test fun importsBase64Subscription() {
        val text = "trojan://pw@trojan.example:443#node"
        val payload = Base64.getEncoder().encodeToString(text.toByteArray())
        assertEquals("Trojan", VpnSubscriptionParser.parseEntries(payload).single().second.protocol)
    }
}
