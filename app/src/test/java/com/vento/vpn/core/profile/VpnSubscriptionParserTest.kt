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

    @Test fun importsHysteriaHysteria2AndHysteriaPlusTogether() {
        val payload = """
            hysteria://auth@hy.example:443#Hysteria
            hysteria://auth@hy.example:443?obfs=xplus&obfsParam=plus-secret&peer=front.example#Hysteria%2B
            hysteria2://hy2-secret@hy2.example:443?obfs=salamander&obfs-password=obfs-secret#Hysteria2
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(3, entries.size)
        assertEquals(setOf("Hysteria", "Hysteria+", "Hysteria2"), entries.map { it.second.protocol }.toSet())
    }

    @Test fun importsHysteriaVariantsFromClashYaml() {
        val payload = """
            proxies:
              - name: Hysteria+
                type: hysteria
                server: hy.example
                port: 443
                auth-str: auth-token
                obfs:
                  type: xplus
                  password: plus-secret
              - name: Hysteria2
                type: hysteria2
                server: hy2.example
                port: 443
                password: hy2-secret
                obfs:
                  type: salamander
                  password: hy2-obfs
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseDetailed(payload).entries
        assertEquals(2, entries.size)
        assertEquals(setOf("Hysteria+", "Hysteria2"), entries.map { it.second.protocol }.toSet())
    }
    @Test fun stripsBomAndDeduplicatesSameEndpointWithDifferentNames() {
        val id = "123e4567-e89b-12d3-a456-426614174000"
        val payload = "\uFEFFvless://$id@same.example:443?security=tls#First\n" +
            "vless://$id@same.example:443?security=tls#Renamed"
        val entries = VpnSubscriptionParser.parseDetailed(payload).entries
        assertEquals(1, entries.size)
        assertEquals("Renamed", entries.single().second.name)
    }

    @Test fun importsUrlSafeUnpaddedBase64Subscription() {
        val text = "trojan://pw@trojan.example:443#node"
        val payload = Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(1, entries.size)
        assertEquals("Trojan", entries.single().second.protocol)
    }

    @Test fun skipsProviderUnsupportedDevicePlaceholderVlessEndpoint() {
        val invalid = "vless://123e4567-e89b-12d3-a456-426614174001@0.0.0.0:1?security=none#Unsupported"
        val valid = "vless://123e4567-e89b-12d3-a456-426614174002@vpn.example:443?security=tls#Working"
        val entries = VpnSubscriptionParser.parseEntries("$invalid\n$valid")
        assertEquals(1, entries.size)
        assertEquals("Working", entries.single().second.name)
    }

    @Test fun rejectsSubscriptionContainingOnlyUnsupportedDevicePlaceholder() {
        val invalid = "vless://123e4567-e89b-12d3-a456-426614174001@0.0.0.0:1?security=none#Unsupported"
        val error = assertThrows(VpnShareLinkParseException::class.java) {
            VpnSubscriptionParser.parseEntries(invalid)
        }
        assertTrue(error.message.orEmpty().contains("служебный адрес"))
    }

}
