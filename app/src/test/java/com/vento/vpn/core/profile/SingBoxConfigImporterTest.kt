package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test

class SingBoxConfigImporterTest {
    @Test fun importsSupportedOutboundsAndSkipsRoutingOutbounds() {
        val json = """{
          "outbounds": [
            {"type":"vless","tag":"VLESS node","server":"vless.example","server_port":443,
             "uuid":"123e4567-e89b-12d3-a456-426614174000",
             "tls":{"enabled":true,"server_name":"front.example","utls":{"enabled":true,"fingerprint":"chrome"}},
             "transport":{"type":"ws","path":"/edge","headers":{"Host":"cdn.example"}}},
            {"type":"trojan","tag":"Trojan node","server":"trojan.example","server_port":443,
             "password":"secret","tls":{"enabled":true,"server_name":"trojan.example"}},
            {"type":"shadowsocks","tag":"SS node","server":"ss.example","server_port":8388,
             "method":"chacha20-ietf-poly1305","password":"ss-secret"},
            {"type":"direct","tag":"direct"},
            {"type":"block","tag":"block"}
          ]
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(3, result.entries.size)
        assertTrue(result.entries.any { it.second is VlessVpnProfile })
        assertTrue(result.entries.any { it.second is TrojanProfile })
        assertTrue(result.entries.any { it.second is ShadowsocksProfile })
        assertTrue(result.skippedTypes.isEmpty())
    }

    @Test fun subscriptionParserAcceptsSingBoxJson() {
        val json = """{"outbounds":[
          {"type":"hysteria2","tag":"H2","server":"h2.example","server_port":443,
           "password":"pass","tls":{"enabled":true,"server_name":"h2.example"}},
          {"type":"tuic","tag":"TUIC","server":"tuic.example","server_port":443,
           "uuid":"123e4567-e89b-12d3-a456-426614174000","password":"pass",
           "tls":{"enabled":true,"server_name":"tuic.example"}}
        ]}"""
        val parsed = VpnSubscriptionParser.parseEntries(json)
        assertEquals(2, parsed.size)
        assertTrue(parsed.any { it.second is Hysteria2Profile })
        assertTrue(parsed.any { it.second is TuicProfile })
    }

    @Test fun unsupportedOutboundIsReportedInsteadOfSilentlyImported() {
        val result = SingBoxConfigImporter.parse(
            """{"outbounds":[{"type":"ssh","tag":"not-supported","server":"x.example","server_port":22}]}"""
        )
        assertTrue(result.entries.isEmpty())
        assertEquals(listOf("ssh"), result.skippedTypes)
    }
}
