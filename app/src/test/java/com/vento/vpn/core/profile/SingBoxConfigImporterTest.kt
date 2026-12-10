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

    @Test fun importsXrayRemarksAndExpandsBalancerPrefixMembers() {
        val json = """{
          "remarks":"🎮 Авто Игры",
          "outbounds":[
            {"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"one.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"one.example","fingerprint":"firefox","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"1234"}}},
            {"protocol":"vless","tag":"proxy-2","settings":{"vnext":[{"address":"two.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"two.example"}}},
            {"protocol":"hysteria","tag":"proxy-hy-1","settings":{"address":"hy.example","port":8459,"version":2},"streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"auth":"hy-secret"},"tlsSettings":{"serverName":"hy.example"}}},
            {"protocol":"freedom","tag":"direct"},
            {"protocol":"blackhole","tag":"block"}
          ],
          "routing":{"balancers":[{"tag":"bal","selector":["proxy"],"fallbackTag":"proxy","strategy":{"type":"leastPing"}}]}
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(3, result.entries.size)
        assertEquals(1, result.groups.size)
        assertEquals("🎮 Авто Игры", result.groups.single().name)
        assertEquals("xray-balancer:leastPing", result.groups.single().type)
        assertEquals(3, result.groups.single().memberTags.size)
        assertTrue(result.entries.any { it.second is VlessVpnProfile && it.second.server == "one.example" })
        assertTrue(result.entries.any { it.second is Hysteria2Profile && it.second.server == "hy.example" })
        assertFalse(result.entries.any { it.second.server == "direct" || it.second.server == "block" })
    }

    @Test fun subscriptionParserKeepsXrayBalancerProfileNameAndMembers() {
        val json = """{
          "remarks":"⚡ Авто",
          "outbounds":[
            {"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"a.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"a.example"}}},
            {"protocol":"vless","tag":"proxy-2","settings":{"vnext":[{"address":"b.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"b.example"}}},
            {"protocol":"freedom","tag":"direct"}
          ],
          "routing":{"balancers":[{"tag":"bal","selector":["proxy"],"strategy":{"type":"leastPing"}}]}
        }"""
        val parsed = VpnSubscriptionParser.parseDetailed(json)
        assertEquals(2, parsed.entries.size)
        assertEquals("⚡ Авто", parsed.groups.single().name)
        assertEquals(2, parsed.groups.single().memberTags.size)
    }

    @Test fun unsupportedOutboundIsReportedInsteadOfSilentlyImported() {
        val result = SingBoxConfigImporter.parse(
            """{"outbounds":[{"type":"ssh","tag":"not-supported","server":"x.example","server_port":22}]}"""
        )
        assertTrue(result.entries.isEmpty())
        assertEquals(listOf("ssh"), result.skippedTypes)
    }
}
