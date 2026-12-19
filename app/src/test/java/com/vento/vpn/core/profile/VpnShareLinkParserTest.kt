package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test

class VpnShareLinkParserTest {
    private fun vmess(json: String): String =
        "vmess://" + java.util.Base64.getEncoder().withoutPadding()
            .encodeToString(json.toByteArray(Charsets.UTF_8))

    @Test fun dispatchKeepsVlessParserAsControl() {
        val uuid = "123e4567-e89b-12d3-a456-426614174000"
        val parsed = VpnShareLinkParser.parse("vless://$uuid@example.org:443?security=tls")
        assertTrue(parsed is VlessVpnProfile)
        assertEquals("VLESS", parsed.protocol)
        assertEquals("example.org", parsed.server)
    }

    @Test fun parsesVmessWebSocketTls() {
        val parsed = VpnShareLinkParser.parse(vmess(
            """{"v":"2","ps":"Test VMess","add":"vmess.example.org","port":"443","id":"123e4567-e89b-12d3-a456-426614174000","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.org","path":"/ws","tls":"tls","sni":"sni.example.org","fp":"chrome","alpn":"h2,http/1.1"}"""
        )) as VmessProfile
        assertEquals("VMess", parsed.protocol)
        assertEquals("vmess.example.org", parsed.server)
        assertEquals(443, parsed.port)
        assertEquals("Test VMess", parsed.name)
        assertEquals("ws", parsed.network)
        assertTrue(parsed.tls)
        assertEquals("/ws", parsed.path)
        assertEquals("cdn.example.org", parsed.host)
        assertEquals("sni.example.org", parsed.serverName)
        assertEquals(listOf("h2", "http/1.1"), parsed.alpn)
    }

    @Test fun parsesTrojanWebSocketAndEscapedPassword() {
        val parsed = VpnShareLinkParser.parse(
            "trojan://p%40ss%3Aword@trojan.example.org:443?type=ws&sni=front.example.org&path=%2Fedge&host=cdn.example.org#Trojan%20node"
        ) as TrojanProfile
        assertEquals("p@ss:word", parsed.password)
        assertEquals("trojan.example.org", parsed.server)
        assertEquals(443, parsed.port)
        assertEquals("Trojan node", parsed.name)
        assertEquals("ws", parsed.network)
        assertEquals("front.example.org", parsed.serverName)
        assertEquals("/edge", parsed.path)
        assertEquals("cdn.example.org", parsed.host)
    }

    @Test fun rejectsInvalidVmessUuidAndTrojanPort() {
        val badUuid = vmess("""{"add":"host","port":"443","id":"bad","aid":"0"}""")
        assertThrows(VpnShareLinkParseException::class.java) { VpnShareLinkParser.parse(badUuid) }
        assertThrows(VpnShareLinkParseException::class.java) {
            VpnShareLinkParser.parse("trojan://password@host.example:70000")
        }
    }

    @Test fun trojanIdentityIncludesCredentialWithoutExposingIt() {
        val first = VpnShareLinkParser.parse("trojan://first-secret@host.example:443#same")
        val second = VpnShareLinkParser.parse("trojan://second-secret@host.example:443#same")
        assertNotEquals(first.identity, second.identity)
        assertFalse(first.identity.contains("first-secret"))
        assertFalse(second.identity.contains("second-secret"))
    }

    @Test fun doesNotLeakSecretsInProfileString() {
        val parsed = VpnShareLinkParser.parse(
            "trojan://secret-password@host.example:443#private"
        )
        assertFalse(parsed.toString().contains("secret-password"))
    }

    @Test fun parsesHysteriaPlusXplusAndLegacyPeerSni() {
        val profile = VpnShareLinkParser.parse(
            "hysteria://auth-token@hy.example:443?obfs=xplus&obfsParam=obfs-secret&peer=front.example&upmbps=50&downmbps=100#Hysteria%2B"
        ) as HysteriaProfile
        assertEquals("Hysteria+", profile.protocol)
        assertEquals("xplus", profile.obfs)
        assertEquals("obfs-secret", profile.obfsPassword)
        assertEquals("front.example", profile.serverName)
        assertEquals(50, profile.upMbps)
        assertEquals(100, profile.downMbps)
        assertFalse(profile.toString().contains("auth-token"))
        assertFalse(profile.toString().contains("obfs-secret"))
    }

    @Test fun hysteriaVariantsWithDifferentObfuscationDoNotCollapseToOneProfile() {
        val plain = VpnShareLinkParser.parse("hysteria://same-auth@hy.example:443#Hysteria")
        val plus = VpnShareLinkParser.parse(
            "hysteria://same-auth@hy.example:443?obfs=xplus&obfsParam=plus-secret#Hysteria%2B"
        )
        assertNotEquals(plain.identity, plus.identity)
        assertEquals("Hysteria", plain.protocol)
        assertEquals("Hysteria+", plus.protocol)
    }

    @Test fun hysteria2IdentityIncludesObfuscationSettings() {
        val first = VpnShareLinkParser.parse(
            "hysteria2://same-password@hy2.example:443?obfs=salamander&obfs-password=first"
        )
        val second = VpnShareLinkParser.parse(
            "hysteria2://same-password@hy2.example:443?obfs=salamander&obfs-password=second"
        )
        assertNotEquals(first.identity, second.identity)
        assertEquals("Hysteria2", first.protocol)
    }
}
