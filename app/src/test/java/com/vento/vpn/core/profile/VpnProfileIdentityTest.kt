package com.vento.vpn.core.profile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnProfileIdentityTest {
    private val uuid = "123e4567-e89b-12d3-a456-426614174000"

    @Test
    fun vlessSameHostUuidDifferentPathStayDistinct() {
        val a = VpnShareLinkParser.parse(
            "vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fa&host=a.example&sni=a.example#NodeA"
        )
        val b = VpnShareLinkParser.parse(
            "vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fb&host=b.example&sni=b.example#NodeB"
        )
        assertNotEquals(a.identity, b.identity)
        assertTrue(a.identity.contains("path=/a"))
        assertTrue(b.identity.contains("path=/b"))
    }

    @Test
    fun vlessSameEndpointDifferentTransportStayDistinct() {
        val tcp = VpnShareLinkParser.parse(
            "vless://$uuid@edge.example:443?type=tcp&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd1234&sni=www.cloudflare.com&fp=chrome#TCP"
        )
        val grpc = VpnShareLinkParser.parse(
            "vless://$uuid@edge.example:443?type=grpc&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd1234&sni=www.cloudflare.com&fp=chrome&serviceName=tunnel#gRPC"
        )
        assertNotEquals(tcp.identity, grpc.identity)
        assertTrue(tcp.identity.contains("|tcp|"))
        assertTrue(grpc.identity.contains("|grpc|"))
    }

    @Test
    fun vmessSameUuidDifferentPathStayDistinct() {
        fun vmess(path: String, host: String) = "vmess://" + java.util.Base64.getEncoder().withoutPadding()
            .encodeToString(
                """{"v":"2","ps":"$host","add":"vmess.example.org","port":"443","id":"$uuid","aid":"0","scy":"auto","net":"ws","type":"none","host":"$host","path":"$path","tls":"tls","sni":"$host"}"""
                    .toByteArray(Charsets.UTF_8)
            )
        val a = VpnShareLinkParser.parse(vmess("/one", "one.example"))
        val b = VpnShareLinkParser.parse(vmess("/two", "two.example"))
        assertNotEquals(a.identity, b.identity)
    }

    @Test
    fun trojanSamePasswordDifferentPathStayDistinct() {
        val a = VpnShareLinkParser.parse(
            "trojan://secret@trojan.example:443?type=ws&path=%2Fedge-a&host=cdn.example#A"
        )
        val b = VpnShareLinkParser.parse(
            "trojan://secret@trojan.example:443?type=ws&path=%2Fedge-b&host=cdn.example#B"
        )
        assertNotEquals(a.identity, b.identity)
        assertFalse(a.identity.contains("secret"))
        assertFalse(b.identity.contains("secret"))
    }

    @Test
    fun subscriptionParserKeepsDistinctVlessPaths() {
        val payload = """
            vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fa&host=a.example#A
            vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fb&host=b.example#B
            vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fc&host=c.example#C
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(3, entries.size)
        assertEquals(3, entries.map { it.second.identity }.toSet().size)
    }

    @Test
    fun vmessDifferentCipherAndAlterIdStayDistinct() {
        val base = VpnShareLinkParser.parse(
            "vmess://" + java.util.Base64.getEncoder().withoutPadding().encodeToString(
                """{"v":"2","ps":"one","add":"vmess.example","port":443,"id":"$uuid","aid":0,"scy":"auto","net":"tcp","tls":"tls"}""".toByteArray()
            )
        )
        val changed = VpnShareLinkParser.parse(
            "vmess://" + java.util.Base64.getEncoder().withoutPadding().encodeToString(
                """{"v":"2","ps":"two","add":"vmess.example","port":443,"id":"$uuid","aid":4,"scy":"aes-128-gcm","net":"tcp","tls":"tls"}""".toByteArray()
            )
        )
        assertNotEquals(base.identity, changed.identity)
    }

    @Test
    fun trojanDifferentTlsOptionsStayDistinct() {
        val secure = TrojanProfile("secret", "t.example", 443, "A", "t.example", "chrome",
            "tcp", null, null, null, listOf("h2"), false)
        val insecure = secure.copy(allowInsecure = true)
        assertNotEquals(secure.identity, insecure.identity)
    }

    @Test
    fun hysteriaAndTuicTransportOptionsArePartOfIdentity() {
        val hysteria = HysteriaProfile("auth", "h.example", 443, "A", null, null,
            100, 200, "h.example", "chrome", false, listOf("h3"))
        assertNotEquals(hysteria.identity, hysteria.copy(serverName = "other.example").identity)
        assertNotEquals(hysteria.identity, hysteria.copy(upMbps = 50).identity)

        val hysteria2 = Hysteria2Profile("password", "h2.example", 443, "A", null, null,
            "h2.example", "chrome", false, listOf("h3"))
        assertNotEquals(hysteria2.identity, hysteria2.copy(serverName = "other.example").identity)

        val tuic = TuicProfile(uuid, "password", "tuic.example", 443, "A",
            "bbr", "native", "tuic.example", "chrome", false, listOf("h3"))
        assertNotEquals(tuic.identity, tuic.copy(serverName = "other.example").identity)
        assertNotEquals(tuic.identity, tuic.copy(congestionControl = "cubic").identity)
    }

}
