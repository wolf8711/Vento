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
        val a = VpnShareLinkParser.parse("vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fa&host=a.example&sni=a.example#NodeA")
        val b = VpnShareLinkParser.parse("vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fb&host=b.example&sni=b.example#NodeB")
        assertNotEquals(a.identity, b.identity)
        assertTrue(a.identity.contains("path#2:/a"))
        assertTrue(b.identity.contains("path#2:/b"))
    }

    @Test
    fun vlessSameEndpointDifferentTransportStayDistinct() {
        val tcp = VpnShareLinkParser.parse("vless://$uuid@edge.example:443?type=tcp&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd1234&sni=www.cloudflare.com&fp=chrome#TCP")
        val grpc = VpnShareLinkParser.parse("vless://$uuid@edge.example:443?type=grpc&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd1234&sni=www.cloudflare.com&fp=chrome&serviceName=tunnel#gRPC")
        assertNotEquals(tcp.identity, grpc.identity)
        assertTrue(tcp.identity.contains("|tcp|"))
        assertTrue(grpc.identity.contains("|grpc|"))
    }

    @Test
    fun vlessDifferentRealityKeysRemainDistinct() {
        val first = VpnShareLinkParser.parse("vless://$uuid@edge.example:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sni=front.example#A")
        val second = VpnShareLinkParser.parse("vless://$uuid@edge.example:443?security=reality&pbk=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB&sni=front.example#B")
        assertNotEquals(first.identity, second.identity)
    }

    @Test
    fun vmessSameUuidDifferentPathStayDistinct() {
        fun vmess(path: String, host: String) = "vmess://" + java.util.Base64.getEncoder().withoutPadding().encodeToString(
            """{"v":"2","ps":"$host","add":"vmess.example.org","port":"443","id":"$uuid","aid":"0","scy":"auto","net":"ws","type":"none","host":"$host","path":"$path","tls":"tls","sni":"$host"}""".toByteArray(Charsets.UTF_8)
        )
        val a = VpnShareLinkParser.parse(vmess("/one", "one.example"))
        val b = VpnShareLinkParser.parse(vmess("/two", "two.example"))
        assertNotEquals(a.identity, b.identity)
    }

    @Test
    fun trojanSamePasswordDifferentPathStayDistinct() {
        val a = VpnShareLinkParser.parse("trojan://secret@trojan.example:443?type=ws&path=%2Fedge-a&host=cdn.example#A")
        val b = VpnShareLinkParser.parse("trojan://secret@trojan.example:443?type=ws&path=%2Fedge-b&host=cdn.example#B")
        assertNotEquals(a.identity, b.identity)
        assertFalse(a.identity.contains("secret"))
        assertFalse(b.identity.contains("secret"))
    }

    @Test
    fun keepsAmpersandsAndQuestionMarksInServerLabelsWithoutMetadata() {
        val ampersand = VpnShareLinkParser.parse("vless://$uuid@one.example:443?security=tls#US&LTE")
        val question = VpnShareLinkParser.parse("trojan://secret@two.example:443#US?LTE")
        assertEquals("US&LTE", ampersand.name)
        assertEquals("US?LTE", question.name)
    }

    @Test
    fun legacyIdentityExactlyPreservesPreviousVlessFieldsForMigration() {
        val vless = VpnShareLinkParser.parse(
            "vless://$uuid@legacy.example:443?type=ws&security=tls&pbk=old-public-key&sid=abcd&spx=%2Fedge&alpn=h2%2Chttp%2F1.1&allowInsecure=1#Legacy"
        ) as VlessVpnProfile
        assertEquals(
            "vless:$uuid@legacy.example:443|ws|tls|pbk=old-public-key|sid=abcd|spx=/edge|alpn=h2,http/1.1|insecure=true",
            vless.legacyIdentity
        )
        assertNotEquals(vless.legacyIdentity, vless.identity)
    }

    @Test
    fun legacyIdentityPreservesPreviousVmessAndTrojanAlpnAndInsecureFields() {
        val vmess = VmessProfile(
            uuid = uuid,
            server = "legacy.example",
            port = 443,
            name = "Legacy",
            alterId = 0,
            cipher = "auto",
            network = "ws",
            tls = true,
            serverName = null,
            fingerprint = null,
            path = "/edge",
            host = "cdn.example",
            serviceName = null,
            alpn = listOf("h2", "http/1.1")
        )
        assertEquals(
            "vmess:$uuid@legacy.example:443|ws|tls|path=/edge|host=cdn.example|alpn=h2,http/1.1",
            vmess.legacyIdentity
        )

        val trojan = TrojanProfile(
            password = "legacy-secret",
            server = "legacy.example",
            port = 443,
            name = "Legacy",
            serverName = null,
            fingerprint = null,
            network = "ws",
            path = "/edge",
            host = "cdn.example",
            serviceName = null,
            alpn = listOf("h2", "http/1.1"),
            allowInsecure = true
        )
        assertTrue(trojan.legacyIdentity.orEmpty().endsWith(
            "|path=/edge|host=cdn.example|insecure=true|alpn=h2,http/1.1"
        ))
        assertFalse(trojan.legacyIdentity.orEmpty().contains("legacy-secret"))
    }

    @Test
    fun subscriptionParserSplitsConcatenatedUrisWithoutNewlines() {
        val first = "vless://$uuid@one.example:443?type=tcp&security=tls#One"
        val second = "vless://$uuid@two.example:443?type=tcp&security=tls#Two"
        val third = "vless://$uuid@three.example:443?type=tcp&security=tls#Three"
        val entries = VpnSubscriptionParser.parseEntries(first + second + third)
        assertEquals(3, entries.size)
    }

    @Test
    fun subscriptionParserUnwrapsNestedBase64() {
        val body = listOf(
            "vless://$uuid@one.example:443?type=tcp&security=tls#One",
            "vless://$uuid@two.example:443?type=tcp&security=tls#Two"
        ).joinToString("\n")
        val once = java.util.Base64.getEncoder().withoutPadding()
            .encodeToString(body.toByteArray(Charsets.UTF_8))
        val twice = java.util.Base64.getEncoder().withoutPadding()
            .encodeToString(once.toByteArray(Charsets.UTF_8))
        assertEquals(2, VpnSubscriptionParser.parseEntries(twice).size)
    }

    @Test
    fun vlessIdentityCannotCollideWhenPathContainsAnotherFieldSeparator() {
        val embedded = VpnShareLinkParser.parse(
            "vless://$uuid@cdn.example:443?type=ws&security=tls&path=a%7Chost%3Db#Embedded"
        )
        val separate = VpnShareLinkParser.parse(
            "vless://$uuid@cdn.example:443?type=ws&security=tls&path=a&host=b#Separate"
        )
        assertNotEquals(embedded.identity, separate.identity)
        assertEquals(2, VpnSubscriptionParser.parseEntries(
            "vless://$uuid@cdn.example:443?type=ws&security=tls&path=a%7Chost%3Db#Embedded\n" +
            "vless://$uuid@cdn.example:443?type=ws&security=tls&path=a&host=b#Separate"
        ).size)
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
    fun subscriptionKeepsSameEndpointAndLabelWhenCredentialsDiffer() {
        val firstUuid = "123e4567-e89b-12d3-a456-426614174000"
        val secondUuid = "123e4567-e89b-12d3-a456-426614174001"
        val first = "vless://$firstUuid@edge.example:443?security=tls#LTE"
        val second = "vless://$secondUuid@edge.example:443?security=tls#LTE"
        val entries = VpnSubscriptionParser.parseEntries("$first\n$second")
        assertEquals(2, entries.size)
        assertEquals(setOf(firstUuid, secondUuid), entries.map { (it.second as VlessVpnProfile).value.id }.toSet())
    }

    @Test
    fun literalAndPercentEncodedPlusRemainPlusInServerLabels() {
        val literal = VpnShareLinkParser.parse("vless://$uuid@one.example:443?security=tls#US+LTE")
        val encoded = VpnShareLinkParser.parse("vless://$uuid@two.example:443?security=tls#US%2BLTE")
        assertEquals("US+LTE", literal.name)
        assertEquals("US+LTE", encoded.name)
    }

}
