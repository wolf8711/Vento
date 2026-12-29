package com.vento.vpn.core.profile

import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ProviderAmneziaEnvelopeTest {
    private val privateKey = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
    private val publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
    private val header = Base64.getEncoder().encodeToString(ByteArray(32) { 0xab.toByte() })
    private fun encoded(value: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(value.toByteArray(Charsets.UTF_8))
    private fun conf(host: String, onDevice: Boolean = true, headerKey: String = "ab".repeat(32)): String {
        val options = "Jc = 4\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\nH1 = 1234567890\nHeaderProtectionKey = $headerKey\nRandomTrailers = true"
        val iface = "[Interface]\nPrivateKey = $privateKey\nAddress = 10.8.0.2/32"
        val peer = "[Peer]\nPublicKey = $publicKey\nEndpoint = $host:51820\nAllowedIPs = 0.0.0.0/0"
        return "# Name=Provider location\n" + if (onDevice) "[Device]\n$options\n$iface\n$peer" else "$iface\n$options\n$peer"
    }

    @Test fun leadingDeviceSectionAndHexHeaderMatchLegacyInterfaceSettings() {
        val separated = conf("198.51.100.11")
        val inline = conf("198.51.100.11", false, header)
        val a = VpnShareLinkParser.parse(separated) as WireGuardProfile
        val b = VpnShareLinkParser.parse(inline) as WireGuardProfile
        assertEquals("Provider location", a.name)
        assertEquals(a.identity, b.identity)
        assertEquals(header, a.amneziaOptions["header_protection_key"])
        assertEquals("true", a.amneziaOptions["random_trailers"])
        assertEquals("4", a.amneziaOptions["jc"])
        for (body in listOf(separated, encoded(separated))) {
            val p = VpnSubscriptionParser.parseDetailed(body).entries.single().second as WireGuardProfile
            assertEquals(a.identity, p.identity)
            assertEquals(a.name, p.name)
        }
        val link = "awg://${encoded(separated)}#Mobile%20AWG"
        val p = VpnShareLinkParser.parse(link) as WireGuardProfile
        assertEquals("Mobile AWG", p.name)
        assertEquals(a.identity, p.identity)
    }

    @Test fun conflictingOrUnknownDeviceOptionsCannotBecomePlainWireGuard() {
        val good = conf("198.51.100.11")
        for (bad in listOf(good.replace("[Interface]", "[Interface]\nJc = 9"),
            good.replace("[Device]", "[Device]\nUnknownDeviceField = 3"),
            good.replace("[Device]", "[Device]\nJc = 5"),
            good.replace("HeaderProtectionKey = " + "ab".repeat(32), "HeaderProtectionKey = " + "0".repeat(64)),
            good.substringBefore("[Interface]"))) {
            assertTrue(runCatching { VpnShareLinkParser.parse(bad) }.isFailure)
        }
    }

    @Test fun multiServerContainerRetainsOrderNamesAndBadRowWithoutHidingOtherProtocols() {
        val a = conf("198.51.100.11")
        val b = conf("198.51.100.12")
        val container = JSONObject().put("type", "amneziawg").put("version", 1)
            .put("servers", JSONArray()
                .put(JSONObject().put("name", "AWG First").put("config", encoded(a)))
                .put(JSONObject().put("name", "Broken location").put("config", "not-base64!"))
                .put(JSONObject().put("config", encoded(b)))
                .put(JSONObject().put("name", "AWG First").put("config", encoded(a))))
        val payload = JSONArray()
            .put("vless://123e4567-e89b-12d3-a456-426614174000@198.51.100.1:443?security=tls#Before")
            .put(container)
            .put("trojan://synthetic@198.51.100.2:443?security=tls#After")
            .toString()
        val p = VpnSubscriptionParser.parseDetailed(payload)
        val names = p.entries.map { it.second.name }
        assertEquals(listOf("Before", "AWG First", "Provider location", "After"), names)
        assertEquals("Broken location", p.groups.single().name)
        assertTrue(p.groups.single().memberTags.isEmpty())
        assertEquals(listOf(p.entries[0].second.identity,p.entries[1].second.identity,
            providerGroupOrderToken(p.groups.single().tag),p.entries[2].second.identity,p.entries[3].second.identity),p.providerOrder)
        p.entries.filter { it.second is WireGuardProfile }.forEach { (raw, profile) ->
            assertEquals(profile.identity, VpnShareLinkParser.parse(raw).identity)
            assertEquals(profile.name, VpnShareLinkParser.parse(raw).name)
            assertEquals(header,(profile as WireGuardProfile).amneziaOptions["header_protection_key"])
        }
        val standalone = VpnSubscriptionParser.parseDetailed(container.toString())
        assertEquals(2, standalone.entries.size)
        assertEquals(1, standalone.groups.size)
    }

    @Test fun mixedExternalRouteDirectivesAreNotServersOrAutomaticallyApplied() {
        val body = """
            #profile-title: Fixture provider
            #announce: Maintenance
            vless://123e4567-e89b-12d3-a456-426614174000@198.51.100.1:443?security=tls#Before
            ://autorouting/onadd/http://user:pass@198.51.100.5:8080
            incy://routing/onadd/https://example.invalid/routing.json
            ://onadd/YWJj
            incy://autorouting/onadd/https://example.invalid/routing.json
            happ://autorouting/onadd/https://example.invalid/routing.json
            awg://${encoded(conf("198.51.100.12"))}#AWG
        """.trimIndent()
        for (payload in listOf(body, encoded(body))) {
            val parsed = VpnSubscriptionParser.parseDetailed(payload)
            assertEquals(listOf("Before","AWG"), parsed.entries.map { it.second.name })
            assertEquals("Fixture provider", parsed.metadata["profile-title"])
            assertEquals("Maintenance", parsed.metadata["announce"])
            assertTrue(parsed.routingLinks.isEmpty())
            assertTrue(parsed.groups.isEmpty())
            assertTrue(parsed.skippedTypes.contains("routing:external-provider:5"))
        }
    }
}
