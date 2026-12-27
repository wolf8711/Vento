package com.vento.vpn.platform

import com.vento.vpn.core.profile.VpnShareLinkParser
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class VentoProbeConfigTest {
    @Test fun vlessProbeKeepsProtocolOutboundAndRemovesTunAndListeners() {
        val profile = VpnShareLinkParser.parse(
            "vless://123e4567-e89b-12d3-a456-426614174000@example.org:443?security=tls&sni=example.org"
        )
        val config = JSONObject(VentoProbeConfig.create(profile))
        assertEquals(0, config.getJSONArray("inbounds").length())
        assertEquals("warn", config.getJSONObject("log").getString("level"))
        val detailed = JSONObject(VentoProbeConfig.create(profile, detailedLogging = true))
        assertEquals("debug", detailed.getJSONObject("log").getString("level"))
        assertEquals(config.getJSONArray("outbounds").toString(), detailed.getJSONArray("outbounds").toString())
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("vless", outbound.getString("type"))
        assertEquals("proxy", outbound.getString("tag"))
        assertFalse(outbound.optJSONObject("tls")?.optBoolean("insecure", false) ?: false)
        assertEquals("proxy", config.getJSONObject("route").getString("final"))
    }

    @Test fun vmessProbeRetainsTransportSettings() {
        val json = """{"ps":"VMess","add":"vmess.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"scy":"auto","net":"ws","host":"cdn.example","path":"/ws","tls":"tls","sni":"vmess.example"}"""
        val link = "vmess://" + Base64.getEncoder().withoutPadding()
            .encodeToString(json.toByteArray(Charsets.UTF_8))
        val config = JSONObject(VentoProbeConfig.create(VpnShareLinkParser.parse(link)))
        assertEquals(0, config.getJSONArray("inbounds").length())
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("ws", outbound.getJSONObject("transport").getString("type"))
        assertEquals("/ws", outbound.getJSONObject("transport").getString("path"))
        assertTrue(config.getJSONObject("route").optBoolean("auto_detect_interface"))
    }

    @Test fun wireGuardProbeRetainsEndpointWithoutTunInbound() {
        val wg = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.66.0.2/32
            DNS = 1.1.1.1
            [Peer]
            PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Endpoint = wg.example:51820
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val config = JSONObject(VentoProbeConfig.create(VpnShareLinkParser.parse(wg)))
        assertEquals(0, config.getJSONArray("inbounds").length())
        assertEquals(1, config.getJSONArray("endpoints").length())
        assertEquals("wireguard", config.getJSONArray("endpoints").getJSONObject(0).getString("type"))
    }
}
