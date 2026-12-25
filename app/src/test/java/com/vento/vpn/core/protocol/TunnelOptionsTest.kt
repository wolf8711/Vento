package com.vento.vpn.core.protocol

import com.vento.vpn.core.profile.VpnShareLinkParser
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.platform.VentoProbeConfig
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class TunnelOptionsTest {
    private val vless = VpnShareLinkParser.parse(
        "vless://123e4567-e89b-12d3-a456-426614174000@node.example:443?security=tls&sni=node.example"
    )

    @Test fun vlessProbeAndTunnelUseTheSameOptionsWithoutReplacingRules() {
        val routes = AppRoutingSettings(directCidrs = listOf("10.0.0.0/8"), proxyCidrs = listOf("192.0.2.0/24"))
        val config = JSONObject(ProtocolSingBoxConfig.create(vless, true, routes, muxEnabled = true,
            tlsRecordFragment = true, tunMtu = 1380, quicProcessing = "reject", dnsStrategy = "prefer_ipv6"))
        assertEquals(1380, config.getJSONArray("inbounds").getJSONObject(0).getInt("mtu"))
        assertEquals("prefer_ipv6", config.getJSONObject("dns").getString("strategy"))
        val rules = config.getJSONObject("route").getJSONArray("rules")
        assertEquals(3, rules.length())
        assertEquals("reject", rules.getJSONObject(0).getString("action"))
        assertEquals("direct", rules.getJSONObject(1).getString("outbound"))
        assertEquals("proxy", rules.getJSONObject(2).getString("outbound"))
        val out = config.getJSONArray("outbounds").getJSONObject(0)
        assertTrue(out.getJSONObject("tls").getBoolean("record_fragment"))
        assertTrue(out.getJSONObject("multiplex").getBoolean("enabled"))
        val probe = JSONObject(VentoProbeConfig.create(vless, options = TunnelOptions(multiplex = true, fragmentTls = true)))
        assertEquals(out.toString(), probe.getJSONArray("outbounds").getJSONObject(0).toString())
        assertEquals(0, probe.getJSONArray("inbounds").length())
    }

    @Test fun defaultInheritsProviderDnsAndDoesNotMutateVisionOrWireguardPeerMtu() {
        val base = ProtocolSingBoxConfig.create(vless, runtimePolicy = """{"dns":{"strategy":"ipv6_only"}}""")
        assertEquals("ipv6_only", JSONObject(base).getJSONObject("dns").getString("strategy"))
        assertEquals(base, TunnelOptions().applyTo(base))
        val root = JSONObject(base)
        root.getJSONArray("outbounds").getJSONObject(0).put("flow", "xtls-rprx-vision")
        val filtered = JSONObject(TunnelOptions(multiplex = true).applyTo(root.toString()))
        assertFalse(filtered.getJSONArray("outbounds").getJSONObject(0).has("multiplex"))
        val wg = VpnShareLinkParser.parse("""
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.66.0.2/32
            MTU = 1360
            DNS = 1.1.1.1
            [Peer]
            PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Endpoint = wg.example:51820
            AllowedIPs = 0.0.0.0/0
        """.trimIndent())
        val config = JSONObject(ProtocolSingBoxConfig.create(wg, fullRoute = true, tunMtu = 1420, dnsStrategy = "ipv4_only"))
        assertEquals(1420, config.getJSONArray("inbounds").getJSONObject(0).getInt("mtu"))
        assertEquals(1360, config.getJSONArray("endpoints").getJSONObject(0).getInt("mtu"))
        assertEquals("wg-dns-0", config.getJSONObject("dns").getString("final"))
    }
}
