package com.vento.vpn.platform

import com.vento.vpn.core.profile.VpnShareLinkParser
import com.vento.vpn.core.protocol.TunnelOptions
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VentoMethodBatchConfigTest {
    private fun config(link: String, options: TunnelOptions = TunnelOptions()) =
        VentoProbeConfig.create(VpnShareLinkParser.parse(link), options = options)

    private fun inlet(index: Int, port: Int = 44000 + index) =
        JSONObject().put("type", "http").put("tag", "method-in-$index").put("listen", "127.0.0.1")
            .put("listen_port", port).put("users", JSONArray().put(JSONObject()
                .put("username", "test").put("password", "test-$index")))

    @Test fun distinctCandidatesHaveExclusiveRoutesAndDnsDetours() {
        val a = config("socks5://127.0.0.1:31001#A")
        val b = config("vless://123e4567-e89b-12d3-a456-426614174000@example.org:443?security=tls&sni=example.org")
        assertTrue(VentoMethodBatchConfig.eligible(a))
        assertTrue(VentoMethodBatchConfig.eligible(b))
        val root = JSONObject(VentoMethodBatchConfig.create(listOf(a, b), listOf(inlet(0), inlet(1))))
        val route = root.getJSONObject("route")
        val dns = root.getJSONObject("dns")
        val outs = root.getJSONArray("outbounds")
        val inlets = root.getJSONArray("inbounds")
        assertEquals(2, inlets.length())
        assertEquals(3, outs.length())
        assertEquals("method-block", route.getString("final"))
        assertEquals("block", outs.getJSONObject(0).getString("type"))
        assertFalse((0 until outs.length()).any { outs.getJSONObject(it).getString("type") == "direct" })
        assertEquals("method-deny-dns", dns.getString("final"))
        assertTrue(dns.getBoolean("disable_cache"))
        assertEquals("reject", dns.getJSONArray("rules").getJSONObject(2).getString("action"))
        for (index in 0..1) {
            val outbound = outs.getJSONObject(index + 1)
            assertEquals("method-out-$index", outbound.getString("tag"))
            assertEquals("bootstrap-dns", outbound.getString("domain_resolver"))
            val rule = route.getJSONArray("rules").getJSONObject(index)
            assertEquals("method-in-$index", rule.getJSONArray("inbound").getString(0))
            assertEquals("method-out-$index", rule.getString("outbound"))
            val dnsRule = dns.getJSONArray("rules").getJSONObject(index)
            assertEquals("method-in-$index", dnsRule.getJSONArray("inbound").getString(0))
            assertEquals("method-dns-$index", dnsRule.getString("server"))
            val server = dns.getJSONArray("servers").getJSONObject(index + 2)
            assertEquals("method-out-$index", server.getString("detour"))
            assertEquals("1.1.1.1", server.getString("server"))
        }
        assertFalse(outs.getJSONObject(2).getJSONObject("tls").optBoolean("insecure"))
        assertEquals("example.org", outs.getJSONObject(2).getJSONObject("tls").getString("server_name"))
    }

    @Test fun complexAndUnexpectedConfigurationsAreNeverCombined() {
        val simple = config("socks5://127.0.0.1:31001#A")
        val modified = JSONObject(simple)
        modified.getJSONArray("outbounds").getJSONObject(0).put("detour", "other")
        assertFalse(VentoMethodBatchConfig.eligible(modified.toString()))
        val withEndpoint = JSONObject(simple).put("endpoints", JSONArray().put(JSONObject()))
        assertFalse(VentoMethodBatchConfig.eligible(withEndpoint.toString()))
        val withRuleSet = JSONObject(simple)
        withRuleSet.getJSONObject("route").put("rule_set", JSONArray())
        assertFalse(VentoMethodBatchConfig.eligible(withRuleSet.toString()))
        val multiplexed = config("vless://123e4567-e89b-12d3-a456-426614174000@example.org:443?security=tls&sni=example.org",
            TunnelOptions(multiplex = true))
        assertFalse(VentoMethodBatchConfig.eligible(multiplexed))
        val withDnsRule = JSONObject(simple)
        withDnsRule.getJSONObject("dns").put("rules", JSONArray())
        assertFalse(VentoMethodBatchConfig.eligible(withDnsRule.toString()))
        assertFails { VentoMethodBatchConfig.create(listOf(simple, simple), listOf(inlet(0), inlet(1, 44000))) }
        assertFails { VentoMethodBatchConfig.create(listOf(simple, simple), listOf(inlet(0), inlet(0, 44001))) }
    }

    private fun assertFails(action: () -> Unit) {
        try {
            action()
            fail("Expected an unsafe merge to be refused")
        } catch (_: IllegalArgumentException) { }
    }
}
