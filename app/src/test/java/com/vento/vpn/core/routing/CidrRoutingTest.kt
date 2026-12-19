package com.vento.vpn.core.routing

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class CidrRoutingTest {
    @Test fun validatesIpv4AndIpv6Networks() {
        assertTrue(CidrRouting.isValidCidr("10.20.0.0/16"))
        assertTrue(CidrRouting.isValidCidr("192.168.1.10/32"))
        assertTrue(CidrRouting.isValidCidr("2001:db8::/32"))
        assertTrue(CidrRouting.isValidCidr("fd00::1/128"))
        assertTrue(CidrRouting.isValidCidr("0.0.0.0/0"))
        assertTrue(CidrRouting.isValidCidr("::/0"))
    }

    @Test fun rejectsMalformedNetworksAndPrefixes() {
        assertFalse(CidrRouting.isValidCidr("10.300.0.0/16"))
        assertFalse(CidrRouting.isValidCidr("10.0.0/16"))
        assertFalse(CidrRouting.isValidCidr("10.0.0.0/33"))
        assertFalse(CidrRouting.isValidCidr("2001:db8::/129"))
        assertFalse(CidrRouting.isValidCidr("example.com/24"))
        assertFalse(CidrRouting.isValidCidr("10.0.0.1/abc"))
    }

    @Test fun emitsDirectBeforeProxyCidrRules() {
        val route = JSONObject().put("final", "proxy")
        CidrRouting.appendRules(
            route,
            AppRoutingSettings(
                directCidrs = listOf("192.168.0.0/16"),
                proxyCidrs = listOf("10.0.0.0/8", "2001:db8::/32")
            )
        )
        val rules = route.getJSONArray("rules")
        assertEquals(2, rules.length())
        assertEquals("direct", rules.getJSONObject(0).getString("outbound"))
        assertEquals("192.168.0.0/16", rules.getJSONObject(0).getJSONArray("ip_cidr").getString(0))
        assertEquals("proxy", rules.getJSONObject(1).getString("outbound"))
        assertEquals(2, rules.getJSONObject(1).getJSONArray("ip_cidr").length())
    }

    @Test fun emptyCidrListsDoNotChangeRouteConfig() {
        val route = JSONObject().put("final", "proxy")
        CidrRouting.appendRules(route, AppRoutingSettings())
        assertFalse(route.has("rules"))
    }
}
