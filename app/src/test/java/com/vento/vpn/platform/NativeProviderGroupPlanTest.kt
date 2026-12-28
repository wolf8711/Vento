package com.vento.vpn.platform

import com.vento.vpn.core.profile.SimpleProxyProfile
import com.vento.vpn.core.protocol.SingBoxConfigValidator
import com.vento.vpn.core.protocol.TunnelOptions
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NativeProviderGroupPlanTest {
    private val a = SimpleProxyProfile("socks", "192.0.2.1", 1080, "Primary")
    private val b = SimpleProxyProfile("socks", "192.0.2.2", 1080, "Reserve")
    private fun members() = listOf(NativeProviderGroupPlan.Member(a, "source", null),
        NativeProviderGroupPlan.Member(b, "source", null))

    @Test fun allModesKeepExactMemberOrderAndDnsThroughGroup() {
        for (mode in NativeProviderGroupPlan.Mode.entries) {
            val plan = NativeProviderGroupPlan.create("source", "AUTO", mode, members().reversed())
            val cfg = JSONObject(plan.config)
            val out = cfg.getJSONArray("outbounds")
            val group = out.getJSONObject(0)
            assertEquals(mode.nativeMode, group.getString("mode"))
            assertEquals("proxy", group.getString("tag"))
            assertEquals(listOf(b.identity, a.identity), plan.membersByTag.values.toList())
            assertEquals("vento-member-0", group.getJSONArray("outbounds").getString(0))
            assertEquals("192.0.2.2", out.getJSONObject(1).getString("server"))
            assertEquals("192.0.2.1", out.getJSONObject(2).getString("server"))
            assertEquals("direct", out.getJSONObject(3).getString("tag"))
            assertEquals("proxy", cfg.getJSONObject("route").getString("final"))
            assertEquals("proxy", cfg.getJSONObject("dns").getJSONArray("servers")
                .getJSONObject(1).getString("detour"))
            assertTrue(SingBoxConfigValidator.validate(plan.config).ok)
            assertNull(vpnProxyProofPolicy(plan.config))
            if (mode == NativeProviderGroupPlan.Mode.BALANCER) {
                assertEquals(2, group.getJSONObject("balancer").getInt("pool"))
            } else assertFalse(group.has("balancer"))
        }
    }

    @Test fun rejectSourceMismatchDuplicateAndMixedPolicies() {
        val mode = NativeProviderGroupPlan.Mode.FAILOVER
        fun rejected(input: List<NativeProviderGroupPlan.Member>) =
            assertTrue(runCatching { NativeProviderGroupPlan.create("source", "AUTO", mode, input) }.isFailure)
        rejected(listOf(members()[0], members()[1].copy(source = "another")))
        rejected(listOf(members()[0], members()[0]))
        rejected(listOf(members()[0], members()[1].copy(runtimePolicy = "{}")))
        rejected(listOf(members()[0]))
    }

    @Test fun rejectUnverifiedMultiplexAndInvalidPool() {
        assertTrue(runCatching {
            NativeProviderGroupPlan.create("source", "AUTO", NativeProviderGroupPlan.Mode.FASTEST,
                members(), options = TunnelOptions(multiplex = true))
        }.isFailure)
        assertTrue(runCatching {
            NativeProviderGroupPlan.create("source", "AUTO", NativeProviderGroupPlan.Mode.BALANCER,
                members(), pool = 3)
        }.isFailure)
    }
}
