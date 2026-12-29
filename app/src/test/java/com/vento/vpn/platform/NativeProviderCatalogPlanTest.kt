package com.vento.vpn.platform

import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.VpnSubscriptionParser
import com.vento.vpn.core.protocol.SingBoxConfigValidator
import com.vento.vpn.core.protocol.TunnelOptions
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NativeProviderCatalogPlanTest {
    private val source = "0123456789abcdef0123456789abcdef"
    private val other = "fedcba9876543210fedcba9876543210"
    private fun feed(options: String = "", extraLeaf: String = "", extraRoot: String = "") = """
        {"outbounds":[
          {"type":"urltest","tag":"auto","outbounds":["b","a"]$options},
          {"type":"socks","tag":"a","server":"192.0.2.1","server_port":1080$extraLeaf},
          {"type":"socks","tag":"b","server":"192.0.2.2","server_port":1080}
        ]$extraRoot}
    """.trimIndent()
    private fun catalog(json: String = feed()) = VpnSubscriptionParser.parseDetailed(json)
    private fun members(result: VpnSubscriptionParser.ParsedSubscription) =
        result.entries.map { NativeProviderCatalogPlan.Member(it.second, source, null) }

    @Test fun exactProviderDeclarationSurvivesPersistenceAndUsesOriginalOrder() {
        val result = catalog(feed(""","mode":"failover","url":"https://health.example/probe","interval":"15s","tolerance":false,"interrupt_exist_connections":false"""))
        val row = SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(result.groups)).single()
        val plan = NativeProviderCatalogPlan.create(source,row,members(result))!!
        assertEquals(row.memberTags,plan.membersByTag.values.toList())
        val cfg = JSONObject(plan.config)
        val out = cfg.getJSONArray("outbounds")
        val group = out.getJSONObject(0)
        assertEquals("192.0.2.2",out.getJSONObject(1).getString("server"))
        assertEquals("192.0.2.1",out.getJSONObject(2).getString("server"))
        assertEquals("failover",group.getString("mode"))
        assertEquals("https://health.example/probe",group.getString("url"))
        assertEquals("15s",group.getString("interval"))
        assertEquals(false,group.get("tolerance"))
        assertEquals(false,group.get("interrupt_exist_connections"))
        assertFalse(group.has("idle_timeout"))
        assertEquals("proxy",cfg.getJSONObject("route").getString("final"))
        assertEquals("direct",out.getJSONObject(3).getString("tag"))
        assertTrue(SingBoxConfigValidator.validate(plan.config).ok)
        assertNull(vpnProxyProofPolicy(plan.config))
        assertFalse(plan.toString().contains("192.0.2"))
    }

    @Test fun noProviderDefaultsInventedAndBalancerExact() {
        val a = catalog()
        val group = JSONObject(NativeProviderCatalogPlan.create(source,a.groups.single(),members(a))!!.config)
            .getJSONArray("outbounds").getJSONObject(0)
        listOf("mode","url","interval","tolerance","idle_timeout","balancer","interrupt_exist_connections")
            .forEach { assertFalse(it,group.has(it)) }
        val b = catalog(feed(""","mode":"balancer","balancer":{"pool":2,"pool_tolerance":0,"sticky_hash":["none"]}"""))
        val exact = JSONObject(NativeProviderCatalogPlan.create(source,b.groups.single(),members(b))!!.config)
            .getJSONArray("outbounds").getJSONObject(0)
        assertEquals("balancer",exact.getString("mode"))
        assertEquals(2,exact.getJSONObject("balancer").getInt("pool"))
        assertEquals("none",exact.getJSONObject("balancer").getJSONArray("sticky_hash").getString(0))
    }

    @Test fun rejectsSourceMembershipPolicyAndUnverifiedOverrides() {
        val a = catalog()
        val row = a.groups.single();val m=members(a)
        assertNull(NativeProviderCatalogPlan.create(source,row,m.map { it.copy(sourceKey=other) }))
        assertNull(NativeProviderCatalogPlan.create(source,row,m.drop(1)))
        assertNull(NativeProviderCatalogPlan.create(source,row,listOf(m.first(),m.first())))
        assertNull(NativeProviderCatalogPlan.create(source,row,m.map { it.copy(runtimePolicy="{}") }))
        assertNull(NativeProviderCatalogPlan.create(source,row,m,options=TunnelOptions(multiplex=true)))
        assertNull(NativeProviderCatalogPlan.create(source,row,m,options=TunnelOptions(fragmentTls=true)))
    }

    @Test fun unknownLeafFieldsAndRootPoliciesRetainRowsButCannotBePlanned() {
        listOf(
            feed(extraLeaf=""","version":"4""""),
            feed(extraLeaf=""","connect_timeout":"1s""""),
            feed(extraRoot=""","dns":{"servers":[]}"""),
            feed(extraRoot=""","route":{"final":"direct"}"""),
            feed(extraRoot=""","unknown_policy":true""")
        ).forEach { json ->
            val a = catalog(json)
            val row=a.groups.single()
            assertNotNull(row.nativeUrlTest)
            assertEquals(2,row.memberTags.size)
            assertNull(NativeProviderCatalogPlan.create(source,row,members(a)))
        }
    }

    @Test fun exactVlessTlsLiteralLeavesAndUnknownTransportFields() {
        val raw = """
            {"outbounds":[
              {"type":"urltest","tag":"auto","outbounds":["a","b"],"mode":"fastest"},
              {"type":"vless","tag":"a","server":"192.0.2.1","server_port":443,
               "uuid":"123e4567-e89b-12d3-a456-426614174000","tls":{"enabled":true,"server_name":"one.example"}},
              {"type":"vless","tag":"b","server":"192.0.2.2","server_port":443,
               "uuid":"123e4567-e89b-12d3-a456-426614174001","tls":{"enabled":true,"server_name":"two.example"}}
            ]}
        """.trimIndent()
        val accepted = catalog(raw)
        assertNotNull(NativeProviderCatalogPlan.create(source,accepted.groups.single(),members(accepted)))
        val unknown = catalog(raw.replace(""" "server_port":443 """.trim(), """ "server_port":443,"packet_encoding":"xudp" """.trim()))
        assertNull(NativeProviderCatalogPlan.create(source,unknown.groups.single(),members(unknown)))
        val hostname = catalog(raw.replace("192.0.2.1","node.example"))
        assertNull(NativeProviderCatalogPlan.create(source,hostname.groups.single(),members(hostname)))
        assertEquals(2,hostname.groups.single().memberTags.size)
    }

    @Test fun absentOrTamperedProofCannotCreateGroup() {
        val a=catalog();val row=a.groups.single()
        val encoded=JSONArray(SingBoxConfigImporter.encodeGroups(listOf(row))).getJSONObject(0)
        val native=encoded.getJSONObject("native_urltest")
        native.remove("leaf_proofs")
        val missing=SingBoxConfigImporter.decodeGroups(JSONArray().put(encoded).toString()).single()
        assertNotNull(missing.nativeUrlTest)
        assertNull(NativeProviderCatalogPlan.create(source,missing,members(a)))
        native.put("leaf_proofs",JSONArray(listOf("0".repeat(64),"1".repeat(64))))
        val tampered=SingBoxConfigImporter.decodeGroups(JSONArray().put(encoded).toString()).single()
        assertNotNull(tampered.nativeUrlTest)
        assertNull(NativeProviderCatalogPlan.create(source,tampered,members(a)))
    }
}
