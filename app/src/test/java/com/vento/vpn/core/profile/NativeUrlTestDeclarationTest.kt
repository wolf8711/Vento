package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NativeUrlTestDeclarationTest {
    private fun config(options: String = "", members: String = "\"a\",\"b\"", extra: String = "") = """
        {"outbounds":[
          {"type":"urltest","tag":"auto","outbounds":[$members]$options},
          {"type":"socks","tag":"a","server":"one.example","server_port":1080},
          {"type":"socks","tag":"b","server":"two.example","server_port":1080}
          $extra
        ]}
    """.trimIndent()

    private fun group(options: String = "", members: String = "\"a\",\"b\"", extra: String = "") =
        SingBoxConfigImporter.parse(config(options, members, extra)).groups.first { it.tag == "auto" }

    private fun encoded(group: SingBoxConfigImporter.Group): JSONObject =
        JSONArray(SingBoxConfigImporter.encodeGroups(listOf(group))).getJSONObject(0)

    @Test fun preservesExplicitPolicyAndSequenceAcrossStoreRoundTrip() {
        val group = group(""","mode":"failover","url":"https://health.example/probe","interval":"15s","idle_timeout":"2m30s","tolerance":false,"interrupt_exist_connections":false""", "\"b\",\"a\"")
        val policy = encoded(group).getJSONObject("native_urltest")
        val options = policy.getJSONObject("options")
        assertEquals("failover", options.getString("mode"))
        assertEquals("https://health.example/probe", options.getString("url"))
        assertEquals("15s", options.getString("interval"))
        assertEquals("2m30s", options.getString("idle_timeout"))
        assertEquals(false, options.get("tolerance"))
        assertEquals(false, options.get("interrupt_exist_connections"))
        assertEquals(group.memberTags, (0 until policy.getJSONArray("members").length()).map {
            policy.getJSONArray("members").getString(it)
        })
        assertEquals(group, SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(listOf(group))).single())
    }

    @Test fun keepsAbsentDefaultsDifferentFromExplicitValues() {
        val absent = encoded(group()).getJSONObject("native_urltest").getJSONObject("options")
        assertEquals(0, absent.length())
        val explicit = encoded(group(""","mode":"fastest","tolerance":0,"interrupt_exist_connections":true"""))
            .getJSONObject("native_urltest").getJSONObject("options")
        assertEquals(0, explicit.getInt("tolerance"))
        assertTrue(explicit.getBoolean("interrupt_exist_connections"))
        assertFalse(explicit.has("interval"))
    }

    @Test fun balancerFieldsRoundTripWithoutInventingDefaults() {
        val group = group(""","mode":"balancer","balancer":{"pool":2,"pool_tolerance":0,"sticky_hash":["none"]}""")
        val options = encoded(group).getJSONObject("native_urltest").getJSONObject("options")
        val balancer = options.getJSONObject("balancer")
        assertEquals(2, balancer.getInt("pool"))
        assertEquals(0, balancer.getInt("pool_tolerance"))
        assertEquals("none", balancer.getJSONArray("sticky_hash").getString(0))
        assertEquals(group, SingBoxConfigImporter.decodeGroups(SingBoxConfigImporter.encodeGroups(listOf(group))).single())
    }

    @Test fun unfamiliarOrInvalidPolicyDoesNotChangePresentationOrBecomeCandidate() {
        val base = group()
        listOf(
            ""","mode":"unknown"""",
            ""","tolerance":true""",
            ""","tolerance":"0"""",
            ""","tolerance":65536""",
            ""","interval":"tomorrow"""",
            ""","interrupt_exist_connections":"false"""",
            ""","unknown":true""",
            ""","url":"https://user:pass@health.example/"""",
            ""","url":"https://health.example/probe?secret=1"""",
            ""","url":"file:///tmp/x"""",
            ""","mode":"failover","balancer":{"pool":2}""",
            ""","mode":"balancer","balancer":{"sticky_hash":[]}""",
            ""","mode":"balancer","balancer":{"pool":0}"""
        ).forEach { options ->
            val imported = group(options)
            assertNull(options, imported.nativeUrlTest)
            assertEquals(base.tag, imported.tag)
            assertEquals(base.name, imported.name)
            assertEquals(base.memberTags, imported.memberTags)
            assertEquals(base.type, imported.type)
            assertTrue(options, imported.isUnavailable())
            assertFalse(options, imported.isAutomatic())
            assertNull(options, imported.defaultTag)
        }
    }

    @Test fun exactNativeModesStayVisibleButCannotBecomeSingleWinnerTargets() {
        val modes = listOf(
            ""","mode":"failover"""",
            ""","mode":"balancer","balancer":{"pool":2}""",
            ""","mode":"round_robin"""",
            ""","mode":"least_test"""",
            ""","interrupt_exist_connections":true"""
        )
        modes.forEach { options ->
            val result = SingBoxConfigImporter.parse(config(options, extra =
                """,{"type":"selector","tag":"parent","outbounds":["auto"]}"""))
            val group = result.groups.first { it.tag == "auto" }
            val parent = result.groups.first { it.tag == "parent" }
            assertNotNull(options, group.nativeUrlTest)
            assertTrue(options, group.isUnavailable())
            assertFalse(options, group.isAutomatic())
            assertNull(group.defaultTag)
            assertEquals(2, group.memberTags.size)
            assertTrue(parent.isUnavailable())
            assertNull(parent.defaultTag)
            val ids = result.entries.map { it.second.identity }.toSet()
            val encoded = SingBoxConfigImporter.encodeGroups(result.groups)
            assertFalse(ProviderAutoGroupTarget.from(group).matches(encoded, ids))
            val old = group.copy(unavailableReason = null)
            assertTrue("Legacy exact metadata must not become product AUTO", old.isUnavailable())
            val oldEncoded = SingBoxConfigImporter.encodeGroups(listOf(old))
            assertFalse(ProviderAutoGroupTarget.from(old).matches(oldEncoded, ids))
            val restored = SingBoxConfigImporter.decodeGroups(encoded)
            assertEquals(result.groups, restored)
            val presentation = subscriptionListPresentation(result.entries.map { it.second }, restored, true)
            assertEquals(2, presentation.groups.size)
            assertTrue(presentation.groups.all { it.primaryMember() == null })
            assertTrue(selectableSubscriptionProfiles(presentation).isEmpty())
        }
        listOf("", ""","mode":"fastest","interrupt_exist_connections":false""").forEach { options ->
            val row = group(options)
            assertFalse(row.isUnavailable())
            assertTrue(row.isAutomatic())
        }
    }

    @Test fun rejectsFlattenedDuplicateMissingAndServiceMembersButKeepsRows() {
        val inputs = listOf(
            Pair("\"inner\",\"b\"", """,{"type":"selector","tag":"inner","outbounds":["a"]}"""),
            Pair("\"a\",\"a\"", ""),
            Pair("\"a\",\"missing\"", ""),
            Pair("\"a\",\"direct\"", """,{"type":"direct","tag":"direct"}"""),
            Pair("\"a\",\"b\"", """,{"type":"socks","tag":"a","server":"other.example","server_port":1080}"""),
            Pair("\"a\",\"c\"", """,{"type":"socks","tag":"c","server":"one.example","server_port":1080}""")
        )
        inputs.forEach { (members, extra) ->
            val row = group(members = members, extra = extra)
            assertNull(members, row.nativeUrlTest)
            assertTrue(row.memberTags.isNotEmpty())
        }
    }

    @Test fun legacyAndTamperedPersistenceCannotBecomeEligible() {
        val row = group()
        val legacy = encoded(row).apply { remove("native_urltest") }
        val restored = SingBoxConfigImporter.decodeGroups(JSONArray().put(legacy).toString()).single()
        assertNull(restored.nativeUrlTest)
        assertEquals(row.memberTags, restored.memberTags)
        val changedOrder = encoded(row).apply { put("members", JSONArray(row.memberTags.reversed())) }
        val changed = SingBoxConfigImporter.decodeGroups(JSONArray().put(changedOrder).toString()).single()
        assertNull(changed.nativeUrlTest)
        val badVersion = encoded(row).apply { getJSONObject("native_urltest").put("version", 2) }
        assertNull(SingBoxConfigImporter.decodeGroups(JSONArray().put(badVersion).toString()).single().nativeUrlTest)
        val changedCopy = row.copy(memberTags = row.memberTags.reversed())
        assertFalse(encoded(changedCopy).has("native_urltest"))
    }

    @Test fun subscriptionImportRetainsNativeMetadataWithOriginalMemberIdentity() {
        val result = VpnSubscriptionParser.parseDetailed(config(""","mode":"failover","interval":"20s""""))
        val row = result.groups.first { it.tag == "auto" }
        assertNotNull(row.nativeUrlTest)
        assertEquals(2, row.memberTags.size)
        assertTrue(result.entries.map { it.second.identity }.containsAll(row.memberTags))
    }
}
