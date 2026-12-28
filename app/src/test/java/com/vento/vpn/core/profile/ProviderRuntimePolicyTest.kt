package com.vento.vpn.core.profile

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ProviderRuntimePolicyTest {
    private val a = """{"dns":{"strategy":"ipv4_only"}}"""
    private val b = """{"dns":{"strategy":"ipv6_only"}}"""

    @Test fun exactSourceWinsEvenWhenItHasNoPolicy() {
        val sources = linkedMapOf("A" to a, "B" to b, "C" to null)
        assertEquals(a, ProviderRuntimePolicy.resolve("A", sources))
        assertEquals(b, ProviderRuntimePolicy.resolve("B", sources))
        assertNull(ProviderRuntimePolicy.resolve("C", sources))
        assertThrows(IllegalStateException::class.java) { ProviderRuntimePolicy.resolve(null, sources) }
        assertThrows(IllegalStateException::class.java) { ProviderRuntimePolicy.resolve("missing", sources) }
        assertNull(ProviderRuntimePolicy.resolve(null, emptyMap()))
        assertEquals(a, ProviderRuntimePolicy.resolve(null, mapOf("A" to a, "B" to a)))
    }

    @Test fun documentLocalRulesNeverMergedAtRuntime() {
        val encoded = ProviderRuntimePolicy.attach("""{"dns":{"strategy":"prefer_ipv4"}}""",
            mapOf("one" to setOf(a), "two" to setOf(b), "plain" to setOf(null),
                "again" to setOf(a), "conflict" to setOf(a, b), "noPolicyConflict" to setOf(a, null)))!!
        assertEquals(a, ProviderRuntimePolicy.forIdentity(encoded, "one", null))
        assertEquals(b, ProviderRuntimePolicy.forIdentity(encoded, "two", null))
        assertNull(ProviderRuntimePolicy.forIdentity(encoded, "plain", null))
        assertEquals(a, ProviderRuntimePolicy.forIdentity(encoded, "new", "again"))
        assertEquals(2, JSONObject(encoded).getJSONArray("profile_policy_documents").length())
        listOf("conflict", "noPolicyConflict", "missing").forEach {
            assertThrows(IllegalStateException::class.java) { ProviderRuntimePolicy.forIdentity(encoded, it, null) }
        }
        assertEquals(a, ProviderRuntimePolicy.forIdentity(a, "old", null))
    }

    @Test fun actualJsonCollectionBindsEachDocumentToItsEndpoint() {
        fun doc(host: String, id: String, domain: String) = """{
          "dns":{"servers":[{"address":"8.8.8.8","domains":["domain:$domain"]}]},
          "outbounds":[
            {"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"$host","port":443,"users":[{"id":"$id","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"$host"}}},
            {"protocol":"freedom","tag":"direct"}
          ],
          "routing":{"rules":[{"type":"field","domain":["domain:$domain"],"outboundTag":"direct"}]}
        }"""
        val parsed = VpnSubscriptionParser.parseDetailed("[${doc("a.example","123e4567-e89b-12d3-a456-426614174000","first.example")},${doc("b.example","123e4567-e89b-12d3-a456-426614174001","second.example")}]")
        assertEquals(2, parsed.entries.size)
        val one = parsed.entries.first { it.second.server == "a.example" }.second
        val two = parsed.entries.first { it.second.server == "b.example" }.second
        val first = ProviderRuntimePolicy.forIdentity(parsed.runtimePolicy, one.identity, null)!!
        val second = ProviderRuntimePolicy.forIdentity(parsed.runtimePolicy, two.identity, null)!!
        assertTrue(first.contains("first.example"))
        assertFalse(first.contains("second.example"))
        assertTrue(second.contains("second.example"))
        assertFalse(second.contains("first.example"))
    }
}
