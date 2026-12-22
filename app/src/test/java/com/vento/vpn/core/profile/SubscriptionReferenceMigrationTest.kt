package com.vento.vpn.core.profile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionReferenceMigrationTest {
    private val uuid = "123e4567-e89b-12d3-a456-426614174000"
    private val url = "https://first.example/sub"
    private val otherUrl = "https://second.example/sub"
    private val a = VpnShareLinkParser.parse("vless://$uuid@one.example:443?type=ws&security=tls&path=%2Fa#Full%20Name%20A")
    private val b = VpnShareLinkParser.parse("vless://$uuid@two.example:443?type=tcp&security=tls#Full%20Name%20B")
    private val standalone = VpnShareLinkParser.parse("vless://$uuid@standalone.example:443#Standalone")
    private val oldA = "vless:$uuid@one.example:443|ws|tls|path=/a"
    private val oldB = "vless:$uuid@two.example:443|tcp|tls"

    @Test fun previousReleaseIdentitiesMatchExactly() {
        assertEquals(oldA, a.legacyIdentity)
        assertEquals(oldB, b.legacyIdentity)
        assertNotEquals(oldA, a.identity)
        val vmess = VmessProfile(uuid, "v.example", 443, "name", 4, "auto", "ws", true,
            "sni.example", "chrome", "/ws", "host.example", null, listOf("h2"))
        assertEquals("vmess:$uuid@v.example:443|ws|tls|path=/ws|host=host.example|sni=sni.example|fp=chrome|alpn=h2", vmess.legacyIdentity)
        val trojan = TrojanProfile("password", "t.example", 443, "name", null, null,
            "tcp", null, null, null, listOf("h2"), false)
        val hash = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
        assertEquals("trojan:t.example:443:$hash|tcp|tls", trojan.legacyIdentity)
        val hysteria = HysteriaProfile("password", "h.example", 443, "name", null, null,
            null, null, null, null, false, emptyList())
        val hysteria2 = Hysteria2Profile("password", "h2.example", 443, "name", null, null,
            null, null, false, emptyList())
        val tuic = TuicProfile(uuid, "password", "tuic.example", 443, "name",
            "bbr", "native", null, null, false, emptyList())
        assertEquals("hysteria:h.example:443:$hash", hysteria.legacyIdentity)
        assertEquals("hysteria2:h2.example:443:$hash", hysteria2.legacyIdentity)
        assertEquals("tuic:tuic.example:443:$uuid:$hash", tuic.legacyIdentity)
    }

    @Test fun restoresMembershipAutoDefaultsAndSelectionWithoutMixingSubscriptions() {
        val key = url.hashCode()
        val key2 = otherUrl.hashCode()
        val group = SingBoxConfigImporter.Group("AUTO", "AUTO", "urltest", listOf(oldB, oldA), oldA)
        val before = mapOf(
            "urls" to setOf(url, otherUrl),
            "profiles_$key" to setOf(oldA, oldB),
            "groups_$key" to SingBoxConfigImporter.encodeGroups(listOf(group)),
            "selected_profile_$key" to oldA,
            "profiles_$key2" to setOf(oldB),
            "runtime_policy_$key" to "unchanged"
        )
        val profiles = listOf(a, b, standalone)
        val changes = migrateSubscriptionReferences(before, profiles)
        assertEquals(setOf(a.identity, b.identity), changes["profiles_$key"])
        assertEquals(setOf(b.identity), changes["profiles_$key2"])
        assertEquals(a.identity, changes["selected_profile_$key"])
        val groups = SingBoxConfigImporter.decodeGroups(changes["groups_$key"] as String)
        assertEquals(listOf(group.copy(memberTags = listOf(b.identity, a.identity), defaultTag = a.identity)), groups)
        val restored = profiles.filter { it.identity in (changes["profiles_$key"] as Set<*>) }
        assertEquals(listOf("Full Name A", "Full Name B"), restored.map { it.name })
        assertTrue(restored.none { it.identity !in groups.flatMap { group -> group.memberTags } })
        assertFalse(changes.containsKey("runtime_policy_$key"))
        assertTrue(migrateSubscriptionReferences(before + changes, profiles).isEmpty())
    }

    @Test fun ambiguousOldReferencesAreNotAssignedToUnrelatedServers() {
        val variant = VpnShareLinkParser.parse("vless://$uuid@one.example:443?type=ws&security=tls&path=%2Fa&alpn=h2#Another")
        assertEquals(oldA, variant.legacyIdentity)
        assertNotEquals(a.identity, variant.identity)
        val key = url.hashCode()
        val before = mapOf(
            "urls" to setOf(url),
            "profiles_$key" to setOf(oldA, oldB, "unknown"),
            "groups_$key" to "malformed",
            "selected_profile_$key" to oldA
        )
        val changes = migrateSubscriptionReferences(before, listOf(a, variant, b))
        assertEquals(setOf(oldA, b.identity, "unknown"), changes["profiles_$key"])
        assertFalse(changes.containsKey("selected_profile_$key"))
        assertFalse(changes.containsKey("groups_$key"))
    }
}
