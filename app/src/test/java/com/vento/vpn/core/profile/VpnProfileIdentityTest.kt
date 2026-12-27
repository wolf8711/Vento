package com.vento.vpn.core.profile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnProfileIdentityTest {
    private val uuid = "123e4567-e89b-12d3-a456-426614174000"

    @Test
    fun vlessSameHostUuidDifferentPathStayDistinct() {
        val a = VpnShareLinkParser.parse("vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fa&host=a.example&sni=a.example#NodeA")
        val b = VpnShareLinkParser.parse("vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fb&host=b.example&sni=b.example#NodeB")
        assertNotEquals(a.identity, b.identity)
        assertTrue(a.identity.contains("path#2:/a"))
        assertTrue(b.identity.contains("path#2:/b"))
    }

    @Test
    fun vlessSameEndpointDifferentTransportStayDistinct() {
        val tcp = VpnShareLinkParser.parse("vless://$uuid@edge.example:443?type=tcp&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd1234&sni=www.cloudflare.com&fp=chrome#TCP")
        val grpc = VpnShareLinkParser.parse("vless://$uuid@edge.example:443?type=grpc&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd1234&sni=www.cloudflare.com&fp=chrome&serviceName=tunnel#gRPC")
        assertNotEquals(tcp.identity, grpc.identity)
        assertTrue(tcp.identity.contains("|tcp|"))
        assertTrue(grpc.identity.contains("|grpc|"))
    }

    @Test
    fun vlessDifferentRealityKeysRemainDistinct() {
        val first = VpnShareLinkParser.parse("vless://$uuid@edge.example:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sni=front.example#A")
        val second = VpnShareLinkParser.parse("vless://$uuid@edge.example:443?security=reality&pbk=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB&sni=front.example#B")
        assertNotEquals(first.identity, second.identity)
    }

    @Test
    fun vmessSameUuidDifferentPathStayDistinct() {
        fun vmess(path: String, host: String) = "vmess://" + java.util.Base64.getEncoder().withoutPadding().encodeToString(
            """{"v":"2","ps":"$host","add":"vmess.example.org","port":"443","id":"$uuid","aid":"0","scy":"auto","net":"ws","type":"none","host":"$host","path":"$path","tls":"tls","sni":"$host"}""".toByteArray(Charsets.UTF_8)
        )
        val a = VpnShareLinkParser.parse(vmess("/one", "one.example"))
        val b = VpnShareLinkParser.parse(vmess("/two", "two.example"))
        assertNotEquals(a.identity, b.identity)
    }

    @Test
    fun trojanSamePasswordDifferentPathStayDistinct() {
        val a = VpnShareLinkParser.parse("trojan://secret@trojan.example:443?type=ws&path=%2Fedge-a&host=cdn.example#A")
        val b = VpnShareLinkParser.parse("trojan://secret@trojan.example:443?type=ws&path=%2Fedge-b&host=cdn.example#B")
        assertNotEquals(a.identity, b.identity)
        assertFalse(a.identity.contains("secret"))
        assertFalse(b.identity.contains("secret"))
    }

    @Test
    fun keepsAmpersandsAndQuestionMarksInServerLabelsWithoutMetadata() {
        val ampersand = VpnShareLinkParser.parse("vless://$uuid@one.example:443?security=tls#US&LTE")
        val question = VpnShareLinkParser.parse("trojan://secret@two.example:443#US?LTE")
        assertEquals("US&LTE", ampersand.name)
        assertEquals("US?LTE", question.name)
    }

    @Test
    fun legacyIdentityExactlyPreservesPreviousVlessFieldsForMigration() {
        val vless = VpnShareLinkParser.parse(
            "vless://$uuid@legacy.example:443?type=ws&security=tls&pbk=old-public-key&sid=abcd&spx=%2Fedge&alpn=h2%2Chttp%2F1.1&allowInsecure=1#Legacy"
        ) as VlessVpnProfile
        assertEquals(
            "vless:$uuid@legacy.example:443|ws|tls|sid=abcd",
            vless.legacyIdentity
        )
        assertNotEquals(vless.legacyIdentity, vless.identity)
    }

    @Test
    fun legacyIdentityPreservesPreviousVmessAndTrojanAlpnAndInsecureFields() {
        val vmess = VmessProfile(
            uuid = uuid,
            server = "legacy.example",
            port = 443,
            name = "Legacy",
            alterId = 0,
            cipher = "auto",
            network = "ws",
            tls = true,
            serverName = null,
            fingerprint = null,
            path = "/edge",
            host = "cdn.example",
            serviceName = null,
            alpn = listOf("h2", "http/1.1")
        )
        assertEquals(
            "vmess:$uuid@legacy.example:443|ws|tls|path=/edge|host=cdn.example|alpn=h2,http/1.1",
            vmess.legacyIdentity
        )

        val trojan = TrojanProfile(
            password = "legacy-secret",
            server = "legacy.example",
            port = 443,
            name = "Legacy",
            serverName = null,
            fingerprint = null,
            network = "ws",
            path = "/edge",
            host = "cdn.example",
            serviceName = null,
            alpn = listOf("h2", "http/1.1"),
            allowInsecure = true
        )
        val trojanPasswordDigest = previousDigest("legacy-secret")
        assertEquals(
            "trojan:legacy.example:443:$trojanPasswordDigest|ws|tls|path=/edge|host=cdn.example",
            trojan.legacyIdentity
        )
        assertFalse(trojan.legacyIdentity.orEmpty().contains("legacy-secret"))
    }

    private fun previousDigest(value: String): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
            .joinToString("") { "%02x".format(it) }

    @Test
    fun extendedProtocolLegacyIdentitiesMatchPreviousDigestInputs() {
        val wireGuard = WireGuardProfile(
            privateKey = "private-key",
            addresses = listOf("10.0.0.2/32"),
            dns = listOf("1.1.1.1"),
            mtu = 1280,
            peerPublicKey = "peer-public-key",
            presharedKey = null,
            server = "legacy.example",
            port = 51820,
            name = "WG",
            allowedIps = listOf("0.0.0.0/0"),
            persistentKeepalive = "25"
        )
        val wireGuardInput = listOf(
            "private-key", "peer-public-key", "", "10.0.0.2/32", "0.0.0.0/0",
            "1.1.1.1", "1280", "25", "{}"
        ).joinToString("|")
        assertEquals(
            "wireguard:legacy.example:51820:" + previousDigest(wireGuardInput),
            wireGuard.legacyIdentity
        )

        val ss = ShadowsocksProfile(
            method = "aes-128-gcm", password = "ss-secret",
            server = "legacy.example", port = 8388, name = "SS"
        )
        assertEquals(
            "ss:legacy.example:8388:aes-128-gcm:" + previousDigest("ss-secret"),
            ss.legacyIdentity
        )

        val hysteria = HysteriaProfile(
            auth = "hy-auth", server = "legacy.example", port = 443, name = "HY",
            obfs = "salamander", obfsPassword = "obfs-secret", upMbps = 10, downMbps = 50,
            serverName = "front.example", fingerprint = "chrome", insecure = true,
            alpn = listOf("h3")
        )
        val hysteriaInput = listOf(
            "hy-auth", "salamander", "obfs-secret"
        ).joinToString("|")
        assertEquals(
            "hysteria:legacy.example:443:" + previousDigest(hysteriaInput),
            hysteria.legacyIdentity
        )

        val hysteria2 = Hysteria2Profile(
            password = "hy2-secret", server = "legacy.example", port = 443, name = "HY2",
            obfs = "salamander", obfsPassword = "obfs-secret", serverName = "front.example",
            fingerprint = "chrome", insecure = true, alpn = listOf("h3"),
            serverPorts = listOf("2000:3000"), hopInterval = "30s"
        )
        val hysteria2Input = listOf(
            "hy2-secret", "salamander", "obfs-secret", "2000:3000", "30s"
        ).joinToString("|")
        assertEquals(
            "hysteria2:legacy.example:443:" + previousDigest(hysteria2Input),
            hysteria2.legacyIdentity
        )

        val basicHysteria = HysteriaProfile(
            auth = "basic-hy", server = "legacy.example", port = 443, name = "HY",
            obfs = null, obfsPassword = null, upMbps = null, downMbps = null,
            serverName = "ignored.example", fingerprint = "ignored", insecure = true,
            alpn = listOf("h3")
        )
        assertEquals(
            "hysteria:legacy.example:443:" + previousDigest("basic-hy"),
            basicHysteria.legacyIdentity
        )

        val basicHysteria2 = Hysteria2Profile(
            password = "basic-hy2", server = "legacy.example", port = 443, name = "HY2",
            obfs = null, obfsPassword = null, serverName = "ignored.example",
            fingerprint = "ignored", insecure = true, alpn = listOf("h3")
        )
        assertEquals(
            "hysteria2:legacy.example:443:" + previousDigest("basic-hy2"),
            basicHysteria2.legacyIdentity
        )

        val tuic = TuicProfile(
            uuid = uuid, password = "tuic-secret", server = "legacy.example",
            port = 443, name = "TUIC", congestionControl = "bbr", udpRelayMode = "native",
            serverName = "front.example", fingerprint = "chrome", insecure = true,
            alpn = listOf("h3")
        )
        assertEquals(
            "tuic:legacy.example:443:$uuid:" + previousDigest("tuic-secret"),
            tuic.legacyIdentity
        )
    }

    @Test
    fun ambiguousLegacyIdentityDoesNotClaimUnrelatedCurrentProfiles() {
        val legacy = "legacy-shared-id"
        val currentA = "current-profile-a"
        val currentB = "current-profile-b"
        val ambiguous = mapOf(legacy to listOf(currentA, currentB))

        assertEquals(
            listOf(legacy),
            migrateLegacyIdentityReference(legacy, emptySet(), ambiguous)
        )
        assertEquals(
            listOf(currentA),
            migrateLegacyIdentityReference(currentA, setOf(currentA), mapOf(currentA to listOf(currentB)))
        )
        assertEquals(
            listOf(currentA),
            migrateLegacyIdentityReference(legacy, emptySet(), mapOf(legacy to listOf(currentA)))
        )
    }

    @Test
    fun ambiguousLegacyMembershipAcrossSubscriptionsRemainsStableOnRepeatedMigration() {
        val legacy = "legacy-shared-id"
        val currentA = "current-profile-a"
        val currentB = "current-profile-b"
        val current = emptySet<String>()
        val replacements = mapOf(legacy to listOf(currentA, currentB))
        val memberships = linkedMapOf(
            "subscription-a" to setOf(legacy),
            "subscription-b" to setOf(legacy)
        )

        val firstPass = memberships.mapValues { (_, ids) ->
            ids.flatMapTo(linkedSetOf()) { id ->
                migrateLegacyIdentityReference(id, current, replacements)
            }
        }
        val secondPass = firstPass.mapValues { (_, ids) ->
            ids.flatMapTo(linkedSetOf()) { id ->
                migrateLegacyIdentityReference(id, current, replacements)
            }
        }

        // Without subscription-local source evidence, never guess which node
        // belonged to either subscription; retaining the old reference is safe.
        assertEquals(memberships, firstPass)
        assertEquals(firstPass, secondPass)
    }

    @Test
    fun subscriptionParserSplitsConcatenatedUrisWithoutNewlines() {
        val first = "vless://$uuid@one.example:443?type=tcp&security=tls#One"
        val second = "vless://$uuid@two.example:443?type=tcp&security=tls#Two"
        val third = "vless://$uuid@three.example:443?type=tcp&security=tls#Three"
        val entries = VpnSubscriptionParser.parseEntries(first + second + third)
        assertEquals(3, entries.size)
    }

    @Test
    fun subscriptionParserUnwrapsNestedBase64() {
        val body = listOf(
            "vless://$uuid@one.example:443?type=tcp&security=tls#One",
            "vless://$uuid@two.example:443?type=tcp&security=tls#Two"
        ).joinToString("\n")
        val once = java.util.Base64.getEncoder().withoutPadding()
            .encodeToString(body.toByteArray(Charsets.UTF_8))
        val twice = java.util.Base64.getEncoder().withoutPadding()
            .encodeToString(once.toByteArray(Charsets.UTF_8))
        assertEquals(2, VpnSubscriptionParser.parseEntries(twice).size)
    }

    @Test
    fun vlessIdentityCannotCollideWhenPathContainsAnotherFieldSeparator() {
        val embedded = VpnShareLinkParser.parse(
            "vless://$uuid@cdn.example:443?type=ws&security=tls&path=a%7Chost%3Db#Embedded"
        )
        val separate = VpnShareLinkParser.parse(
            "vless://$uuid@cdn.example:443?type=ws&security=tls&path=a&host=b#Separate"
        )
        assertNotEquals(embedded.identity, separate.identity)
        assertEquals(2, VpnSubscriptionParser.parseEntries(
            "vless://$uuid@cdn.example:443?type=ws&security=tls&path=a%7Chost%3Db#Embedded\n" +
            "vless://$uuid@cdn.example:443?type=ws&security=tls&path=a&host=b#Separate"
        ).size)
    }

    @Test
    fun subscriptionParserKeepsDistinctVlessPaths() {
        val payload = """
            vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fa&host=a.example#A
            vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fb&host=b.example#B
            vless://$uuid@cdn.example:443?type=ws&security=tls&path=%2Fc&host=c.example#C
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(3, entries.size)
        assertEquals(3, entries.map { it.second.identity }.toSet().size)
    }

    @Test
    fun subscriptionKeepsSameEndpointAndLabelWhenCredentialsDiffer() {
        val firstUuid = "123e4567-e89b-12d3-a456-426614174000"
        val secondUuid = "123e4567-e89b-12d3-a456-426614174001"
        val first = "vless://$firstUuid@edge.example:443?security=tls#LTE"
        val second = "vless://$secondUuid@edge.example:443?security=tls#LTE"
        val entries = VpnSubscriptionParser.parseEntries("$first\n$second")
        assertEquals(2, entries.size)
        assertEquals(setOf(firstUuid, secondUuid), entries.map { (it.second as VlessVpnProfile).value.id }.toSet())
    }

    @Test
    fun literalAndPercentEncodedPlusRemainPlusInServerLabels() {
        val literal = VpnShareLinkParser.parse("vless://$uuid@one.example:443?security=tls#US+LTE")
        val encoded = VpnShareLinkParser.parse("vless://$uuid@two.example:443?security=tls#US%2BLTE")
        assertEquals("US+LTE", literal.name)
        assertEquals("US+LTE", encoded.name)
    }


    @Test
    fun productionSubscriptionReferenceMigrationUpdatesMembershipGroupsAndSelectionSafely() {
        val uniqueLegacy = "legacy-unique"
        val ambiguousLegacy = "legacy-shared"
        val currentA = "current-a"
        val currentB = "current-b"
        val subscription = "sub-key-a"
        val otherSubscription = "sub-key-b"
        val originalGroups = listOf(
            SingBoxConfigImporter.Group(
                tag = "auto",
                name = "Auto",
                type = "selector",
                memberTags = listOf(uniqueLegacy, ambiguousLegacy, currentA),
                defaultTag = uniqueLegacy
            )
        )
        val values = linkedMapOf<String, Any?>(
            "profiles_$subscription" to setOf(uniqueLegacy, ambiguousLegacy, currentA),
            "groups_$subscription" to SingBoxConfigImporter.encodeGroups(originalGroups),
            "selected_profile_$subscription" to uniqueLegacy,
            "profiles_$otherSubscription" to setOf(uniqueLegacy),
            "profiles_unrelated" to setOf(uniqueLegacy)
        )
        val replacements = mapOf(
            uniqueLegacy to listOf(currentB),
            ambiguousLegacy to listOf(currentA, currentB),
            currentA to listOf(currentB)
        )

        val updates = migrateSubscriptionReferenceValues(
            values = values,
            subscriptionKeys = setOf(subscription),
            currentIdentities = setOf(currentA),
            replacements = replacements
        )

        assertEquals(setOf(currentA, currentB, ambiguousLegacy), updates["profiles_$subscription"])
        assertEquals(currentB, updates["selected_profile_$subscription"])
        val migratedGroups = SingBoxConfigImporter.decodeGroups(
            updates["groups_$subscription"] as String
        )
        assertEquals(
            listOf(currentB, ambiguousLegacy, currentA),
            migratedGroups.single().memberTags
        )
        assertEquals(currentB, migratedGroups.single().defaultTag)
        assertFalse(updates.containsKey("profiles_$otherSubscription"))
        assertFalse(updates.containsKey("profiles_unrelated"))

        val persisted = values + updates
        val secondPass = migrateSubscriptionReferenceValues(
            values = persisted,
            subscriptionKeys = setOf(subscription),
            currentIdentities = setOf(currentA),
            replacements = replacements
        )
        assertTrue(secondPass.isEmpty())
    }


    @Test
    fun sourceLocalNamesPreserveDifferentLabelsForSameConnectionIdentity() {
        val first = VpnShareLinkParser.parse("vless://$uuid@shared.example:443?security=tls#Primary")
        val second = VpnShareLinkParser.parse("vless://$uuid@shared.example:443?security=tls#Backup")
        assertEquals(first.identity, second.identity)

        val primaryNames = decodeSubscriptionProfileNames(
            encodeSubscriptionProfileNames(listOf("primary-link" to first))
        )
        val backupNames = decodeSubscriptionProfileNames(
            encodeSubscriptionProfileNames(listOf("backup-link" to second))
        )

        assertEquals("Primary", primaryNames[first.identity])
        assertEquals("Backup", backupNames[second.identity])
        val renamed = first.withDisplayName(backupNames.getValue(first.identity))
        assertEquals("Backup", renamed.name)
        assertEquals(first.identity, renamed.identity)
    }

    @Test
    fun sourceLocalNamesFollowIdentityMigration() {
        val subscription = "source-names"
        val oldIdentity = "old-identity"
        val currentIdentity = "current-identity"
        val values = mapOf(
            "profile_names_$subscription" to """{"$oldIdentity":"Server EU"}"""
        )
        val updates = migrateSubscriptionReferenceValues(
            values = values,
            subscriptionKeys = setOf(subscription),
            currentIdentities = setOf(currentIdentity),
            replacements = mapOf(oldIdentity to listOf(currentIdentity))
        )
        assertEquals(
            "Server EU",
            decodeSubscriptionProfileNames(updates["profile_names_$subscription"] as String)[currentIdentity]
        )
    }

    @Test
    fun sourceLocalNamesMigrateIndependentlyAndRemainIdempotentAcrossSubscriptions() {
        val subscriptionA = "subscription-a"
        val subscriptionB = "subscription-b"
        val legacyIdentity = "legacy-shared"
        val currentIdentity = "current-shared"
        val values = linkedMapOf<String, Any?>(
            "profiles_$subscriptionA" to setOf(legacyIdentity),
            "profiles_$subscriptionB" to setOf(legacyIdentity),
            "profile_names_$subscriptionA" to """{"$legacyIdentity":"Primary EU"}""",
            "profile_names_$subscriptionB" to """{"$legacyIdentity":"Backup LTE"}"""
        )
        val replacements = mapOf(legacyIdentity to listOf(currentIdentity))
        val keys = setOf(subscriptionA, subscriptionB)

        val updates = migrateSubscriptionReferenceValues(
            values = values,
            subscriptionKeys = keys,
            currentIdentities = setOf(currentIdentity),
            replacements = replacements
        )
        val migrated = values + updates

        assertEquals(setOf(currentIdentity), updates["profiles_$subscriptionA"])
        assertEquals(setOf(currentIdentity), updates["profiles_$subscriptionB"])
        assertEquals(
            "Primary EU",
            decodeSubscriptionProfileNames(updates["profile_names_$subscriptionA"] as String)[currentIdentity]
        )
        assertEquals(
            "Backup LTE",
            decodeSubscriptionProfileNames(updates["profile_names_$subscriptionB"] as String)[currentIdentity]
        )

        val secondPass = migrateSubscriptionReferenceValues(
            values = migrated,
            subscriptionKeys = keys,
            currentIdentities = setOf(currentIdentity),
            replacements = replacements
        )
        assertTrue(secondPass.isEmpty())
    }

    @Test
    fun legacyHashCollisionDoesNotDuplicateSubscriptionOwnership() {
        val first = "https://Aa.example/sub"
        val second = "https://BB.example/sub"
        assertEquals(first.hashCode(), second.hashCode())
        val urls = setOf(first, second)
        assertTrue(com.vento.vpn.platform.SubscriptionKey.hasLegacyKeyCollision(first, urls))
        assertTrue(com.vento.vpn.platform.SubscriptionKey.hasLegacyKeyCollision(second, urls))
        assertFalse(com.vento.vpn.platform.SubscriptionKey.hasLegacyKeyCollision(first, setOf(first)))
    }

    @Test
    fun ambiguousLegacyHashMigrationStaysBlockedAfterCollidingUrlIsRemoved() {
        val first = "https://Aa.example/sub"
        val second = "https://BB.example/sub"
        assertEquals(first.hashCode(), second.hashCode())
        val urlsWithCollision = setOf(first, second)

        assertFalse(com.vento.vpn.platform.SubscriptionKey.shouldMigrateLegacyKey(
            markerSet = false, url = first, urls = urlsWithCollision
        ))
        // The collision marker is persisted on first encounter, so deleting the
        // other URL must not make shared legacy ownership look unambiguous.
        assertFalse(com.vento.vpn.platform.SubscriptionKey.shouldMigrateLegacyKey(
            markerSet = true, url = first, urls = setOf(first)
        ))
        assertTrue(com.vento.vpn.platform.SubscriptionKey.shouldMigrateLegacyKey(
            markerSet = false, url = first, urls = setOf(first)
        ))
    }

    @Test
    fun legacySubscriptionMembershipMatchesCurrentProfileWithoutRewritingAmbiguousIds() {
        val profile = VpnShareLinkParser.parse(
            "vless://$uuid@legacy-membership.example:443?security=tls&alpn=h2#Legacy"
        )
        val legacyId = requireNotNull(profile.legacyIdentity)
        assertNotEquals(profile.identity, legacyId)
        assertTrue(profile.matchesStoredIdentity(legacyId))
        assertTrue(profile.matchesAnyStoredIdentity(setOf("unrelated", legacyId)))
        assertFalse(profile.matchesStoredIdentity("unrelated"))
        assertFalse(profile.matchesAnyStoredIdentity(setOf("unrelated")))
        // A persisted ID that is already a current identity must never be
        // claimed as the legacy alias of a different profile.
        assertFalse(profile.matchesStoredIdentity(legacyId, setOf(legacyId)))
        assertFalse(profile.matchesAnyStoredIdentity(setOf(legacyId), setOf(legacyId)))
    }

    @Test
    fun subscriptionCleanupPreservesProfilesStillReferencedByLegacyAliases() {
        val first = VpnShareLinkParser.parse(
            "vless://$uuid@cleanup.example:443?security=tls&alpn=h2#First"
        )
        val second = VpnShareLinkParser.parse(
            "vless://$uuid@cleanup.example:443?security=tls&alpn=h3#Second"
        )
        val legacy = requireNotNull(first.legacyIdentity)
        assertEquals(legacy, second.legacyIdentity)
        assertNotEquals(first.identity, second.identity)

        val unresolved = profilesToRemoveAfterSubscriptionRefresh(
            listOf(first, second), setOf(legacy), emptySet(), emptySet()
        )
        assertTrue(unresolved.isEmpty())

        val plain = VlessVpnProfile((first as VlessVpnProfile).value.copy(
            alpn = emptyList(), serverName = null, fingerprint = null,
            path = null, hostHeader = null, serviceName = null, flow = null,
            transportMode = null
        ))
        val variant = VlessVpnProfile(plain.value.copy(alpn = listOf("h2")))
        assertEquals(plain.identity, variant.legacyIdentity)
        assertEquals(listOf(plain), profilesToRemoveAfterSubscriptionRefresh(
            listOf(plain, variant), setOf(plain.identity), emptySet(), emptySet()
        ))

        val ambiguousOwner = profilesToRemoveAfterSubscriptionRefresh(
            profiles = listOf(first, second),
            obsoleteIds = setOf(legacy),
            currentSubscriptionIds = setOf(second.identity),
            otherSubscriptionIds = setOf(legacy)
        )
        assertTrue(ambiguousOwner.isEmpty())

        val resolvedOwner = profilesToRemoveAfterSubscriptionRefresh(
            profiles = listOf(first, second),
            obsoleteIds = setOf(legacy),
            currentSubscriptionIds = emptySet(),
            otherSubscriptionIds = setOf(second.identity)
        )
        assertEquals(listOf(first.identity), resolvedOwner.map { it.identity })
    }

    @Test
    fun productionMigrationMovesRealLegacyVmessMembershipToCurrentIdentity() {
        val profile = VmessProfile(
            uuid = uuid,
            server = "legacy.example",
            port = 443,
            name = "Legacy VMess",
            alterId = 0,
            cipher = "auto",
            network = "ws",
            tls = true,
            serverName = null,
            fingerprint = null,
            path = "/edge",
            host = "cdn.example",
            serviceName = null,
            alpn = listOf("h2")
        )
        val legacyId = profile.legacyIdentity
        val currentId = profile.identity
        assertNotEquals(legacyId, currentId)

        val subscription = "sub-vmess"
        val values = mapOf(
            "profiles_$subscription" to setOf(legacyId),
            "selected_profile_$subscription" to legacyId
        )
        val updates = migrateSubscriptionReferenceValues(
            values = values,
            subscriptionKeys = setOf(subscription),
            currentIdentities = setOf(currentId),
            replacements = mapOf(legacyId to listOf(currentId))
        )

        assertEquals(setOf(currentId), updates["profiles_$subscription"])
        assertEquals(currentId, updates["selected_profile_$subscription"])
    }


    @Test fun subscriptionOrderIsIndependentOfSharedProfileStorage() {
        val entries = VpnSubscriptionParser.parseEntries("socks5://z.example:1080#West\nsocks5://a.example:1080#East")
        val stored = entries.map { it.second }.reversed()
        assertEquals(listOf("West", "East"), inProviderOrder(stored, encodeProviderOrder(entries)).map { it.name })
        assertEquals(stored, inProviderOrder(stored, encodeProviderOrder(entries.reversed())))
        assertEquals(stored, inProviderOrder(stored, null))
    }
}
