package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class SubscriptionAcceptanceTest {
    private val uuid = "123e4567-e89b-12d3-a456-426614174000"
    private val fullNameA = "🇩🇪 LTE West — Full original provider name for server A"
    private val fullNameB = "🇫🇮 Gaming East — Full original provider name for server B"

    @Test fun metadataReadsProviderMultilineAnnouncementsAndActualQuotaFromLayeredEnvelope() {
        val info = "Первая строка\n" + "Информация провайдера. ".repeat(12) + "\nПоследняя строка"
        val encoded = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(info.toByteArray(Charsets.UTF_8))
        val body = (1..15).joinToString("\n") { "#custom-$it: unused" } +
            "\n#sub-info-text: base64:$encoded\n#subscription-userinfo: upload=1; download=2; total=0; expire=1790951622" +
            "\n#sub-info-color: green\n#profile-title: Provider\n" +
            "vless://$uuid@node.example:443?security=tls#France"
        val outer = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(body.toByteArray(Charsets.UTF_8))
        val metadata = VlessSubscriptionClient().extractPayloadMetadata(outer)
        assertEquals(info, metadata["sub-info-text"])
        assertEquals("upload=1; download=2; total=0; expire=1790951622", metadata["subscription-userinfo"])
        assertEquals("green", metadata["sub-info-color"])
        assertEquals("Provider", metadata["profile-title"])
    }

    @Test fun incyMetadataAliasesAndExpiryDoNotChangeServerNamesOrLaunchLinks() {
        val body = """
            #homepage: https://example.invalid/site?a=1%2B2
            #support-url: https://name:secret@example.invalid/help
            #sort-order: name
            #subscription-userinfo: upload=1; download=2; total=0; expire=1790951622000
            vless://$uuid@one.example:443?security=tls#AUTO%20Игры
            vless://$uuid@two.example:443?security=tls#only%20Wi-Fi
            vless://$uuid@three.example:443?security=tls#only%20Mobile
            ://onadd/https://example.invalid/routing
        """.trimIndent()
        val client = VlessSubscriptionClient()
        for (raw in listOf(body, java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(body.toByteArray(Charsets.UTF_8)))) {
            val parsed = VpnSubscriptionParser.parseDetailed(raw)
            assertEquals(listOf("AUTO Игры", "only Wi-Fi", "only Mobile"), parsed.entries.map { it.second.name })
            val metadata = client.extractPayloadMetadata(raw)
            assertEquals("https://example.invalid/site?a=1%2B2", metadata["homepage"])
            assertNull(metadata["support-url"])
            assertEquals(1, providerSortMode(metadata["sort-order"]))
            assertEquals(1, providerSortMode(parsed.metadata["subscriptions-sort-type"]))
            assertEquals(1790951622L, client.parseUserInfo(metadata["subscription-userinfo"])["expire"])
            assertEquals(emptyMap<String, Long>(), client.parseUserInfo("0"))
        }
        for (bad in listOf("javascript:alert(1)", "https://a:b@example.invalid", "https://example.invalid/\u202eabc", "https://example.invalid/\nother")) {
            assertNull(client.safeWebUrl(bad))
        }
        assertEquals(1790951622L, client.parseUserInfo("expire=1790951622")["expire"])
    }

    @Test fun incyTitleEnvelopeAndAnnouncementLinkKeepOriginalMetadataWithoutAddingServers() {
        val client = VlessSubscriptionClient()
        fun encoded(value: String) = "base64:" + java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString(value.toByteArray(Charsets.UTF_8))
        val inline = "#profile-title: ${encoded("⚡ Провайдер\nПервая строка\nВторая строка")}\n" +
            "#announce-url: https://news.example.invalid/status\n" +
            "vless://$uuid@one.example:443?security=tls#Original"
        val bodyVariants = listOf(inline, java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString(inline.toByteArray(Charsets.UTF_8)))
        for (body in bodyVariants) {
            val metadata = client.extractPayloadMetadata(body)
            val actual = client.providerDisplayMetadata(okhttp3.Headers.Builder().build(), metadata)
            assertEquals("⚡ Провайдер", actual.title)
            assertEquals("Первая строка\nВторая строка", actual.description)
            assertEquals("https://news.example.invalid/status", actual.announceUrl)
            assertEquals(listOf("Original"), VpnSubscriptionParser.parseDetailed(body).entries.map { it.second.name })

            val header = okhttp3.Headers.Builder().add("profile-title", encoded("Header name\nHeader subtitle"))
                .add("profile-description", "Explicit description")
                .add("announce-url", "https://header.example.invalid/news?a=1%2B2").build()
            val overridden = client.providerDisplayMetadata(header, metadata)
            assertEquals("Header name", overridden.title)
            assertEquals("Explicit description", overridden.description)
            assertEquals("https://header.example.invalid/news?a=1%2B2", overridden.announceUrl)

            val invalid = okhttp3.Headers.Builder().add("announce-url", "javascript:alert(1)").build()
            assertNull(client.providerDisplayMetadata(invalid, metadata).announceUrl)
        }
        val fallback = client.providerDisplayMetadata(okhttp3.Headers.Builder()
            .add("content-disposition", "attachment; filename=Source.txt").build(), emptyMap())
        assertEquals("Source", fallback.title)
        assertNull(fallback.description)
        assertNull(fallback.announceUrl)
        assertNull(client.safeWebUrl("https://host.example.invalid:65536/news"))
        assertNull(client.safeWebUrl("https://host.example.invalid:0/news"))
    }

    @Test fun contentDispositionFallbackPreservesProviderNameAndKnownExtensions() {
        val client = VlessSubscriptionClient()
        fun title(value: String) = client.providerDisplayMetadata(
            okhttp3.Headers.Builder().add("content-disposition", value).build(), emptyMap()).title
        assertEquals("Provider+Pro.v2", title("attachment; filename=Provider+Pro.v2"))
        assertEquals("Provider+Pro.v2", title("attachment; filename=\"Provider+Pro.v2.TXT\""))
        assertEquals("Provider; Pro.v2", title("attachment; filename=\"Provider; Pro.v2.yaml\""))
        assertEquals("Сеть+Pro.v2", title("attachment; filename=Fallback.txt; filename*=UTF-8'ru'%D0%A1%D0%B5%D1%82%D1%8C+Pro.v2.yaml"))
        assertEquals("Fallback", title("attachment; filename=Fallback.txt; filename*=UTF-8''%ZZ"))
        assertEquals("Fallback", title("attachment; filename=Fallback.txt; filename*=UTF-8''bad%E2%80%AEname.txt"))
        assertEquals("Provider%20Name", title("attachment; filename=Provider%20Name.txt"))
        val explicit = client.providerDisplayMetadata(okhttp3.Headers.Builder()
            .add("profile-title", "Original title").add("content-disposition", "attachment; filename=Ignored.txt")
            .build(), emptyMap())
        assertEquals("Original title", explicit.title)
    }

    @Test fun localProviderMetadataUsesRemoteParserWithoutFetchOrServerRenaming() {
        val client = VlessSubscriptionClient()
        val payload = "#profile-title: Local provider\n" +
            "#announce: Local description\n" +
            "#announce-url: https://news.example.invalid/status\n" +
            "#subscription-userinfo: upload=1; download=2; total=100; expire=1790951622\n" +
            "#support-url: https://support.example.invalid/\n" +
            "#profile-update-interval: 6\n" +
            "vless://$uuid@one.example:443?security=tls#Original"
        for (body in listOf(payload, java.util.Base64.getEncoder().encodeToString(payload.toByteArray()))) {
            val result = client.metadataFromPayload(body)
            assertEquals("Local provider", result.title)
            assertEquals("Local description", result.description)
            assertEquals("https://news.example.invalid/status", result.announceUrl)
            assertEquals("https://support.example.invalid/", result.supportUrl)
            assertEquals(3L, result.usedBytes)
            assertEquals(100L, result.totalBytes)
            assertEquals(1790951622L, result.expiresAtEpochSeconds)
            assertEquals(6L, result.updateIntervalHours)
            assertNull(result.effectiveUrl)
            assertEquals(listOf("Original"), VpnSubscriptionParser.parseDetailed(body).entries.map { it.second.name })
        }
    }

    @Test fun importUpgradeAndPresentationPreserveCountsNamesOrderAndAuto() {
        val sourceA = VpnSubscriptionParser.parseDetailed("""
            {"outbounds":[
              {"type":"vless","tag":"$fullNameB","server":"same.example","server_port":443,"uuid":"$uuid","transport":{"type":"ws","path":"/b"}},
              {"type":"vless","tag":"$fullNameA","server":"same.example","server_port":443,"uuid":"$uuid","transport":{"type":"ws","path":"/a"}},
              {"type":"vless","tag":"Standalone original name","server":"direct.example","server_port":443,"uuid":"$uuid"},
              {"type":"selector","tag":"AUTO","outbounds":["$fullNameB","$fullNameA"],"default":"$fullNameA"}
            ]}
        """.trimIndent())
        val sourceB = VpnSubscriptionParser.parseDetailed(
            "vless://$uuid@same.example:443?security=none&type=ws&path=%2Fa#Different%20provider%20name"
        )

        assertEquals(3, sourceA.entries.size)
        assertEquals(1, sourceB.entries.size)
        val b = sourceA.entries[0].second
        val a = sourceA.entries[1].second
        val direct = sourceA.entries[2].second
        assertNotEquals(a.identity, b.identity)
        assertEquals(a.identity, sourceB.entries.single().second.identity)
        assertEquals(1, sourceA.groups.size)
        assertEquals("AUTO", sourceA.groups.single().name)
        assertEquals(listOf(b.identity, a.identity), sourceA.groups.single().memberTags)
        assertEquals(a.identity, sourceA.groups.single().defaultTag)

        // Simulate the shared store after both subscriptions; the later source
        // changes its raw label, and the persisted global order is different.
        val stored = (sourceA.entries + sourceB.entries).associateBy { it.second.identity }
            .values.map { it.second }.reversed()
        assertEquals(3, stored.size)

        // Upgrade from a mixed set of old-release and branch-21 references.
        val oldA = checkNotNull(a.legacyIdentity)
        val oldB = checkNotNull(b.previewIdentity)
        val oldDirect = checkNotNull(direct.previewIdentity)
        val oldGroup = sourceA.groups.single().copy(memberTags = listOf(oldB, oldA), defaultTag = oldA)
        val before = mapOf(
            "profiles_a" to setOf(oldA, oldB, oldDirect),
            "groups_a" to SingBoxConfigImporter.encodeGroups(listOf(oldGroup)),
            "selected_profile_a" to oldA,
            "profile_names_a" to JSONObject().put(oldA, fullNameA).put(oldB, fullNameB)
                .put(oldDirect, direct.name).toString(),
            "provider_order_a" to JSONArray(listOf(oldB, oldA, oldDirect)).toString(),
            "profiles_b" to setOf(oldA),
            "profile_names_b" to JSONObject().put(oldA, "Different provider name").toString(),
            "provider_order_b" to JSONArray(listOf(oldA)).toString()
        )

        val current = stored.mapTo(hashSetOf()) { it.identity }
        val aliases = priorIdentityReplacements(stored)
        val migrated = before + migrateSubscriptionReferenceValues(before, setOf("a", "b"), current, aliases)
        assertEquals(a.identity, migrated["selected_profile_a"])
        assertTrue(migrateSubscriptionReferenceValues(migrated, setOf("a", "b"), current, aliases).isEmpty())

        @Suppress("UNCHECKED_CAST")
        val first = profilesForSubscription(stored, migrated["profiles_a"] as Set<String>,
            migrated["profile_names_a"] as String, migrated["provider_order_a"] as String)
        @Suppress("UNCHECKED_CAST")
        val second = profilesForSubscription(stored, migrated["profiles_b"] as Set<String>,
            migrated["profile_names_b"] as String, migrated["provider_order_b"] as String)
        assertEquals(listOf(b.identity, a.identity, direct.identity), first.map { it.identity })
        assertEquals(listOf(fullNameB, fullNameA, direct.name), first.map { it.name })
        assertEquals(listOf("Different provider name"), second.map { it.name })

        val groups = SingBoxConfigImporter.decodeGroups(migrated["groups_a"] as String)
        assertEquals(a.identity, groups.single().defaultTag)
        val grouped = subscriptionListPresentation(first, groups, grouped = true, currentIdentities = current)
        assertEquals(listOf(direct.identity), grouped.rootProfiles.map { it.identity })
        assertEquals(1, grouped.groups.size)
        assertEquals("AUTO", grouped.groups.single().group.name)
        assertEquals(listOf(fullNameB, fullNameA), grouped.groups.single().members.map { it.name })

        val flat = subscriptionListPresentation(first, groups, grouped = false, currentIdentities = current)
        assertEquals(first, flat.rootProfiles)
        assertTrue(flat.groups.isEmpty())
        assertEquals(first, profilesByPing(first, emptyMap()))
        assertEquals(listOf(a.identity, b.identity, direct.identity),
            profilesByPing(first, mapOf(a.identity to "30 ms")).map { it.identity })
        assertEquals(first, profilesByPing(first, mapOf(a.identity to "30 ms", b.identity to "30 ms")))
    }

    @Test fun legacyVlessParserUsesTheSameIdentityAsTheUnifiedParser() {
        val source = """
            vless://$uuid@same.example:443?type=ws&security=tls&path=%2Fa#WS-A
            vless://$uuid@same.example:443?type=ws&security=tls&path=%2Fb#WS-B
            vless://$uuid@same.example:443?type=grpc&security=tls&serviceName=tunnel#GRPC
        """.trimIndent()
        val legacy = VlessSubscriptionParser.parseEntries(source)
        val unified = VpnSubscriptionParser.parseEntries(source)
        assertEquals(3, legacy.size)
        assertEquals(unified.map { it.second.identity }, legacy.map { VlessVpnProfile(it.second).identity })
    }

    @Test fun previewIdentityMatchesTheBranch21SchemaRatherThanTheNewSchema() {
        val plain = VpnShareLinkParser.parse("vless://$uuid@same.example:443?type=ws&security=none&path=%2Fa#Node")
        assertEquals("vless:$uuid@same.example:443|ws|none|path=/a|insecure=false", plain.previewIdentity)
        assertEquals("vless:$uuid@same.example:443|ws|none|path=/a", plain.legacyIdentity)
        assertNotEquals(plain.previewIdentity, plain.identity)
        val alias = priorIdentityReplacements(listOf(plain))
        assertEquals(listOf(plain.identity), alias[checkNotNull(plain.previewIdentity)])
        assertEquals(listOf(plain.identity), alias[checkNotNull(plain.legacyIdentity)])
    }

    @Test
    fun vmessDifferentCipherAndAlterIdStayDistinct() {
        val base = VpnShareLinkParser.parse(
            "vmess://" + java.util.Base64.getEncoder().withoutPadding().encodeToString(
                """{"v":"2","ps":"one","add":"vmess.example","port":443,"id":"$uuid","aid":0,"scy":"auto","net":"tcp","tls":"tls"}""".toByteArray()
            )
        )
        val changed = VpnShareLinkParser.parse(
            "vmess://" + java.util.Base64.getEncoder().withoutPadding().encodeToString(
                """{"v":"2","ps":"two","add":"vmess.example","port":443,"id":"$uuid","aid":4,"scy":"aes-128-gcm","net":"tcp","tls":"tls"}""".toByteArray()
            )
        )
        assertNotEquals(base.identity, changed.identity)
    }

    @Test
    fun trojanDifferentTlsOptionsStayDistinct() {
        val secure = TrojanProfile("secret", "t.example", 443, "A", "t.example", "chrome",
            "tcp", null, null, null, listOf("h2"), false)
        val insecure = secure.copy(allowInsecure = true)
        assertNotEquals(secure.identity, insecure.identity)
    }

    @Test
    fun hysteriaAndTuicTransportOptionsArePartOfIdentity() {
        val hysteria = HysteriaProfile("auth", "h.example", 443, "A", null, null,
            100, 200, "h.example", "chrome", false, listOf("h3"))
        assertNotEquals(hysteria.identity, hysteria.copy(serverName = "other.example").identity)
        assertNotEquals(hysteria.identity, hysteria.copy(upMbps = 50).identity)

        val hysteria2 = Hysteria2Profile("password", "h2.example", 443, "A", null, null,
            "h2.example", "chrome", false, listOf("h3"))
        assertNotEquals(hysteria2.identity, hysteria2.copy(serverName = "other.example").identity)

        val tuic = TuicProfile(uuid, "password", "tuic.example", 443, "A",
            "bbr", "native", "tuic.example", "chrome", false, listOf("h3"))
        assertNotEquals(tuic.identity, tuic.copy(serverName = "other.example").identity)
        assertNotEquals(tuic.identity, tuic.copy(congestionControl = "cubic").identity)
    }

}
