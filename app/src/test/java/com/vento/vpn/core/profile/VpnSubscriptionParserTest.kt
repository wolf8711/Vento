package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test
import com.vento.vpn.platform.SubscriptionKey
import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import org.json.JSONObject
import java.util.Base64

class VpnSubscriptionParserTest {
    @Test fun diagnosticSkippedSummaryNeverLogsProviderLabels() {
        val summary = VpnSubscriptionParser.diagnosticSkippedSummary(listOf(
            "hysteria2", "uri:vless:5", "proxy-group-member-unresolved:private-node.example",
            "secret-custom-value", "wireguard:reserved"
        ))
        assertTrue(summary.contains("hysteria2:1"))
        assertTrue(summary.contains("proxy-group-member-unresolved:1"))
        assertFalse(summary.contains("private-node"))
        assertFalse(summary.contains("secret-custom"))
    }

    @Test fun subscriptionStorageKeysAvoidJavaHashCollisions() {
        assertEquals("Aa".hashCode(), "BB".hashCode())
        assertEquals(32, SubscriptionKey.stable("Aa").length)
        assertNotEquals(SubscriptionKey.stable("Aa"), SubscriptionKey.stable("BB"))
    }

    @Test fun normalizesHappAddHttpsWrapperBeforeHomeFetch() {
        assertEquals(
            "https://sub.example/list",
            VpnSubscriptionParser.normalizeImportSource("happ://add/https://sub.example/list")
        )
    }

    @Test fun importsConsecutiveDocumentsAndPrefersRemarksOverGenericTags() {
        val payload = """
            {"remarks":"LTE","outbounds":[{"type":"socks","tag":"proxy","server":"one.example","server_port":1080}]}
            {"remarks":"Games","outbounds":[{"type":"http","tag":"Proxy 1","server":"two.example","server_port":8080}]}
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(listOf("LTE", "Games"), entries.map { it.second.name })
        assertEquals(entries.map { it.second.identity }, entries.map { VpnShareLinkParser.parse(it.first).identity })
    }

    @Test fun cyclicNestedSelectorsRetainMembersButCannotUseDefault() {
        val payload = """{"outbounds":[
            {"type":"selector","tag":"top","outbounds":["inner","a"],"default":"inner"},
            {"type":"selector","tag":"inner","outbounds":["a","b","top"],"default":"b"},
            {"type":"socks","tag":"a","server":"one.example","server_port":1080},
            {"type":"http","tag":"b","server":"two.example","server_port":8080}
        ]}"""
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        for (tag in listOf("top", "inner")) {
            val group = parsed.groups.single { it.tag == tag }
            assertEquals(parsed.entries.map { it.second.identity }, group.memberTags)
            assertTrue(group.isUnavailable())
            assertFalse(group.isAutomatic())
            assertFalse(group.manualSelector)
            assertNull(group.defaultTag)
        }
        // Removing the cycle must restore the exact nested default, not an arbitrary leaf.
        val acyclic = VpnSubscriptionParser.parseDetailed(payload.replace(
            "\"a\",\"b\",\"top\"", "\"a\",\"b\""
        ))
        val top = acyclic.groups.single { it.tag == "top" }
        assertFalse(top.isUnavailable())
        assertEquals(acyclic.entries.map { it.second.identity }, top.memberTags)
        assertEquals(acyclic.entries.last().second.identity, top.defaultTag)
    }

    @Test fun keepsShadowsocksSchemeIntactInPlainAndJsonLists() {
        val link = "shadowsocks://aes-128-gcm:secret@ss.example:8388#Alias"
        for (body in listOf(link, """["$link"]""", """{"servers":["$link"]}""")) {
            val parsed = VpnSubscriptionParser.parseDetailed(body)
            assertTrue(parsed.skippedTypes.isEmpty())
            assertTrue(parsed.entries.single().second is ShadowsocksProfile)
        }
    }

    @Test fun proxyCredentialDelimitersCannotCollapseDistinctNodes() {
        val entries = VpnSubscriptionParser.parseEntries("socks5://a%7Cb:c@proxy.example:1080\nsocks5://a:b%7Cc@proxy.example:1080")
        assertEquals(2, entries.size)
        assertEquals(entries.first().second.legacyIdentity, entries.last().second.legacyIdentity)
    }

    @Test fun importsEscapedSocksCredentialsAndIpv6() {
        val link = "socks5://a%3Ab:c%40d@[2001:db8::1]:1080#Office"
        assertEquals(link, VpnSubscriptionParser.normalizeImportSource("incy://import/$link"))
        val profile = VpnShareLinkParser.parse(link) as SimpleProxyProfile
        assertEquals("a:b", profile.username)
        assertEquals("c@d", profile.password)
        assertEquals("2001:db8::1", profile.server)
        val json = """{"outbounds":[{"type":"socks","tag":"Office","server":"2001:db8::1","server_port":1080,"username":"a:b","password":"c@d"}]}"""
        assertEquals(profile.identity, VpnSubscriptionParser.parseEntries(json).single().second.identity)
    }

    @Test fun legacyAndSip008ShadowsocksKeepCredentialsAndReadableLabels() {
        val auth = "aes-128-gcm:p@ss:word@edge.example:8388"
        val data = Base64.getUrlEncoder().withoutPadding().encodeToString(auth.toByteArray())
        val old = VpnSubscriptionParser.parseEntries("ss://$data#LTE%20West").single().second
        val payload = """{"version":1,"servers":[{"server":"edge.example","server_port":8388,"method":"aes-128-gcm","password":"p@ss:word","remarks":"LTE West"}]}"""
        val node = VpnSubscriptionParser.parseEntries(payload).single().second
        assertEquals(old.identity, node.identity)
        assertEquals("LTE West", node.name)
    }

    @Test fun rawProviderNamesDoNotDiscardServersOrDecodeTwice() {
        val id = "123e4567-e89b-12d3-a456-426614174001"
        val body = """
            vless://$id@one.example:443?security=tls&type=h2&path=%2Fa%26b#🇩🇪 LTE | 100% #1
            trojan://secret@two.example:443#Auto Игры | A%2BB
            hy2://secret@three.example:443#Game #2
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseEntries(body)
        assertEquals(listOf("🇩🇪 LTE | 100% #1", "Auto Игры | A+B", "Game #2"), entries.map { it.second.name })
        val vless = (entries.first().second as VlessVpnProfile).value
        assertEquals("http", vless.network)
        assertEquals("/a&b", vless.path)
        entries.forEach { (raw, profile) -> assertEquals(profile.identity, VpnShareLinkParser.parse(raw).identity) }
    }

    @Test fun importsFlatXrayRealityAndPreservesSplitHttpHost() {
        val key = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 5 })
        val body = """{"remarks":"LTE West","outbounds":[
            {"protocol":"vless","tag":"proxy","settings":{
             "address":"edge.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174001","encryption":"none"},
             "streamSettings":{"network":"splithttp","security":"reality",
             "realitySettings":{"password":"$key","serverName":"server.example"},
             "splithttpSettings":{"host":"cdn.example","path":"/stream"}}}
        ]}"""
        val node = (VpnSubscriptionParser.parseEntries(body).single().second as VlessVpnProfile).value
        assertEquals("LTE West", node.name)
        assertEquals("xhttp", node.network)
        assertEquals("cdn.example", node.hostHeader)
        assertEquals("/stream", node.path)
        assertEquals(key, node.publicKey)
    }

    @Test fun importsJsonServersShareLinks() {
        val payload = """{"servers":[
            {"link":"vless://123e4567-e89b-12d3-a456-426614174001@one.example:443?security=tls#LTE-1"},
            {"url":"trojan://pw@two.example:443#LTE-2"}
        ]}"""
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(2, entries.size)
        assertEquals(setOf("LTE-1", "LTE-2"), entries.map { it.second.name }.toSet())
    }

    @Test fun duplicateShareIdentityKeepsFirstEntryAndName() {
        val id = "123e4567-e89b-12d3-a456-426614174001"
        val payload = """
            vless://$id@same.example:443?security=tls#Primary
            vless://$id@same.example:443?security=tls#Duplicate
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        val entries = parsed.entries
        assertEquals(1, entries.size)
        assertEquals("Primary", entries.single().second.name)
        assertEquals(listOf("Primary", "Duplicate"), parsed.groups.map { it.name })
        assertEquals(1, parsed.linkStats?.duplicates)
    }
    @Test fun duplicateEndpointWithProviderLteAliasKeepsBothLogicalRowsInOriginalPositions() {
        val id = "123e4567-e89b-12d3-a456-426614174001"
        val payload = """
            vless://$id@same.example:443?security=tls#France
            vless://$id@other.example:443?security=tls#Germany
            vless://$id@same.example:443?security=tls#LTE%20France
            vless://$id@same.example:443?security=tls#LTE%20France
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        val profiles = parsed.entries.map { it.second }
        val rows = logicalSubscriptionRows(profiles, subscriptionListPresentation(profiles, parsed.groups, true),
            encodeProviderOrder(parsed.entries, parsed.providerOrder))
        assertEquals(2, profiles.size)
        assertEquals(listOf("France", "Germany", "LTE France"), rows.map {
            when (it) {
                is SubscriptionServerRow.Node -> it.profile.name
                is SubscriptionServerRow.Auto -> it.presented.group.name
            }
        })
        val scope = globalAutoScope(mapOf("source" to rows), emptyList())
        val same = profiles.first().identity
        assertTrue(same in scope.candidatesFor(AutoUpstream.WIFI))
        assertTrue(same in scope.candidatesFor(AutoUpstream.CELLULAR))
        assertTrue(parsed.groups.all { !it.isAutomatic() })
    }

    @Test fun importsHttpAndSocks5ShareLinksAndBuildsWorkingOutbounds() {
        val payload = """
            socks5://alice:secret@proxy.example:1080#SOCKS
            http://bob:password@webproxy.example:8080#HTTP
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(2, entries.size)

        val socks = entries.single { it.second.protocol == "SOCKS5" }.second as SimpleProxyProfile
        assertEquals("alice", socks.username)
        assertEquals("secret", socks.password)
        assertFalse(socks.identity.contains("secret"))
        val socksOutbound = JSONObject(ProtocolSingBoxConfig.create(socks))
            .getJSONArray("outbounds").getJSONObject(0)
        assertEquals("socks", socksOutbound.getString("type"))
        assertEquals("5", socksOutbound.getString("version"))
        assertEquals("alice", socksOutbound.getString("username"))
        assertEquals("secret", socksOutbound.getString("password"))

        val http = entries.single { it.second.protocol == "HTTP" }.second as SimpleProxyProfile
        val httpOutbound = JSONObject(ProtocolSingBoxConfig.create(http))
            .getJSONArray("outbounds").getJSONObject(0)
        assertEquals("http", httpOutbound.getString("type"))
        assertEquals("bob", httpOutbound.getString("username"))
        assertEquals("password", httpOutbound.getString("password"))
    }

    @Test fun importsHttpAndSocks5FromClashAndSingBoxJson() {
        val clash = """
            proxies:
              - name: SOCKS node
                type: socks5
                server: socks.example
                port: 1080
                username: user
                password: pass
              - name: HTTP node
                type: http
                server: http.example
                port: 8080
                username: user2
                password: pass2
        """.trimIndent()
        val clashEntries = VpnSubscriptionParser.parseEntries(clash)
        assertEquals(setOf("SOCKS node", "HTTP node"), clashEntries.map { it.second.name }.toSet())
        assertEquals(setOf("SOCKS5", "HTTP"), clashEntries.map { it.second.protocol }.toSet())

        val singBox = """{
            "outbounds": [
                {"type":"socks","tag":"SB SOCKS","server":"socks.example","server_port":1080,"version":"5","username":"u","password":"p"},
                {"type":"http","tag":"SB HTTP","server":"http.example","server_port":8080,"username":"u2","password":"p2"}
            ]
        }"""
        val singBoxEntries = SingBoxConfigImporter.parse(singBox).entries
        assertEquals(setOf("SB SOCKS", "SB HTTP"), singBoxEntries.map { it.second.name }.toSet())

        val xray = """{
            "outbounds": [
                {"protocol":"socks","tag":"XR SOCKS","settings":{"servers":[{"address":"socks.example","port":1080,"users":[{"user":"xu","pass":"xp"}]}]}},
                {"protocol":"http","tag":"XR HTTP","settings":{"servers":[{"address":"http.example","port":8080,"users":[{"user":"hu","pass":"hp"}]}]}}
            ]
        }"""
        val xrayEntries = SingBoxConfigImporter.parse(xray).entries
        assertEquals(setOf("XR SOCKS", "XR HTTP"), xrayEntries.map { it.second.name }.toSet())
    }

    @Test fun importsMixedPlainTextSubscription() {
        val vmess = "vmess://" + Base64.getEncoder().withoutPadding().encodeToString(
            """{"ps":"v","add":"v.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"net":"tcp"}""".toByteArray()
        )
        val payload = """
            vless://123e4567-e89b-12d3-a456-426614174001@vless.example:443?security=tls#VLESS
            $vmess
            trojan://pw@trojan.example:443#Trojan
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(3, entries.size)
        assertEquals(setOf("VLESS", "VMess", "Trojan"), entries.map { it.second.protocol }.toSet())
    }

    @Test fun importsAllPeersFromWireGuardQuickSubscription() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val payload = """
            [Interface]
            PrivateKey = $key
            Address = 10.0.0.2/32
            DNS = 1.1.1.1
            Jc = 4
            Jmin = 10
            Jmax = 50
            S1 = 55
            S2 = 42
            S3 = 40
            S4 = 12
            H1 = 1234567890
            H2 = 1234567891
            H3 = 1234567892
            H4 = 1234567893
            I1 = <b 0x000100002112a442><r 12>

            [Peer]
            PublicKey = $key
            Endpoint = one.example:51820
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 25

            [Peer]
            PublicKey = $key
            Endpoint = two.example:51821
            AllowedIPs = 10.0.0.0/8
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(2, entries.size)
        val profiles = entries.map { it.second as WireGuardProfile }
        assertEquals(setOf("one.example", "two.example"), profiles.map { it.server }.toSet())
        assertEquals("25", profiles.single { it.server == "one.example" }.persistentKeepalive)
        assertEquals(listOf("10.0.0.0/8"), profiles.single { it.server == "two.example" }.allowedIps)
        profiles.forEach { profile ->
            assertEquals("4", profile.amneziaOptions["jc"])
            assertEquals("1234567890", profile.amneziaOptions["h1"])
            }
    }

    @Test fun keepsDifferentWireGuardPeerLabels() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val payload = """
            [Interface]
            PrivateKey = $key
            Address = 10.0.0.2/32
            [Peer]
            # first peer label
            PublicKey = $key
            Endpoint = one.example:51820
            AllowedIPs = 0.0.0.0/0
            [Peer]
            # second peer label
            PublicKey = $key
            Endpoint = two.example:51820
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val profiles = VpnSubscriptionParser.parseEntries(payload).map { it.second as WireGuardProfile }
        assertEquals(2, profiles.size)
        assertEquals("first peer label", profiles.single { it.server == "one.example" }.name)
        assertEquals("second peer label", profiles.single { it.server == "two.example" }.name)
    }

    @Test fun importsBase64Subscription() {
        val text = "trojan://pw@trojan.example:443#node"
        val payload = Base64.getEncoder().encodeToString(text.toByteArray())
        assertEquals("Trojan", VpnSubscriptionParser.parseEntries(payload).single().second.protocol)
    }

    @Test fun importsHysteriaHysteria2AndHysteriaPlusTogether() {
        val payload = """
            hysteria://auth@hy.example:443#Hysteria
            hysteria://auth@hy.example:443?obfs=xplus&obfsParam=plus-secret&peer=front.example#Hysteria%2B
            hysteria2://hy2-secret@hy2.example:443?obfs=salamander&obfs-password=obfs-secret#Hysteria2
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(3, entries.size)
        assertEquals(setOf("Hysteria", "Hysteria+", "Hysteria2"), entries.map { it.second.protocol }.toSet())
    }

    @Test fun importsClashH2VlessAndPreservesVmessCipher() {
        val yaml = """
            proxies:
              - name: VLESS H2 LTE
                type: vless
                server: vless-h2.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                tls: true
                network: h2
                h2-opts:
                  path: /h2
                  host:
                    - cdn.example
              - name: VMess AES
                type: vmess
                server: vmess.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174001
                cipher: aes-128-gcm
                alterId: 0
                tls: true
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(yaml)
        assertEquals(2, parsed.entries.size)
        val vless = parsed.entries.single { it.second is VlessVpnProfile }.second as VlessVpnProfile
        assertEquals("http", vless.value.network)
        assertEquals("/h2", vless.value.path)
        assertEquals("cdn.example", vless.value.hostHeader)
        val vmess = parsed.entries.single { it.second is VmessProfile }.second as VmessProfile
        assertEquals("aes-128-gcm", vmess.cipher)
    }

    @Test fun importsClashXhttpHostHeader() {
        val yaml = """
            proxies:
              - name: XHTTP node
                type: vless
                server: xhttp.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174020
                tls: true
                network: xhttp
                xhttp-opts:
                  path: /xhttp-edge
                  headers:
                    Host: cdn.example
        """.trimIndent()
        val profile = VpnSubscriptionParser.parseDetailed(yaml).entries.single().second as VlessVpnProfile
        assertEquals("xhttp", profile.value.network)
        assertEquals("/xhttp-edge", profile.value.path)
        assertEquals("cdn.example", profile.value.hostHeader)
    }

    @Test fun rejectsMalformedProxyProviderDeclarationsInsteadOfSilentlyDroppingThem() {
        val malformedSections = listOf(
            """
            proxy-providers:
              mobile: invalid
            """.trimIndent(),
            """
            proxy-providers:
              mobile:
                type: http
            """.trimIndent(),
            """
            proxy-providers:
              mobile:
                type: file
                path: ./mobile.yaml
            """.trimIndent()
        )
        malformedSections.forEach { yaml ->
            assertThrows(VpnShareLinkParseException::class.java) {
                ClashYamlImporter.providerUrls(yaml)
            }
        }
    }

    @Test fun discoversHttpProvidersInsideBase64AndMetadataEnvelope() {
        val yaml = """
            proxy-providers:
              mobile:
                type: http
                url: https://provider.example/mobile.yaml
        """.trimIndent()
        val encoded = Base64.getEncoder().encodeToString(yaml.toByteArray())
        val payload = "#profile-title: Encoded Mihomo\n$encoded"
        val normalized = VpnSubscriptionParser.structuredImportCandidates(payload)
            .firstOrNull(ClashYamlImporter::looksLikeConfig)
        assertNotNull(normalized)
        assertEquals("https://provider.example/mobile.yaml", ClashYamlImporter.providerUrls(normalized!!)["mobile"])
    }


    @Test fun resolvesRelativeProvidersAgainstEffectiveSubscriptionUrl() {
        assertEquals(
            "https://cdn.example/configs/nodes.yaml",
            resolveSubscriptionProviderUrl(
                "https://cdn.example/configs/main.yaml",
                "nodes.yaml"
            ).toExternalForm()
        )
        assertEquals(
            "https://provider.example/nodes.yaml",
            resolveSubscriptionProviderUrl(
                "https://cdn.example/configs/main.yaml",
                "https://provider.example/nodes.yaml"
            ).toExternalForm()
        )
        assertEquals(
            "https://provider.example/nodes.yaml",
            resolveSubscriptionProviderUrl(null, "https://provider.example/nodes.yaml").toExternalForm()
        )
    }

    @Test fun refusesToSilentlyDropRelativeHttpProvidersWithoutSourceUrl() {
        val root = """
            proxies:
              - name: Inline node
                type: vless
                server: inline.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174099
            proxy-providers:
              mobile:
                type: http
                url: nodes.yaml
        """.trimIndent()

        assertThrows(VpnShareLinkParseException::class.java) {
            SubscriptionImportPipeline.parseDetailed(root)
        }
    }

    @Test fun rejectsInsecureOrCredentialBearingProviderUrls() {
        assertThrows(VpnShareLinkParseException::class.java) {
            resolveSubscriptionProviderUrl("https://sub.example/main.yaml", "http://provider.example/nodes.yaml")
        }
        assertThrows(VpnShareLinkParseException::class.java) {
            resolveSubscriptionProviderUrl(null, "https://user:pass@provider.example/nodes.yaml")
        }
    }

    @Test fun importsHttpClashProxyProviderAndResolvesGroupUse() {
        val root = """
            proxy-providers:
              mobile:
                type: http
                url: https://provider.example/mobile.yaml
                path: ./mobile.yaml
                interval: 3600
            proxy-groups:
              - name: AUTO
                type: url-test
                use:
                  - mobile
                url: https://www.gstatic.com/generate_204
        """.trimIndent()
        val provider = """
            proxies:
              - name: LTE Fast
                type: vless
                server: lte.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174099
                tls: true
        """.trimIndent()

        assertEquals("https://provider.example/mobile.yaml", ClashYamlImporter.providerUrls(root)["mobile"])
        val parsed = VpnSubscriptionParser.parseDetailed(root, mapOf("mobile" to provider))
        assertEquals(1, parsed.entries.size)
        assertEquals("LTE Fast", parsed.entries.single().second.name)
        assertEquals("VLESS", parsed.entries.single().second.protocol)
        assertEquals(1, parsed.groups.single().memberTags.size)
    }

    @Test fun keepsSameNamedNodesFromDifferentProvidersDistinct() {
        val root = """
            proxy-providers:
              mobile:
                type: http
                url: https://provider.example/mobile.yaml
              backup:
                type: http
                url: https://provider.example/backup.yaml
            proxy-groups:
              - name: MOBILE
                type: select
                use: [mobile]
              - name: BACKUP
                type: select
                use: [backup]
              - name: ALL PROVIDERS
                type: url-test
                include-all-providers: true
              - name: SAME NAME
                type: select
                proxies: [Duplicate LTE]
        """.trimIndent()
        val providerNode = { host: String ->
            """
            proxies:
              - name: Duplicate LTE
                type: vless
                server: $host
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174097
            """.trimIndent()
        }

        val parsed = VpnSubscriptionParser.parseDetailed(
            root,
            mapOf("mobile" to providerNode("mobile.example"), "backup" to providerNode("backup.example"))
        )
        assertEquals(2, parsed.entries.size)
        assertEquals(setOf("mobile.example", "backup.example"), parsed.entries.map { it.second.server }.toSet())
        val byGroup = parsed.groups.associate { group ->
            group.name to parsed.entries.filter { it.second.identity in group.memberTags }.map { it.second.server }.toSet()
        }
        assertEquals(setOf("mobile.example"), byGroup["MOBILE"])
        assertEquals(setOf("backup.example"), byGroup["BACKUP"])
        assertEquals(setOf("mobile.example", "backup.example"), byGroup["ALL PROVIDERS"])
        // A name-only Clash reference is ambiguous when several providers export
        // the same label. Keep every matching node instead of silently choosing
        // the first provider's server.
        assertEquals(setOf("mobile.example", "backup.example"), byGroup["SAME NAME"])
    }

    @Test fun cyclicProxyGroupsAreRejectedWithoutDroppingStandaloneNodes() {
        val root = """
            proxies:
              - name: Standalone Node
                type: vless
                server: standalone.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174096
            proxy-groups:
              - name: CYCLE A
                type: select
                proxies: [CYCLE B]
              - name: CYCLE B
                type: select
                proxies: [CYCLE A]
        """.trimIndent()

        val parsed = VpnSubscriptionParser.parseDetailed(root)
        assertEquals(listOf("Standalone Node"), parsed.entries.map { it.second.name })
        assertEquals(listOf("CYCLE A", "CYCLE B"), parsed.groups.map { it.name })
        assertTrue(parsed.groups.all { it.isUnavailable() && it.memberTags.isEmpty() })
        assertTrue(parsed.skippedTypes.any { it.startsWith("proxy-group-cycle:") })
    }

    @Test fun overlappingNestedGroupsKeepUniqueMembershipAndAllExpectedNodes() {
        val root = """
            proxies:
              - name: Node A
                type: vless
                server: a.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174098
              - name: Node B
                type: vless
                server: b.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174098
            proxy-groups:
              - name: INNER
                type: select
                proxies: [Node A, Node B]
              - name: OUTER
                type: url-test
                proxies: [INNER, Node A]
              - name: SECOND OUTER
                type: select
                proxies: [INNER, Node B]
        """.trimIndent()

        val parsed = VpnSubscriptionParser.parseDetailed(root)
        assertEquals(2, parsed.entries.size)
        val byGroup = parsed.groups.associate { group ->
            group.name to group.memberTags
        }
        val nodeA = parsed.entries.single { it.second.server == "a.example" }.second.identity
        val nodeB = parsed.entries.single { it.second.server == "b.example" }.second.identity
        assertEquals(setOf(nodeA, nodeB), byGroup["INNER"]?.toSet())
        assertEquals(setOf(nodeA, nodeB), byGroup["OUTER"]?.toSet())
        assertEquals(setOf(nodeA, nodeB), byGroup["SECOND OUTER"]?.toSet())
        assertEquals(2, byGroup["OUTER"]?.size)
        assertEquals(2, byGroup["SECOND OUTER"]?.size)
    }

    @Test fun includeAllContainsOnlyFullyValidatedProxyNodes() {
        val root = """
            proxy-providers:
              mobile:
                type: http
                url: https://provider.example/mobile.yaml
            proxy-groups:
              - name: ALL
                type: select
                include-all: true
        """.trimIndent()
        val provider = """
            proxies:
              - name: Broken VLESS
                type: vless
                server: broken.example
                port: 443
              - name: Valid VLESS
                type: vless
                server: valid.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174099
        """.trimIndent()

        val parsed = VpnSubscriptionParser.parseDetailed(root, mapOf("mobile" to provider))
        assertEquals(listOf("Valid VLESS"), parsed.entries.map { it.second.name })
        assertEquals(1, parsed.groups.single().memberTags.size)
    }

    @Test fun importsInlineMihomoProxyProviderAndResolvesUse() {
        val root = """
            proxy-providers:
              built-in:
                type: inline
                payload:
                  - name: Inline Provider VLESS
                    type: vless
                    server: inline-provider.example
                    port: 443
                    uuid: 123e4567-e89b-12d3-a456-426614174095
            proxy-groups:
              - name: INLINE AUTO
                type: url-test
                use:
                  - built-in
        """.trimIndent()

        assertTrue(ClashYamlImporter.providerUrls(root).isEmpty())
        val parsed = VpnSubscriptionParser.parseDetailed(root)
        assertEquals(listOf("Inline Provider VLESS"), parsed.entries.map { it.second.name })
        assertEquals(1, parsed.groups.single().memberTags.size)
    }

    @Test fun providerAuthHeadersAreSupportedWithoutForwardingDeviceMetadata() {
        val root = """
            proxy-providers:
              mobile:
                type: http
                url: https://provider.example/mobile.yaml
                header:
                  Authorization:
                    - "Bearer provider-token"
                  User-Agent:
                    - "Mihomo/1.0"
                  x-hwid:
                    - "must-not-forward"
                  x-device-model:
                    - "must-not-forward"
                  x-ver-os:
                    - "must-not-forward"
                  x-device-locale:
                    - "must-not-forward"
                  Accept-Language:
                    - "must-not-forward"
        """.trimIndent()

        assertEquals(
            mapOf(
                "Authorization" to "Bearer provider-token",
                "User-Agent" to "Mihomo/1.0"
            ),
            ClashYamlImporter.providerHeaders(root)["mobile"]
        )
    }

    @Test fun mihomoGroupFiltersApplyToIncludedProviderAndInlineNodes() {
        val root = """
            proxies:
              - name: Inline Fast VLESS
                type: vless
                server: inline-fast.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174091
              - name: Inline Slow Trojan
                type: trojan
                server: inline-slow.example
                port: 443
                password: inline-password
            proxy-providers:
              mobile:
                type: http
                url: https://provider.example/mobile.yaml
                filter: Mobile
            proxy-groups:
              - name: AUTO
                type: url-test
                proxies:
                  - Inline Slow Trojan
                include-all: true
                filter: 'Fast```Mobile'
                exclude-filter: Slow
                exclude-type: trojan
        """.trimIndent()
        val provider = """
            proxies:
              - name: Mobile Fast VLESS
                type: vless
                server: mobile-fast.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174092
              - name: Mobile Slow Trojan
                type: trojan
                server: mobile-slow.example
                port: 443
                password: mobile-password
        """.trimIndent()

        val parsed = VpnSubscriptionParser.parseDetailed(root, mapOf("mobile" to provider))
        assertEquals(
            setOf("Inline Fast VLESS", "Inline Slow Trojan", "Mobile Fast VLESS", "Mobile Slow Trojan"),
            parsed.entries.map { it.second.name }.toSet()
        )
        val members = parsed.groups.single().memberTags.toSet()
        assertEquals(
            setOf("Inline Fast VLESS", "Mobile Fast VLESS"),
            parsed.entries.filter { it.second.identity in members }.map { it.second.name }.toSet()
        )
    }

    @Test fun excludeTypeDoesNotRemoveAnExplicitlySelectedProxy() {
        val root = """
            proxies:
              - name: Explicit VLESS
                type: vless
                server: explicit.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174096
            proxy-groups:
              - name: MANUAL
                type: select
                proxies:
                  - Explicit VLESS
                include-all-proxies: true
                exclude-type:
                  - vless
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(root)
        val profile = parsed.entries.single().second
        assertEquals(listOf(profile.identity), parsed.groups.single().memberTags)
    }

    @Test fun includeAllProxyAndProviderFlagsSelectTheirOwnSources() {
        val root = """
            proxies:
              - name: Inline Node
                type: vless
                server: inline.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174093
            proxy-providers:
              mobile:
                type: http
                url: https://provider.example/mobile.yaml
            proxy-groups:
              - name: INLINE
                type: select
                include-all-proxies: true
              - name: PROVIDERS
                type: select
                include-all-providers: true
        """.trimIndent()
        val provider = """
            proxies:
              - name: Provider Node
                type: vless
                server: provider.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174094
        """.trimIndent()

        val parsed = VpnSubscriptionParser.parseDetailed(root, mapOf("mobile" to provider))
        assertEquals(2, parsed.groups.size)
        val byGroup = parsed.groups.associate { group ->
            group.name to parsed.entries.filter { it.second.identity in group.memberTags }.map { it.second.name }.toSet()
        }
        assertEquals(setOf("Inline Node"), byGroup["INLINE"])
        assertEquals(setOf("Provider Node"), byGroup["PROVIDERS"])
    }

    @Test fun externalProviderHeadersNeverContainDeviceMetadata() {
        val headers = mapOf(
            "User-Agent" to "INCY/3.3.1",
            "x-hwid" to "random-install-id",
            "x-device-model" to "device-model",
            "x-ver-os" to "android-version",
            "x-device-locale" to "et-EE",
            "Accept-Language" to "et-EE"
        )
        assertEquals(mapOf("User-Agent" to "INCY/3.3.1"), safeProviderRequestHeaders(headers))
    }

    @Test fun crossOriginRedirectStripsDeviceMetadataHeaders() {
        val headers = mapOf(
            "User-Agent" to "Vento",
            "Accept" to "*/*",
            "x-hwid" to "random-install-id",
            "x-device-model" to "device-model"
        )
        assertEquals(
            mapOf("User-Agent" to "Vento", "Accept" to "*/*"),
            safeHeadersAfterRedirect(headers, sameOrigin = false)
        )
        assertEquals(headers, safeHeadersAfterRedirect(headers, sameOrigin = true))
    }

    @Test fun preservesWireGuardCommentLabelDuringSubscriptionEnvelopeNormalization() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val payload = """
            [Interface]
            # Paid Amnezia LTE
            PrivateKey = $key
            Address = 10.0.0.2/32
            [Peer]
            PublicKey = $key
            Endpoint = wg.example:51820
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val profile = VpnSubscriptionParser.parseDetailed(payload).entries.single().second as WireGuardProfile
        assertEquals("Paid Amnezia LTE", profile.name)
    }

    @Test fun importsStandardWireGuardFromClashYaml() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val payload = """
            proxies:
              - name: WG mobile
                type: wireguard
                server: wg.example
                port: 51820
                ip: 10.66.0.2
                ipv6: fd00::2
                private-key: $key
                public-key: $key
                allowed-ips:
                  - 0.0.0.0/0
                  - ::/0
                dns:
                  - 1.1.1.1
                  - 2606:4700:4700::1111
                mtu: 1280
                persistent-keepalive: 25
        """.trimIndent()
        val profile = VpnSubscriptionParser.parseDetailed(payload).entries.single().second as WireGuardProfile
        assertEquals("wg.example", profile.server)
        assertEquals(51820, profile.port)
        assertEquals(listOf("10.66.0.2/32", "fd00::2/128"), profile.addresses)
        assertEquals(listOf("0.0.0.0/0", "::/0"), profile.allowedIps)
        assertEquals(listOf("1.1.1.1", "2606:4700:4700::1111"), profile.dns)
        assertEquals(1280, profile.mtu)
        assertEquals("25", profile.persistentKeepalive)
    }

    @Test fun importsAmneziaWireGuardOptionsFromClashYaml() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val payload = """
            proxies:
              - name: AWG mobile
                type: wireguard
                server: awg.example
                port: 51820
                ip: 10.66.0.2/32
                private-key: $key
                public-key: $key
                allowed-ips: ["0.0.0.0/0", "::/0"]
                mtu: 1420
                amnezia-wg-option:
                  jc: 4
                  jmin: 10
                  jmax: 50
                  s1: 55
                  h1: 1234567890
        """.trimIndent()
        val profile = runCatching { VpnSubscriptionParser.parseDetailed(payload).entries.single().second as WireGuardProfile }
            .getOrElse { throw AssertionError("AWG Clash import failed: ${it.message}", it) }
        assertEquals("4", profile.amneziaOptions["jc"])
        assertEquals("10", profile.amneziaOptions["jmin"])
        assertEquals("1234567890", profile.amneziaOptions["h1"])
        assertEquals(1280, profile.mtu)
    }

    @Test fun rejectsUnsupportedAmneziaWireGuardV3YamlInsteadOfDowngrading() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val payload = """
            proxies:
              - name: AWG v3
                type: wireguard
                server: awg.example
                port: 51820
                ip: 10.66.0.2/32
                private-key: $key
                public-key: $key
                allowed-ips: 0.0.0.0/0
                amnezia-wg-option:
                  version: 3
                  header-protection-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        """.trimIndent()
        val result = ClashYamlImporter.parse(payload)
        assertTrue(result.entries.isEmpty())
        assertTrue(result.skippedTypes.contains("wireguard"))
    }

    @Test fun clashWireGuardReservedExtensionIsNotSilentlyDropped() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val payload = """
            proxies:
              - name: WG reserved
                type: wireguard
                server: wg.example
                port: 51820
                ip: 10.66.0.2
                private-key: $key
                public-key: $key
                allowed-ips: 0.0.0.0/0
                reserved: [1, 2, 3]
        """.trimIndent()
        val result = ClashYamlImporter.parse(payload)
        assertTrue(result.entries.isEmpty())
        assertTrue(result.skippedTypes.contains("wireguard"))
    }

    @Test fun importsClashTrojanH2AsSingBoxHttpTransport() {
        val payload = """
            proxies:
              - name: Trojan H2
                type: trojan
                server: trojan-h2.example
                port: 443
                password: secret
                tls: true
                network: h2
                h2-opts:
                  path: /gateway
                  headers:
                    Host: front.example
        """.trimIndent()
        val profile = VpnSubscriptionParser.parseDetailed(payload).entries.single().second as TrojanProfile
        assertEquals("http", profile.network)
        assertEquals("/gateway", profile.path)
        assertEquals("front.example", profile.host)
    }

    @Test fun importsShadowsocksSchemeAlias() {
        val profile = VpnShareLinkParser.parse(
            "shadowsocks://aes-128-gcm:secret@ss.example:8388#Alias"
        ) as ShadowsocksProfile
        assertEquals("ss.example", profile.server)
        assertEquals(8388, profile.port)
        assertEquals("Alias", profile.name)
    }

    @Test fun importsShadowsocksSip003PluginFromClashYaml() {
        val payload = """
            proxies:
              - name: SS obfs
                type: ss
                server: ss.example
                port: 8388
                cipher: aes-256-gcm
                password: secret
                plugin: obfs-local
                plugin-opts:
                  mode: tls
                  host: cdn.example
        """.trimIndent()
        val profile = VpnSubscriptionParser.parseDetailed(payload).entries.single().second as ShadowsocksProfile
        assertEquals("obfs-local", profile.plugin)
        assertEquals("mode=tls;host=cdn.example", profile.pluginOptions)
    }

    @Test fun importsHysteriaVariantsFromClashYaml() {
        val payload = """
            proxies:
              - name: Hysteria+
                type: hysteria
                server: hy.example
                port: 443
                auth-str: auth-token
                obfs:
                  type: xplus
                  password: plus-secret
              - name: Hysteria2
                type: hysteria2
                server: hy2.example
                password: hy2-secret
                ports: 443,8443-8445
                hop-interval: 15
                obfs:
                  type: salamander
                  password: hy2-obfs
        """.trimIndent()
        val entries = VpnSubscriptionParser.parseDetailed(payload).entries
        assertEquals(2, entries.size)
        assertEquals(setOf("Hysteria+", "Hysteria2"), entries.map { it.second.protocol }.toSet())
        val hysteria2 = entries.single { it.second is Hysteria2Profile }.second as Hysteria2Profile
        assertEquals(443, hysteria2.port)
        assertEquals(listOf("443:443", "8443:8445"), hysteria2.serverPorts)
        assertEquals("15s", hysteria2.hopInterval)
    }
    @Test fun stripsBomAndKeepsBothProviderNamesWhenDeduplicatingSameEndpoint() {
        val id = "123e4567-e89b-12d3-a456-426614174000"
        val payload = "\uFEFFvless://$id@same.example:443?security=tls#First\n" +
            "vless://$id@same.example:443?security=tls#Renamed"
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(1, parsed.entries.size)
        assertEquals("First", parsed.entries.single().second.name)
        assertEquals(listOf("First", "Renamed"), parsed.groups.map { it.name })
    }

    @Test fun importsSingBoxOutboundJsonArray() {
        val payload = """[
          {"type":"vless","tag":"Array VLESS","server":"array.example","server_port":443,
           "uuid":"123e4567-e89b-12d3-a456-426614174000",
           "tls":{"enabled":true,"server_name":"array.example"}},
          {"type":"trojan","tag":"Array Trojan","server":"trojan-array.example","server_port":443,
           "password":"secret","tls":{"enabled":true,"server_name":"trojan-array.example"}}
        ]"""
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(2, parsed.entries.size)
        assertEquals(setOf("Array VLESS", "Array Trojan"), parsed.entries.map { it.second.name }.toSet())
    }

    @Test fun importsBase64WrappedSingBoxJsonDocument() {
        val json = """{"outbounds":[
          {"type":"vless","tag":"Wrapped JSON","server":"wrapped.example","server_port":443,
           "uuid":"123e4567-e89b-12d3-a456-426614174000",
           "tls":{"enabled":true,"server_name":"wrapped.example"}}
        ]}"""
        val payload = Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray())
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(1, parsed.entries.size)
        assertEquals("Wrapped JSON", parsed.entries.single().second.name)
    }

    @Test fun detectsXrayJsonWhenServiceOutboundComesFirst() {
        val payload = """{
          "outbounds": [
            {"tag":"direct","protocol":"freedom","settings":{}},
            {"tag":"proxy-node","protocol":"vless","settings":{"vnext":[
              {"address":"xray-after-direct.example","port":443,"users":[
                {"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"}
              ]}
            ]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"xray-after-direct.example"}}}
          ]
        }"""
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(1, parsed.entries.size)
        assertEquals("proxy-node", parsed.entries.single().second.name)
        assertEquals("VLESS", parsed.entries.single().second.protocol)
    }

    @Test fun expandsAllXrayVnextServersAndUsersIntoProfiles() {
        val payload = """{
          "outbounds": [
            {"tag":"multi-vless","protocol":"vless","settings":{"vnext":[
              {"address":"first-xray.example","port":443,"users":[
                {"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"},
                {"id":"123e4567-e89b-12d3-a456-426614174001","encryption":"none"}
              ]},
              {"address":"second-xray.example","port":8443,"users":[
                {"id":"123e4567-e89b-12d3-a456-426614174002","encryption":"none"}
              ]}
            ]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"xray.example"}}}
          ]
        }"""
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(3, parsed.entries.size)
        assertEquals(
            setOf("multi-vless-1-1", "multi-vless-1-2", "multi-vless-2-1"),
            parsed.entries.map { it.second.name }.toSet()
        )
    }

    @Test fun importsXrayOutboundJsonArray() {
        val payload = """[
          {"protocol":"vless","tag":"Xray Array","settings":{"vnext":[{"address":"xray.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"xray.example"}}}
        ]"""
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(1, parsed.entries.size)
        assertEquals("Xray Array", parsed.entries.single().second.name)
        assertEquals("VLESS", parsed.entries.single().second.protocol)
    }

    @Test fun mergesDnsAndRoutingPoliciesFromEveryIndependentJsonDocument() {
        val first = """{
          "dns":{"servers":[{"address":"1.1.1.1","domains":["domain:first.example"]}]},
          "outbounds":[
            {"protocol":"vless","tag":"first","settings":{"vnext":[{"address":"first.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174001","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"first.example"}}},
            {"protocol":"freedom","tag":"direct"}
          ],
          "routing":{"rules":[{"type":"field","domain":["domain:first.example"],"outboundTag":"proxy"}]}
        }"""
        val second = """{
          "dns":{"servers":[{"address":"8.8.8.8","domains":["domain:second.example"]}]},
          "outbounds":[
            {"protocol":"vless","tag":"second","settings":{"vnext":[{"address":"second.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174002","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"second.example"}}},
            {"protocol":"freedom","tag":"direct"}
          ],
          "routing":{"rules":[{"type":"field","domain":["domain:second.example"],"outboundTag":"direct"}]}
        }"""
        val parsed = VpnSubscriptionParser.parseDetailed("[$first,$second]")
        assertEquals(2, parsed.entries.size)

        val policy = org.json.JSONObject(parsed.runtimePolicy!!)
        val dns = policy.getJSONObject("dns")
        val servers = dns.getJSONArray("servers")
        assertEquals(2, servers.length())
        val serverTags = (0 until servers.length()).map { servers.getJSONObject(it).getString("tag") }.toSet()
        assertEquals(setOf("xray-dns-0", "xray-dns-0-2"), serverTags)

        val dnsRules = dns.getJSONArray("rules")
        assertEquals(2, dnsRules.length())
        val referencedDnsTags = (0 until dnsRules.length())
            .map { dnsRules.getJSONObject(it).getString("server") }.toSet()
        assertEquals(serverTags, referencedDnsTags)

        val routeRules = policy.getJSONArray("route_rules")
        assertEquals(2, routeRules.length())
        assertEquals("first.example", routeRules.getJSONObject(0).getJSONArray("domain_suffix").getString(0))
        assertEquals("second.example", routeRules.getJSONObject(1).getJSONArray("domain_suffix").getString(0))
    }

    @Test fun importsArrayOfIndependentSingBoxAndXrayDocuments() {
        val payload = """[
          {"outbounds":[
            {"type":"vless","tag":"Sing-box document","server":"sb-doc.example","server_port":443,
             "uuid":"123e4567-e89b-12d3-a456-426614174001",
             "tls":{"enabled":true,"server_name":"sb-doc.example"}}
          ]},
          {"outbounds":[
            {"protocol":"vless","tag":"Xray document","settings":{"vnext":[{"address":"xr-doc.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174002","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"xr-doc.example"}}}
          ]}
        ]"""
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(2, parsed.entries.size)
        assertEquals(setOf("Sing-box document", "Xray document"), parsed.entries.map { it.second.name }.toSet())
    }

    @Test fun importsJsoncAndKeepsCommentMarkersInsideStrings() {
        val payload = """{
          // provider note
          "outbounds": [
            {
              "type": "vless",
              "tag": "JSONC https://node.example/#fragment",
              "server": "jsonc.example",
              "server_port": 443,
              "uuid": "123e4567-e89b-12d3-a456-426614174000",
              "tls": { "enabled": true, "server_name": "jsonc.example" } /* inline note */
            }
          ]
          # trailing JSONC comment
        }"""
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(1, parsed.entries.size)
        assertEquals("JSONC https://node.example/#fragment", parsed.entries.single().second.name)
    }

    @Test fun importsUrlSafeUnpaddedBase64Subscription() {
        val text = "trojan://pw@trojan.example:443#node"
        val payload = Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())
        val entries = VpnSubscriptionParser.parseEntries(payload)
        assertEquals(1, entries.size)
        assertEquals("Trojan", entries.single().second.protocol)
    }


    @Test fun importsAmneziaVpnLinkWithPlainBase64Json() {
        val privateKey = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        val publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
        val ini = "[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $publicKey\nEndpoint = 198.51.100.10:51820\nAllowedIPs = 0.0.0.0/0"
        val json = """{"description":"Paid Amnezia","defaultContainer":"awg","containers":[{"container":"awg","awg":{"last_config":{"config":${org.json.JSONObject.quote(ini)}}}}]}"""
        val link = "vpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray())
        val entries = VpnSubscriptionParser.parseEntries(link)
        assertEquals(1, entries.size)
        assertEquals("WireGuard", entries.single().second.protocol)
        assertEquals("Paid Amnezia", entries.single().second.name)
        assertEquals(entries.single().second.identity, VpnSubscriptionParser.parseEntries("""{"servers":[{"link":"$link"}]}""").single().second.identity)
    }

    @Test fun importsEveryAmneziaContainerFromQCompressVpnLink() {
        val privateKey = Base64.getEncoder().encodeToString(ByteArray(32) { 3 })
        val publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { 4 })
        fun config(endpoint: String) = "[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $publicKey\nEndpoint = $endpoint\nAllowedIPs = 0.0.0.0/0"
        val first = org.json.JSONObject().put("container", "awg").put("awg",
            org.json.JSONObject().put("last_config", org.json.JSONObject().put("config", config("198.51.100.11:51820"))))
        val second = org.json.JSONObject().put("container", "wireguard").put("wireguard",
            org.json.JSONObject().put("last_config", org.json.JSONObject().put("config", config("198.51.100.12:51820"))))
        val json = org.json.JSONObject().put("description", "Premium profile")
            .put("defaultContainer", "awg")
            .put("containers", org.json.JSONArray().put(first).put(second)).toString().toByteArray()
        val compressed = java.io.ByteArrayOutputStream().use { output ->
            output.write(java.nio.ByteBuffer.allocate(4).putInt(json.size).array())
            java.util.zip.DeflaterOutputStream(output).use { it.write(json) }
            output.toByteArray()
        }
        val link = "vpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(compressed)
        val entries = VpnSubscriptionParser.parseEntries(link)
        assertEquals(2, entries.size)
        assertEquals(setOf("Premium profile", "Premium profile wireguard"), entries.map { it.second.name }.toSet())
    }


    @Test fun importsAllPeersFromAmneziaVpnLinkContainer() {
        val privateKey = Base64.getEncoder().encodeToString(ByteArray(32) { 5 })
        val publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { 6 })
        val ini = """
            [Interface]
            PrivateKey = $privateKey
            Address = 10.0.0.2/32
            Jc = 4
            H1 = 1234567890
            [Peer]
            PublicKey = $publicKey
            Endpoint = 198.51.100.21:51820
            AllowedIPs = 0.0.0.0/0
            [Peer]
            PublicKey = $publicKey
            Endpoint = 198.51.100.22:51821
            AllowedIPs = 10.0.0.0/8
        """.trimIndent()
        val json = """{"description":"Multi-peer AWG","containers":[{"container":"awg","awg":{"last_config":{"config":${org.json.JSONObject.quote(ini)}}}}]}"""
        val link = "vpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray())
        val entries = VpnSubscriptionParser.parseEntries(link)
        assertEquals(2, entries.size)
        val profiles = entries.map { it.second as WireGuardProfile }
        assertEquals(setOf("198.51.100.21", "198.51.100.22"), profiles.map { it.server }.toSet())
        assertEquals(setOf("Multi-peer AWG · 1", "Multi-peer AWG · 2"), profiles.map { it.name }.toSet())
        profiles.forEach { profile ->
            assertEquals("4", profile.amneziaOptions["jc"])
            assertEquals("1234567890", profile.amneziaOptions["h1"])
        }
    }

    @Test fun keepsProviderPlaceholderVlessEndpointAsImportedProfile() {
        val payload = "vless://123e4567-e89b-12d3-a456-426614174000@0.0.0.0:1?security=tls#Provider%20notice"
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(1, parsed.entries.size)
        val profile = parsed.entries.single().second as VlessVpnProfile
        assertEquals("0.0.0.0", profile.server)
        assertEquals(1, profile.port)
        assertEquals("Provider notice", profile.name)
    }


    @Test fun importsClashDnsBracketedIpv6AddressAndPort() {
        val payload = """
            proxies:
              - name: VLESS
                type: vless
                server: vless.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                tls: true
            dns:
              enable: true
              nameserver:
                - "[2001:db8::1]:5353"
        """.trimIndent()
        val policy = VpnSubscriptionParser.parseDetailed(payload).runtimePolicy
        assertNotNull(policy)
        val dns = org.json.JSONObject(policy!!).getJSONObject("dns")
        val server = dns.getJSONArray("servers").getJSONObject(0)
        assertEquals("2001:db8::1", server.getString("server"))
        assertEquals(5353, server.getInt("server_port"))
    }

    @Test fun diagnosticsReportNestedBase64LayersWithoutExposingNodeData() {
        val secretLink = "vless://123e4567-e89b-12d3-a456-426614174000@private.example:443?security=tls#private-name"
        val once = Base64.getEncoder().encodeToString(secretLink.toByteArray())
        val twice = Base64.getEncoder().encodeToString(once.toByteArray())
        val layers = VpnSubscriptionParser.diagnosticLayers(twice)
        assertEquals(3, layers.size)
        assertTrue(layers[0].contains("schemes=none"))
        assertTrue(layers[1].contains("schemes=none"))
        assertTrue(layers[2].contains("vless:1"))
        assertFalse(layers.joinToString().contains("private.example"))
        assertFalse(layers.joinToString().contains("private-name"))
    }


    @Test fun importsHappMetadataBeforeDecodingBase64Body() {
        val link = "vless://123e4567-e89b-12d3-a456-426614174000@lte.example:443?security=tls#LTE%20Europe?serverDescription=U29tZSBkZXNj"
        val encoded = Base64.getEncoder().encodeToString(link.toByteArray())
        val payload = """
            #profile-title: base64:VGVzdCBzdWJzY3JpcHRpb24=
            #announce: Maintenance notice
            happ://routing/off
            $encoded
        """.trimIndent()

        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(1, parsed.entries.size)
        assertEquals("LTE Europe", parsed.entries.single().second.name)
        assertEquals("Test subscription", parsed.metadata["profile-title"])
        assertEquals("Maintenance notice", parsed.metadata["announce"])
        assertEquals(listOf("happ://routing/off"), parsed.routingLinks)
    }

    @Test fun importsVmessRemarksAsDisplayName() {
        val json = """{"ps":"LTE Germany","add":"lte.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"net":"tcp"}"""
        val link = "vmess://" + Base64.getEncoder().withoutPadding().encodeToString(json.toByteArray())
        val profile = VpnShareLinkParser.parse(link)
        assertEquals("LTE Germany", profile.name)
    }


    @Test fun keepsHappServerDescriptionSeparateFromGenericProxyName() {
        val link = "vless://123e4567-e89b-12d3-a456-426614174000@lte.example:443?security=tls#Proxy?serverDescription=TFRF"
        val profile = VlessUriParser.parse(link)
        // Happ's serverDescription is the useful visible label when the fragment is generic.
        assertEquals("LTE", profile.name)
        assertEquals("LTE", profile.description)
    }

    @Test fun preservesEscapedQueryValuesInsideRawIncyWrappedUris() {
        val raw = "vless://123e4567-e89b-12d3-a456-426614174000@node.example:443?type=ws&path=%2Fa%3Fb%3D1%26c%3D2#Node"
        assertEquals(raw, VpnSubscriptionParser.normalizeImportSource("incy://add/$raw"))
        val encoded = "https%3A%2F%2Fsub.example%2Flist%3Ftoken%3Da%252Bb%2526c"
        assertEquals(
            "https://sub.example/list?token=a%2Bb%26c",
            VpnSubscriptionParser.normalizeImportSource("incy://add/$encoded")
        )
    }

    @Test fun resolvesPublicHappAndIncyImportWrappers() {
        assertEquals(
            "https://sub.example/path?a=one+two",
            VpnSubscriptionParser.normalizeImportSource("happ://add/https://sub.example/path?a=one+two")
        )
        assertEquals(
            "https://sub.example/abc",
            VpnSubscriptionParser.normalizeImportSource("incy://import/https://sub.example/abc")
        )
        val profileLink = "vless://123e4567-e89b-12d3-a456-426614174000@node.example:443?security=tls#Node"
        assertEquals(profileLink, VpnSubscriptionParser.normalizeImportSource("incy://add/$profileLink"))
    }

    @Test fun resolvesBase64IncyImportPayload() {
        val config = "[Interface]\\nPrivateKey = test\\n[Peer]\\nPublicKey = test\\nEndpoint = node.example:51820"
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(config.toByteArray())
        assertEquals(config, VpnSubscriptionParser.normalizeImportSource("incy://import/$encoded"))
    }

    @Test fun doesNotSilentlyAcceptProviderEncryptedLinks() {
        val error = runCatching {
            VpnSubscriptionParser.normalizeImportSource("incy://crypt1/opaque-payload")
        }.exceptionOrNull()
        assertTrue(error?.message.orEmpty().contains("Зашифрованная ссылка"))
    }


    @Test fun importsClashYamlLargerThanTwoMegabytes() {
        val yaml = """
            proxies:
              - name: Large subscription node
                type: vless
                server: large.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                tls: true
        """.trimIndent() + "\n# " + "x".repeat(2 * 1024 * 1024)
        val parsed = VpnSubscriptionParser.parseDetailed(yaml)
        assertEquals(1, parsed.entries.size)
        assertEquals("Large subscription node", parsed.entries.single().second.name)
    }


    @Test fun reportsUnsupportedClashProxyTypesInsteadOfSilentlyDroppingThem() {
        val yaml = """
            proxies:
              - name: Supported VLESS
                type: vless
                server: supported.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                tls: true
              - name: Unsupported node
                type: snell
                server: unsupported.example
                port: 443
                psk: secret
                version: 3
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(yaml)
        assertEquals(1, parsed.entries.size)
        assertTrue(parsed.skippedTypes.contains("snell"))
    }


    @Test fun splitsConcatenatedAmneziaWgUrisWithoutMatchingAwgSuffix() {
        val privateKey = Base64.getEncoder().encodeToString(ByteArray(32) { 7 })
        val publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { 8 })
        fun link(endpoint: String, name: String): String {
            val config = "[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n" +
                "[Peer]\nPublicKey = $publicKey\nEndpoint = $endpoint\nAllowedIPs = 0.0.0.0/0"
            val encoded = Base64.getEncoder().withoutPadding().encodeToString(config.toByteArray())
            return "amneziawg://$encoded#$name"
        }
        val entries = VpnSubscriptionParser.parseEntries(
            link("one.example:51820", "First") + link("two.example:51821", "Second")
        )
        assertEquals(2, entries.size)
        assertEquals(setOf("one.example", "two.example"), entries.map { it.second.server }.toSet())
    }

    @Test fun diagnosticSchemeScannerDoesNotIncludeConcatenatedFragmentNames() {
        val uuid = "123e4567-e89b-12d3-a456-426614174000"
        val payload = "vless://$uuid@one.example:443#private-name" +
            "vless://$uuid@two.example:443#Second"
        val schemes = VpnSubscriptionParser.countUriSchemes(payload)
        assertEquals(2, schemes["vless"])
        assertFalse(schemes.keys.any { it.contains("private-name") })
        assertEquals(1, VpnSubscriptionParser.countUriSchemes("snell://node.example:443").getValue("snell"))
    }

    @Test fun reportsUnknownShareUriSchemesWithoutDiscardingSupportedNodes() {
        val supported = "vless://123e4567-e89b-12d3-a456-426614174000@node.example:443?security=tls#Node"
        val payload = supported + "\\n" + "snell://secret@unknown.example:443#Unknown"
        val parsed = VpnSubscriptionParser.parseDetailed(payload)
        assertEquals(1, parsed.entries.size)
        assertTrue(parsed.skippedTypes.contains("uri:snell:1"))
    }


    @Test
    fun runtimePolicyIsAppliedToNonVlessProtocolConfigs() {
        val uuid = "123e4567-e89b-12d3-a456-426614174000"
        val profiles = listOf(
            VmessProfile(
                uuid, "vmess.example", 443, "VMess", 0, "auto", "tcp",
                true, "vmess.example", null, null, null, null, emptyList()
            ),
            TrojanProfile(
                "test-password", "trojan.example", 443, "Trojan",
                "trojan.example", null, "tcp", null, null, null,
                emptyList(), false
            )
        )
        val policy = org.json.JSONObject()
            .put("route_rules", org.json.JSONArray().put(
                org.json.JSONObject()
                    .put("domain_suffix", org.json.JSONArray().put("policy.example"))
                    .put("action", "route")
                    .put("outbound", "direct")
            )).toString()

        profiles.forEach { profile ->
            val config = org.json.JSONObject(
                com.vento.vpn.core.protocol.ProtocolSingBoxConfig.create(profile, runtimePolicy = policy)
            )
            val rules = config.getJSONObject("route").getJSONArray("rules")
            assertTrue(
                "Runtime policy missing for ${profile.protocol}",
                (0 until rules.length()).any { index ->
                    rules.getJSONObject(index).optJSONArray("domain_suffix")
                        ?.optString(0) == "policy.example"
                }
            )
        }
    }


    @Test fun subscriptionDnsRejectsPrivateAndReservedIpv4Ranges() {
        listOf(
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.9",          // conservatively block the special-purpose /24
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1"
        ).forEach { host ->
            assertFalse("$host must not be accepted", isPublicInternetAddress(java.net.InetAddress.getByName(host)))
        }
        listOf(
            "1.1.1.1",
            "8.8.8.8",
            "192.31.196.1",       // globally reachable AS112-v4
            "192.52.193.1",       // globally reachable AMT
            "192.175.48.1"        // globally reachable AS112-v4
        ).forEach { host ->
            assertTrue("$host must remain allowed", isPublicInternetAddress(java.net.InetAddress.getByName(host)))
        }
    }

    @Test fun subscriptionDnsRejectsSpecialPurposeIpv6WithoutBlockingOrdinaryGlobalUnicast() {
        listOf(
            "2001:0000::1",       // IETF protocol assignments
            "2001:0001::4",       // unallocated IETF protocol assignment
            "2001:0100::1",       // unallocated IETF protocol assignment
            "2001:1f::1",          // immediately before ORCHIDv2 /28
            "2001:40::1",          // immediately after Drone Remote ID /28
            "2001:0002::1",       // benchmarking
            "2001:0010::1",       // deprecated ORCHID
            "2001:db8::1",        // documentation
            "2002:c000:0201::1",  // 6to4
            "3fff::1",            // documentation
            "5f00::1"             // SRv6 SIDs
        ).forEach { host ->
            assertFalse("$host must not be accepted", isPublicInternetAddress(java.net.InetAddress.getByName(host)))
        }
        listOf(
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2a00:1450:4001::1",
            "2001:1::1",          // PCP anycast
            "2001:1::2",          // TURN anycast
            "2001:1::3",          // DNS-SD anycast
            "2001:3::1",          // AMT
            "2001:4:112::1",      // AS112-v6
            "2001:20::1",         // ORCHIDv2
            "2001:2f::1",         // last address block in ORCHIDv2 /28
            "2001:30::1",         // Drone Remote ID DETs
            "2001:3f::1"          // last address block in Drone Remote ID /28
        ).forEach { host ->
            assertTrue("$host must remain allowed", isPublicInternetAddress(java.net.InetAddress.getByName(host)))
        }
    }

}
