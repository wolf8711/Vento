package com.vento.vpn.core.protocol

import com.vento.vpn.core.profile.*
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.routing.AppRoutingMode
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class ProtocolSingBoxConfigTest {
    private fun vmess(json: String) = "vmess://" + Base64.getEncoder().withoutPadding()
        .encodeToString(json.toByteArray(Charsets.UTF_8))

    @Test fun vmessOutboundUsesSingBoxFields() {
        val profile = VpnShareLinkParser.parse(vmess(
            """{"ps":"VMess","add":"vmess.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"scy":"auto","net":"ws","host":"cdn.example","path":"/ws","tls":"tls","sni":"vmess.example"}"""
        ))
        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("vmess", outbound.getString("type"))
        assertEquals("123e4567-e89b-12d3-a456-426614174000", outbound.getString("uuid"))
        assertEquals("cdn.example", outbound.getJSONObject("transport").getJSONObject("headers").getString("Host"))
        assertEquals("vmess.example", outbound.getJSONObject("tls").getString("server_name"))
    }

    @Test fun dnsIpStrategyIsAppliedToSingBoxConfig() {
        val profile = VpnShareLinkParser.parse(vmess(
            """{"ps":"VMess","add":"vmess.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"scy":"auto","net":"tcp","tls":"tls"}"""
        ))
        val config = JSONObject(ProtocolSingBoxConfig.create(
            profile, fullRoute = true, dnsStrategy = "ipv6_only"
        ))
        assertEquals("ipv6_only", config.getJSONObject("dns").getString("strategy"))
    }

    @Test fun quicRejectAddsUdp443RuleAndCustomTunMtuIsApplied() {
        val profile = VpnShareLinkParser.parse(vmess(
            """{"ps":"VMess","add":"vmess.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"scy":"auto","net":"tcp","tls":"tls"}"""
        ))
        val rejectConfig = JSONObject(ProtocolSingBoxConfig.create(
            profile, fullRoute = true, tunMtu = 1380, quicProcessing = "reject"
        ))
        val tun = rejectConfig.getJSONArray("inbounds").getJSONObject(0)
        assertEquals(1380, tun.getInt("mtu"))
        val rules = rejectConfig.getJSONObject("route").getJSONArray("rules")
        assertEquals("udp", rules.getJSONObject(0).getString("network"))
        assertEquals(443, rules.getJSONObject(0).getJSONArray("port").getInt(0))
        assertEquals("reject", rules.getJSONObject(0).getString("action"))

        val allowConfig = JSONObject(ProtocolSingBoxConfig.create(
            profile, fullRoute = true, quicProcessing = "allow"
        ))
        assertFalse(allowConfig.getJSONObject("route").has("rules"))
    }

    @Test fun trojanOutboundUsesPasswordAndTls() {
        val profile = VpnShareLinkParser.parse(
            "trojan://secret@trojan.example:443?type=ws&sni=front.example&host=cdn.example&path=%2Fedge"
        )
        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("trojan", outbound.getString("type"))
        assertEquals("secret", outbound.getString("password"))
        assertEquals("front.example", outbound.getJSONObject("tls").getString("server_name"))
        assertEquals("/edge", outbound.getJSONObject("transport").getString("path"))
    }


    @Test fun cidrRulesAreIncludedForVlessAndAddedProtocols() {
        val routing = AppRoutingSettings(
            directCidrs = listOf("192.168.0.0/16"),
            proxyCidrs = listOf("10.0.0.0/8", "2001:db8::/32")
        )
        val vless = VpnShareLinkParser.parse(
            "vless://123e4567-e89b-12d3-a456-426614174000@example.org:443?security=tls"
        )
        val vlessRules = JSONObject(ProtocolSingBoxConfig.create(vless, fullRoute = true, appRouting = routing))
            .getJSONObject("route").getJSONArray("rules")
        assertEquals("direct", vlessRules.getJSONObject(0).getString("outbound"))
        assertEquals("proxy", vlessRules.getJSONObject(1).getString("outbound"))

        val vmess = VpnShareLinkParser.parse(vmess(
            """{"ps":"VMess","add":"vmess.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"scy":"auto","net":"tcp","tls":"tls"}"""
        ))
        val vmessRules = JSONObject(ProtocolSingBoxConfig.create(vmess, fullRoute = true, appRouting = routing))
            .getJSONObject("route").getJSONArray("rules")
        assertEquals("192.168.0.0/16", vmessRules.getJSONObject(0).getJSONArray("ip_cidr").getString(0))
        assertEquals("proxy", vmessRules.getJSONObject(1).getString("outbound"))
    }


    @Test fun importedRuntimePolicyIsAppliedToAddedProtocolConfigs() {
        val profile = VpnShareLinkParser.parse(vmess(
            """{"ps":"VMess","add":"vmess.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"scy":"auto","net":"tcp","tls":"tls"}"""
        ))
        val runtimePolicy = """{
            "dns":{
                "servers":[{"type":"https","tag":"clash-dns-0","server":"1.1.1.1","server_port":443,"path":"/dns-query","tls":{"enabled":true,"server_name":"cloudflare-dns.com"},"detour":"proxy"}],
                "final":"clash-dns-0",
                "strategy":"ipv4_only"
            },
            "route_rules":[
                {"domain_suffix":["direct.example"],"action":"route","outbound":"direct"},
                {"domain_suffix":["blocked.example"],"action":"reject"}
            ]
        }"""
        val config = JSONObject(ProtocolSingBoxConfig.create(profile, fullRoute = true, runtimePolicy = runtimePolicy))
        val dns = config.getJSONObject("dns")
        assertEquals("clash-dns-0", dns.getString("final"))
        assertEquals("ipv4_only", dns.getString("strategy"))
        assertTrue((0 until dns.getJSONArray("servers").length()).any {
            dns.getJSONArray("servers").getJSONObject(it).optString("tag") == "clash-dns-0"
        })
        val rules = config.getJSONObject("route").getJSONArray("rules")
        assertEquals("sniff", rules.getJSONObject(0).getString("action"))
        assertEquals("direct", rules.getJSONObject(1).getString("outbound"))
        assertEquals("reject", rules.getJSONObject(2).getString("action"))
        assertEquals("proxy", config.getJSONObject("route").getString("final"))
    }

    @Test fun shadowsocksOutboundUsesMethodAndPassword() {
        val profile = VpnShareLinkParser.parse(
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@ss.example:8388#SS"
        )
        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("shadowsocks", outbound.getString("type"))
        assertEquals("aes-256-gcm", outbound.getString("method"))
        assertEquals("password", outbound.getString("password"))
        assertFalse(profile.toString().contains("password"))
    }

    @Test fun shadowsocksSip003PluginIsImportedAndPassedToCore() {
        val profile = VpnShareLinkParser.parse(
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@ss.example:8388?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.example#SS"
        ) as ShadowsocksProfile
        assertEquals("obfs-local", profile.plugin)
        assertEquals("obfs=tls;obfs-host=cdn.example", profile.pluginOptions)
        val outbound = JSONObject(ProtocolSingBoxConfig.create(profile))
            .getJSONArray("outbounds").getJSONObject(0)
        assertEquals("obfs-local", outbound.getString("plugin"))
        assertEquals("obfs=tls;obfs-host=cdn.example", outbound.getString("plugin_opts"))
    }

    @Test fun shadowsocksRejectsUnknownSip003Plugin() {
        assertThrows(VpnShareLinkParseException::class.java) {
            VpnShareLinkParser.parse(
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@ss.example:8388?plugin=kcptun"
            )
        }
    }

    @Test fun xrayHysteriaPlusIsImportedButRejectedByUnsupportedRuntime() {
        val profile = VpnShareLinkParser.parse(
            "hysteria://auth-token@hy.example:443?obfs=xplus&obfsParam=obfs-secret&peer=front.example&alpn=h3"
        )
        assertEquals("Hysteria+", profile.protocol)
        val error = runCatching { ProtocolSingBoxConfig.create(profile) }.exceptionOrNull()
        assertNotNull(error)
        assertTrue(error!!.message.orEmpty().contains("xplus"))
        assertTrue(error.message.orEmpty().contains("не поддерживается"))
        assertFalse(profile.toString().contains("auth-token"))
        assertFalse(profile.toString().contains("obfs-secret"))
    }

    @Test fun hysteria2OutboundPreservesPasswordTlsAndObfuscation() {
        val profile = VpnShareLinkParser.parse(
            "hysteria2://hy2-secret@hy2.example:443?obfs=salamander&obfs-password=obfs-secret&sni=hy2-front.example"
        )
        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("hysteria2", outbound.getString("type"))
        assertEquals("hy2-secret", outbound.getString("password"))
        assertEquals("hy2-front.example", outbound.getJSONObject("tls").getString("server_name"))
        assertEquals("salamander", outbound.getJSONObject("obfs").getString("type"))
        assertEquals("obfs-secret", outbound.getJSONObject("obfs").getString("password"))
        assertFalse(profile.toString().contains("hy2-secret"))
        assertFalse(profile.toString().contains("obfs-secret"))
    }

    @Test fun hysteria2PortHoppingIsImportedFromQueryAndAuthority() {
        val queryProfile = VpnShareLinkParser.parse(
            "hy2://hy2-secret@hy2.example:443?mport=443,8443-8445&mportHopInt=15&sni=front.example"
        ) as Hysteria2Profile
        assertEquals(443, queryProfile.port)
        assertEquals(listOf("443:443", "8443:8445"), queryProfile.serverPorts)
        assertEquals("15s", queryProfile.hopInterval)
        val queryOutbound = JSONObject(ProtocolSingBoxConfig.create(queryProfile))
            .getJSONArray("outbounds").getJSONObject(0)
        assertFalse(queryOutbound.has("server_port"))
        assertEquals("443:443", queryOutbound.getJSONArray("server_ports").getString(0))
        assertEquals("8443:8445", queryOutbound.getJSONArray("server_ports").getString(1))
        assertEquals("15s", queryOutbound.getString("hop_interval"))
        assertEquals("front.example", queryOutbound.getJSONObject("tls").getString("server_name"))

        val authorityProfile = VpnShareLinkParser.parse(
            "hysteria2://secret@[2001:db8::1]:443,8443-8445?obfs=salamander&obfs-password=key"
        ) as Hysteria2Profile
        assertEquals("2001:db8::1", authorityProfile.server)
        assertEquals(443, authorityProfile.port)
        assertEquals(listOf("443:443", "8443:8445"), authorityProfile.serverPorts)
        val authorityOutbound = JSONObject(ProtocolSingBoxConfig.create(authorityProfile))
            .getJSONArray("outbounds").getJSONObject(0)
        assertEquals("salamander", authorityOutbound.getJSONObject("obfs").getString("type"))
    }

    @Test fun hysteria2RejectsInvalidPortHoppingRangesAndIntervals() {
        assertThrows(VpnShareLinkParseException::class.java) {
            VpnShareLinkParser.parse("hy2://secret@hy2.example:443?mport=443,70000")
        }
        assertThrows(VpnShareLinkParseException::class.java) {
            VpnShareLinkParser.parse("hy2://secret@hy2.example:443?mportHopInt=0")
        }
        assertThrows(VpnShareLinkParseException::class.java) {
            VpnShareLinkParser.parse("hy2://secret@hy2.example:443?mport=443-invalid")
        }
    }

    @Test fun tuicOutboundPreservesCredentialsAndTransportSettings() {
        val profile = VpnShareLinkParser.parse(
            "tuic://123e4567-e89b-12d3-a456-426614174000:tuic-secret@tuic.example:443?congestion_control=bbr&udp_relay_mode=native&sni=tuic-front.example"
        )
        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("tuic", outbound.getString("type"))
        assertEquals("123e4567-e89b-12d3-a456-426614174000", outbound.getString("uuid"))
        assertEquals("tuic-secret", outbound.getString("password"))
        assertEquals("bbr", outbound.getString("congestion_control"))
        assertEquals("native", outbound.getString("udp_relay_mode"))
        assertEquals("tuic-front.example", outbound.getJSONObject("tls").getString("server_name"))
        assertFalse(profile.toString().contains("tuic-secret"))
    }

    @Test fun tuicRejectsInvalidUuidAndUnsupportedQuicModes() {
        assertThrows(VpnShareLinkParseException::class.java) {
            VpnShareLinkParser.parse("tuic://not-a-uuid:secret@tuic.example:443")
        }
        assertThrows(VpnShareLinkParseException::class.java) {
            VpnShareLinkParser.parse("tuic://123e4567-e89b-12d3-a456-426614174000:secret@tuic.example:443?congestion_control=reno")
        }
        assertThrows(VpnShareLinkParseException::class.java) {
            VpnShareLinkParser.parse("tuic://123e4567-e89b-12d3-a456-426614174000:secret@tuic.example:443?udp_relay_mode=udp")
        }
    }

    @Test fun extendedProtocolTlsVerificationIsNotDisabledByDefault() {
        val links = listOf(
            "trojan://secret@trojan.example:443",
            "hysteria://auth@hy.example:443",
            "hysteria2://secret@hy2.example:443",
            "tuic://123e4567-e89b-12d3-a456-426614174000:secret@tuic.example:443"
        )
        links.forEach { link ->
            val outbound = JSONObject(ProtocolSingBoxConfig.create(VpnShareLinkParser.parse(link)))
                .getJSONArray("outbounds").getJSONObject(0)
            assertFalse("TLS insecure must remain false for $link",
                outbound.getJSONObject("tls").optBoolean("insecure", false))
        }
    }

    private val wireGuardConfig = """
        # Vento test profile
        [Interface]
        PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        Address = 10.66.0.2/32, fd00::2/128
        DNS = 1.1.1.1, 9.9.9.9
        MTU = 1380

        [Peer]
        PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        PresharedKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
        Endpoint = [2001:db8::1]:51820
        AllowedIPs = 0.0.0.0/0, ::/0
        PersistentKeepalive = 25
    """.trimIndent()

    @Test fun scopedAppRoutingStackAndPackageSetsAreExactAcrossProtocolFamilies() {
        val profiles = listOf(
            VpnShareLinkParser.parse("vless://123e4567-e89b-12d3-a456-426614174000@example.org:443?security=tls"),
            VpnShareLinkParser.parse(vmess(
                """{"ps":"VMess","add":"vmess.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"scy":"auto","net":"tcp","tls":"tls"}"""
            )),
            VpnShareLinkParser.parse(wireGuardConfig)
        )
        val packages = setOf("com.example.z", "com.example.a")
        for (profile in profiles) {
            fun tun(mode: AppRoutingMode, selected: Set<String>) = JSONObject(
                ProtocolSingBoxConfig.create(profile, fullRoute = true,
                    appRouting = AppRoutingSettings(mode = mode, packages = selected))
            ).getJSONArray("inbounds").getJSONObject(0)
            for ((mode, field, other) in listOf(
                Triple(AppRoutingMode.INCLUDE, "include_package", "exclude_package"),
                Triple(AppRoutingMode.EXCLUDE, "exclude_package", "include_package")
            )) {
                val scoped = tun(mode, packages)
                assertEquals("gvisor", scoped.getString("stack"))
                assertEquals("""["com.example.a","com.example.z"]""", scoped.getJSONArray(field).toString())
                assertFalse(scoped.has(other))
                assertTrue(scoped.getBoolean("auto_route"))
            }
            for (unscoped in listOf(tun(AppRoutingMode.ALL, packages), tun(AppRoutingMode.EXCLUDE, emptySet()))) {
                assertFalse(unscoped.has("stack"))
                assertFalse(unscoped.has("include_package"))
                assertFalse(unscoped.has("exclude_package"))
            }
        }
    }

    @Test fun wireGuardConfigImportsAndBuildsModernEndpoint() {
        val profile = VpnShareLinkParser.parse(wireGuardConfig) as WireGuardProfile
        assertEquals("2001:db8::1", profile.server)
        assertEquals(51820, profile.port)
        assertEquals(listOf("10.66.0.2/32", "fd00::2/128"), profile.addresses)
        assertEquals(listOf("1.1.1.1", "9.9.9.9"), profile.dns)
        assertFalse(profile.toString().contains("AAAAAAAA"))

        val config = JSONObject(ProtocolSingBoxConfig.create(profile, fullRoute = true))
        SingBoxConfigValidator.requireValid(config.toString())
        val export = JSONObject(exportProfileJson(listOf(profile)))
        assertEquals(1, export.getJSONArray("endpoints").length())
        assertEquals("wireguard", export.getJSONArray("endpoints").getJSONObject(0).getString("type"))
        val endpoint = config.getJSONArray("endpoints").getJSONObject(0)
        assertEquals("wireguard", endpoint.getString("type"))
        assertEquals("proxy", endpoint.getString("tag"))
        assertEquals("bootstrap-dns", endpoint.getString("domain_resolver"))
        assertEquals(profile.privateKey, endpoint.getString("private_key"))
        assertEquals("local", config.getJSONObject("dns").getJSONArray("servers").getJSONObject(0).getString("type"))
        val peer = endpoint.getJSONArray("peers").getJSONObject(0)
        assertEquals("2001:db8::1", peer.getString("address"))
        assertEquals(51820, peer.getInt("port"))
        assertEquals(25, peer.getInt("persistent_keepalive_interval"))
        assertEquals("proxy", config.getJSONObject("route").getString("final"))
        assertFalse(config.has("outbounds") && config.getJSONArray("outbounds").toString().contains("\"type\":\"wireguard\""))
    }

    @Test fun incompleteOrUnroutedEndpointCannotStandInForAProxy() {
        val profile = VpnShareLinkParser.parse(wireGuardConfig)
        val config = JSONObject(ProtocolSingBoxConfig.create(profile, fullRoute = true))
        config.getJSONObject("route").put("final", "direct")
        assertFalse(SingBoxConfigValidator.validate(config.toString()).ok)
        config.getJSONObject("route").put("final", "proxy")
        config.getJSONArray("endpoints").getJSONObject(0).remove("peers")
        assertFalse(SingBoxConfigValidator.validate(config.toString()).ok)
    }

    @Test fun wireGuardWithoutProfileDnsUsesReachableRemoteDnsFallback() {
        val noDns = wireGuardConfig.replace("DNS = 1.1.1.1, 9.9.9.9\n", "")
        val config = JSONObject(ProtocolSingBoxConfig.create(
            VpnShareLinkParser.parse(noDns) as WireGuardProfile,
            fullRoute = true
        ))
        val dns = config.getJSONObject("dns")
        assertEquals("remote-dns", dns.getString("final"))
        val servers = dns.getJSONArray("servers")
        assertTrue((0 until servers.length()).any { index ->
            servers.getJSONObject(index).optString("tag") == "remote-dns"
        })
    }

    @Test fun wireGuardDnsFromInterfaceIsAppliedToSingBoxResolver() {
        val withCloudflareDns = wireGuardConfig.replace(
            "DNS = 1.1.1.1, 9.9.9.9",
            "DNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001"
        )
        val profile = VpnShareLinkParser.parse(withCloudflareDns) as WireGuardProfile
        val dns = JSONObject(ProtocolSingBoxConfig.create(profile, fullRoute = true))
            .getJSONObject("dns")
        assertEquals("wg-dns-0", dns.getString("final"))
        val servers = dns.getJSONArray("servers")
        val profileServers = (0 until servers.length())
            .map { servers.getJSONObject(it) }
            .filter { it.optString("tag").startsWith("wg-dns-") }
        assertEquals(
            listOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
            profileServers.map { it.getString("server") }
        )
        assertTrue(profileServers.all { it.getString("type") == "udp" })
        assertTrue(profileServers.all { it.getString("detour") == "proxy" })
    }

    @Test fun amneziaWireGuardAcceptsStandardHeaderTypeValuesOneThroughFour() {
        val awg = wireGuardConfig.replace("MTU = 1380", """MTU = 1280
        Jc = 10
        Jmin = 780
        Jmax = 992
        H1 = 1
        H2 = 2
        H3 = 3
        H4 = 4
        I1 = <b 0x01020304>""")
        val profile = VpnShareLinkParser.parse(awg) as WireGuardProfile
        assertEquals("1", profile.amneziaOptions["h1"])
        assertEquals("2", profile.amneziaOptions["h2"])
        assertEquals("3", profile.amneziaOptions["h3"])
        assertEquals("4", profile.amneziaOptions["h4"])
        assertEquals("<b 0x01020304>", profile.amneziaOptions["i1"])
    }

    @Test fun amneziaWireGuardOptionsAreMappedToEndpointRoot() {
        val awg = wireGuardConfig
            .replace("MTU = 1380", """MTU = 1280
        Jc = 4
        Jmin = 10
        Jmax = 50
        S1 = 55
        S2 = 42
        H1 = 1234567890
        H2 = 1234567891
        H3 = 1234567892
        H4 = 1234567893
        I1 = <b 0x000100002112a442><r 12>""")
        val profile = VpnShareLinkParser.parse(awg) as WireGuardProfile
        assertEquals("4", profile.amneziaOptions["jc"])
        assertEquals("<b 0x000100002112a442><r 12>", profile.amneziaOptions["i1"])
        SingBoxConfigValidator.requireValid(ProtocolSingBoxConfig.create(profile, fullRoute = true))
        val endpoint = JSONObject(ProtocolSingBoxConfig.create(profile, fullRoute = true))
            .getJSONArray("endpoints").getJSONObject(0)
        assertEquals(4, endpoint.getInt("jc"))
        assertEquals(10, endpoint.getInt("jmin"))
        assertEquals(1234567890L, endpoint.getLong("h1"))
        assertEquals("<b 0x000100002112a442><r 12>", endpoint.getString("i1"))
        assertFalse(profile.toString().contains(profile.privateKey))
    }

    @Test fun amneziaWireGuardSupportsHeaderProtectionFields() {
        val awg3 = wireGuardConfig.replace("MTU = 1380", """MTU = 1280
        S1 = 55
        S2 = 42
        S3 = 40
        S4 = 12
        H1 = 1234567890
        H2 = 1234567891
        H3 = 1234567892
        H4 = 1234567893
        HeaderProtectionKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
        ContentPaddingAddition = 10-100
        RekeyAfterTime = 100-120
        RekeyTimeout = 3-7
        RejectAfterTime = 150-180
        KeepaliveTimeout = 5-15
        MaxHandshakeAttempts = 15-20
        RandomTrailers = on
        DisableCookies = off""")
        val profile = VpnShareLinkParser.parse(awg3) as WireGuardProfile
        val endpoint = JSONObject(ProtocolSingBoxConfig.create(profile, fullRoute = true))
            .getJSONArray("endpoints").getJSONObject(0)
        assertEquals(1280, endpoint.getInt("mtu"))
        assertEquals("10-100", endpoint.getString("content_padding_addition"))
        assertEquals("100-120", endpoint.getString("rekey_after_time"))
        assertEquals(1234567890L, endpoint.getLong("h1"))
        assertTrue(endpoint.getBoolean("random_trailers"))
        assertFalse(endpoint.getBoolean("disable_cookies"))
    }

    @Test fun wireGuardUriParsesRawBase64PrivateKeyAndEndpoint() {
        val privateKey = Base64.getEncoder().encodeToString(ByteArray(32) { -1 })
        val publicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val profile = VpnShareLinkParser.parse(
            "wireguard://$privateKey@wg.example:51820?publickey=$publicKey&address=10.8.0.2/32&allowedips=0.0.0.0/0,::/0&keepalive=25#WG"
        ) as WireGuardProfile
        assertEquals(privateKey, profile.privateKey)
        assertEquals("wg.example", profile.server)
        assertEquals(51820, profile.port)
        assertEquals("WG", profile.name)
        assertEquals("25", profile.persistentKeepalive)
    }

    @Test fun amneziaBase64ConfigUriImportsFullWgQuickProfile() {
        val encoded = Base64.getEncoder().withoutPadding().encodeToString(wireGuardConfig.toByteArray(Charsets.UTF_8))
        val profile = VpnShareLinkParser.parse("awg://$encoded#AWG-Panel") as WireGuardProfile
        assertEquals("AWG-Panel", profile.name)
        assertEquals("2001:db8::1", profile.server)
        assertEquals(51820, profile.port)
        assertEquals(25, profile.persistentKeepalive?.toInt())
    }

    @Test fun wireGuardSubscriptionImportAcceptsWgQuickConfig() {
        val parsed = VpnSubscriptionParser.parseDetailed(wireGuardConfig)
        assertEquals(1, parsed.entries.size)
        assertTrue(parsed.entries.single().second is WireGuardProfile)
    }

    @Test fun wireGuardRejectsInvalidKeyAndMultiplePeers() {
        val invalidKey = wireGuardConfig.replace(
            "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "PrivateKey = not-a-wireguard-key"
        )
        assertThrows(VpnShareLinkParseException::class.java) {
            VpnShareLinkParser.parse(invalidKey)
        }
        val twoPeers = wireGuardConfig + "\n\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = wg2.example:51820\nAllowedIPs = 10.0.0.0/8"
        assertThrows(VpnShareLinkParseException::class.java) {
            VpnShareLinkParser.parse(twoPeers)
        }
    }

    @Test fun vlessConfigStillDelegatesToOriginalBuilder() {
        val profile = VpnShareLinkParser.parse(
            "vless://123e4567-e89b-12d3-a456-426614174000@example.org:443?security=tls"
        )
        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
        assertEquals("vless", config.getJSONArray("outbounds").getJSONObject(0).getString("type"))
    }
}

