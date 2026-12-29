package com.vento.vpn.core.profile

import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import com.vento.vpn.core.protocol.TunnelOptions
import com.vento.vpn.platform.VentoProbeConfig
import com.vento.vpn.ui.providerProtocolLine
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class HttpsConnectImportTest {
    private fun profile(link: String) = VpnShareLinkParser.parse(link) as SimpleProxyProfile
    private fun proxy(config: String): JSONObject {
        val outbounds = JSONObject(config).getJSONArray("outbounds")
        return (0 until outbounds.length()).map { outbounds.getJSONObject(it) }.single { it.optString("tag") == "proxy" }
    }

    @Test fun oldIdentityAndLegacyAliasStayExactlyTheSameButTlsIsDistinct() {
        val plain = profile("http://u:p@proxy.example:443#Clear")
        val secure = profile("https-proxy://u:p@proxy.example:443#Secure")
        assertEquals("http:proxy.example:443:062ef082b4b496effc23509e4faa109917c6fee5a5a741d1274f40008ccce478", plain.identity)
        assertEquals("http:proxy.example:443:82a37ef25545879a8060198a84c1c805681796568f690024176f58213f3f2735", plain.legacyIdentity)
        assertNotEquals(plain.identity, secure.identity)
        assertNull(secure.legacyIdentity)
        assertNotEquals(secure.identity, profile("https-proxy://u:p@proxy.example:443?sni=cert.example#Same").identity)
        assertEquals(secure.identity, profile("https-proxy://u:p@proxy.example:443#Other").identity)
        assertFalse(proxy(ProtocolSingBoxConfig.create(plain)).has("tls"))
        assertEquals("HTTPS / TCP / TLS", providerProtocolLine(secure))
    }

    @Test fun explicitHttpsProxyLinkDoesNotChangeNormalSubscriptionUrls() {
        val uri = "https://u:p@proxy.example:8443#Secure"
        val canonical = "https-proxy://u:p@proxy.example:8443#Secure"
        assertEquals(canonical, VpnSubscriptionParser.normalizeImportSource(uri))
        assertEquals(canonical, VpnSubscriptionParser.normalizeImportSource("happ://add/$uri"))
        assertEquals(profile(canonical).identity, profile(uri).identity)
        assertEquals(canonical, VpnSubscriptionParser.parseEntries(uri).single().first)
        assertEquals(canonical, VpnSubscriptionParser.parseEntries("""[{"link":"$uri"}]""").single().first)
        for (remote in listOf("https://provider.example/sub?token=test", "https://provider.example:443#Subscription",
                "https://provider.example/", "https://u:p@provider.example:443", "https://u:p@provider.example:443/sub")) {
            assertEquals(remote, VpnSubscriptionParser.normalizeImportSource(remote))
            assertTrue(runCatching { VpnShareLinkParser.parse(remote) }.isFailure)
        }
    }

    @Test fun generatedAndProbeConfigsUseVerifiedTlsAndRealFragmentSetting() {
        val p = profile("https-proxy://u%3Aser:p%40ss@proxy.example:443?sni=cert.example&alpn=http%2F1.1#Name")
        val off = proxy(ProtocolSingBoxConfig.create(p, tlsRecordFragment = false))
        val on = proxy(ProtocolSingBoxConfig.create(p, tlsRecordFragment = true))
        val ping = proxy(VentoProbeConfig.create(p, options = TunnelOptions(fragmentTls = true)))
        assertEquals("http", on.getString("type"))
        assertEquals("u:ser", on.getString("username"))
        assertEquals("p@ss", on.getString("password"))
        assertFalse(p.identity.contains("p@ss"))
        for (out in listOf(off, on, ping)) {
            val tls = out.getJSONObject("tls")
            assertTrue(tls.getBoolean("enabled"))
            assertFalse(tls.getBoolean("insecure"))
            assertEquals("cert.example", tls.getString("server_name"))
            assertEquals("http/1.1", tls.getJSONArray("alpn").getString(0))
        }
        assertFalse(off.getJSONObject("tls").optBoolean("record_fragment", false))
        assertTrue(on.getJSONObject("tls").getBoolean("record_fragment"))
        assertTrue(ping.getJSONObject("tls").getBoolean("record_fragment"))
        assertFalse(proxy(ProtocolSingBoxConfig.create(profile("socks5://s.example:1080#S"), tlsRecordFragment = true)).has("tls"))
    }

    @Test fun singBoxJsonAndClashRoundTripPreserveSecureLabelAndTlsOptions() {
        val json = """{"outbounds":[
          {"type":"http","tag":"Secure EU","server":"proxy.example","server_port":443,"username":"u","password":"p",
           "tls":{"enabled":true,"server_name":"cert.example","alpn":["http/1.1"],"insecure":false}}
        ]}"""
        val clash = """
            proxies:
              - {name: Secure EU, type: http, server: proxy.example, port: 443, username: u, password: p, tls: true, sni: cert.example, alpn: ['http/1.1'], skip-cert-verify: false}
        """.trimIndent()
        val a = VpnSubscriptionParser.parseEntries(json).single()
        val b = VpnSubscriptionParser.parseEntries(clash).single()
        assertTrue(a.first.startsWith("https-proxy://"))
        assertTrue(b.first.startsWith("https-proxy://"))
        assertEquals("Secure EU", a.second.name)
        assertEquals("Secure EU", b.second.name)
        assertEquals(a.second.identity, b.second.identity)
        assertEquals(a.second.identity, profile(a.first).identity)
        assertEquals(a.second.identity, profile(b.first).identity)
        assertEquals("cert.example", (a.second as SimpleProxyProfile).tlsServerName)
    }

    @Test fun unsupportedTlsIsNeverDowngradedToCleartext() {
        val json = """{"outbounds":[
          {"type":"http","tag":"Valid clear","server":"clear.example","server_port":8080},
          {"type":"http","tag":"Unsafe TLS","server":"unsafe.example","server_port":443,"tls":{"enabled":true,"insecure":true}},
          {"type":"http","tag":"Pinned TLS","server":"pinned.example","server_port":443,"tls":{"enabled":true,"certificate":"custom"}},
          {"type":"http","tag":"Header TLS","server":"header.example","server_port":443,"headers":{"X-Test":"not allowed"},"tls":{"enabled":true}},
          {"type":"http","tag":"H2 TLS","server":"h2.example","server_port":443,"tls":{"enabled":true,"alpn":["h2"]}},
          {"type":"socks","tag":"SOCKS TLS","server":"socks.example","server_port":1080,"tls":{"enabled":true}}
        ]}"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(listOf("Valid clear"), result.entries.map { it.second.name })
        assertEquals(setOf("Unsafe TLS","Pinned TLS","Header TLS","H2 TLS","SOCKS TLS"),
            result.groups.filter { it.isUnavailable() }.map { it.name }.toSet())
        val clash = """
            proxies:
              - {name: Valid clear, type: http, server: clear.example, port: 8080}
              - {name: Unsafe TLS, type: http, server: unsafe.example, port: 443, tls: true, skip-cert-verify: true}
              - {name: Unknown TLS, type: http, server: unknown.example, port: 443, tls: true, fingerprint: test}
              - {name: SOCKS TLS, type: socks5, server: socks.example, port: 1080, tls: true}
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(clash)
        assertEquals(listOf("Valid clear"), parsed.entries.map { it.second.name })
        assertEquals(setOf("Unsafe TLS", "Unknown TLS", "SOCKS TLS"),
            parsed.groups.filter { it.isUnavailable() }.map { it.name }.toSet())
        for (bad in listOf("https-proxy://p.example:443?insecure=true", "https-proxy://p.example:443?sni=a&sni=b",
                "https-proxy://p.example:443?alpn=h2", "http://p.example:443?security=tls")) {
            assertTrue(runCatching { profile(bad) }.isFailure)
        }
    }
}
