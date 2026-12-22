package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test

class SingBoxConfigImporterTest {
    @Test fun importsOutboundsInsideNestedJsonSubscriptionEnvelope() {
        val json = """{
          "data": {
            "config": {
              "outbounds": [
                {"type":"vless","tag":"nested-vless","server":"nested.example","server_port":443,
                 "uuid":"123e4567-e89b-12d3-a456-426614174000"}
              ]
            }
          }
        }"""
        val parsed = VpnSubscriptionParser.parseDetailed(json)
        assertEquals(1, parsed.entries.size)
        assertEquals("nested.example", parsed.entries.single().second.server)
    }

    @Test fun importsSupportedOutboundsAndSkipsRoutingOutbounds() {
        val json = """{
          "outbounds": [
            {"type":"vless","tag":"VLESS node","server":"vless.example","server_port":443,
             "uuid":"123e4567-e89b-12d3-a456-426614174000",
             "tls":{"enabled":true,"server_name":"front.example","utls":{"enabled":true,"fingerprint":"chrome"}},
             "transport":{"type":"ws","path":"/edge","headers":{"Host":"cdn.example"}}},
            {"type":"trojan","tag":"Trojan node","server":"trojan.example","server_port":443,
             "password":"secret","tls":{"enabled":true,"server_name":"trojan.example"}},
            {"type":"shadowsocks","tag":"SS node","server":"ss.example","server_port":8388,
             "method":"chacha20-ietf-poly1305","password":"ss-secret"},
            {"type":"direct","tag":"direct"},
            {"type":"block","tag":"block"}
          ]
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(3, result.entries.size)
        assertTrue(result.entries.any { it.second is VlessVpnProfile })
        assertTrue(result.entries.any { it.second is TrojanProfile })
        assertTrue(result.entries.any { it.second is ShadowsocksProfile })
        assertTrue(result.skippedTypes.isEmpty())
    }

    @Test fun subscriptionParserAcceptsSingBoxJson() {
        val json = """{"outbounds":[
          {"type":"hysteria2","tag":"H2","server":"h2.example","server_port":443,
           "password":"pass","tls":{"enabled":true,"server_name":"h2.example"}},
          {"type":"tuic","tag":"TUIC","server":"tuic.example","server_port":443,
           "uuid":"123e4567-e89b-12d3-a456-426614174000","password":"pass",
           "tls":{"enabled":true,"server_name":"tuic.example"}}
        ]}"""
        val parsed = VpnSubscriptionParser.parseEntries(json)
        assertEquals(2, parsed.size)
        assertTrue(parsed.any { it.second is Hysteria2Profile })
        assertTrue(parsed.any { it.second is TuicProfile })
    }

    @Test fun singBoxHysteria2ImportKeepsPortHopping() {
        val json = """{"outbounds":[
          {"type":"hysteria2","tag":"H2 hopping","server":"h2.example",
           "server_ports":["443:443","8443:8445"],"hop_interval":"15s",
           "password":"pass","tls":{"enabled":true,"server_name":"front.example"}}
        ]}"""
        val parsed = SingBoxConfigImporter.parse(json)
        assertEquals(1, parsed.entries.size)
        val profile = parsed.entries.single().second as Hysteria2Profile
        assertEquals(443, profile.port)
        assertEquals(listOf("443:443", "8443:8445"), profile.serverPorts)
        assertEquals("15s", profile.hopInterval)
        assertEquals("front.example", profile.serverName)
    }

    @Test fun importsXrayRemarksAndExpandsBalancerPrefixMembers() {
        val json = """{
          "remarks":"🎮 Авто Игры",
          "outbounds":[
            {"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"one.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"one.example","fingerprint":"firefox","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"1234"}}},
            {"protocol":"vless","tag":"proxy-2","settings":{"vnext":[{"address":"two.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"two.example"}}},
            {"protocol":"hysteria","tag":"proxy-hy-1","settings":{"address":"hy.example","port":8459,"version":2},"streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"auth":"hy-secret"},"tlsSettings":{"serverName":"hy.example"}}},
            {"protocol":"freedom","tag":"direct"},
            {"protocol":"blackhole","tag":"block"}
          ],
          "routing":{"balancers":[{"tag":"bal","selector":["proxy"],"fallbackTag":"proxy","strategy":{"type":"leastPing"}}]}
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(3, result.entries.size)
        assertEquals(1, result.groups.size)
        assertEquals("🎮 Авто Игры", result.groups.single().name)
        assertEquals("xray-balancer:leastPing", result.groups.single().type)
        assertEquals(3, result.groups.single().memberTags.size)
        assertTrue(result.entries.any { it.second is VlessVpnProfile && it.second.server == "one.example" })
        assertTrue(result.entries.any { it.second is Hysteria2Profile && it.second.server == "hy.example" })
        assertFalse(result.entries.any { it.second.server == "direct" || it.second.server == "block" })
    }

    @Test fun xrayBalancerKeepsAllUsersWhenSyntheticTagWouldCollide() {
        val json = """{
          "remarks":"AUTO",
          "outbounds":[
            {"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"multi.example","port":443,"users":[
              {"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"},
              {"id":"123e4567-e89b-12d3-a456-426614174001","encryption":"none"}
            ]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"multi.example"}}},
            {"protocol":"vless","tag":"proxy-2","settings":{"vnext":[{"address":"single.example","port":443,"users":[
              {"id":"123e4567-e89b-12d3-a456-426614174002","encryption":"none"}
            ]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"single.example"}}}
          ],
          "routing":{"balancers":[{"tag":"bal","selector":["proxy"]}]}
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(3, result.entries.size)
        assertEquals(3, result.groups.single().memberTags.size)
        assertEquals(3, result.groups.single().memberTags.distinct().size)
    }

    @Test fun preservesXrayVlessHttpTransportPathAndHost() {
        val json = """{
          "outbounds":[{
            "protocol":"vless","tag":"VLESS HTTP",
            "settings":{"vnext":[{"address":"http.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174010","encryption":"none"}]}]},
            "streamSettings":{"network":"http","security":"tls",
              "httpSettings":{"path":"/http-edge","host":["cdn.example"]},
              "tlsSettings":{"serverName":"front.example"}}
          }]
        }"""
        val result = SingBoxConfigImporter.parse(json)
        val profile = result.entries.single().second as VlessVpnProfile
        assertEquals("/http-edge", profile.value.path)
        assertEquals("cdn.example", profile.value.hostHeader)
    }

    @Test fun subscriptionParserKeepsXrayBalancerProfileNameAndMembers() {
        val json = """{
          "remarks":"⚡ Авто",
          "outbounds":[
            {"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"a.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"a.example"}}},
            {"protocol":"vless","tag":"proxy-2","settings":{"vnext":[{"address":"b.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"b.example"}}},
            {"protocol":"freedom","tag":"direct"}
          ],
          "routing":{"balancers":[{"tag":"bal","selector":["proxy"],"strategy":{"type":"leastPing"}}]}
        }"""
        val parsed = VpnSubscriptionParser.parseDetailed(json)
        assertEquals(2, parsed.entries.size)
        assertEquals("⚡ Авто", parsed.groups.single().name)
        assertEquals(2, parsed.groups.single().memberTags.size)
    }

    @Test fun convertsXrayDnsAndRoutingRulesIntoSingBoxPolicy() {
        val json = """{
          "remarks":"🎮 Авто Игры",
          "dns":{"queryStrategy":"UseIPv4","servers":[
            {"address":"1.1.1.1","domains":["domain:xbox.com","domain:steamserver.net"]},
            "94.140.14.14","94.140.15.15"
          ]},
          "outbounds":[
            {"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"a.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"a.example"}}},
            {"protocol":"freedom","tag":"direct"},
            {"protocol":"blackhole","tag":"block"}
          ],
          "routing":{"domainStrategy":"IPIfNonMatch","balancers":[{"tag":"bal","selector":["proxy"],"strategy":{"type":"leastPing"}}],
            "rules":[
              {"type":"field","domain":["domain:youtube.com","regexp:(^|\\\\.)example\\\\.com$"],"balancerTag":"bal","ruleTag":"youtube"},
              {"type":"field","protocol":["bittorrent"],"outboundTag":"direct"},
              {"type":"field","domain":["domain:ads.example"],"outboundTag":"block"},
              {"type":"field","domain":["geosite:category-ru"],"ip":["45.9.40.43","geoip:ru"],"outboundTag":"direct"}
            ]}
        }"""
        val parsed = VpnSubscriptionParser.parseDetailed(json)
        val policy = org.json.JSONObject(parsed.runtimePolicy!!)
        val dns = policy.getJSONObject("dns")
        assertEquals("ipv4_only", dns.getString("strategy"))
        assertEquals(3, dns.getJSONArray("servers").length())
        assertEquals("route", dns.getJSONArray("rules").getJSONObject(0).getString("action"))
        assertEquals("xray-dns-0", dns.getJSONArray("rules").getJSONObject(0).getString("server"))
        val rules = policy.getJSONArray("route_rules")
        assertEquals("proxy", rules.getJSONObject(0).getString("outbound"))
        assertEquals("direct", rules.getJSONObject(1).getString("outbound"))
        assertEquals("reject", rules.getJSONObject(2).getString("action"))
        assertEquals("45.9.40.43/32", rules.getJSONObject(3).getJSONArray("ip_cidr").getString(0))
        assertEquals("xray-geosite-category-ru", rules.getJSONObject(3).getJSONArray("rule_set").getString(0))
        assertEquals("xray-geoip-ru", rules.getJSONObject(3).getJSONArray("rule_set").getString(1))
        assertEquals(2, policy.getJSONArray("route_rule_sets").length())
        assertTrue(parsed.runtimePolicy!!.contains("route_rules"))
    }

    @Test fun appliesImportedPolicyWithoutChangingSelectedProxyOutbound() {
        val base = """{"dns":{"servers":[{"type":"local","tag":"bootstrap-dns"}],"final":"remote-dns"},"outbounds":[{"type":"vless","tag":"proxy","server":"a.example","server_port":443,"uuid":"id"},{"type":"direct","tag":"direct"}],"route":{"final":"proxy","rules":[]}}"""
        val policy = """{"dns":{"servers":[{"type":"udp","tag":"xray-dns-0","server":"1.1.1.1","server_port":53}],"final":"xray-dns-0"},"route_rules":[{"domain_suffix":["youtube.com"],"action":"route","outbound":"proxy"},{"domain_suffix":["ads.example"],"action":"reject"}],"route_rule_sets":[{"type":"remote","tag":"test-rules","format":"binary","url":"https://example.com/test.srs","download_detour":"proxy"}]}"""
        val merged = org.json.JSONObject(XrayRuntimePolicy.apply(base, policy))
        assertEquals("proxy", merged.getJSONObject("route").getString("final"))
        assertEquals(3, merged.getJSONObject("route").getJSONArray("rules").length())
        assertEquals("sniff", merged.getJSONObject("route").getJSONArray("rules").getJSONObject(0).getString("action"))
        assertEquals("xray-dns-0", merged.getJSONObject("dns").getString("final"))
        assertEquals("reject", merged.getJSONObject("route").getJSONArray("rules").getJSONObject(2).getString("action"))
        assertTrue(merged.getJSONObject("dns").getBoolean("reverse_mapping"))
        assertTrue(merged.getJSONObject("experimental").getJSONObject("cache_file").getBoolean("enabled"))
    }

    @Test fun unsupportedOutboundIsReportedInsteadOfSilentlyImported() {
        val result = SingBoxConfigImporter.parse(
            """{"outbounds":[{"type":"ssh","tag":"not-supported","server":"x.example","server_port":22}]}"""
        )
        assertTrue(result.entries.isEmpty())
        assertEquals(listOf("ssh"), result.skippedTypes)
    }
    @Test fun importsMihomoYamlNodesAndProxyGroups() {
        val yaml = """
            mixed-port: 7890
            dns:
              enable: true
              ipv6: false
              nameserver:
                - 1.1.1.1
                - 8.8.8.8
                - https://dns.google/dns-query
            rules:
              - DOMAIN-SUFFIX,example.org,DIRECT
              - DOMAIN-KEYWORD,ads,REJECT
              - IP-CIDR,192.0.2.0/24,PROXY
            proxies:
              - name: "Reality WS"
                type: vless
                server: reality.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                flow: xtls-rprx-vision
                tls: true
                servername: front.example
                client-fingerprint: chrome
                reality-opts:
                  public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
                  short-id: 1234
                network: ws
                ws-opts:
                  path: /api/connect
                  headers:
                    Host: cdn.example
              - name: "SS node"
                type: ss
                server: ss.example
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: secret
            proxy-groups:
              - name: "AUTO"
                type: url-test
                proxies:
                  - "Reality WS"
                  - "SS node"
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(yaml)
        assertEquals(2, parsed.entries.size)
        val vless = parsed.entries.single { it.second is VlessVpnProfile }.first
        assertTrue(vless.contains("security=reality"))
        assertTrue(vless.contains("pbk="))
        assertTrue(vless.contains("sid=1234"))
        assertTrue(vless.contains("path=%2Fapi%2Fconnect"))
        assertTrue(vless.contains("host=cdn.example"))
        assertEquals(1, parsed.groups.size)
        assertEquals("AUTO", parsed.groups.single().name)
        assertEquals("urltest", parsed.groups.single().type)
        assertEquals(2, parsed.groups.single().memberTags.size)
        val policy = org.json.JSONObject(parsed.runtimePolicy!!)
        val dns = policy.getJSONObject("dns")
        assertEquals("ipv4_only", dns.getString("strategy"))
        assertEquals(3, dns.getJSONArray("servers").length())
        assertEquals("https", dns.getJSONArray("servers").getJSONObject(2).getString("type"))
        assertEquals("/dns-query", dns.getJSONArray("servers").getJSONObject(2).getString("path"))
        val rules = policy.getJSONArray("route_rules")
        assertEquals(3, rules.length())
        assertEquals("direct", rules.getJSONObject(0).getString("outbound"))
        assertEquals("reject", rules.getJSONObject(1).getString("action"))
        assertEquals("proxy", rules.getJSONObject(2).getString("outbound"))
    }

    @Test fun skipsUnsupportedMihomoDnsTransportInsteadOfEmittingInvalidServer() {
        val yaml = """
            dns:
              nameserver:
                - tls://9.9.9.9
                - 1.1.1.1
            proxies:
              - name: node
                type: vless
                server: node.example
                port: 443
                uuid: 123e4567-e89b-12d3-a456-426614174000
                tls: true
        """.trimIndent()
        val parsed = VpnSubscriptionParser.parseDetailed(yaml)
        val policy = org.json.JSONObject(parsed.runtimePolicy!!)
        val servers = policy.getJSONObject("dns").getJSONArray("servers")
        assertEquals(1, servers.length())
        assertEquals("1.1.1.1", servers.getJSONObject(0).getString("server"))
        assertTrue(ClashYamlImporter.parse(yaml).skippedTypes.contains("clash-dns:tls"))
    }

    @Test fun resolvesNestedMihomoGroupsAndReportsUnrepresentableMembers() {
        val yaml = """
            proxies:
              - name: node-a
                type: ss
                server: a.example
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: secret-a
              - name: node-b
                type: ss
                server: b.example
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: secret-b
            proxy-groups:
              - name: INNER
                type: select
                proxies:
                  - node-a
                  - DIRECT
              - name: OUTER
                type: url-test
                proxies:
                  - INNER
                  - node-b
                  - missing-provider-node
        """.trimIndent()
        val result = ClashYamlImporter.parse(yaml)
        assertEquals(2, result.entries.size)
        assertEquals(2, result.groups.size)
        val outer = result.groups.single { it.name == "OUTER" }
        assertEquals(2, outer.memberTags.size)
        assertTrue(outer.memberTags.all { id -> result.entries.any { it.second.identity == id } })
        assertTrue(result.skippedTypes.contains("proxy-group-member:DIRECT"))
        assertTrue(result.skippedTypes.contains("proxy-group-member-unresolved:missing-provider-node"))
    }

    @Test fun reportsMihomoCatchAllRuleInsteadOfSilentlyIgnoringIt() {
        val yaml = """
            proxies:
              - name: node
                type: ss
                server: node.example
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: secret
            rules:
              - MATCH,DIRECT
        """.trimIndent()
        val result = ClashYamlImporter.parse(yaml)
        assertTrue(result.skippedTypes.contains("clash-rule:MATCH"))
    }

    @Test fun skipsUnsupportedMihomoLoadBalanceGroupExplicitly() {
        val yaml = """
            proxies:
              - name: node
                type: ss
                server: ss.example
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: secret
            proxy-groups:
              - name: BALANCE
                type: load-balance
                proxies:
                  - node
        """.trimIndent()
        val parsed = ClashYamlImporter.parse(yaml)
        assertTrue(parsed.skippedTypes.contains("proxy-group:load-balance"))
    }

    @Test fun malformedMihomoYamlFailsWithImportError() {
        val error = runCatching {
            VpnSubscriptionParser.parseEntries("""proxies:
  - [broken""")
        }.exceptionOrNull()
        assertTrue(error is VpnShareLinkParseException)
    }

    @Test fun importsXrayTrojanAndShadowsocksOutbounds() {
        val json = """{
          "outbounds": [
            {"protocol":"trojan","tag":"Trojan TLS","settings":{"servers":[{"address":"tr.example","port":443,"password":"tr-secret"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"front.example","alpn":["h2","http/1.1"]}}},
            {"protocol":"shadowsocks","tag":"SS node","settings":{"servers":[{"address":"ss.example","port":8388,"method":"chacha20-ietf-poly1305","password":"ss-secret"}]}}
          ]
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(2, result.entries.size)
        assertTrue(result.entries.any { it.second is TrojanProfile && it.second.server == "tr.example" })
        assertTrue(result.entries.any { it.second is ShadowsocksProfile && it.second.server == "ss.example" })
        assertTrue(result.skippedTypes.isEmpty())
    }

    @Test fun importsModernSingBoxWireGuardEndpoint() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val json = """{
          "endpoints": [{
            "type": "wireguard",
            "tag": "WG home",
            "private_key": "$key",
            "address": ["10.0.0.2/32", "fd00::2/128"],
            "mtu": 1280,
            "peers": [{
              "address": "wg.example",
              "port": 51820,
              "public_key": "$key",
              "pre_shared_key": "$key",
              "allowed_ips": ["0.0.0.0/0", "::/0"],
              "persistent_keepalive_interval": 25
            }]
          }]
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(1, result.entries.size)
        val profile = result.entries.single().second as WireGuardProfile
        assertEquals("wg.example", profile.server)
        assertEquals(51820, profile.port)
        assertEquals(listOf("10.0.0.2/32", "fd00::2/128"), profile.addresses)
        assertEquals(listOf("0.0.0.0/0", "::/0"), profile.allowedIps)
        assertEquals("25", profile.persistentKeepalive)
        assertTrue(result.skippedTypes.isEmpty())
    }

    @Test fun importsAllPeersFromSingBoxWireGuardEndpoint() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val json = """{
          "outbounds": [{"type":"selector","tag":"auto","outbounds":["WG multi"],"default":"WG multi"}],
          "endpoints": [{
            "type": "wireguard", "tag": "WG multi",
            "private_key": "$key", "address": ["10.0.0.2/32"],
            "jc": 4, "jmin": 10, "jmax": 50, "s1": 55, "s2": 42,
            "h1": 1234567890, "h2": 1234567891, "h3": 1234567892, "h4": 1234567893,
            "i1": "<b 0x000100002112a442><r 12>",
            "peers": [
              {"address":"one.example","port":51820,"public_key":"$key","allowed_ips":["0.0.0.0/0"],"persistent_keepalive_interval":20},
              {"address":"two.example","port":51821,"public_key":"$key","allowed_ips":["10.0.0.0/8"]}
            ]
          }]
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(2, result.entries.size)
        val profiles = result.entries.map { it.second as WireGuardProfile }
        assertEquals(setOf("one.example", "two.example"), profiles.map { it.server }.toSet())
        assertEquals(setOf(51820, 51821), profiles.map { it.port }.toSet())
        assertEquals(listOf("10.0.0.0/8"), profiles.single { it.server == "two.example" }.allowedIps)
        assertEquals("20", profiles.single { it.server == "one.example" }.persistentKeepalive)
        profiles.forEach { profile ->
            assertEquals("4", profile.amneziaOptions["jc"])
            assertEquals("1234567890", profile.amneziaOptions["h1"])
            assertEquals("<b 0x000100002112a442><r 12>", profile.amneziaOptions["i1"])
        }
        assertEquals(2, result.groups.single().memberTags.size)
        assertTrue(result.groups.single().memberTags.all { id -> profiles.any { it.identity == id } })
        assertEquals(result.groups.single().memberTags.first(), result.groups.single().defaultTag)
        assertTrue(result.skippedTypes.isEmpty())
    }

    @Test fun subscriptionParserRecognizesEndpointOnlySingBoxJson() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val json = """{
          "endpoints": [{
            "type": "wireguard", "tag": "WG subscription",
            "private_key": "$key", "address": ["10.0.0.2/32"],
            "peers": [{"address":"wg.example","port":51820,"public_key":"$key","allowed_ips":["0.0.0.0/0"]}]
          }]
        }"""
        val parsed = VpnSubscriptionParser.parseDetailed(json)
        assertEquals(1, parsed.entries.size)
        assertTrue(parsed.entries.single().second is WireGuardProfile)
    }

    @Test fun importsLegacyXrayHysteriaV1AndKeepsHysteriaPlusObfuscation() {
        val json = """{
          "outbounds": [{
            "protocol": "hysteria", "tag": "Hysteria+ node",
            "settings": {"address":"hy.example","port":443,"version":1},
            "streamSettings": {
              "network":"hysteria",
              "hysteriaSettings":{"version":1,"auth":"hy-auth"},
              "tlsSettings":{"serverName":"front.example"},
              "finalmask":{"udp":[{"type":"xplus","settings":{"password":"plus-secret"}}]}
            }
          }]
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(1, result.entries.size)
        val profile = result.entries.single().second as HysteriaProfile
        assertEquals("Hysteria+", profile.protocol)
        assertEquals("xplus", profile.obfs)
        assertEquals("plus-secret", profile.obfsPassword)
        assertEquals("front.example", profile.serverName)
        assertTrue(result.skippedTypes.isEmpty())
    }


    @Test fun preservesXrayVmessWebSocketAndTlsSettings() {
        val json = """{
          "outbounds": [{
            "protocol":"vmess","tag":"VMess WS",
            "settings":{"vnext":[{"address":"vmess.example","port":443,"users":[{"id":"123e4567-e89b-12d3-a456-426614174000","alterId":0,"security":"auto"}]}]},
            "streamSettings":{"network":"ws","security":"tls",
              "wsSettings":{"path":"/vmess-edge","headers":{"Host":"cdn.example"}},
              "tlsSettings":{"serverName":"front.example","fingerprint":"chrome","alpn":["h2","http/1.1"]}}
          }]
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(1, result.entries.size)
        val profile = result.entries.single().second as VmessProfile
        assertEquals("ws", profile.network)
        assertEquals("/vmess-edge", profile.path)
        assertEquals("cdn.example", profile.host)
        assertEquals("front.example", profile.serverName)
        assertEquals("chrome", profile.fingerprint)
        assertEquals(listOf("h2", "http/1.1"), profile.alpn)
    }

    @Test fun preservesXrayTrojanGrpcTransportAndTlsSettings() {
        val json = """{
          "outbounds": [{
            "protocol":"trojan","tag":"Trojan gRPC",
            "settings":{"servers":[{"address":"trojan.example","port":443,"password":"secret"}]},
            "streamSettings":{"network":"grpc","security":"tls",
              "grpcSettings":{"serviceName":"edge-service"},
              "tlsSettings":{"serverName":"front.example","fingerprint":"firefox","alpn":["h2"],"allowInsecure":true}}
          }]
        }"""
        val result = SingBoxConfigImporter.parse(json)
        assertEquals(1, result.entries.size)
        val profile = result.entries.single().second as TrojanProfile
        assertEquals("grpc", profile.network)
        assertEquals("edge-service", profile.serviceName)
        assertEquals("front.example", profile.serverName)
        assertEquals("firefox", profile.fingerprint)
        assertEquals(listOf("h2"), profile.alpn)
        assertTrue(profile.allowInsecure)
    }
}
