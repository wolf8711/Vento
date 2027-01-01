package com.vento.vpn.core.protocol

import com.vento.vpn.core.profile.*
import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.routing.CidrRouting
import com.vento.vpn.core.protocol.vless.VlessSingBoxConfig
import org.json.JSONArray
import org.json.JSONObject

/** sing-box 1.14.7-lx.48 compatible outbound mapping for the added protocols. */
object ProtocolSingBoxConfig {
    fun create(
        profile: VpnProfile,
        fullRoute: Boolean = false,
        appRouting: AppRoutingSettings = AppRoutingSettings(),
        runtimePolicy: String? = null,
        muxEnabled: Boolean = false,
        tlsRecordFragment: Boolean = false,
        tunMtu: Int = 1500,
        quicProcessing: String = "allow",
        dnsStrategy: String? = null
    ): String {
        appRouting.requireValid()
        val options = TunnelOptions(tunMtu, dnsStrategy, quicProcessing == "reject", muxEnabled, tlsRecordFragment)
        return options.applyTo(baseConfig(profile, fullRoute, appRouting, runtimePolicy))
    }

    private fun baseConfig(
        profile: VpnProfile, fullRoute: Boolean, appRouting: AppRoutingSettings, runtimePolicy: String?
    ): String {
        if (profile is VlessVpnProfile) {
            return VlessSingBoxConfig.create(profile.value, fullRoute, appRouting, runtimePolicy = runtimePolicy)
        }
        if (profile is WireGuardProfile) return wireGuard(profile, fullRoute, appRouting, runtimePolicy)
        val outbound = when (profile) {
            is VmessProfile -> vmess(profile)
            is TrojanProfile -> trojan(profile)
            is ShadowsocksProfile -> shadowsocks(profile)
            is HysteriaProfile -> hysteria(profile)
            is Hysteria2Profile -> hysteria2(profile)
            is TuicProfile -> tuic(profile)
            is SimpleProxyProfile -> simpleProxy(profile)
            else -> error("Протокол ${profile.protocol} пока не поддерживается ядром Vento")
        }
        val tun = JSONObject()
            .put("type", "tun").put("tag", "vento-tun")
            .put("interface_name", "vento0")
            .put("address", JSONArray().put("172.19.0.1/30").apply {
                if (fullRoute) put("fdfe:dcba:9876::1/126")
            })
            .put("mtu", 1500).put("auto_route", true).put("strict_route", true)
            .put("route_address", if (fullRoute) JSONArray().put("0.0.0.0/0").put("::/0")
                else JSONArray().put("1.1.1.1/32"))
        // Scoped Android VPNs use the userspace stack; the default stack is
        // unchanged for ordinary all-app routing and empty exclusions.
        if (appRouting.mode != AppRoutingMode.ALL && appRouting.packages.isNotEmpty()) {
            tun.put("stack", "gvisor")
        }
        when (appRouting.mode) {
            AppRoutingMode.ALL -> Unit
            AppRoutingMode.INCLUDE -> {
                require(appRouting.packages.isNotEmpty()) { "Не выбраны приложения для маршрутизации" }
                tun.put("include_package", JSONArray(appRouting.packages.sorted()))
            }
            AppRoutingMode.EXCLUDE -> if (appRouting.packages.isNotEmpty()) {
                tun.put("exclude_package", JSONArray(appRouting.packages.sorted()))
            }
        }
        val bootstrap = JSONObject().put("type", "local").put("tag", "bootstrap-dns")
        val remoteDns = JSONObject().put("type", "https").put("tag", "remote-dns")
            .put("server", "1.1.1.1").put("server_port", 443).put("path", "/dns-query")
            .put("tls", JSONObject().put("enabled", true).put("server_name", "cloudflare-dns.com"))
            .put("detour", "proxy")
        val route = JSONObject().put("final", "proxy").put("auto_detect_interface", true)
        CidrRouting.appendRules(route, appRouting)
        val config = JSONObject()
            .put("log", JSONObject().put("level", "debug").put("timestamp", true))
            .put("dns", JSONObject().put("servers", JSONArray().put(bootstrap).put(remoteDns))
                .put("final", "remote-dns").put("strategy", "prefer_ipv4"))
            .put("inbounds", JSONArray().put(tun).put(JSONObject()
                .put("type", "mixed").put("tag", "vento-self-test")
                .put("listen", "127.0.0.1").put("listen_port", 20808)))
            .put("outbounds", JSONArray().put(outbound).put(JSONObject().put("type", "direct").put("tag", "direct")))
            .put("route", route)
            .toString()
        return XrayRuntimePolicy.apply(config, runtimePolicy)
    }

    private fun wireGuard(
        p: WireGuardProfile,
        fullRoute: Boolean,
        appRouting: AppRoutingSettings,
        runtimePolicy: String?
    ): String {
        val tunAddresses = JSONArray().put("172.19.0.1/30").apply {
            if (fullRoute) put("fdfe:dcba:9876::1/126")
        }
        val tunRoutes = if (fullRoute) JSONArray().put("0.0.0.0/0").put("::/0")
            else JSONArray().put("1.1.1.1/32")
        val tun = JSONObject()
            .put("type", "tun").put("tag", "vento-tun")
            .put("interface_name", "vento0")
            .put("address", tunAddresses)
            .put("mtu", 1500).put("auto_route", true).put("strict_route", true)
            .put("route_address", tunRoutes)
        // Scoped Android VPNs use the userspace stack; the default stack is
        // unchanged for ordinary all-app routing and empty exclusions.
        if (appRouting.mode != AppRoutingMode.ALL && appRouting.packages.isNotEmpty()) {
            tun.put("stack", "gvisor")
        }
        when (appRouting.mode) {
            AppRoutingMode.ALL -> Unit
            AppRoutingMode.INCLUDE -> {
                require(appRouting.packages.isNotEmpty()) { "Не выбраны приложения для маршрутизации" }
                tun.put("include_package", JSONArray(appRouting.packages.sorted()))
            }
            AppRoutingMode.EXCLUDE -> if (appRouting.packages.isNotEmpty()) {
                tun.put("exclude_package", JSONArray(appRouting.packages.sorted()))
            }
        }
        val peer = JSONObject()
            .put("address", p.server).put("port", p.port)
            .put("public_key", p.peerPublicKey)
            .put("allowed_ips", JSONArray(p.allowedIps))
        p.presharedKey?.let { peer.put("pre_shared_key", it) }
        p.persistentKeepalive?.let { value ->
            peer.put("persistent_keepalive_interval", value.toIntOrNull() ?: value)
        }
        val endpoint = JSONObject()
            .put("type", "wireguard").put("tag", "proxy")
            .put("system", false).put("mtu", p.mtu ?: 1408)
            .put("address", JSONArray(p.addresses))
            .put("private_key", p.privateKey)
            // Resolve a hostname-based peer through the device's physical DNS,
            // never through the tunnel that is waiting for this peer to connect.
            .put("domain_resolver", "bootstrap-dns")
            .put("peers", JSONArray().put(peer))
        p.amneziaOptions.forEach { (key, value) ->
            val jsonValue: Any = when (key) {
                "jc", "jmin", "jmax", "s1", "s2", "s3", "s4" ->
                    value.toIntOrNull() ?: error("Некорректный AmneziaWG параметр $key")
                "h1", "h2", "h3", "h4" -> value.toLongOrNull()?.let { it } ?: value
                "random_trailers", "disable_cookies" -> value.equals("true", true) || value.equals("on", true) || value == "1"
                else -> value
            }
            endpoint.put(key, jsonValue)
        }
        val dnsServers = JSONArray().put(
            JSONObject().put("type", "local").put("tag", "bootstrap-dns")
        )
        p.dns.forEachIndexed { index, server ->
            val host = server.substringBefore('/')
            val type = if (host.contains(':')) "udp" else "udp"
            dnsServers.put(JSONObject().put("type", type).put("tag", "wg-dns-$index")
                .put("server", host).put("detour", "proxy"))
        }
        if (p.dns.isEmpty()) {
            dnsServers.put(JSONObject().put("type", "https").put("tag", "remote-dns")
                .put("server", "1.1.1.1").put("server_port", 443).put("path", "/dns-query")
                .put("tls", JSONObject().put("enabled", true).put("server_name", "cloudflare-dns.com"))
                .put("detour", "proxy"))
        }
        val route = JSONObject().put("final", "proxy").put("auto_detect_interface", true)
        CidrRouting.appendRules(route, appRouting)
        val config = JSONObject()
            .put("log", JSONObject().put("level", "debug").put("timestamp", true))
            .put("dns", JSONObject().put("servers", dnsServers)
                .put("final", if (p.dns.isNotEmpty()) "wg-dns-0" else "remote-dns")
                .put("strategy", "prefer_ipv4"))
            .put("inbounds", JSONArray().put(tun).put(JSONObject()
                .put("type", "mixed").put("tag", "vento-self-test")
                .put("listen", "127.0.0.1").put("listen_port", 20808)))
            .put("endpoints", JSONArray().put(endpoint))
            .put("outbounds", JSONArray().put(JSONObject().put("type", "direct").put("tag", "direct")))
            .put("route", route).toString()
        return XrayRuntimePolicy.apply(config, runtimePolicy)
    }

    private fun simpleProxy(p: SimpleProxyProfile): JSONObject =
        JSONObject().put("type", p.proxyType).put("tag", "proxy")
            .put("server", p.server).put("server_port", p.port).apply {
                if (p.proxyType == "socks") put("version", "5")
                p.username?.let { put("username", it) }
                p.password?.let { put("password", it) }
                if (p.tlsEnabled) put("tls", tls(p.tlsServerName, null, p.tlsAlpn).put("insecure", false))
            }

    private fun vmess(p: VmessProfile): JSONObject {
        val outbound = JSONObject().put("type", "vmess").put("tag", "proxy")
            .put("server", p.server).put("server_port", p.port)
            .put("uuid", p.uuid).put("security", p.cipher)
        if (p.alterId != 0) outbound.put("alter_id", p.alterId)
        if (p.tls || p.network == "h2") outbound.put("tls", tls(p.serverName, p.fingerprint, p.alpn))
        when (p.network) {
            "ws" -> outbound.put("transport", JSONObject().put("type", "ws")
                .put("path", p.path ?: "/").put("headers", JSONObject().apply {
                    p.host?.let { put("Host", it) }
                }))
            "grpc" -> outbound.put("transport", JSONObject().put("type", "grpc")
                .put("service_name", p.serviceName ?: ""))
            "httpupgrade" -> outbound.put("transport", JSONObject().put("type", "httpupgrade")
                .put("path", p.path ?: "/").apply { p.host?.let { put("host", it) } })
            "http", "h2" -> outbound.put("transport", JSONObject().put("type", "http")
                .put("path", p.path ?: "/").put("host", JSONArray().put(p.host ?: p.server)))
        }
        return outbound
    }

    private fun trojan(p: TrojanProfile): JSONObject {
        val outbound = JSONObject().put("type", "trojan").put("tag", "proxy")
            .put("server", p.server).put("server_port", p.port).put("password", p.password)
            .put("tls", if (p.tlsEnabled) tls(p.serverName ?: p.host ?: p.server, p.fingerprint, p.alpn)
                .put("insecure", p.allowInsecure) else JSONObject().put("enabled", false))
        when (p.network) {
            "ws" -> outbound.put("transport", JSONObject().put("type", "ws")
                .put("path", p.path ?: "/").put("headers", JSONObject().apply {
                    p.host?.let { put("Host", it) }
                }))
            "grpc" -> outbound.put("transport", JSONObject().put("type", "grpc")
                .put("service_name", p.serviceName ?: ""))
            "httpupgrade" -> outbound.put("transport", JSONObject().put("type", "httpupgrade")
                .put("path", p.path ?: "/").apply { p.host?.let { put("host", it) } })
            "http" -> outbound.put("transport", JSONObject().put("type", "http")
                .put("path", p.path ?: "/").put("host", JSONArray().put(p.host ?: p.server)))
        }
        return outbound
    }


    private fun shadowsocks(p: ShadowsocksProfile): JSONObject =
        JSONObject().put("type", "shadowsocks").put("tag", "proxy")
            .put("server", p.server).put("server_port", p.port)
            .put("method", p.method).put("password", p.password).apply {
                p.plugin?.let { put("plugin", it) }
                p.pluginOptions?.let { put("plugin_opts", it) }
            }

    private fun hysteria(p: HysteriaProfile): JSONObject {
        require(!p.obfs.equals("xplus", ignoreCase = true)) {
            "Hysteria+ (Xray xplus) пока не поддерживается ядром sing-box-lx; профиль импортирован, но подключение не будет запущено с неверной обфускацией"
        }
        val out = JSONObject().put("type", "hysteria").put("tag", "proxy")
            .put("server", p.server).put("server_port", p.port)
            .put("auth_str", p.auth).put("tls", tls(p.serverName ?: p.server, p.fingerprint, p.alpn)
                .put("insecure", p.insecure))
        p.upMbps?.let { out.put("up_mbps", it) }
        p.downMbps?.let { out.put("down_mbps", it) }
        // Hysteria v1 expects the obfuscation password as a plain string.
        // The {type, password} object belongs to Hysteria2.
        p.obfsPassword?.takeIf(String::isNotBlank)?.let { out.put("obfs", it) }
        return out
    }

    private fun hysteria2(p: Hysteria2Profile): JSONObject {
        val out = JSONObject().put("type", "hysteria2").put("tag", "proxy")
            .put("server", p.server)
            .put("password", p.password).put("tls", tls(p.serverName ?: p.server, p.fingerprint, p.alpn)
                .put("insecure", p.insecure))
        if (p.serverPorts.isEmpty()) out.put("server_port", p.port)
        else out.put("server_ports", JSONArray(p.serverPorts))
        p.hopInterval?.let { out.put("hop_interval", it) }
        if (!p.obfs.isNullOrBlank()) out.put("obfs", JSONObject().put("type", p.obfs).put("password", p.obfsPassword.orEmpty()))
        return out
    }

    private fun tuic(p: TuicProfile): JSONObject =
        JSONObject().put("type", "tuic").put("tag", "proxy")
            .put("server", p.server).put("server_port", p.port)
            .put("uuid", p.uuid).put("password", p.password)
            .put("congestion_control", p.congestionControl)
            .put("udp_relay_mode", p.udpRelayMode)
            .put("tls", tls(p.serverName ?: p.server, p.fingerprint, p.alpn).put("insecure", p.insecure))

    private fun tls(serverName: String?, fingerprint: String?, alpn: List<String>): JSONObject {
        val tls = JSONObject().put("enabled", true)
        serverName?.takeIf(String::isNotBlank)?.let { tls.put("server_name", it) }
        if (alpn.isNotEmpty()) tls.put("alpn", JSONArray(alpn))
        fingerprint?.takeIf(String::isNotBlank)?.let {
            tls.put("utls", JSONObject().put("enabled", true).put("fingerprint", it))
        }
        return tls
    }
}

