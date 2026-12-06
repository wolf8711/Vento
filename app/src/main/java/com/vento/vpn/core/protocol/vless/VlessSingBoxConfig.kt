package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.profile.VlessProfile
import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.routing.AppRoutingSettings
import org.json.JSONArray
import org.json.JSONObject

/**
 * Converts the UI/import profile into a sing-box 1.14.x configuration.
 *
 * The first rollout intentionally captures only the DNS resolver route. It
 * exercises the VLESS outbound and Reality/TLS handshake without redirecting
 * the phone's complete default route before device verification.
 */
object VlessSingBoxConfig {
    private const val DNS_RESOLVER = "1.1.1.1"

    private fun applyXhttpExtra(transport: JSONObject, rawExtra: String?) {
        if (rawExtra.isNullOrBlank()) return
        val extra = try { JSONObject(rawExtra) } catch (_: Exception) { return }

        // Xray/extended share-link names -> sing-box XHTTP transport names.
        // Server-only tuning fields are deliberately not forwarded to a client outbound.
        val aliases = linkedMapOf(
            "sessionPlacement" to "session_placement",
            "sessionIDPlacement" to "session_placement",
            "sessionKey" to "session_key",
            "sessionIDKey" to "session_key",
            "seqPlacement" to "seq_placement",
            "seqKey" to "seq_key",
            "sessionIDTable" to "session_table",
            "sessionIDLength" to "session_length",
            "uplinkDataPlacement" to "uplink_data_placement",
            "uplinkDataKey" to "uplink_data_key",
            "uplinkChunkSize" to "uplink_chunk_size",
            "uplinkHTTPMethod" to "uplink_http_method",
            "xPaddingBytes" to "x_padding_bytes",
            "xPaddingObfsMode" to "x_padding_obfs_mode",
            "xPaddingPlacement" to "x_padding_placement",
            "xPaddingKey" to "x_padding_key",
            "xPaddingHeader" to "x_padding_header",
            "noGRPCHeader" to "no_grpc_header"
        )
        aliases.forEach { (source, target) ->
            if (extra.has(source) && !extra.isNull(source)) {
                transport.put(target, extra.get(source))
            }
        }
        val headers = extra.optJSONObject("headers")
        if (headers != null) transport.put("headers", headers)
    }

    fun create(
        profile: VlessProfile,
        fullRoute: Boolean = false,
        appRouting: AppRoutingSettings = AppRoutingSettings()
    ): String {
        require(profile.network in setOf("tcp", "ws", "grpc", "httpupgrade", "xhttp")) {
            "Транспорт VLESS ${profile.network} пока не поддерживается."
        }
        require(profile.security in setOf("none", "tls", "reality")) {
            "Неподдерживаемая защита VLESS: ${profile.security}"
        }
        if (profile.network == "xhttp") {
            require(profile.flow.isNullOrBlank()) {
                "XHTTP несовместим с flow=xtls-rprx-vision. Удалите flow в настройках сервера."
            }
            val mode = profile.transportMode ?: "auto"
            require(mode in setOf("auto", "packet-up", "stream-up", "stream-one")) {
                "Неподдерживаемый режим XHTTP: $mode"
            }
        }
        require(profile.flow.isNullOrBlank() || profile.flow == "xtls-rprx-vision") {
            "Неподдерживаемый VLESS flow: ${profile.flow}"
        }
        if (profile.security == "reality") {
            require(!profile.publicKey.isNullOrBlank()) { "Для Reality отсутствует pbk" }
        }
        if (profile.flow == "xtls-rprx-vision") {
            require(profile.security == "reality" || profile.security == "tls") {
                "xtls-rprx-vision требует TLS или Reality"
            }
        }

        val outbound = JSONObject()
            .put("type", "vless")
            .put("tag", "proxy")
            .put("server", profile.server)
            .put("server_port", profile.port)
            .put("uuid", profile.id)
            .put("domain_resolver", "bootstrap-dns")

        if (!profile.flow.isNullOrBlank()) outbound.put("flow", profile.flow)

        when (profile.network) {
            "ws" -> {
                val transport = JSONObject().put("type", "ws")
                profile.path?.let { transport.put("path", it) }
                profile.hostHeader?.let { host -> transport.put("headers", JSONObject().put("Host", host)) }
                outbound.put("transport", transport)
            }
            "grpc" -> {
                val transport = JSONObject().put("type", "grpc")
                profile.serviceName?.let { transport.put("service_name", it) }
                outbound.put("transport", transport)
            }
            "httpupgrade" -> {
                val transport = JSONObject().put("type", "httpupgrade")
                profile.path?.let { transport.put("path", it) }
                profile.hostHeader?.let { transport.put("host", it) }
                outbound.put("transport", transport)
            }
            "xhttp" -> {
                val transport = JSONObject().put("type", "xhttp").put("mode", profile.transportMode ?: "auto")
                profile.path?.let { transport.put("path", it) }
                profile.hostHeader?.let { transport.put("host", it) }
                applyXhttpExtra(transport, profile.xhttpExtra)
                outbound.put("transport", transport)
            }
        }

        if (profile.security == "tls" || profile.security == "reality") {
            val tls = JSONObject()
                .put("enabled", true)
                .put("server_name", profile.serverName?.takeIf { it.isNotBlank() } ?: profile.server)
            if (profile.alpn.isNotEmpty()) tls.put("alpn", JSONArray(profile.alpn))
            if (!profile.fingerprint.isNullOrBlank()) {
                tls.put(
                    "utls",
                    JSONObject()
                        .put("enabled", true)
                        .put("fingerprint", profile.fingerprint)
                )
            }
            if (profile.security == "reality") {
                val reality = JSONObject()
                    .put("enabled", true)
                    .put("public_key", profile.publicKey)
                if (!profile.shortId.isNullOrBlank()) reality.put("short_id", profile.shortId)
                tls.put("reality", reality)
            }
            if (profile.allowInsecure) tls.put("insecure", true)
            outbound.put("tls", tls)
        }

        // Android's local DNS server uses the platform's active network.
        // Do not set detour="direct": sing-box 1.14 rejects detouring to an
        // empty direct outbound and the VLESS server hostname needs bootstrap
        // resolution outside the proxy tunnel.
        val bootstrapDns = JSONObject()
            .put("type", "local")
            .put("tag", "bootstrap-dns")

        val dnsServer = JSONObject()
            .put("type", "udp")
            .put("tag", "remote-dns")
            .put("server", DNS_RESOLVER)
            .put("server_port", 53)
            .put("detour", "proxy")

        val tun = JSONObject()
            .put("type", "tun")
            .put("tag", "vento-tun")
            .put("interface_name", "vento0")
            .put("address", JSONArray().put("172.19.0.1/30").apply { if (fullRoute) put("fdfe:dcba:9876::1/126") })
            .put("mtu", 1500)
            .put("auto_route", true)
            .put("strict_route", true)
            // Deliberately limited: DNS only. Do not add a default route here.
            .put("route_address", if (fullRoute) JSONArray().put("0.0.0.0/0").put("::/0") else JSONArray().put("$DNS_RESOLVER/32"))
        when (appRouting.mode) {
            AppRoutingMode.ALL -> Unit
            AppRoutingMode.INCLUDE -> {
                require(appRouting.packages.isNotEmpty()) {
                    "Режим «Только выбранные приложения» включён, но приложения не выбраны."
                }
                tun.put("include_package", JSONArray(appRouting.packages.sorted()))
            }
            AppRoutingMode.EXCLUDE -> {
                if (appRouting.packages.isNotEmpty()) {
                    tun.put("exclude_package", JSONArray(appRouting.packages.sorted()))
                }
            }
        }

        return JSONObject()
            .put("log", JSONObject().put("level", "debug").put("timestamp", true))
            .put("dns", JSONObject()
                .put("servers", JSONArray().put(bootstrapDns).put(dnsServer))
                .put("final", "remote-dns")
                .put("strategy", "prefer_ipv4"))
            .put("inbounds", JSONArray()
                .put(tun)
                // Loopback-only SOCKS endpoint is used by Vento's own connectivity
                // probe. It does not expose a proxy listener to the LAN.
                .put(JSONObject()
                    .put("type", "mixed")
                    .put("tag", "vento-self-test")
                    .put("listen", "127.0.0.1")
                    .put("listen_port", 20808)))
            .put("outbounds", JSONArray()
                .put(outbound)
                .put(JSONObject().put("type", "direct").put("tag", "direct")))
            .put("route", JSONObject()
                .put("final", "proxy")
                .put("auto_detect_interface", false))
            .toString()
    }
}
