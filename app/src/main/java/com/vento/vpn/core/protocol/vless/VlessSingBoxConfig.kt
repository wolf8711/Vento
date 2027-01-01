package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.profile.VlessProfile
import com.vento.vpn.core.profile.XrayRuntimePolicy
import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.routing.CidrRouting
import org.json.JSONArray
import org.json.JSONObject

/**
 * Converts the UI/import profile into a sing-box 1.14.x configuration.
 *
 * When fullRoute is false, this converter emits a DNS-only route for isolated
 * probe/config callers. Production VentoVpnService explicitly passes
 * fullRoute=true and verifies real traffic through the full IPv4/IPv6 TUN.
 */
enum class VlessWsHostMode { PROFILE, OMIT, SNI_FALLBACK }

object VlessSingBoxConfig {
    private const val DNS_RESOLVER = "1.1.1.1"

    /**
     * Maps the Xray XHTTP "extra" object to the sing-box-lx transport schema.
     * Only fields supported by the bundled libbox core are emitted. Unknown
     * server-side metadata (for example browser request headers) is not copied
     * into sing-box's transport object.
     */
    private fun applyXhttpExtra(transport: JSONObject, rawExtra: String?) {
        if (rawExtra.isNullOrBlank()) return
        val extra = try { JSONObject(rawExtra) } catch (_: Exception) { return }

        fun value(vararg names: String): Any? {
            for (name in names) {
                if (extra.has(name) && !extra.isNull(name)) return extra.get(name)
            }
            return null
        }

        fun putString(target: String, vararg names: String) {
            val item = value(*names) ?: return
            val text = when (item) {
                is String -> item
                is Number -> item.toString().removeSuffix(".0")
                else -> return
            }
            if (text.isNotBlank()) transport.put(target, text)
        }

        fun putEnum(target: String, allowed: Set<String>, vararg names: String) {
            val item = value(*names) as? String ?: return
            if (item in allowed) transport.put(target, item)
        }

        fun putBoolean(target: String, vararg names: String) {
            val item = value(*names) ?: return
            val parsed = when (item) {
                is Boolean -> item
                is String -> when (item.lowercase()) {
                    "true", "1" -> true
                    "false", "0" -> false
                    else -> null
                }
                else -> null
            }
            if (parsed != null && parsed) transport.put(target, true)
        }

        fun putInt(target: String, vararg names: String) {
            val item = value(*names) ?: return
            val parsed = when (item) {
                is Number -> item.toInt()
                is String -> item.toIntOrNull()
                else -> null
            }
            if (parsed != null && parsed >= 0) transport.put(target, parsed)
        }

        // Canonical snake_case keys take precedence over Xray camelCase aliases.
        putEnum("session_placement", setOf("path", "query", "header", "cookie"),
            "session_placement", "sessionPlacement", "sessionIDPlacement")
        putString("session_key", "session_key", "sessionKey", "sessionIDKey")
        putString("session_table", "session_table", "sessionTable", "sessionIDTable")
        putString("session_length", "session_length", "sessionLength", "sessionIDLength")
        putEnum("seq_placement", setOf("path", "query", "header", "cookie"),
            "seq_placement", "seqPlacement")
        putString("seq_key", "seq_key", "seqKey")
        putEnum("uplink_data_placement", setOf("body", "auto", "header", "cookie"),
            "uplink_data_placement", "uplinkDataPlacement")
        putString("uplink_data_key", "uplink_data_key", "uplinkDataKey")
        putString("uplink_chunk_size", "uplink_chunk_size", "uplinkChunkSize")
        putString("uplink_http_method", "uplink_http_method", "uplinkHTTPMethod")
        putString("x_padding_bytes", "x_padding_bytes", "xPaddingBytes")
        putBoolean("x_padding_obfs_mode", "x_padding_obfs_mode", "xPaddingObfsMode")
        putString("x_padding_key", "x_padding_key", "xPaddingKey")
        putString("x_padding_header", "x_padding_header", "xPaddingHeader")
        putEnum("x_padding_placement", setOf("cookie", "header", "query", "queryInHeader"),
            "x_padding_placement", "xPaddingPlacement")
        putEnum("x_padding_method", setOf("repeat-x", "tokenish"),
            "x_padding_method", "xPaddingMethod")
        putString("sc_max_each_post_bytes", "sc_max_each_post_bytes", "scMaxEachPostBytes")
        putString("sc_min_posts_interval_ms", "sc_min_posts_interval_ms", "scMinPostsIntervalMs")
        putString("sc_stream_up_server_secs", "sc_stream_up_server_secs", "scStreamUpServerSecs")
        putInt("sc_max_buffered_posts", "sc_max_buffered_posts", "scMaxBufferedPosts")
        putBoolean("no_grpc_header", "no_grpc_header", "noGRPCHeader")
        putBoolean("no_sse_header", "no_sse_header", "noSSEHeader")

        // Xray subscription JSON uses camelCase XMUX keys, while the
        // bundled sing-box-lx core accepts only its snake_case option names.
        // Never forward the raw object: one unknown key rejects the whole
        // outbound during config decoding.
        val rawXmux = value("xmux")
        val sourceXmux = when (rawXmux) {
            is JSONObject -> rawXmux
            is String -> runCatching { JSONObject(rawXmux) }.getOrNull()
            else -> null
        }
        sourceXmux?.let { source ->
            val xmux = JSONObject()
            val rangeFields = listOf(
                "max_concurrency" to arrayOf("max_concurrency", "maxConcurrency"),
                "max_connections" to arrayOf("max_connections", "maxConnections"),
                "c_max_reuse_times" to arrayOf("c_max_reuse_times", "cMaxReuseTimes"),
                "h_max_request_times" to arrayOf("h_max_request_times", "hMaxRequestTimes"),
                "h_max_reusable_secs" to arrayOf("h_max_reusable_secs", "hMaxReusableSecs")
            )
            for ((target, aliases) in rangeFields) {
                val item = source.opt(aliases.firstOrNull { source.has(it) } ?: continue)
                when (item) {
                    is String -> if (item.isNotBlank()) xmux.put(target, item)
                    is Number -> xmux.put(target, "${item.toLong()}-${item.toLong()}")
                    is JSONArray -> xmux.put(target, item)
                    is JSONObject -> xmux.put(target, item)
                }
            }
            val keepAlive = source.opt("h_keep_alive_period")
                ?: source.opt("hKeepAlivePeriod")
            if (keepAlive is Number) xmux.put("h_keep_alive_period", keepAlive)
            // The core forbids setting both limits. Keep Xray's explicit
            // max_concurrency when both aliases are present.
            if (xmux.has("max_concurrency") && xmux.has("max_connections")) {
                xmux.remove("max_connections")
            }
            if (xmux.length() > 0) transport.put("xmux", xmux)
        }
    }

    fun create(
        profile: VlessProfile,
        fullRoute: Boolean = false,
        appRouting: AppRoutingSettings = AppRoutingSettings(),
        wsHostMode: VlessWsHostMode = VlessWsHostMode.PROFILE,
        runtimePolicy: String? = null
    ): String {
        appRouting.requireValid()
        require(profile.network in setOf("tcp", "ws", "grpc", "http", "httpupgrade", "xhttp")) {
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
                val wsHost = when (wsHostMode) {
                    VlessWsHostMode.PROFILE -> profile.hostHeader
                    VlessWsHostMode.OMIT -> null
                    VlessWsHostMode.SNI_FALLBACK -> profile.serverName?.takeIf { it.isNotBlank() } ?: profile.server
                }
                wsHost?.let { host -> transport.put("headers", JSONObject().put("Host", host)) }
                outbound.put("transport", transport)
            }
            "grpc" -> {
                val transport = JSONObject().put("type", "grpc")
                profile.serviceName?.let { transport.put("service_name", it) }
                outbound.put("transport", transport)
            }
            "http" -> {
                val transport = JSONObject().put("type", "http")
                profile.path?.let { transport.put("path", it) }
                transport.put("host", JSONArray().put(profile.hostHeader?.takeIf { it.isNotBlank() } ?: profile.server))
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
            // Xray share links may contain fp=unsafe. It is not a
            // sing-box uTLS fingerprint and causes the entire outbound to fail
            // during config startup. Emit only fingerprints supported by the
            // bundled sing-box core; otherwise use its native TLS default.
            val supportedFingerprints = setOf(
                "chrome", "firefox", "edge", "safari", "360", "qq",
                "ios", "android", "random", "randomized"
            )
            val fingerprint = profile.fingerprint
                ?.trim()
                ?.lowercase()
                ?.takeIf { it in supportedFingerprints }
            if (fingerprint != null) {
                tls.put(
                    "utls",
                    JSONObject()
                        .put("enabled", true)
                        .put("fingerprint", fingerprint)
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

        // Use DNS-over-HTTPS, not UDP. The device log showed HTTP 503 for
        // UDP :53 sent as a VLESS packet connection. DoH is ordinary TCP/TLS
        // traffic over the selected VLESS transport and uses Cloudflare's
        // certificate name while dialing the resolver's stable IP address.
        val dnsServer = JSONObject()
            .put("type", "https")
            .put("tag", "remote-dns")
            .put("server", DNS_RESOLVER)
            .put("server_port", 443)
            .put("path", "/dns-query")
            .put("tls", JSONObject()
                .put("enabled", true)
                .put("server_name", "cloudflare-dns.com"))
            .put("detour", "proxy")

        val tun = JSONObject()
            .put("type", "tun")
            .put("tag", "vento-tun")
            .put("interface_name", "vento0")
            .put("address", JSONArray().put("172.19.0.1/30").apply { if (fullRoute) put("fdfe:dcba:9876::1/126") })
            .put("mtu", 1500)
            .put("auto_route", true)
            .put("strict_route", true)
            // DNS-only by default for limited callers; production explicitly requests fullRoute=true.
            .put("route_address", if (fullRoute) JSONArray().put("0.0.0.0/0").put("::/0") else JSONArray().put("$DNS_RESOLVER/32"))
        // Scoped Android VPNs use the userspace stack; the default stack is
        // unchanged for ordinary all-app routing and empty exclusions.
        if (appRouting.mode != AppRoutingMode.ALL && appRouting.packages.isNotEmpty()) {
            tun.put("stack", "gvisor")
        }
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

        val route = JSONObject()
            .put("final", "proxy")
            .put("auto_detect_interface", true)
        CidrRouting.appendRules(route, appRouting)

        val config = JSONObject()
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
            .put("route", route)
            .toString()
        return XrayRuntimePolicy.apply(config, runtimePolicy)
    }
}

