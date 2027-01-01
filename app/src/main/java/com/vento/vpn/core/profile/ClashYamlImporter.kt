package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor
import java.net.URI

/** Safe importer for the common Clash/Mihomo proxy and group subset. */
object ClashYamlImporter {
    private const val LIMIT = 10 * 1024 * 1024

    fun looksLikeConfig(value: String): Boolean {
        val text = value.removePrefix("\uFEFF").trimStart()
        val first = text.lineSequence().map(String::trim)
            .firstOrNull { it.isNotEmpty() && !it.startsWith("#") && it != "---" }.orEmpty()
        val hasRootProxySection = Regex("(?m)^(?:proxies|proxy-groups|proxy-providers):\\s*(?:#.*)?$").containsMatchIn(text)
        return first.startsWith("proxies:") || first.startsWith("proxy-groups:") ||
            first.startsWith("mixed-port:") || (first.startsWith("port:") && text.contains("\nproxies:")) ||
            hasRootProxySection
    }

    fun providerUrls(source: String): Map<String, String> {
        if (source.length > LIMIT) throw VpnShareLinkParseException("Clash/Mihomo YAML больше 10 МБ")
        val options = LoaderOptions().apply {
            isAllowDuplicateKeys = false
            maxAliasesForCollections = 50
            codePointLimit = LIMIT
        }
        val root = runCatching { Yaml(SafeConstructor(options)).load<Any?>(source) as? Map<*, *> }
            .getOrNull() ?: return emptyMap()
        return validatedProviderDefinitions(root).mapNotNull { (name, provider) ->
            if (provider.str("type").equals("http", true)) name to provider.str("url") else null
        }.toMap()
    }

    /** Normalize names exactly once. Duplicates after trimming would otherwise
     * replace a provider silently and change fallback membership/order. */
    private fun validatedProviderDefinitions(root: Map<*, *>): Map<String, Map<*, *>> {
        if (!root.containsKey("proxy-providers")) return emptyMap()
        val providers = root["proxy-providers"] as? Map<*, *>
            ?: throw VpnShareLinkParseException("Некорректный раздел Clash/Mihomo proxy-providers")
        val result = linkedMapOf<String, Map<*, *>>()
        providers.forEach { (rawName, rawValue) ->
            val name = (rawName as? String)?.trim().orEmpty()
            val provider = rawValue as? Map<*, *>
                ?: throw VpnShareLinkParseException("Некорректное описание Clash/Mihomo proxy-provider")
            if (name.isBlank() || name in result)
                throw VpnShareLinkParseException("Пустое или неоднозначное имя Clash/Mihomo proxy-provider")
            val type = provider.str("type")
            if (!type.equals("inline", true) && (!type.equals("http", true) || provider.str("url").isBlank()))
                throw VpnShareLinkParseException("Clash/Mihomo proxy-provider должен иметь type: http с URL или type: inline")
            result[name] = provider
        }
        return result
    }

    fun providerHeaders(source: String): Map<String, Map<String, String>> {
        if (source.length > LIMIT) throw VpnShareLinkParseException("Clash/Mihomo YAML больше 10 МБ")
        val options = LoaderOptions().apply {
            isAllowDuplicateKeys = false
            maxAliasesForCollections = 50
            codePointLimit = LIMIT
        }
        val root = runCatching { Yaml(SafeConstructor(options)).load<Any?>(source) as? Map<*, *> }
            .getOrNull() ?: return emptyMap()
        val providers = root["proxy-providers"] as? Map<*, *> ?: return emptyMap()
        val blockedHeaders = setOf(
            "x-hwid", "x-device-model", "x-ver-os", "x-device-locale", "accept-language",
            "x-device-id", "x-install-id", "x-installation-id", "x-device-uuid", "x-hardware-id"
        )
        return providers.mapNotNull { (rawName, rawValue) ->
            val name = rawName?.toString()?.trim().orEmpty()
            val definition = rawValue as? Map<*, *> ?: return@mapNotNull null
            val rawHeaders = definition["header"] as? Map<*, *> ?: return@mapNotNull null
            val headers = rawHeaders.mapNotNull { (rawKey, rawValueHeader) ->
                val key = rawKey?.toString()?.trim().orEmpty()
                val value = when (rawValueHeader) {
                    is List<*> -> rawValueHeader.firstOrNull()?.toString().orEmpty()
                    null -> ""
                    else -> rawValueHeader.toString()
                }
                if (key.matches(Regex("[A-Za-z0-9-]{1,64}")) &&
                    key.lowercase() !in blockedHeaders && value.isNotBlank() && value.length <= 512
                ) key to value else null
            }.toMap()
            if (name.isNotBlank() && headers.isNotEmpty()) name to headers else null
        }.toMap()
    }

    fun parse(source: String, providerPayloads: Map<String, String> = emptyMap()): SingBoxConfigImporter.Result {
        if (source.length > LIMIT) throw VpnShareLinkParseException("Clash/Mihomo YAML больше 10 МБ")
        val options = LoaderOptions().apply {
            isAllowDuplicateKeys = false
            maxAliasesForCollections = 50
            codePointLimit = LIMIT
        }
        val root = try {
            Yaml(SafeConstructor(options)).load<Any?>(source) as? Map<*, *>
        } catch (error: Exception) {
            // Keep the parser's actionable reason so malformed provider YAML can be
            // diagnosed instead of collapsing every failure into the same message.
            throw VpnShareLinkParseException(
                "Некорректный Clash/Mihomo YAML: ${error.message?.lineSequence()?.firstOrNull().orEmpty()}"
            )
        } ?: throw VpnShareLinkParseException("Пустая конфигурация Clash/Mihomo")
        val inlineProxies = root["proxies"] as? List<*> ?: emptyList<Any>()
        val providerDefinitions = validatedProviderDefinitions(root)
        val providerProxies = linkedMapOf<String, List<*>>()
        val expectedRemote = providerDefinitions.filterValues { it.str("type").equals("http", true) }.keys
        if (providerPayloads.keys != expectedRemote)
            throw VpnShareLinkParseException("Не получены все Clash/Mihomo proxy-providers")
        // Declaration order, not transport completion/map order, controls
        // standalone rows. Automatic group inclusion uses sorted names instead.
        providerDefinitions.forEach { (name, definition) ->
            val nodes = if (definition.str("type").equals("inline", true)) {
                definition.value("payload") as? List<*>
                    ?: throw VpnShareLinkParseException("Некорректный inline Clash/Mihomo proxy-provider")
            } else {
                val payload = providerPayloads.getValue(name)
                if (payload.length > LIMIT) throw VpnShareLinkParseException("Файл proxy-provider больше 10 МБ")
                parseClashProviderUriNodes(payload) ?: run {
                    val providerRoot = runCatching {
                        Yaml(SafeConstructor(LoaderOptions().apply {
                            isAllowDuplicateKeys = false
                            maxAliasesForCollections = 50
                            codePointLimit = LIMIT
                        })).load<Any?>(payload) as? Map<*, *>
                    }.getOrNull()
                    providerRoot?.get("proxies") as? List<*>
                        ?: throw VpnShareLinkParseException("Некорректный Clash/Mihomo proxy-provider")
                }
            }
            providerProxies[name] = nodes
        }
        if (inlineProxies.isEmpty() && providerProxies.isEmpty()) {
            throw VpnShareLinkParseException("В Clash/Mihomo YAML отсутствуют inline proxies и загруженные proxy-providers")
        }
        val proxySources = inlineProxies.map { null to it } +
            providerProxies.flatMap { (providerName, nodes) -> nodes.map { providerName to it } }
        val providerNodeTags = linkedMapOf<String, MutableList<String>>()
        val inlineProxyTags = linkedSetOf<String>()
        val proxyNamesByTag = linkedMapOf<String, String>()
        val proxyTypesByTag = linkedMapOf<String, String>()
        val outbounds = JSONArray()
        val endpoints = JSONArray()
        val tagsByName = linkedMapOf<String, MutableList<String>>()
        val used = linkedSetOf<String>()
        val skipped = linkedSetOf<String>()
        val uriLeaves = linkedMapOf<String, Pair<String, VpnProfile>>()

        proxySources.forEachIndexed { index, sourceEntry ->
            val providerName = sourceEntry.first
            val item = sourceEntry.second
            if (item is ClashProviderUriNode) {
                val tag = unique(item.name, used)
                val entry = item.entry
                val out = JSONObject().put("tag", tag).put("display_name", item.name)
                item.description?.let { out.put("description", it) }
                if (entry != null) {
                    out.put("type", "vento:clash-uri-leaf")
                    uriLeaves[tag] = entry
                } else {
                    out.put("type", "unsupported:${item.type}")
                    skipped += "uri"
                }
                outbounds.put(out)
                tagsByName.getOrPut(item.name) { mutableListOf() } += tag
                proxyNamesByTag[tag] = item.name
                proxyTypesByTag[tag] = item.type
                providerNodeTags.getOrPut(requireNotNull(providerName)) { mutableListOf() } += tag
                return@forEachIndexed
            }
            val p = item as? Map<*, *> ?: run { skipped += "proxy-entry"; return@forEachIndexed }
            val server = p.str("server")
            // Keep provider-supplied labels from common Clash/Mihomo exporters.
            // An endpoint is a more useful fallback than a fabricated Proxy N label.
            val sourceName = p.str("name", "remarks", "ps", "tag", "title")
            // Preserve the original YAML selector name for group references/filters.
            val selectorName = sourceName.ifBlank { server }
            val description = cleanProviderDescription(p.str("serverDescription", "server-description", "description"))
            val name = bestProviderLabel(server, *providerLabelFields.map { p.str(it) }.toTypedArray(), p.str("tag"), description)
            val type = p.str("type").lowercase()
            val normalized = if (type == "ss") "shadowsocks" else type
            fun preserveUnavailable() {
                val tag = unique(selectorName.ifBlank { "unavailable-${index + 1}" }, used)
                val display = JSONObject().put("type", "unsupported:$normalized").put("tag", tag).put("display_name", name)
                description?.let { display.put("description", it) }
                outbounds.put(display)
                tagsByName.getOrPut(selectorName) { mutableListOf() } += tag
                proxyNamesByTag[tag] = selectorName
                proxyTypesByTag[tag] = normalized
                if (providerName == null) inlineProxyTags += tag
                else providerNodeTags.getOrPut(providerName) { mutableListOf() } += tag
            }
            if (normalized !in setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic", "wireguard", "socks5", "http")) {
                skipped += type.ifBlank { "unknown" }; run { preserveUnavailable(); return@forEachIndexed }
            }
            // HTTPS CONNECT is representable, but SOCKS-over-TLS and unmodeled
            // CONNECT/TLS directives must never fall back to cleartext.
            if (normalized in setOf("socks5", "http") && p.containsKey("tls") &&
                p["tls"]?.toString()?.lowercase() !in setOf("true", "false", "1", "0")) {
                skipped += "$normalized-tls"
                run { preserveUnavailable(); return@forEachIndexed }
            }
            if (normalized == "socks5" && p.bool("tls")) {
                skipped += "$normalized-tls"
                run { preserveUnavailable(); return@forEachIndexed }
            }
            if (normalized == "http" && p.bool("tls")) {
                val allowed = setOf("type", "name", "tag", "server", "port", "username", "password",
                    "tls", "servername", "server-name", "sni", "skip-cert-verify", "skip_cert_verify",
                    "alpn", "network", "serverDescription", "server-description", "description") + providerLabelFields
                val unsafe = p.keys.any { it !is String || it !in allowed } ||
                    listOf("skip-cert-verify", "skip_cert_verify").any {
                        p.containsKey(it) && p[it]?.toString()?.lowercase() !in setOf("false", "0")
                    } ||
                    listOf("servername", "server-name", "sni").any { p.containsKey(it) && p[it] !is String } ||
                    listOf("servername", "server-name", "sni").mapNotNull { p[it] }.distinct().size > 1 ||
                    (p.containsKey("alpn") && when (val value = p["alpn"]) {
                        is String -> value != "http/1.1"
                        is List<*> -> value.isNotEmpty() && value != listOf("http/1.1")
                        else -> true
                    }) ||
                    p.str("network").let { it.isNotBlank() && !it.equals("tcp", true) }
                if (unsafe) {
                    skipped += "http-tls"
                    run { preserveUnavailable(); return@forEachIndexed }
                }
            }
            val portsSpec = if (normalized == "hysteria2") p.str("ports", "mport") else ""
            val hoppingPorts = portsSpec.split(',').map(String::trim).filter(String::isNotBlank).mapNotNull { item ->
                val parts = item.split('-', limit = 2)
                val low = parts[0].toIntOrNull() ?: return@mapNotNull null
                val high = if (parts.size == 2) parts[1].toIntOrNull() else low
                if (low !in 1..65535 || high !in low..65535) null else "$low:$high"
            }
            if (portsSpec.isNotBlank() && hoppingPorts.isEmpty()) { skipped += type; run { preserveUnavailable(); return@forEachIndexed } }
            val port = p.value("port")?.toString()?.toIntOrNull()
                ?.takeIf { it in 1..65535 }
                ?: hoppingPorts.firstOrNull()?.substringBefore(':')?.toIntOrNull()
            if (server.isBlank() || port == null || port !in 1..65535) { skipped += type; run { preserveUnavailable(); return@forEachIndexed } }
            val tag = unique(selectorName, used)
            val singBoxType = if (normalized == "socks5") "socks" else normalized
            val out = JSONObject().put("type", singBoxType).put("tag", tag).put("display_name", name).put("server", server).put("server_port", port)
            description?.let { out.put("serverDescription", it) }
            when (normalized) {
                "vless", "vmess" -> {
                    val uuid = p.str("uuid")
                    if (uuid.isBlank()) { skipped += type; run { preserveUnavailable(); return@forEachIndexed } }
                    out.put("uuid", uuid)
                    if (normalized == "vless") p.str("flow").takeIf(String::isNotBlank)?.let { out.put("flow", it) }
                    else {
                        p.value("alter-id", "alter_id")?.toString()?.toIntOrNull()?.let { out.put("alter_id", it) }
                        out.put("security", p.str("cipher", "security").ifBlank { "auto" })
                    }
                }
                "socks5", "http" -> {
                    p.str("username").takeIf(String::isNotBlank)?.let { out.put("username", it) }
                    p.str("password").takeIf(String::isNotBlank)?.let { out.put("password", it) }
                    if (normalized == "socks5") out.put("version", "5")
                }
                "trojan" -> { val pass=p.str("password"); if(pass.isBlank()){skipped+=type;run { preserveUnavailable(); return@forEachIndexed }};out.put("password",pass) }
                "shadowsocks" -> {
                    val method=p.str("cipher","method"); val pass=p.str("password")
                    if(method.isBlank()||pass.isBlank()){skipped+=type;run { preserveUnavailable(); return@forEachIndexed }}
                    val plugin=p.str("plugin")
                    val pluginOpts=p.value("plugin-opts","plugin_opts") as? Map<*,*>
                    if(plugin.isNotBlank()){
                        if(plugin !in setOf("obfs-local","v2ray-plugin")){skipped += "shadowsocks-plugin:$plugin";run { preserveUnavailable(); return@forEachIndexed }}
                        out.put("plugin",plugin)
                        val opts=pluginOpts?.entries?.mapNotNull { (key,value) ->
                            val k=key?.toString()?.trim().orEmpty()
                            if(k.isBlank()||value==null) null
                            else if(value is Boolean) if(value) k else null
                            else "$k=${value}"
                        }?.joinToString(";")
                        if(!opts.isNullOrBlank())out.put("plugin_opts",opts)
                    } else if(pluginOpts?.isNotEmpty()==true) {
                        skipped += "shadowsocks-plugin-options";run { preserveUnavailable(); return@forEachIndexed }
                    }
                    out.put("method",method).put("password",pass)
                }
                "hysteria" -> {
                    val auth=p.str("auth-str","auth"); if(auth.isBlank()){skipped+=type;run { preserveUnavailable(); return@forEachIndexed }}
                    out.put("auth_str",auth)
                    p.value("up","up-mbps","up_mbps")?.toString()?.let(::bandwidth)?.let { out.put("up_mbps",it) }
                    p.value("down","down-mbps","down_mbps")?.toString()?.let(::bandwidth)?.let { out.put("down_mbps",it) }
                    addObfs(out,p.value("obfs"))
                }
                "hysteria2" -> {
                    val pass=p.str("password")
                    if(pass.isBlank()){skipped+=type;run { preserveUnavailable(); return@forEachIndexed }}
                    out.put("password",pass)
                    if(hoppingPorts.isNotEmpty()){
                        out.remove("server_port")
                        out.put("server_ports",JSONArray(hoppingPorts))
                    }
                    p.value("hop-interval","hop_interval")?.toString()?.takeIf(String::isNotBlank)?.let { raw ->
                        val interval = raw.toIntOrNull()?.let { "${it}s" } ?: raw
                        out.put("hop_interval",interval)
                    }
                    addObfs(out,p.value("obfs"))
                }
                "tuic" -> {
                    val uuid=p.str("uuid");val pass=p.str("password")
                    if(uuid.isBlank()||pass.isBlank()){skipped+=type;run { preserveUnavailable(); return@forEachIndexed }}
                    out.put("uuid",uuid).put("password",pass)
                    p.str("congestion-controller","congestion_control").takeIf(String::isNotBlank)?.let { out.put("congestion_control",it) }
                    p.str("udp-relay-mode","udp_relay_mode").takeIf(String::isNotBlank)?.let { out.put("udp_relay_mode",it) }
                }
                "wireguard" -> {
                    val config = clashWireGuardConfig(p, name)
                    if (config == null) { skipped += "wireguard"; run { preserveUnavailable(); return@forEachIndexed } }
                    val profile = runCatching { VpnShareLinkParser.parse(config) as? WireGuardProfile }.getOrNull()
                    if (profile == null) { skipped += "wireguard"; run { preserveUnavailable(); return@forEachIndexed } }
                    val peer = JSONObject()
                        .put("address", profile.server).put("port", profile.port)
                        .put("public_key", profile.peerPublicKey)
                        .put("allowed_ips", JSONArray(profile.allowedIps))
                    profile.presharedKey?.let { peer.put("pre_shared_key", it) }
                    profile.persistentKeepalive?.let { peer.put("persistent_keepalive_interval", it.toIntOrNull() ?: it) }
                    val endpoint = JSONObject()
                        .put("type", "wireguard").put("tag", tag).put("display_name", name)
                        .put("system", false).put("mtu", profile.mtu ?: 1408)
                        .put("address", JSONArray(profile.addresses))
                        .put("private_key", profile.privateKey)
                        .put("dns", JSONArray(profile.dns))
                        .put("peers", JSONArray().put(peer))
                    // Preserve validated legacy AmneziaWG options through the sing-box
                    // endpoint bridge; otherwise they disappear before profile storage.
                    profile.amneziaOptions.forEach { (key, value) -> endpoint.put(key, value) }
                    endpoints.put(endpoint)
                }
            }
            // Register only after the protocol-specific validation above succeeded.
            proxyNamesByTag[tag] = selectorName
            tagsByName.getOrPut(selectorName) { mutableListOf() } += tag
            proxyTypesByTag[tag] = singBoxType
            if (providerName == null) inlineProxyTags += tag
            else providerNodeTags.getOrPut(providerName) { mutableListOf() } += tag

            val reality=p.value("reality-opts","reality_opts") as? Map<*,*>
            if(p.bool("tls")||reality!=null){
                val tls=JSONObject().put("enabled",true)
                p.str("servername","server-name","sni").takeIf(String::isNotBlank)?.let { tls.put("server_name",it) }
                if(p.bool("skip-cert-verify","skip_cert_verify")) tls.put("insecure",true)
                val alpn=p.value("alpn")?.let(::strings).orEmpty();if(alpn.isNotEmpty())tls.put("alpn",JSONArray(alpn))
                p.str("client-fingerprint","client_fingerprint").takeIf(String::isNotBlank)?.let { tls.put("utls",JSONObject().put("enabled",true).put("fingerprint",it)) }
                if(reality!=null){
                    val r=JSONObject().put("enabled",true)
                    reality.str("public-key","public_key").takeIf(String::isNotBlank)?.let { r.put("public_key",it) }
                    reality.str("short-id","short_id").takeIf(String::isNotBlank)?.let { r.put("short_id",it) }
                    tls.put("reality",r)
                }
                out.put("tls",tls)
            }
            // Clash uses legacy "h2" for HTTP/2 transport; sing-box expects "http".
            val network=p.str("network").ifBlank { "tcp" }.lowercase().let { if (it == "h2") "http" else it }
            if(network!="tcp"){
                val transport=JSONObject().put("type",network)
                val optKey=when(network){"ws"->listOf("ws-opts","ws_opts");"grpc"->listOf("grpc-opts","grpc_opts");"h2","http"->listOf("h2-opts","h2_opts","http-opts","http_opts");"xhttp"->listOf("xhttp-opts","xhttp_opts");else->emptyList()}
                val opts=p.value(*optKey.toTypedArray()) as? Map<*,*>
                if(opts!=null){
                    opts.str("path").takeIf(String::isNotBlank)?.let { transport.put("path",it) }
                    val headers=opts.value("headers") as? Map<*,*>
                    val headerHost = headers?.str("Host","host")
                        ?.takeIf(String::isNotBlank)
                        ?: strings(opts.value("host")).firstOrNull()
                    headerHost?.takeIf(String::isNotBlank)?.let { host ->
                        if (network == "ws" || network == "xhttp") transport.put("headers", JSONObject().put("Host", host))
                        else if (network == "http") transport.put("host", JSONArray().put(host))
                    }
                    opts.str("grpc-service-name","service-name","service_name").takeIf(String::isNotBlank)?.let { transport.put("service_name",it) }
                    opts.str("mode").takeIf(String::isNotBlank)?.let { transport.put("mode",it) }
                    opts.value("extra")?.let { transport.put("extra",if(it is Map<*,*>) JSONObject(it.entries.associate { e->e.key.toString() to e.value }) else it.toString()) }
                }
                out.put("transport",transport)
            }
            outbounds.put(out)
        }

        // Resolve nested proxy-groups and fetched provider-backed entries into
        // source-local leaf identities. Explicit use order is preserved; Mihomo
        // include-all flags sort the included proxy/provider names.
        // Compare code points (UTF-8 lexical order), including non-BMP names.
        val publicationNameOrder = Comparator<String> { left, right ->
            var a = 0
            var b = 0
            while (a < left.length && b < right.length) {
                val x = left.codePointAt(a)
                val y = right.codePointAt(b)
                if (x != y) return@Comparator x.compareTo(y)
                a += Character.charCount(x)
                b += Character.charCount(y)
            }
            (left.length - a).compareTo(right.length - b)
        }
        val groupDefinitions = (root["proxy-groups"] as? List<*>).orEmpty()
            .mapNotNull { it as? Map<*, *> }
        val groupsByName = groupDefinitions.mapNotNull { group ->
            group.str("name").takeIf(String::isNotBlank)?.let { it to group }
        }.toMap()
        val resolvedGroupMembers = mutableMapOf<String, List<String>>()
        val resolvingGroups = linkedSetOf<String>()
        fun resolveGroupMembers(groupName: String): List<String> {
            resolvedGroupMembers[groupName]?.let { return it }
            val group = groupsByName[groupName] ?: return emptyList()
            if (!resolvingGroups.add(groupName)) {
                skipped += "proxy-group-cycle:$groupName"
                return listOf("@unresolved-cycle:$groupName")
            }
            val members = linkedSetOf<String>()
            val ordered = group.str("type").equals("fallback", true)
            val includedTags = linkedSetOf<String>()
            (group["proxies"] as? List<*>).orEmpty().forEach { rawMember ->
                val member = rawMember?.toString()?.trim().orEmpty()
                if (member.isBlank()) return@forEach
                when {
                    tagsByName.containsKey(member) -> {
                        val matchingTags = tagsByName.getValue(member)
                        members += matchingTags
                    }
                    groupsByName.containsKey(member) -> {
                        if (ordered && groupsByName.getValue(member).str("type").lowercase() != "fallback")
                            members += "@unresolved-strategy:$member"
                        members += resolveGroupMembers(member)
                    }
                    member.equals("DIRECT", true) || member.equals("REJECT", true) ||
                        member.equals("GLOBAL", true) || member.equals("PASS", true) -> {
                        skipped += "proxy-group-member:$member"
                        if (ordered) members += "@unresolved-service:$member"
                    }
                    else -> { skipped += "proxy-group-member-unresolved:$member"; members += "@unresolved-member:$member" }
                }
            }

            val groupFilter = group.str("filter", "filter")
            val groupExcludeFilter = group.str("exclude-filter", "exclude_filter")
            val groupExcludeTypes = splitTypes(group.value("exclude-type", "exclude_type"))
            fun includedByGroupFilters(tag: String): Boolean {
                val name = proxyNamesByTag[tag].orEmpty()
                return groupFilter.isBlank() || matchesClashFilter(name, groupFilter)
            }
            fun addProviderNodes(providerName: String) {
                val tags = providerNodeTags[providerName]
                if (tags.isNullOrEmpty()) {
                    skipped += "proxy-group-provider-unresolved"
                    members += "@unresolved-provider:$providerName"
                    return
                }
                val definition = providerDefinitions[providerName]
                val providerFilter = definition?.str("filter")
                val providerExcludeFilter = definition?.str("exclude-filter", "exclude_filter")
                val providerExcludeTypes = splitTypes(definition?.value("exclude-type", "exclude_type"))
                tags.filter { tag ->
                    val name = proxyNamesByTag[tag].orEmpty()
                    val type = proxyTypesByTag[tag].orEmpty()
                    (providerFilter.isNullOrBlank() || matchesClashFilter(name, providerFilter)) &&
                        (providerExcludeFilter.isNullOrBlank() || !matchesClashFilter(name, providerExcludeFilter)) &&
                        type !in providerExcludeTypes && includedByGroupFilters(tag)
                }.forEach { includedTags += it }
            }
            val includeAll = group.bool("include-all")
            val includeAllProviders = includeAll || group.bool("include-all-providers")
            // include-all-providers replaces explicit use; it does not append
            // to a manually prioritised list. Provider leaf order remains intact.
            if (!includeAllProviders) strings(group.value("use")).forEach(::addProviderNodes)
            if (includeAll || group.bool("include-all-proxies")) {
                inlineProxyTags.filter(::includedByGroupFilters)
                    .sortedWith { left, right ->
                        publicationNameOrder.compare(proxyNamesByTag[left].orEmpty(), proxyNamesByTag[right].orEmpty())
                    }.forEach { includedTags += it }
            }
            if (includeAllProviders) {
                providerDefinitions.keys.sortedWith(publicationNameOrder).forEach(::addProviderNodes)
            }
            // exclude-type applies only to automatic inclusion. If a node was
            // also named explicitly in the group, keep that explicit membership.
            members += includedTags.filter { proxyTypesByTag[it].orEmpty() !in groupExcludeTypes }
            // Exclude-filter applies to the final group membership, including explicit proxy entries.
            if (groupExcludeFilter.isNotBlank()) {
                members.removeAll { tag ->
                    !(ordered && tag.startsWith("@unresolved-")) &&
                        matchesClashFilter(proxyNamesByTag[tag].orEmpty(), groupExcludeFilter)
                }
            }

            resolvingGroups.remove(groupName)
            return members.toList().also { resolvedGroupMembers[groupName] = it }
        }
        // The imported JSON has already flattened groups. Carry a separate
        // witness for only those YAML selections whose actual membership/order
        // is exact before flattening, including plain inline/HTTP providers.
        val manualSelectorTags = linkedSetOf<String>()
        val unavailablePolicyNames = linkedSetOf<String>()
        val generatedGroupTags = linkedMapOf<String, MutableList<String>>()
        val groupNameCounts = groupDefinitions.groupingBy { it.str("name") }.eachCount()
        fun exactFlatSelector(g: Map<*, *>, name: String, members: List<String>): Boolean {
            val groupFields = setOf("name", "type", "proxies", "use", "include-all-providers",
                "default-selected", "disable-udp", "serverDescription", "server-description", "description")
            if (g.containsKey("disable-udp") && g["disable-udp"] != false) return false
            if (g["name"] !is String || g["name"] != name || groupNameCounts[name] != 1 ||
                name in tagsByName || g.keys.any { it !is String || it !in groupFields }) return false
            fun refs(key: String): List<String>? {
                if (!g.containsKey(key)) return emptyList()
                val raw = g[key] as? List<*> ?: return null
                if (raw.any { it !is String || it.isBlank() || it != it.trim() }) return null
                val result = raw.filterIsInstance<String>()
                return result.takeIf { it.size == it.toSet().size }
            }
            val explicit = refs("proxies") ?: return false
            val use = refs("use") ?: return false
            val all = if (g.containsKey("include-all-providers"))
                g["include-all-providers"] as? Boolean ?: return false else false
            val exact = mutableListOf<String>()
            for (ref in explicit) {
                if (ref in groupsByName || ref.uppercase() in setOf("DIRECT", "REJECT", "GLOBAL", "PASS", "COMPATIBLE"))
                    return false
                exact += tagsByName[ref]?.singleOrNull() ?: return false
            }
            val providerRefs = if (all) providerDefinitions.keys.sortedWith(publicationNameOrder) else use
            val providerFields = setOf("type", "url", "payload", "path", "interval", "header")
            for (provider in providerRefs) {
                val definition = providerDefinitions[provider] ?: return false
                if (definition.keys.any { it !is String || it !in providerFields }) return false
                val tags = providerNodeTags[provider]?.takeIf { it.isNotEmpty() } ?: return false
                exact += tags
            }
            val labels = exact.map { proxyNamesByTag[it].orEmpty() }
            return exact.size in 1..64 && exact.size == exact.toSet().size &&
                labels.all { it.isNotBlank() && it !in groupsByName } && labels.size == labels.toSet().size &&
                exact == members
        }
        groupDefinitions.forEachIndexed { index, g ->
            val rawType = g.str("type").lowercase()
            val type = when (rawType) {
                "select" -> "selector"
                "url-test" -> "urltest"
                "fallback" -> "fallback"
                // The logical row exists even though current libbox bridge does
                // not execute Mihomo's balancing algorithm. Keep membership and
                // provider label for display; do not convert it to FASTEST.
                "load-balance" -> "clash-load-balance".also { skipped += "proxy-group:$rawType" }
                else -> "unsupported:$rawType".also { skipped += "proxy-group:$rawType" }
            }
            val groupName = g.str("name").ifBlank { "group-${index + 1}" }
            val members = resolveGroupMembers(groupName)
            if (members.isNotEmpty() || groupName.isNotBlank()) {
                val groupTag = unique(groupName, used)
                generatedGroupTags.getOrPut(groupName) { mutableListOf() } += groupTag
                val out = JSONObject().put("type", type).put("tag", groupTag).put("display_name", groupName).put("outbounds", JSONArray(members))
                // The leaf selector bridge cannot enforce these explicit group
                // policies. Keep their row and member inventory, without
                // offering a different behaviour as an automatic connection.
                if (rawType in setOf("select", "url-test", "fallback") && (
                        (g.containsKey("disable-udp") && g["disable-udp"] != false) ||
                        g.containsKey("interface-name") || g.containsKey("routing-mark"))) {
                    unavailablePolicyNames += groupName
                    skipped += "proxy-group-selector-policy"
                }
                // Mihomo default-selected names an actual proxy, not a nested
                // group. Preserve only a unique, source-local leaf that survived
                // group membership/filtering. Do not infer a default from a
                // flattened group or manufacture one for a dynamic policy.
                if (rawType == "select" && g.containsKey("default-selected")) {
                    val rawDefault = g["default-selected"] as? String
                    val explicit = strings(g.value("proxies"))
                    val explicitNested = explicit.any { it in groupsByName }
                    val default = rawDefault?.takeIf { it.isNotBlank() && it == it.trim() && it !in groupsByName &&
                        (!explicitNested || it in explicit) }
                        ?.let { name -> tagsByName[name].orEmpty().filter { it in members }.singleOrNull() }
                    if (default != null) out.put("default", default)
                    else {
                        // Keep the logical row visible, but do not fall back
                        // to an arbitrary member when the provider supplied an
                        // invalid/ambiguous explicit selection.
                        out.getJSONArray("outbounds").put("@unresolved-default:$groupTag")
                        skipped += "proxy-group-default-unresolved"
                        unavailablePolicyNames += groupName
                    }
                }
                cleanProviderDescription(g.str("serverDescription", "server-description", "description"))?.let { out.put("description", it) }
                if (rawType == "select" && exactFlatSelector(g, groupName, members)) manualSelectorTags += groupTag
                outbounds.put(out)
            } else {
                skipped += "proxy-group-empty:$groupName"
            }
            // Provider-backed members are resolved from fetched provider payloads above.
        }
        // The intermediate JSON is flattened. Propagate unsupported policies
        // through the original named group references before handing it off.
        // Match the resolver's proxy-name precedence; include-all adds leaves
        // only, not group edges. The bounded visited set also handles cycles.
        val parentsByChild = mutableMapOf<String, MutableSet<String>>()
        groupDefinitions.forEach { g ->
            val parent = g.str("name")
            if (parent.isNotBlank()) (g["proxies"] as? List<*>).orEmpty().forEach { raw ->
                val child = raw?.toString()?.trim().orEmpty()
                if (child in groupsByName && child !in tagsByName)
                    parentsByChild.getOrPut(child) { linkedSetOf() } += parent
            }
        }
        val pendingBlocked = java.util.ArrayDeque(unavailablePolicyNames)
        while (pendingBlocked.isNotEmpty()) {
            parentsByChild[pendingBlocked.removeFirst()].orEmpty().forEach { parent ->
                if (unavailablePolicyNames.add(parent)) pendingBlocked.addLast(parent)
            }
        }
        val unavailablePolicyGroupTags = unavailablePolicyNames.flatMapTo(linkedSetOf()) { generatedGroupTags[it].orEmpty() }
        if(outbounds.length()==0 && endpoints.length()==0)return SingBoxConfigImporter.Result(emptyList(),skipped.toList())
        val document = JSONObject().put("outbounds",outbounds)
        if (endpoints.length() > 0) document.put("endpoints", endpoints)
        val result=SingBoxConfigImporter.parseClashWithUriLeaves(document.toString(), uriLeaves,
            manualSelectorTags, unavailablePolicyGroupTags)
        val policy = buildRuntimePolicy(root, skipped)
        return result.copy(skippedTypes=(skipped+result.skippedTypes).distinct(), runtimePolicy=policy,
            groups = result.groups.map { it.copy(sourceFormat = "YAML") })
    }


    /** Convert a single-peer Clash/Mihomo WireGuard node through the same validated wg-quick parser. */
    private fun clashWireGuardConfig(proxy: Map<*, *>, name: String): String? {
        val privateKey = proxy.str("private-key", "private_key")
        val publicKey = proxy.str("public-key", "public_key")
        val endpointHost = proxy.str("server")
        val endpointPort = proxy.value("port")?.toString()?.toIntOrNull()
            ?.takeIf { it in 1..65535 } ?: return null
        if (privateKey.isBlank() || publicKey.isBlank() || endpointHost.isBlank()) return null

        val reserved = proxy.value("reserved") as? List<*>
        if (!reserved.isNullOrEmpty()) return null
        val awgRaw = proxy.value("amnezia-wg-option", "amnezia_wg_option")
        val awg = awgRaw as? Map<*, *>
        if (awgRaw != null && awg == null) return null
        // The current profile/core bridge carries the legacy AWG parameter set.
        // Do not silently downgrade an explicitly requested v3 profile.
        if (awg?.get("version")?.toString()?.trim() == "3") return null
        val awgKeys = setOf(
            "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
            "i1", "i2", "i3", "i4", "i5", "header-protection-key", "header_protection_key",
            "content-padding-addition", "content_padding_addition", "rekey-after-time", "rekey_after_time",
            "rekey-timeout", "rekey_timeout", "reject-after-time", "reject_after_time",
            "keepalive-timeout", "keepalive_timeout", "max-handshake-attempts", "max_handshake_attempts",
            "random-trailers", "random_trailers", "disable-cookies", "disable_cookies", "id", "ip", "ib"
        )
        if (awg?.keys?.any { it.toString().lowercase() !in awgKeys && it.toString().lowercase() != "version" } == true) return null

        fun csv(key: String, vararg aliases: String): List<String> {
            val value = proxy.value(key, *aliases)
            return when (value) {
                is List<*> -> value.mapNotNull { it?.toString()?.trim()?.takeIf(String::isNotBlank) }
                null -> emptyList()
                else -> value.toString().split(',').map(String::trim).filter(String::isNotBlank)
            }
        }
        val addresses = (csv("ip") + csv("ipv6")).distinct()
        val allowed = csv("allowed-ips", "allowed_ips")
        if (addresses.isEmpty() || allowed.isEmpty()) return null
        val lines = mutableListOf("# $name", "[Interface]", "PrivateKey = $privateKey",
            "Address = ${addresses.joinToString(", ")}")
        csv("dns").takeIf { it.isNotEmpty() }?.let { lines += "DNS = ${it.joinToString(", ")}" }
        proxy.value("mtu")?.toString()?.toIntOrNull()?.takeIf { it in 576..9000 }?.let { lines += "MTU = $it" }
        // AmneziaWG options belong to [Interface]; placing them after [Peer]
        // makes the wg-quick parser attach them to the peer and silently lose them.
        awg?.forEach { (rawKey, rawValue) ->
            val key = rawKey.toString().lowercase().replace('-', '_')
            if (key != "version") {
                val value = when (rawValue) {
                    is Boolean -> rawValue.toString()
                    is List<*> -> rawValue.joinToString(",")
                    else -> rawValue?.toString().orEmpty()
                }
                if (value.isNotBlank()) lines += "$key = $value"
            }
        }
        lines += "[Peer]"
        lines += "PublicKey = $publicKey"
        proxy.str("pre-shared-key", "preshared-key", "pre_shared_key")
            .takeIf(String::isNotBlank)?.let { lines += "PresharedKey = $it" }
        val host = if (endpointHost.contains(':') && !endpointHost.startsWith("[")) "[$endpointHost]" else endpointHost
        lines += "Endpoint = $host:$endpointPort"
        lines += "AllowedIPs = ${allowed.joinToString(", ")}"
        proxy.value("persistent-keepalive", "persistent_keepalive")?.toString()
            ?.takeIf(String::isNotBlank)?.let { lines += "PersistentKeepalive = $it" }
        return lines.joinToString("\n")
    }

    /** Import common Clash DNS nameservers and rule grammar into Vento runtime policy. */
    private fun buildRuntimePolicy(root: Map<*, *>, skipped: MutableSet<String>): String? {
        val dnsOut = JSONObject()
        val dnsServers = JSONArray()
        val dns = root["dns"] as? Map<*, *>
        val nameservers = dns?.value("nameserver", "default-nameserver")
        strings(nameservers).forEachIndexed { index, addressValue ->
            val rawAddress = addressValue.trim()
            val uri = runCatching { URI(rawAddress) }.getOrNull()
            val scheme = uri?.scheme?.lowercase()
            if (scheme != null && scheme != "https") {
                skipped += "clash-dns:$scheme"
                return@forEachIndexed
            }
            val isHttps = scheme == "https" && !uri?.host.isNullOrBlank()
            if (scheme == "https" && !isHttps) {
                skipped += "clash-dns:invalid-https"
                return@forEachIndexed
            }
            val address = rawAddress.removePrefix("https://").substringBefore('/')
            val host: String
            val port: Int
            if (isHttps) {
                host = uri!!.host
                port = uri.port.takeIf { it in 1..65535 } ?: 443
            } else {
                // Clash DNS entries may use IPv4 host:port, bracketed IPv6 [host]:port,
                // or an unbracketed IPv6 literal without an explicit port.
                val bracketedIpv6 = Regex("^\\[([^]]+)](?::(\\d+))?$").matchEntire(address)
                when {
                    bracketedIpv6 != null -> {
                        host = bracketedIpv6.groupValues[1]
                        val explicitPort = bracketedIpv6.groupValues[2]
                        port = if (explicitPort.isBlank()) 53 else
                            explicitPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: return@forEachIndexed
                    }
                    address.count { it == ':' } == 1 -> {
                        host = address.substringBeforeLast(':')
                        port = address.substringAfterLast(':').toIntOrNull()?.takeIf { it in 1..65535 }
                            ?: return@forEachIndexed
                    }
                    else -> {
                        host = address
                        port = 53
                    }
                }
            }
            if (host.isBlank()) return@forEachIndexed
            val tag = "clash-dns-$index"
            val server = if (isHttps) {
                JSONObject().put("type", "https").put("tag", tag).put("server", host).put("server_port", port)
                    .put("path", uri!!.rawPath?.takeIf(String::isNotBlank) ?: "/dns-query")
                    .put("tls", JSONObject().put("enabled", true).put("server_name", host)).put("detour", "proxy")
            } else when (host) {
                "1.1.1.1", "1.0.0.1" -> JSONObject().put("type", "https").put("tag", tag)
                    .put("server", host).put("server_port", 443).put("path", "/dns-query")
                    .put("tls", JSONObject().put("enabled", true).put("server_name", "cloudflare-dns.com")).put("detour", "proxy")
                "8.8.8.8", "8.8.4.4" -> JSONObject().put("type", "https").put("tag", tag)
                    .put("server", host).put("server_port", 443).put("path", "/dns-query")
                    .put("tls", JSONObject().put("enabled", true).put("server_name", "dns.google")).put("detour", "proxy")
                else -> JSONObject().put("type", "udp").put("tag", tag).put("server", host).put("server_port", port).put("detour", "proxy")
            }
            dnsServers.put(server)
        }
        if (dnsServers.length() > 0) {
            dnsOut.put("servers", dnsServers).put("final", dnsServers.optJSONObject(0)?.optString("tag"))
            dnsOut.put("reverse_mapping", true)
        }
        when (dns?.str("ipv6")?.lowercase()) {
            "false" -> dnsOut.put("strategy", "ipv4_only")
            "true" -> dnsOut.put("strategy", "prefer_ipv6")
        }

        val rules = JSONArray()
        val sourceRules = root["rules"] as? List<*> ?: emptyList<Any>()
        sourceRules.forEach { raw ->
            val line = raw?.toString()?.trim().orEmpty()
            if (line.isBlank() || line.startsWith("#")) return@forEach
            val parts = line.split(',').map(String::trim)
            if (parts.size < 2) { skipped += "clash-rule:malformed"; return@forEach }
            val kind = parts[0].uppercase()
            val value = parts.getOrNull(1).orEmpty()
            val target = parts.getOrNull(2).orEmpty()
            val rule = JSONObject()
            when (kind) {
                "DOMAIN" -> rule.put("domain", JSONArray().put(value))
                "DOMAIN-SUFFIX" -> rule.put("domain_suffix", JSONArray().put(value.removePrefix(".")))
                "DOMAIN-KEYWORD" -> rule.put("domain_keyword", JSONArray().put(value))
                "IP-CIDR", "IP-CIDR6" -> rule.put("ip_cidr", JSONArray().put(value))
                "SRC-IP-CIDR" -> rule.put("source_ip_cidr", JSONArray().put(value))
                "DST-PORT" -> value.toIntOrNull()?.takeIf { it in 1..65535 }?.let { rule.put("port", it) }
                    ?: run { skipped += "clash-rule:$kind"; return@forEach }
                "NETWORK" -> if (value.lowercase() in setOf("tcp", "udp")) rule.put("network", value.lowercase())
                    else { skipped += "clash-rule:$kind"; return@forEach }
                "MATCH", "FINAL" -> { skipped += "clash-rule:$kind"; return@forEach }
                "GEOIP", "GEOSITE", "RULE-SET" -> { skipped += "clash-rule:$kind"; return@forEach }
                else -> { skipped += "clash-rule:$kind"; return@forEach }
            }
            when (target.uppercase()) {
                "DIRECT" -> rule.put("action", "route").put("outbound", "direct")
                "REJECT", "REJECT-DROP", "REJECT-TINYGIF" -> rule.put("action", "reject")
                else -> rule.put("action", "route").put("outbound", "proxy")
            }
            rules.put(rule)
        }
        val policy = JSONObject()
        if (dnsOut.length() > 0) policy.put("dns", dnsOut)
        if (rules.length() > 0) policy.put("route_rules", rules)
        return policy.toString().takeIf { policy.length() > 0 }
    }

    private fun splitTypes(value: Any?): Set<String> = when (value) {
        is List<*> -> value.mapNotNull { it?.toString()?.trim()?.takeIf(String::isNotBlank) }
        is String -> value.split('|').map(String::trim).filter(String::isNotBlank)
        else -> emptyList()
    }.map { when (val type = it.lowercase()) {
        "ss" -> "shadowsocks"
        "socks5" -> "socks"
        else -> type
    } }.toSet()

    /** Mihomo accepts keywords or regular expressions, separated by triple backticks. */
    private fun matchesClashFilter(name: String, rawFilter: String): Boolean {
        val filters = rawFilter.split("```").map(String::trim).filter(String::isNotBlank)
        return filters.any { filter ->
            runCatching { Regex(filter).containsMatchIn(name) }.getOrElse {
                name.contains(filter, ignoreCase = true)
            }
        }
    }

    private fun addObfs(out:JSONObject,value:Any?){
        if(value==null)return
        val map=value as? Map<*,*>
        val kind=map?.str("type")?:value.toString()
        val pass=map?.str("password").orEmpty()
        if(kind.isNotBlank())out.put("obfs",JSONObject().put("type",kind).put("password",pass))
    }
    private fun unique(name:String,used:MutableSet<String>):String{if(used.add(name))return name;var n=2;while(!used.add("$name ($n)"))n++;return "$name ($n)"}
    private fun bandwidth(v:String)=Regex("""^\s*(\d+)""").find(v)?.groupValues?.get(1)?.toIntOrNull()
    private fun strings(v:Any?):List<String> = when(v){is List<*>->v.mapNotNull{it?.toString()?.takeIf(String::isNotBlank)};is String->v.split(',').map(String::trim).filter(String::isNotBlank);else->emptyList()}
    private fun Map<*,*>.value(vararg keys:String):Any?{keys.forEach{if(containsKey(it))return this[it]};return null}
    private fun Map<*,*>.str(vararg keys:String)=value(*keys)?.toString()?.trim().orEmpty()
    private fun Map<*,*>.bool(vararg keys:String)=value(*keys)?.let{it==true||it.toString().equals("true",true)||it.toString()=="1"}==true
}
