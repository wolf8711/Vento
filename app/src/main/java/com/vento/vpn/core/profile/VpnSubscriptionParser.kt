package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject

/** Plain-text, Base64, sing-box and legacy Xray JSON subscription parser. */
object VpnSubscriptionParser {
    data class LinkStats(val rejected: Int, val duplicates: Int)

    data class ParsedSubscription(
        val entries: List<Pair<String, VpnProfile>>,
        val groups: List<SingBoxConfigImporter.Group>,
        val runtimePolicy: String? = null,
        val metadata: Map<String, String> = emptyMap(),
        val routingLinks: List<String> = emptyList(),
        /** Unsupported or malformed entries summarized without exposing credentials or hosts. */
        val skippedTypes: List<String> = emptyList(),
        val linkStats: LinkStats? = null,
        val providerOrder: List<String> = entries.map { it.second.identity }
    )

    /** Log only fixed categories; provider labels and arbitrary type names can contain secrets. */
    fun diagnosticSkippedSummary(types: List<String>): String {
        val safeTokens = setOf("vless", "vmess", "trojan", "ss", "shadowsocks", "hysteria", "hysteria2", "hy2",
            "tuic", "wireguard", "awg", "socks", "socks5", "http", "https-proxy", "snell", "ssr", "ssh", "naive",
            "wireguard:reserved", "socks-tls", "http-tls", "shadowsocks-plugin-options",
            "proxy-group", "proxy-group-cycle", "proxy-group-member", "proxy-group-member-unresolved",
            "proxy-group-provider-unresolved", "proxy-group-empty", "proxy-group-unsupported", "proxy-entry", "clash-dns", "clash-rule",
            "xray-dns", "xray-rule", "json-document", "dns", "routing", "shadowsocks-plugin", "endpoint", "share-link", "uri")
        return types.map { value ->
            when {
                value in safeTokens -> value
                value.substringBefore(':') in safeTokens -> value.substringBefore(':')
                else -> "other"
            }
        }.groupingBy { it }.eachCount().entries.sortedBy { it.key }.joinToString(",") { "${it.key}:${it.value}" }
    }

    fun parseEntries(payload: String): List<Pair<String, VpnProfile>> = parseDetailed(payload).entries

    /**
     * Credentialed HTTPS with an explicit proxy port, a nonempty label, no
     * resource path and no query is the narrowly accepted proxy URI form.
     * Ordinary HTTPS subscription URLs (including explicit ports) are unchanged.
     * Never infer a proxy merely from port 443 or a fragment label.
     */
    internal fun normalizeExplicitHttpsProxyLink(value: String): String {
        if (!value.startsWith("https://", true) || value.substringAfter('#', "").isBlank()) return value
        val uri = runCatching { java.net.URI(value.substringBefore('#')) }.getOrNull() ?: return value
        val credentials = uri.rawUserInfo.orEmpty().split(':', limit = 2)
        if (credentials.size != 2 || credentials.any(String::isBlank) || uri.host.isNullOrBlank() ||
            uri.port !in 1..65535 || uri.rawQuery != null ||
            (!uri.rawPath.isNullOrEmpty() && uri.rawPath != "/")) return value
        return "https-proxy://" + value.substringAfter("://")
    }

    /**
     * Resolve public import deeplinks without decrypting provider-protected crypt links.
     * INCY documents add/import as URL or raw configuration wrappers; Happ add is a URL wrapper.
     */
    fun normalizeImportSource(input: String): String {
        val raw = input.trim().removePrefix("\uFEFF").trimStart()
        require(raw.isNotEmpty()) { "Пустая ссылка импорта" }
        val lower = raw.lowercase()
        if (lower.startsWith("happ://crypt") || lower.startsWith("v2raytun://crypt") ||
            lower.startsWith("incy://crypt1/")) {
            throw VpnShareLinkParseException(
                "Зашифрованная ссылка провайдера не поддерживается напрямую. Добавьте открытую HTTPS-ссылку подписки от провайдера."
            )
        }
        val wrapper = when {
            lower.startsWith("happ://add/") -> raw.substring(11)
            lower.startsWith("incy://add/") -> raw.substring(11)
            lower.startsWith("incy://import/") -> raw.substring(14)
            else -> return normalizeExplicitHttpsProxyLink(raw)
        }
        val rawWrapper = wrapper.trim()
        // Already-recognizable URLs and share links are the inner payload, not
        // an encoded outer wrapper. Decoding them would corrupt %2F/%26 inside
        // paths and query values before the protocol parser sees the URI.
        if (Regex("(?i)^(?:https-proxy|https?|vless|vmess|trojan|ss|shadowsocks|hysteria2?|hy2|tuic|wireguard|wg|socks5?|awg|amneziawg|vpn)://")
                .containsMatchIn(rawWrapper) ||
            rawWrapper.startsWith("[Interface]", true) ||
            rawWrapper.startsWith("{") || rawWrapper.startsWith("[")) {
            return normalizeExplicitHttpsProxyLink(rawWrapper)
        }
        val decoded = java.net.URLDecoder.decode(
            rawWrapper.replace("+", "%2B"), Charsets.UTF_8.name()
        ).trim()
        require(decoded.isNotBlank()) { "В ссылке импорта нет данных" }
        if (decoded.startsWith("https://", true) || decoded.startsWith("http://", true) ||
            decoded.startsWith("https-proxy://", true) ||
            decoded.startsWith("vless://", true) || decoded.startsWith("vmess://", true) ||
            decoded.startsWith("trojan://", true) || decoded.startsWith("ss://", true) ||
            decoded.startsWith("hysteria://", true) || decoded.startsWith("hysteria2://", true) ||
            decoded.startsWith("hy2://", true) || decoded.startsWith("tuic://", true) ||
            decoded.startsWith("wireguard://", true) || decoded.startsWith("awg://", true) ||
            decoded.startsWith("vpn://", true) || decoded.startsWith("[Interface]", true) ||
            decoded.startsWith("{") || decoded.startsWith("[") || decoded.startsWith("proxies:")) {
            return normalizeExplicitHttpsProxyLink(decoded)
        }
        val base64Decoded = decodeBase64(decoded)
        if (!base64Decoded.isNullOrBlank()) return normalizeExplicitHttpsProxyLink(base64Decoded.trim())
        return decoded
    }

    private val knownUriSchemes = listOf(
        "amneziawg", "shadowsocks", "hysteria2", "wireguard", "vless", "vmess",
        "trojan", "hysteria", "tuic", "socks5", "https-proxy", "https", "http", "socks",
        "snell", "ssr", "awg", "hy2", "vpn", "happ", "incy", "wg", "ss"
    )

    /**
     * Linear-time scheme scanner. Known protocols are matched as suffixes so
     * concatenated links after a #label are recognized without logging the
     * label as part of a fabricated scheme. Unknown schemes are counted only
     * at clear token boundaries.
     */
    fun countUriSchemes(value: String): Map<String, Int> {
        val counts = linkedMapOf<String, Int>()
        var cursor = 0
        while (true) {
            val separator = value.indexOf("://", cursor)
            if (separator < 0) break
            val known = knownUriSchemes.firstOrNull { scheme ->
                separator >= scheme.length &&
                    value.regionMatches(separator - scheme.length, scheme, 0, scheme.length, ignoreCase = true)
            }
            val scheme = known ?: run {
                var start = separator - 1
                while (start >= 0 && (value[start].isLetterOrDigit() || value[start] in "+.-")) start--
                val candidate = value.substring(start + 1, separator)
                val hasBoundary = start < 0 || value[start].isWhitespace() || value[start] == ',' || value[start] == ';'
                candidate.takeIf {
                    hasBoundary && it.matches(Regex("(?i)[a-z][a-z0-9+.-]*"))
                }?.lowercase()
            }
            if (scheme != null) counts[scheme] = (counts[scheme] ?: 0) + 1
            cursor = separator + 3
        }
        return counts
    }

    /** Reduce untrusted/unknown scheme tokens to a fixed category before logging. */
    fun diagnosticSchemeSummary(schemes: Map<String, Int>): String {
        val known = knownUriSchemes.toSet()
        val safe = schemes.filterKeys { it in known }
        val otherCount = schemes.filterKeys { it !in known }.values.sum()
        return (safe.entries.sortedBy { it.key }.map { "${it.key}:${it.value}" } +
            listOfNotNull("other:$otherCount".takeIf { otherCount > 0 }))
            .joinToString(",").ifBlank { "none" }
    }

    /**
     * Safe import diagnostics: report only decoding layer sizes and URI scheme
     * counts. Never include node addresses, credentials, names, or share links.
     */
    fun diagnosticLayers(payload: String): List<String> {
        val result = mutableListOf<String>()
        var candidate = payload.trim().removePrefix("\uFEFF").trimStart()
        for (index in 0 until 4) {
            val schemes = countUriSchemes(candidate)
            val summary = diagnosticSchemeSummary(schemes)
            result += "layer=${index + 1} chars=${candidate.length} schemes=$summary"
            val decoded = decodeBase64(candidate) ?: break
            if (decoded == candidate) break
            candidate = decoded
        }
        return result
    }

    /** Returns decoded document candidates for stages that inspect structured imports before parsing. */
    fun structuredImportCandidates(payload: String): List<String> =
        normalizeSubscriptionBody(payload.trim().removePrefix("\uFEFF").trimStart()).structuredCandidates

    internal fun subscriptionMetadata(payload: String): Map<String, String> =
        normalizeSubscriptionBody(payload.trim().removePrefix("\uFEFF").trimStart()).metadata

    fun parseDetailed(payload: String, clashProviderPayloads: Map<String, String> = emptyMap()): ParsedSubscription {
        val raw = payload.trim().removePrefix("\uFEFF").trimStart()
        require(raw.isNotEmpty()) { "Подписка пуста" }

        // Happ-compatible envelope handling: extract metadata/routing directives
        // before attempting whole-body Base64 decoding. This is essential when
        // providers prepend #key: value lines to an otherwise Base64 payload.
        val envelope = normalizeSubscriptionBody(raw)
        val candidates = envelope.payloadCandidates
        envelope.structuredCandidates.forEach { candidate ->
            parseStructuredDocument(candidate, clashProviderPayloads)?.let { parsed ->
                return parsed.copy(metadata = envelope.metadata, routingLinks = envelope.routingLinks,
                    skippedTypes = parsed.skippedTypes + envelope.externalRoutingWarnings())
            }
        }
        val accepted = LinkedHashMap<String, Pair<String, VpnProfile>>()
        // The share identity deduplicates connections, not provider-visible publications.
        data class Publication(val profile: VpnProfile? = null, val unavailable: SingBoxConfigImporter.Group? = null)
        val publications = mutableListOf<Publication>()
        val rejectedPublications = hashSetOf<String>()
        val publicationKeys = hashSetOf<Triple<String, String, String?>>()
        fun accept(entry: Pair<String, VpnProfile>): Boolean {
            val p = entry.second
            val previous = accepted.putIfAbsent(p.identity, entry)
            if (publicationKeys.add(Triple(p.identity, p.name, p.description))) publications += Publication(profile = p)
            return previous != null
        }
        var lastError: Exception? = null
        val skippedUris = linkedMapOf<String, Int>()
        var duplicates = 0
        // Consume each scheme so suffixes such as "socks" in "shadowsocks" cannot match twice.
        val uriStart = Regex("(?i)(?:vless|vmess|trojan|ss|shadowsocks|hysteria2?|hy2|tuic|wireguard|amneziawg|awg|wg|socks5?|https-proxy|http|vpn)://")
        for (candidateText in candidates) {
            // Some providers serialize line breaks as the two-character sequences
            // "\\n"/"\\r" instead of real newlines. Normalize those before
            // splitting; otherwise an unsupported URI can poison the preceding
            // supported link when both are treated as one URI.
            val normalizedText = candidateText
                .replace(Regex("""\\r\\n|\\n|\\r"""), "\n")
            val links = normalizedText.lineSequence().flatMap { rawLine ->
                val line = normalizeExplicitHttpsProxyLink(rawLine.trim())
                if (line.isEmpty()) return@flatMap emptySequence()
                val starts = uriStart.findAll(line).map { it.range.first }.toList()
                if (starts.isEmpty()) {
                    // Preserve unknown schemes as independent skipped entries when
                    // they occupy a complete line, rather than silently ignoring them.
                    return@flatMap if (Regex("(?i)^[a-z][a-z0-9+.-]*://").containsMatchIn(line)) {
                        sequenceOf(line)
                    } else emptySequence()
                }
                starts.mapIndexed { index, start ->
                    val end = starts.getOrNull(index + 1) ?: line.length
                    line.substring(start, end).trim()
                }.asSequence()
            }.filter { it.contains("://") }
            links.forEach { link ->
                try {
                    if (link.startsWith("vpn://", ignoreCase = true)) {
                        AmneziaVpnLinkImporter.parseAll(link).forEach { entry ->
                            if (accept(entry)) duplicates++
                        }
                    } else {
                        val profile = VpnShareLinkParser.parse(link)
                        if (accept(link to profile)) duplicates++
                    }
                } catch (error: Exception) {
                    lastError = error
                    val scheme = link.substringBefore("://").lowercase().takeIf { it.matches(Regex("[a-z][a-z0-9+.-]*")) } ?: "unknown"
                    skippedUris["uri:$scheme"] = (skippedUris["uri:$scheme"] ?: 0) + 1
                    if (rejectedPublications.add(link)) publications += Publication(unavailable =
                        unavailableUriPublication("uri-unavailable:${publications.size}", link))
                }
            }
        }
        val entries = accepted.values.toList().takeIf { it.isNotEmpty() }
            ?: throw VpnShareLinkParseException(
                lastError?.message ?: "Не найдены поддерживаемые ссылки VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC или WireGuard"
            )
        val skipped = skippedUris.entries.map { (type, count) -> "$type:$count" }
        val aliases = publications.mapNotNull { it.profile }.groupingBy { it.identity }.eachCount().filterValues { it > 1 }.keys
        val groups = mutableListOf<SingBoxConfigImporter.Group>()
        val order = publications.mapIndexed { index, item ->
            val p = item.profile
            if (p == null) {
                val group = requireNotNull(item.unavailable)
                groups += group
                providerGroupOrderToken(group.tag)
            } else if (p.identity !in aliases) p.identity else {
                val group = SingBoxConfigImporter.Group("uri-alias:$index", p.name,
                    "uri-alias:single", listOf(p.identity), p.identity, description = p.description)
                groups += group
                providerGroupOrderToken(group.tag)
            }
        }
        return ParsedSubscription(entries, groups, metadata = envelope.metadata, routingLinks = envelope.routingLinks,
            skippedTypes = skipped + envelope.externalRoutingWarnings(), linkStats = LinkStats(skippedUris.values.sum(), duplicates), providerOrder = order)
    }

    private data class NormalizedEnvelope(
        val payloadCandidates: List<String>,
        val structuredCandidates: List<String>,
        val metadata: Map<String, String>,
        val routingLinks: List<String>,
        val externalRoutingCount: Int
    ) {
        fun externalRoutingWarnings(): List<String> = if (externalRoutingCount > 0) listOf("routing:external-provider:$externalRoutingCount") else emptyList()
    }

    /**
     * Happ-compatible subscription envelope:
     * - #key: value lines are metadata, not proxy links;
     * - other full-line # comments are ignored;
     * - happ://routing/ lines are kept separately from server nodes;
     * - one outer Base64 layer is decoded after directive extraction.
     */
    // Current publication takes precedence by semantic field, not by
    // spelling. Keep the existing order within a single layer; never let
    // a deeper canonical name replace an outer compatibility alias.
    private val providerAliasFamilies = listOf(
        listOf("profile-title", "profile-name", "subscription-name"),
        listOf("sort-order", "subscriptions-sort-type"),
        listOf("profile-web-page-url", "homepage")
    )

    internal fun providerMetadataFamily(key: String): List<String> =
        providerAliasFamilies.firstOrNull { key in it } ?: listOf(key)

    private fun normalizeSubscriptionBody(source: String): NormalizedEnvelope {
        val metadata = linkedMapOf<String, String>()
        val routing = mutableListOf<String>()
        // INCY-style routing directives are recognized as metadata, never as
        // servers or instructions to fetch/apply an unreviewed route profile.
        val externalRouting = linkedSetOf<String>()
        val candidates = mutableListOf<String>()
        val structured = mutableListOf<String>()
        var current = source.trim().removePrefix("\uFEFF").trimStart()

        for (layer in 0 until 4) {
            val payloadLines = mutableListOf<String>()
            val layerMetadata = linkedMapOf<String, String>()
            val firstConfigLine = current.lineSequence().map(String::trim)
                .firstOrNull { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith(";") }
            val isWireGuardConfig = isWireGuardConfigStart(firstConfigLine)
            current.lineSequence().forEach { rawLine ->
                val line = rawLine.trim()
                if (line.isEmpty()) return@forEach
                val directive = Regex("^#([a-z0-9-]+)\\s*:\\s*(.*)$", RegexOption.IGNORE_CASE).matchEntire(line)
                when {
                    directive != null -> {
                        val key = directive.groupValues[1].lowercase()
                        if (key !in layerMetadata) layerMetadata[key] = decodeMetaValue(directive.groupValues[2].trim())
                    }
                    line.startsWith("happ://routing/", ignoreCase = true) -> routing += line
                    Regex("(?i)^(?:incy)?://(?:autorouting/|routing/|onadd/).+").matches(line) ||
                        Regex("(?i)^happ://(?:autorouting/|onadd/).+").matches(line) -> externalRouting += line
                    line.startsWith("#") -> if (isWireGuardConfig) payloadLines += rawLine else Unit
                    else -> payloadLines += rawLine
                }
            }
            for (family in providerAliasFamilies) {
                if (family.none { it in metadata }) {
                    family.firstOrNull { it in layerMetadata }?.let { key -> metadata[key] = layerMetadata.getValue(key) }
                }
                family.forEach { layerMetadata.remove(it) }
            }
            layerMetadata.forEach { (key, value) -> if (key !in metadata) metadata[key] = value }
            val cleaned = payloadLines.joinToString("\n").trim()
            if (cleaned.isEmpty()) break
            if (candidates.none { it == cleaned }) candidates += cleaned
            structured += cleaned

            val decoded = decodeBase64(cleaned) ?: break
            if (decoded == cleaned || candidates.contains(decoded)) break
            current = decoded.trim().removePrefix("\uFEFF").trimStart()
        }
        // Preserve the established sort preference key for local-body imports as well.
        metadata["sort-order"]?.let { value -> if ("subscriptions-sort-type" !in metadata) metadata["subscriptions-sort-type"] = value }
        // Keep all payload stages for diagnostics and fallback, but try the
        // deepest successfully decoded body first.
        return NormalizedEnvelope(
            payloadCandidates = candidates.asReversed(),
            structuredCandidates = structured.asReversed(),
            metadata = metadata,
            routingLinks = routing,
            externalRoutingCount = externalRouting.size
        )
    }

    private fun decodeMetaValue(raw: String): String {
        if (!raw.startsWith("base64:", ignoreCase = true)) return raw
        val encoded = raw.substringAfter(':').trim()
        return runCatching {
            val normalized = encoded.replace('-', '+').replace('_', '/')
            val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
            String(java.util.Base64.getDecoder().decode(padded), Charsets.UTF_8)
        }.getOrDefault(raw)
    }

    /**
     * LxBox-compatible document detection after decoding the outer subscription
     * envelope: plain/Base64 URI lists, WireGuard INI, Clash YAML, JSON objects
     * and arrays of sing-box/Xray outbounds all enter the same import path.
     */
    private fun parseStructuredDocument(candidate: String, clashProviderPayloads: Map<String, String>): ParsedSubscription? {
        val original = candidate.trim().removePrefix("\uFEFF").trimStart()
        if (original.isEmpty()) return null
        // WireGuard INI also starts with '['; do not run the JSONC comment
        // stripper on it because subscription labels are ordinary '#' comments.
        val isWireGuardIni = isWireGuardConfigStart(original.lineSequence().map(String::trim)
            .firstOrNull { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith(";") })
        val raw = if (!isWireGuardIni && (original.startsWith("{") || original.startsWith("[") ||
            original.startsWith("//") || original.startsWith("/*") || original.startsWith("#"))) {
            stripJsonComments(original).trimStart()
        } else original
        if (raw.isEmpty()) return null

        val firstConfigLine = raw.lineSequence().map(String::trim)
            .firstOrNull { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith(";") }
        if (isWireGuardConfigStart(firstConfigLine)) {
            val peerConfigs = splitWireGuardPeers(raw)
            val entries = peerConfigs.mapNotNull { config ->
                runCatching {
                    val profile = VpnShareLinkParser.parse(config)
                    profile.identity to (config to profile)
                }.getOrNull()
            }.distinctBy { it.first }.map { it.second }
            if (entries.isEmpty()) throw VpnShareLinkParseException("В WireGuard конфигурации не найдено ни одного корректного [Peer]")
            return ParsedSubscription(entries, emptyList())
        }

        if (ClashYamlImporter.looksLikeConfig(raw)) {
            val imported = ClashYamlImporter.parse(raw, clashProviderPayloads)
            if (imported.entries.isNotEmpty()) {
                return ParsedSubscription(imported.entries, imported.groups, imported.runtimePolicy, skippedTypes = imported.skippedTypes, providerOrder = imported.providerOrder)
            }
            throw VpnShareLinkParseException(
                if (imported.skippedTypes.isEmpty()) "В Clash/Mihomo YAML не найдены поддерживаемые прокси"
                else "Не удалось импортировать типы Clash/Mihomo: ${imported.skippedTypes.joinToString()}"
            )
        }

        if (raw.startsWith("{") || raw.startsWith("[")) {
            val imported = parseJsonSubscription(raw)
            if (imported.entries.isNotEmpty()) {
                return ParsedSubscription(imported.entries, imported.groups, imported.runtimePolicy, skippedTypes = imported.skippedTypes, providerOrder = imported.providerOrder)
            }
            throw VpnShareLinkParseException(
                if (imported.skippedTypes.isEmpty()) "В JSON не найдены поддерживаемые outbound-профили"
                else "Не удалось импортировать outbound-типы: ${imported.skippedTypes.joinToString()}"
            )
        }
        return null
    }

    /** Keep the shared [Interface] section and validate each [Peer] independently. */
    private fun splitWireGuardPeers(source: String): List<String> {
        val interfaceLines = mutableListOf<String>()
        val peerBlocks = mutableListOf<MutableList<String>>()
        var currentPeer: MutableList<String>? = null
        var section = ""
        source.lineSequence().forEach { line ->
            val trimmed = line.trim()
            if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                section = trimmed.substring(1, trimmed.length - 1).trim().lowercase()
                if (section == "peer") {
                    currentPeer = mutableListOf("[Peer]")
                    peerBlocks += currentPeer!!
                } else currentPeer = null
                if (section != "peer") interfaceLines += line
            } else if (section == "peer") {
                currentPeer?.add(line)
            } else {
                interfaceLines += line
            }
        }
        if (peerBlocks.isEmpty()) return listOf(source)
        val base = interfaceLines.joinToString("\n").trim()
        return peerBlocks.map { block -> (base + "\n" + block.joinToString("\n")).trim() }
    }

    /**
     * LxBox accepts JSON as a full config, a single outbound, an array of
     * outbounds, or an array of independent config documents. Normalize each
     * recognized element to the importer shape and merge without dropping
     * valid siblings when one element is unsupported.
     */
    private fun parseJsonSubscription(raw: String): SingBoxConfigImporter.Result {
        val root = JSONArray()
        try {
            val tokens = org.json.JSONTokener(raw)
            while (tokens.nextClean() != '\u0000') {
                tokens.back()
                val item = tokens.nextValue()
                require(item is JSONObject || item is JSONArray)
                root.put(item)
            }
        } catch (_: Exception) {
            throw VpnShareLinkParseException("Некорректный JSON подписки")
        }

        data class JsonInput(val document: JSONObject? = null, val link: String? = null, val title: String? = null)
        val inputs = mutableListOf<JsonInput>()
        fun addDocument(document: JSONObject) { inputs += JsonInput(document = document) }
        val supportedShareSchemes = setOf("vless", "vmess", "trojan", "ss", "shadowsocks", "hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg", "awg", "amneziawg", "socks", "socks5", "http", "https-proxy", "vpn")
        fun addLink(rawLink: String, title: String? = null) {
            val link = normalizeExplicitHttpsProxyLink(rawLink.trim())
            val scheme = link.substringBefore("://", "").lowercase()
            if (scheme in supportedShareSchemes || (scheme.matches(Regex("[a-z][a-z0-9+.-]*")) &&
                    scheme !in setOf("https", "happ", "incy"))) inputs += JsonInput(link = link, title = title)
        }
        fun collect(value: Any?, depth: Int = 0, linksAllowed: Boolean = true, inheritedTitle: String? = null) {
            if (depth > 64) throw VpnShareLinkParseException("Слишком глубокая вложенность JSON")
            when (value) {
                is JSONArray -> {
                    // A raw sing-box outbound array is one graph when it contains
                    // control outbounds. Parsing each element as an independent
                    // document loses all selector/urltest references before resolution.
                    val items = (0 until value.length()).map { value.opt(it) }
                    val graph = items.isNotEmpty() && items.all { item ->
                        item is JSONObject && item.has("type") && !item.has("protocol") &&
                            !item.optString("type").equals("amneziawg", ignoreCase = true) &&
                            !item.has("endpoints") && (item.opt("outbounds") !is JSONArray ||
                                item.optString("type").lowercase() in setOf("selector", "urltest", "fallback"))
                    } && items.any { item -> (item as JSONObject).optString("type").lowercase() in setOf("selector", "urltest", "fallback") }
                    if (graph) {
                        val document = JSONObject().put("outbounds", value)
                        inheritedTitle?.let { document.put("remarks", it) }
                        addDocument(document)
                    } else for (child in items) {
                        if (child is String && linksAllowed) addLink(child, inheritedTitle) else collect(child, depth + 1, linksAllowed, inheritedTitle)
                    }
                }
                is JSONObject -> {
                    val title = providerConfigTitle(value) ?: inheritedTitle
                    when {
                        value.optString("type").equals("amneziawg", ignoreCase = true) && value.has("servers") -> {
                            // Documented multi-server AWG transport envelope. Each
                            // config remains opaque Base64 until the strict share parser.
                            // Preserve source order and individual invalid rows.
                            val servers = value.optJSONArray("servers")
                            if (servers == null || servers.length() == 0) {
                                addLink("amneziawg://#invalid", title)
                            } else for (index in 0 until servers.length()) {
                                val item = servers.optJSONObject(index)
                                val name = (item?.opt("name") as? String)?.trim()?.takeIf {
                                    it.isNotEmpty() && it.length <= 512 && it.none(Char::isISOControl)
                                }
                                val config = (item?.opt("config") as? String)?.trim()?.takeIf {
                                    it.length <= 1_048_576 && it.matches(Regex("[A-Za-z0-9_+/=-]+"))
                                }.orEmpty()
                                val label = name?.let { java.net.URLEncoder.encode(it, "UTF-8").replace("+", "%20") }.orEmpty()
                                addLink("amneziawg://$config" + if (label.isEmpty()) "" else "#$label", name)
                            }
                        }
                        value.has("outbounds") || value.has("endpoints") -> {
                            if (providerConfigTitle(value) == null && title != null) {
                                addDocument(JSONObject(value.toString()).put("remarks", title))
                            } else addDocument(value)
                        }
                        linksAllowed && !value.has("type") && !value.has("protocol") &&
                            value.has("server") && value.has("server_port") && value.has("method") && value.has("password") -> {
                            // SIP008 uses the same server and plugin fields as a sing-box Shadowsocks outbound.
                            val outbound = JSONObject(value.toString()).put("type", "shadowsocks")
                            val label = providerConfigTitle(value) ?: inheritedTitle
                            label?.let { outbound.put("display_name", it) }
                            addDocument(JSONObject().put("outbounds", JSONArray().put(outbound)))
                        }
                        linksAllowed && (value.has("link") || value.has("url")) -> {
                            addLink(value.optString("link").ifBlank { value.optString("url") }, title)
                            value.optJSONArray("servers")?.let { collect(it, depth + 1, inheritedTitle = title) }
                        }
                        value.has("type") || value.has("protocol") -> {
                            val document = JSONObject().put("outbounds", JSONArray().put(value))
                            title?.let { document.put("remarks", it) }
                            addDocument(document)
                        }
                        else -> value.keys().asSequence().forEach { key ->
                            collect(value.opt(key), depth + 1, key in setOf("servers", "links", "proxies", "nodes", "profiles", "configs", "items"), title)
                        }
                    }
                }
            }
        }
        collect(root)

        if (inputs.isEmpty()) {
            throw VpnShareLinkParseException("В JSON не найдены конфигурации, outbound-узлы или share-ссылки")
        }

        val entries = LinkedHashMap<String, Pair<String, VpnProfile>>()
        val skipped = linkedSetOf<String>()
        val groups = mutableListOf<SingBoxConfigImporter.Group>()
        val runtimePolicies = mutableListOf<String?>()
        val documentPolicies = linkedMapOf<String, MutableSet<String?>>()
        fun bindDocumentPolicy(profile: VpnProfile, policy: String?) {
            documentPolicies.getOrPut(profile.identity) { linkedSetOf() }.add(policy?.takeIf(String::isNotBlank))
        }
        val groupTags = mutableSetOf<String>()
        val independentIds = mutableSetOf<String>()
        val independentPublications = linkedMapOf<String, MutableList<VpnProfile>>()
        val aliasTags = hashMapOf<String, String>()
        val order = mutableListOf<String>()
        fun addOrder(token: String, promote: Boolean = false) {
            if (promote) order.remove(token)
            if (token !in order) order += token
        }
        fun keepUnavailable(group: SingBoxConfigImporter.Group) {
            var tag = group.tag
            var suffix = 2
            while (!groupTags.add(tag)) tag = "${group.tag}#${suffix++}"
            groups += group.copy(tag = tag)
            addOrder(providerGroupOrderToken(tag))
        }
        fun namedEntry(entry: Pair<String, VpnProfile>, title: String?): Pair<String, VpnProfile> {
            val profile = entry.second
            if (title == null || (!isGenericProxyLabel(profile.name) && profile.name != profile.server)) return entry
            return renameImportedEntry(entry, title)
        }
        fun addIndependent(entry: Pair<String, VpnProfile>, title: String?): String? {
            val named = namedEntry(entry, title)
            val p = named.second
            val id = p.identity
            val publications = independentPublications.getOrPut(id) { mutableListOf() }
            if (publications.any { it.name == p.name && it.description == p.description }) return null
            fun alias(profile: VpnProfile): String {
                val base = "json-alias:${groups.size}"
                var tag = base
                var suffix = 2
                while (!groupTags.add(tag)) tag = "$base#${suffix++}"
                groups += SingBoxConfigImporter.Group(tag, profile.name, "uri-alias:single",
                    listOf(id), id, description = profile.description)
                return providerGroupOrderToken(tag)
            }
            if (independentIds.add(id)) {
                if (entries.containsKey(id)) entries.remove(id)
                entries[id] = named
                publications += p
                // A hidden group candidate might already have an order token;
                // its independent publication belongs at the current position.
                order.remove(id)
                return id
            }
            entries.putIfAbsent(id, named)
            if (publications.size == 1) {
                val first = alias(publications.first())
                aliasTags[id] = first
                val position = order.indexOf(id)
                if (position >= 0) order[position] = first else addOrder(first)
            }
            publications += p
            return alias(p)
        }

        // Preserve the actual sequence of mixed JSON documents, URI entries and wrappers.
        inputs.forEach { input ->
            val document = input.document
            if (document == null) {
                val link = input.link ?: return@forEach
                runCatching {
                    if (link.startsWith("vpn://", ignoreCase = true)) AmneziaVpnLinkImporter.parseAll(link)
                    else listOf(link to VpnShareLinkParser.parse(link))
                }.onSuccess { items -> items.forEach { entry ->
                    bindDocumentPolicy(entry.second, null)
                    addIndependent(entry, input.title)?.let { addOrder(it) }
                } }.onFailure {
                    skipped += "share-link:" + link.substringBefore("://", "unknown").lowercase()
                    keepUnavailable(unavailableUriPublication("json-link-unavailable:${groups.size}", link, input.title))
                }
                return@forEach
            }
            val imported = runCatching { SingBoxConfigImporter.parse(document.toString()) }.getOrElse {
                // A malformed independent document must not suppress valid named
                // publications before/after it in the provider's JSON array.
                skipped += "json-document"
                val knownName = providerConfigTitle(document)
                if (knownName != null) keepUnavailable(unavailableProviderGroup("json-document-unavailable:${groups.size}",
                    knownName, null, "JSON", providerConfigDescription(document)))
                return@forEach
            }
            val title = providerConfigTitle(document)
            val groupOnly = imported.groups.flatMap { it.memberOnlyTags ?: it.memberTags }.toSet()
            val singleDocumentNames = imported.groups.filter { it.type == "xray-config:single" }
                .mapNotNull { group -> group.memberTags.singleOrNull()?.let { it to group.name } }.toMap()
            val independentTokens = hashMapOf<String, String>()
            imported.entries.forEachIndexed { index, entry ->
                bindDocumentPolicy(entry.second, imported.runtimePolicy)
                val independent = entry.second.identity !in groupOnly
                if (independent) {
                    val label = if (imported.entries.size == 1) title else title?.let { "$it · ${index + 1}" }
                    addIndependent(entry, label)?.let { independentTokens[entry.second.identity] = it }
                } else {
                    val named = singleDocumentNames[entry.second.identity]?.let { renameImportedEntry(entry, it) } ?: entry
                    // Prefer a separately titled single-server document over a generic
                    // physical candidate, while retaining every logical document row.
                    if (entry.second.identity !in independentIds && entry.second.identity in singleDocumentNames) {
                        entries[entry.second.identity] = named
                    } else entries.putIfAbsent(entry.second.identity, named)
                }
            }
            skipped += imported.skippedTypes
            val groupTokenMap = linkedMapOf<String, String>()
            imported.groups.forEach { group ->
                var tag = group.tag
                var suffix = 2
                while (!groupTags.add(tag)) tag = "${group.tag}#${suffix++}"
                groups += group.copy(tag = tag)
                groupTokenMap[providerGroupOrderToken(group.tag)] = providerGroupOrderToken(tag)
            }
            imported.providerOrder.forEach { token ->
                val mapped = groupTokenMap[token] ?: independentTokens[token]
                if (mapped != null) addOrder(mapped)
                else if (token !in independentIds && token !in groupOnly) addOrder(token)
            }
            runtimePolicies += imported.runtimePolicy
        }
        return SingBoxConfigImporter.Result(
            entries.values.toList(), skipped.toList(), groups.map { group ->
                val original = group.memberOnlyTags ?: group.memberTags
                val hidden = original.filterNot { it in independentIds && it !in aliasTags }
                if (hidden == original) group else group.copy(memberOnlyTags = hidden)
            },
            ProviderRuntimePolicy.attach(mergeRuntimePolicies(runtimePolicies), documentPolicies), order
        )
    }
    /**
     * Merge policy fragments from independent JSON documents. Generated DNS
     * and rule-set tags are often document-local (for example xray-dns-0), so
     * collisions are renamed and all references are updated before appending.
     */
    private fun mergeRuntimePolicies(policies: List<String?>): String? {
        val documents = policies.filterNot { it.isNullOrBlank() }
            .mapNotNull { runCatching { JSONObject(it!!) }.getOrNull() }
        if (documents.isEmpty()) return null

        val merged = JSONObject()
        val mergedDns = JSONObject()
        val dnsServers = JSONArray()
        val dnsRules = JSONArray()
        val routeRules = JSONArray()
        val ruleSets = JSONArray()
        val usedDnsTags = linkedMapOf<String, String>()
        val usedRuleSetTags = linkedMapOf<String, String>()
        var defaultDnsTag: String? = null
        var dnsStrategy: String? = null
        var reverseMapping = false
        val warnings = linkedSetOf<String>()

        fun uniqueTag(original: String, used: MutableMap<String, String>, serialized: String): String {
            val existing = used[original]
            if (existing == null) {
                used[original] = serialized
                return original
            }
            if (existing == serialized) return original
            var suffix = 2
            var candidate = original + "-" + suffix
            while (used.containsKey(candidate)) {
                if (used[candidate] == serialized) return candidate
                suffix++
                candidate = original + "-" + suffix
            }
            used[candidate] = serialized
            return candidate
        }

        documents.forEach { document ->
            document.optJSONArray("warnings")?.let { sourceWarnings ->
                for (i in 0 until sourceWarnings.length()) {
                    sourceWarnings.optString(i).takeIf(String::isNotBlank)?.let(warnings::add)
                }
            }
            val dnsTagMap = linkedMapOf<String, String>()
            val ruleSetTagMap = linkedMapOf<String, String>()
            val dns = document.optJSONObject("dns")
            val sourceServers = dns?.optJSONArray("servers") ?: JSONArray()
            for (i in 0 until sourceServers.length()) {
                val source = sourceServers.optJSONObject(i) ?: continue
                val server = JSONObject(source.toString())
                val originalTag = server.optString("tag").ifBlank { "imported-dns-" + (i + 1) }
                val tag = uniqueTag(originalTag, usedDnsTags, server.toString())
                server.put("tag", tag)
                dnsTagMap[originalTag] = tag
                if ((0 until dnsServers.length()).none { dnsServers.optJSONObject(it)?.optString("tag") == tag }) {
                    dnsServers.put(server)
                }
            }
            val sourceDnsRules = dns?.optJSONArray("rules") ?: JSONArray()
            for (i in 0 until sourceDnsRules.length()) {
                val source = sourceDnsRules.optJSONObject(i) ?: continue
                val rule = JSONObject(source.toString())
                rule.optString("server").takeIf(String::isNotBlank)?.let { original ->
                    dnsTagMap[original]?.let { rule.put("server", it) }
                }
                dnsRules.put(rule)
            }
            if (defaultDnsTag == null) {
                val original = dns?.optString("final").orEmpty()
                defaultDnsTag = dnsTagMap[original] ?: original.takeIf(String::isNotBlank)
            }
            if (dnsStrategy == null) dnsStrategy = dns?.optString("strategy")?.takeIf(String::isNotBlank)
            reverseMapping = reverseMapping || (dns?.optBoolean("reverse_mapping") == true)

            val sourceRuleSets = document.optJSONArray("route_rule_sets") ?: JSONArray()
            for (i in 0 until sourceRuleSets.length()) {
                val source = sourceRuleSets.optJSONObject(i) ?: continue
                val item = JSONObject(source.toString())
                val originalTag = item.optString("tag").ifBlank { "imported-rule-set-" + (i + 1) }
                val tag = uniqueTag(originalTag, usedRuleSetTags, item.toString())
                item.put("tag", tag)
                ruleSetTagMap[originalTag] = tag
                if ((0 until ruleSets.length()).none { ruleSets.optJSONObject(it)?.optString("tag") == tag }) {
                    ruleSets.put(item)
                }
            }
            val sourceRouteRules = document.optJSONArray("route_rules") ?: JSONArray()
            for (i in 0 until sourceRouteRules.length()) {
                val source = sourceRouteRules.optJSONObject(i) ?: continue
                val rule = JSONObject(source.toString())
                rule.optJSONArray("rule_set")?.let { tags ->
                    val remapped = JSONArray()
                    for (j in 0 until tags.length()) {
                        val original = tags.optString(j)
                        remapped.put(ruleSetTagMap[original] ?: original)
                    }
                    rule.put("rule_set", remapped)
                }
                routeRules.put(rule)
            }
        }

        if (dnsServers.length() > 0) mergedDns.put("servers", dnsServers)
        if (dnsRules.length() > 0) mergedDns.put("rules", dnsRules)
        defaultDnsTag?.let { mergedDns.put("final", it) }
        dnsStrategy?.let { mergedDns.put("strategy", it) }
        if (reverseMapping) mergedDns.put("reverse_mapping", true)
        if (mergedDns.length() > 0) merged.put("dns", mergedDns)
        if (routeRules.length() > 0) merged.put("route_rules", routeRules)
        if (ruleSets.length() > 0) merged.put("route_rule_sets", ruleSets)
        if (warnings.isNotEmpty()) merged.put("warnings", JSONArray(warnings))
        return merged.toString().takeIf { merged.length() > 0 }
    }

    /**
     * Remove JSONC comments without touching comment markers inside quoted
     * strings (URLs, fragments, passwords, and Xray remarks are common).
     */
    private fun stripJsonComments(source: String): String {
        val out = StringBuilder(source.length)
        var inString = false
        var escaped = false
        var i = 0
        while (i < source.length) {
            val ch = source[i]
            if (inString) {
                out.append(ch)
                if (escaped) escaped = false
                else if (ch == '\\') escaped = true
                else if (ch == '"') inString = false
                i++
                continue
            }
            if (ch == '"') {
                inString = true
                out.append(ch)
                i++
                continue
            }
            if (ch == '#') {
                while (i < source.length && source[i] != '\n') i++
                continue
            }
            if (ch == '/' && source.getOrNull(i + 1) == '/') {
                while (i < source.length && source[i] != '\n') i++
                continue
            }
            if (ch == '/' && source.getOrNull(i + 1) == '*') {
                i += 2
                while (i < source.length && !(source[i] == '*' && source.getOrNull(i + 1) == '/')) {
                    if (source[i] == '\n' || source[i] == '\r') out.append(source[i])
                    i++
                }
                if (i < source.length) i = (i + 2).coerceAtMost(source.length)
                continue
            }
            out.append(ch)
            i++
        }
        return out.toString()
    }

    private fun decodeBase64(value: String): String? {
        val compact = value.filterNot(Char::isWhitespace)
        if (compact.isEmpty() || compact.any { !(it.isLetterOrDigit() || it in "+/=_-") }) return null
        return runCatching {
            val normalized = compact.replace('-', '+').replace('_', '/').trimEnd('=')
            val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
            String(java.util.Base64.getDecoder().decode(padded), Charsets.UTF_8)
        }.getOrNull()
    }
}
