package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject

/** Plain-text, Base64, sing-box and legacy Xray JSON subscription parser. */
object VpnSubscriptionParser {
    data class ParsedSubscription(
        val entries: List<Pair<String, VpnProfile>>,
        val groups: List<SingBoxConfigImporter.Group>,
        val runtimePolicy: String? = null
    )

    fun parseEntries(payload: String): List<Pair<String, VpnProfile>> = parseDetailed(payload).entries

    fun parseDetailed(payload: String): ParsedSubscription {
        val raw = payload.trim().removePrefix("\uFEFF").trimStart()
        require(raw.isNotEmpty()) { "Подписка пуста" }

        parseStructuredDocument(raw)?.let { return it }

        val candidates = listOfNotNull(raw, decodeBase64(raw)).distinct()
        val accepted = LinkedHashMap<String, Pair<String, VpnProfile>>()
        var lastError: Exception? = null
        for (candidate in candidates) {
            if (candidate != raw) {
                parseStructuredDocument(candidate)?.let { return it }
            }
            candidate.lineSequence().map(String::trim)
                .filter { it.contains("://") }
                .forEach { link ->
                    try {
                        if (link.startsWith("vpn://", ignoreCase = true)) {
                            AmneziaVpnLinkImporter.parseAll(link).forEach { entry ->
                                accepted[entry.second.identity] = entry
                            }
                        } else {
                            val profile = VpnShareLinkParser.parse(link)
                            accepted[profile.identity] = link to profile
                        }
                    } catch (error: Exception) {
                        lastError = error
                    }
                }
        }
        val entries = accepted.values.toList().takeIf { it.isNotEmpty() }
            ?: throw VpnShareLinkParseException(
                lastError?.message ?: "Не найдены поддерживаемые ссылки VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC или WireGuard"
            )
        return ParsedSubscription(entries, emptyList())
    }

    /**
     * LxBox-compatible document detection after decoding the outer subscription
     * envelope: plain/Base64 URI lists, WireGuard INI, Clash YAML, JSON objects
     * and arrays of sing-box/Xray outbounds all enter the same import path.
     */
    private fun parseStructuredDocument(candidate: String): ParsedSubscription? {
        val original = candidate.trim().removePrefix("\uFEFF").trimStart()
        if (original.isEmpty()) return null
        val raw = if (original.startsWith("{") || original.startsWith("[") ||
            original.startsWith("//") || original.startsWith("/*") || original.startsWith("#")) {
            stripJsonComments(original).trimStart()
        } else original
        if (raw.isEmpty()) return null

        val firstConfigLine = raw.lineSequence().map(String::trim)
            .firstOrNull { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith(";") }
        if (firstConfigLine.equals("[Interface]", ignoreCase = true)) {
            val peerConfigs = splitWireGuardPeers(raw)
            val entries = peerConfigs.mapNotNull { config ->
                runCatching { VpnShareLinkParser.parse(config) }.getOrNull()?.let { it.identity to (config to it) }
            }.distinctBy { it.first }.map { it.second }
            if (entries.isEmpty()) throw VpnShareLinkParseException("В WireGuard конфигурации не найдено ни одного корректного [Peer]")
            return ParsedSubscription(entries, emptyList())
        }

        if (ClashYamlImporter.looksLikeConfig(raw)) {
            val imported = ClashYamlImporter.parse(raw)
            if (imported.entries.isNotEmpty()) {
                return ParsedSubscription(imported.entries, imported.groups, imported.runtimePolicy)
            }
            throw VpnShareLinkParseException(
                if (imported.skippedTypes.isEmpty()) "В Clash/Mihomo YAML не найдены поддерживаемые прокси"
                else "Не удалось импортировать типы Clash/Mihomo: ${imported.skippedTypes.joinToString()}"
            )
        }

        if (raw.startsWith("{") || raw.startsWith("[")) {
            val imported = parseJsonSubscription(raw)
            if (imported.entries.isNotEmpty()) {
                return ParsedSubscription(imported.entries, imported.groups, imported.runtimePolicy)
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
        val root: Any = try {
            if (raw.trimStart().startsWith("[")) JSONArray(raw) else JSONObject(raw)
        } catch (_: Exception) {
            throw VpnShareLinkParseException("Некорректный JSON подписки")
        }

        val documents = mutableListOf<JSONObject>()
        fun collect(value: Any?) {
            when (value) {
                is JSONArray -> for (i in 0 until value.length()) collect(value.opt(i))
                is JSONObject -> when {
                    value.has("outbounds") || value.has("endpoints") -> documents += value
                    value.has("type") || value.has("protocol") ->
                        documents += JSONObject().put("outbounds", JSONArray().put(value))
                    else -> Unit
                }
            }
        }
        collect(root)

        if (documents.isEmpty()) {
            throw VpnShareLinkParseException("В JSON не найдены конфигурации или outbound-узлы")
        }

        val entries = LinkedHashMap<String, Pair<String, VpnProfile>>()
        val skipped = linkedSetOf<String>()
        val groups = mutableListOf<SingBoxConfigImporter.Group>()
        var runtimePolicy: String? = null
        documents.forEach { document ->
            val imported = SingBoxConfigImporter.parse(document.toString())
            imported.entries.forEach { entries[it.second.identity] = it }
            skipped += imported.skippedTypes
            groups += imported.groups
            if (runtimePolicy == null) runtimePolicy = imported.runtimePolicy
        }
        return SingBoxConfigImporter.Result(entries.values.toList(), skipped.toList(), groups, runtimePolicy)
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
