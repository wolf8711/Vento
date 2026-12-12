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
        val raw = payload.trim().removePrefix("\\uFEFF").trimStart()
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
        val raw = candidate.trim().removePrefix("\\uFEFF").trimStart()
        if (raw.isEmpty()) return null

        val firstConfigLine = raw.lineSequence().map(String::trim)
            .firstOrNull { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith(";") }
        if (firstConfigLine.equals("[Interface]", ignoreCase = true)) {
            val profile = VpnShareLinkParser.parse(raw)
            return ParsedSubscription(listOf(raw to profile), emptyList())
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
            val jsonText = if (raw.startsWith("[")) {
                val outbounds = runCatching { JSONArray(raw) }.getOrElse {
                    throw VpnShareLinkParseException("Некорректный JSON-массив подписки")
                }
                JSONObject().put("outbounds", outbounds).toString()
            } else raw
            val imported = SingBoxConfigImporter.parse(jsonText)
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
