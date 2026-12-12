package com.vento.vpn.core.profile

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

        // A wg-quick .conf is a single profile, not a URI subscription.
        val firstConfigLine = raw.lineSequence().map(String::trim)
            .firstOrNull { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith(";") }
        if (firstConfigLine.equals("[Interface]", ignoreCase = true)) {
            val profile = VpnShareLinkParser.parse(raw)
            return ParsedSubscription(listOf(raw to profile), emptyList())
        }

        // Clash/Mihomo YAML is parsed separately from sing-box JSON and share-link lists.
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

        // sing-box/Xray exports are JSON documents, not newline-delimited share links.
        if (raw.startsWith("{")) {
            val imported = SingBoxConfigImporter.parse(raw)
            if (imported.entries.isNotEmpty()) return ParsedSubscription(imported.entries, imported.groups, imported.runtimePolicy)
            throw VpnShareLinkParseException(
                if (imported.skippedTypes.isEmpty()) "В JSON не найдены поддерживаемые outbound-профили"
                else "Не удалось импортировать outbound-типы: ${imported.skippedTypes.joinToString()}"
            )
        }

        val candidates = listOfNotNull(raw, decodeBase64(raw)).distinct()
        val accepted = LinkedHashMap<String, Pair<String, VpnProfile>>()
        var lastError: Exception? = null
        for (candidate in candidates) {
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
